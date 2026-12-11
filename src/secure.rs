//! Process settings that keep secrets out of swap space and out of core dumps, and the erasure
//! of what a computation leaves on the stack.

use std::io;

use zeroize::Zeroize;

/// How far below the caller the stack is overwritten by `wipe_stack`.
const STACK_WIPE_BYTES: usize = 256 * 1024;

/// Overwrites the stack below the caller, where the functions that already returned kept their
/// local variables. The hash, the cipher and blst leave copies of secret material there that no
/// destructor reaches. It is a best effort: it covers this thread, to a fixed depth.
#[inline(never)]
pub fn wipe_stack() {
    let mut area = [0u8; STACK_WIPE_BYTES];
    area.zeroize(); // volatile writes, which the optimizer does not remove
    std::hint::black_box(&mut area);
}

/// Where the memory of the process can end up, as far as `protect_process` could arrange it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Memory {
    /// Every page of the process, present and future, stays in RAM.
    Locked,
    /// Pages are not locked, but the machine has no swap space to write them to.
    NoSwap,
    /// Pages are not locked and the machine has swap space: a secret could be written to disk.
    Swappable,
}

/// Bytes of stack of a worker thread. `wipe_stack` needs `STACK_WIPE_BYTES` of them.
pub const WORKER_STACK_BYTES: usize = 2 << 20;

/// What the process holds besides its threads and the data whose size depends on the input,
/// with a margin: the program, a few buffers of one chunk of points and the heap.
/// A contribution to a `.ptau` file of 2^18 points, the command that holds more, was measured
/// at 55 MiB with one thread, 69 with 8 and 113 with 32.
#[cfg(target_os = "linux")]
const LOCK_FIXED_BYTES: u64 = 64 << 20;

/// The most a contribution with this many worker threads is expected to hold in memory, when
/// `input_bytes` of it depend on the input. Locking is only attempted when the limit on locked
/// memory allows this much, because with a smaller limit a later allocation would fail in the
/// middle of the contribution.
#[cfg(target_os = "linux")]
fn lock_budget(threads: usize, input_bytes: u64) -> u64 {
    (threads as u64).saturating_mul(2 * WORKER_STACK_BYTES as u64).saturating_add(LOCK_FIXED_BYTES).saturating_add(input_bytes)
}

/// Turns off core dumps and debugger access, and locks the memory of the process in RAM when the
/// system allows what a contribution with `threads` worker threads needs; with `gpu`, when it
/// sets no limit at all. `input_bytes` is what the contribution keeps in memory of its input
/// besides the chunks of points. Call it before any secret exists and before any thread is
/// started.
#[cfg(target_os = "linux")]
pub fn protect_process(threads: usize, input_bytes: u64, gpu: bool) -> io::Result<Memory> {
    let no_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let mut lock_limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: system calls on this process; each pointer is to an initialized `rlimit` that
    // outlives its call, and `prctl(PR_SET_DUMPABLE)` reads one integer argument.
    unsafe {
        if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
            return Err(io::Error::last_os_error());
        }
        // also closes /proc/<pid>/mem and ptrace to other processes of the same user
        if libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lock_limit) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // glibc gives each thread a heap of its own and reserves 64 MB of addresses for it, all of
    // which count as locked memory: 2 GB for 32 threads. With one heap for all, a thread costs
    // its stack. The workers allocate next to nothing, so sharing it costs no time.
    #[cfg(target_env = "gnu")]
    // SAFETY: sets an allocator parameter; called before any other thread exists.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
    // With a GPU the budget cannot be known: the CUDA runtime reserves addresses that count as
    // locked memory (14 GB measured with one RTX 5090) and fails to start if the limit is lower.
    let enough = if gpu { lock_limit.rlim_cur == libc::RLIM_INFINITY } else { lock_limit.rlim_cur >= lock_budget(threads, input_bytes) };
    if enough {
        // SAFETY: the call takes no pointers.
        if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } == 0 {
            return Ok(Memory::Locked);
        }
    }
    // /proc/swaps: a header line, then one line per active swap area
    match std::fs::read_to_string("/proc/swaps") {
        Ok(text) if text.lines().count() <= 1 => Ok(Memory::NoSwap),
        _ => Ok(Memory::Swappable),
    }
}

/// On other systems nothing is done, and the answer is the cautious one.
#[cfg(not(target_os = "linux"))]
pub fn protect_process(_threads: usize, _input_bytes: u64, _gpu: bool) -> io::Result<Memory> {
    Ok(Memory::Swappable)
}
