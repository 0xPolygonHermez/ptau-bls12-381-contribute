//! After the generator is seeded, after the keys are created and after a contribution, one
//! that succeeds or one that is refused, no readable page of the process holds 8 consecutive
//! bytes of a secret.
//!
//! The values searched for are those of one fixed contribution (tests/residue_needles.txt): the
//! operating-system bytes, their hash, the key of the cipher and its first blocks of key stream,
//! tau, alpha and beta, and the factor of every point of every section. A scalar is searched as
//! its value and as blst's limbs; the three secrets also with the bytes reversed.
//!
//! To search without holding those values itself, the test knows them only XORed with a mask,
//! read from that file when it runs. At the very end it computes them for real and checks that
//! the file was the right one.
//!
//! What the search cannot see: a secret in another encoding (blst's recoded digits and half
//! scalars), processor registers, pages already returned to the kernel, the pages of a guard
//! region, which nothing can read. The program's `main` is not run here: the text typed by the
//! contributor and the process settings are its own.
//!
//! This file holds a single test on purpose: no other test runs in the process.
#![cfg(target_os = "linux")]

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use blake2::{Blake2b512, Digest};
use ptau_native::contribute::{contribute, Error, Outcome};
use ptau_native::contribute_ptau::contribute_ptau;
use ptau_native::curve::Scalar;
use ptau_native::format::{sections, First};
use ptau_native::keypair::KeyPair;
use ptau_native::rng::Rng;
use ptau_native::secure::wipe_stack;
use zeroize::Zeroize;

const MASK: u8 = 0x5c;
const MASK64: u64 = 0x5c5c_5c5c_5c5c_5c5c;
const TEXT: &str = "residue";
const POWER: u32 = 5;
/// Blocks of key stream searched for. The keys take the first two or three.
const KEY_STREAM_BLOCKS: usize = 16;
/// One line per value: a label, a tab, the value masked, in hexadecimal. The first line is the
/// 64 bytes standing for the randomness of the operating system.
const NEEDLE_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/residue_needles.txt");

/// A value that is in memory on purpose, to show that the search finds what is there.
const CONTROL_MASKED: [u8; 32] = [
    0x9a, 0x3f, 0xc1, 0x58, 0x07, 0xee, 0x74, 0xb3, 0x2d, 0x86, 0x4b, 0xf0, 0x19, 0xa7, 0x62, 0xdc, 0x35, 0x8e, 0x51, 0xfa,
    0x0c, 0xb9, 0x67, 0xd4, 0x23, 0x98, 0x4e, 0xe1, 0x7a, 0x15, 0xc6, 0x3b,
];

/// A value left in a stack frame that has returned, to show that the search sees those frames
/// and that `wipe_stack` erases them.
const STACK_CONTROL_MASKED: [u8; 32] = [
    0x44, 0xd1, 0x0b, 0x9e, 0x73, 0x28, 0xf5, 0x6a, 0xbf, 0x02, 0x97, 0x3c, 0xe9, 0x5e, 0xc3, 0x70, 0x1d, 0xa2, 0x4f, 0xd8,
    0x85, 0x3a, 0xe7, 0x54, 0x09, 0xb6, 0x6b, 0xf0, 0x2d, 0x92, 0x47, 0xcc,
];

/// How deep the scenarios run: below the frames of the search, which would otherwise overwrite
/// what a scenario left, and within the reach of `wipe_stack`.
const DEPTH: usize = 96 * 1024;

/// The operating-system bytes of the fixed contribution, masked: the first line of the file.
static OS_RANDOM_MASKED: OnceLock<[u8; 64]> = OnceLock::new();

#[inline(never)]
fn leave_on_the_stack() {
    let mut frame = [0u8; DEPTH];
    let frame = std::hint::black_box(&mut frame);
    let mask = std::hint::black_box(MASK); // or the compiler stores the value unmasked in the binary
    for (byte, masked) in frame.iter_mut().zip(STACK_CONTROL_MASKED) {
        *byte = masked ^ mask;
    }
    std::hint::black_box(&frame);
}

/// Runs `work` in a frame far below the caller's.
#[inline(never)]
fn deep_in_the_stack(work: fn()) {
    let mut pad = [0u8; DEPTH];
    std::hint::black_box(&mut pad);
    work();
    std::hint::black_box(&pad);
}

fn seeded_generator() -> Box<Rng> {
    let mut os_random = *OS_RANDOM_MASKED.get().unwrap();
    for byte in &mut os_random {
        *byte ^= MASK;
    }
    let rng = Rng::from_entropy(&os_random, TEXT);
    os_random.zeroize();
    rng
}

fn seed_and_wipe() {
    seeded_generator().wipe();
}

fn seed_and_create_keys() {
    let keys = KeyPair::create(&mut seeded_generator(), &[7; 64]);
    std::hint::black_box(keys.public_key());
}

/// A contribution as `src/main.rs` makes it, but for the erasure of the stack that `main` adds
/// after seeding: the library must not need it.
fn contribution(threads: usize) {
    contribution_by(contribute, threads);
}

fn contribution_by(contribute: fn(&Path, &Path, &mut Rng, usize) -> Result<Outcome, Error>, threads: usize) {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let challenge = manifest.join("tests/oracle/p05_chained.challenge");
    let response: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join("residue.response");
    let _ = std::fs::remove_file(&response);
    let _ = std::fs::remove_file(response.with_extension("response.partial"));
    let mut rng = seeded_generator();
    contribute(&challenge, &response, &mut rng, threads).unwrap();
    std::fs::remove_file(&response).unwrap();
}

fn contribution_with_1_thread() {
    contribution(1);
}

fn contribution_with_4_threads() {
    contribution(4);
}

fn contribution_with_32_threads() {
    contribution(32);
}

/// The device is opened for the contribution and closed after it: what the CUDA runtime keeps
/// in the process after that is searched too.
#[cfg(feature = "gpu")]
fn contribution_on_the_gpu() {
    fn contribute_on_gpu(challenge: &Path, response: &Path, rng: &mut Rng, threads: usize) -> Result<Outcome, Error> {
        let mut device = ptau_native::contribute::open_gpu()?;
        let outcome = ptau_native::contribute::contribute_on_gpu(challenge, response, rng, threads, &mut device);
        device.close().unwrap();
        outcome
    }
    contribution_by(contribute_on_gpu, 4);
}

/// The same for a contribution to a `.ptau` file.
#[cfg(feature = "gpu")]
fn ptau_contribution_on_the_gpu() {
    let old = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau/p03_0002.ptau");
    let new: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join("residue-gpu.ptau");
    let _ = std::fs::remove_file(&new);
    let _ = std::fs::remove_file(new.with_extension("ptau.partial"));
    let mut rng = seeded_generator();
    let mut device = ptau_native::contribute::open_gpu().unwrap();
    ptau_native::contribute_ptau::contribute_ptau_on_gpu(&old, &new, Some("residue"), &mut rng, 4, &mut device).unwrap();
    device.close().unwrap();
    std::fs::remove_file(&new).unwrap();
}

#[cfg(feature = "gpu")]
fn ptau_contribution_on_the_gpu_refused_at_the_last_point() {
    refused_ptau_contribution(true, 6, 4);
}

#[cfg(feature = "gpu")]
fn ptau_contribution_on_the_gpu_refused_in_tau_g2() {
    refused_ptau_contribution(true, 3, 4);
}

#[cfg(feature = "gpu")]
const ON_THE_GPU: &[(&str, fn())] = &[
    ("a contribution on the GPU", contribution_on_the_gpu),
    ("a contribution to a .ptau file on the GPU", ptau_contribution_on_the_gpu),
    ("a contribution to a .ptau file on the GPU refused at the last point", ptau_contribution_on_the_gpu_refused_at_the_last_point),
    ("a contribution to a .ptau file on the GPU refused in tauG2", ptau_contribution_on_the_gpu_refused_in_tau_g2),
];
#[cfg(not(feature = "gpu"))]
const ON_THE_GPU: &[(&str, fn())] = &[];

/// A contribution to a `.ptau` file, of a smaller power: its factors are among those searched.
fn ptau_contribution(threads: usize) {
    let old = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau/p03_0002.ptau");
    let new: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join("residue.ptau");
    let _ = std::fs::remove_file(&new);
    let _ = std::fs::remove_file(new.with_extension("ptau.partial"));
    let mut rng = seeded_generator();
    contribute_ptau(&old, &new, Some("residue"), &mut rng, threads).unwrap();
    std::fs::remove_file(&new).unwrap();
}

fn ptau_contribution_with_1_thread() {
    ptau_contribution(1);
}

fn ptau_contribution_with_4_threads() {
    ptau_contribution(4);
}

fn ptau_contribution_with_32_threads() {
    ptau_contribution(32);
}

/// A contribution to a `.ptau` file whose section `id` ends with a point off the curve: it is
/// refused after the secrets were used on every point before that one. Nothing overwrites what
/// a refused contribution leaves, as the second pass does after one that succeeds.
fn refused_ptau_contribution(gpu: bool, id: u32, threads: usize) {
    let mut bytes = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau/p03_0002.ptau")).unwrap();
    let mut at = 12;
    loop {
        let section = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let size = u64::from_le_bytes(bytes[at + 4..at + 12].try_into().unwrap()) as usize;
        if section == id {
            bytes[at + 12 + size - 48] ^= 1; // the y of its last point
            break;
        }
        at += 12 + size;
    }
    let old: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("residue-refused-{id}-{gpu}.ptau"));
    let new = old.with_extension("new.ptau");
    std::fs::write(&old, bytes).unwrap();
    let _ = std::fs::remove_file(&new);
    let _ = std::fs::remove_file(old.with_extension("new.ptau.partial"));
    let mut rng = seeded_generator();
    let result = if gpu {
        #[cfg(feature = "gpu")]
        {
            let mut device = ptau_native::contribute::open_gpu().unwrap();
            let result = ptau_native::contribute_ptau::contribute_ptau_on_gpu(&old, &new, Some("residue"), &mut rng, threads, &mut device);
            device.close().unwrap();
            result
        }
        #[cfg(not(feature = "gpu"))]
        unreachable!()
    } else {
        contribute_ptau(&old, &new, Some("residue"), &mut rng, threads)
    };
    assert!(matches!(result, Err(Error::Point { .. })), "{:?}", result.map(|_| ()));
    assert!(!new.exists() && !old.with_extension("new.ptau.partial").exists());
    std::fs::remove_file(&old).unwrap();
}

fn ptau_contribution_refused_at_the_last_point() {
    refused_ptau_contribution(false, 6, 4);
}

fn ptau_contribution_refused_in_tau_g2() {
    refused_ptau_contribution(false, 3, 1);
}

fn contribution_on_another_thread() {
    std::thread::spawn(|| deep_in_the_stack(contribution_with_4_threads)).join().unwrap();
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// The lines of a needle file for these values in clear.
fn masked_lines(values: &[(String, Vec<u8>)]) -> String {
    let line = |(label, bytes): &(String, Vec<u8>)| {
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b ^ MASK)).collect();
        format!("{label}\t{hex}\n")
    };
    values.iter().map(line).collect()
}

/// Every 8 consecutive bytes of every needle, still masked, with the name of its needle.
fn windows(needles: &[(String, Vec<u8>)]) -> HashMap<u64, String> {
    let mut map = HashMap::new();
    for (label, masked) in needles {
        for piece in masked.windows(8) {
            map.entry(u64::from_le_bytes(piece.try_into().unwrap())).or_insert_with(|| label.clone());
        }
    }
    map
}

/// Reads `buffer.len()` bytes at `at` a page at a time, and returns the parts of `buffer` that
/// are pages of a guard region: nothing was read into them. `madvise(MADV_GUARD_INSTALL)` puts
/// those inside a readable mapping, and glibc 2.43 makes the guard page of a thread stack that
/// way, where older versions made a mapping with no access; reading one through
/// /proc/self/mem gives EIO. A page that cannot be read for any other reason is still an error.
fn read_around_guard_pages(memory: &File, pagemap: &File, at: usize, buffer: &mut [u8]) -> std::io::Result<Vec<Range<usize>>> {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let mut guarded: Vec<Range<usize>> = Vec::new();
    let mut offset = 0;
    while offset < buffer.len() {
        let address = at + offset;
        let end = (offset + page - address % page).min(buffer.len());
        if let Err(e) = memory.read_exact_at(&mut buffer[offset..end], address as u64) {
            // one entry of 8 bytes per page: bit 58 marks a guard region
            let mut entry = [0u8; 8];
            pagemap.read_exact_at(&mut entry, (address / page * 8) as u64)?;
            if (u64::from_ne_bytes(entry) >> 58) & 1 == 0 {
                return Err(e);
            }
            match guarded.last_mut() {
                Some(last) if last.end == offset => last.end = end,
                _ => guarded.push(offset..end),
            }
        }
        offset = end;
    }
    Ok(guarded)
}

/// Searches every readable page of the process and returns the needles found, each with the
/// kind of memory it was found in.
fn scan(windows: &HashMap<u64, String>) -> BTreeSet<String> {
    const STEP: usize = 1 << 20;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut memory = File::open("/proc/self/mem").unwrap();
    let pagemap = File::open("/proc/self/pagemap").unwrap();
    let mut buffer = vec![0u8; STEP + 7];
    let own = buffer.as_ptr() as usize..buffer.as_ptr() as usize + buffer.len();
    let mut found = BTreeSet::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (range, permissions) = (fields.next().unwrap(), fields.next().unwrap());
        let name = fields.nth(3).unwrap_or("anonymous");
        // the kernel's own pages are not the program's to read
        if !permissions.starts_with('r') || name.starts_with("[v") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let (start, end) = (usize::from_str_radix(start, 16).unwrap(), usize::from_str_radix(end, 16).unwrap());
        let mut at = start;
        while at < end {
            let length = (end - at).min(STEP + 7);
            memory.seek(SeekFrom::Start(at as u64)).unwrap();
            let mut guarded = Vec::new();
            if memory.read_exact(&mut buffer[..length]).is_err() {
                guarded = match read_around_guard_pages(&memory, &pagemap, at, &mut buffer[..length]) {
                    Ok(guarded) => guarded,
                    Err(e) => panic!("{length} bytes at {at:#x} ({permissions} {name}) could not be searched: {e}"),
                };
            }
            for (i, window) in buffer[..length].windows(8).enumerate() {
                if own.contains(&(at + i)) {
                    continue; // the copy this search is reading into
                }
                if guarded.iter().any(|pages| i < pages.end && pages.start < i + 8) {
                    continue; // 8 bytes that touch a guard region are not 8 bytes of the process
                }
                let masked = u64::from_le_bytes(window.try_into().unwrap()) ^ MASK64;
                if let Some(label) = windows.get(&masked) {
                    found.insert(format!("{label} ({name})"));
                }
            }
            at += STEP;
        }
    }
    buffer.zeroize(); // it held a copy of everything, the controls included
    found
}

/// The secrets, computed for real: only called after the last search.
fn secrets_in_clear() -> Vec<(String, Vec<u8>)> {
    let mut list = Vec::new();
    let os_random: Vec<u8> = OS_RANDOM_MASKED.get().unwrap().iter().map(|b| b ^ MASK).collect();
    let os_random: &[u8; 64] = os_random.as_slice().try_into().unwrap();
    list.push(("os random".to_string(), os_random.to_vec()));
    let hash = Blake2b512::new().chain_update(os_random).chain_update(TEXT.as_bytes()).finalize();
    list.push(("hash of the entropy".to_string(), hash.to_vec()));
    // the cipher holds the first half of the hash with the bytes of each word reversed
    list.push(("cipher key".to_string(), hash[..32].chunks(4).flat_map(|word| word.iter().rev().copied()).collect()));

    let mut rng = Rng::from_entropy(os_random, TEXT);
    for block in 0..KEY_STREAM_BLOCKS {
        let words: Vec<u8> = (0..16).flat_map(|_| rng.next_u32().to_le_bytes()).collect();
        list.push((format!("key stream, block {block}"), words));
    }

    // a scalar can sit in memory as its value or as blst's limbs, which are the value times 2^256
    let mut montgomery_r = Scalar::from_u64(1 << 32);
    for _ in 0..3 {
        montgomery_r = montgomery_r.mul(&montgomery_r);
    }
    let mut forms = |label: &str, x: &Scalar, every: bool| {
        let value = x.to_le_bytes();
        let limbs = x.mul(&montgomery_r);
        list.push((format!("{label}, value"), value.to_vec()));
        list.push((format!("{label}, limbs"), limbs.to_le_bytes().to_vec()));
        if every {
            list.push((format!("{label}, value reversed"), value.iter().rev().copied().collect()));
            // what the limbs are if they are converted once more
            list.push((format!("{label}, limbs of the limbs"), limbs.mul(&montgomery_r).to_le_bytes().to_vec()));
        }
    };
    let mut rng = Rng::from_entropy(os_random, TEXT);
    let (mut tau, mut alpha, mut beta) = (Scalar::zero(), Scalar::zero(), Scalar::zero());
    rng.scalar_into(&mut tau);
    rng.scalar_into(&mut alpha);
    rng.scalar_into(&mut beta);
    forms("tau", &tau, true);
    forms("alpha", &alpha, true);
    forms("beta", &beta, true);
    for section in sections(POWER) {
        let mut factor = Scalar::from_u64(1);
        match section.first {
            First::One => {}
            First::Alpha => factor.set(&alpha),
            First::Beta => factor.set(&beta),
        }
        // one more than the points: the loop computes the factor after the last one
        for i in 0..=section.points {
            // the factor of point 0 of the tau sections is the number 1, which is no secret
            if !(i == 0 && section.first == First::One) {
                forms(&format!("{}, factor {i}", section.name), &factor, false);
            }
            factor.mul_assign(&tau);
        }
    }
    list
}

#[test]
fn no_secret_is_left_in_memory() {
    let file = std::fs::read_to_string(NEEDLE_FILE).unwrap();
    let mut needles: Vec<(String, Vec<u8>)> = Vec::new();
    for line in file.lines() {
        let (label, hex) = line.split_once('\t').expect("a label, a tab and a value");
        needles.push((label.to_string(), unhex(hex)));
    }
    OS_RANDOM_MASKED.set(needles[0].1.as_slice().try_into().expect("64 bytes in the first line")).unwrap();
    needles.push(("control".to_string(), CONTROL_MASKED.to_vec()));
    needles.push(("stack control".to_string(), STACK_CONTROL_MASKED.to_vec()));
    let windows = windows(&needles);
    let only_the_control = |found: &BTreeSet<String>| found.iter().all(|hit| hit.starts_with("control"));

    assert_eq!(scan(&windows), BTreeSet::new(), "found before anything ran");

    // the search sees what a returned function left on the stack, and `wipe_stack` erases it
    leave_on_the_stack();
    let found = scan(&windows);
    assert!(found.iter().any(|hit| hit.starts_with("stack control")), "the search does not see a dead stack frame");
    wipe_stack();
    assert_eq!(scan(&windows), BTreeSet::new(), "wipe_stack left a dead stack frame");

    let mask = std::hint::black_box(MASK);
    let control: Box<[u8; 32]> = std::hint::black_box(Box::new(CONTROL_MASKED.map(|b| b ^ mask)));
    assert!(!scan(&windows).is_empty(), "the search does not find a value that is in memory");

    // Each scenario erases what it used before it returns: the test erases nothing for it.
    // A thread that ended has its stack handed back to the kernel by glibc, so the search finds
    // nothing there in any case; the erasure in the workers is for what those pages hold until
    // the kernel reuses them.
    let scenarios: [(&str, fn()); 11] = [
        ("seeding the generator", seed_and_wipe),
        ("creating the keys", seed_and_create_keys),
        ("a contribution with 1 thread", contribution_with_1_thread),
        ("a contribution with 4 threads", contribution_with_4_threads),
        ("a contribution with 32 threads", contribution_with_32_threads),
        ("a contribution on another thread", contribution_on_another_thread),
        ("a contribution to a .ptau file with 1 thread", ptau_contribution_with_1_thread),
        ("a contribution to a .ptau file with 4 threads", ptau_contribution_with_4_threads),
        ("a contribution to a .ptau file with 32 threads", ptau_contribution_with_32_threads),
        ("a contribution to a .ptau file refused at the last point", ptau_contribution_refused_at_the_last_point),
        ("a contribution to a .ptau file refused in tauG2", ptau_contribution_refused_in_tau_g2),
    ];
    for (what, work) in scenarios.iter().chain(ON_THE_GPU) {
        deep_in_the_stack(*work);
        let found = scan(&windows);
        assert!(only_the_control(&found), "after {what}: {found:#?}");
    }
    std::hint::black_box(&control);

    // the searches are over: the file must hold the secrets of this contribution
    let expected = masked_lines(&secrets_in_clear());
    if file != expected {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("residue_needles.txt");
        std::fs::write(&path, expected).unwrap();
        panic!("{NEEDLE_FILE} does not hold the secrets of this contribution.\nThe right file was written to {}", path.display());
    }
}
