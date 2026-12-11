//! Byte-for-byte comparison with snarkjs: for each challenge in the oracle directories, the
//! response written here must equal the one `snarkjs powersoftau challenge contribute` wrote with
//! the same operating-system bytes and the same text (tools/gen_oracle.sh).

use std::path::{Path, PathBuf};

use blake2::{Blake2b512, Digest};
use ptau_native::contribute::{contribute, Error, Outcome};
use ptau_native::rng::Rng;

/// `contribute`, or the same on the GPU.
type Contribute = fn(&Path, &Path, &mut Rng, usize) -> Result<Outcome, Error>;

/// A contribution on the GPU, which is opened for it and closed after it.
#[cfg(feature = "gpu")]
fn contribute_on_gpu(challenge: &Path, response: &Path, rng: &mut Rng, threads: usize) -> Result<Outcome, Error> {
    let mut device = ptau_native::contribute::open_gpu()?;
    let outcome = ptau_native::contribute::contribute_on_gpu(challenge, response, rng, threads, &mut device);
    device.close().unwrap();
    outcome
}

/// The generator of tools/gen_oracle.sh: fixed bytes, and the name of the pair as the text.
fn oracle_rng(stem: &str) -> Box<Rng> {
    let os_random: [u8; 64] = std::array::from_fn(|i| i as u8);
    Rng::from_entropy(&os_random, stem)
}

fn challenges(dir: &Path) -> Vec<PathBuf> {
    let mut list: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|x| x == "challenge"))
        .collect();
    list.sort();
    list
}

/// Compares every pair of `dir`, writing our responses in a directory of this test's own.
/// `on_device` says where the points must have been multiplied: the file cannot tell.
fn check_directory(test: &str, dir: &Path, thread_counts: &[usize], contribute: Contribute, on_device: bool) -> usize {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("oracle-{test}"));
    let _ = std::fs::remove_dir_all(&scratch); // what a failed run left
    std::fs::create_dir_all(&scratch).unwrap();
    let list = challenges(dir);
    for challenge in &list {
        let stem = challenge.file_stem().unwrap().to_str().unwrap();
        let expected = std::fs::read(challenge.with_extension("response")).expect("the response of snarkjs");
        for &threads in thread_counts {
            let response = scratch.join(format!("{stem}.{threads}.response"));
            let outcome = contribute(challenge, &response, &mut oracle_rng(stem), threads).unwrap();
            let ours = std::fs::read(&response).unwrap();
            assert!(ours == expected, "{stem} with {threads} threads differs from snarkjs");
            assert_eq!(outcome.challenge_hash[..], ours[..64]);
            assert_eq!(outcome.response_hash[..], Blake2b512::digest(&ours)[..]);
            assert_eq!(outcome.previous_response_hash[..], std::fs::read(challenge).unwrap()[..64]);
            assert_eq!(outcome.device_points, if on_device { 5 << outcome.power } else { 0 }, "{stem}");
            std::fs::remove_file(&response).unwrap();
        }
    }
    std::fs::remove_dir_all(&scratch).unwrap();
    list.len()
}

/// The pairs kept in the repository: powers 1, 2, 3, 5 and 8, each from a new ceremony and from a
/// ceremony with one earlier contribution. Zero threads means one.
#[test]
fn small_powers() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle");
    assert_eq!(check_directory("small", &dir, &[0, 1, 2, 3, 7, 32, 1000], contribute, false), 10);
}

/// The same pairs with the arithmetic on the GPU.
#[cfg(feature = "gpu")]
#[test]
fn small_powers_on_the_gpu() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle");
    assert_eq!(check_directory("small-gpu", &dir, &[1, 3, 32], contribute_on_gpu, true), 10);
}

/// Larger pairs are made on demand: `tools/gen_oracle.sh <snarkjs> <dir> 10 12 14 16`, then run
/// with `PTAU_ORACLE_DIR=<dir>`. Without the variable there is nothing to compare.
#[test]
fn powers_in_the_oracle_directory() {
    let Some(dir) = std::env::var_os("PTAU_ORACLE_DIR") else {
        eprintln!("PTAU_ORACLE_DIR is not set: no large oracle pairs compared");
        return;
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let compared = check_directory("large", Path::new(&dir), &[threads], contribute, false);
    assert!(compared > 0, "no challenge files in the oracle directory");
    eprintln!("{compared} pairs identical to snarkjs");
}

#[cfg(feature = "gpu")]
#[test]
fn powers_in_the_oracle_directory_on_the_gpu() {
    let Some(dir) = std::env::var_os("PTAU_ORACLE_DIR") else {
        eprintln!("PTAU_ORACLE_DIR is not set: no large oracle pairs compared");
        return;
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let compared = check_directory("large-gpu", Path::new(&dir), &[threads], contribute_on_gpu, true);
    assert!(compared > 0, "no challenge files in the oracle directory");
    eprintln!("{compared} pairs identical to snarkjs with the GPU");
}
