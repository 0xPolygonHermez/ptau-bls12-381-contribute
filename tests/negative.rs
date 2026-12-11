//! Contributions that must be refused: a challenge of the wrong size, every kind of bad point in
//! every section, and file names that would destroy something. A refusal says why and leaves no
//! file behind.

use std::path::{Path, PathBuf};

use ptau_native::contribute::{contribute, Error, Outcome, PointProblem};
use ptau_native::curve::{EncodingError, PointError};
use ptau_native::format::{sections, GroupId};
use ptau_native::rng::Rng;
use serde_json::Value;

const POWER: u32 = 5;

fn good_challenge() -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle/p05_chained.challenge")).unwrap()
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/snarkjs.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn rng() -> Rng {
    Rng::from_seed_words(&[9, 8, 7, 6, 5, 4, 3, 2])
}

/// An empty directory of its own for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("negative-{name}"));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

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

/// Runs a contribution on these challenge bytes and checks that a failure leaves only the
/// challenge in the directory.
fn run_with(contribute: Contribute, dir: &Path, challenge: &[u8], threads: usize) -> Result<(), Error> {
    let challenge_path = dir.join("challenge");
    let response_path = dir.join("response");
    std::fs::write(&challenge_path, challenge).unwrap();
    let result = contribute(&challenge_path, &response_path, &mut rng(), threads);
    if result.is_err() {
        let left: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["challenge"], "a failed contribution left files behind");
    } else {
        std::fs::remove_file(&response_path).unwrap();
    }
    result.map(|_| ())
}

/// The result of the contribution on the CPU. With the `gpu` feature the same contribution is
/// also made on the GPU, which must accept or refuse it in the same words.
fn run(dir: &Path, challenge: &[u8], threads: usize) -> Result<(), Error> {
    let result = run_with(contribute, dir, challenge, threads);
    #[cfg(feature = "gpu")]
    {
        let on_gpu = run_with(contribute_on_gpu, dir, challenge, threads);
        assert_eq!(format!("{on_gpu:?}"), format!("{result:?}"), "the GPU and the CPU answer differently");
    }
    result
}

#[test]
fn the_unmodified_challenge_is_accepted() {
    let dir = scratch("good");
    run(&dir, &good_challenge(), 4).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn wrong_sizes_are_refused() {
    let dir = scratch("size");
    let good = good_challenge();
    let mut longer = good.clone();
    longer.push(0);
    let other_power = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle/p03_fresh.challenge")).unwrap();
    let mut between = other_power.clone();
    between.extend_from_slice(&good[..96]);
    for bad in [&good[..good.len() - 1], &longer[..], &good[..64], &[][..], &between[..]] {
        match run(&dir, bad, 2) {
            Err(Error::ChallengeSize(size)) => assert_eq!(size, bad.len() as u64),
            other => panic!("{} bytes: {other:?}", bad.len()),
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_missing_challenge_is_an_input_error() {
    let dir = scratch("missing");
    let result = contribute(&dir.join("absent"), &dir.join("response"), &mut rng(), 1);
    assert!(matches!(result, Err(Error::Io(_))));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Every kind of bad point, at the first, a middle and the last position of every section, with
/// one thread and with several: the error names the section, the index and the reason.
#[test]
fn bad_points_are_refused_and_located() {
    let dir = scratch("points");
    let v = vectors();
    let good = good_challenge();
    let p_be = hex::decode(v["q"].as_str().unwrap()).unwrap();

    let names = ["tauG1", "tauG2", "alphaTauG1", "betaTauG1", "betaG2"];
    let mut offset = 64;
    for (section, expected_name) in sections(POWER).into_iter().zip(names) {
        let size = section.uncompressed_point();
        let key = if section.group == GroupId::G1 { "g1_outside" } else { "g2_outside" };
        let outside = hex::decode(v[key]["on_curve_outside_subgroup"][0].as_str().unwrap()).unwrap();
        let off_curve = hex::decode(v[key]["off_curve_scaled_generator"].as_str().unwrap()).unwrap();
        let mut not_canonical = good[offset..offset + size].to_vec();
        not_canonical[size - 48..].copy_from_slice(&p_be); // the last Fp number of y becomes p
        let cases = [
            (vec![0u8; size], PointProblem::Invalid(PointError::Infinity)),
            (off_curve, PointProblem::Invalid(PointError::NotOnCurve)),
            (outside, PointProblem::Invalid(PointError::NotInSubgroup)),
            (not_canonical, PointProblem::Encoding(EncodingError::NotCanonical)),
        ];
        let mut positions = vec![0, section.points / 2, section.points - 1];
        positions.dedup();
        for index in positions {
            for (bytes, problem) in &cases {
                let at = offset + index as usize * size;
                let mut challenge = good.clone();
                challenge[at..at + size].copy_from_slice(bytes);
                for threads in [1, 3, 32] {
                    match run(&dir, &challenge, threads) {
                        Err(Error::Point { section: name, index: found, problem: why }) => {
                            assert_eq!((name, found, why), (expected_name, index, *problem), "{threads} threads");
                        }
                        other => panic!("{} point {index} {problem:?}: {other:?}", section.name),
                    }
                }
            }
        }
        offset += section.points as usize * size;
    }
    assert_eq!(offset, good.len());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With two bad points the one reported is the first in file order, whatever the thread count.
#[test]
fn the_first_bad_point_is_the_one_reported() {
    let dir = scratch("first");
    let mut challenge = good_challenge();
    for index in [7usize, 50] {
        let at = 64 + index * 96;
        challenge[at..at + 96].fill(0);
    }
    for threads in [1, 2, 5, 32] {
        match run(&dir, &challenge, threads) {
            Err(Error::Point { section: "tauG1", index: 7, problem: PointProblem::Invalid(PointError::Infinity) }) => {}
            other => panic!("{threads} threads: {other:?}"),
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A refused challenge does not disturb a response that was already there.
#[test]
fn a_failure_keeps_an_existing_response() {
    let dir = scratch("existing");
    let challenge_path = dir.join("challenge");
    let response_path = dir.join("response");
    let mut challenge = good_challenge();
    challenge[64..160].fill(0);
    std::fs::write(&challenge_path, &challenge).unwrap();
    std::fs::write(&response_path, b"earlier response").unwrap();
    assert!(contribute(&challenge_path, &response_path, &mut rng(), 2).is_err());
    assert_eq!(std::fs::read(&response_path).unwrap(), b"earlier response");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The response may not be the challenge itself, under the same name or another one.
#[test]
fn the_challenge_is_never_overwritten() {
    let dir = scratch("same");
    let challenge_path = dir.join("challenge");
    let good = good_challenge();
    std::fs::write(&challenge_path, &good).unwrap();
    assert!(matches!(contribute(&challenge_path, &challenge_path, &mut rng(), 2), Err(Error::SameFile)));
    let link = dir.join("link");
    std::os::unix::fs::symlink(&challenge_path, &link).unwrap();
    assert!(matches!(contribute(&challenge_path, &link, &mut rng(), 2), Err(Error::SameFile)));
    assert_eq!(std::fs::read(&challenge_path).unwrap(), good);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file under the temporary name of the response is not touched, whatever it is: the output
/// of a run in progress, a link, or the challenge itself.
#[test]
fn an_existing_partial_file_is_not_touched() {
    let dir = scratch("partial");
    let good = good_challenge();
    let response_path = dir.join("response");
    let partial_path = dir.join("response.partial");

    // the challenge is named like the temporary file
    std::fs::write(&partial_path, &good).unwrap();
    match contribute(&partial_path, &response_path, &mut rng(), 2) {
        Err(Error::PartialExists(path)) => assert_eq!(path, partial_path),
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read(&partial_path).unwrap(), good);

    // a link under the temporary name is not followed
    let challenge_path = dir.join("challenge");
    let target = dir.join("target");
    std::fs::rename(&partial_path, &challenge_path).unwrap();
    std::fs::write(&target, b"precious").unwrap();
    std::os::unix::fs::symlink(&target, &partial_path).unwrap();
    assert!(matches!(contribute(&challenge_path, &response_path, &mut rng(), 2), Err(Error::PartialExists(_))));
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    assert!(!response_path.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// When the complete response cannot take its name, the work is kept under the temporary one.
#[test]
fn a_failed_rename_keeps_the_complete_response() {
    let dir = scratch("rename");
    let challenge_path = dir.join("challenge");
    let response_path = dir.join("response");
    std::fs::write(&challenge_path, good_challenge()).unwrap();
    std::fs::create_dir(&response_path).unwrap(); // a directory cannot be replaced by a file
    let partial = match contribute(&challenge_path, &response_path, &mut rng(), 2) {
        Err(Error::Rename { partial, .. }) => partial,
        other => panic!("{other:?}"),
    };
    // the same contribution written normally gives the same bytes
    let other = dir.join("other");
    contribute(&challenge_path, &other, &mut rng(), 2).unwrap();
    assert_eq!(std::fs::read(&partial).unwrap(), std::fs::read(&other).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
}
