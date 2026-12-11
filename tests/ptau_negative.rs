//! Contributions to a `.ptau` file that must be refused: every kind of bad point in every
//! section, points that are valid but are not those the file recorded, and file names that
//! would destroy something. A refusal says why and leaves no file behind.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use ptau_native::contribute::{Error, PointProblem};
use ptau_native::contribute_ptau::{check_files, contribute_ptau, PtauOutcome};
use ptau_native::curve::{EncodingError, Group, PointError, G1, G2};
use ptau_native::format::{sections, GroupId};
use ptau_native::ptau::{self, Ptau, PtauError, FIRST_POINTS_BYTES};
use ptau_native::rng::Rng;
use serde_json::Value;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau").join(name)).unwrap()
}

fn parse(bytes: &[u8]) -> Ptau {
    ptau::read(&mut Cursor::new(bytes)).unwrap()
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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ptau-negative-{name}"));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `contribute_ptau`, or the same on the GPU.
type Contribute = fn(&Path, &Path, Option<&str>, &mut Rng, usize) -> Result<PtauOutcome, Error>;

/// A contribution on the GPU, which is opened for it and closed after it.
#[cfg(feature = "gpu")]
fn contribute_on_gpu(old: &Path, new: &Path, name: Option<&str>, rng: &mut Rng, threads: usize) -> Result<PtauOutcome, Error> {
    let mut device = ptau_native::contribute::open_gpu()?;
    let outcome = ptau_native::contribute_ptau::contribute_ptau_on_gpu(old, new, name, rng, threads, &mut device);
    device.close().unwrap();
    outcome
}

/// Runs a contribution on these bytes and checks that a failure leaves only the old file in
/// the directory.
fn run_with(contribute: Contribute, dir: &Path, old: &[u8], threads: usize) -> Result<(), Error> {
    let old_path = dir.join("old.ptau");
    let new_path = dir.join("new.ptau");
    std::fs::write(&old_path, old).unwrap();
    let result = contribute(&old_path, &new_path, Some("name"), &mut rng(), threads);
    if result.is_err() {
        let left: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["old.ptau"], "a failed contribution left files behind");
    } else {
        std::fs::remove_file(&new_path).unwrap();
    }
    result.map(|_| ())
}

/// The result of the contribution on the CPU. With the `gpu` feature the same contribution is
/// also made on the GPU, which must accept or refuse it in the same words.
fn run(dir: &Path, old: &[u8], threads: usize) -> Result<(), Error> {
    let result = run_with(contribute_ptau, dir, old, threads);
    #[cfg(feature = "gpu")]
    {
        let on_gpu = run_with(contribute_on_gpu, dir, old, threads);
        assert_eq!(format!("{on_gpu:?}"), format!("{result:?}"), "the GPU and the CPU answer differently");
    }
    result
}

/// A point given in U, as the file would hold it.
fn in_lem<G: Group>(u: &[u8]) -> Vec<u8> {
    let mut lem = vec![0u8; G::POINT];
    G::to_lem(&G::from_u(u).unwrap(), &mut lem);
    lem
}

/// Where the only copy of `needle` starts in `bytes`.
fn find(bytes: &[u8], needle: &[u8]) -> usize {
    let found: Vec<usize> = bytes.windows(needle.len()).enumerate().filter(|(_, w)| *w == needle).map(|(i, _)| i).collect();
    assert_eq!(found.len(), 1);
    found[0]
}

#[test]
fn the_unmodified_files_are_accepted() {
    let dir = scratch("good");
    for name in ["p01_0000.ptau", "p03_0000.ptau", "p03_0002.ptau", "p03_beacon.ptau", "p03_prepared.ptau"] {
        run(&dir, &fixture(name), 4).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Every kind of bad point, at the first, a middle and the last position of every section, with
/// one thread and with several: the error names the section, the index and the reason.
#[test]
fn bad_points_are_refused_and_located() {
    let dir = scratch("points");
    let v = vectors();
    let good = fixture("p03_0002.ptau");
    let ptau = parse(&good);
    let mut p_le = hex::decode(v["q"].as_str().unwrap()).unwrap();
    p_le.reverse();

    let names = ["tauG1", "tauG2", "alphaTauG1", "betaTauG1", "betaG2"];
    for ((section, expected_name), &offset) in sections(ptau.power).into_iter().zip(names).zip(&ptau.offsets) {
        let size = section.uncompressed_point();
        let offset = offset as usize;
        let key = if section.group == GroupId::G1 { "g1_outside" } else { "g2_outside" };
        let outside = hex::decode(v[key]["on_curve_outside_subgroup"][0].as_str().unwrap()).unwrap();
        let off_curve = hex::decode(v[key]["off_curve_scaled_generator"].as_str().unwrap()).unwrap();
        let lem = |u: &[u8]| match section.group {
            GroupId::G1 => in_lem::<G1>(u),
            GroupId::G2 => in_lem::<G2>(u),
        };
        let mut not_canonical = good[offset..offset + size].to_vec();
        not_canonical[size - 48..].copy_from_slice(&p_le); // the last Fp number of y becomes p
        let cases = [
            (vec![0u8; size], PointProblem::Invalid(PointError::Infinity)),
            (lem(&off_curve), PointProblem::Invalid(PointError::NotOnCurve)),
            (lem(&outside), PointProblem::Invalid(PointError::NotInSubgroup)),
            (not_canonical, PointProblem::Encoding(EncodingError::NotCanonical)),
        ];
        let mut positions = vec![0, section.points / 2, section.points - 1];
        positions.dedup();
        for index in positions {
            for (bytes, problem) in &cases {
                let at = offset + index as usize * size;
                let mut old = good.clone();
                old[at..at + size].copy_from_slice(bytes);
                for threads in [1, 3, 32] {
                    match run(&dir, &old, threads) {
                        Err(Error::Point { section: name, index: found, problem: why }) => {
                            assert_eq!((name, found, why), (expected_name, index, *problem), "{threads} threads");
                        }
                        other => panic!("{} point {index} {problem:?}: {other:?}", section.name),
                    }
                }
            }
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With two bad points the one reported is the first in file order, whatever the thread count.
#[test]
fn the_first_bad_point_is_the_one_reported() {
    let dir = scratch("first");
    let mut old = fixture("p03_0002.ptau");
    let start = parse(&old).offsets[0] as usize;
    for index in [4usize, 13] {
        old[start + index * 96..start + (index + 1) * 96].fill(0);
    }
    for threads in [1, 2, 5, 32] {
        match run(&dir, &old, threads) {
            Err(Error::Point { section: "tauG1", index: 4, problem: PointProblem::Invalid(PointError::Infinity) }) => {}
            other => panic!("{threads} threads: {other:?}"),
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Points that are all valid, but not the points that the last contribution recorded: the file
/// does not hash to the challenge hash it gives, and nothing is written.
#[test]
fn points_that_are_not_those_recorded_are_refused() {
    let dir = scratch("mismatch");
    let good = fixture("p03_0002.ptau");
    let offsets = parse(&good).offsets.map(|offset| offset as usize);
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

    let mut swapped = good.clone();
    let (a, b) = (offsets[0] + 2 * 96, offsets[0] + 3 * 96);
    swapped[a..a + 96].copy_from_slice(&good[b..b + 96]);
    swapped[b..b + 96].copy_from_slice(&good[a..a + 96]);
    cases.push(("two points of tauG1 change places", swapped));

    let mut moved = good.clone();
    moved[offsets[2] + 5 * 96..offsets[2] + 6 * 96].copy_from_slice(&good[offsets[0] + 5 * 96..offsets[0] + 6 * 96]);
    cases.push(("a point of tauG1 in alphaTauG1", moved));

    let mut last = good.clone();
    let at = offsets[4];
    last[at..at + 192].copy_from_slice(&good[offsets[1] + 192..offsets[1] + 2 * 192]);
    cases.push(("tauG2[1] as betaG2", last));

    // the points of a file of one contribution less, under the records of this one
    let earlier = fixture("p03_0001.ptau");
    let earlier_offsets = parse(&earlier).offsets;
    let mut stale = good.clone();
    let points = offsets[4] + 192 - offsets[0];
    stale[offsets[0]..offsets[0] + points].copy_from_slice(&earlier[earlier_offsets[0] as usize..][..points]);
    cases.push(("the points of the contribution before", stale));

    // a new ceremony whose points are not the generators
    let new = fixture("p03_0000.ptau");
    let new_offsets = parse(&new).offsets;
    let mut not_new = new.clone();
    let at = new_offsets[0] as usize + 3 * 96;
    not_new[at..at + 96].copy_from_slice(&good[offsets[0] + 3 * 96..offsets[0] + 4 * 96]);
    cases.push(("a new ceremony with another point", not_new));

    for (what, old) in &cases {
        for threads in [1, 4] {
            assert!(matches!(run(&dir, old, threads), Err(Error::ChallengeMismatch)), "{what}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same when the points are those of the file and its last record is not: the challenge
/// hash, the state of the response hash or the public key.
#[test]
fn a_changed_last_record_is_refused() {
    let dir = scratch("record");
    let good = fixture("p03_0002.ptau");
    let next_challenge = find(&good, &parse(&good).last_challenge.unwrap());
    let partial_hash = next_challenge - 216;
    let public_key = partial_hash - 1152;
    // the hash state: a byte waiting in its buffer, its chaining value, its count of bytes
    for at in [next_challenge, next_challenge + 63, partial_hash, partial_hash + 128, partial_hash + 192, public_key, partial_hash - 1] {
        let mut old = good.clone();
        old[at] ^= 1;
        assert!(matches!(run(&dir, &old, 2), Err(Error::ChallengeMismatch)), "byte {}", at - public_key);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same for the five points that the last record keeps of its own file, which the hash
/// does not cover and which whoever verifies the new file takes as the contribution before it.
#[test]
fn a_last_record_that_keeps_other_points_is_refused() {
    let dir = scratch("first-points");
    let good = fixture("p03_0002.ptau");
    let offsets = parse(&good).offsets.map(|offset| offset as usize);
    let record = find(&good, &parse(&good).last_challenge.unwrap()) - 216 - 1152 - FIRST_POINTS_BYTES;
    // where each is in the record, and another valid point of its section
    let kept = [(0, 96, offsets[0] + 2 * 96), (96, 192, offsets[1] + 2 * 192), (288, 96, offsets[2] + 96), (384, 96, offsets[3] + 96), (480, 192, offsets[1])];
    for (at, size, other) in kept {
        for byte in [0, size / 2, size - 1] {
            let mut old = good.clone();
            old[record + at + byte] ^= 1;
            assert!(matches!(run(&dir, &old, 2), Err(Error::ChallengeMismatch)), "byte {byte} of the point at {at}");
        }
        let mut old = good.clone();
        old.copy_within(other..other + size, record + at);
        assert!(matches!(run(&dir, &old, 3), Err(Error::ChallengeMismatch)), "another point at {at}");
    }
    // the record of the file before, whose other fields say the same about nothing here
    assert_eq!(good[record..record + 96], good[offsets[0] + 96..offsets[0] + 2 * 96]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A public key of the last record that does not decode is refused as such.
#[test]
fn a_last_public_key_that_is_not_canonical_is_refused() {
    let dir = scratch("key");
    let good = fixture("p03_0002.ptau");
    let key = find(&good, &parse(&good).last_challenge.unwrap()) - 216 - 1152;
    for at in [0, 5 * 96, 6 * 96 + 2 * 192] {
        let mut old = good.clone();
        old[key + at..key + at + 48].fill(0xff);
        assert!(matches!(run(&dir, &old, 2), Err(Error::Ptau(PtauError::Records("a public key is not valid")))), "coordinate at {at}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `check_files` refuses what a contribution refuses before it reads a point, and creates
/// nothing.
#[test]
fn what_needs_no_secret_is_refused_by_the_check_of_the_files() {
    let dir = scratch("check");
    let (old_path, new_path) = (dir.join("old.ptau"), dir.join("new.ptau"));
    let good = fixture("p03_0002.ptau");
    std::fs::write(&old_path, &good).unwrap();
    let checked = check_files(&old_path, &new_path, Some("name")).unwrap();
    assert_eq!((checked.prepared, checked.records_bytes), (false, parse(&good).records.len()));
    assert!(check_files(&old_path, Path::new("new.ptau"), None).is_ok(), "a new file in the current directory");

    assert!(matches!(check_files(&old_path, &new_path, Some("")), Err(Error::Name)));
    assert!(matches!(check_files(&old_path, &old_path, None), Err(Error::SameFile)));
    assert!(matches!(check_files(&dir.join("absent.ptau"), &new_path, None), Err(Error::Io(e)) if e.to_string().contains("absent.ptau")));
    assert!(matches!(check_files(&old_path, &dir.join("absent/new.ptau"), None), Err(Error::Io(e)) if e.to_string().contains("absent")));
    assert!(matches!(check_files(&old_path, &old_path.join("new.ptau"), None), Err(Error::Io(e)) if e.to_string().contains("old.ptau")));
    // names that the finished file could not be given
    let is_refused = |new: &Path, why: &str| assert!(matches!(check_files(&old_path, new, None), Err(Error::Io(e)) if e.to_string().contains(why)), "{}", new.display());
    for name in ["", "/", "..", "new/", "new/."] {
        is_refused(Path::new(name), "not the name of a file");
        is_refused(&dir.join(name), "not the name of a file");
    }
    let taken = dir.join("taken");
    std::fs::create_dir(&taken).unwrap();
    is_refused(&taken, "is a directory");
    // a directory that takes no new file; root may write anywhere, so the refusal is not asked of it
    std::fs::set_permissions(&taken, std::os::unix::fs::PermissionsExt::from_mode(0o555)).unwrap();
    if std::fs::File::create(taken.join("probe")).is_err() {
        is_refused(&taken.join("new.ptau"), "no permission");
    }
    std::fs::set_permissions(&taken, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(&taken).unwrap();
    let partial_path = dir.join("new.ptau.partial");
    std::os::unix::fs::symlink(dir.join("nowhere"), &partial_path).unwrap();
    assert!(matches!(check_files(&old_path, &new_path, None), Err(Error::PartialExists(path)) if path == partial_path));
    std::fs::remove_file(&partial_path).unwrap();

    let bad = dir.join("bad.ptau");
    std::fs::write(&bad, &good[..good.len() - 1]).unwrap();
    assert!(matches!(check_files(&bad, &new_path, None), Err(Error::Ptau(PtauError::Truncated))));
    let mut bad_key = good.clone();
    let key = find(&good, &parse(&good).last_challenge.unwrap()) - 216 - 1152;
    bad_key[key..key + 48].fill(0xff);
    std::fs::write(&bad, &bad_key).unwrap();
    assert!(matches!(check_files(&bad, &new_path, None), Err(Error::Ptau(PtauError::Records(_)))));
    // a file whose points are bad passes: the check reads none
    let mut bad_point = good.clone();
    let at = parse(&good).offsets[0] as usize;
    bad_point[at..at + 96].fill(0);
    std::fs::write(&bad, &bad_point).unwrap();
    assert!(check_files(&bad, &new_path, None).is_ok());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What the reader refuses is refused here too, before anything is written.
#[test]
fn a_file_that_cannot_take_a_contribution_is_refused() {
    let dir = scratch("file");
    let good = fixture("p03_0002.ptau");
    assert!(matches!(run(&dir, &fixture("p03_reduced.ptau"), 2), Err(Error::Ptau(PtauError::Reduced { power: 2, ceremony_power: 3 }))));
    assert!(matches!(run(&dir, &good[..good.len() - 1], 2), Err(Error::Ptau(PtauError::Truncated))));
    assert!(matches!(run(&dir, &good[..parse(&good).offsets[2] as usize + 7], 2), Err(Error::Ptau(PtauError::Truncated))));
    assert!(matches!(run(&dir, &fixture("p03_0002.challenge"), 2), Err(Error::Ptau(PtauError::NotPtau))));
    assert!(matches!(run(&dir, &[], 2), Err(Error::Ptau(PtauError::NotPtau))));

    let result = contribute_ptau(&dir.join("absent.ptau"), &dir.join("new.ptau"), None, &mut rng(), 1);
    assert!(matches!(result, Err(Error::Io(_))));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A name that snarkjs would not write as it is stops the contribution before any file is opened.
#[test]
fn a_bad_name_is_refused() {
    let dir = scratch("name");
    let old_path = dir.join("old.ptau");
    let new_path = dir.join("new.ptau");
    std::fs::write(&old_path, fixture("p03_0002.ptau")).unwrap();
    let longest = "n".repeat(64);
    for name in ["", &"n".repeat(65), &"\u{1f600}".repeat(33), "\u{feff}name"] {
        assert!(matches!(contribute_ptau(&old_path, &new_path, Some(name), &mut rng(), 2), Err(Error::Name)), "{name:?}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }
    for name in [&longest[..], &"\u{1f600}".repeat(32), "name \u{e9}\u{4e2d}"] {
        contribute_ptau(&old_path, &new_path, Some(name), &mut rng(), 2).unwrap_or_else(|e| panic!("{name:?}: {e}"));
        // the name comes back out of the new file
        let new = std::fs::read(&new_path).unwrap();
        let records = parse(&new).records;
        assert!(records.windows(name.len()).any(|w| w == name.as_bytes()), "{name:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A refused file does not disturb a new file that was already there.
#[test]
fn a_failure_keeps_an_existing_new_file() {
    let dir = scratch("existing");
    let old_path = dir.join("old.ptau");
    let new_path = dir.join("new.ptau");
    let mut old = fixture("p03_0002.ptau");
    let at = parse(&old).offsets[3] as usize;
    old[at..at + 96].fill(0);
    std::fs::write(&old_path, &old).unwrap();
    std::fs::write(&new_path, b"earlier file").unwrap();
    assert!(contribute_ptau(&old_path, &new_path, None, &mut rng(), 2).is_err());
    assert_eq!(std::fs::read(&new_path).unwrap(), b"earlier file");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The new file may not be the old file itself, under the same name or another one.
#[test]
fn the_old_file_is_never_overwritten() {
    let dir = scratch("same");
    let old_path = dir.join("old.ptau");
    let good = fixture("p03_0002.ptau");
    std::fs::write(&old_path, &good).unwrap();
    assert!(matches!(contribute_ptau(&old_path, &old_path, None, &mut rng(), 2), Err(Error::SameFile)));
    let link = dir.join("link.ptau");
    std::os::unix::fs::symlink(&old_path, &link).unwrap();
    assert!(matches!(contribute_ptau(&old_path, &link, None, &mut rng(), 2), Err(Error::SameFile)));
    let hard_link = dir.join("hard.ptau");
    std::fs::hard_link(&old_path, &hard_link).unwrap();
    assert!(matches!(contribute_ptau(&old_path, &hard_link, None, &mut rng(), 2), Err(Error::SameFile)));
    assert_eq!(std::fs::read(&old_path).unwrap(), good);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file under the temporary name of the new file is not touched, whatever it is: the output
/// of a run in progress, a link, or the old file itself.
#[test]
fn an_existing_partial_file_is_not_touched() {
    let dir = scratch("partial");
    let good = fixture("p03_0002.ptau");
    let new_path = dir.join("new.ptau");
    let partial_path = dir.join("new.ptau.partial");

    // the old file is named like the temporary file
    std::fs::write(&partial_path, &good).unwrap();
    match contribute_ptau(&partial_path, &new_path, None, &mut rng(), 2) {
        Err(Error::PartialExists(path)) => assert_eq!(path, partial_path),
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read(&partial_path).unwrap(), good);

    // a link under the temporary name is not followed
    let old_path = dir.join("old.ptau");
    let target = dir.join("target");
    std::fs::rename(&partial_path, &old_path).unwrap();
    std::fs::write(&target, b"precious").unwrap();
    std::os::unix::fs::symlink(&target, &partial_path).unwrap();
    assert!(matches!(contribute_ptau(&old_path, &new_path, None, &mut rng(), 2), Err(Error::PartialExists(_))));
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    assert!(!new_path.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// When the complete file cannot take its name, the work is kept under the temporary one.
#[test]
fn a_failed_rename_keeps_the_complete_file() {
    let dir = scratch("rename");
    let old_path = dir.join("old.ptau");
    let new_path = dir.join("new.ptau");
    std::fs::write(&old_path, fixture("p03_0002.ptau")).unwrap();
    std::fs::create_dir(&new_path).unwrap(); // a directory cannot be replaced by a file
    let partial = match contribute_ptau(&old_path, &new_path, None, &mut rng(), 2) {
        Err(Error::Rename { partial, .. }) => partial,
        other => panic!("{other:?}"),
    };
    // the same contribution written normally gives the same bytes
    let other = dir.join("other.ptau");
    contribute_ptau(&old_path, &other, None, &mut rng(), 2).unwrap();
    assert_eq!(std::fs::read(&partial).unwrap(), std::fs::read(&other).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
}
