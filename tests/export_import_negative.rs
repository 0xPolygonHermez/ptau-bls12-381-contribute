//! Exports and imports that must be refused: responses that snarkjs reads and whose points are
//! no points of the group, responses that do not belong to the file, `.ptau` files whose points
//! are not those they recorded, and file names that would destroy something. A refusal says why
//! and leaves no file behind.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use blake2::{Blake2b512, Digest};
use ptau_native::contribute::{Error, PointProblem};
use ptau_native::contribute_ptau::PtauOutcome;
use ptau_native::curve::{EncodingError, Group, PointError, G1, G2};
use ptau_native::export_challenge::export_challenge;
use ptau_native::format::{sections, GroupId, Section};
use ptau_native::import_response::import_response;
use ptau_native::ptau::{self, Ptau, PtauError, FIRST_POINTS_BYTES};
use serde_json::Value;

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(repo("ptau").join(name)).unwrap()
}

/// The response of the repository that answers `p03_0001.ptau`.
fn response() -> Vec<u8> {
    std::fs::read(repo("oracle/p03_chained.response")).unwrap()
}

fn parse(bytes: &[u8]) -> Ptau {
    ptau::read(&mut Cursor::new(bytes)).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo("vectors/snarkjs.json")).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// An empty directory of its own for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("export-import-negative-{name}"));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Where the only copy of `needle` starts in `bytes`.
fn find(bytes: &[u8], needle: &[u8]) -> usize {
    let found: Vec<usize> = bytes.windows(needle.len()).enumerate().filter(|(_, w)| *w == needle).map(|(i, _)| i).collect();
    assert_eq!(found.len(), 1);
    found[0]
}

/// Where each section of a response to a file of power 3 starts, with the section, and where
/// the public key starts.
fn layout() -> (Vec<(usize, Section)>, usize) {
    let mut at = 64;
    let mut layout = Vec::new();
    for section in sections(3) {
        layout.push((at, section));
        at += section.points as usize * section.compressed_point();
    }
    (layout, at)
}

/// The C encoding of a point given in U.
fn in_c<G: Group>(u: &[u8]) -> Vec<u8> {
    let mut c = vec![0u8; G::COORD];
    G::to_c(&G::from_u(u).unwrap(), &mut c);
    c
}

/// Imports into `p03_0001.ptau`, or another file, a response of these bytes, and checks that a
/// failure leaves only the response in the directory. With the `gpu` feature the same import
/// is also made on the GPU, which must accept or refuse it in the same words.
struct Importer {
    dir: PathBuf,
    #[cfg(feature = "gpu")]
    device: ptau_native::gpu::Device,
}

impl Importer {
    fn new(name: &str) -> Self {
        Importer {
            dir: scratch(name),
            #[cfg(feature = "gpu")]
            device: ptau_native::contribute::open_gpu().unwrap(),
        }
    }

    fn import_into(&mut self, old: &Path, response: &[u8], threads: usize) -> Result<PtauOutcome, Error> {
        let (response_path, new_path) = (self.dir.join("response"), self.dir.join("new.ptau"));
        std::fs::write(&response_path, response).unwrap();
        let after = |result: &Result<PtauOutcome, Error>| match result {
            Ok(_) => std::fs::read(&new_path).unwrap(),
            Err(_) => {
                let left: Vec<_> = std::fs::read_dir(&self.dir).unwrap().map(|e| e.unwrap().file_name()).collect();
                assert_eq!(left, ["response"], "a failed import left files behind");
                Vec::new()
            }
        };
        let result = import_response(old, &response_path, &new_path, Some("name"), threads);
        let _written = after(&result);
        let _ = std::fs::remove_file(&new_path);
        #[cfg(feature = "gpu")]
        {
            let on_gpu = ptau_native::import_response::import_response_on_gpu(old, &response_path, &new_path, Some("name"), threads, &mut self.device);
            let said = |result: &Result<PtauOutcome, Error>| format!("{:?}", result.as_ref().map(|outcome| (outcome.response_hash, outcome.next_challenge_hash)));
            assert_eq!(said(&on_gpu), said(&result), "the GPU and the CPU answer differently");
            assert!(after(&on_gpu) == _written, "the GPU and the CPU write different files");
            let _ = std::fs::remove_file(&new_path);
        }
        result
    }

    fn import(&mut self, response: &[u8], threads: usize) -> Result<PtauOutcome, Error> {
        self.import_into(&repo("ptau/p03_0001.ptau"), response, threads)
    }

    fn done(self) {
        #[cfg(feature = "gpu")]
        self.device.close().unwrap();
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn the_unmodified_responses_are_imported() {
    let mut importer = Importer::new("good");
    importer.import(&response(), 4).unwrap();
    let fresh = std::fs::read(repo("oracle/p03_fresh.response")).unwrap();
    importer.import_into(&repo("ptau/p03_0000.ptau"), &fresh, 4).unwrap();
    importer.done();
}

/// Every kind of bad point, at the first, a middle and the last position of every section, with
/// one thread and with several: the error names the section, the index and the reason. snarkjs
/// reads every one of these responses.
#[test]
fn bad_points_of_a_response_are_refused_and_located() {
    let mut importer = Importer::new("points");
    let v = vectors();
    let good = response();
    let p_be = bytes(&v["q"]);
    let names = ["tauG1", "tauG2", "alphaTauG1", "betaTauG1", "betaG2"];
    for ((start, section), expected_name) in layout().0.into_iter().zip(names) {
        let size = section.compressed_point();
        let key = if section.group == GroupId::G1 { "g1_outside" } else { "g2_outside" };
        let outside = bytes(&v[key]["on_curve_outside_subgroup"][0]);
        let outside = match section.group {
            GroupId::G1 => in_c::<G1>(&outside),
            GroupId::G2 => in_c::<G2>(&outside),
        };
        let without_point = v[key]["small_x"].as_array().unwrap().iter().find(|entry| entry.get("points").is_none()).unwrap();
        let mut negative_without_point = bytes(&without_point["x"]);
        negative_without_point[0] |= 0x80;
        let mut infinity = vec![0u8; size];
        infinity[0] = 0x40;
        // x = p, with the sign bit: snarkjs takes it for x = 0
        let mut not_canonical = vec![0u8; size];
        not_canonical[size - 48..].copy_from_slice(&p_be);
        not_canonical[0] |= 0x80;
        let cases = [
            (Some(infinity), PointProblem::Invalid(PointError::Infinity)),
            (None, PointProblem::Invalid(PointError::Infinity)), // the point that is there, with the second bit
            (Some(outside), PointProblem::Invalid(PointError::NotInSubgroup)),
            (Some(not_canonical), PointProblem::Encoding(EncodingError::NotCanonical)),
            (Some(bytes(&without_point["x"])), PointProblem::Encoding(EncodingError::NoSuchPoint)),
            (Some(negative_without_point), PointProblem::Encoding(EncodingError::NoSuchPoint)),
        ];
        let mut positions = vec![0, section.points / 2, section.points - 1];
        positions.dedup();
        for index in positions {
            for (bad, problem) in &cases {
                let at = start + index as usize * size;
                let mut response = good.clone();
                match bad {
                    Some(bad) => response[at..at + size].copy_from_slice(bad),
                    None => response[at] |= 0x40,
                }
                for threads in [1, 3, 32] {
                    match importer.import(&response, threads) {
                        Err(Error::Point { section: name, index: found, problem: why }) => {
                            assert_eq!((name, found, why), (expected_name, index, *problem), "{threads} threads");
                        }
                        other => panic!("{} point {index} {problem:?}: {other:?}", section.name),
                    }
                }
            }
        }
    }
    importer.done();
}

/// With two bad points the one reported is the first in file order, whatever the thread count
/// and whichever kind each is.
#[test]
fn the_first_bad_point_of_a_response_is_the_one_reported() {
    let mut importer = Importer::new("first");
    let (start, _) = layout().0[0];
    let mut without_point = vec![0u8; 48];
    without_point[47] = 1; // no point of G1 has x = 1
    let mut infinity = vec![0u8; 48];
    infinity[0] = 0x40;
    let order_3 = vec![0u8; 48]; // x = 0
    let kinds = [
        (without_point, PointProblem::Encoding(EncodingError::NoSuchPoint)),
        (infinity, PointProblem::Invalid(PointError::Infinity)),
        (order_3, PointProblem::Invalid(PointError::NotInSubgroup)),
    ];
    for (first, problem) in &kinds {
        for (second, _) in &kinds {
            let mut response = response();
            response[start + 4 * 48..][..48].copy_from_slice(first);
            response[start + 11 * 48..][..48].copy_from_slice(second);
            for threads in [1, 2, 5, 15, 32] {
                match importer.import(&response, threads) {
                    Err(Error::Point { section: "tauG1", index: 4, problem: why }) => assert_eq!(why, *problem),
                    other => panic!("{threads} threads: {other:?}"),
                }
            }
        }
    }
    importer.done();
}

/// The nine points of the public key of a response are validated like the others.
#[test]
fn a_bad_public_key_of_a_response_is_refused() {
    let mut importer = Importer::new("key");
    let v = vectors();
    let good = response();
    let key = layout().1;
    assert_eq!(key + 1152, good.len());
    let mut p_be = bytes(&v["q"]);
    p_be.resize(96, 0); // the first coordinate is p
    for point in 0..9 {
        let (name, size, at) = if point < 6 { ("g1_outside", 96, key + point * 96) } else { ("g2_outside", 192, key + 6 * 96 + (point - 6) * 192) };
        let mut not_canonical = good[at..at + size].to_vec();
        not_canonical[..48].copy_from_slice(&p_be[..48]);
        let cases = [
            (vec![0u8; size], PointProblem::Invalid(PointError::Infinity)),
            (bytes(&v[name]["off_curve_scaled_generator"]), PointProblem::Invalid(PointError::NotOnCurve)),
            (bytes(&v[name]["on_curve_outside_subgroup"][1]), PointProblem::Invalid(PointError::NotInSubgroup)),
            (not_canonical, PointProblem::Encoding(EncodingError::NotCanonical)),
        ];
        for (bad, problem) in &cases {
            let mut response = good.clone();
            response[at..at + size].copy_from_slice(bad);
            match importer.import(&response, 3) {
                Err(Error::Point { section: "public key", index, problem: why }) => assert_eq!((index, why), (point as u64, *problem)),
                other => panic!("point {point} of the key, {problem:?}: {other:?}"),
            }
        }
    }
    importer.done();
}

/// A response that has not the size of a response to the file, or that starts with another hash
/// than the challenge hash of the file, is refused before any point is read.
#[test]
fn a_response_that_does_not_belong_to_the_file_is_refused() {
    let mut importer = Importer::new("other");
    let good = response();
    let expected = good.len() as u64;
    let longer = [&good[..], &[0u8]].concat();
    let smaller_power = std::fs::read(repo("oracle/p01_chained.response")).unwrap();
    for other in [&good[..good.len() - 1], &longer, &smaller_power, &[]] {
        match importer.import(other, 2) {
            Err(Error::ResponseSize { found, expected: said }) => assert_eq!((found, said), (other.len() as u64, expected)),
            other => panic!("{other:?}"),
        }
    }
    // the response to the file before, and this response into the file before
    let fresh = std::fs::read(repo("oracle/p03_fresh.response")).unwrap();
    assert!(matches!(importer.import(&fresh, 2), Err(Error::OtherChallenge)));
    assert!(matches!(importer.import_into(&repo("ptau/p03_0000.ptau"), &good, 2), Err(Error::OtherChallenge)));
    assert!(matches!(importer.import_into(&repo("ptau/p03_0002.ptau"), &good, 2), Err(Error::OtherChallenge)));
    for at in [0, 31, 63] {
        let mut response = good.clone();
        response[at] ^= 0x80;
        assert!(matches!(importer.import(&response, 2), Err(Error::OtherChallenge)), "byte {at}");
    }
    // a bad point does not come before this answer
    let mut response = fresh.clone();
    response[64..64 + 48].fill(0xff);
    assert!(matches!(importer.import(&response, 2), Err(Error::OtherChallenge)));
    importer.done();
}

/// What the import does not say: that the points of the response are a contribution to the
/// challenge. A response with a point of the group in the place of another is imported, into a
/// file that `snarkjs powersoftau verify` refuses; its hashes are those of the response.
#[test]
fn a_response_with_another_point_of_the_group_is_imported() {
    let mut importer = Importer::new("unverified");
    let (start, _) = layout().0[0];
    let mut response = response();
    response[start + 5 * 48] ^= 0x80; // the opposite of point 5 of tauG1
    let outcome = importer.import(&response, 2).unwrap();
    let hash: [u8; 64] = Blake2b512::digest(&response).into();
    assert_eq!(outcome.response_hash, hash);
    importer.done();
}

/// The old file is read for its header and its records, and what the reader refuses there is
/// refused here, before anything is written. A bad name too.
#[test]
fn an_old_file_or_a_name_that_cannot_take_the_import_is_refused() {
    let dir = scratch("old");
    let (old_path, response_path, new_path) = (dir.join("old.ptau"), dir.join("response"), dir.join("new.ptau"));
    let good = fixture("p03_0001.ptau");
    std::fs::write(&response_path, response()).unwrap();
    let mut bad_key = good.clone();
    let key = find(&good, &parse(&good).last_challenge.unwrap()) - 216 - 1152;
    bad_key[key..key + 48].fill(0xff);
    let cases: [(&[u8], PtauError); 5] = [
        (&fixture("p03_reduced.ptau"), PtauError::Reduced { power: 2, ceremony_power: 3 }),
        (&good[..good.len() - 1], PtauError::Truncated),
        (&fixture("p03_0001.challenge"), PtauError::NotPtau),
        (&[], PtauError::NotPtau),
        (&bad_key, PtauError::Records("a public key is not valid")),
    ];
    for (old, expected) in cases {
        std::fs::write(&old_path, old).unwrap();
        match import_response(&old_path, &response_path, &new_path, None, 2) {
            Err(Error::Ptau(e)) => assert_eq!(format!("{e:?}"), format!("{expected:?}")),
            other => panic!("{expected:?}: {other:?}"),
        }
        match export_challenge(&old_path, &new_path, 2) {
            Err(Error::Ptau(e)) => assert_eq!(format!("{e:?}"), format!("{expected:?}")),
            other => panic!("{expected:?}: {other:?}"),
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    }
    std::fs::write(&old_path, &good).unwrap();
    for name in ["", &"n".repeat(65), "\u{feff}name"] {
        assert!(matches!(import_response(&old_path, &response_path, &new_path, Some(name), 2), Err(Error::Name)), "{name:?}");
    }
    for absent in [&dir.join("absent.ptau"), &dir.join("absent")] {
        assert!(matches!(import_response(absent, &response_path, &new_path, None, 2), Err(Error::Io(e)) if e.to_string().contains("absent")));
        assert!(matches!(import_response(&old_path, absent, &new_path, None, 2), Err(Error::Io(e)) if e.to_string().contains("absent")));
        assert!(matches!(export_challenge(absent, &new_path, 2), Err(Error::Io(e)) if e.to_string().contains("absent")));
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    // the longest name comes back out of the new file
    let longest = "n".repeat(64);
    import_response(&old_path, &response_path, &new_path, Some(&longest), 2).unwrap();
    let records = parse(&std::fs::read(&new_path).unwrap()).records;
    assert!(records.windows(64).any(|w| w == longest.as_bytes()));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Neither command writes over one of its inputs, under the same name or another one, touches
/// a file under the temporary name of its output, or disturbs an output that was already there
/// when it fails.
#[test]
fn no_file_is_destroyed() {
    let dir = scratch("files");
    let (old_path, response_path, new_path) = (dir.join("old.ptau"), dir.join("response"), dir.join("new.ptau"));
    let (old, good) = (fixture("p03_0001.ptau"), response());
    std::fs::write(&old_path, &old).unwrap();
    std::fs::write(&response_path, &good).unwrap();
    let (link_to_old, link_to_response, hard_link) = (dir.join("link-old"), dir.join("link-response"), dir.join("hard"));
    std::os::unix::fs::symlink(&old_path, &link_to_old).unwrap();
    std::os::unix::fs::symlink(&response_path, &link_to_response).unwrap();
    std::fs::hard_link(&response_path, &hard_link).unwrap();
    for new in [&old_path, &link_to_old, &response_path, &link_to_response, &hard_link] {
        assert!(matches!(import_response(&old_path, &response_path, new, None, 2), Err(Error::SameFile)), "{}", new.display());
    }
    for challenge in [&old_path, &link_to_old] {
        assert!(matches!(export_challenge(&old_path, challenge, 2), Err(Error::SameFile)), "{}", challenge.display());
    }
    assert_eq!((std::fs::read(&old_path).unwrap(), std::fs::read(&response_path).unwrap()), (old.clone(), good.clone()));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 5);

    // a file under the temporary name is not touched, and a link there is not followed
    let (partial_path, target) = (dir.join("new.ptau.partial"), dir.join("target"));
    std::fs::write(&target, b"precious").unwrap();
    std::os::unix::fs::symlink(&target, &partial_path).unwrap();
    assert!(matches!(import_response(&old_path, &response_path, &new_path, None, 2), Err(Error::PartialExists(path)) if path == partial_path));
    assert!(matches!(export_challenge(&old_path, &new_path, 2), Err(Error::PartialExists(path)) if path == partial_path));
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    assert!(!new_path.exists());
    std::fs::remove_file(&partial_path).unwrap();

    // a refused response, and a refused file, do not disturb an output that was already there
    let mut bad = good.clone();
    bad[64] |= 0x40;
    std::fs::write(&response_path, &bad).unwrap();
    std::fs::write(&new_path, b"earlier file").unwrap();
    assert!(import_response(&old_path, &response_path, &new_path, None, 2).is_err());
    let mut bad = old.clone();
    let at = parse(&old).offsets[3] as usize;
    bad[at..at + 96].fill(0);
    std::fs::write(&old_path, &bad).unwrap();
    assert!(export_challenge(&old_path, &new_path, 2).is_err());
    assert_eq!(std::fs::read(&new_path).unwrap(), b"earlier file");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 7);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// When the complete file cannot take its name, the work is kept under the temporary one.
#[test]
fn a_failed_rename_keeps_the_complete_file() {
    let dir = scratch("rename");
    let (old_path, response_path, taken) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"), dir.join("taken"));
    std::fs::create_dir(&taken).unwrap(); // a directory cannot be replaced by a file
    let partial = match import_response(&old_path, &response_path, &taken, None, 2) {
        Err(Error::Rename { partial, .. }) => partial,
        other => panic!("{other:?}"),
    };
    assert!(std::fs::read(&partial).unwrap() == fixture("p03_chained_imported.ptau"));
    std::fs::remove_file(&partial).unwrap();
    let partial = match export_challenge(&old_path, &taken, 2) {
        Err(Error::Rename { partial, .. }) => partial,
        other => panic!("{other:?}"),
    };
    assert!(std::fs::read(&partial).unwrap() == fixture("p03_0001.challenge"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Exports the file of these bytes and checks that a failure leaves only that file.
fn export(dir: &Path, old: &[u8], threads: usize) -> Result<(), Error> {
    let (old_path, challenge_path) = (dir.join("old.ptau"), dir.join("challenge"));
    std::fs::write(&old_path, old).unwrap();
    let result = export_challenge(&old_path, &challenge_path, threads);
    if result.is_err() {
        let left: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["old.ptau"], "a failed export left files behind");
    } else {
        std::fs::remove_file(&challenge_path).unwrap();
    }
    result.map(|_| ())
}

/// A file whose points are not those its last contribution recorded gives no challenge: valid
/// points in other places, the points of another file, a changed record, and in a new ceremony
/// anything but the generators.
#[test]
fn a_file_that_is_not_what_it_recorded_is_not_exported() {
    let dir = scratch("mismatch");
    let good = fixture("p03_0002.ptau");
    let offsets = parse(&good).offsets.map(|offset| offset as usize);
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();

    let mut swapped = good.clone();
    let (a, b) = (offsets[0] + 2 * 96, offsets[0] + 3 * 96);
    swapped[a..a + 96].copy_from_slice(&good[b..b + 96]);
    swapped[b..b + 96].copy_from_slice(&good[a..a + 96]);
    cases.push(("two points of tauG1 change places".into(), swapped));

    let mut last = good.clone();
    let at = offsets[4];
    last[at..at + 192].copy_from_slice(&good[offsets[1] + 192..offsets[1] + 2 * 192]);
    cases.push(("tauG2[1] as betaG2".into(), last));

    let mut infinity = good.clone();
    infinity[offsets[2] + 96..offsets[2] + 2 * 96].fill(0);
    cases.push(("the point at infinity in alphaTauG1".into(), infinity));

    let earlier = fixture("p03_0001.ptau");
    let earlier_offsets = parse(&earlier).offsets;
    let mut stale = good.clone();
    let points = offsets[4] + 192 - offsets[0];
    stale[offsets[0]..offsets[0] + points].copy_from_slice(&earlier[earlier_offsets[0] as usize..][..points]);
    cases.push(("the points of the contribution before".into(), stale));

    let new = fixture("p03_0000.ptau");
    let mut not_new = new.clone();
    let at = parse(&new).offsets[0] as usize + 3 * 96;
    not_new[at..at + 96].copy_from_slice(&good[offsets[0] + 3 * 96..offsets[0] + 4 * 96]);
    cases.push(("a new ceremony with another point".into(), not_new));

    // the last record: its challenge hash, and the five points it keeps of its own file
    let next_challenge = find(&good, &parse(&good).last_challenge.unwrap());
    for at in [next_challenge, next_challenge + 63] {
        let mut changed = good.clone();
        changed[at] ^= 1;
        cases.push((format!("byte {} of the challenge hash", at - next_challenge), changed));
    }
    let record = next_challenge - 216 - 1152 - FIRST_POINTS_BYTES;
    for (at, size, other) in [(0, 96, offsets[0] + 2 * 96), (96, 192, offsets[1] + 2 * 192), (288, 96, offsets[2] + 96), (384, 96, offsets[3] + 96), (480, 192, offsets[1])] {
        let mut changed = good.clone();
        changed.copy_within(other..other + size, record + at);
        cases.push((format!("another point at {at} of the record"), changed));
    }

    for (what, old) in &cases {
        for threads in [1, 4] {
            assert!(matches!(export(&dir, old, threads), Err(Error::ChallengeMismatch)), "{what}");
        }
    }
    export(&dir, &good, 3).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A coordinate that is not reduced modulo p has no U encoding: the export says where it is.
#[test]
fn a_file_with_a_coordinate_that_is_not_canonical_is_not_exported() {
    let dir = scratch("canonical");
    let good = fixture("p03_0002.ptau");
    let ptau = parse(&good);
    let mut p_le = bytes(&vectors()["q"]);
    p_le.reverse();
    let names = ["tauG1", "tauG2", "alphaTauG1", "betaTauG1", "betaG2"];
    for ((section, expected_name), &offset) in sections(ptau.power).into_iter().zip(names).zip(&ptau.offsets) {
        let size = section.uncompressed_point();
        let mut positions = vec![0, section.points / 2, section.points - 1];
        positions.dedup();
        for index in positions {
            for number in 0..size / 48 {
                let mut old = good.clone();
                old[offset as usize + index as usize * size + number * 48..][..48].copy_from_slice(&p_le);
                for threads in [1, 3, 32] {
                    match export(&dir, &old, threads) {
                        Err(Error::Point { section: name, index: found, problem }) => {
                            assert_eq!((name, found, problem), (expected_name, index, PointProblem::Encoding(EncodingError::NotCanonical)));
                        }
                        other => panic!("{} point {index}: {other:?}", section.name),
                    }
                }
            }
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
