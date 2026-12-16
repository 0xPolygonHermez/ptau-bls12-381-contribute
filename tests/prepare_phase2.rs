//! Byte-for-byte comparison with snarkjs: `powersoftau prepare phase2` must write the file that
//! snarkjs wrote from the same `.ptau` file, on the CPU and on the GPU, whatever the number of
//! points the transform takes at a time.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use ptau_native::contribute::{Error, PointProblem};
use ptau_native::curve::{EncodingError, Group, PointError, G1, G2};
use ptau_native::format::{sections, GroupId};
use ptau_native::lagrange::CpuEngine;
use ptau_native::prepare_phase2::{prepare_phase2, prepare_phase2_with};
use ptau_native::ptau::{self, PtauError};
use serde_json::Value;

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("prepare-{name}"));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The pairs of `dir`: a `.ptau` file and the file that snarkjs prepared from it, with the power.
fn pairs(dir: &Path) -> Vec<(PathBuf, PathBuf, u32)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let prepared = entry.unwrap().path();
        let name = prepared.file_name().unwrap().to_str().unwrap().to_owned();
        if let Some(stem) = name.strip_suffix("_prepared.ptau") {
            let old = dir.join(format!("{stem}.ptau"));
            if old.exists() {
                found.push((old, prepared.clone(), name[1..3].parse().unwrap()));
            }
        }
    }
    found.sort();
    found
}

fn same_file(a: &Path, b: &Path) -> bool {
    std::fs::read(a).unwrap() == std::fs::read(b).unwrap()
}

/// The smallest capacity with which the largest size of a ceremony of this power fits in two
/// passes, in points of G1: every size above it takes them.
fn two_pass_capacity(power: u32) -> usize {
    1 << (power + 1).div_ceil(2)
}

/// The same for the device, whose capacity is in points of G2 and is twice that in points of G1.
#[cfg(feature = "gpu")]
fn device_two_pass_capacity(power: u32) -> usize {
    (two_pass_capacity(power) / 2).max(1 << power.div_ceil(2))
}

#[test]
fn the_fixtures_are_prepared_as_snarkjs_prepared_them() {
    let dir = scratch("fixtures");
    let mut pairs = pairs(&repo("ptau"));
    pairs.push((repo("ptau/p03_0002.ptau"), repo("ptau/p03_prepared.ptau"), 3));
    // a prepared file is prepared again to the same file
    pairs.push((repo("ptau/p03_prepared.ptau"), repo("ptau/p03_prepared.ptau"), 3));
    assert_eq!(pairs.len(), 6, "{pairs:?}");
    for (old, expected, power) in &pairs {
        let new = dir.join("new.ptau");
        let prepared = prepare_phase2(old, &new, 3).unwrap();
        assert_eq!(prepared.power, *power);
        assert!(same_file(&new, expected), "{}", old.display());
        let capacity = two_pass_capacity(*power);
        prepare_phase2_with(old, &new, &mut CpuEngine { threads: 2, capacity }, 2).unwrap();
        assert!(same_file(&new, expected), "{}: capacity {capacity}", old.display());
        #[cfg(feature = "gpu")]
        for capacity in [1 << 10, device_two_pass_capacity(*power)] {
            let mut device = ptau_native::gpu::Transformer::open(capacity).unwrap();
            prepare_phase2_with(old, &new, &mut device, 2).unwrap();
            assert!(same_file(&new, expected), "{}: device capacity {capacity}", old.display());
            device.close().unwrap();
        }
        std::fs::remove_file(&new).unwrap();
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The files of `PTAU_FILES_DIR` (tools/gen_ptau_fixtures.sh), at larger powers.
#[test]
fn larger_files_are_prepared_as_snarkjs_prepared_them() {
    let Some(files) = std::env::var_os("PTAU_FILES_DIR") else {
        println!("PTAU_FILES_DIR is not set: nothing compared");
        return;
    };
    let dir = scratch("files");
    let pairs = pairs(Path::new(&files));
    if pairs.is_empty() {
        println!("no prepared file in PTAU_FILES_DIR: nothing compared");
    }
    let threads = std::thread::available_parallelism().unwrap().get();
    for (old, expected, power) in &pairs {
        let new = dir.join("new.ptau");
        if *power <= 15 {
            prepare_phase2(old, &new, threads).unwrap();
            assert!(same_file(&new, expected), "{}", old.display());
        }
        #[cfg(feature = "gpu")]
        for capacity in [1 << 24, device_two_pass_capacity(*power).max(1 << (*power - 1))] {
            let mut device = ptau_native::gpu::Transformer::open(capacity).unwrap();
            prepare_phase2_with(old, &new, &mut device, threads).unwrap();
            assert!(same_file(&new, expected), "{}: device capacity {capacity}", old.display());
            device.close().unwrap();
        }
        let _ = std::fs::remove_file(&new);
        println!("{}: compared", old.display());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo("vectors/snarkjs.json")).unwrap()).unwrap()
}

/// A point given in U, in the LEM bytes of a `.ptau` file. The point need not be valid.
fn in_lem<G: Group>(u: &[u8]) -> Vec<u8> {
    let mut lem = vec![0u8; G::POINT];
    G::to_lem(&G::from_u(u).unwrap(), &mut lem);
    lem
}

/// Every kind of bad point, at the first, a middle and the last position of every section, with
/// one thread and with several: the error names the section, the index and the reason, and
/// nothing is left. With two bad points, the first is the one reported.
#[test]
fn a_point_that_is_not_valid_is_refused() {
    let dir = scratch("refused");
    let v = vectors();
    let good = std::fs::read(repo("ptau/p03_0002.ptau")).unwrap();
    let ptau = ptau::read(&mut Cursor::new(&good)).unwrap();
    let mut p_le = hex::decode(v["q"].as_str().unwrap()).unwrap();
    p_le.reverse();
    let old = dir.join("old.ptau");
    let new = dir.join("new.ptau");
    let refused = |bytes: &[u8], threads: usize| {
        std::fs::write(&old, bytes).unwrap();
        let found = prepare_phase2(&old, &new, threads);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "only the old file is there");
        match found {
            Err(Error::Point { section, index, problem }) => (section, index, problem),
            other => panic!("{:?}", other.map(|prepared| prepared.power)),
        }
    };

    let names = ["tauG1", "tauG2", "alphaTauG1", "betaTauG1", "betaG2"];
    for ((section, name), &offset) in sections(ptau.power).into_iter().zip(names).zip(&ptau.offsets) {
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
                let mut bad = good.clone();
                bad[at..at + size].copy_from_slice(bytes);
                for threads in [1, 3, 32] {
                    assert_eq!(refused(&bad, threads), (name, index, *problem), "{threads} threads");
                }
            }
        }
    }

    let mut bad = good.clone();
    let start = ptau.offsets[0] as usize;
    for index in [4usize, 13] {
        bad[start + index * 96..start + (index + 1) * 96].fill(0);
    }
    for threads in [1, 2, 5, 32] {
        assert_eq!(refused(&bad, threads), ("tauG1", 4, PointProblem::Invalid(PointError::Infinity)), "{threads} threads");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A name that an earlier run left, of the new file or of the file between the two passes,
/// stops the command before it writes, and a file cut to a smaller power is not prepared.
#[test]
fn files_that_cannot_be_used_are_refused() {
    let dir = scratch("files-refused");
    let old = repo("ptau/p03_0001.ptau");
    let new = dir.join("new.ptau");
    for taken in ["new.ptau.partial", "new.ptau.partial.work"] {
        std::fs::write(dir.join(taken), b"x").unwrap();
        match prepare_phase2(&old, &new, 2) {
            Err(Error::PartialExists(path)) => assert_eq!(path, dir.join(taken)),
            other => panic!("{taken}: {:?}", other.map(|prepared| prepared.power)),
        }
        assert_eq!(std::fs::read(dir.join(taken)).unwrap(), b"x");
        std::fs::remove_file(dir.join(taken)).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{taken}");
    }
    let found = prepare_phase2(&repo("ptau/p03_reduced.ptau"), &new, 2);
    assert!(matches!(found, Err(Error::Ptau(PtauError::Reduced { power: 2, ceremony_power: 3 }))));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}
