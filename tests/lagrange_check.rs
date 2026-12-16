//! The program itself on prepared files: those of snarkjs pass, and a file with a point of a
//! Lagrange section or of the ceremony changed does not.

use blst::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PROGRAM: &str = env!("CARGO_BIN_EXE_lagrange-check");
const G1: usize = 96;
const G2: usize = 192;
/// p, lowest byte first.
const P: [u8; 48] = [
    0xab, 0xaa, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xb9, 0xff, 0xff, 0x53, 0xb1, 0xfe, 0xff, 0xab, 0x1e, 0x24, 0xf6, 0xb0, 0xf6, 0xa0, 0xd2, 0x30, 0x67, 0xbf, 0x12, 0x85, 0xf3, 0x84, 0x4b, 0x77, 0x64,
    0xd7, 0xac, 0x4b, 0x43, 0xb6, 0xa7, 0x1b, 0x4b, 0x9a, 0xe6, 0x7f, 0x39, 0xea, 0x11, 0x01, 0x1a,
];

/// A file of the repository: prepared files made by snarkjs, of powers 1 and 3.
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau").join(name)).unwrap()
}

fn scratch(name: &str, with: &[&str]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lagrange-check-{name}{}", with.concat()));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the program on the bytes of a file.
fn check(dir: &Path, bytes: &[u8], more: &[&str]) -> Output {
    let path = dir.join("file.ptau");
    std::fs::write(&path, bytes).unwrap();
    Command::new(PROGRAM).arg(&path).args(more).stdin(Stdio::null()).output().unwrap()
}

/// `more` after the arguments of the variant of the test.
fn all<'a>(with: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
    [with, more].concat()
}

/// Where the content of each section starts.
fn sections(file: &[u8]) -> BTreeMap<u32, usize> {
    let mut found = BTreeMap::new();
    let mut at = 12;
    for _ in 0..u32::from_le_bytes(file[8..12].try_into().unwrap()) {
        let id = u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
        let size = u64::from_le_bytes(file[at + 4..at + 12].try_into().unwrap()) as usize;
        found.insert(id, at + 12);
        at += 12 + size;
    }
    found
}

/// The lines the program printed, and what it returned.
fn said(out: &Output) -> (Vec<String>, Option<i32>) {
    (String::from_utf8(out.stdout.clone()).unwrap().lines().map(String::from).collect(), out.status.code())
}

/// The sizes of the section `name` that the program did not accept, in the order printed.
fn refused(lines: &[String], name: &str) -> Vec<u32> {
    let start = format!("{name}: size 2^");
    lines
        .iter()
        .filter(|line| line.starts_with(&start) && line.contains("NOT THE LAGRANGE POINTS"))
        .map(|line| line[start.len()..].split(':').next().unwrap().parse().unwrap())
        .collect()
}

/// The sizes of every section that the program did not accept.
fn all_refused(lines: &[String]) -> BTreeMap<&'static str, Vec<u32>> {
    ["tauG1", "tauG2", "alphaTauG1", "betaTauG1"].into_iter().map(|name| (name, refused(lines, name))).filter(|(_, sizes)| !sizes.is_empty()).collect()
}

fn swap(file: &mut [u8], a: usize, b: usize, bytes: usize) {
    let first = file[a..a + bytes].to_vec();
    file.copy_within(b..b + bytes, a);
    file[b..b + bytes].copy_from_slice(&first);
}

/// `y` to `p - y` in the 48 bytes at `at`: the opposite point.
fn negate(file: &mut [u8], at: usize) {
    let mut borrow = 0i16;
    for (y, p) in file[at..at + 48].iter_mut().zip(P) {
        let d = p as i16 - *y as i16 - borrow;
        borrow = (d < 0) as i16;
        *y = (d + 256 * borrow) as u8;
    }
    assert_eq!(borrow, 0);
}

/// The Lagrange point `u` of the size `2^k`, in a section of points of `bytes` bytes.
fn lagrange(start: usize, k: u32, u: usize, bytes: usize) -> usize {
    start + ((1 << k) - 1 + u) * bytes
}

/// A point of the curve of G2 that is not in the group of order r, as the file holds it.
fn outside_the_group_g2() -> [u8; G2] {
    for small in 1u64.. {
        let zero = blst_fp::default();
        let (mut one, mut four) = (blst_fp::default(), blst_fp::default());
        let mut y = blst_fp2::default();
        // SAFETY: blst reads six limbs from each array, and every other pointer is to an
        // initialized value of the type blst expects.
        let point = unsafe {
            blst_fp_from_uint64(&mut one, [small, 0, 0, 0, 0, 0].as_ptr());
            blst_fp_from_uint64(&mut four, [4, 0, 0, 0, 0, 0].as_ptr());
            let x = blst_fp2 { fp: [one, zero] };
            let mut cube = blst_fp2::default();
            blst_fp2_sqr(&mut cube, &x);
            blst_fp2_mul(&mut cube, &cube, &x);
            blst_fp2_add(&mut cube, &cube, &blst_fp2 { fp: [four, four] }); // the curve of G2: y^2 = x^3 + 4 (1 + i)
            if !blst_fp2_sqrt(&mut y, &cube) {
                continue;
            }
            let point = blst_p2_affine { x, y };
            assert!(blst_p2_affine_on_curve(&point));
            if blst_p2_affine_in_g2(&point) {
                continue;
            }
            point
        };
        let mut bytes = [0u8; G2];
        let limbs = point.x.fp.iter().chain(&point.y.fp).flat_map(|c| c.l.iter());
        for (out, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(limbs) {
            *out = limb.to_le_bytes();
        }
        return bytes;
    }
    unreachable!()
}

/// A point of the curve of G1 that is not in the group of order r, as the file holds it.
fn outside_the_group() -> [u8; G1] {
    for small in 1u64.. {
        let (mut x, mut four, mut y) = (blst_fp::default(), blst_fp::default(), blst_fp::default());
        // SAFETY: blst reads six limbs from each array, and every other pointer is to an
        // initialized value of the type blst expects.
        let point = unsafe {
            blst_fp_from_uint64(&mut x, [small, 0, 0, 0, 0, 0].as_ptr());
            blst_fp_from_uint64(&mut four, [4, 0, 0, 0, 0, 0].as_ptr());
            let mut cube = blst_fp::default();
            blst_fp_sqr(&mut cube, &x);
            blst_fp_mul(&mut cube, &cube, &x);
            blst_fp_add(&mut cube, &cube, &four);
            if !blst_fp_sqrt(&mut y, &cube) {
                continue;
            }
            let point = blst_p1_affine { x, y };
            assert!(blst_p1_affine_on_curve(&point));
            if blst_p1_affine_in_g1(&point) {
                continue;
            }
            point
        };
        let mut bytes = [0u8; G1];
        for (out, limb) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(point.x.l.iter().chain(&point.y.l)) {
            *out = limb.to_le_bytes();
        }
        return bytes;
    }
    unreachable!()
}

#[test]
fn the_prepared_files_of_snarkjs_pass() {
    the_prepared_files_of_snarkjs_pass_with(&[]);
}

/// The same with the products made by the GPU.
#[cfg(feature = "gpu")]
#[test]
fn the_prepared_files_of_snarkjs_pass_with_the_gpu() {
    the_prepared_files_of_snarkjs_pass_with(&["--gpu"]);
}

fn the_prepared_files_of_snarkjs_pass_with(with: &[&str]) {
    let dir = scratch("pass", with);
    for (name, power) in [("p01_0001_prepared.ptau", 1), ("p03_0001_prepared.ptau", 3), ("p03_beacon_prepared.ptau", 3), ("p03_chained_imported_prepared.ptau", 3)] {
        // whatever the number of points taken at a time and the number of threads that share them
        for more in [&[][..], &["0", "1"], &["0", "3", "1"], &["0", "8", "1"], &["0", "5", "2"], &["0", "16", "3"], &["0", "4194304", "1"]] {
            let out = check(&dir, &fixture(name), &all(with, more));
            let (lines, code) = said(&out);
            assert_eq!(code, Some(0), "{name} {more:?}: {lines:?} {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(lines.last().unwrap(), "Lagrange sections ok", "{name}");
            // every size of every section: one more for tauG1
            assert_eq!(lines.iter().filter(|line| line.contains(": ok (")).count(), 4 * (power + 1) + 1, "{name}: {lines:?}");
            assert!(lines.iter().any(|line| line.starts_with(&format!("tauG1: size 2^{}: ok", power + 1))), "{name}: {lines:?}");
        }
    }
    // from a size on: the sizes below it are not looked at
    let out = check(&dir, &fixture("p03_0001_prepared.ptau"), &all(with, &["3"]));
    let (lines, code) = said(&out);
    assert_eq!(code, Some(0));
    assert_eq!(lines.iter().filter(|line| line.contains(": ok (")).count(), 5, "{lines:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_changed_lagrange_point_is_found() {
    a_changed_lagrange_point_is_found_with(&[]);
}

/// The same with the products made by the GPU.
#[cfg(feature = "gpu")]
#[test]
fn a_changed_lagrange_point_is_found_with_the_gpu() {
    a_changed_lagrange_point_is_found_with(&["--gpu"]);
}

fn a_changed_lagrange_point_is_found_with(with: &[&str]) {
    let dir = scratch("lagrange", with);
    let good = fixture("p03_0001_prepared.ptau");
    let at = sections(&good);
    let one = |name: &'static str, k: u32| BTreeMap::from([(name, vec![k])]);

    // two points of a size, one for the other: each section, and the size only tauG1 has
    for (section, name, bytes, k) in [(12, "tauG1", G1, 2), (12, "tauG1", G1, 4), (13, "tauG2", G2, 3), (14, "alphaTauG1", G1, 1), (15, "betaTauG1", G1, 3)] {
        let mut file = good.clone();
        swap(&mut file, lagrange(at[&section], k, 0, bytes), lagrange(at[&section], k, 1, bytes), bytes);
        let (lines, code) = said(&check(&dir, &file, with));
        assert_eq!(code, Some(1), "{name} 2^{k}: {lines:?}");
        assert_eq!(all_refused(&lines), one(name, k), "{lines:?}");
        assert_eq!(lines.last().unwrap(), "LAGRANGE SECTIONS NOT VALID");
    }

    // the last two points of the largest size, with one thread for all the points of a chunk
    for more in [&["0", "4194304", "1"][..], &["0", "5", "1"], &["0", "16", "2"]] {
        let mut file = good.clone();
        swap(&mut file, lagrange(at[&12], 4, 14, G1), lagrange(at[&12], 4, 15, G1), G1);
        let (lines, code) = said(&check(&dir, &file, &all(with, more)));
        assert_eq!((code, all_refused(&lines)), (Some(1), one("tauG1", 4)), "{more:?}: {lines:?}");
    }

    // the opposite point
    let mut file = good.clone();
    negate(&mut file, lagrange(at[&14], 2, 3, G1) + 48);
    let (lines, code) = said(&check(&dir, &file, with));
    assert_eq!((code, all_refused(&lines)), (Some(1), one("alphaTauG1", 2)), "{lines:?}");

    // another point of the group: the one of another size
    let mut file = good.clone();
    file.copy_within(lagrange(at[&15], 3, 5, G1)..lagrange(at[&15], 3, 6, G1), lagrange(at[&15], 0, 0, G1));
    let (lines, code) = said(&check(&dir, &file, with));
    assert_eq!((code, all_refused(&lines)), (Some(1), one("betaTauG1", 0)), "{lines:?}");

    // a size that is not looked at is not found
    let mut file = good.clone();
    swap(&mut file, lagrange(at[&12], 2, 0, G1), lagrange(at[&12], 2, 1, G1), G1);
    let (lines, code) = said(&check(&dir, &file, &all(with, &["3"])));
    assert_eq!((code, all_refused(&lines)), (Some(0), BTreeMap::new()), "{lines:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_changed_point_of_the_ceremony_is_found() {
    a_changed_point_of_the_ceremony_is_found_with(&[]);
}

/// The same with the products made by the GPU.
#[cfg(feature = "gpu")]
#[test]
fn a_changed_point_of_the_ceremony_is_found_with_the_gpu() {
    a_changed_point_of_the_ceremony_is_found_with(&["--gpu"]);
}

fn a_changed_point_of_the_ceremony_is_found_with(with: &[&str]) {
    let dir = scratch("ceremony", with);
    let good = fixture("p03_0001_prepared.ptau");
    let at = sections(&good);
    // the points 1 and 2 of tauG2, one for the other: every size that has both, and the size 2,
    // which has the first only
    let mut file = good.clone();
    swap(&mut file, at[&3] + G2, at[&3] + 2 * G2, G2);
    let (lines, code) = said(&check(&dir, &file, with));
    assert_eq!((code, all_refused(&lines)), (Some(1), BTreeMap::from([("tauG2", vec![3, 2, 1])])), "{lines:?}");
    // the last point of tauG1 is in its largest size only
    for more in [&[][..], &["0", "4194304", "1"], &["0", "6", "1"]] {
        let mut file = good.clone();
        negate(&mut file, at[&2] + 14 * G1 + 48);
        let (lines, code) = said(&check(&dir, &file, &all(with, more)));
        assert_eq!((code, all_refused(&lines)), (Some(1), BTreeMap::from([("tauG1", vec![4])])), "{more:?}: {lines:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_point_that_is_not_valid_is_an_error() {
    a_point_that_is_not_valid_is_an_error_with(&[]);
}

/// The same with the products made by the GPU.
#[cfg(feature = "gpu")]
#[test]
fn a_point_that_is_not_valid_is_an_error_with_the_gpu() {
    a_point_that_is_not_valid_is_an_error_with(&["--gpu"]);
}

fn a_point_that_is_not_valid_is_an_error_with(with: &[&str]) {
    let dir = scratch("invalid", with);
    let good = fixture("p03_0001_prepared.ptau");
    let at = sections(&good);
    let error = |file: &[u8]| {
        let out = check(&dir, file, with);
        assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("Lagrange sections ok"));
        String::from_utf8(out.stderr).unwrap()
    };
    let outside = outside_the_group();

    // in a Lagrange section and in a section of the ceremony
    let mut file = good.clone();
    file[lagrange(at[&12], 3, 2, G1)..][..G1].copy_from_slice(&outside);
    assert_eq!(error(&file), "error: tauG1, size 2^3: point 2: a point is not in the group\n");
    let mut file = good.clone();
    file[at[&4] + 5 * G1..][..G1].copy_from_slice(&outside);
    assert_eq!(error(&file), "error: alphaTauG1: point 5: a point is not in the group\n");
    let outside = outside_the_group_g2();
    let mut file = good.clone();
    file[lagrange(at[&13], 2, 3, G2)..][..G2].copy_from_slice(&outside);
    assert_eq!(error(&file), "error: tauG2, size 2^2: point 3: a point is not in the group\n");
    let mut file = good.clone();
    file[at[&3] + 6 * G2..][..G2].copy_from_slice(&outside);
    assert_eq!(error(&file), "error: tauG2: point 6: a point is not in the group\n");

    // the point at infinity
    let mut file = good.clone();
    file[lagrange(at[&13], 2, 1, G2)..][..G2].fill(0);
    assert_eq!(error(&file), "error: tauG2, size 2^2: point 1: a point is the point at infinity\n");
    let mut file = good.clone();
    file[at[&5] + 3 * G1..][..G1].fill(0);
    assert_eq!(error(&file), "error: betaTauG1: point 3: a point is the point at infinity\n");
    let mut file = good.clone();
    file[lagrange(at[&12], 4, 15, G1)..][..G1].fill(0);
    assert_eq!(error(&file), "error: tauG1, size 2^4: point 15: a point is the point at infinity\n");

    // off the curve
    let mut file = good.clone();
    file[lagrange(at[&15], 1, 1, G1) + 48] ^= 1;
    assert_eq!(error(&file), "error: betaTauG1, size 2^1: point 1: a point is not on the curve\n");
    let mut file = good.clone();
    file[at[&3] + 7 * G2 + 96] ^= 1;
    assert_eq!(error(&file), "error: tauG2: point 7: a point is not on the curve\n");

    // a coordinate that is not below p
    let mut file = good.clone();
    file[lagrange(at[&13], 0, 0, G2) + 48..][..48].copy_from_slice(&P);
    assert_eq!(error(&file), "error: tauG2, size 2^0: point 0: a coordinate is not smaller than p\n");

    // a few points at a time: the place is still that of the point in its list
    let few = |file: &[u8]| {
        let out = check(&dir, file, &all(with, &["0", "3", "2"]));
        assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8(out.stderr).unwrap()
    };
    let outside = outside_the_group();
    let mut file = good.clone();
    file[lagrange(at[&12], 3, 7, G1)..][..G1].copy_from_slice(&outside);
    assert_eq!(few(&file), "error: tauG1, size 2^3: point 7: a point is not in the group\n");
    let mut file = good.clone();
    file[at[&4] + 5 * G1..][..G1].copy_from_slice(&outside);
    assert_eq!(few(&file), "error: alphaTauG1: point 5: a point is not in the group\n");
    let mut file = good.clone();
    file[at[&3] + 6 * G2..][..G2].copy_from_slice(&outside_the_group_g2());
    assert_eq!(few(&file), "error: tauG2: point 6: a point is not in the group\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_file_that_is_not_a_prepared_file_is_an_error() {
    a_file_that_is_not_a_prepared_file_is_an_error_with(&[]);
}

/// The same with the products made by the GPU.
#[cfg(feature = "gpu")]
#[test]
fn a_file_that_is_not_a_prepared_file_is_an_error_with_the_gpu() {
    a_file_that_is_not_a_prepared_file_is_an_error_with(&["--gpu"]);
}

fn a_file_that_is_not_a_prepared_file_is_an_error_with(with: &[&str]) {
    let dir = scratch("file", with);
    let good = fixture("p03_0001_prepared.ptau");
    let error = |file: &[u8], more: &[&str]| {
        let out = check(&dir, file, &all(with, more));
        assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8(out.stderr).unwrap()
    };
    assert_eq!(error(&fixture("p03_0001.ptau"), &[]), "error: no section 12\n");
    assert!(error(&good[..good.len() - 1], &[]).contains("does not fit in the file"));
    assert!(error(&good[..11], &[]).starts_with("error: "));
    assert_eq!(error(b"zkey\x01\x00\x00\x00\x00\x00\x00\x00", &[]), "error: not a .ptau file\n");
    assert_eq!(error(&good, &["0", "0"]), "error: the number of points at a time is zero or does not fit in 32 bits\n");
    assert_eq!(error(&good, &["0", "8", "0"]), "error: the number of threads is not a positive number\n");
    // a Lagrange section with one point less: the last section of the file, and the first
    let at = sections(&good);
    let size_of = |file: &[u8], id: u32| u64::from_le_bytes(file[at[&id] - 8..at[&id]].try_into().unwrap());
    assert_eq!(at[&15] + size_of(&good, 15) as usize, good.len());
    let mut file = good[..good.len() - G1].to_vec();
    let shorter = size_of(&good, 15) - G1 as u64;
    file[at[&15] - 8..at[&15]].copy_from_slice(&shorter.to_le_bytes());
    assert_eq!(error(&file, &[]), "error: betaTauG1: a section of another size\n");
    let mut file = good.clone();
    let end = at[&12] + size_of(&good, 12) as usize;
    file.drain(end - G1..end);
    let shorter = size_of(&good, 12) - G1 as u64;
    file[at[&12] - 8..at[&12]].copy_from_slice(&shorter.to_le_bytes());
    assert_eq!(error(&file, &[]), "error: tauG1: a section of another size\n");
    assert_eq!(error(&good, &["x"]), "error: the first size is not a number\n");
    // no file at all
    let out = Command::new(PROGRAM).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr).unwrap().starts_with("error: usage: lagrange-check <prepared.ptau>"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `--gpu` is the device or nothing: with no device to open it is an error, and the CPU does
/// not take its place.
#[cfg(feature = "gpu")]
#[test]
fn without_a_device_the_gpu_option_is_an_error() {
    let dir = scratch("no-device", &[]);
    let path = dir.join("file.ptau");
    std::fs::write(&path, fixture("p03_0001_prepared.ptau")).unwrap();
    let out = Command::new(PROGRAM).arg(&path).arg("--gpu").env("CUDA_VISIBLE_DEVICES", "").stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8(out.stderr).unwrap().starts_with("error: GPU: "));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without the GPU backend `--gpu` is an error too.
#[cfg(not(feature = "gpu"))]
#[test]
fn without_the_gpu_backend_the_gpu_option_is_an_error() {
    let dir = scratch("no-backend", &[]);
    let out = check(&dir, &fixture("p03_0001_prepared.ptau"), &["--gpu"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "error: this program was built without the GPU backend (build it with `--features gpu`)\n");
    std::fs::remove_dir_all(&dir).unwrap();
}
