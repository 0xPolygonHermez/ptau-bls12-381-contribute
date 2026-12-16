//! The program itself on `powersoftau prepare phase2`: what it prints, what it writes, and what
//! it refuses.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PROGRAM: &str = env!("CARGO_BIN_EXE_ptau-native");

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-prepare-{name}"));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the program in `dir` with nothing to read.
fn run(dir: &Path, arguments: &[&str]) -> Output {
    Command::new(PROGRAM).args(arguments).current_dir(dir).stdin(Stdio::null()).output().unwrap()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn refusal(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    let said = String::from_utf8(out.stderr.clone()).unwrap();
    assert!(said.starts_with("[ERROR] ptau-native: "), "{said}");
    said
}

/// The command writes the file of snarkjs under both of its names, and prints nothing unless
/// it is asked to.
#[test]
fn a_preparation_writes_the_file_of_snarkjs() {
    let dir = scratch("prepare");
    let old = repo("ptau/p03_0002.ptau");
    let expected = std::fs::read(repo("ptau/p03_prepared.ptau")).unwrap();
    for arguments in [&["powersoftau", "prepare", "phase2"][..], &["pt2"], &["pt2", "-t=1"], &["pt2", "--threads=5"]] {
        let out = run(&dir, &[arguments, &[text(&old), "new.ptau"]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
        assert!(std::fs::read(dir.join("new.ptau")).unwrap() == expected);
        std::fs::remove_file(dir.join("new.ptau")).unwrap();
    }
    let out = run(&dir, &["pt2", text(&old), "new.ptau", "-v"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(!printed.contains("GPU"), "{printed}");
    for line in ["Validating tauG1: 0/15", "Validating betaG2: 0/1", "Lagrange points of tauG1: size 2^4 of 2^4", "Lagrange points of betaTauG1: size 2^3 of 2^3", "Power: 3", "Contributions: 2"] {
        assert!(printed.contains(&format!("[DEBUG] ptau-native: {line}\n")), "{line}: {printed}");
    }
    assert!(printed.ends_with("[DEBUG] ptau-native: New file written to new.ptau\n"), "{printed}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What a preparation has no use for is refused, and so is a file that cannot be written, before
/// the work; nothing is left.
#[test]
fn what_cannot_be_prepared_is_refused() {
    let dir = scratch("refused");
    let old = repo("ptau/p03_0001.ptau");
    for (option, why) in [("-e=text", "uses no secret"), ("--allow-swap", "uses no secret"), ("--name=x", "it has no name")] {
        let said = refusal(&run(&dir, &["pt2", text(&old), "new.ptau", option]));
        assert!(said.contains(why), "{option}: {said}");
    }
    std::fs::create_dir(dir.join("taken")).unwrap();
    std::fs::create_dir(dir.join("left")).unwrap();
    std::fs::write(dir.join("left/a.ptau.partial"), b"x").unwrap();
    std::fs::write(dir.join("left/b.ptau.partial.work"), b"x").unwrap();
    for (new, why) in [
        ("taken", "taken: is a directory"),
        ("absent/new.ptau", "absent: "),
        ("left/a.ptau", "a.ptau.partial"),
        ("left/b.ptau", "b.ptau.partial.work"),
    ] {
        let said = refusal(&run(&dir, &["pt2", text(&old), new]));
        assert!(said.contains(why), "{new}: {said}");
    }
    assert_eq!(std::fs::read_dir(dir.join("left")).unwrap().count(), 2);
    std::fs::remove_dir_all(dir.join("left")).unwrap();
    let said = refusal(&run(&dir, &["pt2", text(&old), text(&old)]));
    assert!(!said.is_empty());
    let said = refusal(&run(&dir, &["pt2", text(&repo("oracle/p03_chained.response")), "new.ptau"]));
    assert!(said.contains("p03_chained.response"), "{said}");
    let said = refusal(&run(&dir, &["pt2", text(&old)]));
    assert!(said.contains("command not understood"), "{said}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "only the directory made here");
    assert_eq!(std::fs::read_dir(dir.join("taken")).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without the `gpu` feature the option says so.
#[cfg(not(feature = "gpu"))]
#[test]
fn without_a_gpu_the_option_fails() {
    let dir = scratch("no-gpu");
    let said = refusal(&run(&dir, &["pt2", text(&repo("ptau/p03_0001.ptau")), "new.ptau", "--gpu"]));
    assert!(said.contains("built without the GPU backend"), "{said}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With `--gpu` the file is the same file, and without a GPU that the program can use a name
/// that cannot be taken is still refused in the same words.
#[cfg(feature = "gpu")]
#[test]
fn with_gpu_the_file_is_the_same_file() {
    let dir = scratch("gpu");
    let old = repo("ptau/p03_0002.ptau");
    let out = run(&dir, &["pt2", text(&old), "gpu.ptau", "--gpu", "-v"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(std::fs::read(dir.join("gpu.ptau")).unwrap() == std::fs::read(repo("ptau/p03_prepared.ptau")).unwrap());
    // the sizes from 2 on of every section: 2 + 4 + 8 + 16 points of tauG1, and 2 + 4 + 8 of the other three
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.contains("[DEBUG] ptau-native: Points transformed by the GPU: 72\n"), "{printed}");
    std::fs::remove_file(dir.join("gpu.ptau")).unwrap();
    std::fs::create_dir(dir.join("taken")).unwrap();
    let without_a_device = |new: &str| {
        let mut program = Command::new(PROGRAM);
        program.args(["pt2", text(&old), new, "--gpu"]).env("CUDA_VISIBLE_DEVICES", "");
        refusal(&program.current_dir(&dir).stdin(Stdio::null()).output().unwrap())
    };
    let said = without_a_device("taken");
    assert!(said.contains("taken: is a directory") && !said.contains("GPU"), "{said}");
    std::fs::write(dir.join("left.ptau.partial.work"), b"x").unwrap();
    let said = without_a_device("left.ptau");
    assert!(said.contains("left.ptau.partial.work") && !said.contains("GPU"), "{said}");
    std::fs::remove_file(dir.join("left.ptau.partial.work")).unwrap();
    let said = without_a_device("new.ptau");
    assert!(said.starts_with("[ERROR] ptau-native: GPU: "), "{said}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
