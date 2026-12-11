//! The program itself with `--gpu`: what only the process can show.
#![cfg(all(feature = "gpu", target_os = "linux"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PROGRAM: &str = env!("CARGO_BIN_EXE_ptau-native");

fn challenge() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle/p05_chained.challenge")
}

fn response(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}.response"));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("response.partial"));
    path
}

/// `--allow-swap` so that the test does not depend on whether the machine has swap space;
/// `-v` so that the program says where the points were multiplied.
fn contribution(command: &mut Command, response: &Path, gpu: bool) -> Output {
    command.args(["ptcc", "bls12381"]).arg(challenge()).arg(response).args(["-e=cli", "--allow-swap", "-v"]);
    if gpu {
        command.arg("--gpu");
    }
    command.output().unwrap()
}

/// With no GPU to be seen, `--gpu` fails and writes nothing: it does not quietly use the CPU.
/// The same run without the option works.
#[test]
fn without_a_gpu_the_option_fails() {
    let out = response("no-gpu");
    let run = contribution(Command::new(PROGRAM).env("CUDA_VISIBLE_DEVICES", ""), &out, true);
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(!run.status.success() && said.contains("GPU"), "{said}");
    assert!(!out.exists() && !out.with_extension("response.partial").exists(), "a response was left");

    let run = contribution(Command::new(PROGRAM).env("CUDA_VISIBLE_DEVICES", ""), &out, false);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert!(!String::from_utf8_lossy(&run.stdout).contains("GPU"));
    std::fs::remove_file(&out).unwrap();

    // it fails before the contributor is asked for a text: here there is none to read
    let mut command = Command::new(PROGRAM);
    command.args(["ptcc", "bls12381"]).arg(challenge()).arg(&out).args(["--allow-swap", "--gpu"]);
    let run = command.env("CUDA_VISIBLE_DEVICES", "").stdin(std::process::Stdio::null()).output().unwrap();
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(!run.status.success() && said.contains("GPU") && !said.to_lowercase().contains("text"), "{said}");
}

/// Under a limit on locked memory that is enough for the program but not for the address space
/// the CUDA runtime reserves, the program must not lock its memory, or the device cannot be
/// opened (docs/DESIGN.md, "Secrets in memory").
#[test]
fn a_limit_on_locked_memory_does_not_stop_the_gpu() {
    let out = response("limit");
    let mut shell = Command::new("sh");
    shell.args(["-c", "ulimit -l 1048576 && exec \"$0\" \"$@\"", PROGRAM]); // 1 GiB, in KiB
    let run = contribution(&mut shell, &out, true);
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success() && said.contains("swap"), "it must say that memory is not locked: {said}");
    // the 5 * 2^5 points of the challenge went through the GPU, and the program says so
    let printed = String::from_utf8_lossy(&run.stdout);
    assert!(printed.contains("[DEBUG] ptau-native: Points multiplied by the GPU: 160\n"), "{printed}");
    std::fs::remove_file(&out).unwrap();

    // without a limit the memory is locked, and nothing is said about swap space
    let limit = Command::new("sh").args(["-c", "ulimit -l"]).output().unwrap();
    if String::from_utf8_lossy(&limit.stdout).trim() == "unlimited" {
        let run = contribution(&mut Command::new(PROGRAM), &out, true);
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success() && !said.contains("swap"), "{said}");
        std::fs::remove_file(&out).unwrap();
    }
}
