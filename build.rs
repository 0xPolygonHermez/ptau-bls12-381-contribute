//! Compiles the device code with nvcc when the `gpu` feature is on. Without it, nothing is built
//! and CUDA is not needed.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(command: &mut Command) {
    let status = command.status().unwrap_or_else(|e| panic!("could not run {command:?}: {e}"));
    assert!(status.success(), "{command:?} failed");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_GPU").is_none() {
        return;
    }
    println!("cargo:rerun-if-changed=gpu/apply.cu");
    println!("cargo:rerun-if-env-changed=NVCC");
    println!("cargo:rerun-if-env-changed=PTAU_CUDA_ARCH");

    // the build scripts of sppark and blst say where their headers are
    let sppark = env::var("DEP_SPPARK_ROOT").expect("sppark did not say where its headers are");
    let blst_source = env::var("DEP_BLST_C_SRC").expect("blst did not say where its sources are");
    let blst_bindings = env::var("DEP_BLST_BINDINGS").expect("blst did not say where its headers are");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let nvcc = env::var("NVCC").unwrap_or_else(|_| "nvcc".to_string());
    let arch = env::var("PTAU_CUDA_ARCH").unwrap_or_else(|_| "native".to_string());

    let object = out.join("apply.o");
    let mut compile = Command::new(&nvcc);
    compile
        .args(["-O2", "-std=c++17", "-Xcompiler", "-fPIC"])
        .arg(format!("-arch={arch}"))
        .arg(format!("-I{sppark}"))
        .arg(format!("-I{blst_source}"))
        .arg(format!("-I{blst_bindings}"))
        .args(["-c", "gpu/apply.cu", "-o"])
        .arg(&object);
    let compiled = compile.output().unwrap_or_else(|e| panic!("could not run {compile:?}: {e}"));
    let messages = String::from_utf8_lossy(&compiled.stderr);
    for line in messages.lines() {
        println!("cargo:warning=nvcc: {line}");
    }
    assert!(compiled.status.success(), "{compile:?} failed");
    // With no GPU to look at, nvcc only warns and compiles for an old architecture; the driver
    // would translate that for the real GPU when the program runs: code no test here has seen.
    assert!(
        !messages.contains("Cannot find valid GPU"),
        "nvcc found no GPU to take the architecture from: set PTAU_CUDA_ARCH (sm_120 for an RTX 5090)"
    );
    let library = out.join("libptau_gpu.a");
    let _ = std::fs::remove_file(&library);
    run(Command::new("ar").arg("crs").arg(&library).arg(&object));

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=ptau_gpu");
    // the CUDA runtime sits beside the compiler: <cuda>/bin/nvcc and <cuda>/lib64
    let located = Command::new("which").arg(&nvcc).output().expect("could not run which");
    let nvcc_path = PathBuf::from(String::from_utf8_lossy(&located.stdout).trim());
    let nvcc_path = nvcc_path.canonicalize().unwrap_or_else(|e| panic!("nvcc not found ({nvcc}): {e}"));
    let cuda = nvcc_path.parent().and_then(Path::parent).expect("nvcc is not in <cuda>/bin");
    println!("cargo:rustc-link-search=native={}", cuda.join("lib64").display());
    println!("cargo:rustc-link-lib=cudart");
    println!("cargo:rustc-link-lib=stdc++");
}
