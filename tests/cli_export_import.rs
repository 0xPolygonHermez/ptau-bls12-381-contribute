//! The program itself on the two commands around a contribution to a challenge: what it
//! prints, what it writes, and what it refuses.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use blake2::{Blake2b512, Digest};
use ptau_native::ptau::{self, Ptau};

const PROGRAM: &str = env!("CARGO_BIN_EXE_ptau-native");

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
}

fn parse(path: &Path) -> Ptau {
    ptau::read(&mut Cursor::new(std::fs::read(path).unwrap())).unwrap()
}

/// An empty directory of its own for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-export-import-{name}"));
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

/// A hash as the program prints it: the line of its title and four lines of digits.
fn hash_block(title: &str, hash: &[u8]) -> String {
    let mut block = format!("[INFO]  ptau-native: {title}: \n");
    for line in hash.chunks(16) {
        let groups: Vec<String> = line.chunks(4).map(hex::encode).collect();
        block += &format!("\t\t{}\n", groups.join(" "));
    }
    block
}

fn debug_lines(lines: &[&str]) -> String {
    lines.iter().map(|line| format!("[DEBUG] ptau-native: {line}\n")).collect()
}

/// What a failed run says, after checking that it failed and printed nothing else.
fn refusal(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    let said = String::from_utf8(out.stderr.clone()).unwrap();
    assert!(said.starts_with("[ERROR] ptau-native: "), "{said}");
    said
}

/// An export prints the two hashes that snarkjs prints, in its lines, and writes its file; with
/// no name, the file is `challenge`.
#[test]
fn an_export_prints_its_hashes_and_writes_the_challenge_of_snarkjs() {
    let dir = scratch("export");
    let old = repo("ptau/p03_0002.ptau");
    let expected = std::fs::read(repo("ptau/p03_0002.challenge")).unwrap();
    let record = parse(&old);
    let hashes = [
        hash_block("Last Response Hash", &record.last_response_hash().unwrap()),
        hash_block("New Challenge Hash", &record.last_challenge.unwrap()),
    ]
    .concat();
    assert_eq!(record.last_challenge.unwrap()[..], Blake2b512::digest(&expected)[..]);

    for arguments in [&["powersoftau", "export", "challenge"][..], &["ptec"], &["ptec", "-t=1"], &["ptec", "--threads=7"]] {
        let named = dir.join("named");
        let out = run(&dir, &[arguments, &[text(&old), text(&named)]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), hashes);
        assert!(std::fs::read(&named).unwrap() == expected);
        std::fs::remove_file(&named).unwrap();

        let out = run(&dir, &[arguments, &[text(&old)]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), hashes);
        assert!(std::fs::read(dir.join("challenge")).unwrap() == expected);
        std::fs::remove_file(dir.join("challenge")).unwrap();
    }

    for option in ["-v", "--verbose"] {
        let out = run(&dir, &["ptec", text(&old), option]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let progress = debug_lines(&["Exporting tauG1: 0/15", "Exporting tauG2: 0/8", "Exporting alphaTauG1: 0/8", "Exporting betaTauG1: 0/8", "Exporting betaG2: 0/1", "Power: 3", "Contributions: 2"]);
        let written = debug_lines(&["Challenge written to challenge"]);
        assert_eq!(String::from_utf8(out.stdout).unwrap(), [progress, hashes.clone(), written].concat());
    }

    // a new ceremony: the hash of no response
    let out = run(&dir, &["ptec", text(&repo("ptau/p03_0000.ptau"))]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let challenge = std::fs::read(dir.join("challenge")).unwrap();
    assert!(challenge == std::fs::read(repo("ptau/p03_0000.challenge")).unwrap());
    let hashes = [hash_block("Last Response Hash", &Blake2b512::digest(b"")), hash_block("New Challenge Hash", &Blake2b512::digest(&challenge))].concat();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), hashes);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An import prints the two hashes that snarkjs prints, in its lines, and writes its file.
#[test]
fn an_import_prints_its_hashes_and_writes_the_file_of_snarkjs() {
    let dir = scratch("import");
    let (old, response) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"));
    let expected = repo("ptau/p03_chained_imported.ptau");
    let record = parse(&expected);
    let hashes = [
        hash_block("Contribution Response Hash imported", &Blake2b512::digest(std::fs::read(&response).unwrap())),
        hash_block("Next Challenge Hash", &record.last_challenge.unwrap()),
    ]
    .concat();
    let new = dir.join("new.ptau");
    for arguments in [&["powersoftau", "import", "response"][..], &["ptir"], &["ptir", "-t=1"]] {
        let out = run(&dir, &[arguments, &[text(&old), text(&response), "new.ptau"]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), hashes);
        assert!(std::fs::read(&new).unwrap() == std::fs::read(&expected).unwrap());
        std::fs::remove_file(&new).unwrap();
    }
    let out = run(&dir, &["ptir", text(&old), text(&response), "new.ptau", "-v"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let progress = debug_lines(&["Importing tauG1: 0/15", "Importing tauG2: 0/8", "Importing alphaTauG1: 0/8", "Importing betaTauG1: 0/8", "Importing betaG2: 0/1", "Power: 3", "Contribution: #2"]);
    let written = debug_lines(&["New file written to new.ptau"]);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), [progress, hashes, written].concat());

    // with a name, into a new ceremony
    let (old, response) = (repo("ptau/p03_0000.ptau"), repo("oracle/p03_fresh.response"));
    for name in ["--name=fresh", "-n=fresh"] {
        let out = run(&dir, &["ptir", text(&old), text(&response), "new.ptau", name]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(std::fs::read(&new).unwrap() == std::fs::read(repo("ptau/p03_fresh_imported.ptau")).unwrap());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The three steps of a contribution to a challenge, all with this program: the file imported
/// takes a contribution of its own, which reads and checks every point and hash of it.
#[test]
fn the_whole_way_of_a_challenge_through_the_program() {
    let dir = scratch("way");
    let old = repo("ptau/p03_0002.ptau");
    let out = run(&dir, &["ptec", text(&old), "challenge_0003"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&dir, &["ptcc", "bls12381", "challenge_0003", "response_0003", "-e=some text", "--allow-swap"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run(&dir, &["ptir", text(&old), "response_0003", "third.ptau", "--name=third"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    let third = parse(&dir.join("third.ptau"));
    assert_eq!(third.contributions, 3);
    assert_eq!(third.last_response_hash().unwrap()[..], Blake2b512::digest(std::fs::read(dir.join("response_0003")).unwrap())[..]);
    assert!(printed.ends_with(&hash_block("Next Challenge Hash", &third.last_challenge.unwrap())));
    assert!(third.records.starts_with(&parse(&old).records));

    let out = run(&dir, &["ptc", "third.ptau", "fourth.ptau", "-e=other text", "--allow-swap"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(parse(&dir.join("fourth.ptau")).contributions, 4);
    // and the challenge of the imported file is the one its record gives
    let out = run(&dir, &["ptec", "third.ptau"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(Blake2b512::digest(std::fs::read(dir.join("challenge")).unwrap())[..], third.last_challenge.unwrap()[..]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What cannot work is refused in words that name the file at fault, and nothing is written.
#[test]
fn what_cannot_be_exported_or_imported_is_refused() {
    let dir = scratch("refused");
    let (old, response) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"));
    let nothing_written = || assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    // options of a command that makes secrets, and a name where there is no place for one
    for option in ["-e=text", "--entropy=text", "--allow-swap"] {
        let said = refusal(&run(&dir, &["ptec", text(&old), option]));
        assert!(said.contains("`powersoftau export challenge` uses no secret"), "{said}");
        let said = refusal(&run(&dir, &["ptir", text(&old), text(&response), "new.ptau", option]));
        assert!(said.contains("`powersoftau import response` uses no secret"), "{said}");
    }
    let said = refusal(&run(&dir, &["ptec", text(&old), "--name=x"]));
    assert!(said.contains("no place for a name"), "{said}");
    let said = refusal(&run(&dir, &["ptec", text(&old), "--gpu"]));
    assert!(said.contains("run it without --gpu"), "{said}");
    let said = refusal(&run(&dir, &["ptir", text(&old), text(&response), "new.ptau", "--name="]));
    assert!(said.contains("name"), "{said}");
    nothing_written();

    // not the arguments of the command
    for arguments in [&["ptec"][..], &["ptec", "a", "b", "c"], &["ptir", "a", "b"], &["ptir", "a", "b", "c", "d"], &["powersoftau", "export", "a"], &["powersoftau", "import", "a", "b", "c"]] {
        let said = refusal(&run(&dir, arguments));
        assert!(said.contains("command not understood") && said.contains("powersoftau import response <powersoftau.ptau> <response> <new_powersoftau.ptau>"), "{said}");
    }

    // files that are not what the command needs: the message starts with the file at fault
    let other = repo("oracle/p03_fresh.response");
    let said = refusal(&run(&dir, &["ptir", text(&old), text(&other), "new.ptau"]));
    assert!(said.starts_with(&format!("[ERROR] ptau-native: {}: the response does not answer the challenge of this .ptau file", other.display())), "{said}");
    let smaller = repo("oracle/p01_fresh.response");
    let said = refusal(&run(&dir, &["ptir", text(&old), text(&smaller), "new.ptau"]));
    assert!(said.starts_with(&format!("[ERROR] ptau-native: {}: the response file has 1840 bytes: a response to this .ptau file has 3568", smaller.display())), "{said}");
    let said = refusal(&run(&dir, &["ptir", text(&response), text(&response), "new.ptau"]));
    assert!(said.starts_with(&format!("[ERROR] ptau-native: {}: ", response.display())) && said.contains(".ptau"), "{said}");
    let said = refusal(&run(&dir, &["ptec", text(&response)]));
    assert!(said.starts_with(&format!("[ERROR] ptau-native: {}: ", response.display())), "{said}");
    for arguments in [&["ptec", "absent.ptau"][..], &["ptir", "absent.ptau", text(&response), "new.ptau"], &["ptir", text(&old), "absent.response", "new.ptau"]] {
        let said = refusal(&run(&dir, arguments));
        assert!(said.contains("absent."), "{said}");
    }
    nothing_written();

    // a bad point: the response that holds it, the section and the index
    let mut bad = std::fs::read(&response).unwrap();
    bad[64 + 15 * 48 + 3 * 96] |= 0x40;
    std::fs::write(dir.join("bad.response"), &bad).unwrap();
    let said = refusal(&run(&dir, &["ptir", text(&old), "bad.response", "new.ptau"]));
    assert_eq!(said, "[ERROR] ptau-native: bad.response: tauG2: point 3 is not valid: it is the point at infinity\n");
    let mut bad = std::fs::read(&old).unwrap();
    let at = parse(&old).offsets[2] as usize + 96;
    bad.copy_within(at..at + 96, at + 96);
    std::fs::write(dir.join("bad.ptau"), &bad).unwrap();
    let said = refusal(&run(&dir, &["ptec", "bad.ptau"]));
    assert!(said.starts_with("[ERROR] ptau-native: bad.ptau: "), "{said}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A name that the new file cannot take is refused before the work: nothing is written, not
/// even the complete file under its temporary name.
#[test]
fn a_name_that_cannot_be_taken_is_refused_before_the_work() {
    let dir = scratch("name");
    let (old, response) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"));
    std::fs::create_dir(dir.join("taken")).unwrap();
    for (arguments, why) in [
        (&["ptec", text(&old), "taken"][..], "taken: is a directory"),
        (&["ptir", text(&old), text(&response), "taken"], "taken: is a directory"),
        (&["ptec", text(&old), "absent/challenge"], "absent: "),
        (&["ptir", text(&old), text(&response), "absent/new.ptau"], "absent: "),
    ] {
        let said = refusal(&run(&dir, arguments));
        assert!(said.starts_with("[ERROR] ptau-native: ") && said.contains(why), "{said}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{arguments:?}");
        assert_eq!(std::fs::read_dir(dir.join("taken")).unwrap().count(), 0);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without the `gpu` feature the option says so.
#[cfg(not(feature = "gpu"))]
#[test]
fn without_a_gpu_the_option_of_the_import_fails() {
    let dir = scratch("no-gpu");
    let out = run(&dir, &["ptir", text(&repo("ptau/p03_0001.ptau")), text(&repo("oracle/p03_chained.response")), "new.ptau", "--gpu"]);
    assert!(refusal(&out).contains("built without the GPU backend"));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With no GPU that the program can use, an import with `--gpu` still refuses a name that
/// cannot be taken in the same words, and fails for the GPU only when the files are good.
#[cfg(feature = "gpu")]
#[test]
fn a_name_that_cannot_be_taken_is_refused_before_the_gpu_is_opened() {
    let dir = scratch("gpu-unusable");
    let (old, response) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"));
    std::fs::create_dir(dir.join("taken")).unwrap();
    let without_a_device = |new: &str| {
        let mut program = Command::new(PROGRAM);
        program.args(["ptir", text(&old), text(&response), new, "--gpu"]).env("CUDA_VISIBLE_DEVICES", "");
        refusal(&program.current_dir(&dir).stdin(Stdio::null()).output().unwrap())
    };
    let said = without_a_device("taken");
    assert!(said.contains("taken: is a directory") && !said.contains("GPU"), "{said}");
    let said = without_a_device("new.ptau");
    assert!(said.starts_with("[ERROR] ptau-native: GPU: "), "{said}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(dir.join("taken")).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With `--gpu` the device decodes and validates every point of the sections, the program
/// says so with `-v`, and the file is the same file.
#[cfg(feature = "gpu")]
#[test]
fn with_gpu_the_import_says_that_the_gpu_validated_every_point() {
    let dir = scratch("gpu");
    let (old, response) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"));
    let out = run(&dir, &["ptir", text(&old), text(&response), "gpu.ptau", "--gpu", "-v"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.contains("[DEBUG] ptau-native: Points validated by the GPU: 40\n"), "{printed}");
    assert!(std::fs::read(dir.join("gpu.ptau")).unwrap() == std::fs::read(repo("ptau/p03_chained_imported.ptau")).unwrap());
    let out = run(&dir, &["ptir", text(&old), text(&response), "quiet.ptau", "--gpu"]);
    assert!(out.status.success() && !String::from_utf8(out.stdout).unwrap().contains("GPU"));
    // a bad point is refused in the words of the CPU
    let mut bad = std::fs::read(&response).unwrap();
    bad[64 + 7 * 48..][..48].fill(0);
    std::fs::write(dir.join("bad.response"), &bad).unwrap();
    let on_gpu = refusal(&run(&dir, &["ptir", text(&old), "bad.response", "new.ptau", "--gpu"]));
    let on_cpu = refusal(&run(&dir, &["ptir", text(&old), "bad.response", "new.ptau"]));
    assert_eq!(on_gpu, on_cpu);
    assert!(on_gpu.contains("tauG1: point 7 is not valid"), "{on_gpu}");
    std::fs::remove_dir_all(&dir).unwrap();
}
