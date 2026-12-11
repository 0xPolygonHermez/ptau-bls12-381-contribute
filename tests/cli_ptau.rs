//! The program itself on `.ptau` files: what it prints, what it asks, and what it refuses before
//! asking anything.

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ptau_native::ptau::{self, Ptau};

const PROGRAM: &str = env!("CARGO_BIN_EXE_ptau-native");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau").join(name)
}

fn parse(path: &Path) -> Ptau {
    ptau::read(&mut Cursor::new(std::fs::read(path).unwrap())).unwrap()
}

/// An empty directory of its own for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-ptau-{name}"));
    let _ = std::fs::remove_dir_all(&dir); // what a failed run left
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the program with nothing to read: a run that asks for the text fails for the lack of it.
/// `--allow-swap` so that the test does not depend on whether the machine has swap space.
fn run(arguments: &[&str], old: &Path, new: &Path, options: &[&str]) -> Output {
    Command::new(PROGRAM).args(arguments).arg(old).arg(new).args(options).arg("--allow-swap").stdin(Stdio::null()).output().unwrap()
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

/// The hash printed under `title`, as bytes.
fn printed_hash(printed: &str, title: &str) -> Vec<u8> {
    let after = printed.split_once(title).unwrap_or_else(|| panic!("no `{title}` in:\n{printed}")).1;
    let digits: String = after.lines().skip(1).take(4).flat_map(|line| line.chars().filter(char::is_ascii_hexdigit)).collect();
    hex::decode(digits).unwrap()
}

#[test]
fn a_contribution_prints_the_hashes_of_the_new_file() {
    let dir = scratch("good");
    let old = fixture("p03_0002.ptau");
    let new = dir.join("new.ptau");
    let out = run(&["powersoftau", "contribute"], &old, &new, &["--name=a name", "-e=some text"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    let (before, after) = (parse(&old), parse(&new));
    assert_eq!(after.contributions, 3);
    // the three hashes and nothing else, in the lines of snarkjs under the name of this program
    let hashes = [
        hash_block("Current Challenge Hash", &before.last_challenge.unwrap()),
        hash_block("Contribution Response Hash imported", &after.last_response_hash().unwrap()),
        hash_block("Next Challenge Hash", &after.last_challenge.unwrap()),
    ];
    assert_eq!(printed, hashes.concat());
    // the records before are kept, and the name is in the new one
    assert!(after.records.starts_with(&before.records));
    assert!(after.records[before.records.len()..].ends_with(b"\x01\x06a name"));

    // the short command, on the new file; the same text gives other secrets
    let (third, fourth) = (dir.join("third.ptau"), dir.join("fourth.ptau"));
    for path in [&third, &fourth] {
        let out = run(&["ptc"], &new, path, &["-n=x", "--entropy=some text", "-t=2"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    assert_eq!(parse(&third).contributions, 4);
    assert!(std::fs::read(&third).unwrap() != std::fs::read(&fourth).unwrap(), "two contributions with the same secrets");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `powersoftau challenge contribute` prints the three hashes that snarkjs prints for it, and
/// with `-v` its progress in the words of snarkjs.
#[test]
fn a_contribution_to_a_challenge_prints_its_hashes() {
    use blake2::{Blake2b512, Digest};
    let dir = scratch("challenge");
    let challenge = fixture("p03_0002.challenge");
    let response = dir.join("response");
    let bytes = std::fs::read(&challenge).unwrap();
    let hashes = |response: &Path| {
        [
            hash_block("Claimed Previous Response Hash", &bytes[..64]),
            hash_block("Current Challenge Hash", &Blake2b512::digest(&bytes)),
            hash_block("Contribution Response Hash", &Blake2b512::digest(std::fs::read(response).unwrap())),
        ]
        .concat()
    };
    let out = run(&["powersoftau", "challenge", "contribute", "bls12381"], &challenge, &response, &["-e=some text"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), hashes(&response));

    let out = run(&["ptcc", "bls12381"], &challenge, &response, &["-e=some text", "-v"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    let progress = [
        "Power to tau size: 3".to_string(),
        format!("Hashing challenge 0/{}", bytes.len()),
        "Applying key tauG1: 0/15".to_string(),
        "Applying key tauG2: 0/8".to_string(),
        "Applying key alphaTauG1: 0/8".to_string(),
        "Applying key betaTauG1: 0/8".to_string(),
        "Applying key betaG2: 0/1".to_string(),
    ]
    .map(|text| format!("[DEBUG] ptau-native: {text}\n"))
    .concat();
    let written = format!("[DEBUG] ptau-native: Response written to {}\n", response.display());
    assert_eq!(printed, [progress, hashes(&response), written].concat());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With `-v` the program also prints its progress, a line for each chunk of a section as
/// snarkjs words them, and what it knows of the contribution. The hashes are the same lines.
#[test]
fn a_verbose_contribution_prints_its_progress() {
    let dir = scratch("verbose");
    let old = fixture("p03_0002.ptau");
    let new = dir.join("new.ptau");
    for option in ["-v", "--verbose"] {
        let out = run(&["powersoftau", "contribute"], &old, &new, &["-e=some text", option]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let printed = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = printed.lines().filter_map(|line| line.strip_prefix("[DEBUG] ptau-native: ")).collect();
        let written = format!("New file written to {}", new.display());
        let expected = [
            "processing: tauG1: 0/15",
            "processing: tauG2: 0/8",
            "processing: alphaTauG1: 0/8",
            "processing: betaTauG1: 0/8",
            "processing: betaG2: 0/1",
            "Power: 3",
            "Contribution: #3",
            &written,
        ];
        assert_eq!(lines, expected, "{printed}");
        let after = parse(&new);
        assert_eq!(printed_hash(&printed, "Current Challenge Hash"), parse(&old).last_challenge.unwrap());
        assert_eq!(printed_hash(&printed, "Contribution Response Hash imported"), after.last_response_hash().unwrap());
        assert_eq!(printed_hash(&printed, "Next Challenge Hash"), after.last_challenge.unwrap());
        assert!(printed.ends_with(&format!("[DEBUG] ptau-native: {written}\n")), "{printed}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_text_is_asked_for_when_it_is_not_given() {
    let dir = scratch("asked");
    let new = dir.join("new.ptau");
    let mut child = Command::new(PROGRAM)
        .arg("ptc")
        .arg(fixture("p03_0000.ptau"))
        .arg(&new)
        .args(["--allow-swap", "-v"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // an empty line is asked again
    child.stdin.take().unwrap().write_all(b"\ntyped text\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    assert_eq!(printed.matches("Enter a random text. (Entropy): ").count(), 2, "{printed}");
    assert!(printed.contains("Contribution: #1\n"));
    // without a name the record has no parameters
    let after = parse(&new);
    assert_eq!((after.contributions, &after.records[after.records.len() - 8..]), (1, &[0u8; 8][..]));

    // with nothing to read, there is no contribution
    let other = dir.join("other.ptau");
    let out = run(&["ptc"], &fixture("p03_0000.ptau"), &other, &[]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("no random text"));
    assert!(!other.exists() && !other.with_extension("ptau.partial").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// In a file with sections of more than one chunk, the lines of progress count the points done
/// before each chunk, in the first pass and, from the second chunk on, in the second. Needs a
/// file of power 16 or more in `PTAU_FILES_DIR` (tools/gen_ptau_fixtures.sh).
#[test]
fn the_progress_counts_the_points_of_each_chunk() {
    const CHUNK: u64 = 1 << 16; // the points the CPU takes at a time
    let found = std::env::var("PTAU_FILES_DIR").ok().and_then(|dir| {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()).collect();
        files.sort();
        files.into_iter().find(|path| path.to_string_lossy().ends_with("_0001.ptau") && parse(path).power >= 16)
    });
    let Some(old) = found else {
        eprintln!("PTAU_FILES_DIR has no file of power 16 or more: nothing compared");
        return;
    };
    let dir = scratch("progress");
    let out = run(&["ptc"], &old, &dir.join("new.ptau"), &["-e=text", "-v"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    let n = 1u64 << parse(&old).power;
    let sections = [("tauG1", 2 * n - 1), ("tauG2", n), ("alphaTauG1", n), ("betaTauG1", n), ("betaG2", 1)];
    let mut expected = Vec::new();
    for (name, points) in sections {
        expected.extend((0..points).step_by(CHUNK as usize).map(|done| format!("processing: {name}: {done}/{points}")));
    }
    for (name, points) in sections {
        expected.extend((CHUNK..points).step_by(CHUNK as usize).map(|done| format!("Hashing {name}: {done}")));
    }
    let progress: Vec<&str> =
        printed.lines().filter_map(|line| line.strip_prefix("[DEBUG] ptau-native: ")).filter(|line| line.starts_with("processing") || line.starts_with("Hashing")).collect();
    assert_eq!(progress, expected);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What can be seen without the text is refused before the text is asked for, and nothing is
/// written.
#[test]
fn a_run_that_cannot_work_fails_before_it_asks() {
    let dir = scratch("refused");
    let new = dir.join("new.ptau");
    let good = fixture("p03_0002.ptau");
    let long_name = format!("--name={}", "n".repeat(65));
    let cases: [(PathBuf, &[&str], &str); 6] = [
        (fixture("p03_0002.challenge"), &[], "not a .ptau file"),
        (fixture("p03_reduced.ptau"), &[], "reduced"),
        (dir.join("absent.ptau"), &[], "absent.ptau"),
        (good.clone(), &[&long_name], "name"),
        (good.clone(), &["--name="], "name"),
        (good.clone(), &["--unknown"], "not understood"),
    ];
    for (old, options, word) in cases {
        let out = run(&["ptc"], &old, &new, options);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains(word), "{options:?}: {said}");
        assert!(out.stdout.is_empty(), "{options:?}: {}", String::from_utf8_lossy(&out.stdout));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{options:?}");
    }
    // one file name is not a command
    let out = Command::new(PROGRAM).arg("ptc").arg(&good).stdin(Stdio::null()).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("Usage"));
    // a response file has no name in it
    let challenge = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle/p03_fresh.challenge");
    let out = run(&["ptcc", "bls12381"], &challenge, &dir.join("response"), &["--name=x", "-e=x"]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("name"));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_bad_point_is_reported_and_nothing_is_written() {
    let dir = scratch("point");
    let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
    let mut bytes = std::fs::read(fixture("p03_0002.ptau")).unwrap();
    let at = parse(&fixture("p03_0002.ptau")).offsets[2] as usize + 5 * 96;
    bytes[at..at + 96].fill(0);
    std::fs::write(&old, &bytes).unwrap();
    let out = run(&["ptc"], &old, &new, &["-e=text"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("alphaTauG1: point 5 is not valid: it is the point at infinity"), "{said}");
    assert!(out.stdout.is_empty());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    // valid points that are not those of the record
    let good = std::fs::read(fixture("p03_0002.ptau")).unwrap();
    bytes[at..at + 96].copy_from_slice(&good[at + 96..at + 192]);
    std::fs::write(&old, &bytes).unwrap();
    let out = run(&["ptc"], &old, &new, &["-e=text"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("does not hold the points that its last contribution recorded"), "{said}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file with the sections of `prepare phase2` takes a contribution, and the program says, as
/// snarkjs does, that they are not in the new file.
#[test]
fn a_prepared_file_is_warned_about() {
    let dir = scratch("prepared");
    let new = dir.join("new.ptau");
    let out = run(&["ptc"], &fixture("p03_prepared.ptau"), &new, &["-e=text"]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stderr).contains("prepare phase2 again"));
    assert!(!parse(&new).prepared);
    let out = run(&["ptc"], &fixture("p03_0002.ptau"), &new, &["-e=text"]);
    assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("phase2"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same for what is wrong with the files and not with their content: nothing is asked and
/// nothing is created.
#[test]
fn files_that_cannot_be_used_are_refused_before_it_asks() {
    let dir = scratch("files");
    let good = dir.join("old.ptau");
    std::fs::copy(fixture("p03_0002.ptau"), &good).unwrap();
    let refused = |old: &Path, new: &Path, word: &str| {
        let before = std::fs::read_dir(&dir).unwrap().count();
        let out = run(&["ptc"], old, new, &[]);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains(word), "{word}: {said}");
        assert!(out.stdout.is_empty(), "{word}: {}", String::from_utf8_lossy(&out.stdout));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), before, "{word}");
    };
    refused(&good, &good, "same file");
    refused(&good, &dir.join("absent/new.ptau"), "absent");
    refused(&good, &good.join("new.ptau"), "old.ptau");
    refused(&good, &dir, "is a directory");
    refused(&good, &dir.join("new/"), "not the name of a file");
    refused(&good, Path::new(""), "not the name of a file");
    let partial = dir.join("new.ptau.partial");
    std::fs::write(&partial, b"the output of another run").unwrap();
    refused(&good, &dir.join("new.ptau"), "new.ptau.partial already exists");
    std::fs::remove_file(&partial).unwrap();

    // a public key of the last record with a coordinate that is not smaller than p
    let mut bytes = std::fs::read(&good).unwrap();
    let key = bytes.len() - 8 - 5 - 64 - 216 - 1152;
    bytes[key..key + 48].fill(0xff);
    let bad_key = dir.join("bad_key.ptau");
    std::fs::write(&bad_key, &bytes).unwrap();
    refused(&bad_key, &dir.join("new.ptau"), "a public key is not valid");

    for threads in ["-t=0", "-t=4097", "-t=18446744073709551615", "-t=many"] {
        let out = run(&["ptc"], &good, &dir.join("new.ptau"), &[threads, "-e=text"]);
        assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("threads"), "{threads}");
        assert!(!dir.join("new.ptau").exists());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A typed text that the program cannot take whole and unchanged is refused: nothing of it is
/// used, and nothing is written.
#[test]
fn a_typed_text_that_cannot_be_used_is_refused() {
    let dir = scratch("typed");
    let new = dir.join("new.ptau");
    let typed = |text: &[u8]| {
        let mut command = Command::new(PROGRAM);
        command.arg("ptc").arg(fixture("p03_0000.ptau")).arg(&new).arg("--allow-swap");
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(text).unwrap();
        child.wait_with_output().unwrap()
    };
    let longest = [vec![b'x'; 4096], b"\n".to_vec()].concat();
    assert!(typed(&longest).status.success());
    std::fs::remove_file(&new).unwrap();
    for (text, word) in [([vec![b'x'; 4097], b"\n".to_vec()].concat(), "longer than 4096 bytes"), (b"caf\xe9\n".to_vec(), "valid UTF-8")] {
        let out = typed(&text);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains(word), "{word}: {said}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{word}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The library of tests/fixed_getrandom.c, compiled once.
#[cfg(target_os = "linux")]
fn fixed_randomness() -> &'static Path {
    static LIBRARY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    LIBRARY.get_or_init(|| {
        let library = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fixed_getrandom-{}.so", std::process::id()));
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixed_getrandom.c");
        let compiler = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        let built = Command::new(&compiler).args(["-shared", "-fPIC", "-o"]).arg(&library).arg(&source).output();
        let built = built.unwrap_or_else(|e| panic!("the C compiler `{compiler}` is needed for this test: {e}"));
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        library
    })
}

/// The program with the randomness of the system fixed, and `typed` on its standard input.
#[cfg(target_os = "linux")]
fn run_fixed(old: &Path, new: &Path, options: &[&str], typed: &[u8]) -> Output {
    let mut command = Command::new(PROGRAM);
    command.arg("ptc").arg(old).arg(new).args(options).arg("--allow-swap").env("LD_PRELOAD", fixed_randomness());
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(typed).unwrap();
    child.wait_with_output().unwrap()
}

/// With the randomness of the system that snarkjs had for the fixtures, the program writes
/// their bytes: the text of the option or the text typed reaches the secrets whole, and
/// nothing else does.
#[cfg(target_os = "linux")]
#[test]
fn with_the_randomness_of_snarkjs_the_program_writes_the_file_of_snarkjs() {
    let dir = scratch("fixed");
    let new = dir.join("new.ptau");
    let same = |out: Output, expected: &str, how: &str| {
        assert!(out.status.success(), "{how}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(std::fs::read(&new).unwrap() == std::fs::read(fixture(expected)).unwrap(), "{how}: not the file of snarkjs");
        String::from_utf8(out.stdout).unwrap()
    };
    let printed = same(run_fixed(&fixture("p03_0000.ptau"), &new, &["--name=one", "-e=first contributor"], b""), "p03_0001.ptau", "option");
    assert!(!printed.contains("Entropy"));
    // typed, with the line ending of a terminal that sends two characters
    let printed = same(run_fixed(&fixture("p03_0001.ptau"), &new, &["--name=two"], b"second contributor\r\n"), "p03_0002.ptau", "typed");
    assert_eq!(printed.matches("Entropy").count(), 1);
    // an empty text is no text: the program asks, as snarkjs does
    let printed = same(run_fixed(&fixture("p03_0001.ptau"), &new, &["--name=two", "-e="], b"second contributor\n"), "p03_0002.ptau", "empty option");
    assert_eq!(printed.matches("Entropy").count(), 1);
    // and another text gives another file
    let out = run_fixed(&fixture("p03_0001.ptau"), &new, &["--name=two", "-e=second contributos"], b"");
    assert!(out.status.success() && std::fs::read(&new).unwrap() != std::fs::read(fixture("p03_0002.ptau")).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// While the program waits for the text it has already closed itself: no core file, and no
/// access to its memory for other processes of the same user.
#[cfg(target_os = "linux")]
#[test]
fn the_process_is_protected_before_it_asks() {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let dir = scratch("protected");
    let new = dir.join("new.ptau");
    let mut command = Command::new(PROGRAM);
    command.arg("ptc").arg(fixture("p03_0000.ptau")).arg(&new).arg("--allow-swap");
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // the prompt has no end of line: read it byte by byte
    let mut stdout = child.stdout.take().unwrap();
    let mut prompt = Vec::new();
    let mut byte = [0u8; 1];
    while !prompt.ends_with(b"(Entropy): ") {
        assert_eq!(stdout.read(&mut byte).unwrap(), 1, "the program ended before it asked");
        prompt.push(byte[0]);
    }
    let process = format!("/proc/{}", child.id());
    let limits = std::fs::read_to_string(format!("{process}/limits")).unwrap();
    let core: Vec<&str> = limits.lines().find(|line| line.starts_with("Max core file size")).unwrap().split_whitespace().collect();
    assert_eq!(core[4..6], ["0", "0"], "{limits}");
    // the files of a process that cannot be dumped belong to root
    if std::fs::metadata("/proc/self").unwrap().uid() != 0 {
        assert_eq!(std::fs::metadata(format!("{process}/mem")).unwrap().uid(), 0);
    }
    child.stdin.take().unwrap().write_all(b"typed text\n").unwrap();
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The records of the old file stay in memory, so they count for the memory that must fit under
/// the limit on locked memory before the program locks it: with a limit that is enough for a
/// file with one record and not for one with 8 MiB of them, the first is locked and the second
/// runs without the lock, and says so.
#[cfg(target_os = "linux")]
#[test]
fn the_records_count_for_the_memory_that_is_locked() {
    const LIMIT_KIB: &str = "71680"; // 70 MiB: the program with one thread is given 68
    let limited = |arguments: &[&std::ffi::OsStr]| {
        let script = format!("ulimit -l {LIMIT_KIB} && exec \"$0\" \"$@\"");
        Command::new("sh").args(["-c", &script, PROGRAM]).args(arguments).stdin(Stdio::null()).output().unwrap()
    };
    if !Command::new("sh").args(["-c", &format!("ulimit -l {LIMIT_KIB}")]).status().unwrap().success() {
        eprintln!("the limit on locked memory of this machine is below 70 MiB: nothing compared");
        return;
    }
    let dir = scratch("records");
    let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
    let options = ["-e=text", "-t=1", "--allow-swap"].map(std::ffi::OsStr::new);
    let run = |old: &Path| limited(&[&[std::ffi::OsStr::new("ptc"), old.as_os_str(), new.as_os_str()][..], &options[..]].concat());

    let one = fixture("p03_0001.ptau");
    let out = run(&one);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !said.contains("swap"), "one record: {said}");

    // the same file with its record 4,000 times
    let bytes = std::fs::read(&one).unwrap();
    let ptau = parse(&one);
    let records_at = bytes.len() - ptau.records.len();
    let mut many = bytes[..records_at - 12].to_vec();
    many.extend(((4 + 4000 * ptau.records.len()) as u64).to_le_bytes());
    many.extend(4000u32.to_le_bytes());
    many.extend(ptau.records.repeat(4000));
    std::fs::write(&old, &many).unwrap();
    let out = run(&old);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && said.contains("swap"), "4,000 records: {said}");
    assert_eq!(parse(&new).contributions, 4001);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With `--gpu` the device multiplies every point, and the program says so; without it the
/// program does not mention a GPU.
#[cfg(feature = "gpu")]
#[test]
fn with_gpu_the_program_says_that_the_gpu_multiplied_every_point() {
    let dir = scratch("gpu");
    let old = fixture("p03_0001.ptau");
    let printed = |new: &str, options: &[&str]| {
        let out = run(&["ptc"], &old, &dir.join(new), options);
        assert!(out.status.success() && dir.join(new).exists(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    let on_gpu = printed("gpu.ptau", &["-e=text", "--gpu", "-v"]);
    assert!(on_gpu.contains("[DEBUG] ptau-native: Points multiplied by the GPU: 40\n"), "{on_gpu}");
    let on_cpu = printed("cpu.ptau", &["-e=text", "-v"]);
    assert!(!on_cpu.contains("GPU"), "{on_cpu}");
    // without `-v` the program prints the hashes alone
    assert!(!printed("quiet.ptau", &["-e=text", "--gpu"]).contains("GPU"));
    std::fs::remove_dir_all(&dir).unwrap();
}
