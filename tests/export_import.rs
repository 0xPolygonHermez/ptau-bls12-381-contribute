//! Byte-for-byte comparison with snarkjs of the two commands around a contribution to a
//! challenge: the challenge file that `snarkjs powersoftau export challenge` wrote from a
//! `.ptau` file, and the `.ptau` file that `snarkjs powersoftau import response` wrote from a
//! response (tools/gen_ptau_fixtures.sh).

use std::path::{Path, PathBuf};

use blake2::{Blake2b512, Digest};
use ptau_native::export_challenge::export_challenge;
use ptau_native::import_response::import_response;

fn blake2b(bytes: &[u8]) -> [u8; 64] {
    Blake2b512::digest(bytes).into()
}

/// A directory of this test's own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ptau-native-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Exports every `.ptau` file of `dir` that has a challenge of snarkjs next to it. Returns how
/// many were compared.
fn export_all(dir: &Path, scratch: &Path, threads: usize) -> usize {
    let mut compared = 0;
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()).collect();
    names.sort();
    for old in names.iter().filter(|path| path.extension().is_some_and(|e| e == "ptau")) {
        let expected = old.with_extension("challenge");
        if !expected.exists() {
            continue;
        }
        let name = old.file_stem().unwrap().to_str().unwrap();
        let challenge = scratch.join(format!("{name}.challenge"));
        let exported = export_challenge(old, &challenge, threads).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (ours, theirs) = (std::fs::read(&challenge).unwrap(), std::fs::read(&expected).unwrap());
        assert!(ours == theirs, "{name}: the challenge is not the one snarkjs exported");
        assert_eq!(exported.challenge_hash, blake2b(&theirs), "{name}: challenge hash");
        assert_eq!(exported.last_response_hash[..], theirs[..64], "{name}: last response hash");
        compared += 1;
    }
    compared
}

#[test]
fn the_challenges_of_the_files_of_the_repository() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau");
    let scratch = Scratch::new("export");
    // every file with its challenge next to it: new, contributed to, after a beacon
    assert_eq!(export_all(&dir, &scratch.0, 1), 8);
    assert_eq!(export_all(&dir, &scratch.0, 5), 8);
}

/// An import that snarkjs made: of `<response>` into `<from>.ptau`, which gave `<to>.ptau`.
struct Imported<'a> {
    from: &'a str,
    response: PathBuf,
    to: &'a str,
    name: Option<&'a str>,
}

/// Makes the same import and compares the file with the one of snarkjs, and the hashes with
/// the response and with the challenge that snarkjs exported from its file, if it is there.
fn import_and_compare(dir: &Path, scratch: &Path, imported: &Imported, threads: usize) {
    let Imported { from, ref response, to, name } = *imported;
    let new = scratch.join(format!("{to}.ptau"));
    let outcome = import_response(&dir.join(format!("{from}.ptau")), response, &new, name, threads).unwrap_or_else(|e| panic!("{to}: {e}"));
    let expected = std::fs::read(dir.join(format!("{to}.ptau"))).unwrap();
    assert!(std::fs::read(&new).unwrap() == expected, "{to}: the file is not the one snarkjs wrote");
    let response = std::fs::read(response).unwrap();
    assert_eq!(outcome.challenge_hash[..], response[..64], "{to}: challenge hash");
    assert_eq!(outcome.response_hash, blake2b(&response), "{to}: response hash");
    assert_eq!(outcome.device_points, 0);
    #[cfg(feature = "gpu")]
    {
        let on_gpu = scratch.join(format!("{to}-gpu.ptau"));
        let mut device = ptau_native::contribute::open_gpu().unwrap();
        let from = dir.join(format!("{from}.ptau"));
        let same = ptau_native::import_response::import_response_on_gpu(&from, &imported.response, &on_gpu, name, threads, &mut device).unwrap();
        device.close().unwrap();
        assert!(std::fs::read(&on_gpu).unwrap() == expected, "{to}: the file of the GPU is not the one snarkjs wrote");
        assert_eq!((same.challenge_hash, same.response_hash, same.next_challenge_hash), (outcome.challenge_hash, outcome.response_hash, outcome.next_challenge_hash));
        assert!(same.device_points > 0);
    }
    // the next challenge, from the file just written
    let challenge = scratch.join(format!("{to}.challenge"));
    let exported = export_challenge(&new, &challenge, threads).unwrap_or_else(|e| panic!("{to}: {e}"));
    assert_eq!(exported.challenge_hash, outcome.next_challenge_hash, "{to}: next challenge hash");
    assert_eq!(exported.last_response_hash, outcome.response_hash, "{to}: the hash the record gives");
    let theirs = dir.join(format!("{to}.challenge"));
    if theirs.exists() {
        assert!(std::fs::read(&challenge).unwrap() == std::fs::read(&theirs).unwrap(), "{to}: the challenge is not the one snarkjs exported");
    }
}

#[test]
fn the_responses_of_the_repository() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau");
    let responses = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle");
    let scratch = Scratch::new("import");
    for threads in [1, 3] {
        for power in ["p01", "p03"] {
            let fresh = Imported { from: &format!("{power}_0000"), response: responses.join(format!("{power}_fresh.response")), to: &format!("{power}_fresh_imported"), name: Some("fresh") };
            import_and_compare(&dir, &scratch.0, &fresh, threads);
            let chained = Imported { from: &format!("{power}_0001"), response: responses.join(format!("{power}_chained.response")), to: &format!("{power}_chained_imported"), name: None };
            import_and_compare(&dir, &scratch.0, &chained, threads);
        }
    }
}

/// The files of `PTAU_FILES_DIR`, made by `tools/gen_ptau_fixtures.sh <snarkjs> <dir> <power>...`:
/// at each power the challenges of five files, and the import of `imported.response`.
#[test]
fn the_files_of_larger_powers() {
    let Some(dir) = std::env::var_os("PTAU_FILES_DIR").map(PathBuf::from) else {
        println!("PTAU_FILES_DIR is not set: nothing compared");
        return;
    };
    let threads = std::thread::available_parallelism().unwrap().get();
    let scratch = Scratch::new("export-import-large");
    assert!(export_all(&dir, &scratch.0, threads) > 0, "no file with its challenge in PTAU_FILES_DIR");
    let mut imports = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let response = entry.unwrap().path();
        let Some(power) = response.file_name().unwrap().to_str().unwrap().strip_suffix("_imported.response") else { continue };
        let imported = Imported { from: &format!("{power}_0000"), response: response.clone(), to: &format!("{power}_imported"), name: Some("one") };
        import_and_compare(&dir, &scratch.0, &imported, threads);
        imports += 1;
    }
    assert!(imports > 0, "no response in PTAU_FILES_DIR");
}
