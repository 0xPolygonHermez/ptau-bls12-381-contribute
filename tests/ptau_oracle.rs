//! Byte-for-byte comparison with snarkjs: a contribution to a `.ptau` file must write the file
//! that `snarkjs powersoftau contribute` wrote with the same operating-system bytes, the same
//! text and the same name (tools/gen_ptau_fixtures.sh).

use std::path::{Path, PathBuf};

use blake2::{Blake2b512, Digest};
use ptau_native::contribute_ptau::{check_files, contribute_ptau};
use ptau_native::rng::Rng;

/// The generator of tools/gen_ptau_fixtures.sh: fixed bytes and the text of the contribution.
fn fixed_rng(text: &str) -> Box<Rng> {
    let os_random: [u8; 64] = std::array::from_fn(|i| i as u8);
    Rng::from_entropy(&os_random, text)
}

fn blake2b(path: &Path) -> [u8; 64] {
    Blake2b512::digest(std::fs::read(path).unwrap()).into()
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

/// A contribution that snarkjs made: from `<from>.ptau` to `<to>.ptau`, with this text and name.
struct Made<'a> {
    from: &'a str,
    to: &'a str,
    text: &'a str,
    name: Option<&'a str>,
}

/// Makes the same contribution and compares with the file of snarkjs and with the challenges
/// that snarkjs exported from the two files.
fn compare(dir: &Path, scratch: &Path, made: &Made, threads: usize) {
    let Made { from, to, text, name } = *made;
    let old = dir.join(format!("{from}.ptau"));
    let expected = dir.join(format!("{to}.ptau"));
    let new = scratch.join(format!("{to}.ptau"));
    let mut rng = fixed_rng(text);
    let outcome = contribute_ptau(&old, &new, name, &mut rng, threads).unwrap_or_else(|e| panic!("{to}: {e}"));
    assert!(std::fs::read(&new).unwrap() == std::fs::read(&expected).unwrap(), "{to}: the file is not the one snarkjs wrote");
    assert_eq!(outcome.device_points, 0);
    // the GPU writes the same file and reports the same hashes
    #[cfg(feature = "gpu")]
    {
        let mut device = ptau_native::contribute::open_gpu().unwrap();
        let mut rng = fixed_rng(text);
        let on_gpu = ptau_native::contribute_ptau::contribute_ptau_on_gpu(&old, &new, name, &mut rng, threads, &mut device).unwrap_or_else(|e| panic!("{to}: {e}"));
        device.close().unwrap();
        assert!(std::fs::read(&new).unwrap() == std::fs::read(&expected).unwrap(), "{to}: the file of the GPU is not the one snarkjs wrote");
        let points = 5 * (1u64 << on_gpu.power);
        assert_eq!(on_gpu, ptau_native::contribute_ptau::PtauOutcome { device_points: points, ..outcome.clone() });
    }

    let challenge_before = dir.join(format!("{from}.challenge"));
    let challenge_after = dir.join(format!("{to}.challenge"));
    assert_eq!(outcome.challenge_hash, blake2b(&challenge_before), "{to}: challenge hash");
    assert_eq!(outcome.response_hash[..], std::fs::read(&challenge_after).unwrap()[..64], "{to}: response hash");
    assert_eq!(outcome.next_challenge_hash, blake2b(&challenge_after), "{to}: next challenge hash");
}

#[test]
fn the_files_of_the_repository() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau");
    let scratch = Scratch::new("oracle");
    let made = [
        Made { from: "p03_0000", to: "p03_0001", text: "first contributor", name: Some("one") },
        Made { from: "p03_0001", to: "p03_0002", text: "second contributor", name: Some("two") },
        Made { from: "p03_beacon", to: "p03_after_beacon", text: "after the beacon", name: Some("after") },
        Made { from: "p01_0000", to: "p01_0001", text: "first contributor", name: Some("one") },
        Made { from: "p01_0001", to: "p01_0002", text: "second contributor", name: Some("two") },
    ];
    for (i, made) in made.iter().enumerate() {
        compare(&dir, &scratch.0, made, [4, 1, 3][i % 3]);
    }
}

#[test]
fn a_prepared_file_gives_the_file_of_the_file_it_was_made_from() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau");
    let scratch = Scratch::new("prepared");
    let (plain, prepared) = (scratch.0.join("plain.ptau"), scratch.0.join("prepared.ptau"));
    let outcome = contribute_ptau(&dir.join("p03_0002.ptau"), &plain, None, &mut fixed_rng("third"), 2).unwrap();
    let other = contribute_ptau(&dir.join("p03_prepared.ptau"), &prepared, None, &mut fixed_rng("third"), 2).unwrap();
    let has_phase2 = |old: &str| check_files(&dir.join(old), &scratch.0.join("new.ptau"), None).unwrap().prepared;
    assert!(has_phase2("p03_prepared.ptau") && !has_phase2("p03_0002.ptau"));
    assert_eq!(other, outcome);
    assert_eq!(outcome.contributions, 3);
    assert!(std::fs::read(&plain).unwrap() == std::fs::read(&prepared).unwrap());
}

/// The part of the buffer of a hash state that no hash reads can hold anything: the
/// contribution is the same, and the new file differs in the copy of those bytes only.
#[test]
fn the_unused_bytes_of_a_hash_state_change_nothing_else() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau");
    let scratch = Scratch::new("unused");
    let mut old = std::fs::read(dir.join("p03_0001.ptau")).unwrap();
    let expected = std::fs::read(dir.join("p03_0002.ptau")).unwrap();
    // the state is the 216 bytes before the next challenge hash, which ends this record
    let state = old.len() - 8 - "\x01\x03one".len() - 64 - 216;
    assert_eq!(old[state + 200..state + 204], 112u32.to_le_bytes());
    for byte in &mut old[state + 112..state + 128] {
        *byte = !*byte;
    }
    let (changed, new) = (scratch.0.join("changed.ptau"), scratch.0.join("new.ptau"));
    std::fs::write(&changed, &old).unwrap();
    let outcome = contribute_ptau(&changed, &new, Some("two"), &mut fixed_rng("second contributor"), 2).unwrap();
    let new = std::fs::read(&new).unwrap();
    let different: Vec<usize> = (0..new.len()).filter(|&i| new[i] != expected[i]).collect();
    // the records of the new file start where those of the old one do
    assert_eq!(different, (state + 112..state + 128).collect::<Vec<_>>());
    assert_eq!(outcome.next_challenge_hash, blake2b(&dir.join("p03_0002.challenge")));
}

/// The files of `PTAU_FILES_DIR`, made by tools/gen_ptau_fixtures.sh with powers: for each
/// power, a contribution with the name "one", one without a name, and one to a file whose last
/// contribution came through `snarkjs powersoftau import response`.
#[test]
fn the_files_of_other_powers() {
    let Ok(dir) = std::env::var("PTAU_FILES_DIR") else {
        eprintln!("PTAU_FILES_DIR is not set: nothing compared");
        return;
    };
    let dir = Path::new(&dir);
    let scratch = Scratch::new("oracle-powers");
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut stems: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().into_string().unwrap().strip_suffix("_0000.ptau").map(str::to_owned))
        .collect();
    stems.sort();
    assert!(!stems.is_empty(), "{} has no files", dir.display());
    for stem in &stems {
        let file = |part: &str| format!("{stem}_{part}");
        let (new, first, second) = (file("0000"), file("0001"), file("0002"));
        let (imported, after_imported) = (file("imported"), file("imported_0002"));
        compare(dir, &scratch.0, &Made { from: &new, to: &first, text: "first contributor", name: Some("one") }, threads);
        compare(dir, &scratch.0, &Made { from: &first, to: &second, text: "second contributor", name: None }, threads);
        compare(dir, &scratch.0, &Made { from: &imported, to: &after_imported, text: "second contributor", name: None }, threads);
    }
    eprintln!("compared: {}", stems.join(" "));
}
