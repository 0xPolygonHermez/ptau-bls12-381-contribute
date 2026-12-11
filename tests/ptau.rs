//! The reader of `.ptau` files against files written by snarkjs (tools/gen_ptau_fixtures.sh):
//! what it reads must agree with the challenge that snarkjs exports from the same file, and a
//! file that is not what a contribution expects must be refused.

use std::io::Cursor;

use blake2::{Blake2b512, Digest};
use ptau_native::blake2b::{Blake2b, ResponseHash};
use ptau_native::contribute_ptau::contribute_ptau;
use ptau_native::curve::{Group, G1, G2};
use ptau_native::format::{sections, GroupId};
use ptau_native::ptau::{first_challenge_hash, read, Ptau, PtauError};
use ptau_native::rng::Rng;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/ptau/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn parse(bytes: &[u8]) -> Result<Ptau, PtauError> {
    read(&mut Cursor::new(bytes))
}

fn blake2b(bytes: &[u8]) -> [u8; 64] {
    Blake2b512::digest(bytes).into()
}

/// The points of a section, each decoded from LEM and written in U.
fn section_in_u<G: Group>(lem: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; lem.len()];
    for (from, to) in lem.chunks_exact(G::POINT).zip(out.chunks_exact_mut(G::POINT)) {
        G::to_u(&G::from_lem(from).expect("a point of snarkjs is canonical"), to);
    }
    out
}

/// A walk of the container that shares no code with the reader: (number, start of the 12-byte
/// head, size) of every section.
fn walk(bytes: &[u8]) -> Vec<(u32, usize, usize)> {
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let mut at = 12;
    let mut list = Vec::new();
    for _ in 0..count {
        let number = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let size = u64::from_le_bytes(bytes[at + 4..at + 12].try_into().unwrap()) as usize;
        list.push((number, at, size));
        at += 12 + size;
    }
    assert_eq!(at, bytes.len(), "the fixture ends with its last section");
    list
}

/// `snarkjs powersoftau import response` feeds the response hash in calls of 2^24 bytes of
/// points (8,388,576 bytes of C). The state it leaves in a record is the one that this cut
/// gives, and it is the state of the same file made by `snarkjs powersoftau contribute` but
/// for the part of the buffer that no hash reads.
#[test]
fn the_record_of_an_imported_response_is_the_other_cut_of_the_same_hash() {
    const IMPORT_UPDATE_BYTES: usize = (1 << 24) / 96 * 48;
    let Ok(dir) = std::env::var("PTAU_FILES_DIR") else {
        eprintln!("PTAU_FILES_DIR is not set: nothing compared");
        return;
    };
    let mut differ = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let Some(stem) = name.strip_suffix("_imported.ptau") else { continue };
        let load = |name: String| std::fs::read(format!("{dir}/{name}")).unwrap();
        let (imported, contributed, new) = (load(format!("{stem}_imported.ptau")), load(format!("{stem}_0001.ptau")), load(format!("{stem}_0000.ptau")));
        let ptau = parse(&imported).unwrap();
        let state_of = |bytes: &[u8]| -> Vec<u8> { records_of(&split(bytes)[6].1).pop().unwrap()[FIXED - 64 - 216..FIXED - 64].to_vec() };

        let mut hash = Blake2b::new();
        hash.update(&first_challenge_hash(parse(&new).unwrap().power));
        for (s, &offset) in sections(ptau.power).iter().zip(&ptau.offsets) {
            let lem = &imported[offset as usize..offset as usize + s.points as usize * s.uncompressed_point()];
            let c = match s.group {
                GroupId::G1 => section_in_c::<G1>(lem),
                GroupId::G2 => section_in_c::<G2>(lem),
            };
            c.chunks(IMPORT_UPDATE_BYTES).for_each(|call| hash.update(call));
        }
        let (state, other) = (state_of(&imported), state_of(&contributed));
        assert!(hash.partial()[..] == state[..], "{stem}: the state of an imported response");

        // the two files: the same bytes but for the end of that buffer
        let waiting = u32::from_le_bytes(state[200..204].try_into().unwrap()) as usize;
        assert_eq!(state[..waiting], other[..waiting], "{stem}");
        assert_eq!(state[128..], other[128..], "{stem}");
        let different: Vec<usize> = (0..imported.len()).filter(|&i| imported[i] != contributed[i]).collect();
        assert!(different.len() <= 128 - waiting, "{stem}: {} bytes", different.len());
        if !different.is_empty() {
            differ.push(stem.to_owned());
        }
    }
    differ.sort();
    eprintln!("the two files differ at: {}", differ.join(" "));
}

/// Bytes of a record before its type.
const FIXED: usize = 3 * G1::POINT + 2 * G2::POINT + 1152 + 216 + 64;

/// Where the content of a section starts.
fn content(bytes: &[u8], number: u32) -> usize {
    walk(bytes).iter().find(|s| s.0 == number).unwrap().1 + 12
}

#[test]
fn agrees_with_the_challenge_snarkjs_exports() {
    let files = [("p03_0000", 0), ("p03_0001", 1), ("p03_0002", 2), ("p03_beacon", 3), ("p03_after_beacon", 4), ("p01_0000", 0), ("p01_0001", 1), ("p01_0002", 2)];
    for (name, contributions) in files {
        let bytes = fixture(&format!("{name}.ptau"));
        let challenge = fixture(&format!("{name}.challenge"));
        let ptau = parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(ptau.power, name[1..3].parse::<u32>().unwrap(), "{name}");
        assert_eq!(ptau.contributions, contributions, "{name}");
        assert!(!ptau.prepared, "{name}");
        assert_eq!(ptau.last_challenge.is_none(), contributions == 0, "{name}");

        // the challenge hash a contribution answers is the hash of the exported challenge
        let hash = ptau.last_challenge.unwrap_or_else(|| first_challenge_hash(ptau.power));
        assert_eq!(hash, blake2b(&challenge), "{name}: challenge hash");

        // and the points are the points of that challenge, in the same order
        let mut at = 64;
        for (s, &offset) in sections(ptau.power).iter().zip(&ptau.offsets) {
            let size = s.points as usize * s.uncompressed_point();
            let lem = &bytes[offset as usize..offset as usize + size];
            let in_u = match s.group {
                GroupId::G1 => section_in_u::<G1>(lem),
                GroupId::G2 => section_in_u::<G2>(lem),
            };
            assert!(in_u == challenge[at..at + size], "{name}: {}", s.name);
            at += size;
        }
        assert_eq!(at, challenge.len(), "{name}");
    }
}

#[test]
fn first_challenge_hash_is_the_hash_of_a_new_challenge() {
    for power in [1, 2, 3, 5, 8] {
        let path = format!("{}/tests/oracle/p{power:02}_fresh.challenge", env!("CARGO_MANIFEST_DIR"));
        assert_eq!(first_challenge_hash(power), blake2b(&std::fs::read(path).unwrap()), "power {power}");
    }
}

#[test]
fn a_prepared_file_reads_as_the_file_it_was_made_from() {
    let prepared = parse(&fixture("p03_prepared.ptau")).unwrap();
    let plain = parse(&fixture("p03_0002.ptau")).unwrap();
    assert!(prepared.prepared);
    assert!(!plain.prepared);
    assert_eq!(prepared.offsets, plain.offsets);
    assert_eq!(prepared.power, plain.power);
    assert_eq!(prepared.contributions, plain.contributions);
    assert_eq!(prepared.records, plain.records);
    assert_eq!(prepared.last_challenge, plain.last_challenge);
}

#[test]
fn a_reduced_file_is_refused() {
    match parse(&fixture("p03_reduced.ptau")) {
        Err(PtauError::Reduced { power: 2, ceremony_power: 3 }) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_truncated_file_is_refused() {
    let bytes = fixture("p03_0002.ptau");
    for length in 0..bytes.len() {
        assert!(parse(&bytes[..length]).is_err(), "the first {length} bytes were accepted");
    }
}

#[test]
fn no_change_of_one_byte_makes_the_reader_fail_badly() {
    // every byte outside the points: the reader answers, whatever it answers
    let bytes = fixture("p03_beacon.ptau");
    let records = content(&bytes, 7);
    let size = walk(&bytes).iter().find(|s| s.0 == 7).unwrap().2;
    let heads: Vec<usize> = walk(&bytes).iter().flat_map(|s| s.1..s.1 + 12).collect();
    // where the next challenge hash of the last record is: an accepted change does not move it
    let last = records + size - records_of(&bytes[records..records + size]).last().unwrap().len() + FIXED - 64;
    let positions = (0..12).chain(heads).chain(content(&bytes, 1)..content(&bytes, 1) + 60).chain(records..records + size);
    for at in positions {
        for change in [0x01, 0x80, 0xff] {
            let mut changed = bytes.clone();
            changed[at] ^= change;
            // when the changed file is accepted, what is returned is what the file now holds
            if let Ok(ptau) = parse(&changed) {
                assert!(ptau.records == changed[records + 4..records + size], "byte {at} ^ {change:#x}: records");
                assert!(ptau.last_challenge.unwrap() == changed[last..last + 64], "byte {at} ^ {change:#x}: last challenge");
            }
        }
    }
}

/// `bytes` with the 4 bytes at `at` replaced.
fn with_u32(bytes: &[u8], at: usize, value: u32) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at..at + 4].copy_from_slice(&value.to_le_bytes());
    changed
}

#[test]
fn a_file_that_is_not_what_a_contribution_expects_is_refused() {
    let bytes = fixture("p03_0002.ptau");
    let header = content(&bytes, 1);
    let records = content(&bytes, 7);
    let head = |number: u32| walk(&bytes).iter().find(|s| s.0 == number).unwrap().1;

    let mut other = bytes.clone();
    other[0] = b'z';
    assert!(matches!(parse(&other), Err(PtauError::NotPtau)));
    assert!(matches!(parse(&with_u32(&bytes, 4, 2)), Err(PtauError::NotPtau)));
    assert!(matches!(parse(&with_u32(&bytes, 4, 0)), Err(PtauError::NotPtau)));

    // the header: the size of p, p, the power, the power of the ceremony
    assert!(matches!(parse(&with_u32(&bytes, header, 32)), Err(PtauError::NotBls12381)));
    // more sections than a file has
    assert!(matches!(parse(&with_u32(&bytes, 8, 65)), Err(PtauError::Sections(65))));
    assert!(matches!(parse(&with_u32(&bytes, 8, 64)), Err(PtauError::Truncated)));
    let mut other = bytes.clone();
    other[header + 4] ^= 1;
    assert!(matches!(parse(&other), Err(PtauError::NotBls12381)));
    for power in [0, 29, u32::MAX] {
        let other = with_u32(&with_u32(&bytes, header + 52, power), header + 56, power);
        assert!(matches!(parse(&other), Err(PtauError::Power(p)) if p == power), "power {power}");
    }
    assert!(matches!(parse(&with_u32(&bytes, header + 56, 4)), Err(PtauError::Reduced { power: 3, ceremony_power: 4 })));
    // a file of another power has sections of another size
    let other = with_u32(&with_u32(&bytes, header + 52, 4), header + 56, 4);
    assert!(matches!(parse(&other), Err(PtauError::SectionSize { section: 2, .. })));

    // sections: one missing, one twice
    for number in 1..=7 {
        assert!(
            matches!(parse(&with_u32(&bytes, head(number), 99)), Err(PtauError::MissingSection(n)) if n == number),
            "section {number} missing"
        );
        let twice = if number == 7 { 6 } else { number + 1 };
        assert!(
            matches!(parse(&with_u32(&bytes, head(twice), number)), Err(PtauError::DuplicateSection(n)) if n == number),
            "section {number} twice"
        );
    }

    // records: one more or one fewer than the section holds
    for count in [1, 3] {
        assert!(matches!(parse(&with_u32(&bytes, records, count)), Err(PtauError::Records(_))), "{count} records");
    }
    // the parameters of the first record are a name: number 1, length 3, "one"
    let params = records + 4 + FIXED + 8;
    assert_eq!(&bytes[params..params + 5], b"\x01\x03one");
    for (at, value) in [(0, 0u8), (0, 4), (1, 2), (1, 4)] {
        let mut other = bytes.clone();
        other[params + at] = value;
        assert!(matches!(parse(&other), Err(PtauError::Records(_))), "parameter byte {at} = {value}");
    }
}

#[test]
fn the_records_are_the_bytes_of_the_file() {
    let bytes = fixture("p03_beacon.ptau");
    let ptau = parse(&bytes).unwrap();
    let records = content(&bytes, 7);
    let size = walk(&bytes).iter().find(|s| s.0 == 7).unwrap().2;
    assert_eq!(ptau.records, bytes[records + 4..records + size]);
    // the first two records are those of the file the beacon was applied to
    let before = parse(&fixture("p03_0002.ptau")).unwrap();
    assert_eq!(ptau.records[..before.records.len()], before.records[..]);
    assert_eq!(before.last_challenge.unwrap(), blake2b(&fixture("p03_0002.challenge")));
}

/// The sections of a file: (number, content).
fn split(bytes: &[u8]) -> Vec<(u32, Vec<u8>)> {
    walk(bytes).iter().map(|&(number, head, size)| (number, bytes[head + 12..head + 12 + size].to_vec())).collect()
}

/// A file with these sections, and where the content of each starts.
fn join(sections: &[(u32, Vec<u8>)]) -> (Vec<u8>, Vec<(u32, u64)>) {
    let mut out = b"ptau".to_vec();
    out.extend(1u32.to_le_bytes());
    out.extend((sections.len() as u32).to_le_bytes());
    let mut starts = Vec::new();
    for (number, content) in sections {
        out.extend(number.to_le_bytes());
        out.extend((content.len() as u64).to_le_bytes());
        starts.push((*number, out.len() as u64));
        out.extend(content);
    }
    (out, starts)
}

fn with_section(bytes: &[u8], number: u32, content: Vec<u8>) -> Vec<u8> {
    let mut sections = split(bytes);
    sections.iter_mut().find(|s| s.0 == number).unwrap().1 = content;
    join(&sections).0
}

/// A file is a prepared one by its section 12 and no other.
#[test]
fn only_the_first_section_of_prepare_phase2_makes_a_file_prepared() {
    let sections = split(&fixture("p03_0002.ptau"));
    for (number, prepared) in [(0, false), (8, false), (11, false), (12, true), (13, false), (u32::MAX, false)] {
        let mut more = sections.clone();
        more.insert(3, (number, vec![1, 2, 3]));
        let ptau = parse(&join(&more).0).unwrap_or_else(|e| panic!("section {number}: {e}"));
        assert_eq!(ptau.prepared, prepared, "section {number}");
        assert_eq!(ptau.contributions, 2);
    }
}

/// The records of a section 7, one by one.
fn records_of(section: &[u8]) -> Vec<Vec<u8>> {
    let count = u32::from_le_bytes(section[..4].try_into().unwrap());
    let mut at = 4;
    let mut list = Vec::new();
    for _ in 0..count {
        let params = u32::from_le_bytes(section[at + FIXED + 4..at + FIXED + 8].try_into().unwrap()) as usize;
        list.push(section[at..at + FIXED + 8 + params].to_vec());
        at += FIXED + 8 + params;
    }
    assert_eq!(at, section.len());
    list
}

fn section7(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (records.len() as u32).to_le_bytes().to_vec();
    out.extend(records.concat());
    out
}

/// A record with this type and these parameters.
fn with_params(record: &[u8], kind: u32, params: &[u8]) -> Vec<u8> {
    let mut out = record[..FIXED].to_vec();
    out.extend(kind.to_le_bytes());
    out.extend((params.len() as u32).to_le_bytes());
    out.extend(params);
    out
}

#[test]
fn a_records_section_too_short_for_its_count_is_refused() {
    let bytes = fixture("p03_0002.ptau");
    for size in 0..4 {
        let other = with_section(&bytes, 7, vec![0; size]);
        assert!(matches!(parse(&other), Err(PtauError::Records(_))), "{size} bytes");
    }
}

/// The records are read into memory whole, so their section has a largest size: 2^26 bytes,
/// some 34,000 contributions.
#[test]
fn a_records_section_larger_than_any_ceremony_is_refused() {
    const SIZE: &str = "the section has a size that no ceremony has";
    let bytes = fixture("p03_0002.ptau");
    let section = split(&bytes).into_iter().find(|s| s.0 == 7).unwrap().1;
    let padded = |size: usize| {
        let mut content = section.clone();
        content.resize(size, 0);
        parse(&with_section(&bytes, 7, content))
    };
    assert!(matches!(padded((1 << 26) + 1), Err(PtauError::Records(SIZE))));
    // at the bound the section is read, and refused for the bytes after its last record
    match padded(1 << 26) {
        Err(PtauError::Records(text)) => assert_ne!(text, SIZE),
        other => panic!("{:?}", other.map(|p| p.contributions)),
    }
}

#[test]
fn sections_in_any_order_and_a_cut_in_the_last_points_section() {
    let bytes = fixture("p03_0002.ptau");
    let plain = parse(&bytes).unwrap();
    for order in [[7, 1, 2, 3, 4, 5, 6], [7, 6, 5, 4, 3, 2, 1], [3, 7, 6, 1, 2, 5, 4]] {
        let sections = split(&bytes);
        let moved: Vec<_> = order.iter().map(|n| sections.iter().find(|s| s.0 == *n).unwrap().clone()).collect();
        let (file, starts) = join(&moved);
        let ptau = parse(&file).unwrap();
        for (i, offset) in ptau.offsets.iter().enumerate() {
            assert_eq!(*offset, starts.iter().find(|s| s.0 == 2 + i as u32).unwrap().1, "{order:?}");
        }
        assert_eq!(ptau.records, plain.records);
        assert_eq!(ptau.last_challenge, plain.last_challenge);
        // the file now ends with points: no prefix of it is a file
        for length in 0..file.len() {
            assert!(parse(&file[..length]).is_err(), "{order:?}: the first {length} bytes were accepted");
        }
    }
}

/// The new file is written in the order of snarkjs wherever the sections of the old file are,
/// so its points are not where those of the old file were.
#[test]
fn a_contribution_to_sections_in_any_order_is_the_file_of_snarkjs() {
    let dir = std::env::temp_dir().join(format!("ptau-native-order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sections = split(&fixture("p03_0001.ptau"));
    for order in [[7, 1, 2, 3, 4, 5, 6], [7, 6, 5, 4, 3, 2, 1], [3, 7, 6, 1, 2, 5, 4]] {
        let moved: Vec<_> = order.iter().map(|n| sections.iter().find(|s| s.0 == *n).unwrap().clone()).collect();
        let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
        std::fs::write(&old, join(&moved).0).unwrap();
        // the generator of tools/gen_ptau_fixtures.sh
        let os_random: [u8; 64] = std::array::from_fn(|i| i as u8);
        let mut rng = Rng::from_entropy(&os_random, "second contributor");
        contribute_ptau(&old, &new, Some("two"), &mut rng, 2).unwrap_or_else(|e| panic!("{order:?}: {e}"));
        assert!(std::fs::read(&new).unwrap() == fixture("p03_0002.ptau"), "{order:?}");
        std::fs::remove_file(&new).unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn only_the_last_record_needs_its_next_challenge_hash() {
    let bytes = fixture("p03_0002.ptau");
    let list = records_of(&split(&bytes)[6].1);
    for (record, refused) in [(0, false), (1, true)] {
        let mut changed = list.clone();
        changed[record][FIXED - 64..FIXED].fill(0xff);
        let answer = parse(&with_section(&bytes, 7, section7(&changed)));
        assert_eq!(matches!(answer, Err(PtauError::Records(_))), refused, "record {record}");
        assert_eq!(answer.is_ok(), !refused, "record {record}");
    }
}

#[test]
fn a_record_is_accepted_only_as_snarkjs_writes_it() {
    let bytes = fixture("p03_0002.ptau");
    let list = records_of(&split(&bytes)[6].1);
    let with = |kind: u32, params: &[u8]| {
        let changed = vec![with_params(&list[0], kind, params), list[1].clone()];
        parse(&with_section(&bytes, 7, section7(&changed))).map(|ptau| (ptau.records == changed.concat(), ptau.last_challenge))
    };
    let last = parse(&bytes).unwrap().last_challenge;
    let named = |name: &str, rest: &[u8]| [&[1, name.len() as u8][..], name.as_bytes(), rest].concat();
    let beacon = [&b"\x02\x0a\x03\x20"[..], &[0xbb; 32]].concat();
    let long_beacon = [&b"\x02\xff\x03\xff"[..], &[0xbb; 255]].concat();

    // a contribution: no parameters, or a name of 1 to 64 UTF-16 units
    for params in [vec![], named("n", b""), named(&"n".repeat(64), b""), named(&"名".repeat(64), b""), named(&"😀".repeat(32), b"")] {
        assert_eq!(with(0, &params).unwrap(), (true, last), "{params:?}");
    }
    // a beacon: its iterations and its hash, with or without a name
    for params in [beacon.clone(), named("beacon", &beacon), long_beacon, b"\x02\x00\x03\x00".to_vec()] {
        assert_eq!(with(1, &params).unwrap(), (true, last), "{params:?}");
    }

    // names that snarkjs would write differently, or not at all
    let bad_names =
        [named("", b""), named(&"n".repeat(65), b""), named(&"😀".repeat(33), b""), named("\u{feff}n", b""), b"\x01\x02\xff\xfe".to_vec()];
    // parameters that are not those of the type
    let wrong_type = [(0, beacon.clone()), (0, b"\x02\x0a".to_vec()), (0, b"\x03\x00".to_vec()), (1, vec![]), (1, named("n", b"")), (1, b"\x02\x0a".to_vec()), (1, b"\x03\x00".to_vec()), (2, vec![]), (2, beacon.clone()), (u32::MAX, vec![])];
    // parameters that snarkjs cannot read: repeated, out of order, cut, unknown
    let unreadable: [&[u8]; 11] = [b"\x01\x03one\x01\x03one", b"\x02\x0a\x02\x0a", b"\x03\x01\xaa\x02\x0a", b"\x02\x0a\x01\x01n", b"\x01", b"\x02", b"\x03", b"\x01\x03one\x02", b"\x01\x04one", b"\x04\x00", b"\x00"];
    for (kind, params) in bad_names.into_iter().map(|p| (0, p)).chain(wrong_type).chain(unreadable.into_iter().flat_map(|p| [(0, p.to_vec()), (1, p.to_vec())])) {
        assert!(matches!(with(kind, &params), Err(PtauError::Records(_))), "type {kind}, {params:?}");
    }

    // the bytes that wait in the buffer of the response hash: 128 at most
    for (waiting, refused) in [(0u64, false), (128, false), (129, true), (1 << 32, true), (u64::MAX, true)] {
        let mut changed = list.clone();
        changed[0][FIXED - 64 - 16..FIXED - 64 - 8].copy_from_slice(&waiting.to_le_bytes());
        let answer = parse(&with_section(&bytes, 7, section7(&changed)));
        assert_eq!(matches!(answer, Err(PtauError::Records(_))), refused, "{waiting} bytes waiting");
        assert_eq!(answer.is_ok(), !refused, "{waiting} bytes waiting");
    }
}

#[test]
fn first_challenge_hash_of_sections_longer_than_a_block() {
    // calculateFirstChallengeHash of snarkjs 0.8.0; 11, 12 and 13 also from `new` + `export challenge`
    let expected = [
        (11, "6d52cf8283fb5b289da8f0d37c93046fba417660fb73dce45aab7bfb16a74f99e2f94b64161823e6a9af7f089054574eb1fbb6cb67dada98a56f8589c7b6b169"),
        (12, "37093325ac327a60b4b9512112b96771b8d17be136dcf0b4d61ece67414df8f0f1932706478094b9df867d0586acd3d2d13a685b8fe1d78506f5cd61f8982e2a"),
        (13, "c93aa3e05fc2bccf14a8bae893b0cfbc83eebb2f628c366dbe7407b37798f7c273e1308190642fd0ed3a55039cf701e65182189de5ee8375a62fa62dac11cf08"),
        (14, "30d9dacc89766e9d985ec7a2d8d8c16b9c3d308f016a9a47cfd7bcc41a07ceeef4b8c2d4345ebe31256055dc82e8644adb7d8941136b6e90da6eaa0a7aae4211"),
    ];
    let (mut g1, mut g2) = ([0u8; G1::POINT], [0u8; G2::POINT]);
    G1::to_u(&G1::generator(), &mut g1);
    G2::to_u(&G2::generator(), &mut g2);
    for (power, hash) in expected {
        assert_eq!(hex::encode(first_challenge_hash(power)), hash, "power {power}");
        // and the definition, with no blocks
        let n = 1usize << power;
        let mut challenge = Blake2b512::digest([]).to_vec();
        challenge.extend(g1.repeat(2 * n - 1));
        challenge.extend(g2.repeat(n));
        challenge.extend(g1.repeat(2 * n));
        challenge.extend(g2);
        assert_eq!(hex::encode(Blake2b512::digest(&challenge)), hash, "power {power}: definition");
    }
}

#[test]
fn a_header_that_is_not_the_header_of_a_whole_ceremony_is_refused() {
    let bytes = fixture("p03_0002.ptau");
    let header = split(&bytes)[0].1.clone();
    // the power of the ceremony below the power of the file
    let mut other = header.clone();
    other[56..60].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(parse(&with_section(&bytes, 1, other)), Err(PtauError::Reduced { power: 3, ceremony_power: 2 })));
    // one byte more, one byte fewer, and the 44 bytes of a BN254 header
    for size in [61, 59, 44] {
        let mut other = header.clone();
        other.resize(size, 0);
        assert!(matches!(parse(&with_section(&bytes, 1, other)), Err(PtauError::NotBls12381)), "{size} bytes");
    }
}

/// A file that serves its bytes but says it is shorter than it is.
struct Lying(Cursor<Vec<u8>>, u64);

impl std::io::Read for Lying {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl std::io::Seek for Lying {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        match to {
            std::io::SeekFrom::End(0) => Ok(self.1),
            other => self.0.seek(other),
        }
    }
}

#[test]
fn a_file_longer_than_it_says_is_refused() {
    let bytes = fixture("p03_0002.ptau");
    for length in [0, 12, 23, 24, 100, bytes.len() as u64 - 1] {
        assert!(matches!(read(&mut Lying(Cursor::new(bytes.clone()), length)), Err(PtauError::Truncated)), "said {length}");
    }
}

/// The points of a section, each decoded from LEM and written in C.
fn section_in_c<G: Group>(lem: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; lem.len() / 2];
    for (from, to) in lem.chunks_exact(G::POINT).zip(out.chunks_exact_mut(G::COORD)) {
        G::to_c(&G::from_lem(from).unwrap(), to);
    }
    out
}

/// What snarkjs wrote in the last record of `after`, rebuilt from the challenge hash of `before`
/// and the points and the key of `after`: the state of the response hash byte for byte, the
/// response hash and the next challenge hash.
fn rebuild_record(dir: &str, before: &str, after: &str) {
    let load = |name: String| std::fs::read(format!("{dir}/{name}")).unwrap_or_else(|e| panic!("{dir}/{name}: {e}"));
    let old = parse(&load(format!("{before}.ptau"))).unwrap();
    let bytes = load(format!("{after}.ptau"));
    let new = parse(&bytes).unwrap();
    let challenge = load(format!("{after}.challenge"));
    let record = records_of(&split(&bytes)[6].1).pop().unwrap();

    let mut response = ResponseHash::new(&old.last_challenge.unwrap_or_else(|| first_challenge_hash(old.power)));
    for (s, &offset) in sections(new.power).iter().zip(&new.offsets) {
        let lem = &bytes[offset as usize..offset as usize + s.points as usize * s.uncompressed_point()];
        response.points(&match s.group {
            GroupId::G1 => section_in_c::<G1>(lem),
            GroupId::G2 => section_in_c::<G2>(lem),
        });
        response.end_section();
    }
    // the key of the record is in LEM: six points of G1, then three of G2
    let key_lem = &record[3 * G1::POINT + 2 * G2::POINT..][..1152];
    let key = [section_in_u::<G1>(&key_lem[..6 * G1::POINT]), section_in_u::<G2>(&key_lem[6 * G1::POINT..])].concat();
    let (partial, response_hash) = response.finish(&key);

    assert!(partial[..] == record[FIXED - 64 - 216..FIXED - 64], "{after}: the state of the response hash");
    // an exported challenge starts with the hash of the response it comes from
    assert!(response_hash == challenge[..64], "{after}: response hash");
    let mut next = Blake2b512::new();
    next.update(response_hash);
    next.update(&challenge[64..]);
    let next: [u8; 64] = next.finalize().into();
    assert!(next == record[FIXED - 64..FIXED], "{after}: next challenge hash");
    assert_eq!(new.last_challenge, Some(next), "{after}");
}

#[test]
fn the_record_of_snarkjs_is_rebuilt_from_the_points_of_its_file() {
    let dir = format!("{}/tests/ptau", env!("CARGO_MANIFEST_DIR"));
    let pairs = [("p03_0000", "p03_0001"), ("p03_0001", "p03_0002"), ("p03_0002", "p03_beacon"), ("p03_beacon", "p03_after_beacon"), ("p01_0000", "p01_0001"), ("p01_0001", "p01_0002")];
    for (before, after) in pairs {
        rebuild_record(&dir, before, after);
    }
}

/// The same on the files of `PTAU_FILES_DIR` (tools/gen_ptau_fixtures.sh with powers), where the
/// sections of a power of 13 or more take several updates of the response hash. The record of
/// an `imported` file is not rebuilt: `snarkjs powersoftau import response` cuts the updates
/// elsewhere, and from a power of 14 on leaves other bytes in the unused part of the state.
#[test]
fn the_record_of_snarkjs_is_rebuilt_at_other_powers() {
    let Ok(dir) = std::env::var("PTAU_FILES_DIR") else {
        eprintln!("PTAU_FILES_DIR is not set: nothing compared");
        return;
    };
    let mut powers = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if let Some(stem) = name.strip_suffix("_0000.ptau") {
            rebuild_record(&dir, &format!("{stem}_0000"), &format!("{stem}_0001"));
            rebuild_record(&dir, &format!("{stem}_0001"), &format!("{stem}_0002"));
            rebuild_record(&dir, &format!("{stem}_imported"), &format!("{stem}_imported_0002"));
            powers += 1;
        }
    }
    assert!(powers > 0, "{dir} has no files");
    eprintln!("{powers} powers compared");
}
