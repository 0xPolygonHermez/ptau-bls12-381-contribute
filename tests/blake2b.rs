//! The BLAKE2b of this crate against the states that the hash library of snarkjs leaves
//! (tests/vectors/hash_states.json, written by tools/gen_hash_states.mjs).

use blake2::{Blake2b512, Digest};
use ptau_native::blake2b::{Blake2b, ResponseHash, IMPORT_UPDATE_BYTES, UPDATE_BYTES};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/tests/vectors/hash_states.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn the_state_after_any_updates_is_the_state_of_the_library_of_snarkjs() {
    let vectors = vectors();
    let (mut sequences, mut unaligned) = (0, 0);
    for (s, sequence) in vectors["sequences"].as_array().unwrap().iter().enumerate() {
        let mut hash = Blake2b::new();
        let mut bytes = 0;
        for (j, (length, state)) in sequence["updates"].as_array().unwrap().iter().zip(sequence["states"].as_array().unwrap()).enumerate() {
            let length = length.as_u64().unwrap() as usize;
            let update: Vec<u8> = (0..length).map(|i| (((i + 7 * j + s) as u32).wrapping_mul(2654435761) >> 24) as u8).collect();
            hash.update(&update);
            assert_eq!(hex::encode(hash.partial()), text(state), "sequence {s}, update {j}");
            // a state of the library, read, goes on as the library does
            let state: [u8; 216] = hex::decode(text(state)).unwrap().try_into().unwrap();
            assert_eq!(Blake2b::from_partial(&state).unwrap().partial(), state);
            unaligned += usize::from(bytes % 4 != 0 && length > 256);
            bytes += length;
        }
        assert_eq!(hex::encode(hash.finalize()), text(&sequence["hash"]), "sequence {s}");
        sequences += 1;
    }
    // the vectors do have updates that leave whole blocks at offsets that are not multiples of 4
    assert!(sequences >= 30 && unaligned >= 5, "{sequences} sequences, {unaligned} updates off the words");
}

/// A hash fed as the hash of a response, for `updates` updates of `UPDATE_BYTES`: the state and
/// the hash must be those of the library of snarkjs, from `Blake2b` and from `ResponseHash`.
fn response_of(updates: u64) {
    let vectors = vectors();
    let vector = vectors["responses"].as_array().unwrap().iter().find(|v| v["updates"].as_u64() == Some(updates)).unwrap();
    assert_eq!(UPDATE_BYTES, 524_256, "the vectors were made for updates of this size");
    let mut plain = Blake2b::new();
    plain.update(&[7u8; 64]);
    let mut response = ResponseHash::new(&[7u8; 64]);
    let mut reference = Blake2b512::new();
    reference.update([7u8; 64]);
    let mut update = vec![0u8; UPDATE_BYTES];
    for u in 0..updates {
        for (i, byte) in update.iter_mut().enumerate() {
            *byte = (31 * i as u64 + u) as u8;
        }
        plain.update(&update);
        // in pieces of whole points that do not end where the updates end
        for piece in update.chunks(48 * 4096) {
            response.points(piece);
        }
        reference.update(&update);
    }
    response.end_section();
    let key = [9u8; 1152];
    assert_eq!(hex::encode(plain.partial()), text(&vector["state"]), "Blake2b");
    let (state, hash) = response.finish(&key);
    assert_eq!(hex::encode(state), text(&vector["state"]), "ResponseHash");
    assert_eq!(hex::encode(hash), text(&vector["hash"]));
    reference.update(key);
    assert_eq!(hash[..], reference.finalize()[..], "the blake2 crate");
    let mut restored = Blake2b::from_partial(&state).unwrap();
    restored.update(&key);
    assert_eq!(restored.finalize(), hash);
}

#[test]
fn the_state_of_a_response_hash_is_the_state_of_snarkjs() {
    response_of(1);
    response_of(5);
}

/// The hash of an imported response is fed in other updates than the hash of a contribution:
/// those of `snarkjs powersoftau import response`, section by section. The state is the one of
/// the library of snarkjs however the points are handed over.
#[test]
fn the_state_of_the_hash_of_an_imported_response_is_the_state_of_snarkjs() {
    let vectors = vectors();
    assert_eq!(IMPORT_UPDATE_BYTES, 8_388_576, "the vectors were made for updates of this size");
    let mut longer = 0;
    for vector in vectors["imports"].as_array().unwrap() {
        for piece in [48 * 5000, 96 * 87_381, 96 * 200_000] {
            let mut response = ResponseHash::of_import(&[7u8; 64]);
            let mut reference = Blake2b512::new();
            reference.update([7u8; 64]);
            let mut u = 0u64;
            for section in vector["sections"].as_array().unwrap() {
                let mut points = Vec::new();
                for length in section.as_array().unwrap() {
                    points.extend((0..length.as_u64().unwrap()).map(|i| (31 * i + u) as u8));
                    u += 1;
                }
                longer += usize::from(points.len() > IMPORT_UPDATE_BYTES);
                points.chunks(piece).for_each(|piece| response.points(piece));
                response.end_section();
                reference.update(&points);
            }
            let key = [9u8; 1152];
            let (state, hash) = response.finish(&key);
            assert_eq!(hex::encode(state), text(&vector["state"]), "pieces of {piece} bytes");
            assert_eq!(hex::encode(hash), text(&vector["hash"]));
            reference.update(key);
            assert_eq!(hash[..], reference.finalize()[..], "the blake2 crate");
        }
    }
    // the vectors do have sections that take more than one update
    assert!(longer >= 9, "{longer}");
}

/// A response of a ceremony of 2^24 or more has over 2^32 bytes: the counts need their high
/// words. 4.3 GB are hashed three times.
#[test]
#[cfg_attr(debug_assertions, ignore = "minutes without optimisation: run it with --release")]
fn the_state_of_a_response_hash_past_4_gib_is_the_state_of_snarkjs() {
    response_of(8200);
}
