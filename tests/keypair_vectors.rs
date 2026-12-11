//! The random generator and the key pair against vectors dumped from snarkjs.

use ptau_native::curve::{Group, Scalar, G1, G2};
use ptau_native::keypair::{hash_to_g2, KeyPair, HASH_BYTES};
use ptau_native::rng::Rng;
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/snarkjs.json"))
        .expect("tests/vectors/snarkjs.json (regenerate with tools/gen_vectors.mjs)");
    serde_json::from_str(&text).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn seed(v: &Value) -> [u32; 8] {
    let words: Vec<u32> = v.as_array().unwrap().iter().map(|w| w.as_u64().unwrap() as u32).collect();
    words.try_into().unwrap()
}

fn lem<G: Group>(p: &G::Affine) -> Vec<u8> {
    let mut out = vec![0u8; G::POINT];
    G::to_lem(p, &mut out);
    out
}

#[test]
fn chacha_words() {
    let v = vectors();
    let cases = v["chacha"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let mut rng = Rng::from_seed_words(&seed(&case["seed"]));
        for (i, word) in case["words"].as_array().unwrap().iter().enumerate() {
            assert_eq!(rng.next_u32() as u64, word.as_u64().unwrap(), "word {i}");
        }
    }
}

/// 64-bit draws take the high word first, and a boolean takes one whole word.
#[test]
fn wider_draws_follow_the_word_stream() {
    let v = vectors();
    let case = &v["chacha"][0];
    let words: Vec<u64> = case["words"].as_array().unwrap().iter().map(|w| w.as_u64().unwrap()).collect();
    let mut rng = Rng::from_seed_words(&seed(&case["seed"]));
    assert_eq!(rng.next_u64(), (words[0] << 32) | words[1]);
    assert_eq!(rng.next_bool(), words[2] & 1 == 1);
    assert_eq!(rng.next_u32() as u64, words[3]);
}

#[test]
fn scalar_draws() {
    let v = vectors();
    for case in v["fr_from_rng"].as_array().unwrap() {
        let mut rng = Rng::from_seed_words(&seed(&case["seed"]));
        for value in case["values"].as_array().unwrap() {
            let mut expected = bytes(value);
            expected.reverse(); // the vector is big-endian
            let mut drawn = Scalar::zero();
            rng.scalar_into(&mut drawn);
            assert_eq!(drawn.to_le_bytes()[..], expected[..]);
        }
        // the generator is at the same position as snarkjs's after the three draws
        assert_eq!(rng.next_u32() as u64, case["next_word"].as_u64().unwrap());
    }
}

fn point_draws<G: Group>(cases: &Value) {
    for case in cases.as_array().unwrap() {
        let mut rng = Rng::from_seed_words(&seed(&case["seed"]));
        for point in case["points"].as_array().unwrap() {
            let drawn = rng.point::<G>();
            assert_eq!(lem::<G>(drawn.point()), bytes(&point["lem"]), "{}", G::NAME);
        }
        assert_eq!(rng.next_u32() as u64, case["next_word"].as_u64().unwrap());
    }
}

#[test]
fn point_draws_g1() {
    point_draws::<G1>(&vectors()["g1_from_rng"]);
}

#[test]
fn point_draws_g2() {
    point_draws::<G2>(&vectors()["g2_from_rng"]);
}

#[test]
fn key_pairs() {
    let v = vectors();
    let cases = v["keypair"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let challenge: [u8; HASH_BYTES] = bytes(&case["challenge"]).try_into().unwrap();
        let mut rng = Rng::from_seed_words(&seed(&case["seed"]));
        let pair = KeyPair::create(&mut rng, &challenge);
        for (index, (name, key)) in [("tau", &pair.tau), ("alpha", &pair.alpha), ("beta", &pair.beta)].into_iter().enumerate() {
            let expected = &case[name];
            let mut secret = bytes(&expected["prv"]);
            secret.reverse();
            assert_eq!(key.secret.to_le_bytes()[..], secret[..], "{name} secret");
            assert_eq!(lem::<G1>(&key.s), bytes(&expected["g1_s"]["lem"]), "{name} s");
            assert_eq!(lem::<G1>(&key.sx), bytes(&expected["g1_sx"]["lem"]), "{name} sx");
            assert_eq!(lem::<G2>(&key.sp), bytes(&expected["g2_sp"]["lem"]), "{name} sp");
            assert_eq!(lem::<G2>(&key.spx), bytes(&expected["g2_spx"]["lem"]), "{name} spx");
            // the G2 point depends on the index, the challenge and both G1 points
            let again = hash_to_g2(index as u8, &challenge, &key.s, &key.sx);
            assert!(G2::equal(again.point(), &key.sp));
            let other_index = hash_to_g2((index as u8 + 1) % 3, &challenge, &key.s, &key.sx);
            assert!(!G2::equal(other_index.point(), &key.sp));
            let mut other_challenge = challenge;
            other_challenge[63] ^= 1;
            assert!(!G2::equal(hash_to_g2(index as u8, &other_challenge, &key.s, &key.sx).point(), &key.sp));
            assert!(!G2::equal(hash_to_g2(index as u8, &challenge, &key.sx, &key.s).point(), &key.sp));
        }
        assert_eq!(pair.public_key()[..], bytes(&case["pubkey_u"])[..]);
    }
}

/// The generator of a real contribution: operating-system bytes and the contributor's text.
#[test]
fn entropy_generator() {
    let v = vectors();
    let cases = v["entropy_rng"].as_array().expect("vectors generated with fixrand.cjs");
    assert_eq!(cases.len(), 6);
    for case in cases {
        let os: [u8; 64] = bytes(&case["os_random"]).try_into().unwrap();
        let mut rng = Rng::from_entropy(&os, case["text"].as_str().unwrap());
        for word in case["words"].as_array().unwrap() {
            assert_eq!(rng.next_u32() as u64, word.as_u64().unwrap());
        }
    }
}
