//! The curve layer against vectors dumped from snarkjs (tools/gen_vectors.mjs).

use ptau_native::curve::{EncodingError, Group, PointError, Scalar, Valid, G1, G2};
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/snarkjs.json"))
        .expect("tests/vectors/snarkjs.json (regenerate with tools/gen_vectors.mjs)");
    serde_json::from_str(&text).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn scalar(v: &Value) -> Scalar {
    Scalar::from_be_bytes(&bytes(v).try_into().unwrap()).expect("canonical scalar")
}

fn generator<G: Group>() -> Valid<G> {
    G::validate(&G::generator()).expect("the generator is in the group")
}

fn lem<G: Group>(p: &G::Affine) -> Vec<u8> {
    let mut out = vec![0u8; G::POINT];
    G::to_lem(p, &mut out);
    out
}

fn u<G: Group>(p: &G::Affine) -> Vec<u8> {
    let mut out = vec![0u8; G::POINT];
    G::to_u(p, &mut out);
    out
}

fn c<G: Group>(p: &G::Affine) -> Vec<u8> {
    let mut out = vec![0u8; G::COORD];
    G::to_c(p, &mut out);
    out
}

/// k*g and (r-k)*g for k = 1..12, and infinity: decode both input encodings, compare the three
/// output encodings, and compare with our own multiplication of the generator.
fn known_points<G: Group>(list: &Value) {
    let mut negative = 0;
    for entry in list.as_array().unwrap() {
        let from_lem = G::from_lem(&bytes(&entry["lem"])).unwrap();
        let from_u = G::from_u(&bytes(&entry["u"])).unwrap();
        assert!(G::equal(&from_lem, &from_u));
        assert_eq!(lem::<G>(&from_lem), bytes(&entry["lem"]));
        assert_eq!(u::<G>(&from_lem), bytes(&entry["u"]));
        assert_eq!(c::<G>(&from_lem), bytes(&entry["c"]));

        let product = G::mul(&generator::<G>(), &scalar(&entry["k"]));
        assert!(G::equal(&product, &from_lem), "{} k = {}", G::NAME, entry["k"]);
        assert_eq!(lem::<G>(&product), bytes(&entry["lem"]));

        if G::is_infinity(&from_lem) {
            assert_eq!(G::validate(&from_lem).err(), Some(PointError::Infinity));
        } else {
            assert!(G::validate(&from_lem).is_ok());
            negative += G::y_is_negative(&from_lem) as usize;
        }
    }
    // k*g and (r-k)*g have opposite y, so exactly half of the 24 points are negative
    assert_eq!(negative, 12);
}

#[test]
fn known_points_g1() {
    known_points::<G1>(&vectors()["g1_points"]);
}

#[test]
fn known_points_g2() {
    known_points::<G2>(&vectors()["g2_points"]);
}

/// The sign rule on field elements that are not coordinates of a point, including c1 = 0 in Fp2.
/// The rule is only reachable through a point's y, so the elements are placed there; the point is
/// not on the curve, which the encoder does not need.
#[test]
fn sign_rule_of_the_fields() {
    let v = vectors();
    for entry in v["f1_is_negative"].as_array().unwrap() {
        let mut point = vec![0u8; 96];
        point[47] = 1; // x = 1
        point[48..].copy_from_slice(&bytes(&entry["a"]));
        let p = G1::from_u(&point).unwrap();
        assert_eq!(G1::y_is_negative(&p), entry["neg"].as_bool().unwrap(), "Fp {}", entry["a"]);
    }
    for entry in v["f2_is_negative"].as_array().unwrap() {
        let mut point = vec![0u8; 192];
        point[95] = 1; // x = 1
        point[96..144].copy_from_slice(&bytes(&entry["c1"]));
        point[144..].copy_from_slice(&bytes(&entry["c0"]));
        let p = G2::from_u(&point).unwrap();
        assert_eq!(G2::y_is_negative(&p), entry["neg"].as_bool().unwrap(), "Fp2 {} {}", entry["c0"], entry["c1"]);
    }
}

/// snarkjs batchApplyKey: point i multiplied by first * inc^i, with edge scalars 0, 1 and r - 1.
fn apply_key<G: Group>(v: &Value) {
    let input = bytes(&v["input_lem"]);
    for case in v["cases"].as_array().unwrap() {
        let expected = bytes(&case["output_lem"]);
        let inc = scalar(&case["inc"]);
        let mut k = scalar(&case["first"]);
        for (i, point) in input.chunks(G::POINT).enumerate() {
            let p = G::validate(&G::from_lem(point).unwrap()).expect("a point of the group");
            let product = G::mul(&p, &k);
            assert_eq!(lem::<G>(&product), expected[i * G::POINT..(i + 1) * G::POINT], "{} point {i} of case {}", G::NAME, case["first"]);
            k = k.mul(&inc);
        }
    }
}

#[test]
fn apply_key_g1() {
    apply_key::<G1>(&vectors()["g1_apply_key"]);
}

#[test]
fn apply_key_g2() {
    apply_key::<G2>(&vectors()["g2_apply_key"]);
}

/// Coordinates that are not reduced modulo p are rejected in both input encodings.
#[test]
fn non_canonical_coordinates_are_rejected() {
    let v = vectors();
    let p_be = bytes(&v["q"]);
    let g_u = u::<G1>(&G1::generator());

    for bad in [p_be.clone(), vec![0xff; 48]] {
        for at in [0, 48] {
            let mut point = g_u.clone();
            point[at..at + 48].copy_from_slice(&bad);
            assert_eq!(G1::from_u(&point).err(), Some(EncodingError::NotCanonical));
            // the same integer, little-endian, in the LEM reader
            let mut lem_point = lem::<G1>(&G1::generator());
            let mut le = bad.clone();
            le.reverse();
            lem_point[at..at + 48].copy_from_slice(&le);
            assert_eq!(G1::from_lem(&lem_point).err(), Some(EncodingError::NotCanonical));
        }
    }
    // G2: each of the four Fp numbers of a point, in both encodings; p - 1 is accepted
    let g2_u = u::<G2>(&G2::generator());
    let g2_lem = lem::<G2>(&G2::generator());
    let mut p_plus_1 = p_be.clone();
    *p_plus_1.last_mut().unwrap() += 1;
    let mut p_minus_1 = p_be.clone();
    *p_minus_1.last_mut().unwrap() -= 1;
    for at in [0, 48, 96, 144] {
        for bad in [p_be.clone(), p_plus_1.clone(), vec![0xff; 48]] {
            let mut point = g2_u.clone();
            point[at..at + 48].copy_from_slice(&bad);
            assert_eq!(G2::from_u(&point).err(), Some(EncodingError::NotCanonical));
            let mut point = g2_lem.clone();
            let mut le = bad.clone();
            le.reverse();
            point[at..at + 48].copy_from_slice(&le);
            assert_eq!(G2::from_lem(&point).err(), Some(EncodingError::NotCanonical));
        }
        let mut point = g2_u.clone();
        point[at..at + 48].copy_from_slice(&p_minus_1);
        assert!(G2::from_u(&point).is_ok());
        let mut point = g2_lem.clone();
        let mut le = p_minus_1.clone();
        le.reverse();
        point[at..at + 48].copy_from_slice(&le);
        assert!(G2::from_lem(&point).is_ok());
    }
    assert_eq!(G1::from_u(&g_u[..95]).err(), Some(EncodingError::Length));
    assert_eq!(G2::from_lem(&g2_u[..96]).err(), Some(EncodingError::Length));
}

/// A point off the curve, and a point of the curve outside the subgroup of order r, are rejected.
#[test]
fn invalid_points_are_rejected() {
    // (1, 1) is not on y^2 = x^3 + 4
    let mut off = vec![0u8; 96];
    off[47] = 1;
    off[95] = 1;
    assert_eq!(G1::validate(&G1::from_u(&off).unwrap()).err(), Some(PointError::NotOnCurve));

    // (0, 2) is on the curve (4 = 0 + 4) and has order 3, which divides the cofactor
    let mut order3 = vec![0u8; 96];
    order3[95] = 2;
    let t = G1::from_u(&order3).unwrap();
    assert!(G1::is_on_curve(&t));
    assert_eq!(G1::validate(&t).err(), Some(PointError::NotInSubgroup));
    assert!(G1::is_infinity(&G1::clear_cofactor(&t)));

    // the same construction in G2 is off the twisted curve: 4 != 4(1 + u)
    let mut off2 = vec![0u8; 192];
    off2[191] = 2;
    assert_eq!(G2::validate(&G2::from_u(&off2).unwrap()).err(), Some(PointError::NotOnCurve));
}

/// Points built with snarkjs's arithmetic: on the curve and outside the subgroup (found from a
/// small x), and off the curve but passing the subgroup test alone ((4x, 8y) of the generator).
fn outside_points<G: Group>(v: &Value) {
    let outside = v["on_curve_outside_subgroup"].as_array().unwrap();
    assert!(outside.len() >= 3);
    for point in outside {
        let p = G::from_u(&bytes(point)).unwrap();
        assert!(G::is_on_curve(&p), "{}", G::NAME);
        assert_eq!(G::validate(&p).err(), Some(PointError::NotInSubgroup), "{}", G::NAME);
        assert!(G::validate(&G::clear_cofactor(&p)).is_ok());
    }
    let p = G::from_u(&bytes(&v["off_curve_scaled_generator"])).unwrap();
    assert!(!G::is_on_curve(&p));
    assert_eq!(G::validate(&p).err(), Some(PointError::NotOnCurve), "{}", G::NAME);
}

#[test]
fn points_outside_the_group_g1() {
    outside_points::<G1>(&vectors()["g1_outside"]);
}

#[test]
fn points_outside_the_group_g2() {
    outside_points::<G2>(&vectors()["g2_outside"]);
}
