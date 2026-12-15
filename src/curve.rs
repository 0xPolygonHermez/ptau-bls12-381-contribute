//! BLS12-381 points and scalars on top of blst, with the three point encodings of snarkjs.
//!
//! An affine point is a pair of coordinates (x, y); a coordinate takes 48 bytes in G1 (an Fp
//! number) and 96 bytes in G2 (an Fp2 number c0 + c1*u).
//!
//! - LEM: x then y, each little-endian in Montgomery form (a * 2^384 mod p); Fp2 as c0 then c1.
//!   Infinity is all zero. `.ptau` files store points this way.
//! - U: x then y, each big-endian and not Montgomery; Fp2 as c1 then c0. Infinity is all zero.
//!   Challenge files store points this way.
//! - C: x as in U, with bit 7 of the first byte set when y is negative; infinity is 0x40 followed
//!   by zeros. Response files store points this way. It is not the Zcash encoding.
//!
//! Every `unsafe` block in this module is a call into blst. They are sound for one common reason:
//! each pointer comes from a Rust reference (or a local) to an initialized value of the exact type
//! or byte length blst expects, and blst only reads its inputs and writes its outputs within them.
//! The per-block comments name the lengths that matter.

use blst::*;
use zeroize::Zeroize;

/// Bytes of an Fp number.
pub const FP_BYTES: usize = 48;
/// Bytes of an Fr number.
pub const FR_BYTES: usize = 32;
/// Bytes of the largest encoded point: a G2 point in LEM or U.
pub(crate) const MAX_POINT: usize = 4 * FP_BYTES;

/// p, big-endian.
const P_BE: [u8; FP_BYTES] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];
/// (p - 1) / 2, big-endian: a number of Fp is "negative" when it is larger than this.
const HALF_P_BE: [u8; FP_BYTES] = [
    0x0d, 0x00, 0x88, 0xf5, 0x1c, 0xbf, 0xf3, 0x4d, 0x25, 0x8d, 0xd3, 0xdb, 0x21, 0xa5, 0xd6, 0x6b,
    0xb2, 0x3b, 0xa5, 0xc2, 0x79, 0xc2, 0x89, 0x5f, 0xb3, 0x98, 0x69, 0x50, 0x7b, 0x58, 0x7b, 0x12,
    0x0f, 0x55, 0xff, 0xff, 0x58, 0xa9, 0xff, 0xff, 0xdc, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xd5, 0x55,
];

/// The cofactor of the curve of G1, little-endian: (z - 1)^2 / 3 for the curve parameter z.
const G1_COFACTOR_LE: [u8; 16] = [
    0xab, 0xaa, 0x00, 0x00, 0xab, 0xaa, 0x00, 0x8c, 0x56, 0xe1, 0x55, 0x55, 0x00, 0x8c, 0x6c, 0x39,
];
/// The cofactor of the curve of G2, little-endian (507 bits).
const G2_COFACTOR_LE: [u8; 64] = [
    0xe5, 0x38, 0x72, 0x1c, 0xe3, 0x38, 0x1c, 0xcf, 0x70, 0x0c, 0x6f, 0x78, 0x6e, 0xec, 0x16, 0x16,
    0xae, 0x91, 0x66, 0x3a, 0x29, 0x7e, 0x53, 0x21, 0xef, 0x82, 0x9e, 0x4d, 0xcb, 0xf1, 0x28, 0xa6,
    0xdf, 0x7d, 0x5a, 0x2e, 0x5b, 0x20, 0x8a, 0xa6, 0xba, 0x5a, 0x08, 0x47, 0x45, 0xde, 0x91, 0xcd,
    0x02, 0xa2, 0x76, 0x28, 0x79, 0x50, 0x1d, 0x09, 0xf1, 0xe7, 0x14, 0x54, 0xa9, 0x43, 0xd5, 0x05,
];

/// Why a byte string is not an encoded point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingError {
    /// The slice does not have the length of the encoding.
    Length,
    /// A coordinate is not smaller than p.
    NotCanonical,
    /// A C encoding whose x is the x of no point of the curve.
    NoSuchPoint,
}

/// Why a decoded point cannot be used as an input of a contribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointError {
    Infinity,
    NotOnCurve,
    NotInSubgroup,
}

// ---------------------------------------------------------------------------------------------
// Coordinates: Fp and Fp2
// ---------------------------------------------------------------------------------------------

fn fp_zero() -> blst_fp {
    blst_fp { l: [0; 6] }
}

/// An Fp number from 48 big-endian bytes; `None` if the value is not smaller than p.
fn fp_from_be(bytes: &[u8; FP_BYTES]) -> Option<blst_fp> {
    // arrays compare lexicographically, which for big-endian bytes is the numeric order
    if *bytes >= P_BE {
        return None;
    }
    let mut out = fp_zero();
    // SAFETY: `bytes` is exactly the 48 bytes blst reads.
    unsafe { blst_fp_from_bendian(&mut out, bytes.as_ptr()) };
    Some(out)
}

fn fp_to_be(a: &blst_fp) -> [u8; FP_BYTES] {
    let mut out = [0u8; FP_BYTES];
    // SAFETY: `out` is exactly the 48 bytes blst writes.
    unsafe { blst_bendian_from_fp(out.as_mut_ptr(), a) };
    out
}

/// The Fp number of a small integer.
fn fp_from_u64(v: u64) -> blst_fp {
    let mut out = fp_zero();
    // SAFETY: blst reads six limbs from the array.
    unsafe { blst_fp_from_uint64(&mut out, [v, 0, 0, 0, 0, 0].as_ptr()) };
    out
}

/// Whether 48 little-endian bytes are a number smaller than p.
pub fn is_canonical_fp_le(bytes: &[u8; FP_BYTES]) -> bool {
    let mut be = *bytes;
    be.reverse();
    be < P_BE
}

/// An Fp number from its Montgomery form a*R mod p, 48 little-endian bytes.
fn fp_from_lem(bytes: &[u8; FP_BYTES]) -> Option<blst_fp> {
    let mut be = *bytes;
    be.reverse();
    // The stored integer is a*R mod p. Read as a plain number it gives the element a*R;
    // `blst_fp_from` multiplies by R^-1, which leaves the element a.
    let stored = fp_from_be(&be)?;
    let mut out = fp_zero();
    // SAFETY: both pointers are to initialized `blst_fp` values.
    unsafe { blst_fp_from(&mut out, &stored) };
    Some(out)
}

fn fp_to_lem(a: &blst_fp) -> [u8; FP_BYTES] {
    let mut stored = fp_zero();
    // SAFETY: both pointers are to initialized `blst_fp` values.
    unsafe { blst_fp_to(&mut stored, a) }; // the element a*R
    let mut out = fp_to_be(&stored);
    out.reverse();
    out
}

fn fp_is_zero(a: &blst_fp) -> bool {
    a.l == [0; 6] // the Montgomery form of zero is zero
}

/// snarkjs's sign of an Fp number: negative when it is larger than (p - 1) / 2.
fn fp_is_negative(a: &blst_fp) -> bool {
    fp_to_be(a) > HALF_P_BE
}

/// snarkjs's sign of an Fp2 number: the sign of c1, or the sign of c0 when c1 is zero.
fn fp2_is_negative(a: &blst_fp2) -> bool {
    if fp_is_zero(&a.fp[1]) {
        fp_is_negative(&a.fp[0])
    } else {
        fp_is_negative(&a.fp[1])
    }
}

/// The first or the second of two Fp numbers stored one after the other.
fn half(bytes: &[u8], first: bool) -> &[u8; FP_BYTES] {
    assert_eq!(bytes.len(), 2 * FP_BYTES);
    let range = if first { 0..FP_BYTES } else { FP_BYTES..2 * FP_BYTES };
    bytes[range].try_into().expect("48 bytes")
}

/// An Fp2 number from U bytes: c1 then c0, big-endian.
fn fp2_from_u(bytes: &[u8]) -> Option<blst_fp2> {
    let c1 = fp_from_be(half(bytes, true))?;
    let c0 = fp_from_be(half(bytes, false))?;
    Some(blst_fp2 { fp: [c0, c1] })
}

fn fp2_to_u(a: &blst_fp2, out: &mut [u8]) {
    out[..FP_BYTES].copy_from_slice(&fp_to_be(&a.fp[1]));
    out[FP_BYTES..].copy_from_slice(&fp_to_be(&a.fp[0]));
}

/// An Fp2 number from LEM bytes: c0 then c1, little-endian Montgomery.
fn fp2_from_lem(bytes: &[u8]) -> Option<blst_fp2> {
    let c0 = fp_from_lem(half(bytes, true))?;
    let c1 = fp_from_lem(half(bytes, false))?;
    Some(blst_fp2 { fp: [c0, c1] })
}

fn fp2_to_lem(a: &blst_fp2, out: &mut [u8]) {
    out[..FP_BYTES].copy_from_slice(&fp_to_lem(&a.fp[0]));
    out[FP_BYTES..].copy_from_slice(&fp_to_lem(&a.fp[1]));
}

// ---------------------------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------------------------

/// A number of Fr. Scalars hold secret material, so the type wipes itself when dropped.
///
/// Moving a value in Rust copies its bytes and leaves the old ones where they were, unwiped. So
/// a secret is never moved: it is written into a `Scalar` that already sits where it will stay
/// (`set`, `set_montgomery_le`, `mul_assign`), and the type has no `Clone`. The functions that
/// return a `Scalar` by value (`from_u64`, `from_be_bytes`, `mul`) are for public numbers and tests.
pub struct Scalar(blst_fr);

impl Scalar {
    pub fn zero() -> Self {
        Scalar(blst_fr { l: [0; 4] })
    }

    pub fn one() -> Self {
        Self::from_u64(1)
    }

    pub fn from_u64(v: u64) -> Self {
        let mut out = Self::zero();
        // SAFETY: blst reads four limbs from the array.
        unsafe { blst_fr_from_uint64(&mut out.0, [v, 0, 0, 0].as_ptr()) };
        out
    }

    /// A scalar from 32 big-endian bytes; `None` if the value is not smaller than r.
    pub fn from_be_bytes(bytes: &[u8; FR_BYTES]) -> Option<Self> {
        let mut s = blst_scalar { b: [0; 32] };
        let mut out = Self::zero();
        // SAFETY: `bytes` is exactly the 32 bytes blst reads; the rest are initialized locals.
        let canonical = unsafe {
            blst_scalar_from_bendian(&mut s, bytes.as_ptr());
            let ok = blst_scalar_fr_check(&s);
            blst_fr_from_scalar(&mut out.0, &s);
            ok
        };
        s.b.zeroize();
        canonical.then_some(out)
    }

    /// Sets the scalar from its Montgomery form a * 2^256 mod r, 32 little-endian bytes, and
    /// returns whether the stored value was smaller than r; if not, the scalar is left at zero.
    /// This is how snarkjs turns random bits into a scalar.
    pub fn set_montgomery_le(&mut self, bytes: &[u8; FR_BYTES]) -> bool {
        let mut s = blst_scalar { b: [0; 32] };
        let mut stored = Self::zero();
        // SAFETY: `bytes` is exactly the 32 bytes blst reads; the rest are initialized values.
        let canonical = unsafe {
            blst_scalar_from_lendian(&mut s, bytes.as_ptr());
            let ok = blst_scalar_fr_check(&s);
            blst_fr_from_scalar(&mut stored.0, &s); // the element a*R
            blst_fr_from(&mut self.0, &stored.0); // times R^-1: the element a
            ok
        };
        s.b.zeroize();
        if !canonical {
            self.0.l.zeroize();
        }
        canonical
    }

    /// Copies the value of another scalar into this one.
    pub fn set(&mut self, other: &Scalar) {
        self.0.l = other.0.l;
    }

    /// Multiplies this scalar by another, in place.
    pub fn mul_assign(&mut self, other: &Scalar) {
        let this: *mut blst_fr = &mut self.0;
        // SAFETY: both pointers are to initialized `blst_fr` values, and blst allows the result
        // to be one of the factors.
        unsafe { blst_fr_mul(this, this, &other.0) };
    }

    pub fn is_zero(&self) -> bool {
        self.0.l == [0; 4] // the Montgomery form of zero is zero
    }

    pub fn mul(&self, other: &Scalar) -> Scalar {
        let mut out = Self::zero();
        // SAFETY: the three pointers are to initialized `blst_fr` values.
        unsafe { blst_fr_mul(&mut out.0, &self.0, &other.0) };
        out
    }

    /// Writes the value as 32 little-endian bytes where they will stay: no other copy is made.
    pub fn write_le_bytes(&self, out: &mut [u8; FR_BYTES]) {
        // SAFETY: `blst_scalar` is a C struct of one field, an array of 32 bytes, so a pointer
        // to such an array points to one; blst writes those 32 bytes and reads an initialized
        // `blst_fr`.
        unsafe { blst_scalar_from_fr(out.as_mut_ptr().cast::<blst_scalar>(), &self.0) };
    }

    /// 1 / self, for a scalar other than zero (zero gives zero).
    pub fn inverse(&self) -> Scalar {
        let mut out = Self::zero();
        // SAFETY: both pointers are to initialized `blst_fr` values.
        unsafe { blst_fr_eucl_inverse(&mut out.0, &self.0) };
        out
    }

    /// -self.
    pub fn opposite(&self) -> Scalar {
        let mut out = Self::zero();
        // SAFETY: both pointers are to initialized `blst_fr` values.
        unsafe { blst_fr_cneg(&mut out.0, &self.0, true) };
        out
    }

    /// self to the integer of the little-endian bytes `exponent`. Not for secret exponents: the
    /// time depends on them.
    pub fn power(&self, exponent: &[u8]) -> Scalar {
        let mut out = Self::one();
        for bit in (0..8 * exponent.len()).rev() {
            out = out.mul(&out);
            if (exponent[bit / 8] >> (bit % 8)) & 1 == 1 {
                out.mul_assign(self);
            }
        }
        out
    }

    /// The value as 32 little-endian bytes, the form blst multiplies points by.
    pub fn to_le_bytes(&self) -> zeroize::Zeroizing<[u8; FR_BYTES]> {
        let mut s = blst_scalar { b: [0; 32] };
        // SAFETY: both pointers are to initialized values of the types blst expects.
        unsafe { blst_scalar_from_fr(&mut s, &self.0) };
        let out = zeroize::Zeroizing::new(s.b);
        s.b.zeroize();
        out
    }
}

impl Drop for Scalar {
    fn drop(&mut self) {
        self.0.l.zeroize();
    }
}

// ---------------------------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------------------------

/// A point that passed `Group::validate`: on the curve, of order r, not the point at infinity.
/// Nothing else makes one, so a scalar can only multiply a point that was checked.
pub struct Valid<G: Group>(G::Affine);

impl<G: Group> Valid<G> {
    pub fn point(&self) -> &G::Affine {
        &self.0
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::G1 {}
    impl Sealed for super::G2 {}
}

/// One of the two groups of points, G1 or G2. Nothing else can implement it: unsafe code relies
/// on what `Affine` is for these two.
pub trait Group: sealed::Sealed + Copy + Send + Sync + 'static {
    /// An affine point: a blst struct of two coordinates and nothing else, valid for any bytes.
    /// As in blst, (0, 0) stands for the point at infinity.
    type Affine: Copy + Send + Sync;

    const NAME: &'static str;
    /// Bytes of one coordinate: 48 in G1, 96 in G2.
    const COORD: usize;
    /// Bytes of a point in the LEM and U encodings.
    const POINT: usize = 2 * Self::COORD;

    fn generator() -> Self::Affine;
    fn infinity() -> Self::Affine;
    fn is_infinity(p: &Self::Affine) -> bool;
    fn equal(a: &Self::Affine, b: &Self::Affine) -> bool;
    /// Whether the point satisfies the curve equation (infinity does).
    fn is_on_curve(p: &Self::Affine) -> bool;
    /// Whether a point of the curve lies in the subgroup of order r. The answer means nothing
    /// for a point that is not on the curve: use `validate`.
    fn is_in_subgroup(p: &Self::Affine) -> bool;
    /// The point multiplied by a scalar. It takes a validated point because blst multiplies with
    /// an endomorphism (GLV in G1, GLS in G2) that is only correct in the subgroup of order r.
    fn mul(p: &Valid<Self>, k: &Scalar) -> Self::Affine;
    /// Any point of the curve multiplied by the cofactor, which lands in the subgroup of order r.
    fn clear_cofactor(p: &Self::Affine) -> Self::Affine;
    /// The point of the curve with this x (its `COORD` canonical LEM bytes) whose y has the given
    /// sign; `None` when x^3 + b is not a square, that is, when no point has this x.
    fn point_with_x(x_lem: &[u8], negative: bool) -> Option<Self::Affine>;

    fn from_lem(bytes: &[u8]) -> Result<Self::Affine, EncodingError>;
    fn from_u(bytes: &[u8]) -> Result<Self::Affine, EncodingError>;
    fn to_lem(p: &Self::Affine, out: &mut [u8]);
    fn to_u(p: &Self::Affine, out: &mut [u8]);
    /// Whether y is negative in snarkjs's sense: the flag of the C encoding.
    fn y_is_negative(p: &Self::Affine) -> bool;
    /// The point with the same x and the opposite y.
    fn opposite(p: &Self::Affine) -> Self::Affine;

    /// The C encoding, `COORD` bytes.
    fn to_c(p: &Self::Affine, out: &mut [u8]) {
        assert_eq!(out.len(), Self::COORD);
        if Self::is_infinity(p) {
            out.fill(0);
            out[0] = 0x40;
            return;
        }
        let mut u = [0u8; MAX_POINT];
        Self::to_u(p, &mut u[..Self::POINT]);
        out.copy_from_slice(&u[..Self::COORD]);
        if Self::y_is_negative(p) {
            out[0] |= 0x80; // p has 381 bits, so the three top bits of x are free
        }
    }

    /// The x of a C encoding, in a pair whose y is zero: not a point of the curve. `None` for
    /// the point at infinity, which as in snarkjs the second bit alone makes.
    fn x_of_c(bytes: &[u8]) -> Result<Option<Self::Affine>, EncodingError> {
        check_len(bytes, Self::COORD)?;
        if bytes[0] & 0x40 != 0 {
            return Ok(None);
        }
        // x through the decoder of U, which refuses a coordinate that is not smaller than p
        let mut u = [0u8; MAX_POINT];
        u[..Self::COORD].copy_from_slice(bytes);
        u[0] &= 0x7f;
        Self::from_u(&u[..Self::POINT]).map(Some)
    }

    /// The point of a C encoding: the one with this x whose y has the sign of the top bit, or
    /// the point at infinity.
    fn from_c(bytes: &[u8]) -> Result<Self::Affine, EncodingError> {
        let Some(x_only) = Self::x_of_c(bytes)? else { return Ok(Self::infinity()) };
        let mut lem = [0u8; MAX_POINT];
        Self::to_lem(&x_only, &mut lem[..Self::POINT]);
        Self::point_with_x(&lem[..Self::COORD], bytes[0] & 0x80 != 0).ok_or(EncodingError::NoSuchPoint)
    }

    /// The sum of two points of the curve; either may be the point at infinity.
    fn add(a: &Self::Affine, b: &Self::Affine) -> Self::Affine;
    /// `p` times the integer of the 32 little-endian bytes `k`, for a point of the subgroup or
    /// the point at infinity. It uses no endomorphism, so `k` need not be smaller than `r`; it
    /// is slower than `mul`, and it is not for secrets. On the rest of the curve it is right
    /// unless the point has a very small order (blst builds its table of multiples with an
    /// addition that does not take the point at infinity): the points of order 3 of G1.
    fn mul_any(p: &Self::Affine, k: &[u8; FR_BYTES]) -> Self::Affine;

    /// Checks that a decoded point can be the input of a contribution.
    fn validate(p: &Self::Affine) -> Result<Valid<Self>, PointError> {
        if Self::is_infinity(p) {
            return Err(PointError::Infinity);
        }
        if !Self::is_on_curve(p) {
            return Err(PointError::NotOnCurve);
        }
        if !Self::is_in_subgroup(p) {
            return Err(PointError::NotInSubgroup);
        }
        Ok(Valid(*p))
    }
}

fn check_len(bytes: &[u8], expected: usize) -> Result<(), EncodingError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(EncodingError::Length)
    }
}

/// The group of points of order r of the curve y^2 = x^3 + 4 over Fp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G1;

impl Group for G1 {
    type Affine = blst_p1_affine;
    const NAME: &'static str = "G1";
    const COORD: usize = FP_BYTES;

    fn generator() -> blst_p1_affine {
        // SAFETY: blst returns a pointer to a static constant.
        unsafe { *blst_p1_affine_generator() }
    }

    fn infinity() -> blst_p1_affine {
        blst_p1_affine { x: fp_zero(), y: fp_zero() }
    }

    fn is_infinity(p: &blst_p1_affine) -> bool {
        // SAFETY: the pointer is to an initialized point.
        unsafe { blst_p1_affine_is_inf(p) }
    }

    fn equal(a: &blst_p1_affine, b: &blst_p1_affine) -> bool {
        // SAFETY: both pointers are to initialized points.
        unsafe { blst_p1_affine_is_equal(a, b) }
    }

    fn is_on_curve(p: &blst_p1_affine) -> bool {
        // SAFETY: the pointer is to an initialized point.
        unsafe { blst_p1_affine_on_curve(p) }
    }

    fn is_in_subgroup(p: &blst_p1_affine) -> bool {
        // SAFETY: the pointer is to an initialized point.
        unsafe { blst_p1_affine_in_g1(p) }
    }

    fn mul(p: &Valid<Self>, k: &Scalar) -> blst_p1_affine {
        let mut scalar = blst_scalar { b: [0; FR_BYTES] }; // the scalar as the bytes blst multiplies by
        let mut projective = blst_p1::default();
        let mut product = blst_p1::default();
        let mut out = Self::infinity();
        // SAFETY: for 256 bits blst reads the 32 bytes of `scalar`; everything is initialized.
        unsafe {
            blst_scalar_from_fr(&mut scalar, &k.0);
            blst_p1_from_affine(&mut projective, &p.0);
            blst_p1_mult(&mut product, &projective, scalar.b.as_ptr(), 8 * FR_BYTES);
            blst_p1_to_affine(&mut out, &product);
        }
        scalar.b.zeroize();
        out
    }

    fn add(a: &blst_p1_affine, b: &blst_p1_affine) -> blst_p1_affine {
        let mut projective = blst_p1::default();
        let mut sum = blst_p1::default();
        let mut out = Self::infinity();
        // SAFETY: the points are initialized values of the types blst expects.
        unsafe {
            blst_p1_from_affine(&mut projective, a);
            blst_p1_add_or_double_affine(&mut sum, &projective, b);
            blst_p1_to_affine(&mut out, &sum);
        }
        out
    }

    fn mul_any(p: &blst_p1_affine, k: &[u8; FR_BYTES]) -> blst_p1_affine {
        let mut projective = blst_p1::default();
        let mut product = blst_p1::default();
        let mut out = Self::infinity();
        // The unchecked multiplication is the plain windowed one, without the endomorphism.
        // SAFETY: blst reads the 32 bytes of `k`, whose length in bits is given; the points are
        // initialized locals.
        unsafe {
            blst_p1_from_affine(&mut projective, p);
            blst_p1_unchecked_mult(&mut product, &projective, k.as_ptr(), 8 * FR_BYTES);
            blst_p1_to_affine(&mut out, &product);
        }
        out
    }

    fn clear_cofactor(p: &blst_p1_affine) -> blst_p1_affine {
        let mut projective = blst_p1::default();
        let mut product = blst_p1::default();
        let mut out = Self::infinity();
        // The unchecked multiplication is the plain windowed one, correct on the whole curve.
        // SAFETY: blst reads the whole cofactor, whose length in bits is given; the points are
        // initialized locals.
        unsafe {
            blst_p1_from_affine(&mut projective, p);
            blst_p1_unchecked_mult(&mut product, &projective, G1_COFACTOR_LE.as_ptr(), 8 * G1_COFACTOR_LE.len());
            blst_p1_to_affine(&mut out, &product);
        }
        out
    }

    fn point_with_x(x_lem: &[u8], negative: bool) -> Option<blst_p1_affine> {
        let x = fp_from_lem(x_lem.try_into().expect("an Fp number has 48 bytes")).expect("a canonical coordinate");
        let b = fp_from_u64(4);
        let (mut x2, mut x3, mut rhs, mut y) = (fp_zero(), fp_zero(), fp_zero(), fp_zero());
        // SAFETY: every pointer is to an initialized `blst_fp`, and no output is also an input.
        let is_square = unsafe {
            blst_fp_sqr(&mut x2, &x);
            blst_fp_mul(&mut x3, &x2, &x);
            blst_fp_add(&mut rhs, &x3, &b);
            blst_fp_sqrt(&mut y, &rhs)
        };
        if !is_square {
            return None;
        }
        if fp_is_negative(&y) != negative {
            let root = y;
            // SAFETY: both pointers are to initialized `blst_fp` values.
            unsafe { blst_fp_cneg(&mut y, &root, true) };
        }
        Some(blst_p1_affine { x, y })
    }

    fn from_lem(bytes: &[u8]) -> Result<blst_p1_affine, EncodingError> {
        check_len(bytes, Self::POINT)?;
        let x = fp_from_lem(half(bytes, true)).ok_or(EncodingError::NotCanonical)?;
        let y = fp_from_lem(half(bytes, false)).ok_or(EncodingError::NotCanonical)?;
        Ok(blst_p1_affine { x, y })
    }

    fn from_u(bytes: &[u8]) -> Result<blst_p1_affine, EncodingError> {
        check_len(bytes, Self::POINT)?;
        let x = fp_from_be(half(bytes, true)).ok_or(EncodingError::NotCanonical)?;
        let y = fp_from_be(half(bytes, false)).ok_or(EncodingError::NotCanonical)?;
        Ok(blst_p1_affine { x, y })
    }

    fn to_lem(p: &blst_p1_affine, out: &mut [u8]) {
        assert_eq!(out.len(), Self::POINT);
        out[..FP_BYTES].copy_from_slice(&fp_to_lem(&p.x));
        out[FP_BYTES..].copy_from_slice(&fp_to_lem(&p.y));
    }

    fn to_u(p: &blst_p1_affine, out: &mut [u8]) {
        assert_eq!(out.len(), Self::POINT);
        out[..FP_BYTES].copy_from_slice(&fp_to_be(&p.x));
        out[FP_BYTES..].copy_from_slice(&fp_to_be(&p.y));
    }

    fn y_is_negative(p: &blst_p1_affine) -> bool {
        fp_is_negative(&p.y)
    }

    fn opposite(p: &blst_p1_affine) -> blst_p1_affine {
        let mut y = fp_zero();
        // SAFETY: both pointers are to initialized `blst_fp` values.
        unsafe { blst_fp_cneg(&mut y, &p.y, true) };
        blst_p1_affine { x: p.x, y }
    }
}

/// The group of points of order r of the twisted curve y^2 = x^3 + 4(1 + u) over Fp2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G2;

impl Group for G2 {
    type Affine = blst_p2_affine;
    const NAME: &'static str = "G2";
    const COORD: usize = 2 * FP_BYTES;

    fn generator() -> blst_p2_affine {
        // SAFETY: blst returns a pointer to a static constant.
        unsafe { *blst_p2_affine_generator() }
    }

    fn infinity() -> blst_p2_affine {
        let zero = blst_fp2 { fp: [fp_zero(), fp_zero()] };
        blst_p2_affine { x: zero, y: zero }
    }

    fn is_infinity(p: &blst_p2_affine) -> bool {
        // SAFETY: the pointer is to an initialized point.
        unsafe { blst_p2_affine_is_inf(p) }
    }

    fn equal(a: &blst_p2_affine, b: &blst_p2_affine) -> bool {
        // SAFETY: both pointers are to initialized points.
        unsafe { blst_p2_affine_is_equal(a, b) }
    }

    fn is_on_curve(p: &blst_p2_affine) -> bool {
        // SAFETY: the pointer is to an initialized point.
        unsafe { blst_p2_affine_on_curve(p) }
    }

    fn is_in_subgroup(p: &blst_p2_affine) -> bool {
        // SAFETY: the pointer is to an initialized point.
        unsafe { blst_p2_affine_in_g2(p) }
    }

    fn mul(p: &Valid<Self>, k: &Scalar) -> blst_p2_affine {
        let mut scalar = blst_scalar { b: [0; FR_BYTES] }; // the scalar as the bytes blst multiplies by
        let mut projective = blst_p2::default();
        let mut product = blst_p2::default();
        let mut out = Self::infinity();
        // SAFETY: for 256 bits blst reads the 32 bytes of `scalar`; everything is initialized.
        unsafe {
            blst_scalar_from_fr(&mut scalar, &k.0);
            blst_p2_from_affine(&mut projective, &p.0);
            blst_p2_mult(&mut product, &projective, scalar.b.as_ptr(), 8 * FR_BYTES);
            blst_p2_to_affine(&mut out, &product);
        }
        scalar.b.zeroize();
        out
    }

    fn add(a: &blst_p2_affine, b: &blst_p2_affine) -> blst_p2_affine {
        let mut projective = blst_p2::default();
        let mut sum = blst_p2::default();
        let mut out = Self::infinity();
        // SAFETY: the points are initialized values of the types blst expects.
        unsafe {
            blst_p2_from_affine(&mut projective, a);
            blst_p2_add_or_double_affine(&mut sum, &projective, b);
            blst_p2_to_affine(&mut out, &sum);
        }
        out
    }

    fn mul_any(p: &blst_p2_affine, k: &[u8; FR_BYTES]) -> blst_p2_affine {
        let mut projective = blst_p2::default();
        let mut product = blst_p2::default();
        let mut out = Self::infinity();
        // The unchecked multiplication is the plain windowed one, without the endomorphism.
        // SAFETY: blst reads the 32 bytes of `k`, whose length in bits is given; the points are
        // initialized locals.
        unsafe {
            blst_p2_from_affine(&mut projective, p);
            blst_p2_unchecked_mult(&mut product, &projective, k.as_ptr(), 8 * FR_BYTES);
            blst_p2_to_affine(&mut out, &product);
        }
        out
    }

    fn clear_cofactor(p: &blst_p2_affine) -> blst_p2_affine {
        let mut projective = blst_p2::default();
        let mut product = blst_p2::default();
        let mut out = Self::infinity();
        // The unchecked multiplication is the plain windowed one, correct on the whole curve.
        // SAFETY: blst reads the whole cofactor, whose length in bits is given; the points are
        // initialized locals.
        unsafe {
            blst_p2_from_affine(&mut projective, p);
            blst_p2_unchecked_mult(&mut product, &projective, G2_COFACTOR_LE.as_ptr(), 8 * G2_COFACTOR_LE.len());
            blst_p2_to_affine(&mut out, &product);
        }
        out
    }

    fn point_with_x(x_lem: &[u8], negative: bool) -> Option<blst_p2_affine> {
        let x = fp2_from_lem(x_lem).expect("a canonical coordinate");
        let b = blst_fp2 { fp: [fp_from_u64(4), fp_from_u64(4)] };
        let (mut x2, mut x3, mut rhs, mut y) = (blst_fp2 { fp: [fp_zero(), fp_zero()] }, blst_fp2 { fp: [fp_zero(), fp_zero()] }, blst_fp2 { fp: [fp_zero(), fp_zero()] }, blst_fp2 { fp: [fp_zero(), fp_zero()] });
        // SAFETY: every pointer is to an initialized `blst_fp2`, and no output is also an input.
        let is_square = unsafe {
            blst_fp2_sqr(&mut x2, &x);
            blst_fp2_mul(&mut x3, &x2, &x);
            blst_fp2_add(&mut rhs, &x3, &b);
            blst_fp2_sqrt(&mut y, &rhs)
        };
        if !is_square {
            return None;
        }
        if fp2_is_negative(&y) != negative {
            let root = y;
            // SAFETY: both pointers are to initialized `blst_fp2` values.
            unsafe { blst_fp2_cneg(&mut y, &root, true) };
        }
        Some(blst_p2_affine { x, y })
    }

    fn from_lem(bytes: &[u8]) -> Result<blst_p2_affine, EncodingError> {
        check_len(bytes, Self::POINT)?;
        let x = fp2_from_lem(&bytes[..Self::COORD]).ok_or(EncodingError::NotCanonical)?;
        let y = fp2_from_lem(&bytes[Self::COORD..]).ok_or(EncodingError::NotCanonical)?;
        Ok(blst_p2_affine { x, y })
    }

    fn from_u(bytes: &[u8]) -> Result<blst_p2_affine, EncodingError> {
        check_len(bytes, Self::POINT)?;
        let x = fp2_from_u(&bytes[..Self::COORD]).ok_or(EncodingError::NotCanonical)?;
        let y = fp2_from_u(&bytes[Self::COORD..]).ok_or(EncodingError::NotCanonical)?;
        Ok(blst_p2_affine { x, y })
    }

    fn to_lem(p: &blst_p2_affine, out: &mut [u8]) {
        assert_eq!(out.len(), Self::POINT);
        fp2_to_lem(&p.x, &mut out[..Self::COORD]);
        fp2_to_lem(&p.y, &mut out[Self::COORD..]);
    }

    fn to_u(p: &blst_p2_affine, out: &mut [u8]) {
        assert_eq!(out.len(), Self::POINT);
        fp2_to_u(&p.x, &mut out[..Self::COORD]);
        fp2_to_u(&p.y, &mut out[Self::COORD..]);
    }

    fn y_is_negative(p: &blst_p2_affine) -> bool {
        fp2_is_negative(&p.y)
    }

    fn opposite(p: &blst_p2_affine) -> blst_p2_affine {
        let mut y = blst_fp2 { fp: [fp_zero(), fp_zero()] };
        // SAFETY: both pointers are to initialized `blst_fp2` values.
        unsafe { blst_fp2_cneg(&mut y, &p.y, true) };
        blst_p2_affine { x: p.x, y }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Adds one to a big-endian number in place.
    fn increment(n: &mut [u8]) {
        for b in n.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    #[test]
    fn constants_are_p_and_half_p() {
        // p is rejected and p - 1 accepted, and (p - 1) + 1 is zero in the field
        assert!(fp_from_be(&P_BE).is_none());
        let mut p_minus_1 = P_BE;
        p_minus_1[FP_BYTES - 1] -= 1;
        let a = fp_from_be(&p_minus_1).expect("p - 1 is canonical");
        let one = fp_from_be(&{
            let mut o = [0u8; FP_BYTES];
            o[FP_BYTES - 1] = 1;
            o
        })
        .unwrap();
        let mut sum = fp_zero();
        // SAFETY: the three pointers are to initialized `blst_fp` values.
        unsafe { blst_fp_add(&mut sum, &a, &one) };
        assert!(fp_is_zero(&sum));

        // 2 * HALF_P + 1 == p, computed on the bytes
        let mut twice = [0u8; FP_BYTES];
        let mut carry = 0u16;
        for i in (0..FP_BYTES).rev() {
            let v = 2 * HALF_P_BE[i] as u16 + carry;
            twice[i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        increment(&mut twice);
        assert_eq!(twice, P_BE);
    }

    #[test]
    fn canonical_little_endian_numbers() {
        let mut p_le = P_BE;
        p_le.reverse();
        assert!(!is_canonical_fp_le(&p_le));
        p_le[0] -= 1;
        assert!(is_canonical_fp_le(&p_le)); // p - 1
        assert!(is_canonical_fp_le(&[0; FP_BYTES]));
        assert!(!is_canonical_fp_le(&[0xff; FP_BYTES]));
    }

    #[test]
    fn sign_changes_exactly_above_half_p() {
        let at = fp_from_be(&HALF_P_BE).unwrap();
        let mut above_bytes = HALF_P_BE;
        increment(&mut above_bytes);
        let above = fp_from_be(&above_bytes).unwrap();
        assert!(!fp_is_negative(&at));
        assert!(fp_is_negative(&above));
        assert!(!fp_is_negative(&fp_zero()));
    }

    #[test]
    fn lem_is_the_montgomery_form() {
        // the LEM bytes of 1 are R mod p, little-endian, which is not the number 1
        let one = fp_from_be(&{
            let mut o = [0u8; FP_BYTES];
            o[FP_BYTES - 1] = 1;
            o
        })
        .unwrap();
        let lem = fp_to_lem(&one);
        let mut plain_one = [0u8; FP_BYTES];
        plain_one[0] = 1;
        assert_ne!(lem, plain_one);
        assert!(fp_is_zero(&fp_from_lem(&[0u8; FP_BYTES]).unwrap()));
        // round trip
        let back = fp_from_lem(&lem).unwrap();
        assert_eq!(fp_to_be(&back), fp_to_be(&one));
    }

    #[test]
    fn scalar_bounds() {
        // r - 1 is accepted, r is not
        let r_be: [u8; 32] = [
            0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
            0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
        ];
        assert!(Scalar::from_be_bytes(&r_be).is_none());
        let mut r_minus_1 = r_be;
        r_minus_1[31] = 0;
        let m = Scalar::from_be_bytes(&r_minus_1).expect("r - 1 is canonical");
        // (r - 1)^2 == 1
        assert_eq!(m.mul(&m).to_le_bytes()[..], Scalar::one().to_le_bytes()[..]);
    }

    #[test]
    fn montgomery_form_of_a_scalar() {
        // the stored number 1 is the scalar R^-1, so multiplying it by R = 2^256 gives 1
        let mut one = [0u8; FR_BYTES];
        one[0] = 1;
        let mut r_inverse = Scalar::zero();
        assert!(r_inverse.set_montgomery_le(&one));
        let mut r_factor = Scalar::from_u64(1 << 32);
        for _ in 0..3 {
            r_factor = r_factor.mul(&r_factor); // 2^64, 2^128, 2^256
        }
        assert_eq!(r_inverse.mul(&r_factor).to_le_bytes()[..], Scalar::one().to_le_bytes()[..]);
        // r is rejected, r - 1 accepted
        let mut r_le: [u8; 32] = [
            0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
            0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
        ];
        r_le.reverse();
        let mut s = Scalar::from_u64(7);
        assert!(!s.set_montgomery_le(&r_le));
        assert!(s.is_zero()); // a refused value leaves zero, not the earlier content
        // nor its own residue: r + 1 and 2^256 - 1 reduce to something other than zero
        r_le[0] = 2;
        assert!(!s.set_montgomery_le(&r_le) && s.is_zero());
        assert!(!s.set_montgomery_le(&[0xff; FR_BYTES]) && s.is_zero());
        r_le[0] = 0;
        assert!(s.set_montgomery_le(&r_le) && !s.is_zero());
        assert!(s.set_montgomery_le(&[0; FR_BYTES]) && s.is_zero());
        assert!(!r_inverse.is_zero());
    }

    #[test]
    fn scalars_change_in_place() {
        let mut a = Scalar::zero();
        a.set(&Scalar::from_u64(6));
        a.mul_assign(&Scalar::from_u64(7));
        assert_eq!(a.to_le_bytes()[..], Scalar::from_u64(42).to_le_bytes()[..]);
        a.mul_assign(&Scalar::from_u64(0));
        assert!(a.is_zero());
    }

    #[test]
    fn a_dropped_scalar_is_wiped() {
        let mut slot = std::mem::ManuallyDrop::new(Scalar::from_u64(0x1234_5678_9abc_def0));
        assert_ne!(slot.0.l, [0; 4]);
        // SAFETY: the value is dropped once, here, and never used as a `Scalar` again; its
        // storage is still owned by `slot`, and four `u64` are valid for any bit pattern.
        let after = unsafe {
            std::mem::ManuallyDrop::drop(&mut slot);
            std::ptr::read_volatile(std::ptr::addr_of!(slot.0.l))
        };
        assert_eq!(after, [0; 4]);
    }

    #[test]
    fn g1_cofactor_is_the_one_of_the_curve_parameter() {
        // h = (z - 1)^2 / 3 with z = -0xd201000000010000
        let z_minus_1: u128 = 0xd201000000010000 + 1; // |z - 1|
        let square = z_minus_1 * z_minus_1;
        assert_eq!(square % 3, 0);
        assert_eq!(G1_COFACTOR_LE, (square / 3).to_le_bytes());
    }

    #[test]
    fn points_with_a_given_x() {
        // x = 0 is left out: its points have order 3 and the cofactor sends them to infinity
        for group_x in 1u8..8 {
            let mut x = [0u8; 2 * FP_BYTES];
            x[..FP_BYTES].copy_from_slice(&fp_to_lem(&fp_from_u64(group_x as u64)));
            for negative in [false, true] {
                if let Some(p) = G1::point_with_x(&x[..FP_BYTES], negative) {
                    assert!(G1::is_on_curve(&p) && !G1::is_infinity(&p));
                    assert_eq!(G1::y_is_negative(&p), negative);
                    // a point picked by its x is outside the subgroup, and the cofactor brings it in
                    assert_eq!(G1::validate(&p).err(), Some(PointError::NotInSubgroup));
                    assert!(G1::validate(&G1::clear_cofactor(&p)).is_ok());
                }
                if let Some(p) = G2::point_with_x(&x, negative) {
                    assert!(G2::is_on_curve(&p) && !G2::is_infinity(&p));
                    assert_eq!(G2::y_is_negative(&p), negative);
                    assert_eq!(G2::validate(&p).err(), Some(PointError::NotInSubgroup));
                    assert!(G2::validate(&G2::clear_cofactor(&p)).is_ok());
                }
            }
        }
        // in G1, x = 0 gives (0, 2) and (0, -2), of order 3; x = 1 gives none: 5 is not a square
        let order3 = G1::point_with_x(&[0u8; FP_BYTES], false).unwrap();
        assert_eq!(fp_to_be(&order3.y)[FP_BYTES - 1], 2);
        assert!(G1::is_infinity(&G1::clear_cofactor(&order3)));
        assert!(G1::point_with_x(&fp_to_lem(&fp_from_u64(1)), false).is_none());
        assert!(G1::point_with_x(&fp_to_lem(&fp_from_u64(4)), true).is_some());
    }

    /// `add` and `mul_any` on the cases that formulas tend to miss, in both groups.
    #[test]
    fn sums_and_products_of_any_point() {
        fn check<G: Group>() {
            let g = G::generator();
            let o = G::infinity();
            let le = |v: u64| {
                let mut k = [0u8; FR_BYTES];
                k[..8].copy_from_slice(&v.to_le_bytes());
                k
            };
            let two_g = G::add(&g, &g);
            assert!(!G::is_infinity(&two_g) && G::is_on_curve(&two_g) && !G::equal(&two_g, &g));
            assert!(G::equal(&G::mul_any(&g, &le(2)), &two_g));
            assert!(G::equal(&G::mul_any(&g, &le(5)), &G::add(&G::add(&two_g, &two_g), &g)));
            assert!(G::is_infinity(&G::add(&g, &G::opposite(&g))));
            assert!(G::equal(&G::add(&g, &o), &g) && G::equal(&G::add(&o, &g), &g) && G::is_infinity(&G::add(&o, &o)));
            assert!(G::is_infinity(&G::mul_any(&o, &le(7))) && G::is_infinity(&G::mul_any(&g, &le(0))));
            assert!(G::equal(&G::mul_any(&g, &le(1)), &g));
            // r - 1 gives the opposite, and the product agrees with `mul` on a valid point
            let minus_one = Scalar::one().opposite();
            assert!(G::equal(&G::mul_any(&g, &minus_one.to_le_bytes()), &G::opposite(&g)));
            let k = Scalar::from_u64(0x1234_5678_9abc_def1).power(&[77]);
            let valid = G::validate(&two_g).unwrap();
            assert!(G::equal(&G::mul_any(&two_g, &k.to_le_bytes()), &G::mul(&valid, &k)));
        }
        check::<G1>();
        check::<G2>();
    }

    #[test]
    fn scalar_inverse_opposite_and_power() {
        let a = Scalar::from_u64(987_654_321);
        assert!(a.mul(&a.inverse()).0.l == Scalar::one().0.l);
        assert!(a.opposite().opposite().0.l == a.0.l && a.opposite().0.l != a.0.l);
        assert!(a.power(&[5]).0.l == a.mul(&a).mul(&a).mul(&a).mul(&a).0.l);
        assert!(a.power(&[0, 1]).0.l == a.power(&[16]).power(&[16]).0.l);
        assert!(a.power(&[]).0.l == Scalar::one().0.l);
    }

    #[test]
    fn generators_are_valid_and_infinity_is_not() {
        assert!(G1::validate(&G1::generator()).is_ok());
        assert!(G2::validate(&G2::generator()).is_ok());
        assert_eq!(G1::validate(&G1::infinity()).err(), Some(PointError::Infinity));
        assert_eq!(G2::validate(&G2::infinity()).err(), Some(PointError::Infinity));
        // the cofactor is a multiple of no point's order in the group: generators stay valid
        assert!(G1::validate(&G1::clear_cofactor(&G1::generator())).is_ok());
        assert!(G1::is_infinity(&G1::clear_cofactor(&G1::infinity())));
    }
}
