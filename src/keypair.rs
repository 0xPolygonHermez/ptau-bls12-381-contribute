//! The key pair of a contribution: the three secrets and the proof that their owner knows them
//! (docs/SPEC.md, "The key pair").

use blake2::{Blake2b512, Digest};
use blst::{blst_p1_affine, blst_p2_affine};

use crate::curve::{Group, Scalar, Valid, G1, G2};
use crate::rng::Rng;
use crate::secure::wipe_stack;

/// Bytes of a challenge or response hash.
pub const HASH_BYTES: usize = 64;
/// Bytes of the public key in a response: six G1 points and three G2 points, in U.
pub const PUBLIC_KEY_BYTES: usize = 6 * G1::POINT + 3 * G2::POINT;

/// One secret with its proof of knowledge.
pub struct Key {
    /// The secret, in storage of its own that stays put when the key is moved, and is wiped when
    /// the key is dropped.
    pub secret: Box<Scalar>,
    /// A random point of G1.
    pub s: blst_p1_affine,
    /// `secret * s`.
    pub sx: blst_p1_affine,
    /// A point of G2 derived by hashing the challenge, `s` and `sx`: nobody chooses it.
    pub sp: blst_p2_affine,
    /// `secret * sp`.
    pub spx: blst_p2_affine,
}

/// The keys of one contribution.
pub struct KeyPair {
    pub tau: Key,
    pub alpha: Key,
    pub beta: Key,
}

/// The G2 point that the proof of knowledge of key `index` (0 tau, 1 alpha, 2 beta) is made on.
pub fn hash_to_g2(index: u8, challenge_hash: &[u8; HASH_BYTES], s: &blst_p1_affine, sx: &blst_p1_affine) -> Valid<G2> {
    let mut point = [0u8; G1::POINT];
    let mut hasher = Blake2b512::new();
    hasher.update([index]);
    hasher.update(challenge_hash);
    G1::to_u(s, &mut point);
    hasher.update(point);
    G1::to_u(sx, &mut point);
    hasher.update(point);
    Rng::from_hash(&hasher.finalize().into()).point::<G2>()
}

impl Key {
    fn create(secret: Box<Scalar>, index: u8, challenge_hash: &[u8; HASH_BYTES], rng: &mut Rng) -> Key {
        // A zero secret would turn every point it multiplies into infinity. A draw is zero with
        // probability 2^-255, and snarkjs does not look; here it stops the contribution.
        assert!(!secret.is_zero(), "the random generator produced a zero secret");
        let s = rng.point::<G1>();
        let sx = G1::mul(&s, &secret);
        let sp = hash_to_g2(index, challenge_hash, s.point(), &sx);
        let spx = G2::mul(&sp, &secret);
        Key { secret, s: *s.point(), sx, sp: *sp.point(), spx }
    }
}

impl KeyPair {
    /// Draws the keys of a contribution to the challenge with this hash. The order of the draws is
    /// snarkjs's: the three secrets first, then one G1 point per key.
    ///
    /// The generator is wiped before returning: whoever holds it can draw the same secrets again.
    pub fn create(rng: &mut Rng, challenge_hash: &[u8; HASH_BYTES]) -> KeyPair {
        let keys = Self::draw(rng, challenge_hash);
        // the cipher and blst worked on copies of the key and of the secrets, in frames that
        // have returned
        wipe_stack();
        keys
    }

    /// Never inlined: what it leaves must be in frames below the caller's, where `wipe_stack`
    /// reaches.
    #[inline(never)]
    fn draw(rng: &mut Rng, challenge_hash: &[u8; HASH_BYTES]) -> KeyPair {
        // each secret is drawn straight into the heap storage where it stays
        let mut secrets = [Box::new(Scalar::zero()), Box::new(Scalar::zero()), Box::new(Scalar::zero())];
        for secret in &mut secrets {
            rng.scalar_into(secret);
        }
        let [tau, alpha, beta] = secrets;
        let tau = Key::create(tau, 0, challenge_hash, rng);
        let alpha = Key::create(alpha, 1, challenge_hash, rng);
        let beta = Key::create(beta, 2, challenge_hash, rng);
        rng.wipe();
        KeyPair { tau, alpha, beta }
    }

    /// The public key as a response file carries it.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        let mut out = [0u8; PUBLIC_KEY_BYTES];
        let (g1_part, g2_part) = out.split_at_mut(6 * G1::POINT);
        let keys = [&self.tau, &self.alpha, &self.beta];
        for (key, pair) in keys.iter().zip(g1_part.as_chunks_mut::<{ 2 * G1::POINT }>().0) {
            G1::to_u(&key.s, &mut pair[..G1::POINT]);
            G1::to_u(&key.sx, &mut pair[G1::POINT..]);
        }
        for (key, point) in keys.iter().zip(g2_part.as_chunks_mut::<{ G2::POINT }>().0) {
            G2::to_u(&key.spx, point);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "zero secret")]
    fn a_zero_secret_stops_the_contribution() {
        let mut rng = Rng::from_seed_words(&[1, 2, 3, 4, 5, 6, 7, 8]);
        Key::create(Box::new(Scalar::zero()), 0, &[0; HASH_BYTES], &mut rng);
    }
}
