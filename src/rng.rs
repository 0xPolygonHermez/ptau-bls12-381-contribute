//! The random generator of snarkjs: ChaCha20 read as a stream of 32-bit words, and the draws of
//! scalars and points that a key pair is made of (docs/SPEC.md, "Randomness").

use blake2::{Blake2b512, Digest};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20Legacy;
use zeroize::{Zeroize, Zeroizing};

use crate::curve::{is_canonical_fp_le, Group, Scalar, Valid, FP_BYTES, FR_BYTES};
use crate::secure::wipe_stack;

/// Bytes of one ChaCha20 block: 16 words.
const BLOCK: usize = 64;

/// ChaCha20 keyed by 8 words, with a zero nonce and the block counter starting at zero.
///
/// snarkjs counts blocks with the four last words of the state; the `chacha20` crate counts with
/// one word and stops with a panic at the last of its 2^32 blocks. The two streams are equal up
/// to there, and a key pair draws about a hundred words.
///
/// The key of the cipher is enough to draw the same secrets again, so the generator must not
/// outlive them: `wipe` erases it where it sits, and so does dropping it.
pub struct Rng {
    /// `None` once wiped.
    cipher: Option<ChaCha20Legacy>,
    block: [u8; BLOCK],
    /// Bytes of `block` already handed out; `BLOCK` means a new block is needed.
    used: usize,
}

impl Rng {
    /// The generator whose key is these 8 words, in snarkjs's order (words 4..11 of the state).
    pub fn from_seed_words(seed: &[u32; 8]) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        for (bytes, word) in key.as_chunks_mut::<4>().0.iter_mut().zip(seed) {
            *bytes = word.to_le_bytes(); // ChaCha20 loads its key little-endian
        }
        Rng { cipher: Some(ChaCha20Legacy::new((&*key).into(), &[0u8; 8].into())), block: [0; BLOCK], used: BLOCK }
    }

    /// The generator seeded by the first 32 bytes of a BLAKE2b-512 hash, read as 8 big-endian
    /// words.
    pub fn from_hash(hash: &[u8; 64]) -> Self {
        let mut seed = Zeroizing::new([0u32; 8]);
        for (word, bytes) in seed.iter_mut().zip(hash[..32].as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        Self::from_seed_words(&seed)
    }

    /// The generator of a contribution: BLAKE2b-512 of 64 bytes from the operating system followed
    /// by the text typed by the contributor.
    ///
    /// It is seeded where it will stay, on the heap: a generator returned by value leaves a copy
    /// of its key in every frame it passes through, and those belong to the caller.
    pub fn from_entropy(os_random: &[u8; 64], text: &str) -> Box<Self> {
        let mut rng = Box::new(Rng { cipher: None, block: [0; BLOCK], used: BLOCK });
        rng.seed_from_entropy(os_random, text);
        // BLAKE2b keeps the bytes it was given in a buffer that no destructor erases, and
        // building the cipher leaves copies of its key: all in frames that have returned
        wipe_stack();
        rng
    }

    /// Never inlined: what it leaves must be in frames below the caller's, where `wipe_stack`
    /// reaches.
    #[inline(never)]
    fn seed_from_entropy(&mut self, os_random: &[u8; 64], text: &str) {
        let mut hasher = Blake2b512::new();
        hasher.update(os_random);
        hasher.update(text.as_bytes());
        let mut hash: [u8; 64] = hasher.finalize().into();
        *self = Self::from_hash(&hash);
        hash.zeroize();
    }

    /// Erases the generator in place. Drawing from it afterwards is a bug and panics.
    pub fn wipe(&mut self) {
        self.cipher = None; // drops the cipher where it is, and the cipher wipes itself (feature `zeroize`)
        self.block.zeroize();
        self.used = BLOCK;
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.used == BLOCK {
            self.block = [0; BLOCK];
            let cipher = self.cipher.as_mut().expect("the random generator was wiped");
            cipher.apply_keystream(&mut self.block); // zeros in, key stream out
            self.used = 0;
        }
        let word = u32::from_le_bytes(self.block[self.used..self.used + 4].try_into().expect("4 bytes"));
        self.used += 4;
        word
    }

    /// Two words, the high one first.
    pub fn next_u64(&mut self) -> u64 {
        let high = self.next_u32() as u64;
        let low = self.next_u32() as u64;
        (high << 32) | low
    }

    /// The low bit of one word.
    pub fn next_bool(&mut self) -> bool {
        self.next_u32() & 1 == 1
    }

    /// `N / 8` draws of 64 bits, the least significant first, as one little-endian number whose
    /// bits from `bits` up are cleared.
    fn next_le<const N: usize>(&mut self, bits: usize) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        for limb in out.as_chunks_mut::<8>().0 {
            *limb = self.next_u64().to_le_bytes();
        }
        for (i, byte) in out.iter_mut().enumerate() {
            let low_bit = 8 * i;
            if low_bit >= bits {
                *byte = 0;
            } else if low_bit + 8 > bits {
                *byte &= (1u8 << (bits - low_bit)) - 1;
            }
        }
        out
    }

    /// Draws a scalar into `out`: 255-bit draws until one is smaller than r. The number drawn is
    /// the Montgomery form of the scalar, as in snarkjs. The scalar is written where the caller
    /// keeps it, because it is a secret and must not be moved (see `Scalar`).
    pub fn scalar_into(&mut self, out: &mut Scalar) {
        loop {
            let draw = self.next_le::<FR_BYTES>(255);
            if out.set_montgomery_le(&draw) {
                return;
            }
        }
    }

    /// An Fp number in LEM bytes: 381-bit draws until one is smaller than p.
    fn fp_lem(&mut self) -> Zeroizing<[u8; FP_BYTES]> {
        loop {
            let draw = self.next_le::<FP_BYTES>(381);
            if is_canonical_fp_le(&draw) {
                return draw;
            }
        }
    }

    /// A point of the group: draw x and a sign until some point of the curve has that x, then
    /// multiply that point by the cofactor.
    pub fn point<G: Group>(&mut self) -> Valid<G> {
        loop {
            let mut x = Zeroizing::new([0u8; 2 * FP_BYTES]);
            for coefficient in x[..G::COORD].as_chunks_mut::<FP_BYTES>().0 {
                *coefficient = *self.fp_lem(); // Fp2: c0 first, then c1
            }
            let negative = self.next_bool();
            if let Some(point) = G::point_with_x(&x[..G::COORD], negative) {
                // the product is infinity only for a point of order dividing the cofactor, which
                // a random x gives with probability about 2^-255
                return G::validate(&G::clear_cofactor(&point)).expect("a point of the group");
            }
        }
    }
}

impl Drop for Rng {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wiped_generator_holds_nothing() {
        let mut rng = Rng::from_seed_words(&[1, 2, 3, 4, 5, 6, 7, 8]);
        rng.next_u32();
        assert_ne!(rng.block, [0; BLOCK]);
        rng.wipe();
        assert!(rng.cipher.is_none());
        assert_eq!(rng.block, [0; BLOCK]);
    }

    #[test]
    #[should_panic(expected = "wiped")]
    fn a_wiped_generator_cannot_be_used() {
        let mut rng = Rng::from_seed_words(&[1, 2, 3, 4, 5, 6, 7, 8]);
        rng.wipe();
        rng.next_u32();
    }
}
