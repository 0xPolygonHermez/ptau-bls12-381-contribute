//! BLAKE2b-512 (RFC 7693) with its state in view.
//!
//! A record of a `.ptau` file keeps the state of the hash of the response at the point where
//! the public key is still to be added, in the form the hash library of snarkjs (@noble/hashes
//! 1.7.1) holds it: 128 bytes of buffer, the chaining value, the number of bytes compressed and
//! the number that wait in the buffer. The buffer is part of the record even where it holds
//! bytes of earlier blocks, and which bytes those are depends on how the input was cut into
//! updates. `Blake2b::update` takes its input as that library takes an array of its own, which
//! is how snarkjs hands over every update, and `ResponseHash` cuts the input as
//! `snarkjs powersoftau contribute` does.
//!
//! Nothing here is secret: these hashes are over public points.

use crate::keypair::HASH_BYTES;
use crate::ptau::PARTIAL_HASH_BYTES;

const BLOCK: usize = 128;

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline(always)]
fn mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// One block into the chaining value `h`. `bytes` counts the input up to the end of this block.
fn compress(h: &mut [u64; 8], block: &[u8], bytes: u64, last: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    // the counter has 128 bits; no input here reaches 2^64 bytes
    v[12] ^= bytes;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12 {
        let s = &SIGMA[round % 10];
        mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// A BLAKE2b-512 hash in progress.
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    buffer: [u8; BLOCK],
    /// Bytes of `buffer` that are not compressed yet. The rest of it is what earlier blocks left.
    waiting: usize,
    /// Bytes taken so far, those that wait included.
    bytes: u64,
}

impl Default for Blake2b {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2b {
    pub fn new() -> Self {
        let mut h = IV;
        // no key, 64 bytes of output
        h[0] ^= 0x0101_0000 ^ HASH_BYTES as u64;
        Blake2b { h, buffer: [0; BLOCK], waiting: 0, bytes: 0 }
    }

    /// Takes `data` as one update of the library of snarkjs, for an input that starts its own
    /// array. The last block of the input must wait, because the hash ends with a block that is
    /// marked as last. So a block that more input follows is compressed where it is, without
    /// passing through the buffer, and the end of every update, 1 to 128 bytes, is copied to
    /// the buffer. The library compresses in place only where it can read the input as 32-bit
    /// words, at offsets that are multiples of 4: elsewhere a block goes through the buffer.
    pub fn update(&mut self, data: &[u8]) {
        let mut at = 0;
        while at < data.len() {
            if self.waiting == BLOCK {
                compress(&mut self.h, &self.buffer, self.bytes, false);
                self.waiting = 0;
            }
            let take = (BLOCK - self.waiting).min(data.len() - at);
            if take == BLOCK && at % 4 == 0 && at + BLOCK < data.len() {
                while at + BLOCK < data.len() {
                    self.bytes += BLOCK as u64;
                    compress(&mut self.h, &data[at..at + BLOCK], self.bytes, false);
                    at += BLOCK;
                }
                continue;
            }
            self.buffer[self.waiting..self.waiting + take].copy_from_slice(&data[at..at + take]);
            self.waiting += take;
            self.bytes += take as u64;
            at += take;
        }
    }

    /// The state as a record of a `.ptau` file keeps it.
    pub fn partial(&self) -> [u8; PARTIAL_HASH_BYTES] {
        let mut out = [0u8; PARTIAL_HASH_BYTES];
        out[..BLOCK].copy_from_slice(&self.buffer);
        for (i, word) in self.h.iter().enumerate() {
            out[BLOCK + 8 * i..BLOCK + 8 * i + 8].copy_from_slice(&word.to_le_bytes());
        }
        out[192..200].copy_from_slice(&(self.bytes - self.waiting as u64).to_le_bytes());
        out[200..204].copy_from_slice(&(self.waiting as u32).to_le_bytes());
        out
    }

    /// The hash that a record left in this state, to go on with it. `None` when more bytes wait
    /// than a block has, or when the count of bytes would not fit.
    pub fn from_partial(partial: &[u8; PARTIAL_HASH_BYTES]) -> Option<Self> {
        let word = |at: usize| u64::from_le_bytes(partial[at..at + 8].try_into().unwrap());
        let waiting = word(200);
        if waiting > BLOCK as u64 {
            return None;
        }
        let mut hash = Blake2b { h: [0; 8], buffer: [0; BLOCK], waiting: waiting as usize, bytes: word(192).checked_add(waiting)? };
        hash.buffer.copy_from_slice(&partial[..BLOCK]);
        for (i, h) in hash.h.iter_mut().enumerate() {
            *h = word(BLOCK + 8 * i);
        }
        Some(hash)
    }

    pub fn finalize(mut self) -> [u8; HASH_BYTES] {
        self.buffer[self.waiting..].fill(0);
        compress(&mut self.h, &self.buffer, self.bytes, true);
        let mut out = [0u8; HASH_BYTES];
        for (i, word) in self.h.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// The hash of a response, fed as `snarkjs powersoftau contribute` feeds it: the challenge hash
/// in one update, then the points of each section in C, in updates of `UPDATE_BYTES` and a
/// shorter one at the end of the section; then, after the state is taken for the record, the
/// public key.
pub struct ResponseHash {
    hash: Blake2b,
    /// The points of the update that is being filled.
    update: Vec<u8>,
    /// Bytes of a whole update.
    update_bytes: usize,
}

/// snarkjs works on the points of 2^20 bytes of a section at a time: 10,922 points of G1 or
/// 5,461 of G2, which take the same number of bytes in C.
pub const UPDATE_BYTES: usize = (1 << 20) / 96 * 48;

/// `snarkjs powersoftau import response` works on the points of 2^24 bytes at a time.
pub const IMPORT_UPDATE_BYTES: usize = (1 << 24) / 96 * 48;

impl ResponseHash {
    pub fn new(challenge_hash: &[u8; HASH_BYTES]) -> Self {
        Self::with_updates_of(challenge_hash, UPDATE_BYTES)
    }

    /// The same hash fed as `snarkjs powersoftau import response` feeds it, in updates of
    /// `IMPORT_UPDATE_BYTES`: the state for the record can differ in the unused part of its buffer.
    pub fn of_import(challenge_hash: &[u8; HASH_BYTES]) -> Self {
        Self::with_updates_of(challenge_hash, IMPORT_UPDATE_BYTES)
    }

    fn with_updates_of(challenge_hash: &[u8; HASH_BYTES], update_bytes: usize) -> Self {
        let mut hash = Blake2b::new();
        hash.update(challenge_hash);
        ResponseHash { hash, update: Vec::with_capacity(update_bytes), update_bytes }
    }

    /// The next points of a section, in C, in file order. Any number of whole points.
    pub fn points(&mut self, mut compressed: &[u8]) {
        while !compressed.is_empty() {
            let take = (self.update_bytes - self.update.len()).min(compressed.len());
            self.update.extend_from_slice(&compressed[..take]);
            compressed = &compressed[take..];
            if self.update.len() == self.update_bytes {
                self.end_section();
            }
        }
    }

    /// The section has no more points.
    pub fn end_section(&mut self) {
        if !self.update.is_empty() {
            self.hash.update(&self.update);
            self.update.clear();
        }
    }

    /// The state for the record, and the hash of the response with this public key (in U).
    /// Every section must have been ended.
    pub fn finish(mut self, public_key: &[u8]) -> ([u8; PARTIAL_HASH_BYTES], [u8; HASH_BYTES]) {
        assert!(self.update.is_empty(), "a section was not ended");
        let partial = self.hash.partial();
        self.hash.update(public_key);
        (partial, self.hash.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake2::{Blake2b512, Digest};

    /// Bytes that depend on a position, without a generator.
    fn filler(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[3]).collect()
    }

    #[test]
    fn is_blake2b_512_however_the_input_is_cut() {
        let data = filler(5000);
        let abc: [u8; HASH_BYTES] = Blake2b512::digest(b"abc").into();
        // RFC 7693, appendix A
        assert_eq!(abc[..8], [0xba, 0x80, 0xa5, 0x3f, 0x98, 0x1c, 0x4d, 0x0d]);
        for length in (0..600).chain([1023, 1024, 1025, 4096, 5000]) {
            let expected: [u8; HASH_BYTES] = Blake2b512::digest(&data[..length]).into();
            for step in [1, 3, 64, 127, 128, 129, 255, 256, 257, 1000, 5000] {
                let mut hash = Blake2b::new();
                for piece in data[..length].chunks(step) {
                    hash.update(piece);
                }
                assert_eq!(hash.finalize(), expected, "{length} bytes in updates of {step}");
            }
        }
        let mut hash = Blake2b::new();
        hash.update(b"abc");
        assert_eq!(hash.finalize(), abc);
    }

    #[test]
    fn a_state_that_is_stored_goes_on_to_the_same_hash() {
        let data = filler(3000);
        let expected: [u8; HASH_BYTES] = Blake2b512::digest(&data).into();
        for cut in [0, 1, 64, 127, 128, 129, 256, 300, 2999, 3000] {
            let mut hash = Blake2b::new();
            hash.update(&data[..cut]);
            let partial = hash.partial();
            assert_eq!(partial[204..], [0; 12]);
            let mut restored = Blake2b::from_partial(&partial).unwrap();
            assert_eq!(restored.partial(), partial);
            restored.update(&data[cut..]);
            assert_eq!(restored.finalize(), expected, "cut at {cut}");
        }
        let mut partial = Blake2b::new().partial();
        partial[200] = 129;
        assert!(Blake2b::from_partial(&partial).is_none());
        partial[200] = 1;
        partial[192..200].fill(0xff);
        assert!(Blake2b::from_partial(&partial).is_none());
    }

    #[test]
    fn the_buffer_is_what_the_library_of_snarkjs_leaves() {
        // An update of 64 bytes, then one of 300. The first 64 of the second fill the buffer,
        // which is compressed; the next block is compressed where it is; the last 108 wait in
        // the buffer, whose other 20 bytes are still those of the first block.
        let data = filler(364);
        let mut hash = Blake2b::new();
        hash.update(&data[..64]);
        hash.update(&data[64..]);
        let partial = hash.partial();
        assert_eq!(partial[..108], data[256..364]);
        assert_eq!(partial[108..128], data[108..128]);
        assert_eq!(partial[192..200], 256u64.to_le_bytes());
        assert_eq!(partial[200..204], 108u32.to_le_bytes());
        // the same bytes in one update leave another buffer, and the same hash
        let mut whole = Blake2b::new();
        whole.update(&data);
        assert_ne!(whole.partial()[..128], partial[..128]);
        assert_eq!(whole.partial()[128..], partial[128..]);
        assert_eq!(whole.finalize(), hash.finalize());
    }

    #[test]
    fn a_response_hash_is_the_hash_of_what_it_was_fed() {
        let challenge = [7u8; HASH_BYTES];
        let key = filler(1152);
        // sections longer and shorter than an update, fed in pieces of whole points
        let sections = [filler(2 * UPDATE_BYTES + 96), filler(96), filler(UPDATE_BYTES), filler(480)];
        let mut response = ResponseHash::new(&challenge);
        let mut all = challenge.to_vec();
        for section in &sections {
            for piece in section.chunks(48 * 1000) {
                response.points(piece);
            }
            response.end_section();
            all.extend(section);
        }
        let (partial, hash) = response.finish(&key);
        let state: [u8; HASH_BYTES] = Blake2b512::digest([&all[..], &key[..]].concat()).into();
        assert_eq!(hash, state);
        // and the stored state is the state after the points, before the key
        let mut restored = Blake2b::from_partial(&partial).unwrap();
        restored.update(&key);
        assert_eq!(restored.finalize(), state);
    }

    /// MiB per second of this hash and of the `blake2` crate, the best of five runs:
    /// `cargo test --release --lib blake2b::tests::speed -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement"]
    fn speed() {
        let data = filler(256 << 20);
        let mib_per_s = |work: &dyn Fn() -> [u8; HASH_BYTES]| {
            let best = (0..5).map(|_| {
                let start = std::time::Instant::now();
                std::hint::black_box(work());
                start.elapsed()
            });
            256.0 / best.min().unwrap().as_secs_f64()
        };
        let own = mib_per_s(&|| {
            let mut hash = Blake2b::new();
            data.chunks(UPDATE_BYTES).for_each(|update| hash.update(update));
            hash.finalize()
        });
        let other = mib_per_s(&|| Blake2b512::digest(&data).into());
        eprintln!("this hash: {own:.0} MiB/s; the blake2 crate: {other:.0} MiB/s");
    }
}
