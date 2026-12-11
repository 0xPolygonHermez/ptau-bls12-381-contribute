//! Layout of challenge and response files (docs/SPEC.md, "Files").

use crate::curve::{Group, G1, G2};
use crate::keypair::{HASH_BYTES, PUBLIC_KEY_BYTES};

/// The largest ceremony `snarkjs powersoftau new` makes: 2^28. The smallest is 2^1, and files of
/// any other power are refused here.
pub const MAX_POWER: u32 = 28;

/// Which group the points of a section belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupId {
    G1,
    G2,
}

/// The secret that multiplies point 0 of a section; point i gets that times tau^i.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum First {
    One,
    Alpha,
    Beta,
}

/// One of the five lists of points of a ceremony file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    pub name: &'static str,
    pub group: GroupId,
    pub points: u64,
    pub first: First,
}

impl Section {
    /// Bytes of one point of this section in a challenge file (U encoding).
    pub fn uncompressed_point(&self) -> usize {
        match self.group {
            GroupId::G1 => G1::POINT,
            GroupId::G2 => G2::POINT,
        }
    }

    /// Bytes of one point of this section in a response file (C encoding).
    pub fn compressed_point(&self) -> usize {
        self.uncompressed_point() / 2
    }
}

/// The sections of a ceremony of size 2^power, in file order.
pub fn sections(power: u32) -> [Section; 5] {
    assert!((1..=MAX_POWER).contains(&power));
    let n = 1u64 << power;
    [
        Section { name: "tauG1", group: GroupId::G1, points: 2 * n - 1, first: First::One },
        Section { name: "tauG2", group: GroupId::G2, points: n, first: First::One },
        Section { name: "alphaTauG1", group: GroupId::G1, points: n, first: First::Alpha },
        Section { name: "betaTauG1", group: GroupId::G1, points: n, first: First::Beta },
        Section { name: "betaG2", group: GroupId::G2, points: 1, first: First::Beta },
    ]
}

/// Bytes of a challenge file: a hash and the five sections uncompressed.
pub fn challenge_size(power: u32) -> u64 {
    HASH_BYTES as u64 + sections(power).iter().map(|s| s.points * s.uncompressed_point() as u64).sum::<u64>()
}

/// Bytes of a response file: a hash, the five sections compressed and the public key.
pub fn response_size(power: u32) -> u64 {
    HASH_BYTES as u64
        + sections(power).iter().map(|s| s.points * s.compressed_point() as u64).sum::<u64>()
        + PUBLIC_KEY_BYTES as u64
}

/// The power of the ceremony whose challenge file has exactly this size.
pub fn power_of_challenge_size(size: u64) -> Option<u32> {
    (1..=MAX_POWER).find(|&power| challenge_size(power) == size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_files_of_snarkjs_and_of_the_zcash_ceremony() {
        // measured on files written by snarkjs for 2^10
        assert_eq!(challenge_size(10), 589_984);
        assert_eq!(response_size(10), 296_176);
        // constants of ebfull/powersoftau, which has the same layout, for 2^21
        assert_eq!(challenge_size(21), 1_207_959_712);
        assert_eq!(response_size(21), 603_981_040);
        // 2^28: 144 GiB and 72 GiB, to a few hundred bytes
        assert_eq!(challenge_size(28), 144 * (1 << 30) + 160);
        assert_eq!(response_size(28), 72 * (1 << 30) + 1264);
    }

    #[test]
    fn the_power_is_recovered_only_from_exact_sizes() {
        for power in 1..=MAX_POWER {
            let size = challenge_size(power);
            assert_eq!(power_of_challenge_size(size), Some(power));
            assert_eq!(power_of_challenge_size(size - 1), None);
            assert_eq!(power_of_challenge_size(size + 1), None);
        }
        assert_eq!(power_of_challenge_size(0), None);
        assert_eq!(power_of_challenge_size(HASH_BYTES as u64), None);
        // a challenge is 576 * 2^power + 160 bytes; powers 0 and 29 follow the formula and are refused
        assert_eq!(challenge_size(1), 576 * 2 + 160);
        assert_eq!(power_of_challenge_size(576 + 160), None);
        assert_eq!(power_of_challenge_size(576 * (1 << 29) + 160), None);
    }

    #[test]
    fn section_counts() {
        let s = sections(3);
        assert_eq!(s.map(|x| x.points), [15, 8, 8, 8, 1]);
        assert_eq!(s.map(|x| x.group), [GroupId::G1, GroupId::G2, GroupId::G1, GroupId::G1, GroupId::G2]);
        assert_eq!(s.map(|x| x.first), [First::One, First::One, First::Alpha, First::Beta, First::Beta]);
        assert_eq!(s.map(|x| x.name), ["tauG1", "tauG2", "alphaTauG1", "betaTauG1", "betaG2"]);
    }
}
