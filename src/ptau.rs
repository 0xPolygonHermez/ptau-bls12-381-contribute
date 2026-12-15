//! Reading a `.ptau` file of snarkjs: the container, the header and the records of the
//! contributions made so far. The points of the five sections stay in the file: `Ptau` says where
//! they start.
//!
//! A `.ptau` file is `"ptau"`, a version and a number of sections, then the sections one after
//! the other, each as a number (4 bytes), a size (8 bytes) and that many bytes of content.
//! Integers are little-endian. Section 1 is the header, sections 2 to 6 the points in LEM, in
//! the order of `format::sections`, and section 7 the records.

use std::io::{self, Read, Seek, SeekFrom, Write};

use blake2::{Blake2b512, Digest};

use crate::blake2b::Blake2b;
use crate::curve::{Group, FP_BYTES, G1, G2};
use crate::format::{sections, MAX_POWER};
use crate::keypair::{HASH_BYTES, PUBLIC_KEY_BYTES};

const MAGIC: [u8; 4] = *b"ptau";
const VERSION: u32 = 1;
const HEADER_SECTION: u32 = 1;
const FIRST_POINTS_SECTION: u32 = 2;
const RECORDS_SECTION: u32 = 7;
/// Sections of a file that this program writes: the header, five of points and the records.
const SECTIONS_WRITTEN: u32 = 7;
/// The first of the sections that `snarkjs powersoftau prepare phase2` adds.
const PHASE2_SECTION: u32 = 12;
/// snarkjs writes 7 sections, or 11 in a prepared file.
const MAX_SECTIONS: u32 = 64;

/// Bytes of the header: the size of p, p, the power and the power of the ceremony.
const HEADER_BYTES: u64 = 4 + FP_BYTES as u64 + 4 + 4;
/// Bytes of the state of the response hash that a record keeps.
pub const PARTIAL_HASH_BYTES: usize = 216;
/// Bytes of a record before its type: the first points of the five sections, the public key in
/// LEM, the state of the response hash and the next challenge hash.
const RECORD_FIXED_BYTES: usize = 3 * G1::POINT + 2 * G2::POINT + PUBLIC_KEY_BYTES + PARTIAL_HASH_BYTES + HASH_BYTES;
/// Bytes of the points that a record keeps of its own file, which start it.
pub const FIRST_POINTS_BYTES: usize = 3 * G1::POINT + 2 * G2::POINT;
/// Where the public key is in a record, in LEM: six points of G1, then three of G2.
const KEY_AT: usize = FIRST_POINTS_BYTES;
/// Where the next challenge hash is in a record.
const NEXT_CHALLENGE_AT: usize = RECORD_FIXED_BYTES - HASH_BYTES;
/// Where a record keeps how many bytes wait in the 128-byte buffer of the response hash.
const WAITING_BYTES_AT: usize = NEXT_CHALLENGE_AT - 16;
/// The longest name that snarkjs writes, in UTF-16 units.
const MAX_NAME_UNITS: usize = 64;
/// More than a ceremony has: a record takes less than 3,000 bytes.
const MAX_RECORDS_BYTES: u64 = 1 << 26;

/// p, little-endian, as the header stores it.
const P_LE: [u8; FP_BYTES] = [
    0xab, 0xaa, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xb9, 0xff, 0xff, 0x53, 0xb1, 0xfe, 0xff, 0xab, 0x1e,
    0x24, 0xf6, 0xb0, 0xf6, 0xa0, 0xd2, 0x30, 0x67, 0xbf, 0x12, 0x85, 0xf3, 0x84, 0x4b, 0x77, 0x64,
    0xd7, 0xac, 0x4b, 0x43, 0xb6, 0xa7, 0x1b, 0x4b, 0x9a, 0xe6, 0x7f, 0x39, 0xea, 0x11, 0x01, 0x1a,
];

#[derive(Debug)]
pub enum PtauError {
    Io(io::Error),
    /// The file does not start as a `.ptau` file of the version snarkjs writes.
    NotPtau,
    /// The file ends before what its own sizes announce.
    Truncated,
    /// The file announces more sections than a `.ptau` file has.
    Sections(u32),
    MissingSection(u32),
    DuplicateSection(u32),
    /// The header is not the header of a BLS12-381 ceremony.
    NotBls12381,
    Power(u32),
    /// The file was cut to a smaller power than the ceremony.
    Reduced { power: u32, ceremony_power: u32 },
    SectionSize { section: u32, expected: u64, found: u64 },
    /// The records of the contributions cannot be read; the text says what is wrong.
    Records(&'static str),
}

impl From<io::Error> for PtauError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            PtauError::Truncated
        } else {
            PtauError::Io(e)
        }
    }
}

impl std::fmt::Display for PtauError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            PtauError::Io(e) => write!(f, "input/output error: {e}"),
            PtauError::NotPtau => write!(f, "this is not a .ptau file of snarkjs"),
            PtauError::Truncated => write!(f, "the .ptau file is truncated"),
            PtauError::Sections(count) => write!(f, "the .ptau file announces {count} sections"),
            PtauError::MissingSection(section) => write!(f, "the .ptau file has no section {section}"),
            PtauError::DuplicateSection(section) => write!(f, "the .ptau file has section {section} more than once"),
            PtauError::NotBls12381 => write!(f, "the .ptau file is not of a BLS12-381 ceremony"),
            PtauError::Power(power) => write!(f, "a ceremony of power {power} is not supported (1 to {MAX_POWER})"),
            PtauError::Reduced { power, ceremony_power } => write!(
                f,
                "the .ptau file was reduced from power {ceremony_power} to {power}: a reduced file is not accepted"
            ),
            PtauError::SectionSize { section, expected, found } => {
                write!(f, "section {section} of the .ptau file has {found} bytes instead of {expected}")
            }
            PtauError::Records(what) => write!(f, "the contributions of the .ptau file cannot be read: {what}"),
        }
    }
}

impl std::error::Error for PtauError {}

/// What a contribution needs to know of a `.ptau` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ptau {
    pub power: u32,
    /// Where the points of each section start in the file, in the order of `format::sections`.
    pub offsets: [u64; 5],
    /// How many contributions the file has.
    pub contributions: u32,
    /// Their records as they are in the file, one after the other.
    pub records: Vec<u8>,
    /// The challenge hash that the next contribution answers: the next challenge hash of the
    /// last record. `None` without contributions: it is then `first_challenge_hash(power)`.
    pub last_challenge: Option<[u8; HASH_BYTES]>,
    /// The file has the sections of `prepare phase2`. A contribution does not carry them over.
    pub prepared: bool,
    /// Where the last record starts in `records`.
    last_record: usize,
}

impl Ptau {
    /// The five points that the last record keeps of its own file, in LEM: point 1 of tauG1 and
    /// of tauG2, then point 0 of alphaTauG1, betaTauG1 and betaG2. `None` without contributions.
    pub fn last_first_points(&self) -> Option<&[u8]> {
        (self.contributions > 0).then(|| &self.records[self.last_record..][..FIRST_POINTS_BYTES])
    }

    /// The hash of the response that the last contribution was: its record keeps the state of
    /// that hash before the public key, and the key. Without contributions, the hash of the
    /// empty string, which is what the first challenge starts with.
    pub fn last_response_hash(&self) -> Result<[u8; HASH_BYTES], PtauError> {
        if self.contributions == 0 {
            return Ok(Blake2b512::digest([]).into());
        }
        let record = &self.records[self.last_record..];
        let partial = record[KEY_AT + PUBLIC_KEY_BYTES..][..PARTIAL_HASH_BYTES].try_into().unwrap();
        let mut hash = Blake2b::from_partial(partial).ok_or(PtauError::Records("the state of a response hash is not valid"))?;
        hash.update(&key_in_u(&record[KEY_AT..KEY_AT + PUBLIC_KEY_BYTES]).ok_or(PtauError::Records("a public key is not valid"))?);
        Ok(hash.finalize())
    }
}

/// A public key in U from the same key in LEM or the other way round: six points of G1, then
/// three of G2. `None` when a coordinate is not smaller than p.
fn key_recoded(key: &[u8], to_lem: bool) -> Option<[u8; PUBLIC_KEY_BYTES]> {
    fn point<G: Group>(from: &[u8], to: &mut [u8], to_lem: bool) -> Option<()> {
        if to_lem {
            G::to_lem(&G::from_u(from).ok()?, to);
        } else {
            G::to_u(&G::from_lem(from).ok()?, to);
        }
        Some(())
    }
    let mut out = [0u8; PUBLIC_KEY_BYTES];
    for i in 0..6 {
        let at = i * G1::POINT..(i + 1) * G1::POINT;
        point::<G1>(&key[at.clone()], &mut out[at], to_lem)?;
    }
    for i in 0..3 {
        let at = 6 * G1::POINT + i * G2::POINT..6 * G1::POINT + (i + 1) * G2::POINT;
        point::<G2>(&key[at.clone()], &mut out[at], to_lem)?;
    }
    Some(out)
}

fn key_in_u(key_in_lem: &[u8]) -> Option<[u8; PUBLIC_KEY_BYTES]> {
    key_recoded(key_in_lem, false)
}

/// Whether snarkjs keeps this name as it is when it copies a record: 1 to 64 UTF-16 units, and
/// no byte order mark at the start, which it drops when it reads the name back.
pub fn is_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('\u{feff}') && name.encode_utf16().count() <= MAX_NAME_UNITS
}

/// The start of a new `.ptau` file of 7 sections: the container and the header.
pub fn write_start(file: &mut impl Write, power: u32) -> io::Result<()> {
    write_start_of(file, power, SECTIONS_WRITTEN)
}

/// The start of a `.ptau` file with the sections of `prepare phase2` after the other 7.
pub fn write_prepared_start(file: &mut impl Write, power: u32) -> io::Result<()> {
    write_start_of(file, power, SECTIONS_WRITTEN + LAGRANGE_SECTIONS as u32)
}

/// Section 7 with the records of `old`, as they are in its file.
pub fn write_old_records(file: &mut impl Write, old: &Ptau) -> io::Result<()> {
    write_section_head(file, RECORDS_SECTION, 4 + old.records.len() as u64)?;
    file.write_all(&old.contributions.to_le_bytes())?;
    file.write_all(&old.records)
}

/// How many sections `prepare phase2` adds: the Lagrange points of the first four sections of
/// points.
pub const LAGRANGE_SECTIONS: usize = 4;

/// The largest size of the Lagrange points of section `index` of `format::sections(power)`, as
/// a power of two: all the points of the section, with one more for tauG1.
pub fn lagrange_top(power: u32, index: usize) -> u32 {
    assert!(index < LAGRANGE_SECTIONS);
    power + u32::from(index == 0)
}

/// What comes before the Lagrange points of section `index` of `format::sections(power)`, and
/// how many they are: those of every size from 1 to the largest.
pub fn lagrange_head(power: u32, index: usize) -> ([u8; 12], u64) {
    let s = sections(power)[index];
    let points = (2u64 << lagrange_top(power, index)) - 1;
    let mut head = [0u8; 12];
    head[..4].copy_from_slice(&(PHASE2_SECTION + index as u32).to_le_bytes());
    head[4..].copy_from_slice(&(points * s.uncompressed_point() as u64).to_le_bytes());
    (head, points)
}

fn write_start_of(file: &mut impl Write, power: u32, sections: u32) -> io::Result<()> {
    file.write_all(&MAGIC)?;
    file.write_all(&VERSION.to_le_bytes())?;
    file.write_all(&sections.to_le_bytes())?;
    write_section_head(file, HEADER_SECTION, HEADER_BYTES)?;
    file.write_all(&(FP_BYTES as u32).to_le_bytes())?;
    file.write_all(&P_LE)?;
    file.write_all(&power.to_le_bytes())?;
    file.write_all(&power.to_le_bytes())
}

/// The number and the size that come before the content of a section.
fn write_section_head(file: &mut impl Write, number: u32, bytes: u64) -> io::Result<()> {
    file.write_all(&number.to_le_bytes())?;
    file.write_all(&bytes.to_le_bytes())
}

/// What comes before the points of section `index` of `format::sections(power)`.
pub fn write_points_head(file: &mut impl Write, power: u32, index: usize) -> io::Result<()> {
    let s = sections(power)[index];
    write_section_head(file, FIRST_POINTS_SECTION + index as u32, s.points * s.uncompressed_point() as u64)
}

/// The record of a contribution, as snarkjs writes it.
pub struct Record<'a> {
    /// In LEM: points 1 of tauG1 and of tauG2, then points 0 of alphaTauG1, betaTauG1 and betaG2.
    pub first_points: &'a [u8; FIRST_POINTS_BYTES],
    /// The public key in U.
    pub public_key: &'a [u8; PUBLIC_KEY_BYTES],
    pub partial_hash: &'a [u8; PARTIAL_HASH_BYTES],
    pub next_challenge: &'a [u8; HASH_BYTES],
    /// A name for which `is_name` holds.
    pub name: Option<&'a str>,
}

/// The last section of a new file: the records of `old` and this one after them.
pub fn write_records(file: &mut impl Write, old: &Ptau, new: &Record) -> io::Result<()> {
    let invalid = |what| io::Error::new(io::ErrorKind::InvalidInput, what);
    let key = key_recoded(new.public_key, true).ok_or_else(|| invalid("the public key is not valid"))?;
    let mut record = Vec::with_capacity(RECORD_FIXED_BYTES + 8 + 2 + 4 * MAX_NAME_UNITS);
    record.extend_from_slice(new.first_points);
    record.extend_from_slice(&key);
    record.extend_from_slice(new.partial_hash);
    record.extend_from_slice(new.next_challenge);
    // type 0: a contribution
    record.extend_from_slice(&0u32.to_le_bytes());
    match new.name {
        Some(name) if is_name(name) => {
            record.extend_from_slice(&(2 + name.len() as u32).to_le_bytes());
            record.extend_from_slice(&[1, name.len() as u8]);
            record.extend_from_slice(name.as_bytes());
        }
        Some(_) => return Err(invalid("the name is not one that snarkjs writes")),
        None => record.extend_from_slice(&0u32.to_le_bytes()),
    }
    let count = old.contributions.checked_add(1).ok_or_else(|| invalid("too many contributions"))?;
    write_section_head(file, RECORDS_SECTION, 4 + old.records.len() as u64 + record.len() as u64)?;
    file.write_all(&count.to_le_bytes())?;
    file.write_all(&old.records)?;
    file.write_all(&record)
}

fn read_u32(file: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0u8; 4];
    file.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(file: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// The length of the record that starts `records`. A record is accepted only in the form that
/// snarkjs writes, so that copying it is what snarkjs does when it reads it and writes it again.
fn record_length(records: &[u8]) -> Result<usize, PtauError> {
    let params_at = RECORD_FIXED_BYTES + 8;
    if records.len() < params_at {
        return Err(PtauError::Records("a record is truncated"));
    }
    let number = |at: usize| u32::from_le_bytes(records[at..at + 4].try_into().unwrap());
    if u64::from_le_bytes(records[WAITING_BYTES_AT..WAITING_BYTES_AT + 8].try_into().unwrap()) > 128 {
        return Err(PtauError::Records("the state of a response hash is not valid"));
    }
    // 0 is a contribution and 1 a beacon
    let kind = number(RECORD_FIXED_BYTES);
    if kind > 1 {
        return Err(PtauError::Records("a record has a type that is not known"));
    }
    let params = number(RECORD_FIXED_BYTES + 4) as usize;
    if records.len() - params_at < params {
        return Err(PtauError::Records("a record is truncated"));
    }
    // parameters: a number that grows, then the name (1) or the hash of a beacon (3) after a
    // length byte, or the iterations of a beacon (2) in one byte
    let params = &records[params_at..params_at + params];
    let (mut at, mut last, mut beacon) = (0, 0, 0);
    while at < params.len() {
        let param = params[at];
        if param <= last {
            return Err(PtauError::Records("the parameters of a record are not sorted"));
        }
        last = param;
        let value = match (param, params.get(at + 1)) {
            (1 | 3, Some(&length)) => 1 + length as usize,
            (2, Some(_)) => 1,
            (1..=3, None) => return Err(PtauError::Records("a parameter of a record is truncated")),
            _ => return Err(PtauError::Records("a record has a parameter that is not known")),
        };
        let Some(value) = params.get(at + 1..at + 1 + value) else {
            return Err(PtauError::Records("a parameter of a record is truncated"));
        };
        if param == 1 {
            // snarkjs decodes the name and encodes it again: only these names come out the same
            if !std::str::from_utf8(&value[1..]).is_ok_and(is_name) {
                return Err(PtauError::Records("a name is not one that snarkjs writes"));
            }
        } else {
            beacon += 1;
        }
        at += 1 + value.len();
    }
    if beacon != 2 * kind {
        return Err(PtauError::Records("the parameters of a record are not those of its type"));
    }
    Ok(params_at + params.len())
}

/// Reads the container, the header and the records, and checks that the five sections of points
/// are there with the size of the power. No point is read.
pub fn read(file: &mut (impl Read + Seek)) -> Result<Ptau, PtauError> {
    let file_bytes = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(0))?;
    let mut start = [0u8; 12];
    match file.read_exact(&mut start) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(PtauError::NotPtau),
        other => other?,
    }
    let number = |at: usize| u32::from_le_bytes(start[at..at + 4].try_into().unwrap());
    if start[..4] != MAGIC || number(4) != VERSION {
        return Err(PtauError::NotPtau);
    }
    let count = number(8);
    if count > MAX_SECTIONS {
        return Err(PtauError::Sections(count));
    }

    // (start, size) of sections 1 to 7; the others are only walked over
    let mut found: [Option<(u64, u64)>; RECORDS_SECTION as usize + 1] = [None; RECORDS_SECTION as usize + 1];
    let mut prepared = false;
    let mut at = 12u64;
    for _ in 0..count {
        let number = read_u32(file)?;
        let size = read_u64(file)?;
        at += 12;
        // `at` is where the reads are, which a file that changes can put past its first size
        if file_bytes.checked_sub(at).is_none_or(|left| size > left) {
            return Err(PtauError::Truncated);
        }
        if (HEADER_SECTION..=RECORDS_SECTION).contains(&number) {
            if found[number as usize].replace((at, size)).is_some() {
                return Err(PtauError::DuplicateSection(number));
            }
        } else if number == PHASE2_SECTION {
            prepared = true;
        }
        at += size;
        file.seek(SeekFrom::Start(at))?;
    }
    let section = |number: u32| found[number as usize].ok_or(PtauError::MissingSection(number));
    let sized = |number: u32, expected: u64| {
        let (start, size) = section(number)?;
        if size != expected {
            return Err(PtauError::SectionSize { section: number, expected, found: size });
        }
        Ok(start)
    };

    // the header of another curve has another size
    let (header, header_bytes) = section(HEADER_SECTION)?;
    if header_bytes != HEADER_BYTES {
        return Err(PtauError::NotBls12381);
    }
    file.seek(SeekFrom::Start(header))?;
    let mut p = [0u8; FP_BYTES];
    let field_bytes = read_u32(file)?;
    file.read_exact(&mut p)?;
    if field_bytes != FP_BYTES as u32 || p != P_LE {
        return Err(PtauError::NotBls12381);
    }
    let power = read_u32(file)?;
    let ceremony_power = read_u32(file)?;
    if !(1..=MAX_POWER).contains(&power) {
        return Err(PtauError::Power(power));
    }
    if power != ceremony_power {
        return Err(PtauError::Reduced { power, ceremony_power });
    }

    let mut offsets = [0u64; 5];
    for (i, s) in sections(power).iter().enumerate() {
        offsets[i] = sized(FIRST_POINTS_SECTION + i as u32, s.points * s.uncompressed_point() as u64)?;
    }

    let (start, size) = section(RECORDS_SECTION)?;
    if !(4..=MAX_RECORDS_BYTES).contains(&size) {
        return Err(PtauError::Records("the section has a size that no ceremony has"));
    }
    file.seek(SeekFrom::Start(start))?;
    let contributions = read_u32(file)?;
    let mut records = vec![0u8; size as usize - 4];
    file.read_exact(&mut records)?;
    let (mut at, mut last_challenge, mut last_record) = (0, None, 0);
    for _ in 0..contributions {
        let length = record_length(&records[at..])?;
        last_record = at;
        let mut next = [0u8; HASH_BYTES];
        next.copy_from_slice(&records[at + NEXT_CHALLENGE_AT..at + RECORD_FIXED_BYTES]);
        last_challenge = Some(next);
        at += length;
    }
    if at != records.len() {
        return Err(PtauError::Records("the section does not end with its last record"));
    }
    // what snarkjs writes in a record when it has no points to hash
    if last_challenge == Some([0xff; HASH_BYTES]) {
        return Err(PtauError::Records("the last challenge hash was not calculated"));
    }

    Ok(Ptau { power, offsets, contributions, records, last_challenge, prepared, last_record })
}

/// The challenge hash of a ceremony without contributions: the hash of the challenge file that
/// snarkjs exports from it, which is the hash of the empty string followed by the five sections
/// with every point a generator.
pub fn first_challenge_hash(power: u32) -> [u8; HASH_BYTES] {
    const BLOCK_POINTS: u64 = 1 << 12;
    let mut hasher = Blake2b512::new();
    hasher.update(Blake2b512::digest([]));
    let (mut g1, mut g2) = ([0u8; G1::POINT], [0u8; G2::POINT]);
    G1::to_u(&G1::generator(), &mut g1);
    G2::to_u(&G2::generator(), &mut g2);
    let (g1, g2) = (g1.repeat(BLOCK_POINTS as usize), g2.repeat(BLOCK_POINTS as usize));
    for s in sections(power) {
        let (block, point) = if s.uncompressed_point() == G1::POINT { (&g1, G1::POINT) } else { (&g2, G2::POINT) };
        let mut left = s.points;
        while left > 0 {
            let n = left.min(BLOCK_POINTS);
            hasher.update(&block[..n as usize * point]);
            left -= n;
        }
    }
    hasher.finalize().into()
}
