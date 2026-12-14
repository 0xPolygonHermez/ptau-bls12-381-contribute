//! The challenge file of a `.ptau` file: what `snarkjs powersoftau export challenge` does, and
//! the same file.
//!
//! The file is the hash of the last response and the points of the five sections in U. Its hash
//! must come out as the challenge hash that the `.ptau` file gives for itself: if it does not,
//! the points are not those its last contribution recorded, and nothing is kept. Nothing here
//! is secret.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use blake2::{Blake2b512, Digest};

use crate::contribute::{Error, PointProblem};
use crate::contribute_ptau::{create_partial, finish_partial, open_old, Old};
use crate::curve::{EncodingError, Group, G1, G2};
use crate::format::{self, First, GroupId, Section};
use crate::keypair::HASH_BYTES;
use crate::log;
use crate::ptau;

/// Points read, recoded and written at a time.
const CHUNK_POINTS: usize = 1 << 18;

/// What a finished export reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    pub power: u32,
    /// How many contributions the `.ptau` file has.
    pub contributions: u32,
    /// The hash of the response that the last contribution was: the first bytes of the challenge.
    pub last_response_hash: [u8; HASH_BYTES],
    /// The hash of the challenge file.
    pub challenge_hash: [u8; HASH_BYTES],
}

/// Writes in U the points of `lem`, on `threads` threads. Returns the lowest index of a point
/// that does not decode.
fn recode<G: Group>(lem: &[u8], u: &mut [u8], threads: usize) -> io::Result<Option<(usize, EncodingError)>> {
    let per_thread = (lem.len() / G::POINT).div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (lem, u) in lem.chunks(per_thread * G::POINT).zip(u.chunks_mut(per_thread * G::POINT)) {
            let work = move || {
                for (i, (lem, u)) in lem.chunks_exact(G::POINT).zip(u.chunks_exact_mut(G::POINT)).enumerate() {
                    match G::from_lem(lem) {
                        Ok(point) => G::to_u(&point, u),
                        Err(e) => return Some((i, e)),
                    }
                }
                None
            };
            handles.push(std::thread::Builder::new().spawn_scoped(scope, work)?);
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        io::Result::Ok(results)
    })?;
    // parts are in point order, so the first failed part holds the lowest failing index
    Ok(results.into_iter().enumerate().find_map(|(part, failed)| failed.map(|(i, e)| (part * per_thread + i, e))))
}

/// The files and the hash of an export.
struct Export<'a> {
    old: &'a mut File,
    challenge: &'a mut File,
    hasher: Blake2b512,
    threads: usize,
    /// Points recoded at a time.
    chunk_points: usize,
    /// The points of the old file at the places a record keeps, in LEM, as they were read.
    first_points: Vec<u8>,
}

impl Export<'_> {
    /// Writes one section, whose points start at `offset` of the old file.
    fn section<G: Group>(&mut self, section: &Section, offset: u64, keep: u64) -> Result<(), Error> {
        let chunk = (self.chunk_points as u64).min(section.points) as usize;
        let (mut lem, mut u) = (vec![0u8; chunk * G::POINT], vec![0u8; chunk * G::POINT]);
        self.old.seek(SeekFrom::Start(offset))?;
        let mut done = 0u64;
        while done < section.points {
            log::debug(format_args!("Exporting {}: {done}/{}", section.name, section.points));
            let n = (section.points - done).min(chunk as u64) as usize;
            let (lem, u) = (&mut lem[..n * G::POINT], &mut u[..n * G::POINT]);
            self.old.read_exact(lem)?;
            if let Some((i, e)) = recode::<G>(lem, u, self.threads)? {
                return Err(Error::Point { section: section.name, index: done + i as u64, problem: PointProblem::Encoding(e) });
            }
            self.hasher.update(&*u);
            self.challenge.write_all(u)?;
            if (done..done + n as u64).contains(&keep) {
                let at = (keep - done) as usize * G::POINT;
                self.first_points.extend_from_slice(&lem[at..at + G::POINT]);
            }
            done += n as u64;
        }
        Ok(())
    }
}

fn export_to(old: &mut Old, challenge: &mut File, threads: usize, chunk_points: usize) -> Result<Exported, Error> {
    let Old { file, ptau, last_response_hash } = old;
    let power = ptau.power;
    let declared = ptau.last_challenge.unwrap_or_else(|| ptau::first_challenge_hash(power));
    let mut hasher = Blake2b512::new();
    hasher.update(*last_response_hash);
    challenge.write_all(last_response_hash)?;

    let mut export = Export { old: file, challenge, hasher, threads, chunk_points, first_points: Vec::new() };
    for (i, section) in format::sections(power).iter().enumerate() {
        // a record keeps point 1 of the powers of tau and point 0 of the other sections
        let keep = match section.first {
            First::One => 1,
            First::Alpha | First::Beta => 0,
        };
        match section.group {
            GroupId::G1 => export.section::<G1>(section, ptau.offsets[i], keep)?,
            GroupId::G2 => export.section::<G2>(section, ptau.offsets[i], keep)?,
        }
    }
    let Export { challenge, hasher, first_points, .. } = export;
    let challenge_hash: [u8; HASH_BYTES] = hasher.finalize().into();
    if challenge_hash != declared {
        return Err(Error::ChallengeMismatch);
    }
    // the hash does not cover the points that the last record keeps of its own file
    if ptau.last_first_points().is_some_and(|recorded| recorded != first_points) {
        return Err(Error::ChallengeMismatch);
    }
    challenge.sync_all()?;
    Ok(Exported { power, contributions: ptau.contributions, last_response_hash: *last_response_hash, challenge_hash })
}

/// Writes to `challenge` the challenge file of the `.ptau` file at `old`, the one the next
/// contribution answers, replacing a file of that name.
///
/// The file is written under the name `<challenge>.partial` and renamed when complete. If the
/// export fails, that file is removed and `challenge` is untouched; the one exception is a
/// failed rename (`Error::Rename`), which keeps the complete file.
pub fn export_challenge(old: &Path, challenge: &Path, threads: usize) -> Result<Exported, Error> {
    export_cut(old, challenge, threads, CHUNK_POINTS)
}

/// The export with the points taken `chunk_points` at a time. The file does not depend on it.
fn export_cut(old: &Path, challenge: &Path, threads: usize, chunk_points: usize) -> Result<Exported, Error> {
    let mut old = open_old(old, challenge, None)?;
    let (mut partial, mut output) = create_partial(challenge)?;
    let exported = export_to(&mut old, &mut output, threads, chunk_points);
    drop(output);
    let exported = exported?;
    finish_partial(&mut partial, challenge)?;
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo(path: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
    }

    fn dir_of(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ptau-native-export-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The challenge is the one of snarkjs however the points are cut, on any number of threads.
    #[test]
    fn the_file_does_not_depend_on_how_the_points_are_cut() {
        let dir = dir_of("cut");
        let challenge = dir.join("challenge");
        for chunk_points in [1, 2, 3, 4, 7, 8, 15, 16, 64] {
            for threads in [1, 3] {
                for name in ["p03_0000", "p03_0002", "p03_after_beacon", "p01_0001"] {
                    let exported = export_cut(&repo(&format!("ptau/{name}.ptau")), &challenge, threads, chunk_points).unwrap();
                    let expected = std::fs::read(repo(&format!("ptau/{name}.challenge"))).unwrap();
                    assert!(std::fs::read(&challenge).unwrap() == expected, "{name}: {chunk_points} points at a time, {threads} threads");
                    assert_eq!(exported.challenge_hash[..], Blake2b512::digest(&expected)[..]);
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A coordinate that is not reduced at every point of every section, with the points taken
    /// a few at a time: the refusal gives the section and the index, and nothing is left. A
    /// point changed for another one is noticed at the end, by the hash or by the record.
    #[test]
    fn a_bad_point_in_any_chunk_is_refused_and_located() {
        let dir = dir_of("located");
        let (old, challenge) = (dir.join("old.ptau"), dir.join("challenge"));
        let good = std::fs::read(repo("ptau/p03_0001.ptau")).unwrap();
        let offsets = open_old(&repo("ptau/p03_0001.ptau"), &challenge, None).unwrap().ptau.offsets;
        let mut refusals = 0;
        for (section, offset) in format::sections(3).iter().zip(offsets) {
            let size = section.uncompressed_point();
            for index in 0..section.points {
                let at = offset as usize + index as usize * size;
                let mut bad = good.clone();
                bad[at + size - 48..at + size].fill(0xff);
                std::fs::write(&old, &bad).unwrap();
                for (threads, chunk_points) in [(2, 4), (1, 3), (3, 16)] {
                    match export_cut(&old, &challenge, threads, chunk_points) {
                        Err(Error::Point { section: name, index: found, problem: PointProblem::Encoding(EncodingError::NotCanonical) }) => assert_eq!((name, found), (section.name, index)),
                        other => panic!("{} point {index}: {other:?}", section.name),
                    }
                    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
                    refusals += 1;
                }
                // another point of the file in its place: every point decodes
                let other = match index {
                    0 if section.points == 1 => offsets[1] as usize, // betaG2: a point of tauG2
                    0 => at + size,
                    _ => at - size,
                };
                let mut bad = good.clone();
                bad.copy_within(other..other + size, at);
                std::fs::write(&old, &bad).unwrap();
                let result = export_cut(&old, &challenge, 2, 4);
                assert!(matches!(result, Err(Error::ChallengeMismatch)), "{} point {index}: {result:?}", section.name);
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            }
        }
        assert_eq!(refusals, 40 * 3);
        // two bad points, in two chunks and in two threads of one chunk: the one of the lowest index
        let mut bad = good.clone();
        for index in [6, 13] {
            bad[offsets[0] as usize + index * 96..][..48].fill(0xff);
        }
        std::fs::write(&old, &bad).unwrap();
        for (threads, chunk_points) in [(2, 4), (3, 16)] {
            let result = export_cut(&old, &challenge, threads, chunk_points);
            assert!(matches!(result, Err(Error::Point { section: "tauG1", index: 6, .. })), "{result:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
