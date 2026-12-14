//! A response file into a `.ptau` file: what `snarkjs powersoftau import response` does, and for
//! a response that this program accepts, the same file.
//!
//! The response must answer the challenge of the old file. Every point of it is validated: a
//! response is the work of someone else. One pass decodes the points and writes them, with the
//! hash of the response beside it, which goes to the record with its state; a second pass, over
//! the new file, gives the next challenge hash. The public key is copied to the record: whether
//! it is the key of these points is for `snarkjs powersoftau verify` to say. Nothing here is
//! secret.
//!
//! With a GPU, the device finds the y of every point and says whether the point is in the
//! group. The CPU checks every point it writes against the bytes of the response.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use blake2::{Blake2b512, Digest};

use crate::blake2b::ResponseHash;
#[cfg(unix)]
use crate::contribute::is_same_file;
#[cfg(feature = "gpu")]
use crate::contribute::{check_position, CHECK_STRIDE};
use crate::contribute::{Error, PointProblem, CHUNK_POINTS};
use crate::contribute_ptau::{create_partial, finish_partial, hash_section, open_old, Old, PtauOutcome};
#[cfg(feature = "gpu")]
use crate::curve::{EncodingError, PointError};
use crate::curve::{Group, G1, G2};
#[cfg(feature = "gpu")]
use crate::gpu::{Device, Undecoded};
use crate::format::{self, First, GroupId, Section};
use crate::keypair::{HASH_BYTES, PUBLIC_KEY_BYTES};
use crate::log;
use crate::ptau::{self, Record};

/// Without the `gpu` feature there is no device, and no value of this type.
#[cfg(not(feature = "gpu"))]
type Device = std::convert::Infallible;

/// Decodes and validates the points of `c` and writes them in LEM, on `threads` threads. On
/// failure returns the lowest index of a refused point. The outer error is a thread that could
/// not be started.
fn decode_points<G: Group>(c: &[u8], lem: &mut [u8], threads: usize) -> io::Result<Result<(), (usize, PointProblem)>> {
    let per_thread = (c.len() / G::COORD).div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (c, lem) in c.chunks(per_thread * G::COORD).zip(lem.chunks_mut(per_thread * G::POINT)) {
            let work = move || {
                for (i, (c, lem)) in c.chunks_exact(G::COORD).zip(lem.chunks_exact_mut(G::POINT)).enumerate() {
                    let point = G::from_c(c).map_err(|e| (i, PointProblem::Encoding(e)))?;
                    let point = G::validate(&point).map_err(|e| (i, PointProblem::Invalid(e)))?;
                    G::to_lem(point.point(), lem);
                }
                Ok(())
            };
            handles.push(std::thread::Builder::new().spawn_scoped(scope, work)?);
        }
        let results: Vec<Result<(), (usize, PointProblem)>> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        io::Result::Ok(results)
    })?;
    // parts are in point order, so the first failed part holds the lowest failing index
    for (part, result) in results.into_iter().enumerate() {
        if let Err((i, problem)) = result {
            return Ok(Err((part * per_thread + i, problem)));
        }
    }
    Ok(Ok(()))
}

/// Takes the x of every point of `c` into `points`, on `threads` threads, while this thread
/// runs `meanwhile`. Returns the lowest index of a point that has none: one that does not decode,
/// or the point at infinity.
#[cfg(feature = "gpu")]
fn decode_xs<G: Group>(c: &[u8], points: &mut [G::Affine], threads: usize, meanwhile: impl FnOnce()) -> io::Result<Option<(usize, PointProblem)>> {
    let per_thread = points.len().div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (c, points) in c.chunks(per_thread * G::COORD).zip(points.chunks_mut(per_thread)) {
            let work = move || {
                for (i, (encoded, point)) in c.chunks_exact(G::COORD).zip(points).enumerate() {
                    match G::x_of_c(encoded) {
                        Ok(Some(x_only)) => *point = x_only,
                        Ok(None) => return Some((i, PointProblem::Invalid(PointError::Infinity))),
                        Err(e) => return Some((i, PointProblem::Encoding(e))),
                    }
                }
                None
            };
            handles.push(std::thread::Builder::new().spawn_scoped(scope, work)?);
        }
        meanwhile();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        io::Result::Ok(results)
    })?;
    // parts are in point order, so the first failed part holds the lowest failing index
    Ok(results.into_iter().enumerate().find_map(|(part, failed)| failed.map(|(i, problem)| (part * per_thread + i, problem))))
}

/// An x of a point of the curve that is outside the subgroup. It goes to the device with every
/// batch: a device that does not refuse it has stopped refusing. Not x = 0, whose points have
/// order 3 and a zero in every product: the device must work on it as on a point of a response.
#[cfg(feature = "gpu")]
fn x_outside_subgroup<G: Group>() -> G::Affine {
    let mut c = [0u8; crate::curve::MAX_POINT];
    let c = &mut c[..G::COORD];
    (1..=u8::MAX)
        .find_map(|k| {
            c[G::COORD - 1] = k;
            let outside = G::from_c(c).is_ok_and(|point| matches!(G::validate(&point), Err(PointError::NotInSubgroup)));
            if outside { G::x_of_c(c).ok().flatten() } else { None }
        })
        .expect("a small x is that of a point outside the subgroup")
}

/// Writes in LEM the points that the device completed: of each, the one whose y has the sign
/// that `c` asks for. No y of the device is believed here: each point written is read back,
/// and must be a point of the curve whose C encoding is the one in `c`. One point in
/// `CHECK_STRIDE`, starting with point `from`, must also pass the validation of the CPU.
/// Returns the lowest index of a point that fails.
#[cfg(feature = "gpu")]
fn encode_checked<G: Group>(c: &[u8], points: &[G::Affine], lem: &mut [u8], from: usize, threads: usize) -> io::Result<Option<usize>> {
    let per_thread = points.len().div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let parts = c.chunks(per_thread * G::COORD).zip(points.chunks(per_thread)).zip(lem.chunks_mut(per_thread * G::POINT));
        for (part, ((c, points), lem)) in parts.enumerate() {
            let work = move || {
                let mut other = None;
                let mut again = [0u8; crate::curve::MAX_POINT];
                for (i, ((encoded, point), lem)) in c.chunks_exact(G::COORD).zip(points).zip(lem.chunks_exact_mut(G::POINT)).enumerate() {
                    let negative = encoded[0] & 0x80 != 0;
                    let point = if G::y_is_negative(point) == negative { *point } else { G::opposite(point) };
                    G::to_lem(&point, lem);
                    let index = part * per_thread + i;
                    let validated = index >= from && (index - from).is_multiple_of(CHECK_STRIDE);
                    let good = G::from_lem(lem).is_ok_and(|written| {
                        G::to_c(&written, &mut again[..G::COORD]);
                        G::is_on_curve(&written) && again[..G::COORD] == *encoded && (!validated || G::validate(&written).is_ok())
                    });
                    if other.is_none() && !good {
                        other = Some(i);
                    }
                }
                other
            };
            handles.push(std::thread::Builder::new().spawn_scoped(scope, work)?);
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        io::Result::Ok(results)
    })?;
    Ok(results.into_iter().enumerate().find_map(|(part, other)| other.map(|i| part * per_thread + i)))
}

/// How the work on the points is cut. The file does not depend on it.
#[derive(Clone, Copy)]
struct Cut {
    threads: usize,
    /// Points of a section worked on at a time by the CPU; a device takes its capacity.
    chunk_points: usize,
}

/// The files and the hash of the pass over the response, and the device if the points are
/// validated there.
struct Pass<'a> {
    response: &'a mut File,
    new: &'a mut File,
    hash: ResponseHash,
    threads: usize,
    /// Points decoded at a time by the CPU.
    chunk_points: usize,
    device: Option<&'a mut Device>,
    device_points: u64,
}

impl Pass<'_> {
    /// Reads one section of the response and writes it to the new file. Returns point `keep` in
    /// LEM, for the record.
    fn section<G: Group>(&mut self, section: &Section, keep: u64) -> Result<Vec<u8>, Error> {
        #[cfg(feature = "gpu")]
        if self.device.is_some() {
            return self.section_on_device::<G>(section, keep);
        }
        #[cfg(not(feature = "gpu"))]
        if let Some(never) = self.device.as_deref() {
            match *never {}
        }
        let chunk = (self.chunk_points as u64).min(section.points) as usize;
        let (mut c, mut lem) = (vec![0u8; chunk * G::COORD], vec![0u8; chunk * G::POINT]);
        let mut kept = Vec::new();
        let mut done = 0u64;
        while done < section.points {
            log::debug(format_args!("Importing {}: {done}/{}", section.name, section.points));
            let n = (section.points - done).min(chunk as u64) as usize;
            let (c, lem) = (&mut c[..n * G::COORD], &mut lem[..n * G::POINT]);
            self.response.read_exact(c)?;
            self.hash.points(c);
            decode_points::<G>(c, lem, self.threads)?.map_err(|(i, problem)| Error::Point { section: section.name, index: done + i as u64, problem })?;
            self.new.write_all(lem)?;
            if (done..done + n as u64).contains(&keep) {
                let at = (keep - done) as usize * G::POINT;
                kept.extend_from_slice(&lem[at..at + G::POINT]);
            }
            done += n as u64;
        }
        self.hash.end_section();
        assert_eq!(kept.len(), G::POINT, "every section has the point that the record keeps");
        Ok(kept)
    }

    /// The same with the arithmetic done by the device, in chunks of its capacity: it finds the y
    /// of every x and says whether the point is in the group. Every point written is checked
    /// against the bytes of the response (`encode_checked`), so a wrong y cannot reach the file.
    /// Whether a point is in the group is the word of the device: the CPU validates one point
    /// in `CHECK_STRIDE` of those it accepts, and decodes and validates every point it refuses.
    /// The last point of every batch is one that the device must refuse (`x_outside_subgroup`).
    #[cfg(feature = "gpu")]
    fn section_on_device<G: Group>(&mut self, section: &Section, keep: u64) -> Result<Vec<u8>, Error> {
        let Pass { response, new, hash, threads, device, device_points, .. } = self;
        let device = device.as_deref_mut().expect("called when there is a device");
        let threads = *threads;
        // one place of every batch is for the point that the device must refuse
        let Some(room) = device.capacity().checked_sub(1).filter(|&room| room > 0) else {
            return Err(Error::Device("the device takes fewer than two points at a time".into()));
        };
        let must_refuse = x_outside_subgroup::<G>();
        let chunk = (room as u64).min(section.points) as usize;
        let (mut c, mut lem) = (vec![0u8; chunk * G::COORD], vec![0u8; chunk * G::POINT]);
        let mut points = vec![G::infinity(); chunk + 1];
        let disagrees = |index: u64| Error::DeviceDisagrees { section: section.name, index };
        let refused = |index: u64, problem| Error::Point { section: section.name, index, problem };
        let mut kept = Vec::new();
        let mut done = 0u64;
        while done < section.points {
            log::debug(format_args!("Importing {}: {done}/{}", section.name, section.points));
            let n = (section.points - done).min(chunk as u64) as usize;
            let (c, lem) = (&mut c[..n * G::COORD], &mut lem[..n * G::POINT]);
            response.read_exact(c)?;
            let c: &[u8] = c;
            let without_x = decode_xs::<G>(c, &mut points[..n], threads, || hash.points(c))?;
            // Only the points before the first one without an x go to the device, which reports
            // the lowest index it refuses: together, the lowest index of a bad point.
            let sent = without_x.map_or(n, |(i, _)| i);
            points[sent] = must_refuse;
            let undecoded = device.decode::<G>(&mut points[..sent + 1]).map_err(|e| Error::Device(e.to_string()))?;
            *device_points += sent as u64;
            let points = &points[..sent];
            let Some((i, why)) = undecoded else {
                return Err(Error::Device(format!("{}: the GPU did not refuse the point of this program that it must refuse: the GPU cannot be trusted, nothing was written", section.name)));
            };
            if i == sent && why != Undecoded::NotInSubgroup {
                return Err(Error::Device(format!("{}: the GPU found no point where this program put one: the GPU cannot be trusted, nothing was written", section.name)));
            }
            if i < sent {
                let problem = match why {
                    Undecoded::NoSuchPoint => PointProblem::Encoding(EncodingError::NoSuchPoint),
                    Undecoded::NotInSubgroup => PointProblem::Invalid(PointError::NotInSubgroup),
                };
                // a refusal is believed if the CPU refuses the point too, for the same reason
                let on_cpu = match G::from_c(&c[i * G::COORD..][..G::COORD]) {
                    Ok(point) => G::validate(&point).err().map(PointProblem::Invalid),
                    Err(e) => Some(PointProblem::Encoding(e)),
                };
                if on_cpu != Some(problem) {
                    return Err(disagrees(done + i as u64));
                }
                return Err(refused(done + i as u64, problem));
            }
            if let Some((i, problem)) = without_x {
                return Err(refused(done + i as u64, problem));
            }
            if let Some(i) = encode_checked::<G>(c, points, lem, check_position(n)?, threads)? {
                return Err(disagrees(done + i as u64));
            }
            new.write_all(lem)?;
            if (done..done + n as u64).contains(&keep) {
                let at = (keep - done) as usize * G::POINT;
                kept.extend_from_slice(&lem[at..at + G::POINT]);
            }
            done += n as u64;
        }
        hash.end_section();
        assert_eq!(kept.len(), G::POINT, "every section has the point that the record keeps");
        Ok(kept)
    }
}

/// Validates the nine points of a public key in U: six of G1, then three of G2.
fn check_key(key: &[u8; PUBLIC_KEY_BYTES]) -> Result<(), Error> {
    fn check<G: Group>(points: &[u8], first: u64) -> Result<(), Error> {
        for (i, encoded) in points.chunks_exact(G::POINT).enumerate() {
            let refused = |problem| Error::Point { section: "public key", index: first + i as u64, problem };
            let point = G::from_u(encoded).map_err(|e| refused(PointProblem::Encoding(e)))?;
            G::validate(&point).map_err(|e| refused(PointProblem::Invalid(e)))?;
        }
        Ok(())
    }
    let (g1, g2) = key.split_at(6 * G1::POINT);
    check::<G1>(g1, 0)?;
    check::<G2>(g2, 6)
}

fn import_to(old: &Old, response: &mut File, new: &mut File, name: Option<&str>, cut: Cut, device: Option<&mut Device>) -> Result<PtauOutcome, Error> {
    let Cut { threads, chunk_points } = cut;
    let ptau = &old.ptau;
    let power = ptau.power;
    let (found, expected) = (response.metadata()?.len(), format::response_size(power));
    if found != expected {
        return Err(Error::ResponseSize { found, expected });
    }
    let challenge_hash = ptau.last_challenge.unwrap_or_else(|| ptau::first_challenge_hash(power));
    let mut answered = [0u8; HASH_BYTES];
    response.read_exact(&mut answered)?;
    if answered != challenge_hash {
        return Err(Error::OtherChallenge);
    }

    ptau::write_start(new, power)?;
    let sections = format::sections(power);
    let mut pass = Pass { response, new, hash: ResponseHash::of_import(&challenge_hash), threads, chunk_points, device, device_points: 0 };
    let mut first_points = Vec::new();
    let mut starts = [0u64; 5];
    for (i, section) in sections.iter().enumerate() {
        // the record keeps point 1 of the powers of tau and point 0 of the other sections
        let keep = match section.first {
            First::One => 1,
            First::Alpha | First::Beta => 0,
        };
        ptau::write_points_head(pass.new, power, i)?;
        starts[i] = pass.new.stream_position()?;
        first_points.extend(match section.group {
            GroupId::G1 => pass.section::<G1>(section, keep)?,
            GroupId::G2 => pass.section::<G2>(section, keep)?,
        });
    }
    let Pass { response, new, hash, device_points, .. } = pass;
    let mut public_key = [0u8; PUBLIC_KEY_BYTES];
    response.read_exact(&mut public_key)?;
    check_key(&public_key)?;
    let (partial_hash, response_hash) = hash.finish(&public_key);

    // second pass: the next challenge hash, over the hash of the response and the new points
    let end = new.stream_position()?;
    let mut next = Blake2b512::new();
    next.update(response_hash);
    for (section, &start) in sections.iter().zip(&starts) {
        match section.group {
            GroupId::G1 => hash_section::<G1>(new, section.name, start, section.points, &mut next, threads, chunk_points)?,
            GroupId::G2 => hash_section::<G2>(new, section.name, start, section.points, &mut next, threads, chunk_points)?,
        }
    }
    let next_challenge_hash: [u8; HASH_BYTES] = next.finalize().into();

    new.seek(SeekFrom::Start(end))?;
    let first_points = first_points[..].try_into().expect("three points of G1 and two of G2");
    let record = Record { first_points, public_key: &public_key, partial_hash: &partial_hash, next_challenge: &next_challenge_hash, name };
    ptau::write_records(new, ptau, &record)?;
    new.sync_all()?;
    Ok(PtauOutcome { power, contributions: ptau.contributions + 1, challenge_hash, response_hash, next_challenge_hash, device_points })
}

/// Writes to `new` the `.ptau` file that follows the one at `old` when the contribution is the
/// response file at `response`, replacing a file of that name. `name` goes to the record of the
/// contribution: see `ptau::is_name`.
///
/// The response must have the size of a response to `old` and start with its challenge hash,
/// and every point of it, those of the public key too, must be a point of the group other than
/// the point at infinity. The new file is written under the name `<new>.partial` and renamed
/// when complete. If the import fails, that file is removed and `new` is untouched; the one
/// exception is a failed rename (`Error::Rename`), which keeps the complete file.
pub fn import_response(old: &Path, response: &Path, new: &Path, name: Option<&str>, threads: usize) -> Result<PtauOutcome, Error> {
    import_cut(old, response, new, name, Cut { threads, chunk_points: CHUNK_POINTS }, None)
}

/// The same as `import_response`, with the points of the sections decoded and validated by
/// `device` (`contribute::open_gpu`), in batches of its capacity less one. The CPU checks every
/// point written against the bytes of the response, validates one point in 1024 again, and
/// decodes and validates every point the device refuses; a disagreement is an error. The last
/// place of every batch holds a point that the device must refuse. The new file is the same
/// file, byte for byte.
#[cfg(feature = "gpu")]
pub fn import_response_on_gpu(old: &Path, response: &Path, new: &Path, name: Option<&str>, threads: usize, device: &mut Device) -> Result<PtauOutcome, Error> {
    import_cut(old, response, new, name, Cut { threads, chunk_points: CHUNK_POINTS }, Some(device))
}

fn import_cut(old: &Path, response: &Path, new: &Path, name: Option<&str>, cut: Cut, device: Option<&mut Device>) -> Result<PtauOutcome, Error> {
    let old = open_old(old, new, name)?;
    let mut input = File::open(response).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", response.display())))?;
    #[cfg(unix)]
    if is_same_file(&input, new).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", new.display())))? {
        return Err(Error::SameFile);
    }
    let (mut partial, mut output) = create_partial(new)?;
    let outcome = import_to(&old, &mut input, &mut output, name, cut, device);
    drop(output);
    let outcome = outcome?;
    finish_partial(&mut partial, new)?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::{EncodingError, PointError};
    use std::path::PathBuf;

    fn repo(path: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
    }

    fn dir_of(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ptau-native-import-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Where each section of a response to a file of power 3 starts, with the section.
    fn layout() -> Vec<(usize, Section)> {
        let mut at = HASH_BYTES;
        let mut layout = Vec::new();
        for section in format::sections(3) {
            layout.push((at, section));
            at += section.points as usize * section.compressed_point();
        }
        layout
    }

    /// One encoding of each kind that an import refuses, of the size of the points of `section`.
    fn refused(section: &Section) -> [(Vec<u8>, PointProblem); 4] {
        let text = std::fs::read_to_string(repo("vectors/snarkjs.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let hex_of = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
        let size = section.compressed_point();
        let key = if section.group == GroupId::G1 { "g1_outside" } else { "g2_outside" };
        let outside = hex_of(&v[key]["on_curve_outside_subgroup"][0]);
        let mut outside_c = vec![0u8; size];
        match section.group {
            GroupId::G1 => G1::to_c(&G1::from_u(&outside).unwrap(), &mut outside_c),
            GroupId::G2 => G2::to_c(&G2::from_u(&outside).unwrap(), &mut outside_c),
        }
        let without_point = v[key]["small_x"].as_array().unwrap().iter().find(|entry| entry.get("points").is_none()).unwrap();
        let mut infinity = vec![0u8; size];
        infinity[0] = 0x40;
        let mut not_canonical = vec![0xff; size];
        not_canonical[0] = 0x3f;
        [
            (infinity, PointProblem::Invalid(PointError::Infinity)),
            (outside_c, PointProblem::Invalid(PointError::NotInSubgroup)),
            (not_canonical, PointProblem::Encoding(EncodingError::NotCanonical)),
            (hex_of(&without_point["x"]), PointProblem::Encoding(EncodingError::NoSuchPoint)),
        ]
    }

    /// The file is the one of snarkjs however the points are cut, on any number of threads.
    #[test]
    fn the_file_does_not_depend_on_how_the_points_are_cut() {
        let dir = dir_of("cut");
        let new = dir.join("new.ptau");
        let cases = [("p03_0001", "p03_chained", None), ("p03_0000", "p03_fresh", Some("fresh")), ("p01_0000", "p01_fresh", Some("fresh"))];
        for chunk_points in [1, 2, 3, 4, 7, 8, 15, 16, 64] {
            for threads in [1, 3] {
                for (old, response, name) in cases {
                    let (old, expected) = (repo(&format!("ptau/{old}.ptau")), repo(&format!("ptau/{response}_imported.ptau")));
                    let outcome = import_cut(&old, &repo(&format!("oracle/{response}.response")), &new, name, Cut { threads, chunk_points }, None).unwrap();
                    assert!(std::fs::read(&new).unwrap() == std::fs::read(&expected).unwrap(), "{response}: {chunk_points} points at a time, {threads} threads");
                    assert_eq!(outcome.device_points, 0);
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every kind of bad point at every place of every section, with the points taken a few at
    /// a time: the refusal gives the section, the index and the reason, and nothing is left.
    #[test]
    fn bad_points_in_any_chunk_are_refused_and_located() {
        let dir = dir_of("located");
        let old = repo("ptau/p03_0001.ptau");
        let good = std::fs::read(repo("oracle/p03_chained.response")).unwrap();
        let (response, new) = (dir.join("response"), dir.join("new.ptau"));
        let mut refusals = 0;
        for (start, section) in layout() {
            let size = section.compressed_point();
            for index in 0..section.points {
                for (bytes, problem) in &refused(&section) {
                    let mut bad = good.clone();
                    bad[start + index as usize * size..][..size].copy_from_slice(bytes);
                    std::fs::write(&response, &bad).unwrap();
                    for cut in [Cut { threads: 2, chunk_points: 4 }, Cut { threads: 1, chunk_points: 3 }, Cut { threads: 3, chunk_points: 16 }] {
                        match import_cut(&old, &response, &new, None, cut, None) {
                            Err(Error::Point { section: name, index: found, problem: why }) => assert_eq!((name, found, &why), (section.name, index, problem)),
                            other => panic!("{} point {index} {problem:?}: {other:?}", section.name),
                        }
                        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
                        refusals += 1;
                    }
                }
            }
        }
        assert_eq!(refusals, 40 * 4 * 3);
        // two bad points, in two chunks and in two threads of one chunk: the one of the lowest index
        let (start, section) = layout()[0];
        let [(infinity, at_infinity), (outside, not_in_subgroup), ..] = refused(&section);
        let mut bad = good.clone();
        bad[start + 9 * 48..][..48].copy_from_slice(&infinity);
        bad[start + 6 * 48..][..48].copy_from_slice(&outside);
        std::fs::write(&response, &bad).unwrap();
        for cut in [Cut { threads: 2, chunk_points: 4 }, Cut { threads: 3, chunk_points: 16 }] {
            let result = import_cut(&old, &response, &new, None, cut, None);
            assert!(matches!(&result, Err(Error::Point { section: name, index: 6, problem }) if *name == section.name && *problem == not_in_subgroup), "{result:?}");
        }
        bad[start + 2 * 48..][..48].copy_from_slice(&infinity);
        std::fs::write(&response, &bad).unwrap();
        let result = import_cut(&old, &response, &new, None, Cut { threads: 3, chunk_points: 16 }, None);
        assert!(matches!(&result, Err(Error::Point { section: name, index: 2, problem }) if *name == section.name && *problem == at_infinity), "{result:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The import with the points decoded and validated by a device.
    #[cfg(feature = "gpu")]
    mod device {
        use super::*;
        use crate::gpu::Fault;

        /// A device that takes `points` points of a response at a time: one place more, for the
        /// point that it must refuse.
        fn open(points: usize) -> Device {
            Device::open(points + 1).unwrap()
        }

        /// The file is the one of snarkjs whatever the capacity of the device, and every point of the
        /// sections goes through it.
        #[test]
        fn the_file_does_not_depend_on_the_capacity_of_the_device() {
            let dir = dir_of("capacity");
            let new = dir.join("new.ptau");
            let cases = [("p03_0001", "p03_chained", None, 40), ("p03_0000", "p03_fresh", Some("fresh"), 40), ("p01_0000", "p01_fresh", Some("fresh"), 10)];
            for capacity in [1, 2, 3, 4, 7, 8, 15, 16, 64] {
                let mut device = open(capacity);
                for threads in [1, 3] {
                    for (old, response, name, points) in cases {
                        let (old, expected) = (repo(&format!("ptau/{old}.ptau")), repo(&format!("ptau/{response}_imported.ptau")));
                        let outcome = import_response_on_gpu(&old, &repo(&format!("oracle/{response}.response")), &new, name, threads, &mut device).unwrap();
                        assert!(std::fs::read(&new).unwrap() == std::fs::read(&expected).unwrap(), "{response}: capacity {capacity}, {threads} threads");
                        assert_eq!(outcome.device_points, points);
                    }
                }
                device.close().unwrap();
            }
            // from power 14 on the state of the hash in the record depends on how the hash is fed
            match std::env::var("PTAU_FILES_DIR") {
                Ok(files) => {
                    let files = Path::new(&files);
                    if files.join("p14_imported.response").exists() {
                        let mut device = open(5000);
                        import_response_on_gpu(&files.join("p14_0000.ptau"), &files.join("p14_imported.response"), &new, Some("one"), 4, &mut device).unwrap();
                        assert!(std::fs::read(&new).unwrap() == std::fs::read(files.join("p14_imported.ptau")).unwrap(), "p14 in chunks of 5000");
                        device.close().unwrap();
                    }
                }
                Err(_) => eprintln!("PTAU_FILES_DIR is not set: no file of power 14 imported"),
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// Every kind of bad point at every place of every section, with a device that takes four
        /// points at a time: the answer is the one of the CPU, word for word, and nothing is left.
        #[test]
        fn bad_points_in_any_chunk_are_refused_as_the_cpu_refuses_them() {
            let dir = dir_of("points");
            let old = repo("ptau/p03_0001.ptau");
            let good = std::fs::read(repo("oracle/p03_chained.response")).unwrap();
            let (response, new) = (dir.join("response"), dir.join("new.ptau"));
            let mut device = open(4);
            let mut refusals = 0;
            for (start, section) in layout() {
                let size = section.compressed_point();
                let cases = refused(&section);
                for index in 0..section.points {
                    for (bytes, problem) in &cases {
                        let mut bad = good.clone();
                        bad[start + index as usize * size..][..size].copy_from_slice(bytes);
                        std::fs::write(&response, &bad).unwrap();
                        let on_cpu = import_response(&old, &response, &new, None, 2);
                        let on_gpu = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
                        match &on_cpu {
                            Err(Error::Point { section: name, index: found, problem: why }) => assert_eq!((*name, *found, why), (section.name, index, problem)),
                            other => panic!("{} point {index} {problem:?}: {other:?}", section.name),
                        }
                        assert_eq!(format!("{on_gpu:?}"), format!("{on_cpu:?}"), "{} point {index}", section.name);
                        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
                        refusals += 1;
                    }
                }
            }
            assert_eq!(refusals, 40 * 4);
            // two bad points of one batch: the one of the lowest index, which is not the one found first
            let (start, section) = layout()[0];
            let mut bad = good.clone();
            bad[start + 7 * 48..][..48].fill(0xff); // infinity, which the host sees before the device runs
            bad[start + 7 * 48] = 0x40;
            bad[start + 6 * 48..][..48].fill(0); // x = 0: a point of order 3, for the device to refuse
            std::fs::write(&response, &bad).unwrap();
            let result = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
            let order_3 = PointProblem::Invalid(PointError::NotInSubgroup);
            assert!(matches!(result, Err(Error::Point { section: name, index: 6, problem }) if name == section.name && problem == order_3), "{result:?}");
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// What the device says is not believed alone, in any chunk: a valid point refused, for
        /// either reason, is a disagreement at that index, a point it says nothing about is an error
        /// of the device, and a y that is not the one of the point is a disagreement at that index.
        #[test]
        fn a_faulty_device_in_any_chunk_stops_the_import() {
            let dir = dir_of("faults");
            let (old, response, new) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"), dir.join("new.ptau"));
            for capacity in [1usize, 2, 4, 7, 8, 15] {
                let mut device = open(capacity);
                for batch in 0..15usize.div_ceil(capacity) {
                    let n = (15 - batch * capacity).min(capacity);
                    let mut import = |fault| {
                        device.fault = Some((batch, fault));
                        let result = import_response_on_gpu(&old, &response, &new, None, 2, &mut device).map_err(|e| format!("{e:?}"));
                        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), usize::from(result.is_ok()), "{fault:?}");
                        let _ = std::fs::remove_file(&new); // a failure keeps a file that was already there
                        result
                    };
                    for i in [0, n / 2, n - 1] {
                        let index = batch * capacity + i;
                        let disagreement = Err(format!("DeviceDisagrees {{ section: \"tauG1\", index: {index} }}"));
                        for fault in [Fault::Refused(i), Fault::NoPoint(i)] {
                            assert_eq!(import(fault).map(|_| ()), disagreement, "{fault:?}: capacity {capacity}, batch {batch}");
                        }
                        let said = import(Fault::NotRun(i)).expect_err("a device that skipped a point gave a file");
                        assert!(said.starts_with("Device(") && said.contains(&format!("for point {i}")), "not run: capacity {capacity}, batch {batch}, point {i}: {said}");
                    }
                    // Point 0 of tauG1 is the generator, and so is every wrong point of these faults:
                    // the first point that is not the one of the response is point 1.
                    let first = batch * capacity + usize::from(batch == 0);
                    for fault in [Fault::WrongProductsBut(usize::MAX), Fault::AnotherY, Fault::WrongProductsFrom(0)] {
                        let result = import(fault).map(|_| ());
                        if batch == 0 && n == 1 {
                            assert_eq!(result, Ok(()), "{fault:?}: the generator for the generator");
                            continue;
                        }
                        assert_eq!(result, Err(format!("DeviceDisagrees {{ section: \"tauG1\", index: {first} }}")), "{fault:?}: capacity {capacity}, batch {batch}");
                    }
                }
                device.fault = None;
                device.close().unwrap();
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// A point outside the subgroup that the device accepts: only the CPU, which validates one
        /// point of each batch again, can notice. In batches of one point it always
        /// does; in batches of eight it does when it looks at that point.
        #[test]
        fn a_bad_point_that_the_device_accepts_is_noticed_by_the_cpu() {
            let dir = dir_of("accepted");
            let old = repo("ptau/p03_0001.ptau");
            let mut bad = std::fs::read(repo("oracle/p03_chained.response")).unwrap();
            bad[HASH_BYTES + 5 * 48..][..48].fill(0); // x = 0: a point of order 3
            let (response, new) = (dir.join("response"), dir.join("new.ptau"));
            std::fs::write(&response, &bad).unwrap();
            let mut device = open(1);
            device.fault = Some((5, Fault::AcceptedAsItIs(0)));
            let result = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
            assert!(matches!(result, Err(Error::DeviceDisagrees { section: "tauG1", index: 5 })), "{result:?}");
            device.close().unwrap();

            let mut device = open(8);
            let (mut noticed, mut missed) = (0, 0);
            for _ in 0..128 {
                device.fault = Some((0, Fault::AcceptedAsItIs(5)));
                match import_response_on_gpu(&old, &response, &new, None, 2, &mut device) {
                    Err(Error::DeviceDisagrees { section: "tauG1", index: 5 }) => noticed += 1,
                    Ok(_) => {
                        std::fs::remove_file(&new).unwrap();
                        missed += 1;
                    }
                    other => panic!("{other:?}"),
                }
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            }
            eprintln!("noticed {noticed} of 128, missed {missed}");
            // 16 of 128 are expected: none at all, or most, would mean the position is not drawn
            assert!((1..=48).contains(&noticed), "noticed {noticed}");
            device.fault = None;
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// A refusal of the device for another reason than the one of the CPU is a disagreement, as
        /// a refusal of a valid point is: the reason reported is never the word of the device alone.
        #[test]
        fn a_refusal_for_another_reason_than_the_one_of_the_cpu_is_a_disagreement() {
            let dir = dir_of("reason");
            let old = repo("ptau/p03_0001.ptau");
            let good = std::fs::read(repo("oracle/p03_chained.response")).unwrap();
            let (response, new) = (dir.join("response"), dir.join("new.ptau"));
            // an x that no point has: the first small one
            let mut without_point = [0u8; 48];
            without_point[47] = (1..=64u8).find(|&k| {
                let mut x = [0u8; 48];
                x[47] = k;
                matches!(G1::from_c(&x), Err(EncodingError::NoSuchPoint))
            }).unwrap();
            // x = 0 is a point of order 3: outside the subgroup
            let cases = [([0u8; 48], Fault::NoPoint(5)), (without_point, Fault::Refused(5))];
            let mut device = open(8);
            for (bytes, fault) in cases {
                let mut bad = good.clone();
                bad[HASH_BYTES + 5 * 48..][..48].copy_from_slice(&bytes);
                std::fs::write(&response, &bad).unwrap();
                // without the fault the device and the CPU give the same refusal
                device.fault = None;
                let agreed = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
                assert!(matches!(agreed, Err(Error::Point { section: "tauG1", index: 5, .. })), "{agreed:?}");
                device.fault = Some((0, fault));
                let result = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
                assert!(matches!(result, Err(Error::DeviceDisagrees { section: "tauG1", index: 5 })), "{fault:?}: {result:?}");
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            }
            device.fault = None;
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// Every batch ends with a point that the device must refuse as outside the subgroup. A
        /// device that accepts it, or refuses it for another reason, has stopped telling the
        /// subgroup: the import stops in that batch, whatever the response.
        #[test]
        fn a_device_that_does_not_refuse_what_it_must_stops_the_import() {
            let dir = dir_of("must-refuse");
            let (old, response, new) = (repo("ptau/p03_0001.ptau"), repo("oracle/p03_chained.response"), dir.join("new.ptau"));
            for capacity in [1usize, 4, 15, 64] {
                let mut device = open(capacity);
                // the points of the response in every batch of the five sections
                let batches = layout().into_iter().flat_map(|(_, section)| {
                    let points = section.points as usize;
                    (0..points.div_ceil(capacity)).map(move |batch| (points - batch * capacity).min(capacity))
                });
                for (batch, n) in batches.enumerate() {
                    for (fault, said) in [(Fault::AcceptedAsItIs(n), "did not refuse the point of this program"), (Fault::NoPoint(n), "found no point where this program put one")] {
                        device.fault = Some((batch, fault));
                        let result = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
                        assert!(matches!(&result, Err(Error::Device(why)) if why.contains(said)), "{fault:?}: capacity {capacity}, batch {batch}: {result:?}");
                        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
                    }
                }
                device.fault = None;
                device.close().unwrap();
            }
            // a device of one point has no place for it
            let mut device = Device::open(1).unwrap();
            let result = import_response_on_gpu(&old, &response, &new, None, 2, &mut device);
            assert!(matches!(&result, Err(Error::Device(why)) if why.contains("fewer than two points")), "{result:?}");
            device.close().unwrap();
            // the point is one of the curve, outside the subgroup, in both groups
            fn check<G: Group>() {
                let mut point = [x_outside_subgroup::<G>()];
                let mut device = Device::open(1).unwrap();
                assert_eq!(device.decode::<G>(&mut point).unwrap(), Some((0, Undecoded::NotInSubgroup)));
                assert!(G::is_on_curve(&point[0]) && matches!(G::validate(&point[0]), Err(PointError::NotInSubgroup)));
                // and its x is not zero: the device works on it as on any other point
                let mut c = [0u8; crate::curve::MAX_POINT];
                G::to_c(&point[0], &mut c[..G::COORD]);
                assert!(c[1..G::COORD].iter().any(|&byte| byte != 0));
                device.close().unwrap();
            }
            check::<G1>();
            check::<G2>();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// What is checked is what was written, not what the device returned. For the point of G2
        /// with y = 3 the device is made to return the other root, -3, with the zero of its second
        /// half not reduced: read from that, the sign is the one of the response, but the bytes
        /// written would be those of the opposite point.
        #[test]
        fn a_y_that_is_not_reduced_is_not_written_as_another_point() {
            const P: [u64; 6] = [0xb9fe_ffff_ffff_aaab, 0x1eab_fffe_b153_ffff, 0x6730_d2a0_f6b0_f624, 0x6477_4b84_f385_12bf, 0x4b1b_a7b6_434b_acd7, 0x1a01_11ea_397f_e69a];
            let c = hex::decode(concat!(
                "0c2b2b8487f8e8d648e4f7905c0943b14474f62dd4726f98e902923c7fa2518eab1519d0cd9eef39aad762206d086ced",
                "09f1477ff0430ca4808b4b98f3ce959fcb5be667df6ef1073e182a4f887fa0f0b7fdd6105d99e027bba24c6b4e932032"
            ))
            .unwrap();
            let right = G2::from_c(&c).unwrap();
            assert!(G2::is_on_curve(&right) && !G2::y_is_negative(&right) && right.y.fp[1].l == [0; 6]);
            let mut expected = [0u8; 192];
            G2::to_lem(&right, &mut expected);
            let mut lem = [0u8; 192];
            // the right point, also with its zero not reduced, is written as it is
            let mut unreduced = right;
            unreduced.y.fp[1].l = P;
            for point in [right, unreduced] {
                assert_eq!(encode_checked::<G2>(&c, &[point], &mut lem, 1, 1).unwrap(), None);
                assert_eq!(lem, expected);
            }
            // the other root with its zero not reduced: refused, or written as the right point
            let mut wrong = G2::opposite(&right);
            wrong.y.fp[1].l = P;
            let found = encode_checked::<G2>(&c, &[wrong], &mut lem, 1, 1).unwrap();
            assert!(found == Some(0) || lem == expected, "the opposite point was written and accepted");
        }

        /// Which points the CPU validates: the one at the position given and every 1024th after it,
        /// and no other. A point outside the subgroup passes everywhere else, since only the
        /// validation tells it from a point of the group.
        #[test]
        fn the_cpu_validates_one_point_in_1024_from_the_position_given() {
            const N: usize = 2100;
            let generator = G1::generator();
            let mut generator_c = [0u8; 48];
            G1::to_c(&generator, &mut generator_c);
            let order_3_c = [0u8; 48]; // x = 0
            let order_3 = G1::from_c(&order_3_c).unwrap();
            assert!(G1::is_on_curve(&order_3) && G1::validate(&order_3).is_err());
            let mut lem = vec![0u8; N * G1::POINT];
            for from in [0usize, 5, 51, 1023] {
                let offsets: [isize; 8] = [-1, 0, 1, 1023, 1024, 1025, 2047, 2048];
                for offset in offsets {
                    let Some(bad) = from.checked_add_signed(offset).filter(|&bad| bad < N) else { continue };
                    let mut c = generator_c.repeat(N);
                    let mut points = vec![generator; N];
                    c[bad * 48..][..48].copy_from_slice(&order_3_c);
                    points[bad] = order_3;
                    let validated = offset >= 0 && offset % 1024 == 0;
                    for threads in [1, 3] {
                        let found = encode_checked::<G1>(&c, &points, &mut lem, from, threads).unwrap();
                        assert_eq!(found, validated.then_some(bad), "from {from}, bad point {bad}, {threads} threads");
                    }
                }
            }
        }
    }
}
