//! The `.ptau` file with the Lagrange points: what `snarkjs powersoftau prepare phase2` does,
//! and the same file (docs/SPEC.md §6.8).
//!
//! The new file is the old one, with every point validated, and four more sections: the
//! Lagrange points of every size of the first four sections of points (`lagrange`). Nothing here
//! is secret.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::contribute::{partial_name, Error, PointProblem};
use crate::contribute_ptau::{create_partial, finish_partial, open_old, Old};
use crate::curve::{Group, G1, G2};
use crate::format::{self, GroupId, Section};
use crate::lagrange::{lagrange, CpuEngine, Engine, FilePoints};
use crate::log;
use crate::ptau;

/// Points copied at a time, and validated at a time.
const CHUNK_POINTS: usize = 1 << 16;

/// Points that the transform on the CPU takes at a time.
const CPU_CAPACITY: usize = 1 << 20;

/// What a finished preparation reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub power: u32,
    /// How many contributions the file has.
    pub contributions: u32,
}

/// The lowest index of a point of `lem` that is not a valid point, on `threads` threads.
fn first_invalid<G: Group>(lem: &[u8], threads: usize) -> Result<Option<(usize, PointProblem)>, Error> {
    let per_thread = (lem.len() / G::POINT).div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for lem in lem.chunks(per_thread * G::POINT) {
            let work = move || {
                for (i, lem) in lem.chunks_exact(G::POINT).enumerate() {
                    match G::from_lem(lem) {
                        Err(e) => return Some((i, PointProblem::Encoding(e))),
                        Ok(point) => {
                            if let Err(e) = G::validate(&point) {
                                return Some((i, PointProblem::Invalid(e)));
                            }
                        }
                    }
                }
                None
            };
            handles.push(std::thread::Builder::new().spawn_scoped(scope, work)?);
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        std::io::Result::Ok(results)
    })?;
    // parts are in point order, so the first failed part holds the lowest failing index
    Ok(results.into_iter().enumerate().find_map(|(part, failed)| failed.map(|(i, e)| (part * per_thread + i, e))))
}

/// Copies the points of one section to the new file.
fn copy_section(old: &mut File, new: &mut File, section: &Section, offset: u64, chunk_points: usize) -> Result<(), Error> {
    let size = section.uncompressed_point();
    let chunk = (chunk_points as u64).min(section.points) as usize;
    let mut lem = vec![0u8; chunk * size];
    old.seek(SeekFrom::Start(offset))?;
    let mut done = 0u64;
    while done < section.points {
        let n = (section.points - done).min(chunk as u64) as usize;
        let lem = &mut lem[..n * size];
        old.read_exact(lem)?;
        new.write_all(lem)?;
        done += n as u64;
    }
    Ok(())
}

/// Validates every point of one section, read from the new file, where its points start at the
/// byte `base`.
fn validate_section<G: Group>(new: &File, section: &Section, base: u64, threads: usize, chunk_points: usize) -> Result<(), Error> {
    let chunk = (chunk_points as u64).min(section.points) as usize;
    let mut lem = vec![0u8; chunk * G::POINT];
    let mut done = 0u64;
    while done < section.points {
        log::debug(format_args!("Validating {}: {done}/{}", section.name, section.points));
        let n = (section.points - done).min(chunk as u64) as usize;
        let lem = &mut lem[..n * G::POINT];
        new.read_exact_at(lem, base + done * G::POINT as u64)?;
        if let Some((i, problem)) = first_invalid::<G>(lem, threads)? {
            return Err(Error::Point { section: section.name, index: done + i as u64, problem });
        }
        done += n as u64;
    }
    Ok(())
}

/// The file that holds the points of a size between its two passes. Removed when dropped.
struct WorkFile {
    path: PathBuf,
    file: Option<File>,
}

impl WorkFile {
    /// The file, created at its first use: a small ceremony needs none.
    fn file(&mut self) -> Result<&File, Error> {
        if self.file.is_none() {
            let created = File::options().read(true).write(true).create_new(true).open(&self.path);
            self.file = Some(match created {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(Error::PartialExists(self.path.clone())),
                Err(e) => return Err(std::io::Error::new(e.kind(), format!("{}: {e}", self.path.display())).into()),
            });
        }
        Ok(self.file.as_ref().expect("just created"))
    }
}

impl Drop for WorkFile {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The Lagrange points of the section `name`, of every size, written to the file of `source`
/// from the byte `base` on. `source` is the section in the new file: the bytes that are
/// validated. It stops before a size when `invalid` is set.
fn lagrange_section<G: Group>(name: &str, source: &FilePoints, base: u64, top: u32, work: &mut WorkFile, engine: &mut dyn Engine<G>, invalid: &AtomicBool) -> Result<(), Error> {
    let (new, threads) = (source.file, source.threads);
    for k in 0..=top {
        if invalid.load(Ordering::Relaxed) {
            break;
        }
        log::debug(format_args!("Lagrange points of {name}: size 2^{k} of 2^{top}"));
        let n = 1u64 << k;
        let sink = FilePoints { file: new, base: base + (n - 1) * G::POINT as u64, points: n, threads };
        if n as usize <= engine.capacity() {
            lagrange(k, source, &sink, &sink, engine, threads)?; // one transform: nothing is kept between passes
        } else {
            let between = FilePoints { file: work.file()?, base: 0, points: n, threads };
            lagrange(k, source, &sink, &between, engine, threads)?;
        }
    }
    Ok(())
}

fn prepare_to<E: Engine<G1> + Engine<G2>>(old: &mut Old, new: &mut File, work: &mut WorkFile, engine: &mut E, threads: usize, chunk_points: usize) -> Result<Prepared, Error> {
    let Old { file, ptau, .. } = old;
    let power = ptau.power;
    let sections = format::sections(power);

    ptau::write_prepared_start(new, power)?;
    let mut copied = Vec::new(); // where the points of each section are in the new file
    for (i, section) in sections.iter().enumerate() {
        ptau::write_points_head(new, power, i)?;
        copied.push(new.stream_position()?);
        copy_section(file, new, section, ptau.offsets[i], chunk_points)?;
    }
    ptau::write_old_records(new, ptau)?;
    let first = new.stream_position()?;
    let new = &*new; // from here on it is read and written at given places, by two threads

    // The CPU validates the points while the engine transforms them: the two do not wait for
    // each other, and the file gets its name only if both end well. Points that are not valid
    // are transformed like the others, into points that are thrown away with the file.
    let invalid = AtomicBool::new(false); // only tells the transform that its work is lost
    let (validated, transformed) = std::thread::scope(|scope| {
        let validation = || {
            for (i, section) in sections.iter().enumerate() {
                let validated = match section.group {
                    GroupId::G1 => validate_section::<G1>(new, section, copied[i], threads, chunk_points),
                    GroupId::G2 => validate_section::<G2>(new, section, copied[i], threads, chunk_points),
                };
                if validated.is_err() {
                    invalid.store(true, Ordering::Relaxed);
                    return validated;
                }
            }
            Ok(())
        };
        let validator = std::thread::Builder::new().spawn_scoped(scope, validation)?;
        let mut transform = || {
            let mut at = first;
            for (i, section) in sections.iter().enumerate().take(ptau::LAGRANGE_SECTIONS) {
                let (head, points) = ptau::lagrange_head(power, i);
                new.write_all_at(&head, at)?;
                let base = at + head.len() as u64;
                let top = ptau::lagrange_top(power, i);
                let source = FilePoints { file: new, base: copied[i], points: section.points, threads };
                match section.group {
                    GroupId::G1 => lagrange_section::<G1>(section.name, &source, base, top, work, engine, &invalid)?,
                    GroupId::G2 => lagrange_section::<G2>(section.name, &source, base, top, work, engine, &invalid)?,
                }
                at = base + points * section.uncompressed_point() as u64;
            }
            Ok(())
        };
        let transformed: Result<(), Error> = transform();
        // the validation always runs to its end: a point that is not valid is what is reported,
        // whatever the transform made of it
        std::io::Result::Ok((validator.join().expect("a thread panicked"), transformed))
    })?;
    validated?;
    transformed?;
    new.sync_all()?;
    Ok(Prepared { power, contributions: ptau.contributions })
}

/// The name of the file that holds the points of a size between its two passes.
fn work_name(new: &Path) -> PathBuf {
    let mut name = partial_name(new).into_os_string();
    name.push(".work");
    PathBuf::from(name)
}

/// Everything that a preparation of `old` to `new` refuses before it reads a point: what a
/// contribution refuses (`contribute_ptau::check_files`), and a work file left by an earlier run.
/// Nothing is created.
pub fn check_files(old: &Path, new: &Path) -> Result<(), Error> {
    crate::contribute_ptau::check_files(old, new, None)?;
    let work = work_name(new);
    if std::fs::symlink_metadata(&work).is_ok() {
        return Err(Error::PartialExists(work));
    }
    Ok(())
}

/// Writes to `new` the `.ptau` file at `old` with the sections of `prepare phase2`, replacing a
/// file of that name, with the transform computed by `engine`.
///
/// The file is written under the name `<new>.partial` and renamed when complete; a size that
/// does not fit in the engine also uses `<new>.partial.work`. If the preparation fails, both are
/// removed and `new` is untouched; the one exception is a failed rename (`Error::Rename`), which
/// keeps the complete file.
pub fn prepare_phase2_with<E: Engine<G1> + Engine<G2>>(old: &Path, new: &Path, engine: &mut E, threads: usize) -> Result<Prepared, Error> {
    prepare_cut(old, new, engine, threads, CHUNK_POINTS)
}

/// The preparation with the points validated `chunk_points` at a time. The file does not depend
/// on it.
fn prepare_cut<E: Engine<G1> + Engine<G2>>(old: &Path, new: &Path, engine: &mut E, threads: usize, chunk_points: usize) -> Result<Prepared, Error> {
    let mut old = open_old(old, new, None)?;
    let mut work = WorkFile { path: work_name(new), file: None };
    // refused now, not at the first size that needs the file
    if std::fs::symlink_metadata(&work.path).is_ok() {
        return Err(Error::PartialExists(work.path.clone()));
    }
    let (mut partial, mut output) = create_partial(new)?;
    let prepared = prepare_to(&mut old, &mut output, &mut work, engine, threads, chunk_points);
    drop(output);
    drop(work);
    let prepared = prepared?;
    finish_partial(&mut partial, new)?;
    Ok(prepared)
}

/// G2 points that the transform on the GPU takes at a time, or twice as many G1 points: 3 GiB
/// of points on the device, and a third of that of scalars.
#[cfg(feature = "gpu")]
const DEVICE_CAPACITY: usize = 1 << 24;

/// Device memory for `prepare_phase2_with`.
#[cfg(feature = "gpu")]
pub fn open_gpu() -> Result<crate::gpu::Transformer, Error> {
    crate::gpu::Transformer::open(DEVICE_CAPACITY).map_err(|e| Error::Device(e.to_string()))
}

/// `prepare_phase2_with` the transform on the CPU.
pub fn prepare_phase2(old: &Path, new: &Path, threads: usize) -> Result<Prepared, Error> {
    prepare_phase2_with(old, new, &mut CpuEngine { threads, capacity: CPU_CAPACITY }, threads)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(path: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(path)
    }

    fn dir_of(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ptau-native-prepare-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The file is the one of snarkjs whatever the engine takes at a time: in one transform and
    /// in two passes through the work file, on any number of threads.
    #[test]
    fn the_file_does_not_depend_on_the_capacity() {
        let dir = dir_of("capacity");
        for stem in ["p01_0001", "p03_0001", "p03_chained_imported"] {
            let expected = std::fs::read(repo(&format!("ptau/{stem}_prepared.ptau"))).unwrap();
            for (threads, capacity) in [(1, 1 << 20), (3, 16), (2, 8), (5, 4), (1, 2)] {
                let new = dir.join(format!("{stem}-{threads}-{capacity}.ptau"));
                let power: u32 = stem[1..3].parse().unwrap();
                let fits = capacity >= 1 << (power + 1).div_ceil(2);
                let found = prepare_phase2_with(&repo(&format!("ptau/{stem}.ptau")), &new, &mut CpuEngine { threads, capacity }, threads);
                if !fits {
                    assert!(matches!(found, Err(Error::Io(_))), "{stem}, capacity {capacity}");
                    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "nothing is left");
                    continue;
                }
                assert_eq!(found.unwrap().power, power);
                assert!(std::fs::read(&new).unwrap() == expected, "{stem}, {threads} threads, capacity {capacity}");
                std::fs::remove_file(&new).unwrap();
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the work file is removed");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An engine that fails at one of its calls.
    struct Failing {
        engine: CpuEngine,
        calls_left: usize,
    }

    impl<G: Group> Engine<G> for Failing {
        fn capacity(&self) -> usize {
            self.engine.capacity
        }

        fn transform(&mut self, points: &mut [G::Affine], factors: Option<&[crate::lagrange::Le]>, m: u32, twiddles: &[crate::lagrange::Le]) -> Result<(), Error> {
            if self.calls_left == 0 {
                return Err(Error::Device("made to fail".into()));
            }
            self.calls_left -= 1;
            Engine::<G>::transform(&mut self.engine, points, factors, m, twiddles)
        }
    }

    /// When the engine fails, at any of its calls, in one transform or between the two passes
    /// of a size, the preparation fails with its error and leaves no file.
    #[test]
    fn an_engine_that_fails_leaves_no_file() {
        let dir = dir_of("failing");
        let old = repo("ptau/p03_0001.ptau");
        let new = dir.join("new.ptau");
        for capacity in [16, 4] {
            let mut calls = 0;
            loop {
                let mut engine = Failing { engine: CpuEngine { threads: 2, capacity }, calls_left: calls };
                match prepare_phase2_with(&old, &new, &mut engine, 2) {
                    Err(Error::Device(why)) => assert_eq!(why, "made to fail"),
                    Ok(_) => break,
                    Err(e) => panic!("{e}"),
                }
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "capacity {capacity}, call {calls}");
                calls += 1;
            }
            // with the capacity of 16, one call for each size from 2 on: 4 of tauG1 and 3 of each
            // of the other three sections; with 4, the largest sizes take several
            assert!(if capacity == 16 { calls == 13 } else { calls > 13 }, "capacity {capacity}: {calls} calls");
            assert!(std::fs::read(&new).unwrap() == std::fs::read(repo("ptau/p03_0001_prepared.ptau")).unwrap());
            std::fs::remove_file(&new).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A point that is not valid is what the preparation reports, at whichever call the engine
    /// fails, and no file is left.
    #[test]
    fn a_point_that_is_not_valid_is_reported_when_the_engine_fails() {
        let dir = dir_of("both");
        let mut bad = std::fs::read(repo("ptau/p03_0002.ptau")).unwrap();
        let ptau = ptau::read(&mut std::io::Cursor::new(&bad)).unwrap();
        let at = ptau.offsets[1] as usize + 5 * 192;
        bad[at..at + 192].fill(0); // point 5 of tauG2 becomes the point at infinity
        let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
        std::fs::write(&old, &bad).unwrap();
        for calls in 0..16 {
            let mut engine = Failing { engine: CpuEngine { threads: 2, capacity: 16 }, calls_left: calls };
            match prepare_phase2_with(&old, &new, &mut engine, 2) {
                Err(Error::Point { section: "tauG2", index: 5, .. }) => {}
                other => panic!("call {calls}: {:?}", other.map(|prepared| prepared.power)),
            }
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "only the old file is there");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// that a preparation made is removed with it.
    #[test]
    fn the_work_file_does_not_replace_a_file() {
        let dir = dir_of("work");
        let path = dir.join("new.ptau.partial.work");
        std::fs::write(&path, b"kept").unwrap();
        let mut work = WorkFile { path: path.clone(), file: None };
        assert!(matches!(work.file(), Err(Error::PartialExists(p)) if p == path));
        drop(work);
        assert_eq!(std::fs::read(&path).unwrap(), b"kept");
        std::fs::remove_file(&path).unwrap();

        let mut work = WorkFile { path: path.clone(), file: None };
        work.file().unwrap();
        assert!(path.exists());
        drop(work);
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The points are validated a few at a time: the file is the same, and a point that is not
    /// valid is reported at its place in the section, in whichever chunk and thread it falls.
    #[test]
    fn the_points_are_validated_in_chunks() {
        let dir = dir_of("chunks");
        let good = std::fs::read(repo("ptau/p03_0002.ptau")).unwrap();
        let expected = std::fs::read(repo("ptau/p03_prepared.ptau")).unwrap();
        let ptau = ptau::read(&mut std::io::Cursor::new(&good)).unwrap();
        let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
        let cut = |bytes: &[u8], threads: usize, chunk_points: usize| {
            std::fs::write(&old, bytes).unwrap();
            prepare_cut(&old, &new, &mut CpuEngine { threads, capacity: 16 }, threads, chunk_points)
        };
        for (threads, chunk_points) in [(1, 1), (2, 2), (3, 3), (2, 4), (4, 7), (3, 8), (5, 16)] {
            cut(&good, threads, chunk_points).unwrap();
            assert!(std::fs::read(&new).unwrap() == expected, "{chunk_points} points at a time, {threads} threads");
            std::fs::remove_file(&new).unwrap();
            // tauG1 has 15 points of 96 bytes and tauG2 8 of 192: one is made the point at infinity
            for (section, name, size, index) in [(0, "tauG1", 96, 0u64), (0, "tauG1", 96, 9), (0, "tauG1", 96, 14), (1, "tauG2", 192, 5), (1, "tauG2", 192, 7)] {
                let mut bad = good.clone();
                let at = ptau.offsets[section] as usize + index as usize * size;
                bad[at..at + size].fill(0);
                match cut(&bad, threads, chunk_points) {
                    Err(Error::Point { section: found, index: place, .. }) => {
                        assert_eq!((found, place), (name, index), "{chunk_points} points at a time, {threads} threads")
                    }
                    other => panic!("{name} {index}: {:?}", other.map(|prepared| prepared.power)),
                }
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "only the old file is there");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
