//! A contribution from a `.ptau` file to a new `.ptau` file: what
//! `snarkjs powersoftau contribute` does, and with the same randomness the same file.
//!
//! One pass over the old file validates and multiplies the points, on the CPU or on a GPU, and
//! writes them. Three hashes run beside it. The hash of the response, over the new points in C, goes to the record with
//! its state. A second hash, over the old points in U, must come out as the challenge hash that
//! the old file gives for itself, the one the key pair was made for: if it does not, the points
//! of the file are not those its last contribution recorded, and nothing is kept. The third, the
//! next challenge hash, starts with the hash of the response, which is known only at the end:
//! it takes a second pass, over the new file.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use blake2::{Blake2b512, Digest};

use crate::blake2b::ResponseHash;
#[cfg(unix)]
use crate::contribute::is_same_file;
use crate::contribute::{partial_name, Error, Partial, PointProblem, CHUNK_POINTS};
#[cfg(feature = "gpu")]
use crate::contribute::{check_position, CHECK_STRIDE};
#[cfg(feature = "gpu")]
use crate::curve::{EncodingError, FR_BYTES};
use crate::curve::{Group, Scalar, G1, G2};
use crate::format::{self, First, GroupId, Section};
use crate::keypair::{KeyPair, HASH_BYTES};
use crate::log;
use crate::ptau::{self, Ptau, Record};
use crate::rng::Rng;
use crate::secure::{wipe_stack, WORKER_STACK_BYTES};

#[cfg(feature = "gpu")]
use crate::gpu::Device;
/// Without the `gpu` feature there is no device, and no value of this type.
#[cfg(not(feature = "gpu"))]
type Device = std::convert::Infallible;

/// What a finished contribution to a `.ptau` file reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtauOutcome {
    pub power: u32,
    /// How many contributions the new file has: this one is the last.
    pub contributions: u32,
    /// The hash this contribution answers: the next challenge hash of the one before.
    pub challenge_hash: [u8; HASH_BYTES],
    pub response_hash: [u8; HASH_BYTES],
    pub next_challenge_hash: [u8; HASH_BYTES],
    /// How many points the GPU validated and multiplied: all of them, or none without it.
    pub device_points: u64,
}

/// How the work is cut into pieces. None of it shows in the new file.
#[derive(Debug, Clone, Copy)]
struct Cut {
    threads: usize,
    /// Points read, multiplied and written at a time.
    chunk_points: usize,
}

/// The buffers of one chunk of a section.
struct Chunk {
    /// The points read, in LEM and in U.
    input: Vec<u8>,
    input_u: Vec<u8>,
    /// The products, in LEM and in C.
    output: Vec<u8>,
    output_c: Vec<u8>,
}

impl Chunk {
    fn new<G: Group>(points: usize) -> Self {
        let (lem, c) = (points * G::POINT, points * G::COORD);
        Chunk { input: vec![0u8; lem], input_u: vec![0u8; lem], output: vec![0u8; lem], output_c: vec![0u8; c] }
    }
}

/// Validates the points of `input` (LEM) and multiplies point i by `scalars[i]`. The points read
/// are also written in U and the products in C: the forms that the hashes take. On failure
/// returns the lowest index of a refused point.
fn multiply_points<G: Group>(
    input: &[u8],
    scalars: &[Scalar],
    input_u: &mut [u8],
    output: &mut [u8],
    output_c: &mut [u8],
) -> Result<(), (usize, PointProblem)> {
    for (i, scalar) in scalars.iter().enumerate() {
        let at = i * G::POINT..(i + 1) * G::POINT;
        let point = G::from_lem(&input[at.clone()]).map_err(|e| (i, PointProblem::Encoding(e)))?;
        G::to_u(&point, &mut input_u[at.clone()]);
        let point = G::validate(&point).map_err(|e| (i, PointProblem::Invalid(e)))?;
        // only now, with the point known to be in the group, does a secret touch it
        let product = G::mul(&point, scalar);
        G::to_lem(&product, &mut output[at]);
        G::to_c(&product, &mut output_c[i * G::COORD..(i + 1) * G::COORD]);
    }
    Ok(())
}

/// The same with the points shared among `threads` threads. The outer error is a thread that
/// could not be started.
fn multiply_points_parallel<G: Group>(chunk: &mut Chunk, scalars: &[Scalar], threads: usize) -> io::Result<Result<(), (usize, PointProblem)>> {
    let n = scalars.len();
    let per_thread = n.div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let parts = chunk.input[..n * G::POINT]
            .chunks(per_thread * G::POINT)
            .zip(scalars.chunks(per_thread))
            .zip(chunk.input_u[..n * G::POINT].chunks_mut(per_thread * G::POINT))
            .zip(chunk.output[..n * G::POINT].chunks_mut(per_thread * G::POINT))
            .zip(chunk.output_c[..n * G::COORD].chunks_mut(per_thread * G::COORD));
        let mut handles = Vec::new();
        for ((((input, scalars), input_u), output), output_c) in parts {
            let work = move || {
                let result = multiply_points::<G>(input, scalars, input_u, output, output_c);
                // the scalars were on this thread's stack, which nobody can erase once it ends
                wipe_stack();
                result
            };
            // on failure the scope waits for the threads already started
            handles.push(std::thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, work)?);
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a worker thread panicked")).collect();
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

/// Decodes the points of `input` (LEM) into `points` and writes them in U, on `threads` threads.
/// Returns the lowest index of a point that does not decode.
#[cfg(feature = "gpu")]
fn decode_points<G: Group>(input: &[u8], points: &mut [G::Affine], input_u: &mut [u8], threads: usize) -> io::Result<Option<(usize, EncodingError)>> {
    let per_thread = points.len().div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let parts = input.chunks(per_thread * G::POINT).zip(points.chunks_mut(per_thread)).zip(input_u.chunks_mut(per_thread * G::POINT));
        for ((input, points), input_u) in parts {
            let work = move || {
                for (i, ((encoded, point), in_u)) in input.chunks_exact(G::POINT).zip(points).zip(input_u.chunks_exact_mut(G::POINT)).enumerate() {
                    match G::from_lem(encoded) {
                        Ok(decoded) => *point = decoded,
                        Err(e) => return Some((i, e)),
                    }
                    G::to_u(point, in_u);
                }
                None
            };
            handles.push(std::thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, work)?);
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a worker thread panicked")).collect();
        io::Result::Ok(results)
    })?;
    // parts are in point order, so the first failed part holds the lowest failing index
    Ok(results.into_iter().enumerate().find_map(|(part, failed)| failed.map(|(i, e)| (part * per_thread + i, e))))
}

/// Writes `points` in LEM to `output` and in C to `output_c`, on `threads` threads.
#[cfg(feature = "gpu")]
fn encode_points<G: Group>(points: &[G::Affine], output: &mut [u8], output_c: &mut [u8], threads: usize) -> io::Result<()> {
    let per_thread = points.len().div_ceil(threads.max(1)).max(1);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let parts = points.chunks(per_thread).zip(output.chunks_mut(per_thread * G::POINT)).zip(output_c.chunks_mut(per_thread * G::COORD));
        for ((points, output), output_c) in parts {
            let work = move || {
                for ((point, lem), c) in points.iter().zip(output.chunks_exact_mut(G::POINT)).zip(output_c.chunks_exact_mut(G::COORD)) {
                    G::to_lem(point, lem);
                    G::to_c(point, c);
                }
            };
            handles.push(std::thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, work)?);
        }
        for handle in handles {
            handle.join().expect("a worker thread panicked");
        }
        Ok(())
    })
}

/// One chunk of a section as the thread that reads it hands it to the thread that owns the
/// device: the bytes read, the points decoded from them and the first one that does not decode.
#[cfg(feature = "gpu")]
struct Decoded<G: Group> {
    n: usize,
    input: Vec<u8>,
    points: Vec<G::Affine>,
    undecoded: Option<(usize, EncodingError)>,
}

/// Host memory for what the device returns for one chunk, and for the points of it that the CPU
/// computes again.
#[cfg(feature = "gpu")]
struct OnDevice<G: Group> {
    products: Vec<G::Affine>,
    check: Chunk,
    check_scalars: Vec<Scalar>,
}

#[cfg(feature = "gpu")]
impl<G: Group> OnDevice<G> {
    fn new(chunk: usize) -> Self {
        let checked = chunk.div_ceil(CHECK_STRIDE);
        let mut check_scalars = Vec::new();
        check_scalars.resize_with(checked, Scalar::zero);
        OnDevice { products: vec![G::infinity(); chunk], check: Chunk::new::<G>(checked), check_scalars }
    }

    /// What `multiply_points_parallel` does to points already decoded, with the validation and
    /// the multiplication done by the device. `undecoded` is the first point that did not
    /// decode. The caller then asks `disagreement` whether to believe the output.
    fn multiply(
        &mut self,
        device: &mut Device,
        points: &[G::Affine],
        undecoded: Option<(usize, EncodingError)>,
        scalars: &[Scalar],
        output: &mut Chunk,
        threads: usize,
    ) -> Result<Result<(), (usize, PointProblem)>, Error> {
        let n = scalars.len();
        // Only the points before the first one that does not decode go to the device, which
        // reports the lowest index it refuses: together, the lowest index of a bad point.
        let decoded = undecoded.map_or(n, |(i, _)| i);
        // the factors go straight to the device's own buffer, which `apply` erases
        for (scalar, bytes) in scalars[..decoded].iter().zip(device.scalars().as_chunks_mut::<FR_BYTES>().0) {
            scalar.write_le_bytes(bytes);
        }
        let refused = device.apply::<G>(&points[..decoded], &mut self.products[..decoded]).map_err(|e| Error::Device(e.to_string()))?;
        if let Some((i, problem)) = refused {
            return Ok(Err((i, PointProblem::Invalid(problem))));
        }
        if let Some((i, problem)) = undecoded {
            return Ok(Err((i, PointProblem::Encoding(problem))));
        }
        encode_points::<G>(&self.products[..n], &mut output.output[..n * G::POINT], &mut output.output_c[..n * G::COORD], threads)?;
        Ok(Ok(()))
    }

    /// Computes one point in `CHECK_STRIDE` again, starting with point `from`, on the CPU and
    /// from the bytes of the old file, and returns the index of one whose bytes in `output`
    /// (LEM) are different, if any.
    fn disagreement(&mut self, from: usize, input: &[u8], scalars: &[Scalar], output: &[u8], threads: usize) -> io::Result<Option<usize>> {
        let n = scalars.len();
        let picked: Vec<usize> = (from..n).step_by(CHECK_STRIDE).collect();
        for (j, &i) in picked.iter().enumerate() {
            self.check.input[j * G::POINT..][..G::POINT].copy_from_slice(&input[i * G::POINT..][..G::POINT]);
            self.check_scalars[j].set(&scalars[i]);
        }
        let again = multiply_points_parallel::<G>(&mut self.check, &self.check_scalars[..picked.len()], threads)?;
        if let Err((j, _)) = again {
            return Ok(Some(picked[j])); // the CPU refuses a point that the device accepted
        }
        let check = &self.check.output;
        let differs = |(j, &i): (usize, &usize)| (check[j * G::POINT..][..G::POINT] != output[i * G::POINT..][..G::POINT]).then_some(i);
        Ok(picked.iter().enumerate().find_map(differs))
    }
}

/// The files and the hashes of the pass over the old file, and the device if the arithmetic is
/// done there.
struct Pass<'a> {
    old: &'a mut File,
    new: &'a mut File,
    /// Over the hash of the response before this one and the old points in U.
    challenge: Blake2b512,
    response: ResponseHash,
    threads: usize,
    chunk_points: usize,
    device: Option<&'a mut Device>,
    device_points: u64,
    /// The points of the old file at the places a record keeps, in LEM, as they were read.
    old_first_points: Vec<u8>,
}

impl Pass<'_> {
    /// Processes one section, whose points start at `offset` of the old file: point i is
    /// multiplied by `first * tau^i`. Returns product `keep` in LEM, for the record.
    fn section<G: Group>(&mut self, section: &Section, offset: u64, first: &Scalar, tau: &Scalar, keep: u64) -> Result<Vec<u8>, Error> {
        #[cfg(feature = "gpu")]
        if self.device.is_some() {
            return self.section_on_device::<G>(section, offset, first, tau, keep);
        }
        #[cfg(not(feature = "gpu"))]
        if let Some(never) = self.device.as_deref() {
            match *never {}
        }
        let chunk_points = (self.chunk_points as u64).min(section.points) as usize;
        let mut chunk = Chunk::new::<G>(chunk_points);
        // The factors are secret. They are written in place, into storage made once: see `Scalar`.
        let mut scalars: Vec<Scalar> = Vec::new();
        scalars.resize_with(chunk_points, Scalar::zero);
        let mut factor = Scalar::zero(); // first * tau^i for the next point to process
        factor.set(first);

        let mut kept = Vec::new();
        self.old.seek(SeekFrom::Start(offset))?;
        let mut done = 0u64;
        while done < section.points {
            log::debug(format_args!("processing: {}: {done}/{}", section.name, section.points));
            let n = (section.points - done).min(chunk_points as u64) as usize;
            self.old.read_exact(&mut chunk.input[..n * G::POINT])?;
            for scalar in &mut scalars[..n] {
                scalar.set(&factor);
                factor.mul_assign(tau);
            }
            multiply_points_parallel::<G>(&mut chunk, &scalars[..n], self.threads)?
                .map_err(|(i, problem)| Error::Point { section: section.name, index: done + i as u64, problem })?;
            self.challenge.update(&chunk.input_u[..n * G::POINT]);
            self.response.points(&chunk.output_c[..n * G::COORD]);
            self.new.write_all(&chunk.output[..n * G::POINT])?;
            if (done..done + n as u64).contains(&keep) {
                let at = (keep - done) as usize * G::POINT;
                kept.extend_from_slice(&chunk.output[at..at + G::POINT]);
                self.old_first_points.extend_from_slice(&chunk.input[at..at + G::POINT]);
            }
            done += n as u64;
        }
        self.response.end_section();
        assert_eq!(kept.len(), G::POINT, "every section has the point that the record keeps");
        Ok(kept)
    }

    /// The same with the validation and the multiplication done by the device. The host steps
    /// run beside it: one thread reads, decodes and hashes the chunk that comes next, another
    /// writes and hashes the one before. Chunks stay in order, so the first failure met is the
    /// one with the lowest index. The factors stay on this thread, which owns the device.
    #[cfg(feature = "gpu")]
    fn section_on_device<G: Group>(&mut self, section: &Section, offset: u64, first: &Scalar, tau: &Scalar, keep: u64) -> Result<Vec<u8>, Error> {
        use std::sync::mpsc::{channel, sync_channel};
        use std::thread::Builder;

        let Pass { old, new, challenge, response, threads, chunk_points, device, device_points, old_first_points } = self;
        let device = device.as_deref_mut().expect("called when there is a device");
        let chunk = (*chunk_points as u64).min(section.points) as usize;
        let (points_left, threads) = (section.points, *threads);
        // The factors are secret. They are written in place, into storage made once: see `Scalar`.
        let mut scalars: Vec<Scalar> = Vec::new();
        scalars.resize_with(chunk, Scalar::zero);
        let mut host = OnDevice::<G>::new(chunk);
        old.seek(SeekFrom::Start(offset))?;

        // A chunk is handed over when the next thread is free for it, and its memory comes back
        // to be used again: there are two chunks of each kind. Of a `Chunk`, the reading thread
        // fills `input_u` for itself and the device thread fills the two outputs.
        let (decoded_tx, decoded_rx) = sync_channel::<io::Result<Decoded<G>>>(0);
        let (reusable_tx, reusable_rx) = channel::<Decoded<G>>();
        let (output_tx, output_rx) = sync_channel::<(Chunk, usize)>(0);
        let (written_tx, written_rx) = channel::<Chunk>();
        for _ in 0..2 {
            let empty = Decoded { n: 0, input: vec![0u8; chunk * G::POINT], points: vec![G::infinity(); chunk], undecoded: None };
            reusable_tx.send(empty).expect("the receiver is in this function");
            let output = Chunk { input: Vec::new(), input_u: Vec::new(), output: vec![0u8; chunk * G::POINT], output_c: vec![0u8; chunk * G::COORD] };
            written_tx.send(output).expect("the receiver is in this function");
        }

        // Each closure owns its ends of the channels: when one returns, the others see it.
        let read = move || {
            let mut input_u = vec![0u8; chunk * G::POINT];
            let mut left = points_left;
            while left > 0 {
                let Ok(mut next) = reusable_rx.recv() else { return };
                let n = left.min(chunk as u64) as usize;
                let input = &mut next.input[..n * G::POINT];
                let input_u = &mut input_u[..n * G::POINT];
                let decoded = old.read_exact(input).and_then(|()| decode_points::<G>(input, &mut next.points[..n], input_u, threads));
                if matches!(decoded, Ok(None)) {
                    challenge.update(&*input_u);
                }
                let message = decoded.map(|undecoded| {
                    (next.n, next.undecoded) = (n, undecoded);
                    next
                });
                // nothing is read after a failure
                let last = !matches!(&message, Ok(decoded) if decoded.undecoded.is_none());
                if decoded_tx.send(message).is_err() || last {
                    return;
                }
                left -= n as u64;
            }
        };
        let write = move || -> io::Result<()> {
            for (output, n) in output_rx {
                new.write_all(&output.output[..n * G::POINT])?;
                response.points(&output.output_c[..n * G::COORD]);
                let _ = written_tx.send(output); // not wanted back after the last chunk
            }
            response.end_section();
            Ok(())
        };
        let on_device = move || -> Result<(Vec<u8>, u64), Error> {
            // made here and not captured: a secret that is moved leaves a copy behind
            let mut factor = Scalar::zero(); // first * tau^i for the next point to process
            factor.set(first);
            let mut kept = Vec::new();
            let mut done = 0u64;
            for decoded in decoded_rx {
                log::debug(format_args!("processing: {}: {done}/{points_left}", section.name));
                let decoded = decoded?;
                let n = decoded.n;
                let input = &decoded.input[..n * G::POINT];
                // without the writer there is no memory to write to: its error is the one reported
                let Ok(mut output) = written_rx.recv() else { break };
                for scalar in &mut scalars[..n] {
                    scalar.set(&factor);
                    factor.mul_assign(tau);
                }
                let result = host.multiply(device, &decoded.points[..n], decoded.undecoded, &scalars[..n], &mut output, threads)?;
                *device_points += n as u64;
                let disagreed = match result {
                    Ok(()) => host.disagreement(check_position(n)?, input, &scalars[..n], &output.output[..n * G::POINT], threads)?,
                    // a refusal is believed if the CPU refuses the point too, for the same reason
                    Err((i, PointProblem::Invalid(problem))) => (G::validate(&decoded.points[i]).err() != Some(problem)).then_some(i),
                    Err((_, PointProblem::Encoding(_))) => None, // found by the host
                };
                if let Some(i) = disagreed {
                    return Err(Error::DeviceDisagrees { section: section.name, index: done + i as u64 });
                }
                result.map_err(|(i, problem)| Error::Point { section: section.name, index: done + i as u64, problem })?;
                if (done..done + n as u64).contains(&keep) {
                    let at = (keep - done) as usize * G::POINT;
                    kept.extend_from_slice(&output.output[at..at + G::POINT]);
                    old_first_points.extend_from_slice(&input[at..at + G::POINT]);
                }
                if output_tx.send((output, n)).is_err() {
                    break;
                }
                let _ = reusable_tx.send(decoded); // not wanted back after the last chunk
                done += n as u64;
            }
            Ok((kept, done))
        };
        let (kept, done) = std::thread::scope(|scope| -> Result<(Vec<u8>, u64), Error> {
            // on failure the scope waits for the thread already started, which stops when the
            // closures not yet run are dropped
            let reader = Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, read)?;
            let writer = Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, write)?;
            let result = on_device();
            reader.join().expect("the reading thread panicked");
            let written = writer.join().expect("the writing thread panicked");
            let processed = result?;
            written?;
            Ok(processed)
        })?;
        if done != section.points {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the section was not processed to its end").into());
        }
        assert_eq!(kept.len(), G::POINT, "every section has the point that the record keeps");
        Ok(kept)
    }
}

/// Writes in U the points of `lem`, on `threads` threads. An error if one does not decode.
fn recode_points<G: Group>(lem: &[u8], u: &mut [u8], threads: usize) -> io::Result<()> {
    let per_thread = (lem.len() / G::POINT).div_ceil(threads.max(1)).max(1) * G::POINT;
    let readable = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (lem, u) in lem.chunks(per_thread).zip(u.chunks_mut(per_thread)) {
            let work = move || lem.chunks_exact(G::POINT).zip(u.chunks_exact_mut(G::POINT)).all(|(lem, u)| G::from_lem(lem).map(|point| G::to_u(&point, u)).is_ok());
            handles.push(std::thread::Builder::new().spawn_scoped(scope, work)?);
        }
        let readable: Vec<bool> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        io::Result::Ok(readable.into_iter().all(|readable| readable))
    })?;
    if !readable {
        // these are the bytes that were just written
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the new file does not read back as it was written"));
    }
    Ok(())
}

/// Adds to `hasher` the points of a section of the new file, in U. They are read back from the
/// file, where they start at `at`, by a thread that works beside the hash.
pub(crate) fn hash_section<G: Group>(file: &mut File, name: &str, at: u64, points: u64, hasher: &mut Blake2b512, threads: usize, chunk_points: usize) -> io::Result<()> {
    use std::sync::mpsc::{channel, sync_channel};

    let chunk = (chunk_points as u64).min(points) as usize;
    file.seek(SeekFrom::Start(at))?;
    // two buffers go round: one is hashed while the other is filled
    let (filled_tx, filled_rx) = sync_channel::<io::Result<(Vec<u8>, usize)>>(0);
    let (empty_tx, empty_rx) = channel::<Vec<u8>>();
    for _ in 0..2 {
        empty_tx.send(vec![0u8; chunk * G::POINT]).expect("the receiver is in this function");
    }
    let read = move || {
        let mut lem = vec![0u8; chunk * G::POINT];
        let mut left = points;
        while left > 0 {
            let Ok(mut u) = empty_rx.recv() else { return };
            let n = left.min(chunk as u64) as usize;
            let lem = &mut lem[..n * G::POINT];
            let filled = file.read_exact(lem).and_then(|()| recode_points::<G>(lem, &mut u[..n * G::POINT], threads));
            let failed = filled.is_err();
            if filled_tx.send(filled.map(|()| (u, n))).is_err() || failed {
                return;
            }
            left -= n as u64;
        }
    };
    std::thread::scope(|scope| {
        let reader = std::thread::Builder::new().spawn_scoped(scope, read)?;
        let mut done = 0u64;
        let mut result = Ok(());
        for filled in filled_rx {
            match filled {
                Ok((u, n)) => {
                    if done > 0 {
                        log::debug(format_args!("Hashing {name}: {done}"));
                    }
                    hasher.update(&u[..n * G::POINT]);
                    done += n as u64;
                    let _ = empty_tx.send(u); // not wanted back after the last chunk
                }
                Err(e) => result = Err(e),
            }
        }
        reader.join().expect("the reading thread panicked");
        result?;
        if done != points {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the section was not read to its end"));
        }
        Ok(())
    })
}

/// The old file, open, and what was read of it before its points.
pub(crate) struct Old {
    pub(crate) file: File,
    pub(crate) ptau: Ptau,
    /// The hash of the response that its last contribution was.
    pub(crate) last_response_hash: [u8; HASH_BYTES],
}

/// Reads the points of `old` and writes the whole new file to `new`. The generator is wiped as
/// soon as the keys exist. Never inlined: what it leaves must be in frames below the caller's,
/// where `wipe_stack` reaches.
#[inline(never)]
fn contribute_to(
    old: &mut Old,
    new: &mut File,
    name: Option<&str>,
    rng: &mut Rng,
    cut: Cut,
    device: Option<&mut Device>,
) -> Result<PtauOutcome, Error> {
    let Cut { threads, chunk_points } = cut;
    let Old { file: old, ptau, last_response_hash } = old;
    let power = ptau.power;
    let challenge_hash = ptau.last_challenge.unwrap_or_else(|| ptau::first_challenge_hash(power));
    let mut challenge = Blake2b512::new();
    challenge.update(*last_response_hash);

    let keys = KeyPair::create(rng, &challenge_hash);
    wipe_stack();

    ptau::write_start(new, power)?;
    let sections = format::sections(power);
    let response = ResponseHash::new(&challenge_hash);
    let mut pass = Pass { old, new, challenge, response, threads, chunk_points, device, device_points: 0, old_first_points: Vec::new() };
    let one = Scalar::from_u64(1);
    // the record keeps point 1 of the powers of tau and point 0 of the other sections
    let mut first_points = Vec::new();
    let mut starts = [0u64; 5];
    for (i, section) in sections.iter().enumerate() {
        let (first, keep) = match section.first {
            First::One => (&one, 1),
            First::Alpha => (&*keys.alpha.secret, 0),
            First::Beta => (&*keys.beta.secret, 0),
        };
        ptau::write_points_head(pass.new, power, i)?;
        starts[i] = pass.new.stream_position()?;
        first_points.extend(match section.group {
            GroupId::G1 => pass.section::<G1>(section, ptau.offsets[i], first, &keys.tau.secret, keep)?,
            GroupId::G2 => pass.section::<G2>(section, ptau.offsets[i], first, &keys.tau.secret, keep)?,
        });
    }
    let public_key = keys.public_key();
    drop(keys); // the secrets are wiped here: nothing below needs them

    let Pass { new, challenge, response, device_points, old_first_points, .. } = pass;
    if challenge.finalize()[..] != challenge_hash[..] {
        return Err(Error::ChallengeMismatch);
    }
    // The hash does not cover the points that the last record keeps of its own file, and
    // whoever verifies the new file takes them as the contribution before this one.
    if ptau.last_first_points().is_some_and(|recorded| recorded != old_first_points) {
        return Err(Error::ChallengeMismatch);
    }
    let (partial_hash, response_hash) = response.finish(&public_key);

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
    Ok(PtauOutcome {
        power,
        contributions: ptau.contributions + 1,
        challenge_hash,
        response_hash,
        next_challenge_hash,
        device_points,
    })
}

/// What `check_files` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    /// The old file has the sections of `prepare phase2`, which the new file will not have.
    pub prepared: bool,
    /// Bytes of the records of the old file, which a contribution holds in memory.
    pub records_bytes: usize,
}

/// Opens the old file and reads all of it but the points. An error names the file.
/// Refuses a new name that is not the name of a file: the rename at the end would be the first
/// to fail.
fn check_new_name(new: &Path) -> Result<(), Error> {
    let partial = partial_name(new);
    // "a/" and "a/." name `a` for the rename, but their temporary name is inside `a`
    let is_file_name = new.file_name().is_some_and(|name| {
        let mut expected = name.to_owned();
        expected.push(".partial");
        partial.file_name() == Some(expected.as_os_str()) && partial.parent() == new.parent()
    });
    if !is_file_name {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not the name of a file", new.display())).into());
    }
    Ok(())
}

/// Whether this user may create a file in `directory`.
#[cfg(unix)]
fn can_create_in(directory: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(directory.as_os_str().as_bytes())?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call, and `access` only reads it.
    Ok(unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) } == 0)
}

pub(crate) fn open_old(old: &Path, new: &Path, name: Option<&str>) -> Result<Old, Error> {
    if name.is_some_and(|name| !ptau::is_name(name)) {
        return Err(Error::Name);
    }
    check_new_name(new)?;
    let mut file = File::open(old).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", old.display())))?;
    #[cfg(unix)]
    if is_same_file(&file, new).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", new.display())))? {
        return Err(Error::SameFile);
    }
    let ptau = ptau::read(&mut file)?;
    let last_response_hash = ptau.last_response_hash()?;
    Ok(Old { file, ptau, last_response_hash })
}

/// Everything that a contribution from `old` to `new` refuses and that does not need the
/// secrets: the checks of `contribute_ptau` before the first point is read. A program calls it
/// before it asks the contributor for anything. Nothing is created.
pub fn check_files(old: &Path, new: &Path, name: Option<&str>) -> Result<Checked, Error> {
    let Old { ptau, .. } = open_old(old, new, name)?;
    let partial = partial_name(new);
    if std::fs::symlink_metadata(&partial).is_ok() {
        return Err(Error::PartialExists(partial));
    }
    // a directory cannot be replaced by the new file: the rename at the end would fail
    if std::fs::metadata(new).is_ok_and(|found| found.is_dir()) {
        return Err(io::Error::new(io::ErrorKind::IsADirectory, format!("{}: is a directory", new.display())).into());
    }
    let directory = match new.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => directory,
        _ => Path::new("."),
    };
    if !std::fs::metadata(directory).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", directory.display())))?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("{}: not a directory", directory.display())).into());
    }
    #[cfg(unix)]
    if !can_create_in(directory)? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: no permission to create a file there", directory.display())).into());
    }
    Ok(Checked { prepared: ptau.prepared, records_bytes: ptau.records.len() })
}

/// Creates the file that `new` is written to until it is complete, `<new>.partial`. It is removed
/// when the returned guard is dropped, until `finish_partial` renames it.
pub(crate) fn create_partial(new: &Path) -> Result<(Partial, File), Error> {
    // `create_new` refuses a name that exists, so the file written to is never the old file,
    // nor a file reached through a link someone left under that name.
    let mut partial = Partial { path: partial_name(new), keep: true };
    let output = match File::options().read(true).write(true).create_new(true).open(&partial.path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Error::PartialExists(partial.path.clone())),
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", partial.path.display())).into()),
    };
    partial.keep = false; // from here on the file is ours to remove
    Ok((partial, output))
}

/// Gives the complete file its name. If that fails the file is kept under its temporary name.
pub(crate) fn finish_partial(partial: &mut Partial, new: &Path) -> Result<(), Error> {
    partial.keep = true; // complete: it is renamed, or kept under its temporary name
    if let Err(error) = std::fs::rename(&partial.path, new) {
        return Err(Error::Rename { partial: partial.path.clone(), error });
    }
    // make the new name durable; the data already is, and a failure here loses nothing
    #[cfg(unix)]
    if let Some(directory) = new.parent() {
        let directory = if directory.as_os_str().is_empty() { Path::new(".") } else { directory };
        let _ = File::open(directory).and_then(|d| d.sync_all());
    }
    Ok(())
}

fn contribute_cut(old: &Path, new: &Path, name: Option<&str>, rng: &mut Rng, cut: Cut, device: Option<&mut Device>) -> Result<PtauOutcome, Error> {
    let mut old = open_old(old, new, name)?;
    let (mut partial, mut output) = create_partial(new)?;

    let outcome = contribute_to(&mut old, &mut output, name, rng, cut, device);
    drop(output);
    wipe_stack();
    let outcome = outcome?;

    finish_partial(&mut partial, new)?;
    Ok(outcome)
}

/// Contributes to the `.ptau` file at `old` with secrets drawn from `rng`, and writes the new
/// `.ptau` file to `new`, replacing a file of that name. `name` goes to the record of the
/// contribution: see `ptau::is_name`.
///
/// The new file is written under the name `<new>.partial` and renamed when complete. If the
/// contribution fails, that file is removed and `new` is untouched; the one exception is a
/// failed rename (`Error::Rename`), which keeps the complete file. A process that is killed
/// removes nothing. The generator is wiped once the keys are drawn.
pub fn contribute_ptau(old: &Path, new: &Path, name: Option<&str>, rng: &mut Rng, threads: usize) -> Result<PtauOutcome, Error> {
    contribute_cut(old, new, name, rng, Cut { threads, chunk_points: CHUNK_POINTS }, None)
}

/// The same as `contribute_ptau`, with the points validated and multiplied by `device`
/// (`contribute::open_gpu`), in chunks of its capacity. The CPU computes one point in 1024
/// again, and every point the device refuses; a disagreement is an error. The new file is the
/// same file, byte for byte.
#[cfg(feature = "gpu")]
pub fn contribute_ptau_on_gpu(old: &Path, new: &Path, name: Option<&str>, rng: &mut Rng, threads: usize, device: &mut Device) -> Result<PtauOutcome, Error> {
    let cut = Cut { threads, chunk_points: device.capacity() };
    contribute_cut(old, new, name, rng, cut, Some(device))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ptau").join(name)
    }

    /// The generator of tools/gen_ptau_fixtures.sh: fixed bytes and the text of the contribution.
    fn fixed_rng(text: &str) -> Box<Rng> {
        let os_random: [u8; 64] = std::array::from_fn(|i| i as u8);
        Rng::from_entropy(&os_random, text)
    }

    #[test]
    fn the_file_does_not_depend_on_how_the_work_is_cut() {
        let dir = std::env::temp_dir().join(format!("ptau-native-cut-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let expected = std::fs::read(fixture("p03_0002.ptau")).unwrap();
        for (threads, chunk_points) in [(1, 1), (0, 3), (3, 2), (2, 5), (4, 7), (1, 15), (8, 16), (2, 1 << 16)] {
            let new = dir.join(format!("{threads}-{chunk_points}.ptau"));
            let mut rng = fixed_rng("second contributor");
            contribute_cut(&fixture("p03_0001.ptau"), &new, Some("two"), &mut rng, Cut { threads, chunk_points }, None).unwrap();
            assert!(std::fs::read(&new).unwrap() == expected, "{threads} threads, chunks of {chunk_points}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A bad point is reported by its index in the section, wherever the chunks are cut, and
    /// nothing is left.
    #[test]
    fn a_bad_point_is_located_across_chunks() {
        let dir = std::env::temp_dir().join(format!("ptau-native-located-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = std::fs::read(fixture("p03_0002.ptau")).unwrap();
        let ptau = ptau::read(&mut io::Cursor::new(&bytes)).unwrap();
        let at = ptau.offsets[0] as usize + 11 * G1::POINT;
        bytes[at..at + G1::POINT].fill(0);
        let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
        std::fs::write(&old, &bytes).unwrap();
        for (threads, chunk_points) in [(1, 1), (3, 2), (2, 4), (4, 7), (1, 11), (8, 12), (2, 1 << 16)] {
            let mut rng = fixed_rng("x");
            match contribute_cut(&old, &new, None, &mut rng, Cut { threads, chunk_points }, None) {
                Err(Error::Point { section: "tauG1", index: 11, .. }) => {}
                other => panic!("{threads} threads, chunks of {chunk_points}: {other:?}"),
            }
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The same with the arithmetic on the device: neither the chunks nor the threads show in
    /// the new file.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_cut_does_not_show_in_the_file_of_the_device() {
        let dir = std::env::temp_dir().join(format!("ptau-native-device-cut-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let expected = std::fs::read(fixture("p03_0002.ptau")).unwrap();
        let mut device = Device::open(16).unwrap();
        for (threads, chunk_points) in [(1, 1), (3, 2), (2, 5), (4, 7), (1, 15), (8, 16)] {
            let new = dir.join(format!("{threads}-{chunk_points}.ptau"));
            let mut rng = fixed_rng("second contributor");
            let outcome = contribute_cut(&fixture("p03_0001.ptau"), &new, Some("two"), &mut rng, Cut { threads, chunk_points }, Some(&mut device)).unwrap();
            assert!(std::fs::read(&new).unwrap() == expected, "{threads} threads, chunks of {chunk_points}");
            assert_eq!(outcome.device_points, 40);
        }
        device.close().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// On the device, a bad point beyond the first chunk is reported with its index in the
    /// section, whatever is wrong with it, and products that are not those of the CPU stop the
    /// contribution. Nothing is left.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_device_is_not_believed_alone() {
        use crate::gpu::Fault;
        let dir = std::env::temp_dir().join(format!("ptau-native-device-faults-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = std::fs::read(fixture("p03_0002.ptau")).unwrap();
        let ptau = ptau::read(&mut io::Cursor::new(&good)).unwrap();
        let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
        let cut = Cut { threads: 2, chunk_points: 4 };
        let mut device = Device::open(4).unwrap();

        let mut bad = good.clone();
        let at = ptau.offsets[0] as usize + 11 * G1::POINT;
        bad[at..at + G1::POINT].fill(0);
        std::fs::write(&old, &bad).unwrap();
        match contribute_cut(&old, &new, None, &mut fixed_rng("x"), cut, Some(&mut device)) {
            Err(Error::Point { section: "tauG1", index: 11, .. }) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        std::fs::write(&old, &good).unwrap();
        // the third chunk, which starts at point 8, comes back with no right product
        device.fault = Some((2, Fault::WrongProductsBut(usize::MAX)));
        match contribute_cut(&old, &new, None, &mut fixed_rng("x"), cut, Some(&mut device)) {
            Err(Error::DeviceDisagrees { section: "tauG1", index }) => assert!((8..12).contains(&index), "{index}"),
            other => panic!("{other:?}"),
        }
        // a valid point that the device refuses, and one it says nothing about
        for fault in [Fault::Refused(1), Fault::NotRun(2)] {
            device.fault = Some((1, fault));
            match contribute_cut(&old, &new, None, &mut fixed_rng("x"), cut, Some(&mut device)) {
                Err(Error::DeviceDisagrees { section: "tauG1", .. }) | Err(Error::Device(_)) => {}
                other => panic!("{fault:?}: {other:?}"),
            }
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{fault:?}");
        }
        device.fault = None;
        contribute_cut(&old, &new, None, &mut fixed_rng("x"), cut, Some(&mut device)).unwrap();
        device.close().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(feature = "gpu")]
    mod on_the_device {
        use super::*;
        use crate::curve::{EncodingError, PointError};
        use crate::gpu::Fault;
        use std::sync::mpsc;
        use std::time::Duration;

        fn dir_of(name: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!("ptau-native-on-device-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        /// Runs `work` under a watchdog that aborts the process if it does not end in `seconds`:
        /// a deadlock of the three threads of a section must fail the run, not hang it.
        fn within<T>(seconds: u64, what: &str, work: impl FnOnce() -> T) -> T {
            let (tx, rx) = mpsc::channel::<()>();
            let what = what.to_owned();
            let watchdog = std::thread::spawn(move || {
                if rx.recv_timeout(Duration::from_secs(seconds)) == Err(mpsc::RecvTimeoutError::Timeout) {
                    eprintln!("{what}: no answer in {seconds} s: DEADLOCK");
                    std::process::abort();
                }
            });
            let out = work();
            drop(tx);
            watchdog.join().unwrap();
            out
        }

        /// The file of snarkjs at powers where a section takes several updates of the response
        /// hash, with device chunks that do not line up with those updates, and with the last
        /// chunk of every section shorter than the others. Also a file that ends in an imported
        /// response and a new ceremony.
        #[test]
        fn chunks_that_do_not_line_up_with_the_updates_give_the_file_of_snarkjs() {
            let Ok(files) = std::env::var("PTAU_FILES_DIR") else {
                eprintln!("PTAU_FILES_DIR is not set: nothing compared");
                return;
            };
            let files = Path::new(&files);
            let dir = dir_of("chunks");
            let mut runs = 0;
            for (power, pairs) in [("p13", 3), ("p14", 1)] {
                let made = [("0001", "0002", "second contributor", None), ("0000", "0001", "first contributor", Some("one")), ("imported", "imported_0002", "second contributor", None)];
                for (from, to, text, name) in made.into_iter().take(pairs) {
                    let expected = std::fs::read(files.join(format!("{power}_{to}.ptau"))).unwrap();
                    for (threads, chunk_points) in [(8, 1000), (3, 5461), (8, 10922), (8, 10923), (5, 16384), (8, 21844)] {
                        let mut device = Device::open(chunk_points).unwrap();
                        let new = dir.join(format!("{power}-{to}-{threads}-{chunk_points}.ptau"));
                        let mut rng = fixed_rng(text);
                        let cut = Cut { threads, chunk_points };
                        let outcome = contribute_cut(&files.join(format!("{power}_{from}.ptau")), &new, name, &mut rng, cut, Some(&mut device)).unwrap();
                        assert!(std::fs::read(&new).unwrap() == expected, "{power} {to}: {threads} threads, chunks of {chunk_points}");
                        assert_eq!(outcome.device_points, 5 << outcome.power);
                        std::fs::remove_file(&new).unwrap();
                        device.close().unwrap();
                        runs += 1;
                    }
                }
            }
            eprintln!("{runs} device runs equal to the files of snarkjs");
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// Everything that a pass leaves.
        #[derive(PartialEq)]
        struct Passed {
            written: Vec<u8>,
            kept: Vec<u8>,
            old_first_points: Vec<u8>,
            challenge_hash: Vec<u8>,
            response_state_and_hash: Vec<u8>,
        }

        /// The five sections of p03_0002 through `Pass`, on the CPU or on the device, and the
        /// number of points that went to the device.
        fn whole_pass(device: Option<&mut Device>, threads: usize, chunk_points: usize, dir: &Path) -> (Passed, u64) {
            let old_bytes = std::fs::read(fixture("p03_0002.ptau")).unwrap();
            let ptau = ptau::read(&mut io::Cursor::new(&old_bytes)).unwrap();
            let mut old = File::open(fixture("p03_0002.ptau")).unwrap();
            let path = dir.join(format!("pass-{threads}-{chunk_points}-{}", device.is_some()));
            let mut new = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
            let (one, mut tau, mut alpha, mut beta) = (Scalar::from_u64(1), Scalar::zero(), Scalar::zero(), Scalar::zero());
            let mut rng = Rng::from_seed_words(&[13; 8]);
            rng.scalar_into(&mut tau);
            rng.scalar_into(&mut alpha);
            rng.scalar_into(&mut beta);
            let mut pass = Pass { old: &mut old, new: &mut new, challenge: Blake2b512::new(), response: ResponseHash::new(&[3; 64]), threads, chunk_points, device, device_points: 0, old_first_points: Vec::new() };
            let mut kept = Vec::new();
            for (i, section) in format::sections(3).iter().enumerate() {
                let (first, keep) = match section.first {
                    First::One => (&one, 1),
                    First::Alpha => (&alpha, 0),
                    First::Beta => (&beta, 0),
                };
                kept.extend(match section.group {
                    GroupId::G1 => pass.section::<G1>(section, ptau.offsets[i], first, &tau, keep).unwrap(),
                    GroupId::G2 => pass.section::<G2>(section, ptau.offsets[i], first, &tau, keep).unwrap(),
                });
            }
            let Pass { challenge, response, device_points, old_first_points, .. } = pass;
            let (state, hash) = response.finish(&[9u8; 1152]);
            drop(new);
            let written = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let passed = Passed { written, kept, old_first_points, challenge_hash: challenge.finalize().to_vec(), response_state_and_hash: [&state[..], &hash[..]].concat() };
            (passed, device_points)
        }

        /// Every observable of a pass is the same on the device as on the CPU, for every chunk
        /// size from 1 to 16 (sections of 15, 8, 8, 8 and 1 points): file, kept points, first
        /// points of the old file, challenge hash, state of the response hash.
        #[test]
        fn a_pass_on_the_device_is_the_pass_on_the_cpu() {
            let dir = dir_of("pass");
            let mut device = Device::open(16).unwrap();
            let (reference, _) = whole_pass(None, 1, 1 << 16, &dir);
            assert_eq!(reference.written.len(), 31 * 96 + 9 * 192);
            assert_eq!((reference.kept.len(), reference.old_first_points.len()), (672, 672));
            // the first points are the bytes of the old file at the kept indices
            let old_bytes = std::fs::read(fixture("p03_0002.ptau")).unwrap();
            let ptau = ptau::read(&mut io::Cursor::new(&old_bytes)).unwrap();
            assert_eq!(reference.old_first_points, ptau.last_first_points().unwrap());
            for chunk_points in 1..=16 {
                for threads in [1, 3, 32] {
                    let (on_cpu, _) = whole_pass(None, threads, chunk_points, &dir);
                    assert!(on_cpu == reference, "CPU: {threads} threads, chunks of {chunk_points}");
                    let (on_device, device_points) = whole_pass(Some(&mut device), threads, chunk_points, &dir);
                    assert_eq!(device_points, 40);
                    assert!(on_device == reference, "device: {threads} threads, chunks of {chunk_points}");
                }
            }
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// Every kind of bad point at every index of every section, for chunks of 1, 3, 4 and
        /// 8 points: the error is the one of the CPU (section, index, reason), a second bad point
        /// further on changes nothing, and nothing is left.
        #[test]
        fn a_bad_point_is_located_at_any_position_of_any_chunk() {
            let dir = dir_of("points");
            let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/snarkjs.json")).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let good = std::fs::read(fixture("p03_0002.ptau")).unwrap();
            let ptau = ptau::read(&mut io::Cursor::new(&good)).unwrap();
            let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
            let mut device = Device::open(8).unwrap();
            fn in_lem<G: Group>(u: &[u8]) -> Vec<u8> {
                let mut lem = vec![0u8; G::POINT];
                G::to_lem(&G::from_u(u).unwrap(), &mut lem);
                lem
            }
            let mut runs = 0;
            for (s, section) in format::sections(3).iter().enumerate() {
                let size = section.uncompressed_point();
                let offset = ptau.offsets[s] as usize;
                let key = if section.group == GroupId::G1 { "g1_outside" } else { "g2_outside" };
                let outside = hex::decode(v[key]["on_curve_outside_subgroup"][0].as_str().unwrap()).unwrap();
                let off_curve = hex::decode(v[key]["off_curve_scaled_generator"].as_str().unwrap()).unwrap();
                let lem = |u: &[u8]| match section.group {
                    GroupId::G1 => in_lem::<G1>(u),
                    GroupId::G2 => in_lem::<G2>(u),
                };
                let mut not_canonical = good[offset..offset + size].to_vec();
                not_canonical[..48].fill(0xff);
                let cases = [
                    (vec![0u8; size], PointProblem::Invalid(PointError::Infinity)),
                    (lem(&off_curve), PointProblem::Invalid(PointError::NotOnCurve)),
                    (lem(&outside), PointProblem::Invalid(PointError::NotInSubgroup)),
                    (not_canonical, PointProblem::Encoding(EncodingError::NotCanonical)),
                ];
                for index in 0..section.points as usize {
                    for (k, (bytes, problem)) in cases.iter().enumerate() {
                        let mut bad = good.clone();
                        bad[offset + index * size..][..size].copy_from_slice(bytes);
                        // a later point of the section that is bad in another way
                        let later = section.points as usize - 1;
                        if later > index {
                            bad[offset + later * size..][..size].copy_from_slice(&cases[(k + 1) % 4].0);
                        }
                        std::fs::write(&old, &bad).unwrap();
                        for (threads, chunk_points) in [(2, 1), (3, 3), (1, 4), (32, 8)] {
                            let cut = Cut { threads, chunk_points };
                            let what = format!("{} point {index} {problem:?}, chunks of {chunk_points}", section.name);
                            match contribute_cut(&old, &new, None, &mut fixed_rng("x"), cut, Some(&mut device)) {
                                Err(Error::Point { section: name, index: found, problem: why }) => {
                                    assert_eq!((name, found, why), (section.name, index as u64, *problem), "{what}");
                                }
                                other => panic!("{what}: {other:?}"),
                            }
                            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{what}: something was left");
                            runs += 1;
                        }
                    }
                }
            }
            eprintln!("{runs} refusals located");
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// tauG1 of p03_0002 (15 points) through `Pass::section` with a device, on a thread
        /// with a watchdog. `old_bytes` is how much of the section the old file has; the new file
        /// is `new`.
        fn tau_g1_section(device: &mut Device, chunk_points: usize, old_points_bytes: usize, new: File) -> (Result<Vec<u8>, String>, u64, Vec<u8>) {
            let what = format!("chunks of {chunk_points}, {old_points_bytes} bytes of points");
            within(60, &what, move || {
                let mut new = new;
                let old_bytes = std::fs::read(fixture("p03_0002.ptau")).unwrap();
                let ptau = ptau::read(&mut io::Cursor::new(&old_bytes)).unwrap();
                // a name of its own for every call: two tests use this at the same time
                static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let short = std::env::temp_dir().join(format!("ptau-native-on-device-short-{}-{call}", std::process::id()));
                std::fs::write(&short, &old_bytes[..ptau.offsets[0] as usize + old_points_bytes]).unwrap();
                let mut old = File::open(&short).unwrap();
                let section = format::sections(3)[0];
                let (one, mut tau) = (Scalar::from_u64(1), Scalar::zero());
                Rng::from_seed_words(&[5; 8]).scalar_into(&mut tau);
                let mut pass = Pass { old: &mut old, new: &mut new, challenge: Blake2b512::new(), response: ResponseHash::new(&[3; 64]), threads: 2, chunk_points, device: Some(device), device_points: 0, old_first_points: Vec::new() };
                let result = pass.section::<G1>(&section, ptau.offsets[0], &one, &tau, 1).map_err(|e| format!("{e:?}"));
                let points = pass.device_points;
                let first = std::mem::take(&mut pass.old_first_points);
                std::fs::remove_file(&short).unwrap();
                (result, points, first)
            })
        }

        /// A failure beside the device, in any chunk, ends the section with the error of the
        /// system and no thread is left waiting: an old file that ends inside any point, and a new
        /// file that takes no byte.
        #[test]
        fn a_read_or_write_failure_in_any_chunk_stops_the_section() {
            let dir = dir_of("beside");
            let mut device = Device::open(16).unwrap();
            for chunk_points in [1, 2, 4, 7, 8, 15, 16] {
                // the old file ends in the middle of point `m` (or right before it)
                for m in 0..15 {
                    for extra in [0, 50] {
                        let new = File::create(dir.join("new")).unwrap();
                        let (result, points, _) = tau_g1_section(&mut device, chunk_points, m * 96 + extra, new);
                        let said = result.expect_err("a short file gave a section");
                        assert!(said.contains("UnexpectedEof"), "chunks of {chunk_points}, short at point {m}: {said}");
                        // the chunks before the short one went through the device, and no other
                        assert_eq!(points, (m / chunk_points * chunk_points) as u64, "chunks of {chunk_points}, short at point {m}");
                    }
                }
                let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
                let (result, _, _) = tau_g1_section(&mut device, chunk_points, 15 * 96, full);
                let said = result.expect_err("a full disk gave a section");
                assert!(said.contains("StorageFull"), "chunks of {chunk_points}: {said}");
                // a file that cannot be written at all
                std::fs::write(dir.join("readonly"), b"").unwrap();
                let read_only = File::open(dir.join("readonly")).unwrap();
                let (result, _, _) = tau_g1_section(&mut device, chunk_points, 15 * 96, read_only);
                let said = result.expect_err("a file that is not open for writing gave a section");
                assert!(said.contains("Io("), "chunks of {chunk_points}: {said}");
                // and the device still works after each of these
                let new = File::create(dir.join("new")).unwrap();
                let (result, points, first) = tau_g1_section(&mut device, chunk_points, 15 * 96, new);
                assert_eq!((result.map(|kept| kept.len()), points, first.len()), (Ok(96), 15, 96), "chunks of {chunk_points}");
            }
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// A faulty device in any chunk: a valid point refused is a disagreement at that very
        /// index, a point it says nothing about is an error of the device, wrong products are a
        /// disagreement inside that chunk. The section never completes.
        #[test]
        fn a_faulty_device_in_any_chunk_stops_the_section() {
            let dir = dir_of("faults");
            let mut device = Device::open(16).unwrap();
            for chunk_points in [1usize, 2, 4, 7, 8, 15] {
                let chunks = 15usize.div_ceil(chunk_points);
                for batch in 0..chunks {
                    let n = (15 - batch * chunk_points).min(chunk_points);
                    for i in [0, n / 2, n - 1] {
                        let index = (batch * chunk_points + i) as u64;
                        device.fault = Some((batch, Fault::Refused(i)));
                        let (result, _, _) = tau_g1_section(&mut device, chunk_points, 15 * 96, File::create(dir.join("new")).unwrap());
                        assert_eq!(result, Err(format!("DeviceDisagrees {{ section: \"tauG1\", index: {index} }}")), "refused: chunks of {chunk_points}, batch {batch}, point {i}");
                        device.fault = Some((batch, Fault::NotRun(i)));
                        let (result, _, _) = tau_g1_section(&mut device, chunk_points, 15 * 96, File::create(dir.join("new")).unwrap());
                        let said = result.expect_err("a device that skipped a point gave a section");
                        assert!(said.starts_with("Device(") && said.contains(&format!("for point {i}")), "not run: chunks of {chunk_points}, batch {batch}, point {i}: {said}");
                    }
                    // Point 0 of tauG1 is the generator and its factor is 1, so its "wrong" product
                    // is the right one: in the first chunk a check that looks at point 0 sees nothing.
                    device.fault = Some((batch, Fault::WrongProductsBut(usize::MAX)));
                    let (result, _, _) = tau_g1_section(&mut device, chunk_points, 15 * 96, File::create(dir.join("new")).unwrap());
                    if batch == 0 && result.is_ok() {
                        continue;
                    }
                    let said = result.expect_err("wrong products gave a section");
                    let found: u64 = said.trim_start_matches("DeviceDisagrees { section: \"tauG1\", index: ").trim_end_matches(" }").parse().unwrap_or_else(|_| panic!("{said}"));
                    assert!((batch * chunk_points..batch * chunk_points + n).contains(&(found as usize)) && found != 0, "wrong products: chunks of {chunk_points}, batch {batch}: {said}");
                    // nothing of the faulty chunk, or of a later one, reached the file
                    let written = std::fs::metadata(dir.join("new")).unwrap().len();
                    assert!(written <= (batch * chunk_points * 96) as u64, "chunks of {chunk_points}, batch {batch}: {written} bytes written");
                }
            }
            device.fault = None;
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// The spot check of the `.ptau` path looks at a random position: with one right
        /// product in a chunk of 8, the runs that find a wrong one do not all find the same, and
        /// a run that misses the seven writes a file that is not the good one.
        #[test]
        fn the_spot_check_looks_at_a_random_position() {
            let dir = dir_of("spot");
            let good = std::fs::read(fixture("p03_0002.ptau")).unwrap();
            let (old, new) = (fixture("p03_0001.ptau"), dir.join("new.ptau"));
            let mut device = Device::open(8).unwrap();
            let cut = Cut { threads: 2, chunk_points: 8 };
            let (mut found, mut missed) = (Vec::new(), 0);
            for run in 0..96 {
                let right = run % 8;
                device.fault = Some((0, Fault::WrongProductsBut(right)));
                match contribute_cut(&old, &new, Some("two"), &mut fixed_rng("second contributor"), cut, Some(&mut device)) {
                    Err(Error::DeviceDisagrees { section: "tauG1", index }) => {
                        assert!(index < 8 && index as usize != right, "{index}");
                        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
                        found.push(index);
                    }
                    Ok(_) => {
                        assert!(std::fs::read(&new).unwrap() != good);
                        std::fs::remove_file(&new).unwrap();
                        missed += 1;
                    }
                    other => panic!("{other:?}"),
                }
            }
            eprintln!("found {} of 96, missed {missed}: {found:?}", found.len());
            // Point 0 is the generator and its factor is 1, so its wrong product is the right one
            // too: a run misses with probability 1/8 or 2/8, 73.5 of 96 find one on average, and
            // fewer than half do with probability below 10^-8.
            assert!(found.len() >= 48, "found {} missed {missed}", found.len());
            let distinct: std::collections::BTreeSet<_> = found.iter().collect();
            assert!(distinct.len() >= 5, "{distinct:?}");
            device.close().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// What the spot check takes on trust: nothing. A refusal for another reason than the
        /// CPU's, a bad point that the device accepts, products with the right x and another y,
        /// and products that are wrong only beyond the first 1024 of a batch are all noticed.
        #[test]
        fn the_spot_check_takes_nothing_on_trust() {
            let dir = dir_of("trust");
            let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/snarkjs.json")).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let good = std::fs::read(fixture("p03_0002.ptau")).unwrap();
            let ptau = ptau::read(&mut io::Cursor::new(&good)).unwrap();
            let (old, new) = (dir.join("old.ptau"), dir.join("new.ptau"));
            let off_curve = G1::from_u(&hex::decode(v["g1_outside"]["off_curve_scaled_generator"].as_str().unwrap()).unwrap()).unwrap();
            let mut bad = good.clone();
            G1::to_lem(&off_curve, &mut bad[ptau.offsets[0] as usize + 5 * 96..][..96]);
            let mut device = Device::open(4).unwrap();
            let by_four = Cut { threads: 2, chunk_points: 4 };

            // (a) point 5 is off the curve and the device refuses it as outside the subgroup
            std::fs::write(&old, &bad).unwrap();
            device.fault = Some((1, Fault::Refused(1)));
            let result = contribute_cut(&old, &new, None, &mut fixed_rng("x"), by_four, Some(&mut device));
            assert!(matches!(result, Err(Error::DeviceDisagrees { section: "tauG1", index: 5 })), "another reason: {result:?}");
            // control: without the fault it is the error of the CPU
            let result = contribute_cut(&old, &new, None, &mut fixed_rng("x"), by_four, Some(&mut device));
            let off = PointProblem::Invalid(PointError::NotOnCurve);
            assert!(matches!(result, Err(Error::Point { section: "tauG1", index: 5, problem }) if problem == off), "{result:?}");

            // (b) the device accepts point 5; in batches of one point the check looks at it
            device.fault = Some((5, Fault::Accepted(0)));
            let result = contribute_cut(&old, &new, None, &mut fixed_rng("x"), Cut { threads: 2, chunk_points: 1 }, Some(&mut device));
            assert!(matches!(result, Err(Error::DeviceDisagrees { section: "tauG1", index: 5 })), "accepted: {result:?}");

            // (c) the second batch comes back with the right x and another y in every product
            std::fs::write(&old, &good).unwrap();
            device.fault = Some((1, Fault::AnotherY));
            let result = contribute_cut(&old, &new, None, &mut fixed_rng("x"), by_four, Some(&mut device));
            assert!(matches!(result, Err(Error::DeviceDisagrees { section: "tauG1", index: 4..=7 })), "another y: {result:?}");
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            device.fault = None;
            device.close().unwrap();

            // (d) a batch of 4096 points whose products are wrong from point 1024 on: whatever the
            // start, the check looks at one of them
            match std::env::var("PTAU_FILES_DIR") {
                Ok(files) => {
                    let mut device = Device::open(4096).unwrap();
                    for _ in 0..4 {
                        device.fault = Some((0, Fault::WrongProductsFrom(1024)));
                        let cut = Cut { threads: 4, chunk_points: 4096 };
                        match contribute_cut(&Path::new(&files).join("p13_0001.ptau"), &new, None, &mut fixed_rng("x"), cut, Some(&mut device)) {
                            Err(Error::DeviceDisagrees { section: "tauG1", index }) => assert!((1024..2048).contains(&index), "{index}"),
                            other => panic!("wrong from 1024 on: {other:?}"),
                        }
                    }
                    device.fault = None;
                    device.close().unwrap();
                }
                Err(_) => eprintln!("PTAU_FILES_DIR is not set: the stride of the check is not tested"),
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
