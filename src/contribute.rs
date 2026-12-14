//! A contribution to a challenge file: every point is validated, multiplied by its secret factor
//! and written to the response (docs/SPEC.md, "The contribution").

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use blake2::{Blake2b512, Digest};

#[cfg(feature = "gpu")]
use crate::curve::FR_BYTES;
use crate::curve::{EncodingError, Group, PointError, Scalar, G1, G2};
use crate::format::{self, First, GroupId, Section};
use crate::keypair::{KeyPair, HASH_BYTES};
use crate::log;
use crate::ptau::PtauError;
use crate::rng::Rng;
use crate::secure::{wipe_stack, WORKER_STACK_BYTES};

#[cfg(feature = "gpu")]
use crate::gpu::Device;
/// Without the `gpu` feature there is no device, and no value of this type.
#[cfg(not(feature = "gpu"))]
type Device = std::convert::Infallible;

/// Points read, multiplied and written at a time.
pub(crate) const CHUNK_POINTS: usize = 1 << 16;
/// Bytes hashed at a time in the first pass over the challenge.
const HASH_BUFFER: usize = 1 << 22;
/// Points sent to the device at a time.
#[cfg(feature = "gpu")]
const DEVICE_CHUNK_POINTS: usize = 1 << 20;
/// Of the points the device returns, one in this many is computed again on the CPU.
#[cfg(feature = "gpu")]
pub(crate) const CHECK_STRIDE: usize = 1024;

/// How the work is cut into pieces. None of it shows in the response.
#[derive(Debug, Clone, Copy)]
struct Cut {
    threads: usize,
    chunk_points: usize,
    hash_buffer: usize,
}

/// Why a point of the challenge was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointProblem {
    Encoding(EncodingError),
    Invalid(PointError),
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The file size is not the size of a challenge of any supported power.
    ChallengeSize(u64),
    /// The response would be written over the challenge.
    SameFile,
    /// The temporary name of the response is taken, by an earlier run that did not finish or by
    /// one that is running. Nothing was touched.
    PartialExists(PathBuf),
    /// A point of the challenge is not a valid input. No secret was applied to it.
    Point { section: &'static str, index: u64, problem: PointProblem },
    /// The bytes read while contributing are not the bytes hashed before: the file changed.
    ChallengeChanged,
    /// The new file is complete under its temporary name, which could not be changed.
    Rename { partial: PathBuf, error: io::Error },
    /// The GPU or its driver failed.
    Device(String),
    /// The GPU returned a point that the CPU computes differently. Nothing it returned is kept.
    DeviceDisagrees { section: &'static str, index: u64 },
    /// The `.ptau` file cannot take a contribution.
    Ptau(PtauError),
    /// The points of the `.ptau` file are not those of the challenge hash in its last record.
    ChallengeMismatch,
    /// The name is not one that snarkjs writes in a record as it is.
    Name,
    /// The file does not have the size of a response to the `.ptau` file.
    ResponseSize { found: u64, expected: u64 },
    /// The response starts with another challenge hash than the one the `.ptau` file gives.
    OtherChallenge,
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<PtauError> for Error {
    fn from(e: PtauError) -> Self {
        Error::Ptau(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "input/output error: {e}"),
            Error::ChallengeSize(size) => write!(f, "{size} bytes is not the size of a challenge file"),
            Error::SameFile => write!(f, "the output and the input are the same file"),
            Error::PartialExists(path) => write!(
                f,
                "{} already exists: an earlier run did not finish, or another one is running; remove the file if none is",
                path.display()
            ),
            Error::Point { section, index, problem } => {
                let why = match problem {
                    PointProblem::Encoding(EncodingError::Length) => "it is truncated",
                    PointProblem::Encoding(EncodingError::NotCanonical) => "a coordinate is not smaller than p",
                    PointProblem::Encoding(EncodingError::NoSuchPoint) => "no point of the curve has its x",
                    PointProblem::Invalid(PointError::Infinity) => "it is the point at infinity",
                    PointProblem::Invalid(PointError::NotOnCurve) => "it is not on the curve",
                    PointProblem::Invalid(PointError::NotInSubgroup) => "it is not in the subgroup of order r",
                };
                write!(f, "{section}: point {index} is not valid: {why}")
            }
            Error::ChallengeChanged => write!(f, "the challenge file changed while it was being read"),
            Error::Rename { partial, error } => {
                write!(f, "the new file is complete in {} but could not be renamed: {error}", partial.display())
            }
            Error::Device(message) => write!(f, "{message}"),
            Error::Ptau(e) => write!(f, "{e}"),
            Error::ChallengeMismatch => write!(
                f,
                "the .ptau file does not hold the points that its last contribution recorded, or those of a new ceremony if it has none: \
                 the file is damaged or was changed"
            ),
            Error::Name => write!(
                f,
                "the name must have 1 to 64 characters, where one outside the basic plane of Unicode (most emoji) counts as two, \
                 and cannot start with a byte order mark"
            ),
            Error::ResponseSize { found, expected } => {
                write!(f, "the response file has {found} bytes: a response to this .ptau file has {expected}")
            }
            Error::OtherChallenge => write!(f, "the response does not answer the challenge of this .ptau file: it starts with another hash"),
            Error::DeviceDisagrees { section, index } => {
                write!(f, "{section}: the GPU and the CPU disagree on point {index}: the GPU cannot be trusted, nothing was written")
            }
        }
    }
}

impl std::error::Error for Error {}

/// What a finished contribution reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub power: u32,
    /// The first 64 bytes of the challenge: the hash of the response it was derived from.
    pub previous_response_hash: [u8; HASH_BYTES],
    /// BLAKE2b-512 of the whole challenge file.
    pub challenge_hash: [u8; HASH_BYTES],
    pub response_hash: [u8; HASH_BYTES],
    /// How many points the GPU validated and multiplied: all of them, or none without it.
    pub device_points: u64,
}

/// BLAKE2b-512 of the first `size` bytes of the challenge.
fn hash_challenge(challenge: &mut (impl Read + Seek), size: u64, buffer_bytes: usize) -> io::Result<[u8; HASH_BYTES]> {
    challenge.seek(SeekFrom::Start(0))?;
    let mut hasher = Blake2b512::new();
    let mut buffer = vec![0u8; buffer_bytes];
    let mut left = size;
    while left > 0 {
        log::debug(format_args!("Hashing challenge {}/{size}", size - left));
        let n = left.min(buffer_bytes as u64) as usize;
        challenge.read_exact(&mut buffer[..n])?;
        hasher.update(&buffer[..n]);
        left -= n as u64;
    }
    Ok(hasher.finalize().into())
}

/// Validates the points of `input` (U encoding), multiplies point i by `scalars[i]` and writes the
/// products to `output` (C encoding). On failure returns the lowest index of a refused point.
fn multiply_points<G: Group>(input: &[u8], scalars: &[Scalar], output: &mut [u8]) -> Result<(), (usize, PointProblem)> {
    assert_eq!(input.len(), scalars.len() * G::POINT);
    assert_eq!(output.len(), scalars.len() * G::COORD);
    let points = input.chunks_exact(G::POINT).zip(scalars).zip(output.chunks_exact_mut(G::COORD));
    for (i, ((encoded, scalar), out)) in points.enumerate() {
        let point = G::from_u(encoded).map_err(|e| (i, PointProblem::Encoding(e)))?;
        let point = G::validate(&point).map_err(|e| (i, PointProblem::Invalid(e)))?;
        // only now, with the point known to be in the group, does a secret touch it
        G::to_c(&G::mul(&point, scalar), out);
    }
    Ok(())
}

/// The same as `multiply_points`, with the points shared among `threads` threads. While they
/// work, this thread runs `meanwhile`. The outer error is a thread that could not be started.
fn multiply_points_parallel<G: Group>(
    input: &[u8],
    scalars: &[Scalar],
    output: &mut [u8],
    threads: usize,
    meanwhile: impl FnOnce(),
) -> io::Result<Result<(), (usize, PointProblem)>> {
    let per_thread = scalars.len().div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let parts = input
            .chunks(per_thread * G::POINT)
            .zip(scalars.chunks(per_thread))
            .zip(output.chunks_mut(per_thread * G::COORD));
        let mut handles = Vec::new();
        for ((input, scalars), output) in parts {
            let work = move || {
                let result = multiply_points::<G>(input, scalars, output);
                // the scalars were on this thread's stack, which nobody can erase once it ends
                wipe_stack();
                result
            };
            // on failure the scope waits for the threads already started
            handles.push(std::thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, work)?);
        }
        meanwhile();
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

/// Decodes the points of `input` (U encoding) into `points` on `threads` threads, while this
/// thread runs `meanwhile`. Returns the lowest index of a point that does not decode.
#[cfg(feature = "gpu")]
fn decode_points<G: Group>(
    input: &[u8],
    points: &mut [G::Affine],
    threads: usize,
    meanwhile: impl FnOnce(),
) -> io::Result<Option<(usize, EncodingError)>> {
    let per_thread = points.len().div_ceil(threads.max(1)).max(1);
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (input, points) in input.chunks(per_thread * G::POINT).zip(points.chunks_mut(per_thread)) {
            let work = move || {
                for (i, (encoded, point)) in input.chunks_exact(G::POINT).zip(points).enumerate() {
                    match G::from_u(encoded) {
                        Ok(decoded) => *point = decoded,
                        Err(e) => return Some((i, e)),
                    }
                }
                None
            };
            handles.push(std::thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, work)?);
        }
        meanwhile();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a worker thread panicked")).collect();
        io::Result::Ok(results)
    })?;
    // parts are in point order, so the first failed part holds the lowest failing index
    Ok(results.into_iter().enumerate().find_map(|(part, failed)| failed.map(|(i, e)| (part * per_thread + i, e))))
}

/// Writes the C encoding of `points` to `output`, on `threads` threads.
#[cfg(feature = "gpu")]
fn encode_points<G: Group>(points: &[G::Affine], output: &mut [u8], threads: usize) -> io::Result<()> {
    let per_thread = points.len().div_ceil(threads.max(1)).max(1);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (points, output) in points.chunks(per_thread).zip(output.chunks_mut(per_thread * G::COORD)) {
            let work = move || {
                for (point, out) in points.iter().zip(output.chunks_exact_mut(G::COORD)) {
                    G::to_c(point, out);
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
    check_input: Vec<u8>,
    check_scalars: Vec<Scalar>,
    check_output: Vec<u8>,
}

/// Where in a chunk of `n` points the CPU starts computing again. It is drawn for every chunk,
/// so that no position is out of the reach of the check; it is not a secret.
#[cfg(feature = "gpu")]
pub(crate) fn check_position(n: usize) -> io::Result<usize> {
    let mut drawn = [0u8; 8];
    getrandom::fill(&mut drawn).map_err(io::Error::other)?;
    Ok((u64::from_le_bytes(drawn) % n.min(CHECK_STRIDE) as u64) as usize)
}

#[cfg(feature = "gpu")]
impl<G: Group> OnDevice<G> {
    fn new(chunk: usize) -> Self {
        let checked = chunk.div_ceil(CHECK_STRIDE);
        let mut check_scalars = Vec::new();
        check_scalars.resize_with(checked, Scalar::zero);
        OnDevice {
            products: vec![G::infinity(); chunk],
            check_input: vec![0u8; checked * G::POINT],
            check_scalars,
            check_output: vec![0u8; checked * G::COORD],
        }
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
        output: &mut [u8],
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
        encode_points::<G>(&self.products[..n], output, threads)?;
        Ok(Ok(()))
    }

    /// Computes one point in `CHECK_STRIDE` again, starting with point `from`, on the CPU and
    /// from the bytes of the challenge, and returns the index of one whose bytes in `output`
    /// are different, if any.
    fn disagreement(&mut self, from: usize, input: &[u8], scalars: &[Scalar], output: &[u8], threads: usize) -> io::Result<Option<usize>> {
        let n = scalars.len();
        let picked: Vec<usize> = (from..n).step_by(CHECK_STRIDE).collect();
        for (j, &i) in picked.iter().enumerate() {
            self.check_input[j * G::POINT..][..G::POINT].copy_from_slice(&input[i * G::POINT..][..G::POINT]);
            self.check_scalars[j].set(&scalars[i]);
        }
        let m = picked.len();
        let check_output = &mut self.check_output[..m * G::COORD];
        let again = multiply_points_parallel::<G>(&self.check_input[..m * G::POINT], &self.check_scalars[..m], check_output, threads, || ())?;
        if let Err((j, _)) = again {
            return Ok(Some(picked[j])); // the CPU refuses a point that the device accepted
        }
        let differs = |(j, &i): (usize, &usize)| (check_output[j * G::COORD..][..G::COORD] != output[i * G::COORD..][..G::COORD]).then_some(i);
        Ok(picked.iter().enumerate().find_map(differs))
    }
}

/// The two files of a contribution in progress, with the hash of what was read from one and of
/// what was written to the other, and the device if the arithmetic is done there.
struct Streams<'a, C> {
    challenge: &'a mut C,
    challenge_hasher: Blake2b512,
    response: &'a mut File,
    response_hasher: Blake2b512,
    device: Option<&'a mut Device>,
    device_points: u64,
}

impl<C: Read + Send> Streams<'_, C> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        self.challenge.read_exact(buffer)
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.response.write_all(bytes)?;
        self.response_hasher.update(bytes);
        Ok(())
    }

    /// Processes one section, chunk by chunk: point i is multiplied by `first * tau^i`.
    fn section<G: Group>(&mut self, section: &Section, first: &Scalar, tau: &Scalar, cut: Cut) -> Result<(), Error> {
        #[cfg(feature = "gpu")]
        if self.device.is_some() {
            return self.section_on_device::<G>(section, first, tau, cut);
        }
        #[cfg(not(feature = "gpu"))]
        if let Some(never) = self.device.as_deref() {
            match *never {}
        }
        let chunk = (cut.chunk_points as u64).min(section.points) as usize;
        let mut input = vec![0u8; chunk * section.uncompressed_point()];
        let mut output = vec![0u8; chunk * section.compressed_point()];
        // The factors are secret. They are written in place, into storage made once: see `Scalar`.
        let mut scalars: Vec<Scalar> = Vec::new();
        scalars.resize_with(chunk, Scalar::zero);
        let mut factor = Scalar::zero(); // first * tau^i for the next point to process
        factor.set(first);

        let mut done = 0u64;
        while done < section.points {
            log::debug(format_args!("Applying key {}: {done}/{}", section.name, section.points));
            let n = (section.points - done).min(chunk as u64) as usize;
            let input = &mut input[..n * section.uncompressed_point()];
            let output = &mut output[..n * section.compressed_point()];
            self.read(input)?;
            for scalar in &mut scalars[..n] {
                scalar.set(&factor);
                factor.mul_assign(tau);
            }
            let input: &[u8] = input;
            let hasher = &mut self.challenge_hasher;
            let result = multiply_points_parallel::<G>(input, &scalars[..n], output, cut.threads, || hasher.update(input))?;
            result.map_err(|(i, problem)| Error::Point { section: section.name, index: done + i as u64, problem })?;
            self.write(output)?;
            done += n as u64;
        }
        Ok(())
    }

    /// The same with the validation and the multiplication done by the device. The host steps
    /// run beside it: one thread reads, hashes and decodes the chunk that comes next, another
    /// hashes and writes the one before. Chunks stay in order, so the first failure met is the
    /// one with the lowest index. The factors stay on this thread, which owns the device.
    #[cfg(feature = "gpu")]
    fn section_on_device<G: Group>(&mut self, section: &Section, first: &Scalar, tau: &Scalar, cut: Cut) -> Result<(), Error> {
        use std::sync::mpsc::{channel, sync_channel};
        use std::thread::Builder;

        let Streams { challenge, challenge_hasher, response, response_hasher, device, device_points } = self;
        let device = device.as_deref_mut().expect("called when there is a device");
        let chunk = (cut.chunk_points as u64).min(section.points) as usize;
        let (point, coord) = (section.uncompressed_point(), section.compressed_point());
        let (points_left, threads) = (section.points, cut.threads);
        // The factors are secret. They are written in place, into storage made once: see `Scalar`.
        let mut scalars: Vec<Scalar> = Vec::new();
        scalars.resize_with(chunk, Scalar::zero);
        let mut host = OnDevice::<G>::new(chunk);

        // A chunk is handed over when the next thread is free for it, and its memory comes back
        // to be used again: there are two chunks of each kind.
        let (decoded_tx, decoded_rx) = sync_channel::<io::Result<Decoded<G>>>(0);
        let (reusable_tx, reusable_rx) = channel::<Decoded<G>>();
        let (output_tx, output_rx) = sync_channel::<(Vec<u8>, usize)>(0);
        let (written_tx, written_rx) = channel::<Vec<u8>>();
        for _ in 0..2 {
            let empty = Decoded { n: 0, input: vec![0u8; chunk * point], points: vec![G::infinity(); chunk], undecoded: None };
            reusable_tx.send(empty).expect("the receiver is in this function");
            written_tx.send(vec![0u8; chunk * coord]).expect("the receiver is in this function");
        }

        // Each closure owns its ends of the channels: when one returns, the others see it.
        let read = move || {
            let mut left = points_left;
            while left > 0 {
                let Ok(mut next) = reusable_rx.recv() else { return };
                let n = left.min(chunk as u64) as usize;
                let input = &mut next.input[..n * point];
                let decoded = challenge.read_exact(input).and_then(|()| {
                    let input: &[u8] = input;
                    decode_points::<G>(input, &mut next.points[..n], threads, || challenge_hasher.update(input))
                });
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
                response.write_all(&output[..n * coord])?;
                response_hasher.update(&output[..n * coord]);
                let _ = written_tx.send(output); // not wanted back after the last chunk
            }
            Ok(())
        };
        let on_device = move || -> Result<(), Error> {
            // made here and not captured: a secret that is moved leaves a copy behind
            let mut factor = Scalar::zero(); // first * tau^i for the next point to process
            factor.set(first);
            let mut done = 0u64;
            for decoded in decoded_rx {
                log::debug(format_args!("Applying key {}: {done}/{}", section.name, section.points));
                let decoded = decoded?;
                let n = decoded.n;
                let input = &decoded.input[..n * point];
                // without the writer there is no memory to write to: its error is the one reported
                let Ok(mut output) = written_rx.recv() else { break };
                for scalar in &mut scalars[..n] {
                    scalar.set(&factor);
                    factor.mul_assign(tau);
                }
                let result = host.multiply(device, &decoded.points[..n], decoded.undecoded, &scalars[..n], &mut output[..n * coord], threads)?;
                *device_points += n as u64;
                let disagreed = match result {
                    Ok(()) => host.disagreement(check_position(n)?, input, &scalars[..n], &output[..n * coord], threads)?,
                    // a refusal is believed if the CPU refuses the point too, for the same reason
                    Err((i, PointProblem::Invalid(problem))) => (G::validate(&decoded.points[i]).err() != Some(problem)).then_some(i),
                    Err((_, PointProblem::Encoding(_))) => None, // found by the host
                };
                if let Some(i) = disagreed {
                    return Err(Error::DeviceDisagrees { section: section.name, index: done + i as u64 });
                }
                result.map_err(|(i, problem)| Error::Point { section: section.name, index: done + i as u64, problem })?;
                if output_tx.send((output, n)).is_err() {
                    break;
                }
                let _ = reusable_tx.send(decoded); // not wanted back after the last chunk
                done += n as u64;
            }
            Ok(())
        };
        std::thread::scope(|scope| {
            // on failure the scope waits for the thread already started, which stops when the
            // closures not yet run are dropped
            let reader = Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, read)?;
            let writer = Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, write)?;
            let result = on_device();
            reader.join().expect("the reading thread panicked");
            let written = writer.join().expect("the writing thread panicked");
            result?;
            Ok(written?)
        })
    }
}

/// Reads a challenge of `size` bytes twice (once to hash it, once to process it) and writes the
/// response. The generator is wiped as soon as the keys exist. Never inlined: what it leaves must
/// be in frames below the caller's, where `wipe_stack` reaches.
#[inline(never)]
fn contribute_to(
    challenge: &mut (impl Read + Seek + Send),
    size: u64,
    response: &mut File,
    rng: &mut Rng,
    cut: Cut,
    device: Option<&mut Device>,
) -> Result<Outcome, Error> {
    let power = format::power_of_challenge_size(size).ok_or(Error::ChallengeSize(size))?;
    log::debug(format_args!("Power to tau size: {power}"));

    // First pass: the hash of the challenge, which the key pair and the response both need.
    let challenge_hash = hash_challenge(challenge, size, cut.hash_buffer)?;
    let keys = KeyPair::create(rng, &challenge_hash);
    wipe_stack();

    // Second pass: the points. The bytes are hashed again as they are used, so that a file that
    // changed since the first pass is noticed.
    challenge.seek(SeekFrom::Start(0))?;
    let mut streams = Streams { challenge, challenge_hasher: Blake2b512::new(), response, response_hasher: Blake2b512::new(), device, device_points: 0 };
    let mut previous_response_hash = [0u8; HASH_BYTES];
    streams.read(&mut previous_response_hash)?;
    streams.challenge_hasher.update(previous_response_hash);
    streams.write(&challenge_hash)?;

    let one = Scalar::from_u64(1);
    for section in format::sections(power) {
        let first = match section.first {
            First::One => &one,
            First::Alpha => &*keys.alpha.secret,
            First::Beta => &*keys.beta.secret,
        };
        match section.group {
            GroupId::G1 => streams.section::<G1>(&section, first, &keys.tau.secret, cut)?,
            GroupId::G2 => streams.section::<G2>(&section, first, &keys.tau.secret, cut)?,
        }
    }
    let public_key = keys.public_key();
    drop(keys); // the secrets are wiped here: nothing below needs them
    if streams.challenge_hasher.finalize_reset()[..] != challenge_hash[..] {
        return Err(Error::ChallengeChanged);
    }

    streams.write(&public_key)?;
    streams.response.sync_all()?;
    let device_points = streams.device_points;
    Ok(Outcome { power, previous_response_hash, challenge_hash, response_hash: streams.response_hasher.finalize().into(), device_points })
}

/// The name the response is written under until it is complete.
pub(crate) fn partial_name(response: &Path) -> PathBuf {
    let mut name = response.as_os_str().to_owned();
    name.push(".partial");
    PathBuf::from(name)
}

/// Whether the open challenge and whatever is at `response` are one file.
#[cfg(unix)]
pub(crate) fn is_same_file(challenge: &File, response: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let challenge = challenge.metadata()?;
    match std::fs::metadata(response) {
        Ok(response) => Ok(challenge.dev() == response.dev() && challenge.ino() == response.ino()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Removes the unfinished response when dropped, unless told to keep it. Being a destructor, it
/// also runs when a panic unwinds.
pub(crate) struct Partial {
    pub(crate) path: PathBuf,
    pub(crate) keep: bool,
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path); // nothing useful can be done if this fails
        }
    }
}

fn contribute_cut(challenge: &Path, response: &Path, rng: &mut Rng, cut: Cut, device: Option<&mut Device>) -> Result<Outcome, Error> {
    let mut input = File::open(challenge)?;
    let size = input.metadata()?.len();
    #[cfg(unix)]
    if is_same_file(&input, response)? {
        return Err(Error::SameFile);
    }
    // `create_new` refuses a name that exists, so the file written to is never the challenge,
    // nor a file reached through a link someone left under that name.
    let mut partial = Partial { path: partial_name(response), keep: true };
    let mut output = match File::options().write(true).create_new(true).open(&partial.path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Error::PartialExists(partial.path.clone())),
        Err(e) => return Err(e.into()),
    };
    partial.keep = false; // from here on the file is ours to remove

    let outcome = contribute_to(&mut input, size, &mut output, rng, cut, device);
    drop(output);
    wipe_stack();
    let outcome = outcome?;

    partial.keep = true; // complete: it is renamed, or kept under its temporary name
    if let Err(error) = std::fs::rename(&partial.path, response) {
        return Err(Error::Rename { partial: partial.path.clone(), error });
    }
    // make the new name durable; the data already is, and a failure here loses nothing
    #[cfg(unix)]
    if let Some(directory) = response.parent() {
        let directory = if directory.as_os_str().is_empty() { Path::new(".") } else { directory };
        let _ = File::open(directory).and_then(|d| d.sync_all());
    }
    Ok(outcome)
}

/// Contributes to the challenge at `challenge` with secrets drawn from `rng`, and writes the
/// response to `response`, replacing a file of that name.
///
/// The response is written under the name `<response>.partial` and renamed when complete. If the
/// contribution fails, that file is removed and `response` is untouched; the one exception is a
/// failed rename (`Error::Rename`), which keeps the complete file. The generator is wiped.
pub fn contribute(challenge: &Path, response: &Path, rng: &mut Rng, threads: usize) -> Result<Outcome, Error> {
    contribute_cut(challenge, response, rng, Cut { threads, chunk_points: CHUNK_POINTS, hash_buffer: HASH_BUFFER }, None)
}

/// Opens the GPU for `contribute_on_gpu`. It is a step of its own so that a machine without a
/// usable GPU is found out before anything else is done.
#[cfg(feature = "gpu")]
pub fn open_gpu() -> Result<Device, Error> {
    Device::open(DEVICE_CHUNK_POINTS).map_err(|e| Error::Device(e.to_string()))
}

/// The same as `contribute`, with the points validated and multiplied by `device`, in chunks
/// of its capacity. The CPU computes one point in 1024 again, and every point the device
/// refuses; a disagreement is an error. The response is the same file, byte for byte.
#[cfg(feature = "gpu")]
pub fn contribute_on_gpu(challenge: &Path, response: &Path, rng: &mut Rng, threads: usize, device: &mut Device) -> Result<Outcome, Error> {
    let cut = Cut { threads, chunk_points: device.capacity(), hash_buffer: HASH_BUFFER };
    contribute_cut(challenge, response, rng, cut, Some(device))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "gpu")]
    use crate::gpu::Fault;
    use std::io::Cursor;

    fn oracle(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle").join(name)
    }

    /// The generator of tools/gen_oracle.sh for the pair with this name.
    fn oracle_rng(stem: &str) -> Box<Rng> {
        let os_random: [u8; 64] = std::array::from_fn(|i| i as u8);
        Rng::from_entropy(&os_random, stem)
    }

    /// A file name of this test's own, with nothing left under it by an earlier run.
    fn scratch_file(name: &str) -> PathBuf {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/tmp").join(format!("contribute-{name}"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(partial_name(&path));
        path
    }

    /// Chunks of 1, 7 and 64 points and a hash buffer of 100 bytes: every boundary of the loops
    /// is crossed many times, and the response is still the one of snarkjs.
    #[test]
    fn the_cut_does_not_show_in_the_response() {
        for stem in ["p03_fresh", "p05_chained", "p08_chained"] {
            let expected = std::fs::read(oracle(&format!("{stem}.response"))).unwrap();
            for (threads, chunk_points, hash_buffer) in [(1, 1, 100), (3, 7, 100), (2, 64, 4096), (5, 100, 1)] {
                if stem == "p08_chained" && chunk_points == 1 {
                    continue; // 1280 chunks of one point: slow and no new boundary
                }
                let response = scratch_file(&format!("cut-{stem}-{chunk_points}"));
                let cut = Cut { threads, chunk_points, hash_buffer };
                let challenge = oracle(&format!("{stem}.challenge"));
                let outcome = contribute_cut(&challenge, &response, &mut oracle_rng(stem), cut, None).unwrap();
                assert!(std::fs::read(&response).unwrap() == expected, "{stem} {cut:?}");
                let hash_of = |bytes: &[u8]| -> [u8; HASH_BYTES] { Blake2b512::digest(bytes).into() };
                assert!(outcome.challenge_hash == hash_of(&std::fs::read(&challenge).unwrap()), "{stem} {cut:?}");
                assert!(outcome.response_hash == hash_of(&expected), "{stem} {cut:?}");
                std::fs::remove_file(&response).unwrap();
            }
        }
    }

    /// The same with the arithmetic on the device: neither the chunks nor the threads that
    /// decode and encode show in the response.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_cut_does_not_show_in_the_response_of_the_device() {
        let mut device = Device::open(128).unwrap();
        for stem in ["p03_fresh", "p05_chained", "p08_chained"] {
            let expected = std::fs::read(oracle(&format!("{stem}.response"))).unwrap();
            for (threads, chunk_points, hash_buffer) in [(1, 1, 100), (3, 7, 100), (2, 64, 4096), (5, 100, 1)] {
                if stem == "p08_chained" && chunk_points == 1 {
                    continue;
                }
                let response = scratch_file(&format!("device-cut-{stem}-{chunk_points}"));
                let cut = Cut { threads, chunk_points, hash_buffer };
                let challenge = oracle(&format!("{stem}.challenge"));
                contribute_cut(&challenge, &response, &mut oracle_rng(stem), cut, Some(&mut device)).unwrap();
                assert!(std::fs::read(&response).unwrap() == expected, "{stem} {cut:?}");
                std::fs::remove_file(&response).unwrap();
            }
        }
        device.close().unwrap();
    }

    /// On the device, a bad point beyond the first chunk is reported with its index in the
    /// section, whatever is wrong with it.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_device_locates_a_bad_point_in_a_later_chunk() {
        let good = std::fs::read(oracle("p05_chained.challenge")).unwrap();
        let sections = format::sections(5);
        let alpha_start = 64 + sections[0].points as usize * 96 + sections[1].points as usize * 192;
        let at = alpha_start + 23 * 96;
        let mut device = Device::open(8).unwrap();
        let infinity = [0u8; 96];
        let mut not_canonical = good[at..at + 96].to_vec();
        not_canonical[..48].fill(0xff);
        let mut off_curve = good[at..at + 96].to_vec();
        off_curve[..48].copy_from_slice(&good[at + 96..at + 144]); // the x of the next point
        let cases = [
            (&infinity[..], PointProblem::Invalid(PointError::Infinity)),
            (&not_canonical[..], PointProblem::Encoding(EncodingError::NotCanonical)),
            (&off_curve[..], PointProblem::Invalid(PointError::NotOnCurve)),
        ];
        for (bytes, expected) in cases {
            let mut challenge = good.clone();
            challenge[at..at + 96].copy_from_slice(bytes);
            // a later point of the same chunk that is bad in another way must not be the one reported
            challenge[at + 2 * 96..at + 3 * 96].fill(0xff);
            let size = challenge.len() as u64;
            let response_path = scratch_file("device-later-chunk");
            let mut response = File::create(&response_path).unwrap();
            let cut = Cut { threads: 3, chunk_points: 7, hash_buffer: 1000 };
            let result = contribute_to(&mut Cursor::new(challenge), size, &mut response, &mut oracle_rng("x"), cut, Some(&mut device));
            match result {
                Err(Error::Point { section: "alphaTauG1", index: 23, problem }) if problem == expected => {}
                other => panic!("{expected:?}: {other:?}"),
            }
            std::fs::remove_file(&response_path).unwrap();
        }
        device.close().unwrap();
    }

    /// A device that returns wrong products stops the contribution, which says where and leaves
    /// no response. The CPU looks at one point of a chunk of 8, any of them: with seven wrong
    /// products few runs miss them, and the runs that find them do not all look at the same one.
    #[cfg(feature = "gpu")]
    #[test]
    fn wrong_products_of_the_device_stop_the_contribution() {
        let challenge = oracle("p05_chained.challenge");
        let expected = std::fs::read(oracle("p05_chained.response")).unwrap();
        let cut = Cut { threads: 2, chunk_points: 8, hash_buffer: 4096 };
        let mut device = Device::open(8).unwrap();
        let response = scratch_file("device-wrong-products");
        let mut found = Vec::new();
        for run in 0..20 {
            // the third chunk, which starts at point 16, comes back with one right product
            let right = run % 8;
            device.fault = Some((2, Fault::WrongProductsBut(right as usize)));
            match contribute_cut(&challenge, &response, &mut oracle_rng("p05_chained"), cut, Some(&mut device)) {
                Err(Error::DeviceDisagrees { section: "tauG1", index }) => {
                    assert!((16..24).contains(&index) && index != 16 + right, "{index}");
                    assert!(!response.exists() && !partial_name(&response).exists(), "a response was left");
                    found.push(index);
                }
                Ok(_) => {
                    // the CPU looked at the right product: it is a sample
                    assert!(std::fs::read(&response).unwrap() != expected);
                    std::fs::remove_file(&response).unwrap();
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(found.len() >= 6, "found in {} runs of 20", found.len());
        assert!(found.iter().any(|&index| index != found[0]), "always the same point: {found:?}");
        device.close().unwrap();
    }

    /// What the device says about a point is not believed alone: a valid point that it refuses
    /// is a disagreement and not a fault of the challenge, and a point it says nothing about
    /// is an error. No response is left.
    #[cfg(feature = "gpu")]
    #[test]
    fn a_device_that_refuses_a_valid_point_or_skips_one_stops_the_contribution() {
        let challenge = oracle("p05_chained.challenge");
        let cut = Cut { threads: 2, chunk_points: 8, hash_buffer: 4096 };
        let mut device = Device::open(8).unwrap();
        let response = scratch_file("device-refuses");

        device.fault = Some((1, Fault::Refused(7)));
        let result = contribute_cut(&challenge, &response, &mut oracle_rng("p05_chained"), cut, Some(&mut device));
        assert!(matches!(result, Err(Error::DeviceDisagrees { section: "tauG1", index: 15 })), "{result:?}");
        assert!(!response.exists() && !partial_name(&response).exists(), "a response was left");

        device.fault = Some((1, Fault::NotRun(3)));
        let result = contribute_cut(&challenge, &response, &mut oracle_rng("p05_chained"), cut, Some(&mut device));
        assert!(matches!(&result, Err(Error::Device(message)) if message.contains("status")), "{result:?}");
        assert!(!response.exists() && !partial_name(&response).exists(), "a response was left");

        // A point off the curve that the device refuses for another reason: the CPU does not
        // agree with that either. It is point 23 of alphaTauG1, the third of the 18th batch of 7.
        let mut bad = std::fs::read(&challenge).unwrap();
        let sections = format::sections(5);
        let at = 64 + sections[0].points as usize * 96 + sections[1].points as usize * 192 + 23 * 96;
        bad.copy_within(at + 96..at + 144, at); // the x of the next point
        let size = bad.len() as u64;
        let mut file = File::create(&response).unwrap();
        let cut = Cut { threads: 2, chunk_points: 7, hash_buffer: 4096 };
        device.fault = Some((17, Fault::Refused(2)));
        let result = contribute_to(&mut Cursor::new(bad), size, &mut file, &mut oracle_rng("x"), cut, Some(&mut device));
        assert!(matches!(result, Err(Error::DeviceDisagrees { section: "alphaTauG1", index: 23 })), "{result:?}");
        std::fs::remove_file(&response).unwrap();
        device.close().unwrap();
    }

    /// The threads beside the device hand their failures over: a challenge that ends early and
    /// a response that cannot be written both stop the section with the error of the system.
    #[cfg(feature = "gpu")]
    #[test]
    fn a_failure_beside_the_device_stops_the_section() {
        let data = std::fs::read(oracle("p05_chained.challenge")).unwrap();
        let section = &format::sections(5)[0];
        let cut = Cut { threads: 2, chunk_points: 8, hash_buffer: 4096 };
        let one = Scalar::from_u64(1);
        let mut tau = Scalar::zero();
        let mut rng = Rng::from_seed_words(&[5; 8]);
        rng.scalar_into(&mut tau);
        let mut device = Device::open(8).unwrap();
        let path = scratch_file("device-beside");

        // tauG1 ends in the middle of its third chunk
        let mut short = Cursor::new(data[64..64 + 20 * G1::POINT].to_vec());
        let mut response = File::create(&path).unwrap();
        let mut streams = Streams {
            challenge: &mut short,
            challenge_hasher: Blake2b512::new(),
            response: &mut response,
            response_hasher: Blake2b512::new(),
            device: Some(&mut device),
            device_points: 0,
        };
        let result = streams.section::<G1>(section, &one, &tau, cut);
        assert!(matches!(&result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof), "{result:?}");
        assert_eq!(streams.device_points, 16);

        // a response that takes no byte
        let mut whole = Cursor::new(data[64..].to_vec());
        let mut full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let mut streams = Streams {
            challenge: &mut whole,
            challenge_hasher: Blake2b512::new(),
            response: &mut full,
            response_hasher: Blake2b512::new(),
            device: Some(&mut device),
            device_points: 0,
        };
        let result = streams.section::<G1>(section, &one, &tau, cut);
        assert!(matches!(&result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::StorageFull), "{result:?}");
        device.close().unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    /// The position where the CPU starts is any point of the chunk, up to the distance between
    /// the points it computes again.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_checked_position_is_anywhere_in_the_chunk() {
        for n in [1, 10, CHECK_STRIDE, 5 * CHECK_STRIDE + 3] {
            let positions: std::collections::BTreeSet<usize> = (0..8000).map(|_| check_position(n).unwrap()).collect();
            let within = n.min(CHECK_STRIDE);
            assert!(positions.iter().all(|&from| from < within), "{n}");
            assert!(positions.len() > within * 9 / 10, "{n}: only {} positions", positions.len());
        }
    }

    /// The points the CPU computes again: a wrong byte in one of them is noticed, and so is a
    /// point the CPU refuses.
    #[cfg(feature = "gpu")]
    #[test]
    fn a_wrong_product_among_the_checked_ones_is_noticed() {
        let mut rng = Rng::from_seed_words(&[3; 8]);
        let n = 2 * CHECK_STRIDE + 500;
        let mut input = vec![0u8; n * G1::POINT];
        for encoded in input.as_chunks_mut::<{ G1::POINT }>().0 {
            G1::to_u(rng.point::<G1>().point(), encoded);
        }
        let mut scalars = Vec::new();
        scalars.resize_with(n, Scalar::zero);
        for scalar in &mut scalars {
            rng.scalar_into(scalar);
        }
        let mut output = vec![0u8; n * G1::COORD];
        multiply_points_parallel::<G1>(&input, &scalars, &mut output, 8, || ()).unwrap().unwrap();

        let mut host = OnDevice::<G1>::new(n);
        let mut look = |from: usize, input: &[u8], scalars: &[Scalar], output: &[u8]| host.disagreement(from, input, scalars, output, 4).unwrap();
        for from in [0, 389, CHECK_STRIDE - 1] {
            assert_eq!(look(from, &input, &scalars, &output), None);
            let mut checked = vec![from, from + CHECK_STRIDE];
            if from + 2 * CHECK_STRIDE < n {
                checked.push(from + 2 * CHECK_STRIDE);
            }
            for &i in &checked {
                let mut wrong = output.clone();
                wrong[(i + 1) * G1::COORD - 1] ^= 1;
                assert_eq!(look(from, &input, &scalars, &wrong), Some(i), "from {from}");
                let mut refused = input.clone();
                refused[i * G1::POINT..(i + 1) * G1::POINT].fill(0); // infinity
                assert_eq!(look(from, &refused, &scalars, &output), Some(i), "from {from}");
            }
            // it is a sample: the point after a checked one is not looked at
            let mut wrong = output.clone();
            wrong[(from + 2) * G1::COORD - 1] ^= 1;
            assert_eq!(look(from, &input, &scalars, &wrong), None);
        }
        // a chunk shorter than the distance: one point
        let mut wrong = output[..10 * G1::COORD].to_vec();
        wrong[7 * G1::COORD] ^= 1;
        assert_eq!(look(7, &input[..10 * G1::POINT], &scalars[..10], &wrong), Some(7));
        assert_eq!(look(6, &input[..10 * G1::POINT], &scalars[..10], &wrong), None);
    }

    /// A bad point beyond the first chunk is reported with its index in the section.
    #[test]
    fn a_bad_point_in_a_later_chunk_is_located() {
        let mut challenge = std::fs::read(oracle("p05_chained.challenge")).unwrap();
        let sections = format::sections(5);
        let alpha_start = 64 + sections[0].points as usize * 96 + sections[1].points as usize * 192;
        challenge[alpha_start + 23 * 96..alpha_start + 24 * 96].fill(0); // alphaTauG1[23] = infinity
        let size = challenge.len() as u64;
        let response_path = scratch_file("later-chunk");
        let mut response = File::create(&response_path).unwrap();
        let cut = Cut { threads: 3, chunk_points: 7, hash_buffer: 1000 };
        let result = contribute_to(&mut Cursor::new(challenge), size, &mut response, &mut oracle_rng("x"), cut, None);
        match result {
            Err(Error::Point { section: "alphaTauG1", index: 23, problem: PointProblem::Invalid(PointError::Infinity) }) => {}
            other => panic!("{other:?}"),
        }
        std::fs::remove_file(&response_path).unwrap();
    }

    /// A challenge whose bytes differ between the two passes: the second one flips a byte of the
    /// previous-response hash, which is not a point, so every point is still valid.
    struct ChangesAfterFirstPass {
        data: Cursor<Vec<u8>>,
        rewinds: usize,
    }

    impl Read for ChangesAfterFirstPass {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.data.read(buffer)
        }
    }

    impl Seek for ChangesAfterFirstPass {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.rewinds += 1;
            if self.rewinds == 2 {
                self.data.get_mut()[10] ^= 1;
            }
            self.data.seek(to)
        }
    }

    #[test]
    fn a_challenge_that_changes_between_the_passes_is_refused() {
        let data = std::fs::read(oracle("p03_fresh.challenge")).unwrap();
        let size = data.len() as u64;
        let cut = Cut { threads: 2, chunk_points: 5, hash_buffer: 64 };
        let response_path = scratch_file("changed");
        for changes in [false, true] {
            let mut challenge = ChangesAfterFirstPass { data: Cursor::new(data.clone()), rewinds: if changes { 0 } else { 2 } };
            let mut response = File::create(&response_path).unwrap();
            let result = contribute_to(&mut challenge, size, &mut response, &mut oracle_rng("x"), cut, None);
            assert_eq!(matches!(result, Err(Error::ChallengeChanged)), changes, "{result:?}");
            assert_eq!(result.is_ok(), !changes);
        }
        std::fs::remove_file(&response_path).unwrap();
    }

    #[test]
    fn the_generator_is_wiped_by_a_contribution() {
        let mut rng = oracle_rng("p01_fresh");
        let response = scratch_file("wiped");
        contribute(&oracle("p01_fresh.challenge"), &response, &mut rng, 1).unwrap();
        std::fs::remove_file(&response).unwrap();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rng.next_u32())).is_err());
    }

    /// Not a test: prints how long each step of the device path takes for one chunk.
    /// `cargo test --release --features gpu --lib chunk_timing -- --ignored --nocapture`
    #[cfg(feature = "gpu")]
    #[test]
    #[ignore]
    fn chunk_timing() {
        /// The median of five runs of `step`, which returns the seconds it wants counted.
        fn median(mut step: impl FnMut() -> f64) -> f64 {
            let mut seconds: Vec<f64> = (0..5).map(|_| step()).collect();
            seconds.sort_by(f64::total_cmp);
            seconds[2]
        }
        fn seconds(step: impl FnOnce()) -> f64 {
            let start = std::time::Instant::now();
            step();
            start.elapsed().as_secs_f64()
        }
        fn time<G: Group>(device: &mut Device, threads: usize) {
            let n = DEVICE_CHUNK_POINTS;
            let mut rng = Rng::from_seed_words(&[4; 8]);
            let distinct: Vec<Vec<u8>> = (0..1024)
                .map(|_| {
                    let mut encoded = vec![0u8; G::POINT];
                    G::to_u(rng.point::<G>().point(), &mut encoded);
                    encoded
                })
                .collect();
            let mut input = vec![0u8; n * G::POINT];
            for (i, encoded) in input.chunks_exact_mut(G::POINT).enumerate() {
                encoded.copy_from_slice(&distinct[i % distinct.len()]);
            }
            // the same points with another y: they decode, and the device stops at the curve equation
            let mut off_curve = input.clone();
            for encoded in off_curve.chunks_exact_mut(G::POINT) {
                encoded[G::POINT - 1] ^= 1;
            }
            let mut tau = Scalar::zero();
            rng.scalar_into(&mut tau);
            let mut scalars = Vec::new();
            scalars.resize_with(n, Scalar::zero);
            let mut output = vec![0u8; n * G::COORD];
            let mut host = OnDevice::<G>::new(n);
            let mut points = vec![G::infinity(); n];
            let report = |step: &str, seconds: f64| println!("{} {step:<44} {:8.1} ms", G::NAME, seconds * 1e3);

            let factors = median(|| {
                seconds(|| {
                    let mut factor = Scalar::zero();
                    factor.set(&tau);
                    for scalar in &mut scalars {
                        scalar.set(&factor);
                        factor.mul_assign(&tau);
                    }
                })
            });
            report("factors (one thread)", factors);
            report("hash of the input (one thread)", median(|| seconds(|| _ = std::hint::black_box(Blake2b512::digest(&input)))));
            report("decode", median(|| seconds(|| assert!(decode_points::<G>(&input, &mut points, threads, || ()).unwrap().is_none()))));
            let to_the_buffer = |device: &mut Device| {
                seconds(|| {
                    for (scalar, bytes) in scalars.iter().zip(device.scalars().as_chunks_mut::<FR_BYTES>().0) {
                        scalar.write_le_bytes(bytes);
                    }
                })
            };
            report("factors to the device's buffer (one thread)", median(|| to_the_buffer(device)));
            let on_the_device = median(|| {
                to_the_buffer(device);
                seconds(|| assert_eq!(device.apply::<G>(&points, &mut host.products).unwrap(), None))
            });
            report("device: transfers, validate, multiply", on_the_device);
            let mut bad = vec![G::infinity(); n];
            assert!(decode_points::<G>(&off_curve, &mut bad, threads, || ()).unwrap().is_none());
            let mut discarded = vec![G::infinity(); n];
            let transfers = median(|| {
                to_the_buffer(device);
                seconds(|| assert!(device.apply::<G>(&bad, &mut discarded).unwrap().is_some()))
            });
            report("device: transfers, curve equation only", transfers);
            report("encode", median(|| seconds(|| encode_points::<G>(&host.products, &mut output, threads).unwrap())));
            report("CPU again, 1 product in 1024", median(|| seconds(|| assert_eq!(host.disagreement(check_position(n).unwrap(), &input, &scalars, &output, threads).unwrap(), None))));
            report("hash of the output (one thread)", median(|| seconds(|| _ = std::hint::black_box(Blake2b512::digest(&output)))));
            let mut hasher = Blake2b512::new();
            let whole = median(|| {
                seconds(|| {
                    assert!(decode_points::<G>(&input, &mut points, threads, || hasher.update(&input)).unwrap().is_none());
                    host.multiply(device, &points, None, &scalars, &mut output, threads).unwrap().unwrap();
                    assert_eq!(host.disagreement(check_position(n).unwrap(), &input, &scalars, &output, threads).unwrap(), None);
                })
            });
            report("the steps of a chunk, one after the other", whole);
        }
        let threads = std::thread::available_parallelism().unwrap().get();
        let mut device = Device::open(DEVICE_CHUNK_POINTS).unwrap();
        println!("one chunk of 2^20 points, {threads} threads, median of 5");
        time::<G1>(&mut device, threads);
        time::<G2>(&mut device, threads);
        device.close().unwrap();
    }
}
