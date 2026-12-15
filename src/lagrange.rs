//! The Lagrange points of `powersoftau prepare phase2` (docs/SPEC.md §6.8): for `n = 2^k` points
//! `T_i`, the points `L_u = [1/n] sum_i [w^(-i u)] T_i`, with `w` the root of unity of order `n`.
//!
//! This is a discrete Fourier transform whose values are points. `lagrange` computes it for one
//! size with an `Engine`, which works on a bounded number of points at a time, so the points of
//! a size that does not fit are taken from their file in two passes (docs/DESIGN.md, "The
//! Lagrange points"). Nothing here is secret.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Mutex;

use crate::contribute::Error;
use crate::curve::{Group, Scalar, FR_BYTES};

/// A scalar as the 32 little-endian bytes that multiply a point.
pub type Le = [u8; FR_BYTES];

/// The largest `k` for which the scalars have a root of unity of order `2^k`.
pub const MAX_LOG_SIZE: u32 = 32;

const ONE: Le = {
    let mut one = [0u8; FR_BYTES];
    one[0] = 1;
    one
};

/// `w_k = 5^((r - 1) / 2^k)`, the root of unity of order `2^k` that snarkjs uses.
pub fn root(k: u32) -> Scalar {
    assert!(k <= MAX_LOG_SIZE);
    let minus_one = Scalar::one().opposite().to_le_bytes(); // r - 1
    assert!(minus_one[..4] == [0; 4], "r - 1 is a multiple of 2^32");
    let mut root = Scalar::from_u64(5).power(&minus_one[4..]); // of order 2^32
    for _ in k..MAX_LOG_SIZE {
        root = root.mul(&root);
    }
    root
}

/// `i` with its `bits` lowest bits in the opposite order.
fn reversed(i: usize, bits: u32) -> usize {
    if bits == 0 {
        0
    } else {
        i.reverse_bits() >> (usize::BITS - bits)
    }
}

/// Runs `work` on every item, on up to `threads` threads, and returns the first error.
fn in_parallel<T: Send>(items: Vec<T>, threads: usize, work: impl Fn(T) -> Result<(), Error> + Sync) -> Result<(), Error> {
    let threads = threads.clamp(1, items.len().max(1));
    let mut groups: Vec<Vec<T>> = (0..threads).map(|_| Vec::new()).collect();
    for (i, item) in items.into_iter().enumerate() {
        groups[i % threads].push(item);
    }
    let work = &work;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for group in groups {
            let run = move || group.into_iter().try_for_each(work);
            handles.push(std::thread::Builder::new().spawn_scoped(scope, run)?);
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect();
        results.into_iter().collect::<Result<(), Error>>()
    })
}

/// `out[i] = first * ratio^i`.
fn geometric(first: &Scalar, ratio: &Scalar, out: &mut [Le]) {
    let mut value = Scalar::one();
    value.set(first);
    for out in out {
        value.write_le_bytes(out);
        value.mul_assign(ratio);
    }
}

/// The factors of a transform of `2^m` points: `w_m^(-j)` for `j < 2^m / 2`.
pub fn twiddles(m: u32, threads: usize) -> Result<Vec<Le>, Error> {
    let half = (1usize << m) / 2;
    let mut table = vec![[0u8; FR_BYTES]; half];
    let inverse = root(m).inverse();
    let piece = half.div_ceil(threads.max(1)).max(1);
    let pieces: Vec<_> = table.chunks_mut(piece).enumerate().collect();
    in_parallel(pieces, threads, |(i, out)| {
        let first = inverse.power(&((i * piece) as u64).to_le_bytes());
        geometric(&first, &inverse, out);
        Ok(())
    })?;
    Ok(table)
}

/// What computes on the points, a bounded number at a time.
pub trait Engine<G: Group> {
    /// The most points a call takes: a power of two.
    fn capacity(&self) -> usize;

    /// First, if `factors` is given, `points[i]` becomes `[factors[i]] points[i]`. Then every run
    /// of `2^m` points becomes its transform: a run holds `x_i` at place `i` with its `m` bits
    /// reversed, and gets `y_u = sum_i [w_m^(-i u)] x_i` at place `u`. `twiddles` is `twiddles(m)`.
    fn transform(&mut self, points: &mut [G::Affine], factors: Option<&[Le]>, m: u32, twiddles: &[Le]) -> Result<(), Error>;
}

/// The engine on the CPU, with blst.
pub struct CpuEngine {
    pub threads: usize,
    pub capacity: usize,
}

impl CpuEngine {
    /// One step of a transform on runs of `size` points whose halves are already transformed:
    /// `(a, b)` becomes `(a + [w] b, a - [w] b)`, with `w = twiddles[j * stride]` for pair `j`.
    fn step<G: Group>(&self, points: &mut [G::Affine], size: usize, twiddles: &[Le], stride: usize) -> Result<(), Error> {
        let half = size / 2;
        let pairs = |a: &mut [G::Affine], b: &mut [G::Affine], first: usize| {
            for (j, (a, b)) in a.iter_mut().zip(b.iter_mut()).enumerate() {
                let factor = &twiddles[(first + j) * stride];
                let t = if *factor == ONE { *b } else { G::mul_any(b, factor) };
                *b = G::add(a, &G::opposite(&t));
                *a = G::add(a, &t);
            }
        };
        let runs = points.len() / size;
        if runs >= self.threads {
            let per_thread = runs.div_ceil(self.threads.max(1)) * size;
            let parts: Vec<_> = points.chunks_mut(per_thread).collect();
            in_parallel(parts, self.threads, |part| {
                for run in part.chunks_mut(size) {
                    let (a, b) = run.split_at_mut(half);
                    pairs(a, b, 0);
                }
                Ok(())
            })
        } else {
            let piece = half.div_ceil(self.threads.max(1)).max(1);
            let mut parts = Vec::new();
            for run in points.chunks_mut(size) {
                let (a, b) = run.split_at_mut(half);
                for (i, (a, b)) in a.chunks_mut(piece).zip(b.chunks_mut(piece)).enumerate() {
                    parts.push((a, b, i * piece));
                }
            }
            in_parallel(parts, self.threads, |(a, b, first)| {
                pairs(a, b, first);
                Ok(())
            })
        }
    }
}

impl<G: Group> Engine<G> for CpuEngine {
    fn capacity(&self) -> usize {
        self.capacity
    }

    fn transform(&mut self, points: &mut [G::Affine], factors: Option<&[Le]>, m: u32, twiddles: &[Le]) -> Result<(), Error> {
        assert!(points.len() % (1 << m) == 0 && twiddles.len() == (1 << m) / 2);
        if let Some(factors) = factors {
            assert_eq!(points.len(), factors.len());
            let piece = points.len().div_ceil(self.threads.max(1)).max(1);
            let parts: Vec<_> = points.chunks_mut(piece).zip(factors.chunks(piece)).collect();
            in_parallel(parts, self.threads, |(points, factors)| {
                for (point, factor) in points.iter_mut().zip(factors) {
                    if *factor != ONE {
                        *point = G::mul_any(point, factor);
                    }
                }
                Ok(())
            })?;
        }
        for level in 1..=m {
            self.step::<G>(points, 1 << level, twiddles, 1 << (m - level))?;
        }
        Ok(())
    }
}

/// A list of points that is read and written in runs: `len` points every `step` points.
pub trait Points<G: Group>: Sync {
    /// Fills `out` with the runs that start at `first`, `first + step`, ..., one after the
    /// other. A list gives the point at infinity for the places after its end.
    fn read_runs(&self, first: u64, step: u64, len: usize, out: &mut [G::Affine]) -> Result<(), Error>;

    /// Writes the runs of `points` at `first`, `first + step`, ...
    fn write_runs(&self, first: u64, step: u64, len: usize, points: &[G::Affine]) -> Result<(), Error>;
}

/// Points of a file, in LEM, from the byte `base` on. They are points that this program wrote:
/// one that does not decode is an error of the file, not of the ceremony.
pub struct FilePoints<'a> {
    pub file: &'a File,
    pub base: u64,
    /// How many points the list has.
    pub points: u64,
    pub threads: usize,
}

/// Points taken from the file or given to it by one thread at a time.
const PIECE_POINTS: usize = 1 << 13;

impl FilePoints<'_> {
    /// The pieces of the runs: where each starts in the list, and its place in `buffer`.
    fn pieces<T>(first: u64, step: u64, len: usize, buffer: T, split: impl Fn(T, usize) -> (T, T), total: usize) -> Vec<(u64, T)> {
        let mut pieces = Vec::new();
        let mut rest = buffer;
        for run in 0..total / len {
            let mut at = 0;
            while at < len {
                let n = (len - at).min(PIECE_POINTS);
                let (piece, after) = split(rest, n);
                pieces.push((first + run as u64 * step + at as u64, piece));
                rest = after;
                at += n;
            }
        }
        pieces
    }
}

impl<G: Group> Points<G> for FilePoints<'_> {
    fn read_runs(&self, first: u64, step: u64, len: usize, out: &mut [G::Affine]) -> Result<(), Error> {
        assert!(len > 0 && out.len() % len == 0);
        let total = out.len();
        let pieces = Self::pieces(first, step, len, out, |buffer, n| buffer.split_at_mut(n), total);
        in_parallel(pieces, self.threads, |(at, out)| {
            let stored = (self.points.saturating_sub(at)).min(out.len() as u64) as usize;
            let mut lem = vec![0u8; stored * G::POINT];
            self.file.read_exact_at(&mut lem, self.base + at * G::POINT as u64)?;
            for (i, (lem, out)) in lem.chunks_exact(G::POINT).zip(out.iter_mut()).enumerate() {
                *out = G::from_lem(lem).map_err(|_| io_error(&format!("point {} of a list that this program wrote cannot be read back: the file was changed", at + i as u64)))?;
            }
            out[stored..].fill(G::infinity());
            Ok(())
        })
    }

    fn write_runs(&self, first: u64, step: u64, len: usize, points: &[G::Affine]) -> Result<(), Error> {
        assert!(len > 0 && points.len() % len == 0);
        let pieces = Self::pieces(first, step, len, points, |buffer, n| buffer.split_at(n), points.len());
        in_parallel(pieces, self.threads, |(at, points)| {
            assert!(at + points.len() as u64 <= self.points, "a point after the end of its list");
            let mut lem = vec![0u8; points.len() * G::POINT];
            for (lem, point) in lem.chunks_exact_mut(G::POINT).zip(points) {
                G::to_lem(point, lem);
            }
            self.file.write_all_at(&lem, self.base + at * G::POINT as u64)?;
            Ok(())
        })
    }
}

/// Points in memory.
pub struct MemoryPoints<G: Group>(pub Mutex<Vec<G::Affine>>);

impl<G: Group> Points<G> for MemoryPoints<G> {
    fn read_runs(&self, first: u64, step: u64, len: usize, out: &mut [G::Affine]) -> Result<(), Error> {
        let stored = self.0.lock().expect("no thread panicked");
        for (run, out) in out.chunks_mut(len).enumerate() {
            for (i, out) in out.iter_mut().enumerate() {
                let at = (first + run as u64 * step) as usize + i;
                *out = stored.get(at).copied().unwrap_or_else(G::infinity);
            }
        }
        Ok(())
    }

    fn write_runs(&self, first: u64, step: u64, len: usize, points: &[G::Affine]) -> Result<(), Error> {
        let mut stored = self.0.lock().expect("no thread panicked");
        for (run, points) in points.chunks(len).enumerate() {
            let at = (first + run as u64 * step) as usize;
            stored[at..at + len].copy_from_slice(points);
        }
        Ok(())
    }
}

fn io_error(message: &str) -> Error {
    Error::Io(io::Error::other(message.to_string()))
}

/// Writes to `sink` the `2^k` Lagrange points of the first `2^k` points of `source`.
///
/// A size within the capacity of the engine is one transform. A larger one is `2^k = n1 * n2`,
/// with the point `i = i2 * n1 + i1` and the result `u = u1 * n2 + u2`: first, for every `i1`, the
/// transform of size `n2` over `i2`, kept in `work` at `u2 * n1 + i1`; then, for every `u2`, the
/// points of `work` times `[w_k^(-u2 i1) / n]` and their transform of size `n1` over `i1`. Both
/// passes read and write runs of points, never single ones.
pub fn lagrange<G: Group>(k: u32, source: &dyn Points<G>, sink: &dyn Points<G>, work: &dyn Points<G>, engine: &mut dyn Engine<G>, threads: usize) -> Result<(), Error> {
    assert!(k <= MAX_LOG_SIZE);
    let n = 1usize << k;
    let capacity = engine.capacity();
    assert!(capacity.is_power_of_two());
    let inverse_of_n = Scalar::from_u64(n as u64).inverse();

    if n <= capacity {
        let mut batch = vec![G::infinity(); n];
        source.read_runs(0, 0, n, &mut batch)?;
        for i in 0..n {
            let j = reversed(i, k);
            if i < j {
                batch.swap(i, j);
            }
        }
        if n > 1 {
            let mut factor = [0u8; FR_BYTES];
            inverse_of_n.write_le_bytes(&mut factor);
            engine.transform(&mut batch, Some(&vec![factor; n]), k, &twiddles(k, threads)?)?;
        }
        return sink.write_runs(0, 0, n, &batch);
    }

    let (m1, m2) = (k / 2, k - k / 2);
    let (n1, n2) = (1usize << m1, 1usize << m2);
    if n2 > capacity {
        return Err(io_error("a size of the file is too large for the memory given to the transform"));
    }

    // first pass: `width` values of i1 at a time
    let width = capacity / n2;
    let table = twiddles(m2, threads)?;
    let mut batch = vec![G::infinity(); width * n2];
    let mut staging = vec![G::infinity(); width * n2];
    for first in (0..n1).step_by(width) {
        let w = width.min(n1 - first);
        let (batch, staging) = (&mut batch[..w * n2], &mut staging[..w * n2]);
        source.read_runs(first as u64, n1 as u64, w, staging)?; // staging[i2 * w + column]
        for i2 in 0..n2 {
            let place = reversed(i2, m2);
            for column in 0..w {
                batch[column * n2 + place] = staging[i2 * w + column];
            }
        }
        engine.transform(batch, None, m2, &table)?; // batch[column * n2 + u2]
        for u2 in 0..n2 {
            for column in 0..w {
                staging[u2 * w + column] = batch[column * n2 + u2];
            }
        }
        work.write_runs(first as u64, n1 as u64, w, staging)?;
    }

    // second pass: `width` values of u2 at a time
    let width = capacity / n1;
    let table = twiddles(m1, threads)?;
    let inverse_root = root(k).inverse();
    let mut batch = vec![G::infinity(); width * n1];
    let mut staging = vec![G::infinity(); width * n1];
    let mut scalars = vec![[0u8; FR_BYTES]; width * n1];
    for first in (0..n2).step_by(width) {
        let w = width.min(n2 - first);
        let (batch, staging, scalars) = (&mut batch[..w * n1], &mut staging[..w * n1], &mut scalars[..w * n1]);
        work.read_runs((first * n1) as u64, 0, w * n1, staging)?; // staging[row * n1 + i1]
        let rows: Vec<_> = batch.chunks_mut(n1).zip(staging.chunks(n1)).zip(scalars.chunks_mut(n1)).enumerate().collect();
        in_parallel(rows, threads, |(row, ((batch, staging), scalars))| {
            // the factors of row u2 are (1 / n) * (w_k^(-u2))^i1
            let ratio = inverse_root.power(&((first + row) as u64).to_le_bytes());
            let mut natural = vec![[0u8; FR_BYTES]; n1];
            geometric(&inverse_of_n, &ratio, &mut natural);
            for i1 in 0..n1 {
                let place = reversed(i1, m1);
                batch[place] = staging[i1];
                scalars[place] = natural[i1];
            }
            Ok(())
        })?;
        engine.transform(batch, Some(scalars), m1, &table)?; // batch[row * n1 + u1]
        for u1 in 0..n1 {
            for row in 0..w {
                staging[u1 * w + row] = batch[row * n1 + u1];
            }
        }
        sink.write_runs(first as u64, n2 as u64, w, staging)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::curve::{G1, G2};

    fn le(v: u64) -> Le {
        let mut k = [0u8; FR_BYTES];
        k[..8].copy_from_slice(&v.to_le_bytes());
        k
    }

    /// `n` points that are not related in any way the transform could hide: multiples of the
    /// generator by unrelated numbers, with the point at infinity at the places given.
    pub(crate) fn some_points<G: Group>(n: usize, seed: u64, infinity_at: &[usize]) -> Vec<G::Affine> {
        let g = G::generator();
        let mut state = Scalar::from_u64(seed + 3);
        (0..n)
            .map(|i| {
                state = state.mul(&state);
                state.mul_assign(&Scalar::from_u64(seed + 7 + i as u64));
                if infinity_at.contains(&i) {
                    G::infinity()
                } else {
                    G::mul_any(&g, &state.to_le_bytes())
                }
            })
            .collect()
    }

    /// The Lagrange points from their definition, with one multiplication for each term.
    pub(crate) fn by_definition<G: Group>(points: &[G::Affine]) -> Vec<G::Affine> {
        let n = points.len();
        let k = n.trailing_zeros();
        let inverse_root = root(k).inverse();
        let inverse_of_n = Scalar::from_u64(n as u64).inverse();
        (0..n)
            .map(|u| {
                let mut sum = G::infinity();
                for (i, point) in points.iter().enumerate() {
                    let factor = inverse_root.power(&((i * u) as u64).to_le_bytes()).mul(&inverse_of_n);
                    sum = G::add(&sum, &G::mul_any(point, &factor.to_le_bytes()));
                }
                sum
            })
            .collect()
    }

    fn same<G: Group>(a: &[G::Affine], b: &[G::Affine]) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(a, b)| G::equal(a, b))
    }

    #[test]
    fn the_roots_have_their_order() {
        let one = Scalar::one().to_le_bytes();
        let minus_one = Scalar::one().opposite().to_le_bytes();
        assert_eq!(*root(0).to_le_bytes(), *one);
        assert_eq!(*root(1).to_le_bytes(), *minus_one);
        for k in [2, 3, 17, 29, 32] {
            let half = root(k).power(&(1u64 << (k - 1)).to_le_bytes());
            assert_eq!(*half.to_le_bytes(), *minus_one, "order of root {k}");
            assert_eq!(*root(k).mul(&root(k)).to_le_bytes(), *root(k - 1).to_le_bytes());
        }
        // the roots of order 2^3 and 2^29 of ffjavascript (`Fr.w`), big-endian
        let big_endian = |k: u32| hex::encode(root(k).to_le_bytes().iter().rev().copied().collect::<Vec<u8>>());
        assert_eq!(big_endian(3), "3f96405d25a31660a733b23a98ca5b22a032824078eaa4fe8dd702cb688bc087");
        assert_eq!(big_endian(29), "705aba4f4a939684c3974d73a04fccf33ba4a15774a7ded175c55c7b575a0b79");
    }

    #[test]
    fn the_twiddles_are_the_inverse_powers() {
        for threads in [1, 3] {
            let table = twiddles(4, threads).unwrap();
            let inverse = root(4).inverse();
            assert_eq!(table.len(), 8);
            for (j, factor) in table.iter().enumerate() {
                assert_eq!(*factor, *inverse.power(&[j as u8]).to_le_bytes());
            }
        }
        assert!(twiddles(0, 2).unwrap().is_empty() && twiddles(1, 2).unwrap() == vec![le(1)]);
    }

    /// The transform of an engine is the sum it stands for, for runs side by side.
    pub(crate) fn check_engine<G: Group>(engine: &mut dyn Engine<G>, m: u32, runs: usize) {
        let n = 1usize << m;
        let points = some_points::<G>(runs * n, 11 * m as u64 + runs as u64, &[0, n - 1, n + 1]);
        let mut batch = vec![G::infinity(); runs * n];
        for (i, point) in points.iter().enumerate() {
            batch[i / n * n + reversed(i % n, m)] = *point;
        }
        // with factors, the transform is that of the points times their factors
        let factors: Vec<Le> = (0..points.len() as u64).map(|i| if i % 3 == 0 { le(1) } else { *Scalar::from_u64(i + 5).power(&[9]).to_le_bytes() }).collect();
        let mut placed = vec![le(0); runs * n];
        for (i, factor) in factors.iter().enumerate() {
            placed[i / n * n + reversed(i % n, m)] = *factor;
        }
        let mut scaled = batch.clone();
        engine.transform(&mut scaled, Some(&placed), m, &twiddles(m, 2).unwrap()).unwrap();
        engine.transform(&mut batch, None, m, &twiddles(m, 2).unwrap()).unwrap();
        let inverse_root = root(m).inverse();
        for run in 0..runs {
            for u in 0..n {
                let mut sum = G::infinity();
                for i in 0..n {
                    let factor = inverse_root.power(&((i * u) as u64).to_le_bytes());
                    sum = G::add(&sum, &G::mul_any(&points[run * n + i], &factor.to_le_bytes()));
                }
                assert!(G::equal(&batch[run * n + u], &sum), "run {run}, place {u}, size {n}");
                let mut sum = G::infinity();
                for i in 0..n {
                    let factor = inverse_root.power(&((i * u) as u64).to_le_bytes()).to_le_bytes();
                    sum = G::add(&sum, &G::mul_any(&G::mul_any(&points[run * n + i], &factors[run * n + i]), &factor));
                }
                assert!(G::equal(&scaled[run * n + u], &sum), "with factors: run {run}, place {u}, size {n}");
            }
        }
    }

    #[test]
    fn the_cpu_engine_transforms_and_scales() {
        for threads in [1, 2, 5] {
            let mut engine = CpuEngine { threads, capacity: 1 << 10 };
            for (m, runs) in [(0, 3), (1, 2), (2, 1), (3, 3), (4, 1), (5, 2)] {
                check_engine::<G1>(&mut engine, m, runs);
            }
            check_engine::<G2>(&mut engine, 3, 2);
        }
    }

    /// The Lagrange points are those of the definition whatever the capacity of the engine:
    /// in one transform and in two passes, with every width of a pass.
    pub(crate) fn check_lagrange<G: Group>(engine: &mut dyn Engine<G>, k: u32, stored: usize) {
        let n = 1usize << k;
        let mut points = some_points::<G>(stored, 5 + k as u64, &[2]);
        let source = MemoryPoints::<G>(Mutex::new(points.clone()));
        let sink = MemoryPoints::<G>(Mutex::new(vec![G::generator(); n]));
        let work = MemoryPoints::<G>(Mutex::new(vec![G::generator(); n]));
        lagrange(k, &source, &sink, &work, engine, 3).unwrap();
        points.resize(n, G::infinity());
        points.truncate(n);
        let found = sink.0.into_inner().unwrap();
        assert!(same::<G>(&found, &by_definition::<G>(&points)), "size 2^{k}, capacity {}", engine.capacity());
    }

    #[test]
    fn the_lagrange_points_do_not_depend_on_the_capacity() {
        for capacity in [1usize, 2, 4, 8, 16, 32, 64] {
            let mut engine = CpuEngine { threads: 3, capacity };
            for k in 0..=6u32 {
                let n = 1usize << k;
                if n > capacity && (1usize << (k - k / 2)) > capacity {
                    continue; // does not fit in two passes
                }
                check_lagrange::<G1>(&mut engine, k, n);
            }
        }
        let mut engine = CpuEngine { threads: 2, capacity: 4 };
        check_lagrange::<G2>(&mut engine, 4, 16);
        check_lagrange::<G1>(&mut engine, 4, 15); // the last point is missing: it counts as infinity
        check_lagrange::<G1>(&mut engine, 3, 20); // only the first points of the list count
    }

    /// The device computes what the CPU computes: the transform, with and without factors, and
    /// the Lagrange points in one transform and in two passes.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_device_engine_is_the_cpu_engine() {
        use crate::gpu::Transformer;
        let mut engine = Transformer::open(32).unwrap(); // 64 points of G1, 32 of G2
        for (m, runs) in [(0, 5), (1, 3), (2, 2), (3, 3), (4, 4), (5, 2), (6, 1)] {
            check_engine::<G1>(&mut engine, m, runs);
        }
        for (m, runs) in [(0, 2), (1, 1), (3, 4), (5, 1)] {
            check_engine::<G2>(&mut engine, m, runs);
        }
        for k in 0..=6 {
            check_lagrange::<G1>(&mut engine, k, 1 << k);
        }
        check_lagrange::<G2>(&mut engine, 5, 32);
        check_lagrange::<G1>(&mut engine, 6, 63);
        engine.close().unwrap();
        let mut small = Transformer::open(4).unwrap(); // 8 points of G1, 4 of G2: two passes
        for k in 4..=6 {
            check_lagrange::<G1>(&mut small, k, 1 << k);
        }
        check_lagrange::<G2>(&mut small, 4, 16);
        check_lagrange::<G2>(&mut small, 3, 8);
        small.close().unwrap();
        // a step in several launches, the last one shorter: 64 or 32 pairs, a few at a time
        for pairs_per_launch in [1, 3, 24] {
            let mut engine = Transformer::open_with_launches(64, pairs_per_launch).unwrap();
            check_engine::<G1>(&mut engine, 5, 4);
            check_engine::<G2>(&mut engine, 3, 8);
            check_lagrange::<G1>(&mut engine, 6, 63);
            check_lagrange::<G2>(&mut engine, 6, 64);
            engine.close().unwrap();
        }
    }

    /// The cases that the formulas of the device do not cover, against the CPU. Factors of 256
    /// bits, among them some that are not smaller than `r` and two that make the device add a
    /// point to itself and to its opposite; pairs `(a, b)` with `a = [w] b`, with `a = -[w] b`
    /// and with the point at infinity on either side.
    #[cfg(feature = "gpu")]
    #[test]
    fn the_device_handles_the_special_cases() {
        // a + v for a number of 32 little-endian bytes
        fn plus(a: &Le, v: u64) -> Le {
            let mut out = *a;
            let mut carry = v as u128;
            for chunk in out.as_chunks_mut::<8>().0 {
                let sum = u64::from_le_bytes(*chunk) as u128 + carry;
                *chunk = (sum as u64).to_le_bytes();
                carry = sum >> 64;
            }
            assert_eq!(carry, 0);
            out
        }
        fn check<G: Group>(device: &mut crate::gpu::Transformer) {
            let mut cpu = CpuEngine { threads: 2, capacity: 64 };
            let r = plus(&Scalar::one().opposite().to_le_bytes(), 1);
            let mut top = le(0);
            top[31] = 0x80;
            // with four bits at a time, r + 30 ends in the sum of [15] q with itself, and r in
            // the sum of q with its opposite; (factor, the same number modulo r)
            let factors = [
                (le(0), le(0)),
                (le(1), le(1)),
                (le(2), le(2)),
                (le(15), le(15)),
                (le(16), le(16)),
                (le(17), le(17)),
                (le(0x1_0000_0000), le(0x1_0000_0000)),
                (r, le(0)),
                (plus(&r, 1), le(1)),
                (plus(&r, 15), le(15)),
                (plus(&r, 30), le(30)),
                (plus(&r, 0xdead_beef_0123_4567), le(0xdead_beef_0123_4567)),
                (*Scalar::one().opposite().to_le_bytes(), *Scalar::one().opposite().to_le_bytes()),
                (top, *Scalar::from_u64(2).power(&[255]).to_le_bytes()),
                ([0xff; FR_BYTES], *Scalar::from_u64(2).power(&[0, 1]).to_le_bytes()), // 2^256: the point is taken off below
            ];
            let mut points = some_points::<G>(factors.len(), 21, &[4]);
            let given: Vec<Le> = factors.iter().map(|(given, _)| *given).collect();
            let mut expected: Vec<G::Affine> = points.iter().zip(&factors).map(|(point, (_, reduced))| G::mul_any(point, reduced)).collect();
            // 2^256 - 1: the product by 2^256 less the point
            let last = factors.len() - 1;
            expected[last] = G::add(&expected[last], &G::opposite(&points[last]));
            let mut on_cpu = points.clone();
            Engine::<G>::transform(&mut cpu, &mut on_cpu, Some(&given), 0, &[]).unwrap();
            Engine::<G>::transform(device, &mut points, Some(&given), 0, &[]).unwrap();
            for i in 0..factors.len() {
                assert!(G::equal(&points[i], &expected[i]), "{}: factor {i} on the device", G::NAME);
                assert!(G::equal(&on_cpu[i], &expected[i]), "{}: factor {i} on the CPU", G::NAME);
            }

            // runs of four points, placed as the transform takes them: x0, x2, x1, x3. With x2
            // and x3 at infinity the last step pairs a = x0 with b = x1 and the factor w.
            let w = root(2).inverse().to_le_bytes();
            let [p, q] = some_points::<G>(2, 33, &[])[..] else { unreachable!() };
            let wq = G::mul_any(&q, &w);
            let o = G::infinity();
            let runs = [
                [wq, o, q, o],               // a = [w] b: a point added to itself
                [G::opposite(&wq), o, q, o], // a = -[w] b: a point added to its opposite
                [o, o, q, o],                // a at infinity
                [p, o, o, o],                // b at infinity
                [o, o, o, o],
                [p, p, p, p],                // the first step adds each point to itself
                [p, G::opposite(&p), q, q],
                [o, p, o, q],
            ];
            let mut on_device = runs.concat();
            let mut on_cpu = runs.concat();
            let table = twiddles(2, 1).unwrap();
            Engine::<G>::transform(device, &mut on_device, None, 2, &table).unwrap();
            Engine::<G>::transform(&mut cpu, &mut on_cpu, None, 2, &table).unwrap();
            for (i, (found, expected)) in on_device.iter().zip(&on_cpu).enumerate() {
                assert!(G::equal(found, expected), "{}: run {}, place {}", G::NAME, i / 4, i % 4);
            }
            // the two cases are the ones meant: [2w] q and infinity in the first run, infinity in the second
            assert!(G::equal(&on_cpu[1], &G::add(&wq, &wq)) && G::is_infinity(&on_cpu[3]) && G::is_infinity(&on_cpu[5]));
        }
        // Points of the curve outside the subgroup, where a small multiple can be the point at
        // infinity: the file never gives them to the device, which is still right for them.
        // The reference is the same steps with a multiplication made of additions: blst's is
        // not right for a point of order 3, and the sum that defines the transform, whose
        // factors are taken modulo `r`, means nothing for a point of another order.
        fn outside<G: Group>(device: &mut crate::gpu::Transformer, points: &[G::Affine]) {
            let times = |point: &G::Affine, k: &Le| {
                let mut product = G::infinity();
                for bit in (0..256).rev() {
                    product = G::add(&product, &product);
                    if (k[bit / 8] >> (bit % 8)) & 1 == 1 {
                        product = G::add(&product, point);
                    }
                }
                product
            };
            let small = [0u64, 1, 2, 3, 4, 5, 15, 16];
            let factors: Vec<Le> = small.iter().map(|v| le(*v)).chain((0..8u64).map(|i| *Scalar::from_u64(i + 2).power(&[77]).to_le_bytes())).collect();
            let table = twiddles(3, 1).unwrap();
            for point in points {
                assert!(G::is_on_curve(point) && !G::is_in_subgroup(point));
                let mut on_device = vec![*point; 16]; // two runs of 8
                Engine::<G>::transform(device, &mut on_device, Some(&factors), 3, &table).unwrap();
                let mut expected: Vec<G::Affine> = factors.iter().map(|k| times(point, k)).collect();
                for level in 1..=3 {
                    let (half, stride) = (1 << (level - 1), 8 >> level);
                    for block in expected.chunks_mut(2 * half) {
                        for j in 0..half {
                            let t = times(&block[j + half], &table[j * stride]);
                            block[j + half] = G::add(&block[j], &G::opposite(&t));
                            block[j] = G::add(&block[j], &t);
                        }
                    }
                }
                for (i, (found, expected)) in on_device.iter().zip(&expected).enumerate() {
                    assert!(G::equal(found, expected), "{}: place {i}", G::NAME);
                }
            }
        }
        let vectors = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/snarkjs.json")).unwrap();
        let vectors: serde_json::Value = serde_json::from_str(&vectors).unwrap();
        let from_vectors = |key: &str| -> Vec<Vec<u8>> {
            vectors[key]["on_curve_outside_subgroup"].as_array().unwrap().iter().map(|u| hex::decode(u.as_str().unwrap()).unwrap()).collect()
        };
        let mut device = crate::gpu::Transformer::open(64).unwrap();
        check::<G1>(&mut device);
        check::<G2>(&mut device);
        // (0, 2) is a point of order 3 of the curve of G1
        let mut order_three = [0u8; 96];
        order_three[95] = 2;
        let order_three = G1::from_u(&order_three).unwrap();
        assert!(G1::is_infinity(&G1::mul_any(&order_three, &le(3))) && !G1::is_infinity(&order_three));
        let mut g1: Vec<_> = from_vectors("g1_outside").iter().map(|u| G1::from_u(u).unwrap()).collect();
        g1.push(order_three);
        outside::<G1>(&mut device, &g1);
        let g2: Vec<_> = from_vectors("g2_outside").iter().map(|u| G2::from_u(u).unwrap()).collect();
        outside::<G2>(&mut device, &g2);
        device.close().unwrap();
    }

    /// Not a test: prints how long the device takes for one transform of each group, transfers
    /// included. `cargo test --release --features gpu --lib transform_timing -- --ignored --nocapture`
    #[cfg(feature = "gpu")]
    #[test]
    #[ignore]
    fn transform_timing() {
        fn time<G: Group>(engine: &mut crate::gpu::Transformer, m: u32) {
            let n = 1usize << m;
            let distinct = some_points::<G>(1024, 9, &[]);
            let points: Vec<_> = (0..n).map(|i| distinct[i % distinct.len()]).collect();
            let table = twiddles(m, 8).unwrap();
            let mut seconds = Vec::new();
            for _ in 0..3 {
                let mut batch = points.clone();
                let start = std::time::Instant::now();
                Engine::<G>::transform(engine, &mut batch, None, m, &table).unwrap();
                seconds.push(start.elapsed().as_secs_f64());
            }
            seconds.sort_by(f64::total_cmp);
            let pairs = (m as f64) * (n / 2) as f64;
            println!("{} 2^{m}: median {:.3} s ({:.3} to {:.3}), {:.2} million pairs per second", G::NAME, seconds[1], seconds[0], seconds[2], pairs / seconds[1] / 1e6);
        }
        let mut engine = crate::gpu::Transformer::open(1 << 20).unwrap();
        time::<G1>(&mut engine, 20);
        time::<G2>(&mut engine, 19);
        engine.close().unwrap();
    }

    #[test]
    fn a_size_that_does_not_fit_is_refused() {
        let mut engine = CpuEngine { threads: 1, capacity: 2 };
        let points = MemoryPoints::<G1>(Mutex::new(vec![G1::generator(); 32]));
        assert!(matches!(lagrange(5, &points, &points, &points, &mut engine, 1), Err(Error::Io(_))));
    }

    #[test]
    fn the_points_of_a_file_are_read_and_written_in_runs() {
        let path = std::env::temp_dir().join(format!("ptau-native-lagrange-unit-{}", std::process::id()));
        let file = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        let points = some_points::<G1>(3 * PIECE_POINTS / 2 + 5, 1, &[1]);
        let n = points.len();
        for threads in [1, 4] {
            let list = FilePoints { file: &file, base: 7, points: n as u64, threads };
            Points::<G1>::write_runs(&list, 0, 0, n, &points).unwrap();
            let mut all = vec![G1::generator(); n + 3];
            Points::<G1>::read_runs(&list, 0, 0, n + 3, &mut all).unwrap();
            assert!(same::<G1>(&all[..n], &points) && all[n..].iter().all(G1::is_infinity));
            // runs of 3 points every 10, from point 4, and back
            let mut runs = vec![G1::generator(); 3 * 20];
            Points::<G1>::read_runs(&list, 4, 10, 3, &mut runs).unwrap();
            for (r, run) in runs.chunks(3).enumerate() {
                assert!(same::<G1>(run, &points[4 + 10 * r..4 + 10 * r + 3]));
            }
            let other = some_points::<G1>(60, 9, &[]);
            Points::<G1>::write_runs(&list, 4, 10, 3, &other).unwrap();
            Points::<G1>::read_runs(&list, 0, 0, n, &mut all[..n]).unwrap();
            for i in 0..n {
                let (r, at) = ((i.wrapping_sub(4)) / 10, (i.wrapping_sub(4)) % 10);
                let expected = if i >= 4 && r < 20 && at < 3 { other[3 * r + at] } else { points[i] };
                assert!(G1::equal(&all[i], &expected), "point {i}");
            }
        }
        // a coordinate that is not smaller than p is an error of the file, with its place
        file.write_all_at(&[0xff; 48], 7 + 96 * 9).unwrap();
        let list = FilePoints { file: &file, base: 7, points: n as u64, threads: 2 };
        let mut all = vec![G1::generator(); n];
        match Points::<G1>::read_runs(&list, 0, 0, n, &mut all) {
            Err(Error::Io(e)) => assert!(e.to_string().starts_with("point 9 of a list"), "{e}"),
            other => panic!("{other:?}"),
        }
        // points of G2, with the point at infinity among them
        let points = some_points::<G2>(21, 2, &[0, 13]);
        let list = FilePoints { file: &file, base: 3, points: 21, threads: 3 };
        Points::<G2>::write_runs(&list, 0, 0, 21, &points).unwrap();
        let mut all = vec![G2::generator(); 24];
        Points::<G2>::read_runs(&list, 0, 0, 24, &mut all).unwrap();
        assert!(same::<G2>(&all[..21], &points) && G2::is_infinity(&all[13]) && all[21..].iter().all(G2::is_infinity));
        std::fs::remove_file(&path).unwrap();
    }
}
