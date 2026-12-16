//! Checks sections 12 to 15 of a prepared `.ptau` file of BLS12-381 against sections 2 to 5, with
//! bounded memory and without a transform:
//!
//!     lagrange-check <prepared.ptau> [--gpu] [first size, as a power of two] [points at a time] [threads]
//!
//! For `n = 2^k` points `T_i` the Lagrange points are `L_u = (1/n) sum_i w^(-i u) T_i`, with `w`
//! the root of unity of order `n`. For any `c`,
//!
//!     sum_u c^u L_u = sum_i r_i T_i,    r_i = (1 - c^n) / (n (1 - c w^(-i)))
//!
//! because `sum_u (c w^(-i))^u` is a geometric sum and `w^(-i n) = 1`. If the stored points are
//! not the Lagrange points, the two sides are different polynomials in `c` of degree below `n`
//! with coefficients in a group of prime order `r`, and they agree on at most `n - 1` values of
//! `c`: `c` is drawn below `2^248`, so the check passes with probability below `n / 2^248`. That
//! needs every point in the group of order `r`, so every point of the eight sections is
//! validated too. The point at infinity is refused, as it is in a contribution.
//!
//! Sections 2 to 5 are taken as they are in the file: that they are the points of the ceremony
//! is for `snarkjs powersoftau verify` to say, on the file that was prepared.
//!
//! On the CPU only blst is used: its field, its points and its multi-scalar multiplication,
//! and nothing is shared with the program that prepares the file. With `--gpu` each sum is
//! made of products that the GPU computes, with the code of a contribution (`Device::apply`),
//! which validates the points too; the CPU adds them, and computes one product in 1024 again.

use blst::*;
#[cfg(feature = "gpu")]
use ptau_native::{curve, gpu};
use std::fs::File;
use std::os::unix::fs::FileExt;

const P_LE: [u64; 6] = [0xb9feffffffffaaab, 0x1eabfffeb153ffff, 0x6730d2a0f6b0f624, 0x64774b84f38512bf, 0x4b1ba7b6434bacd7, 0x1a0111ea397fe69a];
const R_LE: [u64; 4] = [0xffffffff00000001, 0x53bda402fffe5bfe, 0x3339d80809a1d805, 0x73eda753299d7d48];

fn fr(v: u64) -> blst_fr {
    let mut out = blst_fr::default();
    // SAFETY: blst reads four limbs from the array.
    unsafe { blst_fr_from_uint64(&mut out, [v, 0, 0, 0].as_ptr()) };
    out
}
fn mul(a: &blst_fr, b: &blst_fr) -> blst_fr {
    let mut out = blst_fr::default();
    // SAFETY: the three pointers are to initialized `blst_fr` values.
    unsafe { blst_fr_mul(&mut out, a, b) };
    out
}
fn sub(a: &blst_fr, b: &blst_fr) -> blst_fr {
    let mut out = blst_fr::default();
    // SAFETY: the three pointers are to initialized `blst_fr` values.
    unsafe { blst_fr_sub(&mut out, a, b) };
    out
}
fn inverse(a: &blst_fr) -> blst_fr {
    let mut out = blst_fr::default();
    // SAFETY: both pointers are to initialized `blst_fr` values.
    unsafe { blst_fr_eucl_inverse(&mut out, a) };
    out
}
fn is_zero(a: &blst_fr) -> bool {
    a.l == [0; 4]
}
/// `a^e` for an exponent of little-endian 64-bit words.
fn power(a: &blst_fr, e: &[u64]) -> blst_fr {
    let mut out = fr(1);
    for bit in (0..64 * e.len()).rev() {
        out = mul(&out, &out);
        if (e[bit / 64] >> (bit % 64)) & 1 == 1 {
            out = mul(&out, a);
        }
    }
    out
}
fn bytes_of(a: &blst_fr, out: &mut [u8]) {
    let mut scalar = blst_scalar::default();
    // SAFETY: both pointers are to initialized values of the types blst expects.
    unsafe { blst_scalar_from_fr(&mut scalar, a) };
    out.copy_from_slice(&scalar.b);
}
/// The root of unity of order `2^k` of snarkjs: `5^((r - 1) / 2^k)`.
fn root(k: u32) -> blst_fr {
    // (r - 1) / 2^32
    let t = [(R_LE[0] >> 32) | (R_LE[1] << 32), (R_LE[1] >> 32) | (R_LE[2] << 32), (R_LE[2] >> 32) | (R_LE[3] << 32), R_LE[3] >> 32];
    let mut w = power(&fr(5), &t);
    for _ in k..32 {
        w = mul(&w, &w);
    }
    w
}

/// What the check needs of a group.
trait Group {
    type Affine: Copy + Send + Sync;
    type Point: Copy;
    const BYTES: usize;
    /// The same group in the library, whose points the device takes.
    #[cfg(feature = "gpu")]
    type Device: curve::Group<Affine = Self::Affine>;
    /// A point from its bytes in the file: numbers below p that are not all zero, which is the
    /// point at infinity.
    fn decode(bytes: &[u8]) -> Result<Self::Affine, &'static str>;
    /// Whether the point is of the curve and in the group of order r.
    fn validate(point: &Self::Affine) -> Result<(), &'static str>;
    fn msm(points: &[Self::Affine], scalars: &[u8]) -> Self::Point;
    /// The sum of the points.
    #[cfg(feature = "gpu")]
    fn sum(points: &[Self::Affine]) -> Self::Point;
    /// Whether `product` is the point of the group of order r times the 32-byte number.
    #[cfg(feature = "gpu")]
    fn is_product(point: &Self::Affine, scalar: &[u8], product: &Self::Affine) -> bool;
    fn zero() -> Self::Point;
    fn add(a: &Self::Point, b: &Self::Point) -> Self::Point;
    fn equal(a: &Self::Point, b: &Self::Point) -> bool;
}

const INFINITY: &str = "a point is the point at infinity";
const NOT_ON_CURVE: &str = "a point is not on the curve";
const NOT_IN_GROUP: &str = "a point is not in the group";
/// With the GPU, the CPU computes one product in this many again.
#[cfg(feature = "gpu")]
const CHECK_STRIDE: usize = 1024;

fn fp(bytes: &[u8]) -> Result<blst_fp, &'static str> {
    let mut l = [0u64; 6];
    for (limb, chunk) in l.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    // below p, as numbers of six words, highest first
    if l.iter().rev().cmp(P_LE.iter().rev()) != std::cmp::Ordering::Less {
        return Err("a coordinate is not smaller than p");
    }
    Ok(blst_fp { l })
}

struct G1;
struct G2;

impl Group for G1 {
    type Affine = blst_p1_affine;
    type Point = blst_p1;
    const BYTES: usize = 96;
    #[cfg(feature = "gpu")]
    type Device = curve::G1;
    fn decode(bytes: &[u8]) -> Result<blst_p1_affine, &'static str> {
        let point = blst_p1_affine { x: fp(&bytes[..48])?, y: fp(&bytes[48..])? };
        if bytes.iter().all(|b| *b == 0) {
            return Err(INFINITY);
        }
        Ok(point)
    }
    fn validate(point: &blst_p1_affine) -> Result<(), &'static str> {
        // SAFETY: the pointer is to an initialized point; blst only reads its coordinates.
        if !unsafe { blst_p1_affine_on_curve(point) } {
            return Err(NOT_ON_CURVE);
        }
        // SAFETY: as above.
        if !unsafe { blst_p1_affine_in_g1(point) } {
            return Err(NOT_IN_GROUP);
        }
        Ok(())
    }
    #[cfg(feature = "gpu")]
    fn sum(points: &[blst_p1_affine]) -> blst_p1 {
        if points.is_empty() {
            return blst_p1::default();
        }
        points.add()
    }
    #[cfg(feature = "gpu")]
    fn is_product(point: &blst_p1_affine, scalar: &[u8], product: &blst_p1_affine) -> bool {
        assert_eq!(scalar.len(), 32);
        let (mut whole, mut out, mut affine) = (blst_p1::default(), blst_p1::default(), blst_p1_affine::default());
        // SAFETY: blst reads 255 bits of the 32 bytes of the number, and every other pointer is
        // to an initialized point.
        unsafe {
            blst_p1_from_affine(&mut whole, point);
            blst_p1_mult(&mut out, &whole, scalar.as_ptr(), 255);
            blst_p1_to_affine(&mut affine, &out);
            blst_p1_affine_is_equal(&affine, product)
        }
    }
    fn msm(points: &[blst_p1_affine], scalars: &[u8]) -> blst_p1 {
        if points.is_empty() {
            return blst_p1::default();
        }
        points.mult(scalars, 255)
    }
    fn zero() -> blst_p1 {
        blst_p1::default()
    }
    fn add(a: &blst_p1, b: &blst_p1) -> blst_p1 {
        let mut out = blst_p1::default();
        // SAFETY: the three pointers are to initialized points.
        unsafe { blst_p1_add_or_double(&mut out, a, b) };
        out
    }
    fn equal(a: &blst_p1, b: &blst_p1) -> bool {
        // SAFETY: both pointers are to initialized points.
        unsafe { blst_p1_is_equal(a, b) }
    }
}

impl Group for G2 {
    type Affine = blst_p2_affine;
    type Point = blst_p2;
    const BYTES: usize = 192;
    #[cfg(feature = "gpu")]
    type Device = curve::G2;
    fn decode(bytes: &[u8]) -> Result<blst_p2_affine, &'static str> {
        let x = blst_fp2 { fp: [fp(&bytes[..48])?, fp(&bytes[48..96])?] };
        let y = blst_fp2 { fp: [fp(&bytes[96..144])?, fp(&bytes[144..])?] };
        if bytes.iter().all(|b| *b == 0) {
            return Err(INFINITY);
        }
        Ok(blst_p2_affine { x, y })
    }
    fn validate(point: &blst_p2_affine) -> Result<(), &'static str> {
        // SAFETY: the pointer is to an initialized point; blst only reads its coordinates.
        if !unsafe { blst_p2_affine_on_curve(point) } {
            return Err(NOT_ON_CURVE);
        }
        // SAFETY: as above.
        if !unsafe { blst_p2_affine_in_g2(point) } {
            return Err(NOT_IN_GROUP);
        }
        Ok(())
    }
    #[cfg(feature = "gpu")]
    fn sum(points: &[blst_p2_affine]) -> blst_p2 {
        if points.is_empty() {
            return blst_p2::default();
        }
        points.add()
    }
    #[cfg(feature = "gpu")]
    fn is_product(point: &blst_p2_affine, scalar: &[u8], product: &blst_p2_affine) -> bool {
        assert_eq!(scalar.len(), 32);
        let (mut whole, mut out, mut affine) = (blst_p2::default(), blst_p2::default(), blst_p2_affine::default());
        // SAFETY: blst reads 255 bits of the 32 bytes of the number, and every other pointer is
        // to an initialized point.
        unsafe {
            blst_p2_from_affine(&mut whole, point);
            blst_p2_mult(&mut out, &whole, scalar.as_ptr(), 255);
            blst_p2_to_affine(&mut affine, &out);
            blst_p2_affine_is_equal(&affine, product)
        }
    }
    fn msm(points: &[blst_p2_affine], scalars: &[u8]) -> blst_p2 {
        if points.is_empty() {
            return blst_p2::default();
        }
        points.mult(scalars, 255)
    }
    fn zero() -> blst_p2 {
        blst_p2::default()
    }
    fn add(a: &blst_p2, b: &blst_p2) -> blst_p2 {
        let mut out = blst_p2::default();
        // SAFETY: the three pointers are to initialized points.
        unsafe { blst_p2_add_or_double(&mut out, a, b) };
        out
    }
    fn equal(a: &blst_p2, b: &blst_p2) -> bool {
        // SAFETY: both pointers are to initialized points.
        unsafe { blst_p2_is_equal(a, b) }
    }
}

/// The points of a part of a chunk.
type Part<G> = Result<Vec<<G as Group>::Affine>, String>;

/// What multiplies the points by their numbers.
enum Engine {
    Cpu,
    #[cfg(feature = "gpu")]
    Gpu(gpu::Device),
}

/// `sum_j s_j P_j` with the products of the device, which validates the points as it multiplies
/// them. `first` is the place of the first point in its list, for the errors.
#[cfg(feature = "gpu")]
fn on_device<G: Group>(device: &mut gpu::Device, points: &[G::Affine], numbers: &[u8], what: &str, first: u64, threads: usize) -> Result<G::Point, String> {
    let n = points.len();
    let mut products = points.to_vec();
    device.scalars()[..n * 32].copy_from_slice(numbers);
    if let Some((i, why)) = device.apply::<G::Device>(points, &mut products).map_err(|e| e.to_string())? {
        let why = match why {
            curve::PointError::Infinity => INFINITY,
            curve::PointError::NotOnCurve => NOT_ON_CURVE,
            curve::PointError::NotInSubgroup => NOT_IN_GROUP,
        };
        return Err(format!("{what}: point {}: {why}", first + i as u64));
    }
    checked_sum::<G>(points, numbers, &products, what, first, threads)
}

/// The sum of the products of the device, once the CPU has computed one product in
/// `CHECK_STRIDE` again, from a random first one, and validated its point.
#[cfg(feature = "gpu")]
fn checked_sum<G: Group>(points: &[G::Affine], numbers: &[u8], products: &[G::Affine], what: &str, first: u64, threads: usize) -> Result<G::Point, String> {
    let mut drawn = [0u8; 8];
    getrandom::fill(&mut drawn).map_err(|e| e.to_string())?;
    let start = (u64::from_le_bytes(drawn) % points.len().min(CHECK_STRIDE) as u64) as usize;
    spot_check::<G>(points, numbers, products, start, threads).map_err(|(i, why)| format!("{what}: point {}: {why}", first + i as u64))?;
    Ok(G::sum(products))
}

/// What the CPU computes again of the products of the device: the product of the point `start`
/// and of every `CHECK_STRIDE`-th point after it, and whether those points are valid. Returns
/// the first point that the device got wrong.
#[cfg(feature = "gpu")]
fn spot_check<G: Group>(points: &[G::Affine], numbers: &[u8], products: &[G::Affine], start: usize, threads: usize) -> Result<(), (usize, String)> {
    let picked: Vec<usize> = (start..points.len()).step_by(CHECK_STRIDE).collect();
    let look = |picked: &[usize]| -> Result<(), (usize, String)> {
        for &i in picked {
            G::validate(&points[i]).map_err(|why| (i, format!("{why}, and the GPU took it")))?;
            if !G::is_product(&points[i], &numbers[32 * i..32 * i + 32], &products[i]) {
                return Err((i, "the GPU and the CPU do not agree on its product".into()));
            }
        }
        Ok(())
    };
    let look = &look;
    // the parts are in the order of the points, so the first error is of the first such point
    std::thread::scope(|scope| {
        let handles: Vec<_> = picked.chunks(picked.len().div_ceil(threads).max(1)).map(|part| scope.spawn(move || look(part))).collect();
        handles.into_iter().try_for_each(|h| h.join().expect("a thread panicked"))
    })
}

/// How the points are read: `chunk` at a time, on `threads` threads.
struct Reader<'a> {
    file: &'a File,
    chunk: usize,
    threads: usize,
}

/// `sum_j s_j P_j` for the `count` points of the file from the byte `at` on, where `scalars`
/// fills the 32-byte numbers of the points `first..first + n` of the list. The points are
/// validated if `validate` says so.
fn sum<G: Group>(reader: &Reader, engine: &mut Engine, at: u64, count: u64, what: &str, validate: bool, scalars: &(dyn Fn(u64, &mut [u8]) + Sync)) -> Result<G::Point, String> {
    // the device validates every point it multiplies
    let validate = validate && matches!(engine, Engine::Cpu);
    let Reader { file, chunk, threads } = *reader;
    let mut total = G::zero();
    let mut done = 0u64;
    let mut bytes = vec![0u8; chunk * G::BYTES];
    let mut numbers = vec![0u8; chunk * 32];
    while done < count {
        let n = (count - done).min(chunk as u64) as usize;
        let (bytes, numbers) = (&mut bytes[..n * G::BYTES], &mut numbers[..n * 32]);
        file.read_exact_at(bytes, at + done * G::BYTES as u64).map_err(|e| format!("{what}: {e}"))?;
        let per_thread = n.div_ceil(threads).max(1);
        let parts: Vec<Part<G>> = std::thread::scope(|scope| {
            let handles: Vec<_> = bytes
                .chunks(per_thread * G::BYTES)
                .zip(numbers.chunks_mut(per_thread * 32))
                .enumerate()
                .map(|(part, (bytes, numbers))| {
                    scope.spawn(move || {
                        let first = done + (part * per_thread) as u64;
                        scalars(first, numbers);
                        let mut points = Vec::with_capacity(per_thread);
                        for (i, bytes) in bytes.chunks_exact(G::BYTES).enumerate() {
                            let point = G::decode(bytes).and_then(|point| if validate { G::validate(&point).map(|()| point) } else { Ok(point) });
                            points.push(point.map_err(|why| format!("{what}: point {}: {why}", first + i as u64))?);
                        }
                        Ok(points)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect()
        });
        let mut points = Vec::with_capacity(n);
        for part in parts {
            points.extend_from_slice(&part?);
        }
        let part = match engine {
            Engine::Cpu => G::msm(&points, numbers),
            #[cfg(feature = "gpu")]
            Engine::Gpu(device) => on_device::<G>(device, &points, numbers, what, done, threads)?,
        };
        total = G::add(&total, &part);
        done += n as u64;
    }
    Ok(total)
}

/// A section of the ceremony and the section of its Lagrange points: where each starts in the
/// file, and how many points the first has. A size with more points than that takes the missing
/// ones as the point at infinity, which adds nothing.
struct Pair<'a> {
    name: &'a str,
    source: u64,
    stored: u64,
    lagrange: u64,
}

/// The check of one size of one section. The Lagrange points are validated; the points of the
/// source only if `validate_source` says so: once is enough for a section.
fn check_size<G: Group>(reader: &Reader, engine: &mut Engine, pair: &Pair, k: u32, validate_source: bool) -> Result<bool, String> {
    let Pair { name, source, stored, lagrange } = *pair;
    let n = 1u64 << k;
    let mut random = [0u8; 32];
    getrandom::fill(&mut random[..31]).map_err(|e| e.to_string())?;
    let mut c = blst_fr::default();
    // SAFETY: both pointers are to initialized values of the types blst expects.
    unsafe { blst_fr_from_scalar(&mut c, &blst_scalar { b: random }) }; // below 2^248
    let c_to_n = power(&c, &[n]);
    let numerator = mul(&sub(&fr(1), &c_to_n), &inverse(&fr(n)));
    let inverse_root = inverse(&root(k));
    if is_zero(&numerator) {
        return Err("the random number is a root of unity: run again".into());
    }

    // c^u for the Lagrange points
    let left = sum::<G>(reader, engine, lagrange + (n - 1) * G::BYTES as u64, n, &format!("{name}, size 2^{k}"), true, &|first, out: &mut [u8]| {
        let mut value = power(&c, &[first]);
        for out in out.as_chunks_mut::<32>().0 {
            bytes_of(&value, out);
            value = mul(&value, &c);
        }
    })?;
    // (1 - c^n) / (n (1 - c w^(-i))) for the points of the ceremony, with one inversion for the run
    let right = sum::<G>(reader, engine, source, n.min(stored), name, validate_source, &|first, out: &mut [u8]| {
        let mut power_of_root = power(&inverse_root, &[first]);
        let mut denominators = Vec::with_capacity(out.len() / 32);
        let mut products = Vec::with_capacity(out.len() / 32);
        let mut product = fr(1);
        for _ in 0..out.len() / 32 {
            let d = sub(&fr(1), &mul(&c, &power_of_root));
            assert!(!is_zero(&d), "the random number is a root of unity");
            products.push(product);
            product = mul(&product, &d);
            denominators.push(d);
            power_of_root = mul(&power_of_root, &inverse_root);
        }
        let mut inverse_of_rest = inverse(&product);
        for i in (0..denominators.len()).rev() {
            let one_over_d = mul(&inverse_of_rest, &products[i]);
            inverse_of_rest = mul(&inverse_of_rest, &denominators[i]);
            bytes_of(&mul(&numerator, &one_over_d), &mut out[32 * i..32 * i + 32]);
        }
    })?;
    Ok(G::equal(&left, &right))
}

fn run() -> Result<bool, String> {
    let mut args: Vec<String> = std::env::args().collect();
    let with_gpu = args.iter().any(|a| a == "--gpu");
    args.retain(|a| a != "--gpu");
    let path = args.get(1).ok_or("usage: lagrange-check <prepared.ptau> [--gpu] [first size, as a power of two] [points at a time] [threads]")?;
    let first_size: u32 = args.get(2).map_or(Ok(0), |v| v.parse()).map_err(|_| "the first size is not a number")?;
    let chunk: usize = args.get(3).map_or(Ok(1 << 22), |v| v.parse()).map_err(|_| "the number of points is not a number")?;
    if chunk == 0 || u32::try_from(chunk).is_err() {
        return Err("the number of points at a time is zero or does not fit in 32 bits".into());
    }
    if with_gpu && !cfg!(feature = "gpu") {
        return Err("this program was built without the GPU backend (build it with `--features gpu`)".into());
    }
    let threads: usize = match args.get(4) {
        Some(v) => v.parse().ok().filter(|n| *n > 0).ok_or("the number of threads is not a positive number")?,
        None => std::thread::available_parallelism().map_or(1, |n| n.get()),
    };
    let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    let read = |at: u64, n: usize| -> Result<Vec<u8>, String> {
        let mut bytes = vec![0u8; n];
        file.read_exact_at(&mut bytes, at).map_err(|e| format!("{path}: {e}"))?;
        Ok(bytes)
    };
    let start = read(0, 12)?;
    if &start[..4] != b"ptau" {
        return Err("not a .ptau file".into());
    }
    let mut sections = std::collections::BTreeMap::new();
    let mut at = 12u64;
    for _ in 0..u32::from_le_bytes(start[8..12].try_into().unwrap()) {
        let head = read(at, 12)?;
        let id = u32::from_le_bytes(head[..4].try_into().unwrap());
        let size = u64::from_le_bytes(head[4..].try_into().unwrap());
        if size > length - at - 12 || sections.insert(id, (at + 12, size)).is_some() {
            return Err(format!("section {id} is repeated or does not fit in the file"));
        }
        at += 12 + size;
    }
    let (header, header_size) = *sections.get(&1).ok_or("no header")?;
    let header = read(header, header_size as usize)?;
    if header.len() != 60 || header[..4] != 48u32.to_le_bytes() || header[4..52].as_chunks::<8>().0.iter().zip(P_LE).any(|(a, b)| *a != b.to_le_bytes()) {
        return Err("not a ceremony of BLS12-381".into());
    }
    let power = u32::from_le_bytes(header[52..56].try_into().unwrap());
    if !(1..=28).contains(&power) || header[56..60] != header[52..56] {
        return Err("a power that is not supported, or a reduced file".into());
    }
    #[cfg(feature = "gpu")]
    let mut engine = if with_gpu { Engine::Gpu(gpu::Device::open(chunk).map_err(|e| e.to_string())?) } else { Engine::Cpu };
    #[cfg(not(feature = "gpu"))]
    let mut engine = Engine::Cpu;
    println!("{path}: power {power}, {threads} threads, {chunk} points at a time{}", if with_gpu { ", products on the GPU" } else { "" });

    let big = 1u64 << power;
    let mut good = true;
    for (index, name, g2, stored) in [(0u32, "tauG1", false, 2 * big - 1), (1, "tauG2", true, big), (2, "alphaTauG1", false, big), (3, "betaTauG1", false, big)] {
        let bytes: u64 = if g2 { 192 } else { 96 };
        let top = power + u32::from(index == 0);
        let (source, source_size) = *sections.get(&(2 + index)).ok_or(format!("no section {}", 2 + index))?;
        let (lagrange, lagrange_size) = *sections.get(&(12 + index)).ok_or(format!("no section {}", 12 + index))?;
        if source_size != stored * bytes || lagrange_size != ((2u64 << top) - 1) * bytes {
            return Err(format!("{name}: a section of another size"));
        }
        // the largest size takes every point of the source: it comes first and validates them
        for k in (first_size.min(top)..=top).rev() {
            let started = std::time::Instant::now();
            let pair = Pair { name, source, stored, lagrange };
            let equal = if g2 {
                check_size::<G2>(&Reader { file: &file, chunk: (chunk / 2).max(1), threads }, &mut engine, &pair, k, k == top)?
            } else {
                check_size::<G1>(&Reader { file: &file, chunk, threads }, &mut engine, &pair, k, k == top)?
            };
            println!("{name}: size 2^{k}: {} ({:.1} s)", if equal { "ok" } else { "NOT THE LAGRANGE POINTS" }, started.elapsed().as_secs_f64());
            good &= equal;
        }
    }
    Ok(good)
}

fn main() {
    match run() {
        Ok(true) => println!("Lagrange sections ok"),
        Ok(false) => {
            println!("LAGRANGE SECTIONS NOT VALID");
            std::process::exit(1);
        }
        Err(why) => {
            eprintln!("error: {why}");
            std::process::exit(2);
        }
    }
}

#[cfg(all(test, feature = "gpu"))]
mod tests {
    use super::*;

    /// `count` points of the group, the multiples 1, 2, ... of the generator, with numbers
    /// and their products computed by blst.
    fn products(count: usize) -> (Vec<blst_p1_affine>, Vec<u8>, Vec<blst_p1_affine>) {
        let (mut points, mut numbers, mut products) = (Vec::new(), Vec::new(), Vec::new());
        // SAFETY: blst returns a pointer to a static constant.
        let generator = unsafe { *blst_p1_generator() };
        let mut point = generator;
        let mut number = fr(3);
        for _ in 0..count {
            let mut bytes = [0u8; 32];
            bytes_of(&number, &mut bytes);
            let (mut affine, mut product, mut product_affine) = (blst_p1_affine::default(), blst_p1::default(), blst_p1_affine::default());
            // SAFETY: blst reads 255 bits of the 32 bytes, and every other pointer is to an
            // initialized point.
            unsafe {
                blst_p1_to_affine(&mut affine, &point);
                blst_p1_mult(&mut product, &point, bytes.as_ptr(), 255);
                blst_p1_to_affine(&mut product_affine, &product);
                blst_p1_add_or_double(&mut point, &point.clone(), &generator);
            }
            points.push(affine);
            numbers.extend_from_slice(&bytes);
            products.push(product_affine);
            number = mul(&number, &fr(7));
        }
        (points, numbers, products)
    }

    /// The CPU looks at one product in 1024, from the first one it is given: a wrong product is
    /// found when it is one of those and not otherwise, so a run of 1024 wrong products is
    /// always found.
    #[test]
    fn the_spot_check_looks_at_one_product_in_1024() {
        let (points, numbers, good) = products(2053);
        for start in [0, 1, 476, 1023] {
            assert_eq!(spot_check::<G1>(&points, &numbers, &good, start, 3), Ok(()));
        }
        let wrong = 1500;
        let mut bad = good.clone();
        bad[wrong] = good[wrong + 1];
        for start in 0..1024 {
            let found = spot_check::<G1>(&points, &numbers, &bad, start, 1 + start % 5);
            if start == 476 {
                assert_eq!(found, Err((wrong, "the GPU and the CPU do not agree on its product".to_string())));
            } else {
                assert_eq!(found, Ok(()), "{start}");
            }
        }
        // 1024 wrong products in a row: found whatever the first one looked at
        let mut bad = good.clone();
        bad[1000..2024].copy_from_slice(&good[999..2023]);
        for start in 0..1024 {
            let (i, _) = spot_check::<G1>(&points, &numbers, &bad, start, 1 + start % 5).unwrap_err();
            assert!((1000..2024).contains(&i) && i % 1024 == start, "{start}: {i}");
        }
        // the last points, which are fewer than 1024
        let mut bad = good.clone();
        bad[2052] = good[0];
        assert_eq!(spot_check::<G1>(&points, &numbers, &bad, 4, 32).unwrap_err().0, 2052);
    }

    /// The sum of the products is given only after the spot check, and the first product that
    /// the CPU looks at is not always the same.
    #[test]
    fn the_products_are_added_after_the_spot_check() {
        let (points, numbers, good) = products(2053);
        let sum = checked_sum::<G1>(&points, &numbers, &good, "tauG1", 5000, 2).unwrap();
        assert!(G1::equal(&sum, &G1::msm(&points, &numbers)));
        // every product wrong: an error, with the place of the point in its list
        let mut bad = good.clone();
        bad[1..].copy_from_slice(&good[..2052]);
        bad[0] = good[2052];
        for _ in 0..8 {
            let why = checked_sum::<G1>(&points, &numbers, &bad, "tauG1", 5000, 3).unwrap_err();
            let place: u64 = why.strip_prefix("tauG1: point ").and_then(|rest| rest.strip_suffix(": the GPU and the CPU do not agree on its product")).unwrap().parse().unwrap();
            assert!((5000..6024).contains(&place), "{why}");
        }
        // right only where a check that starts at the first product looks: with a random start
        // it passes once in 1024
        let mut bad = bad.clone();
        for i in [0, 1024, 2048] {
            bad[i] = good[i];
        }
        let found = (0..16).filter(|_| checked_sum::<G1>(&points, &numbers, &bad, "tauG1", 0, 2).is_err()).count();
        assert!(found >= 14, "{found}");
    }

    /// A point that is not valid and that the device took is an error when the CPU looks at it.
    #[test]
    fn the_spot_check_validates_the_points_it_looks_at() {
        let (mut points, numbers, good) = products(CHECK_STRIDE + 2);
        // a point of the curve outside the group: x = 4 is the first with a square x^3 + 4
        let mut outside = None;
        for small in 1u64..100 {
            let (mut x, mut four, mut y) = (blst_fp::default(), blst_fp::default(), blst_fp::default());
            // SAFETY: blst reads six limbs from each array, and every other pointer is to an
            // initialized value of the type blst expects.
            unsafe {
                blst_fp_from_uint64(&mut x, [small, 0, 0, 0, 0, 0].as_ptr());
                blst_fp_from_uint64(&mut four, [4, 0, 0, 0, 0, 0].as_ptr());
                let mut cube = blst_fp::default();
                blst_fp_sqr(&mut cube, &x);
                blst_fp_mul(&mut cube, &cube, &x);
                blst_fp_add(&mut cube, &cube, &four);
                if blst_fp_sqrt(&mut y, &cube) && !blst_p1_affine_in_g1(&blst_p1_affine { x, y }) {
                    outside = Some(blst_p1_affine { x, y });
                    break;
                }
            }
        }
        points[CHECK_STRIDE + 1] = outside.unwrap();
        assert_eq!(spot_check::<G1>(&points, &numbers, &good, 1, 2), Err((CHECK_STRIDE + 1, "a point is not in the group, and the GPU took it".to_string())));
        assert_eq!(spot_check::<G1>(&points, &numbers, &good, 0, 2), Ok(()));
        points[CHECK_STRIDE].y = points[0].y;
        assert_eq!(spot_check::<G1>(&points, &numbers, &good, 0, 2), Err((CHECK_STRIDE, "a point is not on the curve, and the GPU took it".to_string())));
    }
}
