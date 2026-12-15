//! Checks sections 12 to 15 of a prepared `.ptau` file of BLS12-381 against sections 2 to 5, with
//! bounded memory and without a transform:
//!
//!     lagrange-check <prepared.ptau> [first size, as a power of two] [points at a time] [threads]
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
//! Only blst is used: its field, its points and its multi-scalar multiplication. Nothing is
//! shared with the program that prepares the file.

use blst::*;
use std::fs::File;
use std::io::Read;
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
    /// A point from its bytes in the file: numbers below p that are not all zero, which is the
    /// point at infinity, and with `validate` a point of the curve in the group of order r.
    fn decode(bytes: &[u8], validate: bool) -> Result<Self::Affine, &'static str>;
    fn msm(points: &[Self::Affine], scalars: &[u8]) -> Self::Point;
    fn zero() -> Self::Point;
    fn add(a: &Self::Point, b: &Self::Point) -> Self::Point;
    fn equal(a: &Self::Point, b: &Self::Point) -> bool;
}

const INFINITY: &str = "a point is the point at infinity";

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
    fn decode(bytes: &[u8], validate: bool) -> Result<blst_p1_affine, &'static str> {
        let point = blst_p1_affine { x: fp(&bytes[..48])?, y: fp(&bytes[48..])? };
        if bytes.iter().all(|b| *b == 0) {
            return Err(INFINITY);
        }
        if !validate {
            return Ok(point);
        }
        // SAFETY: the pointer is to an initialized point; blst only reads its coordinates.
        if !unsafe { blst_p1_affine_on_curve(&point) } {
            return Err("a point is not on the curve");
        }
        // SAFETY: as above.
        if !unsafe { blst_p1_affine_in_g1(&point) } {
            return Err("a point is not in the group");
        }
        Ok(point)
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
    fn decode(bytes: &[u8], validate: bool) -> Result<blst_p2_affine, &'static str> {
        let x = blst_fp2 { fp: [fp(&bytes[..48])?, fp(&bytes[48..96])?] };
        let y = blst_fp2 { fp: [fp(&bytes[96..144])?, fp(&bytes[144..])?] };
        let point = blst_p2_affine { x, y };
        if bytes.iter().all(|b| *b == 0) {
            return Err(INFINITY);
        }
        if !validate {
            return Ok(point);
        }
        // SAFETY: the pointer is to an initialized point; blst only reads its coordinates.
        if !unsafe { blst_p2_affine_on_curve(&point) } {
            return Err("a point is not on the curve");
        }
        // SAFETY: as above.
        if !unsafe { blst_p2_affine_in_g2(&point) } {
            return Err("a point is not in the group");
        }
        Ok(point)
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

/// How the points are read: `chunk` at a time, on `threads` threads.
struct Reader<'a> {
    file: &'a File,
    chunk: usize,
    threads: usize,
}

/// `sum_j s_j P_j` for the `count` points of the file from the byte `at` on, where `scalars`
/// fills the 32-byte numbers of the points `first..first + n` of the list. The points are
/// validated if `validate` says so.
fn sum<G: Group>(reader: &Reader, at: u64, count: u64, what: &str, validate: bool, scalars: &(dyn Fn(u64, &mut [u8]) + Sync)) -> Result<G::Point, String> {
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
                            points.push(G::decode(bytes, validate).map_err(|why| format!("{what}: point {}: {why}", first + i as u64))?);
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
        total = G::add(&total, &G::msm(&points, numbers));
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
fn check_size<G: Group>(reader: &Reader, pair: &Pair, k: u32, validate_source: bool) -> Result<bool, String> {
    let Pair { name, source, stored, lagrange } = *pair;
    let n = 1u64 << k;
    let mut random = [0u8; 32];
    File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random[..31])).map_err(|e| e.to_string())?;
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
    let left = sum::<G>(reader, lagrange + (n - 1) * G::BYTES as u64, n, &format!("{name}, size 2^{k}"), true, &|first, out: &mut [u8]| {
        let mut value = power(&c, &[first]);
        for out in out.as_chunks_mut::<32>().0 {
            bytes_of(&value, out);
            value = mul(&value, &c);
        }
    })?;
    // (1 - c^n) / (n (1 - c w^(-i))) for the points of the ceremony, with one inversion for the run
    let right = sum::<G>(reader, source, n.min(stored), name, validate_source, &|first, out: &mut [u8]| {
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
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).ok_or("usage: lagrange-check <prepared.ptau> [first size, as a power of two] [points at a time] [threads]")?;
    let first_size: u32 = args.get(2).map_or(Ok(0), |v| v.parse()).map_err(|_| "the first size is not a number")?;
    let chunk: usize = args.get(3).map_or(Ok(1 << 22), |v| v.parse()).map_err(|_| "the number of points is not a number")?;
    if chunk == 0 {
        return Err("the number of points at a time is zero".into());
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
    println!("{path}: power {power}, {threads} threads, {chunk} points at a time");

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
                check_size::<G2>(&Reader { file: &file, chunk: (chunk / 2).max(1), threads }, &pair, k, k == top)?
            } else {
                check_size::<G1>(&Reader { file: &file, chunk, threads }, &pair, k, k == top)?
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
