//! The device against the CPU: for the same points and scalars, the same products byte for byte
//! and the same refusals. A third multiplication, bit by bit on blst's additions, checks both.
//!
//! Run under the lock of the shared GPU: `flock /tmp/gpu.lock cargo test --release --features gpu --test gpu`.
#![cfg(feature = "gpu")]

use blst::{
    blst_p1, blst_p1_add_or_double, blst_p1_affine, blst_p1_from_affine, blst_p1_to_affine, blst_p2, blst_p2_add_or_double,
    blst_p2_affine, blst_p2_from_affine, blst_p2_to_affine,
};
use ptau_native::curve::{Group, PointError, Scalar, FR_BYTES, G1, G2};
use ptau_native::gpu::Device;
use ptau_native::rng::Rng;

const R_MINUS_1: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
const R: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

trait Slow: Group {
    /// The sum of two points, any two, by blst's complete addition.
    fn add(a: &Self::Affine, b: &Self::Affine) -> Self::Affine;
    /// A prime l that divides the cofactor, and the number of points of the curve without its
    /// factors l: a point times that number has an order that is a power of l.
    const SMALL_ORDERS: &'static [(u8, &'static str)];
}

impl Slow for G1 {
    fn add(a: &blst_p1_affine, b: &blst_p1_affine) -> blst_p1_affine {
        let (mut pa, mut pb, mut sum, mut out) = (blst_p1::default(), blst_p1::default(), blst_p1::default(), *a);
        // SAFETY: every pointer is to an initialized value of the type blst expects.
        unsafe {
            blst_p1_from_affine(&mut pa, a);
            blst_p1_from_affine(&mut pb, b);
            blst_p1_add_or_double(&mut sum, &pa, &pb);
            blst_p1_to_affine(&mut out, &sum);
        }
        out
    }

    const SMALL_ORDERS: &'static [(u8, &'static str)] = &[
        (3, "08ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaad955555555558e39"),
        (11, "3704612471307385e8f4b11c0f6f71e98ebcebf11641bde11e05f8de12635b461258dc05b269c8ff0a941963702343"),
    ];
}

impl Slow for G2 {
    fn add(a: &blst_p2_affine, b: &blst_p2_affine) -> blst_p2_affine {
        let (mut pa, mut pb, mut sum, mut out) = (blst_p2::default(), blst_p2::default(), blst_p2::default(), *a);
        // SAFETY: every pointer is to an initialized value of the type blst expects.
        unsafe {
            blst_p2_from_affine(&mut pa, a);
            blst_p2_from_affine(&mut pb, b);
            blst_p2_add_or_double(&mut sum, &pa, &pb);
            blst_p2_to_affine(&mut out, &sum);
        }
        out
    }

    const SMALL_ORDERS: &'static [(u8, &'static str)] = &[(
        13,
        "04005449cda731a7136c440a0c65b728ba1c1fa6b6708356f3b9bdc84396cab33907d71557a7d33677f5d45f7cedb8cfdac10ff1fc5b48d6461e907737d78e96568f2d18c750b4b3ca5c33c3fd8ff8a70629888281914529f4e3380941cfdd",
    )];
}

/// k times p for any point of the curve and any number k (big-endian), one bit at a time.
fn slow_mul<G: Slow>(p: &G::Affine, k_be: &[u8]) -> G::Affine {
    let mut acc = G::infinity();
    for byte in k_be {
        for bit in (0..8).rev() {
            acc = G::add(&acc, &acc);
            if (byte >> bit) & 1 == 1 {
                acc = G::add(&acc, p);
            }
        }
    }
    acc
}

fn lem<G: Group>(p: &G::Affine) -> Vec<u8> {
    let mut out = vec![0u8; G::POINT];
    G::to_lem(p, &mut out);
    out
}

fn scalar(hex_be: &str) -> Scalar {
    let bytes: [u8; FR_BYTES] = hex::decode(format!("{hex_be:0>64}")).unwrap().try_into().unwrap();
    Scalar::from_be_bytes(&bytes).expect("a number smaller than r")
}

/// `Device::apply` on these scalars, written where the device takes them from.
fn apply<G: Group>(device: &mut Device, points: &[G::Affine], scalars: &[u8], products: &mut [G::Affine]) -> Result<Option<(usize, PointError)>, ptau_native::gpu::Error> {
    assert_eq!(scalars.len(), points.len() * FR_BYTES);
    device.scalars()[..scalars.len()].copy_from_slice(scalars);
    device.apply::<G>(points, products)
}

/// The scalars as the device takes them: 32 little-endian bytes each.
fn device_scalars(scalars: &[Scalar]) -> Vec<u8> {
    scalars.iter().flat_map(|k| *k.to_le_bytes()).collect()
}

fn edge_scalars() -> Vec<Scalar> {
    let hex = [
        "0",
        "1",
        "2",
        "3",
        "ffffffff",
        "100000000",
        "ffffffffffffffff",
        "10000000000000000",
        "4000000000000000000000000000000000000000000000000000000000000000", // 2^254
        "5555555555555555555555555555555555555555555555555555555555555555",
        "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfefffffffeffffffff", // r - 2
        R_MINUS_1,
    ];
    hex.iter().map(|h| scalar(h)).collect()
}

fn rng(seed: u32) -> Rng {
    Rng::from_seed_words(&[seed, 2, 3, 4, 5, 6, 7, 8])
}

/// A point of the curve that is not in the group: nobody cleared its cofactor.
fn curve_point<G: Group>(counter: &mut u8) -> G::Affine {
    loop {
        *counter += 1;
        let mut x = vec![0u8; G::COORD];
        x[0] = *counter;
        if let Some(point) = G::point_with_x(&x, counter.is_multiple_of(2)) {
            return point;
        }
    }
}

/// A point whose order is the given small prime.
fn point_of_order<G: Slow>(order: u8, cofactor_hex: &str, counter: &mut u8) -> G::Affine {
    let k = hex::decode(cofactor_hex).unwrap();
    loop {
        let mut point = slow_mul::<G>(&curve_point::<G>(counter), &k);
        if G::is_infinity(&point) {
            continue;
        }
        // the order is a power of the prime: go down to the prime itself
        loop {
            let next = slow_mul::<G>(&point, &[order]);
            if G::is_infinity(&next) {
                return point;
            }
            point = next;
        }
    }
}

/// A point with the x of one point of the group and the y of another.
fn point_off_the_curve<G: Group>(rng: &mut Rng) -> G::Affine {
    let (a, b) = (lem::<G>(rng.point::<G>().point()), lem::<G>(rng.point::<G>().point()));
    let mixed = [&a[..G::COORD], &b[G::COORD..]].concat();
    G::from_lem(&mixed).unwrap()
}

fn products_equal_the_cpu<G: Slow>() {
    let mut rng = rng(1);
    let edges = edge_scalars().len();
    let n = 700;
    let mut points = vec![G::generator()];
    points.resize_with(n, || *rng.point::<G>().point());
    let mut scalars = edge_scalars();
    scalars.extend(edge_scalars()); // once for the generator and its neighbours, once more below
    scalars.resize_with(n, Scalar::zero);
    for k in &mut scalars[2 * edges..] {
        rng.scalar_into(k);
    }
    points[edges..2 * edges].fill(G::generator());

    let expected: Vec<G::Affine> = points.iter().zip(&scalars).map(|(p, k)| G::mul(&G::validate(p).unwrap(), k)).collect();
    let mut device = Device::open(1024).unwrap();
    let mut products = vec![G::infinity(); n];
    let refused = apply::<G>(&mut device, &points, &device_scalars(&scalars), &mut products).unwrap();
    assert_eq!(refused, None);
    for i in 0..n {
        assert_eq!(lem::<G>(&products[i]), lem::<G>(&expected[i]), "{} point {i}", G::NAME);
    }
    assert!(G::is_infinity(&products[0]), "a point times zero");
    assert!(G::equal(&products[edges + 1], &G::generator()), "the generator times one");

    // the third implementation, on the edge scalars and a few random ones
    for i in (0..2 * edges).chain(n - 8..n) {
        let mut k_be = *scalars[i].to_le_bytes();
        k_be.reverse();
        assert_eq!(lem::<G>(&slow_mul::<G>(&points[i], &k_be)), lem::<G>(&products[i]), "{} point {i}", G::NAME);
    }
    device.close().unwrap();
}

#[test]
fn products_equal_the_cpu_in_g1() {
    products_equal_the_cpu::<G1>();
}

#[test]
fn products_equal_the_cpu_in_g2() {
    products_equal_the_cpu::<G2>();
}

fn refusals_equal_the_cpu<G: Slow>() {
    let mut rng = rng(2);
    let mut counter = 0u8;
    let r = hex::decode(R).unwrap();
    let good = *rng.point::<G>().point();

    let mut bad: Vec<(String, G::Affine)> = Vec::new();
    for i in 0..4 {
        bad.push((format!("off the curve {i}"), point_off_the_curve::<G>(&mut rng)));
    }
    for i in 0..6 {
        let point = curve_point::<G>(&mut counter);
        // r times a point of the curve has an order that divides the cofactor
        bad.push((format!("r times a point of the curve {i}"), slow_mul::<G>(&point, &r)));
        bad.push((format!("on the curve {i}"), point));
    }
    for (order, cofactor) in G::SMALL_ORDERS {
        // with a point of small order the ladder of the device meets every special case of the
        // addition: the same point, its opposite and infinity
        let small = point_of_order::<G>(*order, cofactor, &mut counter);
        bad.push((format!("order {order}"), small));
        bad.push((format!("twice a point of order {order}"), G::add(&small, &small)));
        bad.push((format!("a point of the group plus one of order {order}"), G::add(&good, &small)));
    }

    let mut device = Device::open(64).unwrap();
    let one = device_scalars(&[scalar("1")]);
    for (name, point) in &bad {
        let expected = G::validate(point).err().unwrap_or_else(|| panic!("{}: the CPU accepts the point: {name}", G::NAME));
        assert_ne!(expected, PointError::Infinity, "{name}");
        let mut product = [G::generator()];
        let refused = apply::<G>(&mut device, &[*point], &one, &mut product).unwrap();
        assert_eq!(refused, Some((0, expected)), "{}: {name}", G::NAME);
        assert!(G::is_infinity(&product[0]), "{}: a refused point gives no product: {name}", G::NAME);
    }

    // in a batch, the lowest refused index is the one reported, whatever the reasons
    let off = bad[0].1;
    let outside = bad.last().unwrap().1;
    let scalars = device_scalars(&edge_scalars()[1..9]);
    let mut products = vec![G::infinity(); 8];
    type Refused = Option<(usize, PointError)>;
    let cases: [(&[G::Affine], Refused); 6] = [
        (&[good, good, good, off, good, outside, good, good], Some((3, PointError::NotOnCurve))),
        (&[good, outside, good, off, good, G::infinity(), good, good], Some((1, PointError::NotInSubgroup))),
        (&[good, good, G::infinity(), off, good, outside, good, good], Some((2, PointError::Infinity))),
        (&[G::infinity(), good, good, good, good, good, good, good], Some((0, PointError::Infinity))),
        (&[good, good, good, good, good, good, good, outside], Some((7, PointError::NotInSubgroup))),
        (&[good, good, good, good, good, good, good, good], None),
    ];
    for (points, expected) in cases {
        assert_eq!(apply::<G>(&mut device, points, &scalars, &mut products).unwrap(), expected, "{}", G::NAME);
    }
    device.close().unwrap();
}

#[test]
fn refusals_equal_the_cpu_in_g1() {
    refusals_equal_the_cpu::<G1>();
}

#[test]
fn refusals_equal_the_cpu_in_g2() {
    refusals_equal_the_cpu::<G2>();
}

/// The ladder of the device works for any factor below 2^255, and with r, r + 1 and r + 2 a point
/// of the group meets, in its last step, its opposite, nothing special, and itself. Here the
/// result of each special case of the addition is known exactly: infinity, P and 2P.
fn the_special_cases_of_the_addition<G: Slow>() {
    let mut rng = rng(6);
    let n = 30;
    let points: Vec<_> = (0..n).map(|_| *rng.point::<G>().point()).collect();
    let mut r_le = hex::decode(R).unwrap();
    r_le.reverse();
    let mut device = Device::open(n).unwrap();
    for (add, times) in [(0u8, 0u8), (1, 1), (2, 2)] {
        let mut k = r_le.clone();
        k[0] += add; // r ends in ...01: no carry
        let mut products = vec![G::generator(); n];
        assert_eq!(apply::<G>(&mut device, &points, &k.repeat(n), &mut products).unwrap(), None);
        for i in 0..n {
            assert_eq!(lem::<G>(&products[i]), lem::<G>(&slow_mul::<G>(&points[i], &[times])), "{} r + {add}, point {i}", G::NAME);
        }
    }
    device.close().unwrap();
}

#[test]
fn the_special_cases_of_the_addition_in_g1() {
    the_special_cases_of_the_addition::<G1>();
}

#[test]
fn the_special_cases_of_the_addition_in_g2() {
    the_special_cases_of_the_addition::<G2>();
}

/// The same points and scalars give the same products whatever the size of the batch they are in.
#[test]
fn the_batch_does_not_show_in_the_products() {
    let mut rng = rng(3);
    let n = 1000;
    let points: Vec<_> = (0..n).map(|_| *rng.point::<G1>().point()).collect();
    let mut scalars = Vec::new();
    scalars.resize_with(n, Scalar::zero);
    for k in &mut scalars {
        rng.scalar_into(k);
    }
    let scalars = device_scalars(&scalars);
    let mut device = Device::open(n).unwrap();
    let mut whole = vec![G1::infinity(); n];
    assert_eq!(apply::<G1>(&mut device, &points, &scalars, &mut whole).unwrap(), None);
    for batch in [1, 2, 127, 128, 129, 255, 999] {
        let mut products = vec![G1::infinity(); n];
        for start in (0..n).step_by(batch) {
            let end = (start + batch).min(n);
            let refused = apply::<G1>(&mut device, &points[start..end], &scalars[start * FR_BYTES..end * FR_BYTES], &mut products[start..end]);
            assert_eq!(refused.unwrap(), None);
        }
        for i in 0..n {
            assert_eq!(lem::<G1>(&products[i]), lem::<G1>(&whole[i]), "batch of {batch}, point {i}");
        }
    }
    device.close().unwrap();
}

/// After a batch, accepted or refused, neither the device nor the buffer it is fed from holds
/// a scalar.
#[test]
fn the_device_copy_of_the_scalars_is_erased() {
    let mut rng = rng(4);
    let n = 100;
    let mut points: Vec<_> = (0..n).map(|_| *rng.point::<G2>().point()).collect();
    let scalars = vec![0xa5u8; n * FR_BYTES]; // not a number smaller than r: only its bytes matter here
    let mut products = vec![G2::infinity(); n];
    let mut device = Device::open(n).unwrap(); // the whole buffer is used: an erasure of a part of it would show
    assert!(device.read_scalars().unwrap().iter().all(|b| *b == 0), "a new device buffer is zero");

    // the control: the bytes do reach the device, since the products depend on them
    assert_eq!(apply::<G2>(&mut device, &points, &scalars, &mut products).unwrap(), None);
    let first = lem::<G2>(&products[0]);
    let other = vec![0x5au8; n * FR_BYTES];
    assert_eq!(apply::<G2>(&mut device, &points, &other, &mut products).unwrap(), None);
    assert_ne!(lem::<G2>(&products[0]), first);
    assert!(device.read_scalars().unwrap().iter().all(|b| *b == 0), "after a batch");
    assert!(device.scalars().iter().all(|b| *b == 0), "on the host, after a batch");

    points[50] = point_off_the_curve::<G2>(&mut rng);
    assert_eq!(apply::<G2>(&mut device, &points, &scalars, &mut products).unwrap(), Some((50, PointError::NotOnCurve)));
    assert!(device.read_scalars().unwrap().iter().all(|b| *b == 0), "after a refused batch");
    assert!(device.scalars().iter().all(|b| *b == 0), "on the host, after a refused batch");
    device.close().unwrap();
}

/// How many times 8 consecutive bytes of the process are, XORed with 0x5c, one of `pieces`.
/// Memory that cannot be read is skipped, a page at a time, with every 8 bytes that touch it:
/// other tests map and unmap theirs meanwhile, and a guard page can sit inside a readable
/// mapping (glibc 2.43 makes the guard page of a thread stack that way), where it would
/// otherwise hide the rest of its chunk.
fn count_in_the_process(pieces: &std::collections::HashSet<u64>) -> usize {
    use std::os::unix::fs::FileExt;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let memory = std::fs::File::open("/proc/self/mem").unwrap();
    let mut buffer = vec![0u8; (1 << 20) + 7];
    let mut count = 0;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (range, permissions) = (fields.next().unwrap(), fields.next().unwrap());
        if !permissions.starts_with('r') || fields.nth(3).is_some_and(|name| name.starts_with("[v")) {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let (mut at, end) = (u64::from_str_radix(start, 16).unwrap(), u64::from_str_radix(end, 16).unwrap());
        while at < end {
            let length = ((end - at) as usize).min(buffer.len());
            let chunk = &mut buffer[..length];
            let mut unread: Vec<std::ops::Range<usize>> = Vec::new(); // the pages of the chunk that could not be read
            if memory.read_exact_at(chunk, at).is_err() {
                // again a page at a time
                let mut offset = 0;
                while offset < length {
                    let address = at + offset as u64;
                    let next = (offset + (page - address % page) as usize).min(length);
                    if memory.read_exact_at(&mut chunk[offset..next], address).is_err() {
                        match unread.last_mut() {
                            Some(last) if last.end == offset => last.end = next,
                            _ => unread.push(offset..next),
                        }
                    }
                    offset = next;
                }
            }
            let hit = |window: &[u8]| pieces.contains(&(u64::from_le_bytes(window.try_into().unwrap()) ^ 0x5c5c_5c5c_5c5c_5c5c));
            // 8 bytes that touch a page that was not read are not 8 bytes of the process
            let read = |i: usize| !unread.iter().any(|pages| i < pages.end && pages.start < i + 8);
            count += chunk.windows(8).enumerate().filter(|(i, window)| read(*i) && hit(window)).count();
            at += 1 << 20;
        }
    }
    count
}

/// After a batch the process holds no copy of the scalars, not even in the memory the driver
/// maps into it: a small copy to the device used to stay there, in about half of the runs,
/// so the small batches are tried several times. The test only knows the scalars XORed with
/// 0x5c, so that its own copy is not what the search finds.
#[test]
fn the_driver_keeps_no_copy_of_the_scalars() {
    for (seed, n) in [(21u32, 1usize), (22, 32), (23, 5000), (24, 1), (25, 32), (26, 1), (27, 32)] {
        let mut rng = rng(seed);
        let mut masked = vec![0u8; n * FR_BYTES];
        let mut k = Scalar::zero();
        for bytes in masked.as_chunks_mut::<FR_BYTES>().0 {
            rng.scalar_into(&mut k);
            *bytes = k.to_le_bytes().map(|b| b ^ 0x5c);
        }
        let pieces: std::collections::HashSet<u64> = masked.as_chunks::<8>().0.iter().map(|piece| u64::from_le_bytes(*piece)).collect();
        let points = vec![G1::generator(); n];
        let mut products = vec![G1::infinity(); n];
        let mut device = Device::open(n.max(64)).unwrap();
        for (byte, masked) in device.scalars().iter_mut().zip(&masked) {
            *byte = masked ^ std::hint::black_box(0x5c);
        }
        assert!(count_in_the_process(&pieces) >= 4 * n, "the search does not find the scalars where they are");
        assert_eq!(device.apply::<G1>(&points, &mut products).unwrap(), None);
        assert_eq!(count_in_the_process(&pieces), 0, "pieces of the {n} scalars left after the batch");
        device.close().unwrap();
        assert_eq!(count_in_the_process(&pieces), 0, "pieces of the {n} scalars left after the device was closed");
    }
}

/// The threads keep no copy of a scalar among their own variables, which the erasure of the
/// buffer would not reach and a later kernel could read.
#[test]
fn the_threads_keep_no_copy_of_the_scalars() {
    const MARK: u32 = 0x5ca1_ab1e;
    fn pairs(words: &[u32]) -> impl Iterator<Item = u64> + '_ {
        words.windows(2).map(|pair| pair[0] as u64 | (pair[1] as u64) << 32)
    }
    fn run<G: Group>() {
        let mut rng = rng(9);
        let n = 4096;
        let distinct: Vec<_> = (0..64).map(|_| *rng.point::<G>().point()).collect();
        let points: Vec<_> = (0..n).map(|i| distinct[i % distinct.len()]).collect();
        let mut scalars = vec![0u8; n * FR_BYTES];
        let mut k = Scalar::zero();
        for bytes in scalars.as_chunks_mut::<FR_BYTES>().0 {
            rng.scalar_into(&mut k);
            *bytes = *k.to_le_bytes();
        }
        // every 8 bytes of a scalar that sit in two consecutive words
        let words: Vec<u32> = scalars.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
        let secret: std::collections::HashSet<u64> = words.chunks(8).flat_map(pairs).collect();
        let mut products = vec![G::infinity(); n];
        let mut device = Device::open(n).unwrap();

        // The control: a thread sees what the thread of an earlier kernel left there. It must
        // come before the batch: it is this first kernel that makes the device give the threads
        // the memory that `apply` then uses and the last reading looks at.
        device.read_stacks(n, Some(MARK)).unwrap();
        let seen = device.read_stacks(n, None).unwrap();
        assert!(seen.chunks(seen.len() / n).all(|thread| thread.contains(&MARK)), "{}: the memory of the threads is not seen", G::NAME);

        assert_eq!(apply::<G>(&mut device, &points, &scalars, &mut products).unwrap(), None);
        let left = device.read_stacks(n, None).unwrap();
        let found = left.chunks(left.len() / n).filter(|thread| pairs(thread).any(|pair| secret.contains(&pair))).count();
        assert_eq!(found, 0, "{}: threads with 8 bytes of a scalar in their memory, of {n}", G::NAME);
        device.close().unwrap();
    }
    run::<G1>();
    run::<G2>();
}

/// Not a test: prints how long the device takes for batches of each group, transfers included.
/// `cargo test --release --features gpu --test gpu device_timing -- --ignored --nocapture`
#[test]
#[ignore]
fn device_timing() {
    fn time<G: Group>(device: &mut Device, log_n: u32) {
        let mut rng = rng(5);
        let n = 1usize << log_n;
        let distinct: Vec<_> = (0..1024).map(|_| *rng.point::<G>().point()).collect();
        let points: Vec<_> = (0..n).map(|i| distinct[i % distinct.len()]).collect();
        let mut scalars = vec![0u8; n * FR_BYTES];
        let mut k = Scalar::zero();
        for bytes in scalars.as_chunks_mut::<FR_BYTES>().0 {
            rng.scalar_into(&mut k);
            *bytes = *k.to_le_bytes();
        }
        let mut products = vec![G::infinity(); n];
        let mut seconds = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            assert_eq!(apply::<G>(device, &points, &scalars, &mut products).unwrap(), None);
            seconds.push(start.elapsed().as_secs_f64());
        }
        // one product in 1024 against the CPU
        for i in (0..n).step_by(1024) {
            let k = Scalar::from_be_bytes(&std::array::from_fn(|j| scalars[i * FR_BYTES + 31 - j])).unwrap();
            assert_eq!(lem::<G>(&products[i]), lem::<G>(&G::mul(&G::validate(&points[i]).unwrap(), &k)));
        }
        seconds.sort_by(f64::total_cmp);
        let median = seconds[2];
        println!(
            "{} 2^{log_n}: median {:.3} s ({:.3} to {:.3}), {:.2} million points per second",
            G::NAME,
            median,
            seconds[0],
            seconds[4],
            n as f64 / median / 1e6
        );
    }
    let mut device = Device::open(1 << 20).unwrap();
    for log_n in [16, 18, 20] {
        time::<G1>(&mut device, log_n);
        time::<G2>(&mut device, log_n);
    }
    device.close().unwrap();
}

fn fp(v: u64) -> blst::blst_fp {
    let mut out = blst::blst_fp::default();
    // SAFETY: blst reads six limbs from the array.
    unsafe { blst::blst_fp_from_uint64(&mut out, [v, 0, 0, 0, 0, 0].as_ptr()) };
    out
}

/// x^3 + 4(1 + u): what y^2 must be for a point of the curve of G2.
fn right_side(x: &blst::blst_fp2) -> blst::blst_fp2 {
    let mut w = blst::blst_fp2::default();
    // SAFETY: every pointer is to an initialized value of the type blst expects.
    unsafe {
        blst::blst_fp2_sqr(&mut w, x);
        let square = w;
        blst::blst_fp2_mul(&mut w, &square, x);
        for half in &mut w.fp {
            let sum = *half;
            blst::blst_fp_add(half, &sum, &fp(4));
        }
    }
    w
}

fn the_cpu_and_the_device_say_off_the_curve(point: blst_p2_affine) {
    assert_eq!(G2::validate(&point).err(), Some(PointError::NotOnCurve));
    let mut device = Device::open(1).unwrap();
    let mut product = [G2::generator()];
    let refused = apply::<G2>(&mut device, &[point], &device_scalars(&[scalar("1")]), &mut product).unwrap();
    assert_eq!(refused, Some((0, PointError::NotOnCurve)));
    device.close().unwrap();
}

/// A number of Fp2 is zero only when both halves are. This point of the curve of G2 has the
/// wrong y, chosen so that y^2 - x^3 - b has a zero real part: it must still be refused.
#[test]
fn a_defect_with_a_zero_real_part_is_refused() {
    use blst::{blst_fp, blst_fp2, blst_fp_add, blst_fp_mul, blst_fp_sqr, blst_fp_sqrt, blst_fp_sub};
    let x = rng(7).point::<G2>().point().x;
    let w = right_side(&x);
    let (mut y0, mut y1, mut defect) = (blst_fp::default(), fp(0), blst_fp::default());
    // SAFETY: every pointer is to an initialized value of the type blst expects; blst allows
    // the result to be one of the operands.
    unsafe {
        // y = y0 + y1 u with y0^2 - y1^2 equal to the real part of w
        for small in 1.. {
            y1 = fp(small);
            let mut target = blst_fp::default();
            blst_fp_sqr(&mut target, &y1);
            let square = target;
            blst_fp_add(&mut target, &square, &w.fp[0]);
            if blst_fp_sqrt(&mut y0, &target) {
                break;
            }
        }
        // the imaginary part of y^2 - w, 2 y0 y1 - w1, is what is left
        blst_fp_mul(&mut defect, &y0, &y1);
        let product = defect;
        blst_fp_add(&mut defect, &product, &product);
        let double = defect;
        blst_fp_sub(&mut defect, &double, &w.fp[1]);
    }
    assert_ne!(defect.l, [0; 6], "the point is off the curve");
    the_cpu_and_the_device_say_off_the_curve(blst_p2_affine { x, y: blst_fp2 { fp: [y0, y1] } });
}

/// The other half: a wrong y for which y^2 - x^3 - b has a zero imaginary part.
#[test]
fn a_defect_with_a_zero_imaginary_part_is_refused() {
    use blst::{blst_fp, blst_fp2, blst_fp_eucl_inverse, blst_fp_mul, blst_fp_sqr, blst_fp_sub};
    let x = rng(8).point::<G2>().point().x;
    let w = right_side(&x);
    let (mut y0, y1, mut defect) = (blst_fp::default(), fp(1), blst_fp::default());
    // SAFETY: as above.
    unsafe {
        // y = y0 + u with 2 y0 equal to the imaginary part of w
        let mut half = blst_fp::default();
        blst_fp_eucl_inverse(&mut half, &fp(2));
        blst_fp_mul(&mut y0, &w.fp[1], &half);
        // the real part of y^2 - w, y0^2 - 1 - w0, is what is left
        blst_fp_sqr(&mut defect, &y0);
        let square = defect;
        blst_fp_sub(&mut defect, &square, &y1);
        let difference = defect;
        blst_fp_sub(&mut defect, &difference, &w.fp[0]);
    }
    assert_ne!(defect.l, [0; 6], "the point is off the curve");
    the_cpu_and_the_device_say_off_the_curve(blst_p2_affine { x, y: blst_fp2 { fp: [y0, y1] } });
}
