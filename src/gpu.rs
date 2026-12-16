//! The CUDA backend (docs/DESIGN.md, "The GPU backend"): the device validates points and multiplies
//! them by their factors, one thread per point; for an import, it finds the y of each x and
//! validates the point. The code that runs there is gpu/apply.cu.

use std::ffi::{c_char, c_int, c_void, CStr};

use zeroize::Zeroize;

use crate::curve::{Group, PointError, FP_BYTES, FR_BYTES};

// the device reads the limbs of a coordinate as pairs of 32-bit words, lowest first
#[cfg(not(target_endian = "little"))]
compile_error!("the GPU backend needs a little-endian host");

extern "C" {
    fn ptau_gpu_open(capacity: usize, out: *mut *mut c_void) -> c_int;
    fn ptau_gpu_host_scalars(context: *mut c_void) -> *mut u8;
    fn ptau_gpu_apply(
        context: *mut c_void,
        group: c_int,
        points: *const c_void,
        n: usize,
        products: *mut c_void,
        status: *mut u8,
    ) -> c_int;
    fn ptau_gpu_decode(context: *mut c_void, group: c_int, points: *mut c_void, n: usize, status: *mut u8) -> c_int;
    fn ptau_gpu_read_scalars(context: *mut c_void, out: *mut c_void) -> c_int;
    fn ptau_gpu_read_stacks(out: *mut u32, n: usize, write: c_int, value: u32) -> c_int;
    fn ptau_gpu_close(context: *mut c_void) -> c_int;
    fn ptau_gpu_error(code: c_int) -> *const c_char;
    fn ptau_transform_open(capacity: usize, pairs_per_launch: usize, out: *mut *mut c_void) -> c_int;
    fn ptau_transform_run(context: *mut c_void, group: c_int, points: *mut c_void, n: usize, factors: *const c_void, twiddles: *const c_void, log_size: u32) -> c_int;
    fn ptau_transform_close(context: *mut c_void) -> c_int;
}

// what the device writes for each point; anything else means it did not do its work
const STATUS_OK: u8 = 0;
const STATUS_NOT_ON_CURVE: u8 = 1;
const STATUS_NOT_IN_SUBGROUP: u8 = 2;
const STATUS_NO_POINT: u8 = 3;
const STATUS_UNWRITTEN: u8 = 0xff;

/// A failure of the device or of its driver; never a statement about a point.
#[derive(Debug)]
pub struct Error(String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "GPU: {}", self.0)
    }
}

impl std::error::Error for Error {}

fn check(code: c_int) -> Result<(), Error> {
    if code == 0 {
        return Ok(());
    }
    // SAFETY: the function returns a pointer to a constant, NUL-terminated string of the CUDA
    // runtime for any code.
    let message = unsafe { CStr::from_ptr(ptau_gpu_error(code)) };
    Err(Error(format!("{} (CUDA error {code})", message.to_string_lossy())))
}

/// Why `Device::decode` refuses a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undecoded {
    /// No point of the curve has this x.
    NoSuchPoint,
    /// The points with this x are not in the subgroup of order r.
    NotInSubgroup,
}

/// Device memory for batches of up to `capacity` points.
pub struct Device {
    context: *mut c_void,
    capacity: usize,
    /// `capacity` scalars in memory of the CUDA runtime, or null before it exists.
    scalars: *mut u8,
    status: Vec<u8>,
    /// For the tests of a faulty device: the fault of the batch after this many more.
    #[cfg(test)]
    pub(crate) fault: Option<(usize, Fault)>,
}

/// What a faulty device could return for a batch.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Fault {
    /// Every product is wrong but the one of this point.
    WrongProductsBut(usize),
    /// This point is refused, whatever it is.
    Refused(usize),
    /// The thread of this point did not run.
    NotRun(usize),
    /// Every product from this point on is wrong.
    WrongProductsFrom(usize),
    /// Every product keeps its x and gets the y of the generator.
    AnotherY,
    /// This point is accepted, whatever it is.
    Accepted(usize),
    /// This point is accepted, whatever it is, and comes back as it went.
    AcceptedAsItIs(usize),
    /// In a decoding: no point has the x of this one, whatever it is.
    NoPoint(usize),
}

impl Device {
    /// `capacity` is at least 1 and fits in 32 bits.
    pub fn open(capacity: usize) -> Result<Device, Error> {
        assert!(capacity > 0 && u32::try_from(capacity).is_ok());
        let mut context = std::ptr::null_mut();
        // SAFETY: `context` is a valid place for the pointer the function writes.
        let code = unsafe { ptau_gpu_open(capacity, &mut context) };
        let mut device = Device {
            context,
            capacity,
            scalars: std::ptr::null_mut(),
            status: Vec::new(),
            #[cfg(test)]
            fault: None,
        };
        check(code)?; // on failure `device` is dropped, which frees what was allocated
        // SAFETY: the context is open.
        device.scalars = unsafe { ptau_gpu_host_scalars(context) };
        device.status = vec![STATUS_UNWRITTEN; capacity];
        Ok(device)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Where the scalars of the next `apply` are written, 32 little-endian bytes each. The memory
    /// is pinned by the driver and goes to the device as it is: the driver makes no copy of it on the
    /// host, as it does of ordinary memory.
    pub fn scalars(&mut self) -> &mut [u8] {
        // SAFETY: `open` succeeded, so the pointer is to `capacity` scalars that live until
        // the context is closed, and `self` is borrowed for as long as the slice.
        unsafe { std::slice::from_raw_parts_mut(self.scalars, self.capacity * FR_BYTES) }
    }

    /// Does to every point what `Group::validate` and `Group::mul` do: `products[i]` becomes
    /// `points[i]` times scalar i of `scalars()`. If any point is refused, returns the lowest
    /// such index and the reason; `products` must then be discarded, since it holds the
    /// products of the other points. No scalar meets a refused point.
    ///
    /// Nothing here checks what the caller must ensure: coordinates smaller than p, as
    /// `Group::from_u` gives them, and scalars smaller than r. Otherwise the answer is
    /// wrong (the device reads 255 bits of a scalar), though no memory is misused.
    ///
    /// The scalars are erased, on the host and on the device, before this returns; on the
    /// device not if it failed, since then it takes no more commands.
    pub fn apply<G: Group>(&mut self, points: &[G::Affine], products: &mut [G::Affine]) -> Result<Option<(usize, PointError)>, Error> {
        let n = points.len();
        assert!(n <= self.capacity);
        assert_eq!(products.len(), n);
        // the device code takes points as blst stores them: two coordinates and nothing else
        assert_eq!(std::mem::size_of::<G::Affine>(), G::POINT);
        let group = (G::COORD / crate::curve::FP_BYTES) as c_int; // 1 or 2

        // The device takes (0, 0) for a point off the curve. It is the point at infinity: the
        // points before the first one go to the device, and that one is refused here.
        let infinity = points.iter().position(G::is_infinity);
        let n = infinity.unwrap_or(n);

        self.status[..n].fill(STATUS_UNWRITTEN);
        // SAFETY: the context is the one `open` returned and is not closed. The three buffers
        // hold at least `n` points of this group and `n` bytes, the sizes the function reads
        // and writes; `G::Affine` is plain data, valid for any bytes (`Group` is sealed).
        let code = unsafe {
            ptau_gpu_apply(
                self.context,
                group,
                points.as_ptr().cast(),
                n,
                products.as_mut_ptr().cast(),
                self.status.as_mut_ptr(),
            )
        };
        self.scalars().zeroize();
        check(code)?;
        #[cfg(test)]
        if let Some((batches, fault)) = self.fault {
            self.fault = batches.checked_sub(1).map(|left| (left, fault));
            match fault {
                _ if batches > 0 => {}
                Fault::WrongProductsBut(kept) => {
                    for (i, product) in products.iter_mut().enumerate() {
                        if i != kept {
                            *product = G::generator();
                        }
                    }
                }
                Fault::Refused(i) => self.status[i] = STATUS_NOT_IN_SUBGROUP,
                Fault::NotRun(i) => self.status[i] = STATUS_UNWRITTEN,
                Fault::WrongProductsFrom(from) => products.iter_mut().skip(from).for_each(|product| *product = G::generator()),
                Fault::AnotherY => {
                    let (mut generator, mut bytes) = (vec![0u8; G::POINT], vec![0u8; G::POINT]);
                    G::to_u(&G::generator(), &mut generator);
                    for product in products.iter_mut() {
                        G::to_u(product, &mut bytes);
                        bytes[G::COORD..].copy_from_slice(&generator[G::COORD..]);
                        *product = G::from_u(&bytes).expect("two coordinates smaller than p");
                    }
                }
                Fault::Accepted(i) => {
                    self.status[i] = STATUS_OK;
                    products[i] = G::generator();
                }
                Fault::AcceptedAsItIs(i) => {
                    self.status[i] = STATUS_OK;
                    products[i] = points[i];
                }
                Fault::NoPoint(_) => unreachable!("a fault of a decoding"),
            }
        }
        for (i, status) in self.status[..n].iter().enumerate() {
            match *status {
                STATUS_OK => {}
                STATUS_NOT_ON_CURVE => return Ok(Some((i, PointError::NotOnCurve))),
                STATUS_NOT_IN_SUBGROUP => return Ok(Some((i, PointError::NotInSubgroup))),
                other => return Err(Error(format!("the device left status {other:#04x} for point {i}"))),
            }
        }
        Ok(infinity.map(|i| (i, PointError::Infinity)))
    }

    /// Gives every point, of which only the x counts, the y of a point of the curve with that
    /// x, of either sign, and says whether that point is in the group. If any point is
    /// refused, returns the lowest such index and the reason. The caller must ensure that
    /// every x is smaller than p, as `Group::x_of_c` gives it, and must not believe a y that
    /// it has not checked: see `import_response`.
    pub fn decode<G: Group>(&mut self, points: &mut [G::Affine]) -> Result<Option<(usize, Undecoded)>, Error> {
        let n = points.len();
        assert!(n <= self.capacity);
        // the device code takes points as blst stores them: two coordinates and nothing else
        assert_eq!(std::mem::size_of::<G::Affine>(), G::POINT);
        let group = (G::COORD / crate::curve::FP_BYTES) as c_int; // 1 or 2
        self.status[..n].fill(STATUS_UNWRITTEN);
        // SAFETY: the context is the one `open` returned and is not closed. The two buffers
        // hold `n` points of this group and at least `n` bytes, the sizes the function reads
        // and writes; `G::Affine` is plain data, valid for any bytes (`Group` is sealed).
        let code = unsafe { ptau_gpu_decode(self.context, group, points.as_mut_ptr().cast(), n, self.status.as_mut_ptr()) };
        check(code)?;
        #[cfg(test)]
        if let Some((batches, fault)) = self.fault {
            self.fault = batches.checked_sub(1).map(|left| (left, fault));
            match fault {
                _ if batches > 0 => {}
                Fault::WrongProductsBut(kept) => {
                    for (i, point) in points.iter_mut().enumerate() {
                        if i != kept {
                            *point = G::generator();
                        }
                    }
                }
                Fault::Refused(i) => self.status[i] = STATUS_NOT_IN_SUBGROUP,
                Fault::NoPoint(i) => self.status[i] = STATUS_NO_POINT,
                Fault::NotRun(i) => self.status[i] = STATUS_UNWRITTEN,
                Fault::WrongProductsFrom(from) => points.iter_mut().skip(from).for_each(|point| *point = G::generator()),
                Fault::AnotherY => {
                    let (mut generator, mut bytes) = (vec![0u8; G::POINT], vec![0u8; G::POINT]);
                    G::to_u(&G::generator(), &mut generator);
                    for point in points.iter_mut() {
                        G::to_u(point, &mut bytes);
                        bytes[G::COORD..].copy_from_slice(&generator[G::COORD..]);
                        *point = G::from_u(&bytes).expect("two coordinates smaller than p");
                    }
                }
                Fault::Accepted(i) | Fault::AcceptedAsItIs(i) => self.status[i] = STATUS_OK,
            }
        }
        for (i, status) in self.status[..n].iter().enumerate() {
            match *status {
                STATUS_OK => {}
                STATUS_NO_POINT => return Ok(Some((i, Undecoded::NoSuchPoint))),
                STATUS_NOT_IN_SUBGROUP => return Ok(Some((i, Undecoded::NotInSubgroup))),
                other => return Err(Error(format!("the device left status {other:#04x} for point {i}"))),
            }
        }
        Ok(None)
    }

    /// The device's scalar buffer, for the test that it is erased.
    #[doc(hidden)]
    pub fn read_scalars(&mut self) -> Result<Vec<u8>, Error> {
        let mut out = vec![0xffu8; self.capacity * FR_BYTES];
        // SAFETY: the context is open and `out` has the `capacity` scalars the function writes.
        check(unsafe { ptau_gpu_read_scalars(self.context, out.as_mut_ptr().cast()) })?;
        Ok(out)
    }

    /// What `threads` threads of a kernel find in their own memory, as words, for the test
    /// that a batch leaves no scalar there; with `fill`, the threads first write that word
    /// all over it.
    #[doc(hidden)]
    pub fn read_stacks(&mut self, threads: usize, fill: Option<u32>) -> Result<Vec<u32>, Error> {
        const STACK_WORDS: usize = 2048; // as in gpu/apply.cu
        let mut out = vec![0u32; threads * STACK_WORDS];
        // SAFETY: `out` has the words the function writes for this many threads.
        check(unsafe { ptau_gpu_read_stacks(out.as_mut_ptr(), threads, fill.is_some() as c_int, fill.unwrap_or(0)) })?;
        Ok(out)
    }

    /// Erases and frees the device memory. Dropping the value does the same but cannot report
    /// a failure.
    pub fn close(mut self) -> Result<(), Error> {
        self.scalars().zeroize();
        let context = std::mem::replace(&mut self.context, std::ptr::null_mut());
        // SAFETY: the context is open, and it is closed once: `drop` sees a null pointer.
        check(unsafe { ptau_gpu_close(context) })
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if !self.context.is_null() {
            if !self.scalars.is_null() {
                self.scalars().zeroize();
            }
            // SAFETY: the context is open and is not used after this.
            let _ = unsafe { ptau_gpu_close(self.context) };
        }
    }
}

/// Pairs of points that one launch of a step of a transform takes.
const TRANSFORM_PAIRS_PER_LAUNCH: usize = 1 << 22;

/// The device as the engine of the Lagrange points (`lagrange::Engine`): it multiplies points by
/// public factors and transforms runs of points. Nothing it is given is secret.
pub struct Transformer {
    context: *mut c_void,
    capacity: usize,
    points: u64,
}

impl Transformer {
    /// Device memory for `capacity` points of G2 at a time, or twice as many of G1. `capacity`
    /// is a power of two that fits in 31 bits.
    pub fn open(capacity: usize) -> Result<Transformer, Error> {
        Transformer::open_with_launches(capacity, TRANSFORM_PAIRS_PER_LAUNCH)
    }

    /// `open`, with each step of a transform given to the device `pairs_per_launch` pairs at a
    /// time. What the device computes does not depend on it.
    pub fn open_with_launches(capacity: usize, pairs_per_launch: usize) -> Result<Transformer, Error> {
        assert!(capacity.is_power_of_two() && capacity <= 1 << 30 && (1..=1 << 30).contains(&pairs_per_launch));
        let mut context = std::ptr::null_mut();
        // SAFETY: `context` is a valid place for the pointer the function writes.
        let code = unsafe { ptau_transform_open(capacity, pairs_per_launch, &mut context) };
        let transformer = Transformer { context, capacity, points: 0 };
        check(code)?; // on failure `transformer` is dropped, which frees what was allocated
        Ok(transformer)
    }

    /// The most points of `G` that a call takes.
    pub fn capacity<G: Group>(&self) -> usize {
        self.capacity * 2 * FP_BYTES / G::COORD
    }

    /// How many points the device has transformed, counted once for each call that took them.
    pub fn points(&self) -> u64 {
        self.points
    }

    /// What `lagrange::Engine::transform` says, on the device.
    ///
    /// Nothing here checks what the caller must ensure: coordinates smaller than p. Otherwise
    /// the answer is wrong, though no memory is misused.
    pub fn run<G: Group>(&mut self, points: &mut [G::Affine], factors: Option<&[[u8; FR_BYTES]]>, m: u32, twiddles: &[[u8; FR_BYTES]]) -> Result<(), Error> {
        assert!(m < 32 && points.len() % (1 << m) == 0 && twiddles.len() == (1 << m) / 2);
        assert!(points.len() <= self.capacity::<G>());
        assert!(factors.is_none_or(|factors| factors.len() == points.len()));
        let group = (G::COORD / FP_BYTES) as c_int;
        let factors = factors.map_or(std::ptr::null(), |factors| factors.as_ptr().cast::<c_void>());
        // SAFETY: the context is open. The device reads and writes `points.len()` points of the
        // group, which is what `points` holds (`Group` is sealed: `Affine` is two coordinates
        // of `COORD` bytes); it reads one scalar for each point from `factors`, if it is not
        // null, and half of 2^m scalars from `twiddles`: the lengths asserted above.
        check(unsafe { ptau_transform_run(self.context, group, points.as_mut_ptr().cast(), points.len(), factors, twiddles.as_ptr().cast(), m) })?;
        self.points += points.len() as u64;
        Ok(())
    }

    /// Frees the device memory. Dropping the value does the same but cannot report a failure.
    pub fn close(mut self) -> Result<(), Error> {
        let context = std::mem::replace(&mut self.context, std::ptr::null_mut());
        // SAFETY: the context is open, and it is closed once: `drop` sees a null pointer.
        check(unsafe { ptau_transform_close(context) })
    }
}

impl Drop for Transformer {
    fn drop(&mut self) {
        if !self.context.is_null() {
            // SAFETY: the context is open and is not used after this.
            let _ = unsafe { ptau_transform_close(self.context) };
        }
    }
}

impl<G: Group> crate::lagrange::Engine<G> for Transformer {
    fn capacity(&self) -> usize {
        Transformer::capacity::<G>(self)
    }

    fn transform(&mut self, points: &mut [G::Affine], factors: Option<&[[u8; FR_BYTES]]>, m: u32, twiddles: &[[u8; FR_BYTES]]) -> Result<(), crate::contribute::Error> {
        self.run::<G>(points, factors, m, twiddles).map_err(|e| crate::contribute::Error::Device(e.to_string()))
    }
}
