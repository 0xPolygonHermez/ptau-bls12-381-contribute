// Device side of a contribution (docs/DESIGN.md, "The GPU backend"): each thread takes one point,
// checks that it is on the curve and in the subgroup of order r, multiplies it by its factor and
// returns the product in affine coordinates. And of the import of a response: each thread takes
// the x of one point, finds a y for it and checks that the point is in the subgroup.
//
// Only the arithmetic of Fp comes from sppark (addition, subtraction, multiplication, squaring).
// Nothing here uses a routine of sppark that pairs neighbouring threads, as its inversion does:
// threads take different paths when a point is refused.

#include <cuda_runtime.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <ff/bls12-381.hpp>

enum : uint8_t { STATUS_OK = 0, STATUS_NOT_ON_CURVE = 1, STATUS_NOT_IN_SUBGROUP = 2, STATUS_NO_POINT = 3, STATUS_UNWRITTEN = 0xff };

#ifdef __CUDA_ARCH__
namespace {

using bls12_381::fp_t;

#define DEVICE __device__ __forceinline__

// ---- Fp: values are in Montgomery form and always smaller than p -------------------------------

DEVICE fp_t f_add(const fp_t& a, const fp_t& b) { return a + b; }
DEVICE fp_t f_sub(const fp_t& a, const fp_t& b) { return a - b; }
DEVICE fp_t f_mul(const fp_t& a, const fp_t& b) { return a * b; }
DEVICE fp_t f_sqr(const fp_t& a) { fp_t r = a; r.sqr(); return r; }
DEVICE bool f_is_zero(const fp_t& a) { return a.is_zero(); }
DEVICE void f_set_zero(fp_t& a) { a.zero(); }
DEVICE void f_set_one(fp_t& a) { a = fp_t::one(); }

// a^(p-2), the inverse of a (zero for zero). The exponent is public and the same in every thread.
__device__ __noinline__ fp_t f_inverse(const fp_t& a) {
    fp_t r = fp_t::one();
    for (int i = 380; i >= 0; i--) {
        r.sqr();
        uint32_t word = device::BLS12_381_P[i >> 5];
        if (i < 32) word -= 2; // p ends in ...aaab, so p - 2 changes the lowest word only
        if ((word >> (i & 31)) & 1) r *= a;
    }
    return r;
}

// The constant of the curve y^2 = x^3 + 4.
DEVICE void f_set_b(fp_t& b) {
    fp_t two = f_add(fp_t::one(), fp_t::one());
    b = f_add(two, two);
}

// ---- Fp2 = Fp[u] / (u^2 + 1) -------------------------------------------------------------------

struct fp2_t {
    fp_t c0, c1; // c0 + c1 u
};

DEVICE fp2_t f_add(const fp2_t& a, const fp2_t& b) { return {f_add(a.c0, b.c0), f_add(a.c1, b.c1)}; }
DEVICE fp2_t f_sub(const fp2_t& a, const fp2_t& b) { return {f_sub(a.c0, b.c0), f_sub(a.c1, b.c1)}; }
DEVICE bool f_is_zero(const fp2_t& a) { return a.c0.is_zero() && a.c1.is_zero(); }
DEVICE void f_set_zero(fp2_t& a) { a.c0.zero(); a.c1.zero(); }
DEVICE void f_set_one(fp2_t& a) { a.c0 = fp_t::one(); a.c1.zero(); }

// (a0 + a1 u)(b0 + b1 u) = (a0 b0 - a1 b1) + ((a0 + a1)(b0 + b1) - a0 b0 - a1 b1) u
__device__ __noinline__ fp2_t f_mul(const fp2_t& a, const fp2_t& b) {
    fp_t t0 = f_mul(a.c0, b.c0);
    fp_t t1 = f_mul(a.c1, b.c1);
    fp_t cross = f_mul(f_add(a.c0, a.c1), f_add(b.c0, b.c1));
    return {f_sub(t0, t1), f_sub(f_sub(cross, t0), t1)};
}

// (a0 + a1 u)^2 = (a0 + a1)(a0 - a1) + 2 a0 a1 u
__device__ __noinline__ fp2_t f_sqr(const fp2_t& a) {
    fp_t cross = f_mul(a.c0, a.c1);
    return {f_mul(f_add(a.c0, a.c1), f_sub(a.c0, a.c1)), f_add(cross, cross)};
}

// 1 / (a0 + a1 u) = (a0 - a1 u) / (a0^2 + a1^2)
__device__ __noinline__ fp2_t f_inverse(const fp2_t& a) {
    fp_t norm = f_inverse(f_add(f_sqr(a.c0), f_sqr(a.c1)));
    fp_t zero;
    zero.zero();
    return {f_mul(a.c0, norm), f_sub(zero, f_mul(a.c1, norm))};
}

// The constant of the curve y^2 = x^3 + 4(1 + u).
DEVICE void f_set_b(fp2_t& b) {
    f_set_b(b.c0);
    b.c1 = b.c0;
}

// ---- Square roots ------------------------------------------------------------------------------

// a^(p >> shift), for shift 1 or 2: a^((p-1)/2) or a^((p-3)/4), since p = 3 mod 4. The exponent
// is public and the same in every thread.
template<class F> __device__ __noinline__ F f_power_of_p_shifted(const F& a, int shift) {
    F r;
    f_set_one(r);
    for (int i = 380; i >= shift; i--) {
        r = f_sqr(r);
        if ((device::BLS12_381_P[i >> 5] >> (i & 31)) & 1) r = f_mul(r, a);
    }
    return r;
}

// A square root of a, if it has one: a^((p+1)/4), whose square is a a^((p-1)/2) = a or -a.
// Returns whether `root` is one.
DEVICE bool f_sqrt(fp_t& root, const fp_t& a) {
    root = f_mul(a, f_power_of_p_shifted(a, 2));
    return f_is_zero(f_sub(f_sqr(root), a));
}

// The same in Fp2. With alpha = a^((p-1)/2), the square of x0 = a^((p+1)/4) is alpha a. If
// alpha = -1, (u x0)^2 = a. Otherwise, for a square a, alpha^p = 1 / alpha, and with
// b = (1 + alpha)^((p-1)/2), b^2 = (1 + alpha^p) / (1 + alpha) = 1 / alpha: (b x0)^2 = a.
// Whatever a is, the root is believed only because its square is a.
__device__ __noinline__ bool f_sqrt(fp2_t& root, const fp2_t& a) {
    fp2_t a1 = f_power_of_p_shifted(a, 2);
    fp2_t x0 = f_mul(a1, a);
    fp2_t alpha = f_mul(a1, x0);
    fp2_t one;
    f_set_one(one);
    fp2_t next = f_add(alpha, one);
    if (f_is_zero(next)) {
        fp_t zero;
        zero.zero();
        root = {f_sub(zero, x0.c1), x0.c0}; // u x0
    } else {
        root = f_mul(f_power_of_p_shifted(next, 1), x0);
    }
    return f_is_zero(f_sub(f_sqr(root), a));
}

// ---- Points ------------------------------------------------------------------------------------

// An affine point as blst stores it: two coordinates in Montgomery form.
template<class F> struct affine_t {
    F x, y;
};

// The point (x / zz, y / zzz), with zz^3 = zzz^2. Infinity is zz = zzz = 0.
template<class F> struct point_t {
    F x, y, zz, zzz;
};

template<class F> DEVICE bool is_infinity(const point_t<F>& p) { return f_is_zero(p.zz); }

template<class F> DEVICE void set_infinity(point_t<F>& p) {
    f_set_zero(p.x);
    f_set_zero(p.y);
    f_set_zero(p.zz);
    f_set_zero(p.zzz);
}

template<class F> DEVICE void set_affine(point_t<F>& p, const affine_t<F>& q) {
    p.x = q.x;
    p.y = q.y;
    f_set_one(p.zz);
    f_set_one(p.zzz);
}

template<class F> DEVICE bool is_on_curve(const affine_t<F>& q) {
    F b;
    f_set_b(b);
    F right = f_add(f_mul(f_sqr(q.x), q.x), b);
    return f_is_zero(f_sub(f_sqr(q.y), right));
}

// p = 2p. Formulas dbl-2008-s-1 of the Explicit-Formulas Database for a curve with a = 0.
// Infinity stays infinity, and a point with y = 0 becomes infinity, as it must.
template<class F> __device__ __noinline__ void double_point(point_t<F>& p) {
    F u = f_add(p.y, p.y);
    F v = f_sqr(u);
    F w = f_mul(u, v);
    F s = f_mul(p.x, v);
    F m = f_sqr(p.x);
    m = f_add(f_add(m, m), m);
    F x3 = f_sub(f_sub(f_sqr(m), s), s);
    p.y = f_sub(f_mul(m, f_sub(s, x3)), f_mul(w, p.y));
    p.x = x3;
    p.zz = f_mul(v, p.zz);
    p.zzz = f_mul(w, p.zzz);
}

// p = p + q, for any p and any affine q other than infinity. Formulas madd-2008-s of the same
// database, plus the three cases they do not cover: p at infinity, p = q and p = -q.
template<class F> __device__ __noinline__ void add_point(point_t<F>& p, const affine_t<F>& q) {
    if (is_infinity(p)) {
        set_affine(p, q);
        return;
    }
    F h = f_sub(f_mul(q.x, p.zz), p.x);
    F r = f_sub(f_mul(q.y, p.zzz), p.y);
    if (!f_is_zero(h)) {
        F hh = f_sqr(h);
        F hhh = f_mul(h, hh);
        F t = f_mul(p.x, hh);
        F x3 = f_sub(f_sub(f_sub(f_sqr(r), hhh), t), t);
        p.y = f_sub(f_mul(r, f_sub(t, x3)), f_mul(p.y, hhh));
        p.x = x3;
        p.zz = f_mul(p.zz, hh);
        p.zzz = f_mul(p.zzz, hhh);
    } else if (f_is_zero(r)) {
        set_affine(p, q);
        double_point(p);
    } else {
        set_infinity(p);
    }
}

// out = k q, for k < 2^255 given as eight 32-bit words, lowest first. The words are read where
// they are: a copy among the thread's own variables would outlive the erasure of the scalars.
template<class F> __device__ __noinline__ void multiply(point_t<F>& out, const affine_t<F>& q, const uint32_t* k) {
    set_infinity(out);
    for (int i = 254; i >= 0; i--) {
        double_point(out);
        if ((k[i >> 5] >> (i & 31)) & 1) add_point(out, q);
    }
}

// The affine form of p; (0, 0) for infinity, as in blst.
template<class F> DEVICE void to_affine(affine_t<F>& out, const point_t<F>& p) {
    if (is_infinity(p)) {
        f_set_zero(out.x);
        f_set_zero(out.y);
        return;
    }
    F inverse_zzz = f_inverse(p.zzz);           // 1 / z^3
    F inverse_z = f_mul(inverse_zzz, p.zz);     // 1 / z
    out.x = f_mul(p.x, f_sqr(inverse_z));
    out.y = f_mul(p.y, inverse_zzz);
}

// The work of one thread. A point that is refused meets no factor.
template<class F>
DEVICE void apply(const affine_t<F>* points, const uint32_t* scalars, affine_t<F>* products, uint8_t* status, size_t i) {
    affine_t<F> q = points[i];
    affine_t<F> product;
    f_set_zero(product.x);
    f_set_zero(product.y);
    uint8_t verdict = STATUS_OK;
    if (!is_on_curve(q)) {
        verdict = STATUS_NOT_ON_CURVE;
    } else {
        point_t<F> t;
        multiply(t, q, device::BLS12_381_r);
        if (!is_infinity(t)) {
            verdict = STATUS_NOT_IN_SUBGROUP;
        } else {
            multiply(t, q, scalars + 8 * i);
            to_affine(product, t);
        }
    }
    products[i] = product;
    status[i] = verdict;
}

// The work of one thread of a decoding: a y of a point of the curve with the x of point i, if
// there is one, and whether that point is in the subgroup. The other point with this x is its
// opposite, which is in the subgroup or out of it with it.
template<class F>
DEVICE void decode(affine_t<F>* points, uint8_t* status, size_t i) {
    affine_t<F> q;
    q.x = points[i].x;
    F b;
    f_set_b(b);
    uint8_t verdict = STATUS_OK;
    if (!f_sqrt(q.y, f_add(f_mul(f_sqr(q.x), q.x), b))) {
        verdict = STATUS_NO_POINT;
        f_set_zero(q.y);
    } else {
        point_t<F> t;
        multiply(t, q, device::BLS12_381_r);
        if (!is_infinity(t)) verdict = STATUS_NOT_IN_SUBGROUP;
    }
    points[i].y = q.y;
    status[i] = verdict;
}

} // namespace
#endif // __CUDA_ARCH__

__global__ void decode_g1(void* points, uint8_t* status, uint32_t n) {
#ifdef __CUDA_ARCH__
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) decode((affine_t<fp_t>*)points, status, i);
#endif
}

__global__ void decode_g2(void* points, uint8_t* status, uint32_t n) {
#ifdef __CUDA_ARCH__
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) decode((affine_t<fp2_t>*)points, status, i);
#endif
}

__global__ void apply_g1(const void* points, const uint32_t* scalars, void* products, uint8_t* status, uint32_t n) {
#ifdef __CUDA_ARCH__
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) apply((const affine_t<fp_t>*)points, scalars, (affine_t<fp_t>*)products, status, i);
#endif
}

__global__ void apply_g2(const void* points, const uint32_t* scalars, void* products, uint8_t* status, uint32_t n) {
#ifdef __CUDA_ARCH__
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) apply((const affine_t<fp2_t>*)points, scalars, (affine_t<fp2_t>*)products, status, i);
#endif
}

// For the test of what a batch leaves in the memory of the threads: thread i copies to `out` the
// STACK_WORDS words it finds in its own variables, after filling them with `value` if `write`.
const int STACK_WORDS = 2048;

#ifdef __CUDA_ARCH__
__device__ __noinline__ void fill_stack(volatile uint32_t* words, int write, uint32_t value) {
    if (write) for (int j = 0; j < STACK_WORDS; j++) words[j] = value;
}
#endif

__global__ void read_stacks(uint32_t* out, uint32_t n, int write, uint32_t value) {
#ifdef __CUDA_ARCH__
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    uint32_t words[STACK_WORDS];
    fill_stack(words, write, value);
    if (i < n) for (int j = 0; j < STACK_WORDS; j++) out[(size_t)i * STACK_WORDS + j] = words[j];
#endif
}

// ---- Host side ---------------------------------------------------------------------------------

namespace {

const size_t FP_BYTES = 48;
const size_t SCALAR_BYTES = 32;
const unsigned THREADS_PER_BLOCK = 128;
// The scalars always go to the device as one block of at least this size: a small copy passes
// through memory of the driver, where it stays (measured: 1 KiB does, 32 KiB does not).
const size_t SCALAR_BLOCK_BYTES = 1 << 20;

// Device buffers for batches of up to `capacity` points of either group, and the host buffer the
// scalars are copied from: page-locked, so that the driver sends it as it is and keeps no copy.
struct context_t {
    size_t capacity;
    size_t scalar_bytes; // of both scalar buffers
    void* points;
    uint32_t* scalars;
    void* products;
    uint8_t* status;
    void* host_scalars;
};

size_t point_bytes(int group) { return 2 * FP_BYTES * group; }

} // namespace

extern "C" {

// Every function returns 0 or the CUDA error that stopped it.

int ptau_gpu_open(size_t capacity, void** out) {
    size_t scalar_bytes = capacity * SCALAR_BYTES < SCALAR_BLOCK_BYTES ? SCALAR_BLOCK_BYTES : capacity * SCALAR_BYTES;
    context_t* c = new (std::nothrow) context_t{capacity, scalar_bytes, nullptr, nullptr, nullptr, nullptr, nullptr};
    *out = c;
    if (c == nullptr) return cudaErrorMemoryAllocation;
    cudaError_t e;
    if ((e = cudaMallocHost(&c->host_scalars, scalar_bytes)) != cudaSuccess) return e;
    memset(c->host_scalars, 0, scalar_bytes);
    if ((e = cudaMalloc(&c->points, capacity * point_bytes(2))) != cudaSuccess) return e;
    if ((e = cudaMalloc(&c->scalars, scalar_bytes)) != cudaSuccess) return e;
    if ((e = cudaMalloc(&c->products, capacity * point_bytes(2))) != cudaSuccess) return e;
    if ((e = cudaMalloc(&c->status, capacity)) != cudaSuccess) return e;
    return cudaMemset(c->scalars, 0, scalar_bytes);
}

// The host buffer for the scalars, `capacity` of them. The caller writes them there and erases them.
void* ptau_gpu_host_scalars(void* context) { return ((context_t*)context)->host_scalars; }

// Validates `n` points of group 1 or 2 and multiplies point i by scalar i of the host buffer
// (32 bytes, little-endian, smaller than r). `status[i]` says what happened to point i; a refused
// point gives (0, 0). The scalars are overwritten on the device before this returns, unless the
// device itself failed: then nothing more can be done to its memory.
int ptau_gpu_apply(void* context, int group, const void* points, size_t n, void* products, uint8_t* status) {
    context_t* c = (context_t*)context;
    if ((group != 1 && group != 2) || n > c->capacity || n > UINT32_MAX) return cudaErrorInvalidValue;
    if (n == 0) return cudaSuccess;
    cudaError_t e = cudaMemcpy(c->points, points, n * point_bytes(group), cudaMemcpyHostToDevice);
    if (e == cudaSuccess) e = cudaMemcpy(c->scalars, c->host_scalars, c->scalar_bytes, cudaMemcpyHostToDevice);
    if (e == cudaSuccess) e = cudaMemset(c->status, STATUS_UNWRITTEN, n); // a thread that does not run is noticed
    if (e == cudaSuccess) {
        unsigned blocks = (unsigned)((n + THREADS_PER_BLOCK - 1) / THREADS_PER_BLOCK);
        if (group == 1) {
            apply_g1<<<blocks, THREADS_PER_BLOCK>>>(c->points, c->scalars, c->products, c->status, (uint32_t)n);
        } else {
            apply_g2<<<blocks, THREADS_PER_BLOCK>>>(c->points, c->scalars, c->products, c->status, (uint32_t)n);
        }
        e = cudaGetLastError();
        cudaError_t finished = cudaDeviceSynchronize();
        if (e == cudaSuccess) e = finished;
    }
    cudaError_t erased = cudaMemset(c->scalars, 0, c->scalar_bytes);
    if (erased == cudaSuccess) erased = cudaDeviceSynchronize();
    if (e == cudaSuccess) e = erased;
    if (e == cudaSuccess) e = cudaMemcpy(products, c->products, n * point_bytes(group), cudaMemcpyDeviceToHost);
    if (e == cudaSuccess) e = cudaMemcpy(status, c->status, n, cudaMemcpyDeviceToHost);
    return e;
}

// Takes `n` points of group 1 or 2 of which only the x counts, smaller than p, and gives each
// the y of a point of the curve with that x, of either sign. `status[i]` says whether point i
// is in the subgroup, or that no point has its x: its y is then zero. No scalar is involved.
int ptau_gpu_decode(void* context, int group, void* points, size_t n, uint8_t* status) {
    context_t* c = (context_t*)context;
    if ((group != 1 && group != 2) || n > c->capacity || n > UINT32_MAX) return cudaErrorInvalidValue;
    if (n == 0) return cudaSuccess;
    cudaError_t e = cudaMemcpy(c->points, points, n * point_bytes(group), cudaMemcpyHostToDevice);
    if (e == cudaSuccess) e = cudaMemset(c->status, STATUS_UNWRITTEN, n); // a thread that does not run is noticed
    if (e == cudaSuccess) {
        unsigned blocks = (unsigned)((n + THREADS_PER_BLOCK - 1) / THREADS_PER_BLOCK);
        if (group == 1) {
            decode_g1<<<blocks, THREADS_PER_BLOCK>>>(c->points, c->status, (uint32_t)n);
        } else {
            decode_g2<<<blocks, THREADS_PER_BLOCK>>>(c->points, c->status, (uint32_t)n);
        }
        e = cudaGetLastError();
        cudaError_t finished = cudaDeviceSynchronize();
        if (e == cudaSuccess) e = finished;
    }
    if (e == cudaSuccess) e = cudaMemcpy(points, c->points, n * point_bytes(group), cudaMemcpyDeviceToHost);
    if (e == cudaSuccess) e = cudaMemcpy(status, c->status, n, cudaMemcpyDeviceToHost);
    return e;
}

// Copies the device's scalar buffer (`capacity` scalars) to the host, for the erasure test.
int ptau_gpu_read_scalars(void* context, void* out) {
    context_t* c = (context_t*)context;
    return cudaMemcpy(out, c->scalars, c->capacity * SCALAR_BYTES, cudaMemcpyDeviceToHost);
}

// Copies to `out` what `n` threads find in their own memory, STACK_WORDS words each (read_stacks).
int ptau_gpu_read_stacks(uint32_t* out, size_t n, int write, uint32_t value) {
    uint32_t* words = nullptr;
    size_t bytes = n * STACK_WORDS * sizeof(uint32_t);
    cudaError_t e = cudaMalloc(&words, bytes);
    if (e == cudaSuccess) e = cudaMemset(words, 0, bytes);
    if (e == cudaSuccess) {
        read_stacks<<<(unsigned)((n + THREADS_PER_BLOCK - 1) / THREADS_PER_BLOCK), THREADS_PER_BLOCK>>>(words, (uint32_t)n, write, value);
        e = cudaGetLastError();
        cudaError_t finished = cudaDeviceSynchronize();
        if (e == cudaSuccess) e = finished;
    }
    if (e == cudaSuccess) e = cudaMemcpy(out, words, bytes, cudaMemcpyDeviceToHost);
    cudaError_t freed = cudaFree(words);
    return e == cudaSuccess ? freed : e;
}

int ptau_gpu_close(void* context) {
    context_t* c = (context_t*)context;
    cudaError_t e = cudaSuccess;
    if (c->scalars != nullptr) e = cudaMemset(c->scalars, 0, c->scalar_bytes);
    cudaError_t synced = cudaDeviceSynchronize();
    if (e == cudaSuccess) e = synced;
    void* buffers[] = {c->points, c->scalars, c->products, c->status};
    for (void* buffer : buffers) {
        cudaError_t freed = cudaFree(buffer); // freeing a null pointer is allowed
        if (e == cudaSuccess) e = freed;
    }
    cudaError_t freed = cudaFreeHost(c->host_scalars);
    if (e == cudaSuccess) e = freed;
    delete c;
    return e;
}

const char* ptau_gpu_error(int code) { return cudaGetErrorString((cudaError_t)code); }

} // extern "C"
