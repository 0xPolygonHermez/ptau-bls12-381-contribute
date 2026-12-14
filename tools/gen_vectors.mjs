// Dumps test vectors from snarkjs (BLS12-381 engine) for the native implementation.
//   node gen_vectors.mjs <snarkjs dir> <out.json>
// Everything is hex. "lem", "u", "c" are the three point encodings of snarkjs (see docs/SPEC.md).
import fs from "fs";

const [SJ, outName] = process.argv.slice(2);
if (!SJ || !outName) throw new Error("usage: node gen_vectors.mjs <snarkjs dir> <out.json>");
const { getCurveFromName } = await import(`${SJ}/src/curves.js`);
const { ChaCha } = await import(`${SJ}/node_modules/ffjavascript/main.js`);
const keyPair = await import(`${SJ}/src/keypair.js`);
const ptauUtils = await import(`${SJ}/src/powersoftau_utils.js`);

const curve = await getCurveFromName("bls12381");
const { Fr, F1, F2, G1, G2 } = curve;
const hex = (b) => Buffer.from(b).toString("hex");
const big = (x, bytes) => x.toString(16).padStart(bytes * 2, "0");   // big-endian hex of a bigint

function enc(G, P) {
    const n = G.F.n8;
    const lem = new Uint8Array(2 * n), u = new Uint8Array(2 * n), c = new Uint8Array(n);
    const A = G.toAffine(P);
    G.toRprLEM(lem, 0, A); G.toRprUncompressed(u, 0, A); G.toRprCompressed(c, 0, A);
    return { lem: hex(lem), u: hex(u), c: hex(c) };
}
const seeds = [[1, 2, 3, 4, 5, 6, 7, 8], [0, 0, 0, 0, 0, 0, 0, 0], [0xffffffff, 0, 0xdeadbeef, 7, 0x80000000, 1, 2, 3],
    [11, 22, 33, 44, 55, 66, 77, 88], [0x12345678, 0x9abcdef0, 0x0fedcba9, 0x87654321, 5, 6, 7, 8]];

const out = { source: "snarkjs 0.8.0", curve: "bls12381", r: big(curve.r, 32), q: big(curve.q, 48) };

// 1. ChaCha: the first 40 words of the stream for each seed
out.chacha = seeds.map((seed) => {
    const rng = new ChaCha(seed);
    const words = []; for (let i = 0; i < 40; i++) words.push(rng.nextU32());
    return { seed, words };
});

// 2. Fr.fromRng: three consecutive draws; value = the field element as an integer (not Montgomery)
out.fr_from_rng = seeds.map((seed) => {
    const rng = new ChaCha(seed);
    const values = []; for (let i = 0; i < 3; i++) values.push(big(Fr.toObject(Fr.fromRng(rng)), 32));
    return { seed, values, next_word: rng.nextU32() };
});

// 3. G1.fromRng and G2.fromRng: two consecutive draws each
for (const [name, G] of [["g1_from_rng", G1], ["g2_from_rng", G2]]) {
    out[name] = seeds.map((seed) => {
        const rng = new ChaCha(seed);
        const points = [enc(G, G.fromRng(rng)), enc(G, G.fromRng(rng))];
        return { seed, points, next_word: rng.nextU32() };
    });
}

// 4. encodings of known points: k*g for small k and for -k (both signs of y), and infinity
for (const [name, G] of [["g1_points", G1], ["g2_points", G2]]) {
    const list = [];
    for (let k = 1n; k <= 12n; k++) {
        list.push({ k: big(k, 32), ...enc(G, G.timesScalar(G.g, k)) });
        list.push({ k: big(curve.r - k, 32), ...enc(G, G.timesScalar(G.g, curve.r - k)) });
    }
    list.push({ k: big(0n, 32), ...enc(G, G.zero) });
    out[name] = list;
}

// 5. the sign rule of the fields ("isNegative"), on elements that need not be coordinates of a point
const half = (curve.q - 1n) / 2n;
const f1s = [0n, 1n, 2n, half - 1n, half, half + 1n, half + 2n, curve.q - 2n, curve.q - 1n];
out.f1_is_negative = f1s.map((a) => ({ a: big(a, 48), neg: F1.isNegative(F1.e(a)) }));
out.f2_is_negative = [];
for (const c0 of [0n, 1n, half, half + 1n, curve.q - 1n]) {
    for (const c1 of [0n, 1n, half, half + 1n, curve.q - 1n]) {
        // built by hand: F2.e([c0, c1]) of ffjavascript 0.3.1 throws (wrong offset for the second coefficient)
        const e = new Uint8Array(96); e.set(F1.e(c0), 0); e.set(F1.e(c1), 48);
        out.f2_is_negative.push({ c0: big(c0, 48), c1: big(c1, 48), neg: F2.isNegative(e) });
    }
}

// 6. batchApplyKey(points, first, inc): point i is multiplied by first*inc^i
const edge = [[0n, 5n], [1n, 1n], [1n, 0n], [curve.r - 1n, 1n], [1n, curve.r - 1n], [5n, 7n],
    [0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdefn % curve.r, 0x0fedcba987654321n]];
for (const [name, G] of [["g1_apply_key", G1], ["g2_apply_key", G2]]) {
    const sG = G.F.n8 * 2, n = 6;
    const rng = new ChaCha([9, 9, 9, 9, 9, 9, 9, 9]);
    const input = new Uint8Array(sG * n);
    for (let i = 0; i < n; i++) G.toRprLEM(input, sG * i, G.toAffine(i == 0 ? G.g : G.fromRng(rng)));
    const cases = [];
    for (const [first, inc] of edge) {
        const o = await G.batchApplyKey(input, Fr.e(first), Fr.e(inc));
        cases.push({ first: big(first, 32), inc: big(inc, 32), output_lem: hex(o) });
    }
    out[name] = { input_lem: hex(input), cases };
}

// 7. key pair of a contribution: createPTauKey(curve, challengeHash, rng)
out.keypair = seeds.slice(0, 3).map((seed, j) => {
    const challenge = new Uint8Array(64); for (let i = 0; i < 64; i++) challenge[i] = (i * 7 + j * 31 + 1) & 0xff;
    const key = keyPair.createPTauKey(curve, challenge, new ChaCha(seed));
    const pub = new Uint8Array(6 * 96 + 3 * 192);
    ptauUtils.toPtauPubKeyRpr(pub, 0, curve, key, false);
    const o = { seed, challenge: hex(challenge), pubkey_u: hex(pub) };
    for (const k of ["tau", "alpha", "beta"]) {
        o[k] = { prv: big(Fr.toObject(key[k].prvKey), 32), g1_s: enc(G1, key[k].g1_s), g1_sx: enc(G1, key[k].g1_sx),
            g2_sp: enc(G2, key[k].g2_sp), g2_spx: enc(G2, key[k].g2_spx) };
    }
    return o;
});

// 8. the generator of a contribution: getRandomRng(entropy). Only when the OS randomness is fixed
//    (node --require fixrand.cjs, PTAU_FIXED_RANDOM set): otherwise the vector is not reproducible.
if (process.env.PTAU_FIXED_RANDOM) {
    const misc = await import(`${SJ}/src/misc.js`);
    const os = Buffer.from(process.env.PTAU_FIXED_RANDOM, "hex");
    if (os.length != 64) throw new Error("PTAU_FIXED_RANDOM must be 64 bytes");
    out.entropy_rng = [];
    // never an empty text: snarkjs would ask for one on the terminal
    const long = "0123456789 abcdefghijklmnopqrstuvwxyz ".repeat(3);   // 111 bytes: longer than a hash
    for (const text of ["oracle", "x", "contribució número 3 ✓", "  spaces kept  ", "Case Kept", long]) {
        const rng = await misc.getRandomRng(text);
        const words = []; for (let i = 0; i < 20; i++) words.push(rng.nextU32());
        out.entropy_rng.push({ os_random: hex(os), text, words });
    }
}

// 9. points that a contribution must refuse, built with this library's field arithmetic:
//    on the curve but outside the subgroup of order r (the first three found from small x), and
//    (4x, 8y) for the generator, which is on y^2 = x^3 + 64b and not on the curve.
for (const [name, G] of [["g1_outside", G1], ["g2_outside", G2]]) {
    const F = G.F, n = F.n8;
    const small = (k) => {              // the field element k (Fp), or k + u (Fp2)
        if (F === F1) return F1.e(k);
        const e = new Uint8Array(n); e.set(F1.e(k), 0); e.set(F1.e(1), n / 2); return e;
    };
    const scale = (k, a) => {           // k * a for a small integer k
        let acc = a; for (let i = 1; i < k; i++) acc = F.add(acc, a); return acc;
    };
    const uncompressed = (x, y) => {
        const P = new Uint8Array(2 * n); P.set(x, 0); P.set(y, n);
        const u = new Uint8Array(2 * n); G.toRprUncompressed(u, 0, P); return hex(u);
    };
    const outside = [];
    for (let k = 1; outside.length < 3; k++) {
        const x = small(k);
        const x3b = F.add(F.mul(F.square(x), x), G.b);
        if (!F.isSquare(x3b)) continue;
        outside.push(uncompressed(x, F.sqrt(x3b)));
    }
    // the 64 smallest x: x as U writes it, and when x^3 + b is a square, the two points with
    // that x in LEM and in C; no point has the other x
    const small_x = [];
    for (let k = 1; k <= 64; k++) {
        const x = small(k);
        const x3b = F.add(F.mul(F.square(x), x), G.b);
        const entry = { x: uncompressed(x, F.zero).slice(0, 2 * n) };
        if (F.isSquare(x3b)) {
            const y = F.sqrt(x3b);
            entry.points = [y, F.neg(y)].map((y) => {
                const P = new Uint8Array(2 * n); P.set(x, 0); P.set(y, n);
                const lem = new Uint8Array(2 * n), c = new Uint8Array(n);
                G.toRprLEM(lem, 0, P); G.toRprCompressed(c, 0, P);
                return { lem: hex(lem), c: hex(c) };
            });
        }
        small_x.push(entry);
    }
    const g = G.toAffine(G.g);
    out[name] = { on_curve_outside_subgroup: outside,
        off_curve_scaled_generator: uncompressed(scale(4, g.slice(0, n)), scale(8, g.slice(n))),
        small_x };
}

fs.writeFileSync(outName, JSON.stringify(out, null, 1));
console.log(`wrote ${outName}: ${fs.statSync(outName).size} bytes`);
await curve.terminate();
