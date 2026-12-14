// Dumps states of the BLAKE2b hash of snarkjs (@noble/hashes, stored with misc.toPartialHash)
// for the native implementation: tests/vectors/hash_states.json.
//   node gen_hash_states.mjs <snarkjs dir> <out.json>
// It hashes 4.3 GB in JavaScript: a minute or two.
import fs from "fs";

const [SJ, outName] = process.argv.slice(2);
if (!SJ || !outName) throw new Error("usage: node gen_hash_states.mjs <snarkjs dir> <out.json>");
const { blake2b } = await import(`${SJ}/node_modules/@noble/hashes/esm/blake2b.js`);
const { toPartialHash } = await import(`${SJ}/src/misc.js`);
const hex = (b) => Buffer.from(b).toString("hex");

// 1. Sequences of updates of any length, each from the start of its own array, as snarkjs hands
//    them over: the state after every update, and the hash. Byte i of update j of sequence s is
//    the top byte of (i + 7 j + s) * 2654435761 mod 2^32.
const filler = (n, salt) => { const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = (Math.imul(i + salt, 2654435761) >>> 24) & 0xff; return b; };
let x = 0x12345678;   // xorshift32
const random = () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
const lengths = [0, 1, 2, 3, 4, 63, 64, 65, 96, 127, 128, 129, 191, 192, 255, 256, 257, 383, 384, 385, 512, 1000, 1152, 4096];
const sequences = [];
for (let s = 0; s < 32; s++) {
    const updates = [];
    for (let j = 0, n = 1 + random() % 6; j < n; j++) updates.push(random() % 4 == 0 ? random() % 700 : lengths[random() % lengths.length]);
    const hash = blake2b.create({ dkLen: 64 });
    const states = updates.map((length, j) => { hash.update(filler(length, 7 * j + s)); return hex(toPartialHash(hash)); });
    sequences.push({ updates, states, hash: hex(hash.digest()) });
}

// 2. A hash fed as `powersoftau contribute` feeds the hash of a response: 64 bytes, then updates
//    of 524,256 bytes; the state, then the hash after 1152 more bytes. Byte i of update u is
//    (31 i + u) mod 256; the 64 bytes are 7 and the 1152 are 9. The last one passes 2^32 bytes.
const UPDATE = 524256;
const responses = [1, 5, 8200].map((updates) => {
    const hash = blake2b.create({ dkLen: 64 });
    hash.update(new Uint8Array(64).fill(7));
    const update = new Uint8Array(UPDATE);
    for (let u = 0; u < updates; u++) {
        for (let i = 0; i < UPDATE; i++) update[i] = (31 * i + u) & 0xff;
        hash.update(update);
    }
    const state = hex(toPartialHash(hash));
    hash.update(new Uint8Array(1152).fill(9));
    return { updates, state, hash: hex(hash.digest()) };
});

// 3. A hash fed as `powersoftau import response` feeds the hash of a response: 64 bytes, then
//    for each section updates of 8,388,576 bytes and a shorter one; the state, then the hash
//    after 1152 more bytes. Byte i of update u, counted over all sections, is (31 i + u) mod 256.
//    The last one ends as a response does, with one point of G2 after a longer section: its
//    state tells this cut from longer and from shorter ones.
const IMPORT_UPDATE = 8388576;
const imports = [[[4800], [9600]], [[IMPORT_UPDATE, IMPORT_UPDATE, 48000], [IMPORT_UPDATE, 96000], [IMPORT_UPDATE]],
    [[IMPORT_UPDATE, IMPORT_UPDATE, IMPORT_UPDATE, 48], [96]]].map((sections) => {
    const hash = blake2b.create({ dkLen: 64 });
    hash.update(new Uint8Array(64).fill(7));
    let u = 0;
    for (const length of sections.flat()) {
        const update = new Uint8Array(length);
        for (let i = 0; i < length; i++) update[i] = (31 * i + u) & 0xff;
        hash.update(update);
        u++;
    }
    const state = hex(toPartialHash(hash));
    hash.update(new Uint8Array(1152).fill(9));
    return { sections, state, hash: hex(hash.digest()) };
});

fs.writeFileSync(outName, JSON.stringify({ source: "snarkjs 0.8.0, @noble/hashes 1.7.1", sequences, responses, imports }) + "\n");
