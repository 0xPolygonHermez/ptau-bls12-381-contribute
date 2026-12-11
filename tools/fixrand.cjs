// TEST ORACLE ONLY. Preload that replaces the OS randomness of Node with fixed bytes, so that
// snarkjs `contribute` / `challenge contribute` become deterministic without touching the branch:
//   PTAU_FIXED_RANDOM=<hex> node --require ./fixrand.cjs <snarkjs>/build/cli.cjs powersoftau contribute ...
// Every randomFillSync call is filled with the hex pattern repeated from its start.
// A contribution made this way has a public secret: never use it outside tests.
const crypto = require("crypto");
const hex = process.env.PTAU_FIXED_RANDOM;
if (!hex || hex.length % 2 || /[^0-9a-f]/i.test(hex)) throw new Error("fixrand: set PTAU_FIXED_RANDOM to a hex string");
const pattern = Buffer.from(hex, "hex");
crypto.randomFillSync = function (array) {
    const out = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
    for (let i = 0; i < out.length; i++) out[i] = pattern[i % pattern.length];
    return array;
};
process.stderr.write("fixrand: OS randomness REPLACED by a fixed pattern (test oracle only)\n");
