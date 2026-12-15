# Specification: a snarkjs powers-of-tau contribution on BLS12-381

## 0. Status, scope and authority

This document specifies one step of a powers-of-tau ceremony run with snarkjs on BLS12-381:
the contribution. Two commands of snarkjs make one, and they apply the same secrets to the
same points:

- `powersoftau contribute` reads a `.ptau` file and writes a new `.ptau` file (§6.4);
- `powersoftau challenge contribute` reads a challenge file and writes a response file
  (§6.1).

It also specifies the two commands that convert between these files. They use no secret:

- `powersoftau export challenge` writes the challenge file of a `.ptau` file (§6.6);
- `powersoftau import response` writes the new `.ptau` file from the old one and a response
  file (§6.7).

And it specifies the command that ends phase 1. It uses no secret either:

- `powersoftau prepare phase2` writes the `.ptau` file that the setup of a circuit reads:
  the input file, and its points in the Lagrange basis (§6.8).

§5 says what these files are. An implementation that follows this document writes the file
that the snarkjs command writes, byte for byte: a contribution for the same random input, a
conversion or a preparation for the same files.

The reference is snarkjs 0.8.0, with the libraries it installs (ffjavascript 0.4.0,
wasmcurves 0.3.0, @noble/hashes 1.7.1). For
everything that decides the bytes of a file, snarkjs is the reference: a difference that §7
does not list is an error in this document.

§1 to §6 are normative, and so are the sentences of §8 that say MUST. MUST marks what byte
identity or the safety of a contribution requires. The rest of §7 to §10 and the appendix
are informative. How ptau-native computes what is specified here (threads, the GPU backend,
the handling of secrets in memory) is in [DESIGN.md](DESIGN.md).

## 1. Conventions

- §N is section N of this document. Elsewhere, a section is a part of a file (§5).
- `powersoftau contribute`, `powersoftau challenge contribute`,
  `powersoftau export challenge` and `powersoftau import response`, without the name of a
  program, are the commands of any implementation. A sentence that holds for one program
  only names it, as in `snarkjs powersoftau contribute`.
- Bytes are written in hexadecimal. `a ‖ b` is the concatenation of two byte strings.
- `BE(a, n)` is the integer `a` as `n` bytes, most significant byte first, and `LE(a, n)`
  the same integer with the least significant byte first.
- Bit 7 of a byte is its most significant bit (`0x80`), bit 6 the next one (`0x40`).
- Indices start at 0. A 32-bit word is an integer from 0 to 2^32 - 1.
- `[k]P` is the point `P` multiplied by the integer `k`. `O` is the point at infinity, the
  identity of a group.
- `H(m)` is BLAKE2b-512 of the byte string `m` as in RFC 7693: 64 bytes of output, no key,
  no salt, no personalization.
- U, C and LEM are the names of snarkjs for its three point encodings (§3).

## 2. BLS12-381 parameters

The curve parameter is `z = -0xd201000000010000`, and

```
r  = z^4 - z^2 + 1
p  = (z - 1)^2 * r / 3 + z
h1 = (z - 1)^2 / 3
h2 = (z^8 - 4 z^7 + 5 z^6 - 4 z^4 + 6 z^3 - 4 z^2 - 4 z + 13) / 9
```

which gives

```
p  = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
r  = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
h1 = 0x396c8c005555e1568c00aaab0000aaab
h2 = 0x5d543a95414e7f1091d50792876a202cd91de4547085abaa68a205b2e5a7ddfa628f1cb4d9e82ef21537e293a6691ae1616ec6e786f0c70cf1c38e31c7238e5
```

`p` has 381 bits and `r` has 255. Fp is the field of integers modulo `p` and Fr the field
modulo `r`. Fp2 is Fp[u]/(u^2 + 1): its elements are `c0 + c1*u` with `c0`, `c1` in Fp, and
`u^2 = -1`.

| Group | Curve | Defined over | Order of the curve | Subgroup |
| --- | --- | --- | --- | --- |
| G1 | E1: `y^2 = x^3 + 4` | Fp | `h1 * r` | the points `P` with `[r]P = O` |
| G2 | E2: `y^2 = x^3 + 4(1 + u)` | Fp2 | `h2 * r` | the points `P` with `[r]P = O` |

`h1` and `h2` are the cofactors. Both groups have order `r` and contain `O`. The prime `r`
divides neither cofactor, so each curve has exactly one subgroup of order `r` over its
field: a point with coordinates in that field is in the group exactly when `[r]P = O`.

The generators `g1` and `g2` are the standard ones. Their coordinates:

```
g1.x    = 0x17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb
g1.y    = 0x08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1
g2.x.c0 = 0x024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8
g2.x.c1 = 0x13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e
g2.y.c0 = 0x0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801
g2.y.c1 = 0x0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be
```

**Sign.** An element `a` of Fp, taken as an integer from 0 to `p - 1`, is *negative* when
`a > (p - 1) / 2`. An element `c0 + c1*u` of Fp2 is negative when `c1` is negative, or when
`c1 = 0` and `c0` is negative. A point is negative when its `y` is. This is the
"lexicographically largest" rule of the Zcash encoding of BLS12-381.

## 3. Encodings

**Field elements.** `EncFp(a) = BE(a, 48)` for the integer `a` from 0 to `p - 1`: big-endian
and in the standard (not Montgomery) representation. `EncFp2(c0 + c1*u) = EncFp(c1) ‖
EncFp(c0)`: the coefficient of `u` comes first.

**Points.** `Enc` is `EncFp` in G1 and `EncFp2` in G2, so a coordinate takes 48 bytes in G1
and 96 in G2.

| Encoding | Point `(x, y)` | Point at infinity | Bytes, G1 | Bytes, G2 | Where points are written this way |
| --- | --- | --- | --- | --- | --- |
| U (uncompressed) | `Enc(x) ‖ Enc(y)` | all bytes zero | 96 | 192 | in a challenge file, in the public key, and as input of the hash of §6.2 |
| C (compressed) | `Enc(x)`, with bit 7 of byte 0 set when the point is negative | `0x40`, then zero bytes | 48 | 96 | in the sections of a response file, and as input of the response hash |
| LEM (little-endian Montgomery) | `Mont(x) ‖ Mont(y)` | all bytes zero | 96 | 192 | in a `.ptau` file |

`p` has 381 bits, so the three top bits of byte 0 of `Enc(x)` are zero before the flag is
set. U of a point other than the point at infinity is its Zcash uncompressed encoding. C is
not the Zcash compressed encoding: the flags are in other bits.

**Decoding U.** Each of the 2 (G1) or 4 (G2) 48-byte strings is read as a big-endian
integer, which MUST be smaller than `p`. The string of all zero bytes decodes to the point
at infinity. Nothing else is accepted: no bit of the input is a flag.

**LEM.** `Mont(a) = LE(a * 2^384 mod p, 48)` for an element `a` of Fp: its Montgomery form,
least significant byte first. `Mont(c0 + c1*u) = Mont(c0) ‖ Mont(c1)`: here `c0` comes
first. To decode, each 48-byte string is read as a little-endian integer `m`, which MUST be
smaller than `p`, and the element is `m * 2^-384 mod p`. The string of all zero bytes
decodes to the point at infinity.

The same point has one encoding of each kind, and the three carry the same information: U
and LEM hold both coordinates, C holds `x` and the sign of `y`.

**Decoding C.** If bit 6 of byte 0 is set, the bytes stand for the point at infinity,
whatever the other bits are. Otherwise bit 7 of byte 0 is the sign, and with that bit
cleared the bytes are `Enc(x)`: each 48-byte integer MUST be smaller than `p`, which an
encoding with bit 5 of byte 0 set is not. The point is the `(x, y)` of the curve of its
group whose `y` is negative exactly when the sign bit is set. When no `y` satisfies the
equation of the curve, no point has this `x`. No point has `y = 0`: it would have order 2,
and `h1 * r` and `h2 * r` are odd. So C of a decoded point other than the point at infinity
is the bytes it was decoded from.

A contribution never decodes C and never encodes the point at infinity. Only
`powersoftau import response` decodes C (§6.7).

## 4. Randomness

### 4.1 The word stream

`Stream(k)` is a sequence of 32-bit words made from eight 32-bit words `k[0..7]`, by the
block function of ChaCha with 20 rounds. The stream comes in blocks of 16 words: block 0,
then block 1, and so on, as many as the samples need. The number `j` of a block is below
2^32. Block `j` is made in three steps:

1. Its input state is 16 words: words 0 to 3 are
   `0x61707865, 0x3320646e, 0x79622d32, 0x6b206574`; words 4 to 11 are `k[0..7]`; word 12
   is `j`; words 13 to 15 are zero.
2. The block function applies 10 double rounds (the 20 rounds) to a copy `w` of the input
   state, and then adds the input state to the result, word by word modulo 2^32.
3. The 16 words of that sum, in order, are the 16 words of block `j`.

A double round is eight quarter-rounds `QR(a, b, c, d)` on the words of `w` with these
indices, in this order: (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), then
(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14). With `+` modulo 2^32, `^` the
exclusive or and `<<<` a rotation to the left of a 32-bit word:

```
QR(a, b, c, d):  w[a] += w[b];  w[d] ^= w[a];  w[d] <<<= 16;
                 w[c] += w[d];  w[b] ^= w[c];  w[b] <<<= 12;
                 w[a] += w[b];  w[d] ^= w[a];  w[d] <<<= 8;
                 w[c] += w[d];  w[b] ^= w[c];  w[b] <<<= 7;
```

The words are integers: there is no byte order to choose. One stream serves every sample
that is taken from it, in order, and no word is skipped between two samples. A contribution
uses a few blocks.

*Note.* With a library, this is the key stream of the original ChaCha20 (64-bit block
counter and 64-bit nonce, both zero at the start) under the 32-byte key made of `k[0]` to
`k[7]`, each as 4 bytes with the least significant first; the key stream is cut into
4-byte groups, each read as a word with its least significant byte first.

`StreamFromHash(d)`, for a 64-byte string `d`, is `Stream(k)` with `k[i]` the big-endian
integer in bytes `4i` to `4i + 3` of `d`, for `i` from 0 to 7. Bytes 32 to 63 of `d` are not
used.

### 4.2 Samples

Each of these takes the next words of a stream `S`.

- `Word(S)`: the next word.
- `U64(S)`: `hi = Word(S)`, then `lo = Word(S)`; the result is `hi * 2^32 + lo`.
- `Bool(S)`: true when `Word(S)` is odd.
- `SampleFr(S)`, by rejection: take four samples `a0 = U64(S)`, `a1 = U64(S)`,
  `a2 = U64(S)`, `a3 = U64(S)`, in that order, and let
  `v = (a0 + a1 * 2^64 + a2 * 2^128 + a3 * 2^192) mod 2^255`. If `v` is not smaller than
  `r`, start again with four new samples: the words of a rejected attempt are spent. The
  result is `v * 2^-256 mod r`. (snarkjs keeps field elements in Montgomery form and
  stores `v` as one.)
- `SampleFp(S)`, by rejection: the same with six `U64` samples and `mod 2^381`, repeated
  until `v < p`. The result is `v * 2^-384 mod p`.
- `SampleFp2(S)`: `c0 = SampleFp(S)`, then `c1 = SampleFp(S)`; the result is `c0 + c1*u`.
- `SamplePoint(G, S)`, for G1 (coordinates in Fp, `b = 4`, `h = h1`) or G2 (coordinates in
  Fp2, `b = 4(1 + u)`, `h = h2`):
  1. `x` = a sample of the coordinate field (`SampleFp` or `SampleFp2`), then
     `greatest = Bool(S)`.
  2. If `x^3 + b` is not a square in the coordinate field, go back to step 1: the words
     of the rejected `x` and of its `greatest` are spent.
  3. `y` is the square root of `x^3 + b` that is negative when `greatest` is true, and
     the one that is not negative when it is false. The two roots are `y` and `-y` and
     exactly one is negative, so any method of taking a square root gives the same
     result. (`y = 0` does not happen: both curves have odd order.)
  4. The result is `[h](x, y)`: a plain multiplication by the cofactor of §2.

`SamplePoint` is neither `hash_to_curve` nor `clear_cofactor` of RFC 9380, and a cofactor
clearing by endomorphisms or by an effective cofactor gives a different point.

### 4.3 The seed of a contribution

`e` is 64 bytes from the random generator of the operating system. `t` is the UTF-8
encoding of the random text, a text chosen by the contributor, which MUST NOT be empty; it
has no terminator and is not normalized. The stream of the contribution is
`StreamFromHash(H(e ‖ t))`.

## 5. Files

A `.ptau` file is the state of a ceremony: its points and one record for each contribution
made so far, so the file carries its own history (§5.3). A challenge file is the input of
one contribution: the hash of the previous response and the same points. A response file
is the result: the hash of the challenge, the new points and the public key (§5.2).
`powersoftau export challenge` writes the challenge file of a `.ptau` file (§6.6), and
`powersoftau import response` writes the new `.ptau` file from the old one and a response
file (§6.7).

### 5.1 The sections

`N = 2^power`. A ceremony has five sections, in this order in every file:

| Section | Group | Points | `first` |
| --- | --- | --- | --- |
| tauG1 | G1 | `2N - 1` | 1 |
| tauG2 | G2 | `N` | 1 |
| alphaTauG1 | G1 | `N` | `alpha` |
| betaTauG1 | G1 | `N` | `beta` |
| betaG2 | G2 | 1 | `beta` |

In a new ceremony every point is the generator of its group.

### 5.2 Challenge and response files

A challenge file, `576 N + 160` bytes:

| Offset | Bytes | Content |
| --- | --- | --- |
| 0 | 64 | the response hash of the previous contribution; `H` of the empty string in the first challenge of a ceremony |
| 64 | `96 (2N - 1)` | tauG1, in U |
| `192 N - 32` | `192 N` | tauG2, in U |
| `384 N - 32` | `96 N` | alphaTauG1, in U |
| `480 N - 32` | `96 N` | betaTauG1, in U |
| `576 N - 32` | 192 | betaG2, in U |

A response file, `288 N + 1264` bytes:

| Offset | Bytes | Content |
| --- | --- | --- |
| 0 | 64 | the challenge hash |
| 64 | `48 (2N - 1)` | tauG1, in C |
| `96 N + 16` | `96 N` | tauG2, in C |
| `192 N + 16` | `48 N` | alphaTauG1, in C |
| `240 N + 16` | `48 N` | betaTauG1, in C |
| `288 N + 16` | 96 | betaG2, in C |
| `288 N + 112` | 1152 | the public key (§6.2) |

Below, *challenge* and *response* alone mean these files. The *challenge hash* is `H` of
the whole challenge file, its first 64 bytes included. The *response hash* is `H` of the
whole response file. A challenge does not store its power: it follows from the size of the
file.

The challenge of a `.ptau` file is the file that `powersoftau export challenge` writes
from it (§6.6): the response hash of its last contribution and its five sections in U. A
`.ptau` file and its challenge hold the same points.

### 5.3 The `.ptau` file

A sequence of numbered sections. Integers are little-endian.

| Bytes | Content |
| --- | --- |
| 4 | `70 74 61 75`, the characters `ptau` |
| 4 | the version, 1 |
| 4 | the number of sections |
| | the sections: for each, its number (4 bytes), the size of its content (8 bytes), and its content |

| Section | Content | Bytes |
| --- | --- | --- |
| 1 | the header: `LE(48, 4) ‖ LE(p, 48) ‖ LE(power, 4) ‖ LE(ceremony power, 4)` | 60 |
| 2 | tauG1, in LEM | `96 (2N - 1)` |
| 3 | tauG2, in LEM | `192 N` |
| 4 | alphaTauG1, in LEM | `96 N` |
| 5 | betaTauG1, in LEM | `96 N` |
| 6 | betaG2, in LEM | 192 |
| 7 | the contributions: their number (4 bytes) and one record for each, in order | `4 +` the records |
| 12 to 15 | what `snarkjs powersoftau prepare phase2` adds | |

snarkjs writes sections 1 to 7 in this order, and the file a contribution writes has
exactly these: `576 N + 256` bytes and its records. A reader finds a section by its number,
wherever it is. The two powers of the header are equal, except in a file that
`snarkjs powersoftau truncate` cut from a larger ceremony, which cannot take a contribution.

The record of a contribution:

| Bytes | Content |
| --- | --- |
| 672 | five points of the file after the contribution, in LEM: points 1 of tauG1 and of tauG2, points 0 of alphaTauG1, of betaTauG1 and of betaG2 |
| 1152 | the public key (§6.2), each of its nine points in LEM instead of U |
| 216 | the state of the response hash (§6.5) |
| 64 | the next challenge hash: the challenge hash of the file after the contribution |
| 4 | the type: 0 for a contribution, 1 for a beacon |
| 4 | the number of bytes of the parameters |
| | the parameters |

A parameter is a byte with its kind, and its value. The kinds are in increasing order and
none is repeated:

| Kind | Value | Present |
| --- | --- | --- |
| 1 | the name: one byte with its length, then that many bytes of UTF-8 | when the contribution has a name |
| 2 | one byte: the number of iterations of a beacon, as a power of two | in a beacon only |
| 3 | the hash of a beacon: one byte with its length, then that many bytes | in a beacon only |

snarkjs decodes a name when it reads a record and encodes it when it writes the record
again, and keeps its first 64 UTF-16 code units only. So a name MUST be valid UTF-8, of 1
to 64 UTF-16 code units, and MUST NOT start with U+FEFF: other names do not survive.

## 6. The contribution

§6.1 and §6.4 are the procedures of `powersoftau challenge contribute` and of
`powersoftau contribute`. Both make the key pair of §6.2 and validate their input as in
§6.3. §6.5 is the state of the response hash, which `powersoftau contribute` and
`powersoftau import response` write in a record. When a contribution stops, at any step, no
response and no new `.ptau` file is left.

§6.6 and §6.7 are the two conversions between the files of a contribution. They make no key
pair and use no secret. When one stops, at any step, no challenge and no new `.ptau` file
is left.

### 6.1 `powersoftau challenge contribute`

Input: a challenge file, `e` and `t` (§4.3). Output: a response file.

1. Find `N` from the size of the challenge. If the size is not `576 * 2^power + 160`
   for a power from 1 to 28, stop.
2. `ch` = the challenge hash.
3. `S = StreamFromHash(H(e ‖ t))`. Make the key pair with `S` and `ch` (§6.2).
   It gives the secrets `tau`, `alpha`, `beta` and the public key.
4. Write `ch`.
5. For each section in order, and for `i` from 0 to its number of points minus 1: decode
   point `i` from U, validate it (§6.3), multiply it by the scalar
   `first * tau^i mod r`, and write the product in C. So point 0 of tauG1 and of tauG2
   is multiplied by 1, and the point of betaG2 by `beta`.
6. Write the public key.

The first 64 bytes of the challenge are covered by `ch` and otherwise not interpreted: a
contributor cannot check them.

### 6.2 The key pair

From the stream `S` of the contribution, in this order:

1. `tau = SampleFr(S)`, `alpha = SampleFr(S)`, `beta = SampleFr(S)`.
2. For `(index, x)` in `(0, tau)`, `(1, alpha)`, `(2, beta)`, in that order:
   1. `s = SamplePoint(G1, S)` and `sx = [x]s`.
   2. `d = H(BE(index, 1) ‖ ch ‖ U(s) ‖ U(sx))`, a hash of 1 + 64 + 96 + 96 bytes.
   3. `sp = SamplePoint(G2, StreamFromHash(d))`, on a stream of its own, and
      `spx = [x]sp`.

`sp` is derived, not random: anyone can compute it from `ch`, `s` and `sx`.

The contribution MUST stop if a secret is zero, or if a sampled point is the point at
infinity. snarkjs does not look (§7); with them the response would hold the point at
infinity.

The public key is 1152 bytes:

```
U(tau.s) ‖ U(tau.sx) ‖ U(alpha.s) ‖ U(alpha.sx) ‖ U(beta.s) ‖ U(beta.sx)
         ‖ U(tau.spx) ‖ U(alpha.spx) ‖ U(beta.spx)
```

For each secret `x` it is a proof that the contributor knew `x`, tied to this challenge:
`s` and `sx` have ratio `x` in G1, and so have `sp` and `spx` in G2. The construction is
that of Bowe, Gabizon and Miers (§10).

### 6.3 Input validation

A secret scalar MUST NOT be applied to a point that has not passed these checks. The
points are taken in file order and the first one that fails stops the contribution, with
the first of these reasons that applies to it:

1. one of its 48-byte integers is not smaller than `p` (§3), in U in a challenge and in LEM
   in a `.ptau` file;
2. it is the point at infinity;
3. it is not on the curve of its group;
4. it is not in the subgroup: `[r]P` is not `O`.

The checks are per point. They do not establish that the sections hold consistent powers
of one `tau`, nor that the first 64 bytes of a challenge are the hash of a real response:
that is the work of the verifier (§8).

### 6.4 `powersoftau contribute`

Input: the old `.ptau` file, `e` and `t` (§4.3), and optionally a name. Output: the new
`.ptau` file.

1. Read the header and the records of the old file. Stop if the file is not a `ptau`
   container of version 1, if the header is not that of BLS12-381, if the power is not
   from 1 to 28 or differs from the ceremony power, or if one of sections 2 to 6 is missing
   or has not the size of the power. Stop if section 7 has more than 2^26 bytes or does
   not end with its last record, or if a record is not in the form of §5.3: its type is 0
   or 1, its parameters are those of its type, with both parameters of a beacon in a
   beacon, and the state of its response hash is one that a hash can be in (§6.5). Stop if
   the next challenge hash of the last record is 64 bytes `ff`: snarkjs writes that when
   it has not computed the hash.
2. `ch` = the next challenge hash of the last record. In a file without contributions,
   `ch` is the hash of the challenge of a new ceremony:
   `H(H("") ‖ U(g1) × (2N - 1) ‖ U(g2) × N ‖ U(g1) × N ‖ U(g1) × N ‖ U(g2))`.
3. `S = StreamFromHash(H(e ‖ t))`. Make the key pair with `S` and `ch` (§6.2).
4. For each section in order, and for `i` from 0 to its number of points minus 1: decode
   point `i` from LEM, validate it (§6.3) and multiply it by the scalar
   `first * tau^i mod r`.
5. Check the old file against `ch`: with `prev` the response hash of the last record
   (§6.5), or `H("")` in a file without contributions, `H(prev ‖ U(points))` over
   the five old sections MUST be `ch`. This is the hash of the challenge of the old file.
   If it is not `ch`, the points are not those that the last contribution recorded: stop.
   The five points that the last record keeps (§5.3) MUST also be the bytes of the
   old file at their places: point 1 of sections 2 and 3, point 0 of sections 4, 5 and 6.
6. `R = ch ‖ C(products)`, the five sections in order. The response hash is
   `rh = H(R ‖ public key)`, with the public key in U; the state of the hash after `R` goes
   to the record (§6.5).
7. The next challenge hash is `nch = H(rh ‖ U(products))`, the five sections in order.
8. Write the new file: sections 1 to 7 in order. The header is that of the old file;
   sections 2 to 6 are the products in LEM; section 7 is the number of records of the old
   file plus one, the records of the old file as they are, and the record of this
   contribution, of type 0, with the name as its only parameter if there is one.

`R ‖ public key` is the response file of §5.2, so `rh` is the hash of the response that
`powersoftau challenge contribute` writes for the same contribution, and `nch` is the hash
of the challenge of the new file. `powersoftau contribute` and
`powersoftau challenge contribute` give the same points, the same `rh` and the same `nch`.

Step 5 is not in snarkjs (§7). `ch` alone ties the key pair to the old file: without the
step, a contribution to a file whose points were changed after its last contribution would
carry a proof made for other points, and only the verifier would notice. The step costs
one hash. That hash covers the whole last record but the five points it keeps, which the
verifier of the new file takes as the contribution before the new one: hence their
comparison.

### 6.5 The state of the response hash

A record holds the state of BLAKE2b-512 after `R` and before the public key, so that the
response hash can be computed from the record and the key alone:

| Bytes | Content |
| --- | --- |
| 128 | the buffer of the hash |
| 64 | the chaining value: eight 64-bit words, each least significant byte first |
| 8 | the number of bytes compressed so far |
| 4 | `w`, the number of bytes waiting in the buffer, from 0 to 128 |
| 12 | zero |

The number of bytes compressed so far plus `w` MUST be smaller than 2^64.

`R` has `288 N + 112` bytes. The last block of a BLAKE2b input is compressed with a flag,
so it waits in the buffer until the end is known: after `R`, `w` is 112 for every power
from 2 on, and 48 for a power of 1. The first `w` bytes of the buffer are the last `w`
bytes of `R`. To compute the response hash from a record: restore the state, continue
with the public key in U, and finish.

The other `128 - w` bytes of the buffer take no part in any hash: whatever is done with the
state next overwrites them first. A reader MUST accept any value there. But they are in the
file, and to write the file of snarkjs an implementation has to leave there what its hash
library (@noble/hashes) leaves: bytes of an earlier block. Which block depends on how `R`
is cut into the calls that feed the hash. `snarkjs powersoftau contribute` makes one call
with `ch`, and then, for each section, calls of 524,256 bytes of C (10,922 points of G1 or
5,461 of G2) with a shorter one at the end of the section. The buffer after a sequence of
calls is given by this procedure, which starts with the buffer all zero and `w = 0`:

```
for each call, with input D of n bytes:
    at = 0
    while at < n:
        if w = 128: compress the buffer; w = 0
        take = min(128 - w, n - at)
        if take = 128 and at mod 4 = 0 and at + 128 < n:
            while at + 128 < n: compress D[at .. at + 128); at = at + 128
            continue
        buffer[w .. w + take) = D[at .. at + take); w = w + take; at = at + take
```

A block that more input of the same call follows is compressed where it is, and does not
pass through the buffer. The library does so only at offsets of the call that are multiples
of 4; every call of a contribution has a length that is a multiple of 16, so there `w` is
always a multiple of 16 and the condition on `at` always holds.

`snarkjs powersoftau import response` feeds the same `R` in other calls: one with `ch`, and
then, for each section, calls of 8,388,576 bytes of C (174,762 points of G1 or 87,381 of
G2) with a shorter one at the end of the section. Their lengths are multiples of 16 too.
The state that `powersoftau import response` stores (§6.7) is the state after these calls.
It has the same chaining value, the same counts and the same first `w` bytes; from a power
of 14 on, the last 16 bytes of its buffer are other bytes of `R`. So the record that
`powersoftau contribute` writes and the record that `powersoftau import response` writes
for the same contribution, made with `powersoftau challenge contribute`, can differ in
those 16 bytes, and in nothing else.

### 6.6 `powersoftau export challenge`

Input: a `.ptau` file. Output: its challenge (§5.2).

1. Read the header and the records of the file, as in step 1 of §6.4.
2. `ch` as in step 2 of §6.4. `prev` = the response hash of the last record (§6.5), or
   `H("")` in a file without contributions.
3. Write `prev`, then the five sections in order, each point decoded from LEM and encoded
   in U. A 48-byte integer that is not smaller than `p` stops the export.
4. The hash of what was written MUST be `ch`. If it is not, the points are not those that
   the last contribution recorded: stop. The five points that the last record keeps (§5.3)
   MUST also be the bytes of the file at their places, as in step 5 of §6.4.

Of the checks of §6.3 the export makes the first only: the others are for whoever applies
a secret to the points (§6.1).

### 6.7 `powersoftau import response`

Input: the old `.ptau` file, a response, and optionally a name. Output: the new `.ptau`
file.

1. Read the header and the records of the old file, as in step 1 of §6.4. `ch` as in step 2
   of §6.4.
2. The response MUST have `288 N + 1264` bytes, and its first 64 bytes MUST be `ch`:
   otherwise it is not a response to the challenge of the old file, and the import stops.
3. For each section in order, decode each point from C (§3). The points are taken in file
   order and the first one that fails stops the import, with the first of these reasons
   that applies to it:
   1. it is the point at infinity;
   2. one of its 48-byte integers is not smaller than `p`;
   3. no point has its `x`;
   4. it is not in the subgroup: `[r]P` is not `O`.
4. Decode the nine points of the public key from U and validate each as in §6.3.
5. `rh = H(response)`. The state of the hash after `R`, the response without its public
   key, goes to the record, with `R` fed in the calls that §6.5 gives for
   `snarkjs powersoftau import response`.
6. The next challenge hash is `nch = H(rh ‖ U(points))`, the five sections in order.
7. Write the new file as in step 8 of §6.4: sections 2 to 6 are the points of the response
   in LEM, and the record holds the five points of §5.3, the public key of the response,
   the state of step 5 and `nch`.

The import reads the header and the records of the old file, and none of its points.

Steps 3 and 4 are not in snarkjs (§7). With them, every point of the new file is a point of
its group other than `O`. They do not establish that the response is a contribution to the
challenge: that is the work of the verifier (§8), on the new file.

For a response made by `powersoftau challenge contribute`, the new file has the points,
`rh` and `nch` of the file that `powersoftau contribute` writes for the same contribution,
and their records differ at most in the 16 bytes of §6.5.

### 6.8 `powersoftau prepare phase2`

Input: a `.ptau` file. Output: a `.ptau` file with the same content and four more sections,
which hold the points of sections 2 to 5 in the Lagrange basis of every power of two up to
the size of the section. It uses no secret.

For `0 <= k <= 32` let `n = 2^k` and

```
w_k = 5^((r - 1) / 2^k) mod r
```

a primitive `n`-th root of unity of the field of `r` elements (`r - 1 = 2^32 t` with `t`
odd, and 5 is not a square). The Lagrange points of size `n` of the points `T_0, ...,
T_(n-1)` are

```
L_i = [1/n] ( [w_k^(-i*0)] T_0 + [w_k^(-i*1)] T_1 + ... + [w_k^(-i*(n-1))] T_(n-1) ),   0 <= i < n
```

with the exponents and `1/n` taken in that field. When `T_j = [tau^j] T_0`, `L_i` is
`[l_i(tau)] T_0`, where `l_i` is the polynomial of degree smaller than `n` that is 1 at
`w_k^i` and 0 at the other powers of `w_k`.

The output file, with `N = 2^power`:

1. The first 12 bytes of §5.3, with 11 as the number of sections.
2. Section 1 with the ceremony power equal to the power, then sections 2 to 7 with the bytes
   they have in the input, in this order.
3. Sections 12 to 15, in this order. Each is, for `k = 0, 1, ...` up to its last size, the
   `2^k` Lagrange points of size `2^k` of the first `2^k` points of its source section,
   `L_0` first, in LEM:

| Section | Source | Sizes | Bytes |
| --- | --- | --- | --- |
| 12 | section 2, tauG1 | `2^0` to `2^(power+1)` | `96 (4N - 1)` |
| 13 | section 3, tauG2 | `2^0` to `2^power` | `192 (2N - 1)` |
| 14 | section 4, alphaTauG1 | `2^0` to `2^power` | `96 (2N - 1)` |
| 15 | section 5, betaTauG1 | `2^0` to `2^power` | `96 (2N - 1)` |

Section 2 has `2N - 1` points: for the size `2^(power+1)` the last point, `T_(2N-1)`, is
`O`.

Every point of sections 2 to 6 is valid (§6.3), or the command stops. The records of
section 7 are not interpreted: a beacon and a contribution are prepared alike. An input
that already has sections 12 to 15 gives the same output as the input without them.

## 7. Differences from snarkjs

For a file that snarkjs wrote from valid points, the output is the same file. The
differences are in what is refused and in the command line.

In `powersoftau contribute` and `powersoftau challenge contribute`:

| Subject | snarkjs 0.8.0 | ptau-native |
| --- | --- | --- |
| The point at infinity among the input points | accepted | refused |
| Power | 0 included | 1 to 28, the range of `snarkjs powersoftau new` |
| A secret that is zero | not checked | the contribution stops |
| A sampled point that is `O` after the cofactor | used | the contribution stops |
| Block counter of the stream | words 12 to 15 | word 12 only: it stops after 2^32 blocks |
| Writing the output | under its name, over an existing file | under `<name>.partial`, renamed when complete; an existing `.partial` file, or an output that is the input file, stops the contribution |
| Random text typed at the prompt | cut at the first carriage return; invalid UTF-8 replaced | one line of at most 4096 bytes of valid UTF-8, ended by a line feed; carriage returns before it are dropped |
| Options | `-e`, `-v`, and `-n` in `powersoftau contribute` | also `-t`, `--allow-swap`, `--gpu` |
| Lines printed | under the name `snarkJS`; more lines with `-v` | the same lines for the hashes, under the name `ptau-native`, and `powersoftau contribute` prints the challenge hash too; the lines of `-v` are its own |

In `powersoftau challenge contribute`:

| Subject | snarkjs 0.8.0 | ptau-native |
| --- | --- | --- |
| The point at infinity in a challenge | accepted, as all zeros or as `0x40` then zeros | refused in either form: all zeros as the point at infinity, `0x40` then zeros as an integer not smaller than `p` |
| Size of the challenge | any file of `576 * 2^k + 160` bytes | the same, for `k` from 1 to 28 |
| Response name when not given | what follows the last `.` of the whole path is replaced: `d.v1/chal` gives `d.response`, `./noext` gives `.response` | the extension of the file name is replaced: `d.v1/chal.response`, `./noext.response` |

In `powersoftau contribute`:

| Subject | snarkjs 0.8.0 | ptau-native |
| --- | --- | --- |
| The old points against the challenge hash of the last record, and against the points that it keeps | not compared | step 5 of §6.4 |
| The public key of the last record | any bytes | its points decode from LEM (§3) |
| A record of the old file | read and written again: a record in another form comes out changed, or stops the command | accepted only in the form of §5.3, and copied as it is |
| Name | cut to 64 UTF-16 code units; an empty name is no name | a name of more than 64 units, an empty one, or one that starts with U+FEFF stops the contribution |
| Container | any number of sections; a second header stops the command, a second section of points or of contributions is ignored | at most 64 sections; none of sections 1 to 7 twice; section 7 of at most 2^26 bytes |
| A last record whose next challenge hash is 64 bytes `ff` | used as the challenge hash | the contribution stops |
| A file with the sections of `prepare phase2` | a warning; they are not copied | the same |

A zero secret and a sampled point at infinity each have probability about 2^-255.

`powersoftau export challenge` and `powersoftau import response` read their `.ptau` file as
`powersoftau contribute` reads the old file, and write their output as it writes the new
one. Of the rows above, these hold for them too, with the command in the place of the
contribution: the power, writing the output, the public key of the last record, a record of
the old file and the container; in `powersoftau export challenge`, also a next challenge
hash of 64 bytes `ff`; in `powersoftau import response`, also the name. Their lines for the
hashes are those of snarkjs under the name `ptau-native`, and the lines of `-v` are their
own. Neither program warns of the sections of `prepare phase2` in these two commands, and
the file that `powersoftau import response` writes does not have them.

In `powersoftau export challenge`:

| Subject | snarkjs 0.8.0 | ptau-native |
| --- | --- | --- |
| A file whose points do not give the challenge hash of its last record | the challenge is written, then the command fails | the export stops and leaves no file |
| The points that the last record keeps | not compared | step 4 of §6.6 |
| A 48-byte integer of a point that is not smaller than `p` | not checked | the export stops |
| Options | `-v` | also `-t` |

In `powersoftau import response`:

| Subject | snarkjs 0.8.0 | ptau-native |
| --- | --- | --- |
| The points of the response | converted without a check | step 3 of §6.7 |
| The public key of the response | copied without a check | step 4 of §6.7 |
| A last record whose next challenge hash is 64 bytes `ff` | the first 64 bytes of the response are taken as the challenge hash | the import stops |
| Options | `-n`, `-v`, `-nopoints`, `-nocheck` | `-n`, `-v`, `-t`, `--gpu`; `-nopoints`, which writes a file without its points, and `-nocheck`, which changes nothing in snarkjs 0.8.0, are not offered |

`powersoftau prepare phase2` reads its `.ptau` file as `powersoftau contribute` reads the
old file and writes its output as it writes the new one: the rows of the power, writing the
output, the public key of the last record, a record of the old file and the container hold
for it too. Besides:

| Subject | snarkjs 0.8.0 | ptau-native |
| --- | --- | --- |
| The points of sections 2 to 6 | used without a check | validated (§6.3): a point that is not valid, or the point at infinity, stops the command |
| A file cut to a smaller power than its ceremony | prepared, and written as a ceremony of the smaller power | refused |
| Files written | the output | the output, and for the sizes that are transformed in two passes (DESIGN.md) a second file, `<name>.partial.work`, removed at the end; a file of that name stops the command |
| Options | `-v` | also `-t`, `--gpu` |

## 8. Security considerations

- **Trust model.** The parameters that a ceremony produces are sound if at least one
  contributor's `tau`, `alpha` and `beta` were never known to anyone else and were
  destroyed.
- **Secrets.** `tau`, `alpha` and `beta` are uniform in Fr (rejection sampling), MUST be
  non-zero, and MUST be erased after use together with everything they can be computed
  from: `e`, `H(e ‖ t)`, the stream `S`, and the scalars `first * tau^i`. None of them may
  reach persistent storage. The operating system supplies 512 bits and the random text only
  adds; the stream is keyed by 256 bits of their hash.
- **What a contribution establishes.** By itself, nothing. A new `.ptau` file or a response
  MUST be verified before the ceremony continues from it: that the public key is
  consistent, and that the sections are the previous ones multiplied by consistent powers.
  `snarkjs powersoftau verify` does this for the coordinator, on the new `.ptau` file or
  after `powersoftau import response`, which validates each point (§6.7) and does not
  verify the contribution. The verifier is also the only one who checks the records before
  the last one.
- **What the contributor checks.** That the challenge hash is the one the coordinator
  published for this round, and later that the response hash is listed in the final file.
- **Input validation** (§6.3) protects the contributor's secrets, not the ceremony.
- **Side channels** depend on the implementation and are stated in
  [DESIGN.md](DESIGN.md#limits).
- **The parameters.** The security of the powers themselves (the assumptions they rest
  on, for 2^28 powers) is not analysed here.

## 9. Test vectors

`tests/vectors/snarkjs.json` was written by `tools/gen_vectors.mjs` from snarkjs. Byte
strings and large integers are hexadecimal strings, integers big-endian and in the standard
representation; seeds and stream words are JSON numbers. A point is an object with its
three encodings, `lem`, `u` and `c`. The file names `p` as `q`.

| Field | Content |
| --- | --- |
| `chacha` | per `seed` (`k`): `words`, the first 40 words of `Stream(k)` |
| `fr_from_rng` | per `seed`: `values`, three consecutive `SampleFr` from `Stream(seed)`, and `next_word`, the word that follows |
| `g1_from_rng`, `g2_from_rng` | per `seed`: `points`, two consecutive `SamplePoint`, and `next_word` |
| `g1_points`, `g2_points` | `[k]g` for `k` from 1 to 12 and for `r - k`, and the point at infinity (`k` = 0) |
| `f1_is_negative` | `a`, an element of Fp, and `neg`, whether it is negative |
| `f2_is_negative` | `c0`, `c1` and `neg` for the element `c0 + c1*u` |
| `g1_apply_key`, `g2_apply_key` | `input_lem`, six points; per case, `first`, `inc` and `output_lem`, where point `i` is multiplied by `first * inc^i` (with `inc^0 = 1`, also when `inc` is 0) |
| `keypair` | the key pair of §6.2 made with `Stream(seed)` and with `challenge` as the challenge hash `ch`: per secret, `prv`, `g1_s`, `g1_sx`, `g2_sp`, `g2_spx`; and `pubkey_u`, the public key |
| `entropy_rng` | `os_random` (`e`), `text` (`t`) and `words`, the first 20 words of the stream of §4.3 |
| `g1_outside`, `g2_outside` | points in U that validation must refuse: `on_curve_outside_subgroup` (three) and `off_curve_scaled_generator` (one). `small_x`: for each `k` from 1 to 64, `x`, which is `Enc` (§3) of `k` in G1 and of `k + u` in G2, and, when the curve has points with this `x`, the two `points`, each in `lem` and in `c`; without `points`, no point has this `x` |

`tests/oracle/` holds whole files written with snarkjs by `tools/gen_oracle.sh`, for powers
1, 2, 3, 5 and 8. `pNN_fresh` is the first challenge of a ceremony and its response.
`pNN_chained` is the challenge that follows a first contribution, and its response; that
first contribution was made by `snarkjs powersoftau contribute` on the `.ptau` file, with
the same `e` and the random text `first contributor`, and its response is not in the
repository, so the first 64 bytes of a chained challenge cannot be recomputed from these
files. In every pair `e` is the 64 bytes `00 01 02 ... 3f` and `t` is the name of the pair,
for example `p05_chained`.

`tests/ptau/` holds `.ptau` files written with snarkjs by `tools/gen_ptau_fixtures.sh`, for
powers 1 and 3: `pNN_0000` is a new ceremony, `pNN_0001` and `pNN_0002` add a contribution
each with `snarkjs powersoftau contribute`, with the same `e`, the random texts
`first contributor` and `second contributor` and the names `one` and `two`; `p03_beacon`
adds a beacon to `p03_0002` and `p03_after_beacon` a contribution to that (random text
`after the beacon`, name `after`); `p03_prepared` is `p03_0002` after `prepare phase2`, and
`p03_reduced` a file cut to a power of 2. `p01_0001_prepared`, `p03_0001_prepared`,
`p03_chained_imported_prepared` and `p03_beacon_prepared` are what
`snarkjs powersoftau prepare phase2` writes from the file of that name. Next to each file that can take a contribution is
the challenge that snarkjs exports from it. With powers as arguments the script writes the
same chain for each, and three files more: `imported`, the first contribution made with
`snarkjs powersoftau challenge contribute` and `snarkjs powersoftau import response`, the
response that was imported, and a contribution to `imported`. At powers 1 and 3,
`pNN_fresh_imported` and `pNN_chained_imported` are what
`snarkjs powersoftau import response` writes from `pNN_0000` and `pNN_0001` with the
responses of `tests/oracle/`, the first under the name `fresh` and the second without a
name; these four files have no challenge next to them.

`tests/vectors/hash_states.json` was written by `tools/gen_hash_states.mjs` with the hash
library of snarkjs: states of the response hash in the 216 bytes of §6.5.
`sequences` holds, for sequence `s`, the lengths of its `updates`, the state after each
(`states`) and the final `hash`; byte `i` of update `j` is the top byte of
`(i + 7 j + s) * 2654435761 mod 2^32`. `responses` holds a hash fed as step 6 of §6.4
feeds it: 64 bytes of value 7, then `updates` calls of 524,256 bytes, where byte `i` of
call `u` is `(31 i + u) mod 256`; `state` is the state then, and `hash` the hash after 1152
more bytes of value 9. The longest has 8,200 calls: more than 2^32 bytes. `imports` holds
a hash fed as `powersoftau import response` feeds it (§6.5): 64 bytes of value 7, then for
each of its `sections` calls of the lengths given, of 8,388,576 bytes or, the last of a
section, fewer; byte `i` of call `u`, counted over all the sections, is
`(31 i + u) mod 256`, and `state` and `hash` are as in `responses`.

A short vector, for `k = [1, 2, 3, 4, 5, 6, 7, 8]`:

```
Stream(k)     = 0x8891120d, 0xa1d7fd60, 0x546a15d9, 0xf896cad8, ...
SampleFr      = 0x70137c73bb05bf030242fb91966aec28aa0803015e6676e332e181cfb75e8f90
SampleFr      = 0x6d3c7770bbef871f4b73dacae4207ddedead37396f674883b3e4e7eb5bae4082
SampleFr      = 0x510b9ee1cd0ed7cb4af98938623b1b800f49870cab3f2aed6fcfe8708e8a86ba
the next word = 0x45267cd2
```

The three samples take 32 words: one attempt is rejected.

## 10. References

Normative:

- snarkjs 0.8.0, https://github.com/iden3/snarkjs.
- RFC 7693, *The BLAKE2 Cryptographic Hash and Message Authentication Code (MAC)*.
- D. J. Bernstein, *ChaCha, a variant of Salsa20*, 2008.

Informative:

- S. Bowe, *BLS12-381: New zk-SNARK Elliptic Curve Construction*, 2017: the curve and its
  generators.
- S. Bowe, A. Gabizon, I. Miers, *Scalable Multi-party Computation for zk-SNARK Parameters
  in the Random Beacon Model*, ePrint 2017/1050: the protocol and the proof of knowledge.
- RFC 9380, *Hashing to Elliptic Curves*: what §4.2 is not.
- The Zcash protocol specification: the encoding of BLS12-381 points that U and C are
  compared with.

## Appendix: where each part is in snarkjs

| § | Source |
| --- | --- |
| 2, cofactors | `ffjavascript/src/bls12381.js` |
| 3 | `wasmcurves/src/build_curve_jacobian_a0.js` (`LEMtoU`, `LEMtoC`, `CtoLEM`); the sign: `isNegative` in `build_f1m.js` and `build_f2m.js` |
| 4.1 | `ffjavascript/src/chacha.js` |
| 4.2 | `fromRng` in `ffjavascript/src/wasm_field1.js` and `wasm_curve.js` |
| 4.3 | `getRandomRng` in `src/misc.js` |
| 5.1, 5.2, 6.1 | `src/powersoftau_challenge_contribute.js` |
| 5.3 | `@iden3/binfileutils` (the container); `readPTauHeader`, `readContribution`, `writeContribution` in `src/powersoftau_utils.js` |
| 6.2 | `createPTauKey`, `getG2sp`, `hashToG2` in `src/keypair.js` |
| 6.3 | `assertCanonicalUncompressedPoints`, `assertValidPoints` in `src/mpc_applykey.js`; the subgroup: `src/subgroup_check.js` |
| 6.4 | `src/powersoftau_contribute.js`; `calculateFirstChallengeHash` in `src/powersoftau_utils.js` |
| 6.5 | `toPartialHash`, `fromPartialHash` in `src/misc.js`; `update` in `@noble/hashes/esm/_blake.js`; the cut of `import response`: `src/powersoftau_import.js` |
| 6.6 | `src/powersoftau_export_challenge.js` |
| 6.7 | `src/powersoftau_import.js` |
