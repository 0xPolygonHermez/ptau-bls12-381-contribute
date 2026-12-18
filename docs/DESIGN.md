# Design notes

[SPEC.md](SPEC.md) specifies a contribution, its two conversions and the preparation of
phase 2. This document describes how ptau-native computes them: the passes over the files,
the two backends, the handling of secrets in memory and the tests. Nothing here changes the
bytes of a file.

The program has five commands ([README](../README.md#the-commands)).
`powersoftau contribute` and `powersoftau challenge contribute` make a contribution. They
draw the secrets the same way and validate and multiply the same points with the same code,
and differ in the files around that work:

| | `powersoftau contribute` | `powersoftau challenge contribute` |
| --- | --- | --- |
| Reads | the `.ptau` file of the ceremony | the challenge file exported from it |
| Writes | the new `.ptau` file | a response file, to be imported |
| Points in the files | LEM, both coordinates | U in, C (one coordinate) out |
| Code | `src/contribute_ptau.rs`, `src/ptau.rs`, `src/blake2b.rs` | `src/contribute.rs` |

`powersoftau export challenge` (`src/export_challenge.rs`) and `powersoftau import response`
(`src/import_response.rs`) convert between those files and use no secret: the first writes
the challenge file of a `.ptau` file, the second the new `.ptau` file from the old one and
a response file.

`powersoftau prepare phase2` (`src/prepare_phase2.rs`, `src/lagrange.rs`) is the last step
of the ceremony, after the last contribution: it writes the `.ptau` file again with its
points also in the Lagrange basis. It uses no secret either.

## `powersoftau contribute`

The old `.ptau` file is read once. Its container, header and records are read first,
without any point, and what can be refused without the secrets is refused before the
contributor is asked for the random text (`check_files`): an old file that cannot take a
contribution, a name that cannot go in a record, and a new file that cannot be written,
because it is the old file, it is a directory or not the name of a file, its directory is
missing or takes no new file, or its `.partial` name is taken. Then one pass over the five
sections decodes, validates and multiplies the points and writes the new ones. Three hashes
go with it:

- **The challenge check.** The key pair is made for the challenge hash that the last record
  of the old file gives, before any point is read. The same pass hashes the old points, and
  at its end that hash must be the challenge hash; the five points that the last record
  keeps of the file, which the hash does not cover, are compared with the file byte for
  byte ([SPEC §6.4](SPEC.md#64-powersoftau-contribute), step 5, with its reason). So the
  points that were multiplied are the points the key pair was made for, and a file whose
  points were changed after its last contribution, or while it was read, is refused here
  and not later by the verifier. The chain of the earlier records is the verifier's work.
- **The response hash**, over the new points in C. It is the hash that
  `powersoftau challenge contribute` reports for the same contribution, and its state goes
  to the record.
- **The next challenge hash**, over the new points in U. It starts with the response hash,
  which is known only at the end of the pass, so it takes a second pass: the new file is
  read back by one thread while another hashes. What is read back is checked only to be
  points that decode: a disk that returns other bytes than were written gives a record that
  the verifier refuses.

The record of a contribution holds the state of the response hash at the point where the
public key is still to be added, in the form the hash library of snarkjs keeps it. That
state includes the 128-byte buffer of the hash, and part of that buffer holds bytes that
the hash never reads again: which ones are left there depends on how the input was cut
into calls ([SPEC §6.5](SPEC.md#65-the-state-of-the-response-hash)). To write the file of
snarkjs byte for byte, the program has its own BLAKE2b (`src/blake2b.rs`), whose `update`
leaves the buffer as that library does, and feeds it the calls that
`snarkjs powersoftau contribute` makes. The other two hashes use the `blake2` crate.

The records of the earlier contributions are copied as they are. snarkjs reads them and
writes them again, which gives the same bytes only for records in the form it writes; the
reader accepts no other form, so that the copy is always what snarkjs would have written.

If the old file has the sections of `prepare phase2`, the program says, as snarkjs does,
that the new file does not have them.

### The same contribution through each command

A `.ptau` file written by `powersoftau contribute` is the file of
`snarkjs powersoftau contribute`. A response file written by
`powersoftau challenge contribute` becomes a `.ptau` file through
`powersoftau import response`, which cuts the input of the response hash in other places,
as `snarkjs powersoftau import response` does. The two `.ptau` files hold the same points,
the same public key and the same hashes, and `snarkjs powersoftau verify` treats them
alike; from power 14 on they differ in 16 bytes of the record, those of the unused part of
the buffer. The same holds when both contributions are made with snarkjs. It matters for
one thing only: the checksum of a `.ptau` file depends on the command that made the
contribution.

## `powersoftau challenge contribute`

The key pair depends on the hash of the whole challenge file, so the file is read twice:
once to hash it and once to process it. The bytes of the second reading are hashed again,
and a difference stops the contribution: the response file would carry the hash of a file
other than the one it was computed from. The points that are multiplied are the very bytes
that were validated, in memory.

## `powersoftau export challenge`

One pass over the five sections: the points are read in chunks, recoded from LEM to U by
the worker threads, hashed by one thread and written. Recoding is the only arithmetic, so
the time is that of the disk and of the hash, and `--gpu` is refused. Two checks end the
pass ([SPEC §6.6](SPEC.md#66-powersoftau-export-challenge)): the hash of what was written
must be the challenge hash that the `.ptau` file gives, and the five points that its last
record keeps must be those of the file. If one fails, no challenge file is left.

## `powersoftau import response`

The old `.ptau` file gives its header and its records, and none of its points. What needs
no point is checked first: the name, the files, the size of the response and its first 64
bytes, which must be the challenge hash that the old file gives. Then the response is read
once: one pass over the five sections decodes the points from C, validates them and writes
them in LEM, and the response hash runs beside it over the bytes that were read. The state
of that hash goes to the record, so it is the BLAKE2b of `src/blake2b.rs`, fed the calls
that `snarkjs powersoftau import response` makes
([SPEC §6.5](SPEC.md#65-the-state-of-the-response-hash)). The nine points of the public key
are validated, and the key is copied to the record. A second pass reads the new file back
for the next challenge hash, as in `powersoftau contribute`.

Decoding a point costs a square root, and validating it the subgroup test: the two are the
work of the import, and what `--gpu` hands to the GPU
([An import with `--gpu`](#an-import-with---gpu)).

A response is the work of someone else, and the ceremony continues from the new file: hence
the validation, which snarkjs does not make at import. It is per point. Whether the
response is a contribution to the challenge is the verifier's work
([SPEC §6.7](SPEC.md#67-powersoftau-import-response)).

## `powersoftau prepare phase2`

The new file is the old one with four more sections
([SPEC §6.8](SPEC.md#68-powersoftau-prepare-phase2)). The header and the records are read
first and the files are checked, as in a contribution, with the name of the work file
(below). Then the five sections of points and the records are copied as they are.

Every point is validated on the CPU, as a contribution validates its input: the file may
come from someone else. The validation runs while the Lagrange points are computed, and
with `--gpu` the two use different resources. A point that is not valid is transformed like
the others: the arithmetic gives some point for it, which is lost with the file, since the
new file gets its name only when every point has been validated. The transform stops at
its next size when a point is refused, and that point is what the command reports, whatever
else failed.

Then, for each of the first four sections and for each size `2^k` up to its own, the
Lagrange points of its first `2^k` points are computed and written at their place in the
new file. The points are read from the new file, not again from the old one: they are the
bytes that are validated. No size helps the next: each is computed from the points of the
section.

### The Lagrange points

The Lagrange points of a size are a discrete Fourier transform whose values are points of
the curve (`src/lagrange.rs`), and they are computed as the fast transform of numbers is.
The points are placed in bit-reversed order and `k` steps follow. Step `j` takes the pairs
`(a, b)` that are `2^(j-1)` places apart and writes `(a + [w] b, a - [w] b)`, where `w` is
a power of `w_k^-1`. So a size `2^k` costs about `k 2^(k-1)` multiplications of a point by
a number of 255 bits, and all the sizes of a ceremony of power 28 about 3.7 x 10^10: 27
times the multiplications of a contribution. That is the work of the command.

An `Engine` computes transforms on a bounded number of points: `CpuEngine` with blst on the
worker threads, and with `--gpu` the GPU. A size within the capacity of the engine is read
whole, transformed and written. A larger size `n = n1 n2` is transformed in two passes,
with the point `i = i2 n1 + i1` and the result `u = u1 n2 + u2`. Since
`w^(-i u) = (w^n1)^(-i2 u2) w^(-i1 u2) (w^n2)^(-i1 u1)`:

1. for every `i1`, the transform of size `n2` over `i2`, which gives a point for each
   `(i1, u2)`;
2. for every `u2`, those points times `w^(-i1 u2) / n`, then their transform of size `n1`
   over `i1`.

Between the two passes the points are in a second file, `<output>.partial.work`, which is
removed at the end. Both passes read and write runs of consecutive points, and the engine
takes as many transforms at a time as fit in it. So the memory is bounded by the capacity
of the engine, whatever the power: 2^20 points on the CPU, and with `--gpu` 2^25 points of
G1 or 2^24 of G2.

The CPU multiplies with blst's plain multiplication, which uses no endomorphism. The
file does not depend on the engine, on its capacity or on the number of threads.

### `powersoftau prepare phase2` with `--gpu`

The points of a call stay on the GPU for all the steps of their transforms. The host sends
them as blst stores them, with the table of the powers of the root and, in the second
pass, one factor for each point. One GPU thread per pair computes a step (`gpu/apply.cu`):
it multiplies `b`, adds and subtracts, and returns both points in affine form with one
inversion for the two. The multiplication takes the number four bits at a time, from a
table of the first 15 multiples of the point. The numbers are public, so nothing here has
to be erased, and no memory is locked.

Nothing that the GPU returns is computed again on the CPU. A preparation has no secret, and
anyone can check its result: `snarkjs powersoftau verify` checks every size of sections
12 to 15 against the points of sections 2 to 5. A prepared file is to be verified before it
is used, as a contribution is.

### The check of a prepared file

Before its version 0.8.1, `snarkjs powersoftau verify` held a whole size in memory.
`lagrange-check` (`tools/lagrange-check/main.rs`, the second program of the package)
compares each size with the points of sections 2 to 5 in bounded memory, with code of its
own. It does not replace the verification of snarkjs.

For the `n` points `T_i` of a size, its Lagrange points `L_u` and any number `c`,

    sum_u c^u L_u = sum_i r_i T_i,    r_i = (1 - c^n) / (n (1 - c w^(-i)))

with `w` the root of unity of order `n`: the sum over `u` of `(c w^(-i))^u` is a geometric
sum. Each side is a sum of multiples of points, computed a chunk at a time, and the `r_i`
of a chunk cost one inversion. If the stored points are not the Lagrange points, the two
sides are different polynomials in `c` of degree below `n`, and they agree for fewer than
`n` values of `c`. The program draws `c` below `2^248`, so a size that is wrong passes with
probability below `n / 2^248`. The argument needs every point in the group of order `r`:
the program validates every point of sections 2 to 5 and 12 to 15, and refuses the point
at infinity.

On the CPU the program uses blst alone, with its own decoding of the file, and no code of
ptau-native: an error of one is not an error of the other. Each side is then a
multi-scalar multiplication of blst. With `--gpu` each side is a sum of products that the
GPU computes with the code of a contribution (`Device::apply`), which validates each point
as it multiplies it. The CPU adds the products, and as in a contribution it computes one
product in 1024 again, from a random first one, and validates its point
([The spot check](#the-spot-check)). A GPU that fails makes the two sides differ; the spot
check is there for a failure that would make them agree.

It compares the new sections with the points of the same file and reads nothing else. That
sections 2 to 7 are those of the ceremony is for `snarkjs powersoftau verify` to say, on
the file that was prepared, whose bytes the prepared file repeats.

## All commands

Points are processed in chunks, by several threads. Whatever the number of threads, the
error reported for a bad input file is that of the first bad point in file order. When a
point is refused in a contribution, products of other valid points of its chunk may already
exist; they are discarded with the unfinished output. What always holds: no secret scalar
is applied to a point that failed validation.

The output is written under `<output>.partial` and renamed when it is complete
([README](../README.md#all-commands)). The `.partial` file is created only if no file has
that name; the rename replaces a file that has the output name. If the rename fails, the
complete file stays under the `.partial` name.

## The CPU backend

Field and curve arithmetic are blst's. Its fast scalar multiplication uses an endomorphism
of the curve (GLV in G1, GLS in G2) that equals multiplication by a constant only in the
subgroup of order `r`: on other points of the curve the result is not guaranteed to be
`[k]P`. So `Group::mul` takes only a point that `Group::validate` has accepted, and the
multiplication by the cofactor of `SamplePoint`, whose input is not in the subgroup, uses
blst's plain multiplication.

## The GPU backend

Built with the `gpu` feature (it needs nvcc and the CUDA runtime), the program can hand the
arithmetic to a GPU. In a contribution the GPU does what `Group::validate` and `Group::mul`
do on the CPU, and in an import what `Group::from_c` and `Group::validate` do. It must give
the same answers: a product is returned in affine coordinates, which are unique, so equal
points are equal bytes whatever happened inside. Either backend writes the same file,
applies the same validation and reports the same first bad point.

Below, the host is the CPU and the memory of the machine. In a contribution, what goes to
the GPU, per point: the point as blst stores it (affine, coordinates in Montgomery form,
already known to be smaller than `p`), and its scalar as 32 bytes, least significant first,
a number smaller than `r`. What comes back: the product in the same form and one status
byte. The host decodes and encodes; the point at infinity is refused on the host.

One GPU thread per point (`gpu/apply.cu`), in a contribution:

1. The curve equation. A point that fails it is refused and no scalar is applied to it.
2. The subgroup, by the definition: `r` times the point must be the point at infinity.
3. The product, by the same double-and-add loop: 255 doublings from the top bit of the
   scalar, with an addition of the point where the bit is 1.
4. The affine form: one inversion in Fp, as the power `p - 2`.

Points are held as (x, y, zz, zzz) for the affine point (x/zz, y/zzz), with the formulas
dbl-2008-s-1 and madd-2008-s of the Explicit-Formulas Database
(https://hyperelliptic.org/EFD/). The addition also handles the three cases those formulas
do not: the point at infinity, the same point (a doubling) and the negation of the point
(the point at infinity).

Fp is sppark's (`ff/bls12-381.hpp`): addition, subtraction, multiplication and squaring, and
nothing that pairs neighbouring threads, since a thread whose point is refused leaves the
others. Fp2, the points and the loop are this program's.

`Device::apply` trusts its caller for what the host has already checked: coordinates
smaller than `p` and scalars smaller than `r`. The contribution only gives it points it has
decoded and scalars it has computed.

### A contribution with `--gpu`

`powersoftau contribute` and `powersoftau challenge contribute` read, hash and write their
files in the same order as on the CPU, in chunks of 2^20 points. Per chunk the host decodes
the points (encoding errors are found here, as is the point at infinity), the GPU validates
and multiplies them, and the host encodes the products. The GPU only gets the points before
the first one that does not decode, and reports the lowest index it refuses, so the error
for a bad input file is the same as without the GPU.

The GPU would wait while the host works, so within a section three threads share the steps
of a chunk: one reads, hashes and decodes the chunk that comes next, one owns the GPU,
computes the scalars and runs the spot check below, and one hashes and writes the chunk
before. Chunks pass from one thread to the next in order, one at a time, which keeps the
hashes and the lowest-index rule as they are. Two chunks of each kind are in memory;
`powersoftau contribute` also keeps their points in the encodings that the hashes take, so
it needs more memory ([README](../README.md#hardware-requirements)). The second pass of
`powersoftau contribute`, over the new file, does not use the GPU.

A file does not say where it was computed, so the library reports it: the value that a
contribution or an import returns (`Outcome`, `PtauOutcome`) has a field `device_points`,
the number of points of the sections that went through the GPU, all of them with `--gpu`
and none without, and the program prints it with `-v` when it is not zero. The program
never changes backend on its own: without a usable GPU, `--gpu` fails before the
contributor is asked for the random text, and in an import before a point is read. The
memory of the GPU is freed after the output is complete; a failure to free it is a warning.

### The spot check

A GPU that computes a wrong product would give a file that looks like any other, and only
the verification of the contribution would notice. So the host computes one product in 1024
of every chunk again, on the CPU and from the bytes of the input file, and compares the
bytes of the result. Those points are 1024 apart, from a position that the randomness of
the operating system gives for every chunk (it is no secret), so no point is out of reach
and a second run looks elsewhere. A point that the GPU refuses is validated again on the
CPU, which must refuse it for the same reason. A difference stops the contribution and no
output is left.

The check is a sample, not a proof: one wrong product is noticed with probability 1/1024.
The same holds for input validation: with `--gpu` the curve equation and the subgroup are
checked by the GPU, and by the CPU only for the points it computes again. The contribution
must still be verified.

### An import with `--gpu`

Per chunk of 2^20 - 1 points the host reads the bytes, hashes them and takes the `x` of
every point, which it checks to be smaller than `p`; the point at infinity is refused here.
The GPU gets each `x` and, one thread per point:

1. The `y`: a square root of `x^3 + b`. In Fp it is the power `(p + 1) / 4`. In Fp2 it
   takes one or two powers, of exponents `(p - 3) / 4` and `(p - 1) / 2`. The root is
   squared and compared with `x^3 + b`: when they differ, no point has this `x`.
2. The subgroup, as in a contribution: `r` times the point must be the point at infinity.

What comes back is the `y` and one status byte. The GPU returns either of the two roots: the
host negates a `y` whose sign is not that of the sign bit of C, and writes the point in
LEM.

The CPU then checks what will be written, from the bytes: each point is read back from its
LEM bytes, must have coordinates smaller than `p`, must be on the curve, and its C encoding
must be the bytes of the response. C has one encoding per point, so a point that passes is
the point that the response holds, whatever the GPU computed. The subgroup is the one
answer that rests on the GPU, and it is sampled as in a contribution: the CPU validates one
point in 1024 of every chunk, 1024 apart from a position drawn at random. A point that the
GPU refuses is decoded and validated again on the CPU, which must refuse it for the same
reason; any difference stops the import as a fault of the GPU, and no output is left.

With every chunk the GPU also gets a point of the curve that is outside the subgroup, which
the CPU finds and tests itself. The GPU must refuse it, and for that reason: if it does
not, the import stops as a fault of the GPU. This shows, in every chunk, that the GPU can
still refuse; it does not show that it tested each point, which an import without `--gpu`
does on the CPU.

The steps of a chunk run one after another, without the three threads of a contribution.
The public key is validated on the CPU, and the second pass, over the new file, does not
use the GPU.

## Secrets in memory

The secrets are the 64 bytes of the operating system, their hash with the random text, the
key and the words of the stream, `tau`, `alpha`, `beta` and the scalar of every point.
Rules the code follows:

- A secret is written where it stays and never returned by value: a move is a copy, and
  nothing erases the place moved from. The stream and the three secrets live on the heap.
  With `--gpu`, the scalars are created on the thread that owns the GPU, and only the
  worker threads that compute a product again read them.
- A function that worked on secrets erases the stack below it before it returns
  (`wipe_stack`, 256 KiB): the hash, the cipher and blst leave copies in frames that no
  destructor reaches. The functions that it must reach are never inlined: inlined, their
  variables would be in the frame of the caller, which is not below.
- The process turns off core dumps and debugger access, and locks its memory in RAM when
  the limit on locked memory allows 64 MiB plus 4 MiB per worker thread, plus the size of
  the records of a `.ptau` file, which stay in memory. Without the lock it runs only if the
  machine has no swap space or `--allow-swap` is given. glibc is told to use one heap,
  because the address space of one heap per thread counts as locked memory. This is done
  on Linux only; on other systems the program refuses to run without `--allow-swap`, and
  nothing is done about core dumps.
- With `--gpu` the memory is locked only when the system sets no limit on locked memory
  (`ulimit -l unlimited`): the CUDA runtime reserves about 14 GiB of address space, which
  counts against the limit although it is never used, and with a limit below that the GPU
  cannot be opened.
- The random text typed at the prompt is read without buffering and erased. A text given
  with `-e` is not: it stays in the arguments of the process, and the program says so.

With `--gpu`, the host writes the scalars once, into page-locked memory that the CUDA
runtime gives out (`Device::scalars`), and they always go to the GPU as one block of at
least 1 MiB, however few they are: from ordinary memory, or in smaller blocks, the driver
may keep a copy of its own that the program cannot erase. That buffer and the copy on the
GPU are overwritten after every chunk, whether its points were accepted or not. A GPU
thread reads the bits of its scalar from the buffer on the GPU and keeps no copy among its
own variables.

`powersoftau export challenge` and `powersoftau import response` use no secret: they draw
no randomness, apply none of these protections, and send no scalar to the GPU.

### Limits

- The CPU backend multiplies with blst's routine, which is constant-time by design; this
  program does not measure it. The double-and-add loop of the GPU backend is not
  constant-time.
- Not covered on the GPU: its registers, the intermediate points in the variables of its
  threads, memory of the driver that the process cannot read, and a GPU that fails in the
  middle of a chunk, which takes no more commands, so its memory is given back only when
  the process ends.
- The driver is closed: what it does with the bytes it is given cannot be inspected.

On a machine shared with others the GPU adds people to trust: contribute from a machine
that is yours alone.

## Tests

The [README](../README.md#how-it-is-tested) says what is tested and how to run the tests.
The files:

- **Against snarkjs.** `tests/ptau` holds `.ptau` files that snarkjs wrote with its
  randomness fixed (new ceremonies, chains of contributions, a beacon, a prepared file,
  imported responses) and challenge files that it exported from them. `tests/oracle` holds
  challenge files and the response files snarkjs wrote for them.
  `tests/vectors` holds encodings, random draws and key pairs dumped from snarkjs, and
  states of its hash library after sequences of calls, one of them past 2^32 bytes, and
  after the calls of an import.
  [SPEC §9](SPEC.md#9-test-vectors) describes these files. The same comparison passes on
  larger `.ptau` files, up to power 18, which are not in the repository
  (`tools/gen_ptau_fixtures.sh` makes them). `powersoftau export challenge` and
  `powersoftau import response` are compared with the challenge files and the imported
  `.ptau` files of the same directories (`tests/export_import.rs`,
  `tests/cli_export_import.rs`), and `powersoftau prepare phase2` with their prepared files
  (`tests/prepare_phase2.rs`, `tests/cli_prepare.rs`). The program itself, with the randomness of the system
  replaced by that of the fixtures, must write their bytes too (`tests/cli_ptau.rs`). The
  BLAKE2b of `src/blake2b.rs` is checked against the `blake2` crate for every cut of the
  input.
- **Bad input.** `tests/negative.rs`, `tests/ptau_negative.rs`,
  `tests/export_import_negative.rs` and `tests/prepare_phase2.rs` change files that are right, one thing at a time, and
  ask for the refusal, its position and its reason, and for a directory without a new file.
- **GPU against CPU.** `tests/gpu.rs` compares the two backends: products, also with a
  third multiplication made of blst's plain additions, and decoded points, among them
  values of `x` that no point has. The unit tests of `src/contribute.rs`,
  `src/contribute_ptau.rs` and `src/import_response.rs` make the GPU fail on purpose in any
  chunk: wrong products, a wrong coordinate, valid points refused, bad points accepted,
  points skipped, and in any chunk of an import the point that must be refused accepted.
  The unit tests of `src/import_response.rs` and `src/export_challenge.rs` also cut the
  work of the CPU into chunks of a few points. Those of `src/lagrange.rs` compare the
  transforms of the two engines, whatever the capacity and the number of launches, with the
  sum that defines the Lagrange points and, on the GPU, with points at infinity, equal and
  opposite points, numbers above `r` and points outside the subgroup. Those of
  `src/prepare_phase2.rs` make the engine fail at each of its calls.
- **The checker.** `tests/lagrange_check.rs` runs `lagrange-check` on the prepared files
  of `tests/ptau` and on copies of them with points exchanged, replaced, made not valid or
  missing, on the CPU and with `--gpu`, and with `--gpu` where no GPU is to be found. The
  unit tests of `tools/lagrange-check/main.rs` give its spot check products that are wrong
  and points that are not valid.
- **Secrets.** `tests/residue.rs` searches the memory of the process for 8 consecutive
  bytes of any secret after a contribution, and `tests/gpu.rs` reads back the host buffer,
  the buffer on the GPU and the memory of the GPU threads, and searches every readable
  mapping of the process, those of the driver included. Run the residue test in both
  profiles (`cargo test --test residue` with and without `--release`): whether a copy is
  left behind depends on what the compiler does.
