# ptau-native

A native program for the contribution to a [snarkjs](https://github.com/iden3/snarkjs)
powers-of-tau ceremony on BLS12-381, for the two conversions between the files of a
contribution, and for the preparation of phase 2 that ends the ceremony. It runs on the CPU
or on an NVIDIA GPU and it writes the same files as snarkjs, byte for byte: a contribution
given the same randomness, a conversion or a preparation given the same files.

Everything else in a ceremony stays with snarkjs: starting it, verifying every contribution
and the final file, the beacon.

At power 28 (2^28), the size of the ceremony it is meant for, a contribution takes 11
minutes on an RTX 5090, against about 13 hours with snarkjs on the same machine, and the
import of a response takes 10 minutes, against 4 hours. The preparation of phase 2 takes
1 hour 47 minutes ([Time](#time)).

## The commands

snarkjs has two file formats for a contribution. ptau-native has the command that
contributes in each format and the two commands that convert between them, each under the
name that snarkjs gives it.

- **A `.ptau` file is the state of the ceremony.** It holds a header, the points,
  uncompressed, and one record for each contribution made so far, with its public key and
  its hashes. The file carries its own history, and it is what `snarkjs powersoftau verify`
  checks. `powersoftau contribute` reads the latest `.ptau` file and writes the next one.
- **A challenge file is the input of one contribution, and a response file is its result.**
  The challenge file holds the hash of the previous response and the same points, with no
  history. The response file holds the hash of the challenge, the new points, compressed,
  and the public key of the contributor. `powersoftau challenge contribute` reads a challenge
  file and writes a response file.

Why two formats? A challenge is only a hash followed by points, so a program other than
snarkjs can make a contribution without knowing the `.ptau` format: that is what snarkjs
has these two files for, and the first powers-of-tau ceremonies exchanged files of this
kind. A response file is also half the size of a `.ptau` file. The cost is two
conversions, which use no secret: before the contribution, `powersoftau export challenge`
writes the challenge file of a `.ptau` file, and after it `powersoftau import response`
writes the next `.ptau` file from the response file.

After the last contribution and the beacon, `powersoftau prepare phase2` writes the `.ptau`
file that the setup of a circuit reads: the same file, with its points also in the Lagrange
basis of every power of two up to the power of the ceremony. It uses no secret. The
coordinator runs it once, and it is the longest step of a ceremony.

Each of the five commands writes the file that the snarkjs command of the same name writes,
so any step can be done with either program.

With `powersoftau contribute`, the contributor runs one command and the coordinator only
verifies:

```sh
# contributor
ptau-native powersoftau contribute pot_0000.ptau pot_0001.ptau --name="name"

# coordinator
snarkjs powersoftau verify pot_0001.ptau
```

With `powersoftau challenge contribute`, the files are converted before and after:

```sh
# contributor (or the coordinator, who then sends the challenge file)
ptau-native powersoftau export challenge pot_0000.ptau challenge_0001

# contributor
ptau-native powersoftau challenge contribute bls12381 challenge_0001 response_0001

# coordinator
ptau-native powersoftau import response pot_0000.ptau response_0001 pot_0001.ptau --name="name"
snarkjs powersoftau verify pot_0001.ptau
```

At power 28:

| | `powersoftau contribute` | `powersoftau challenge contribute` |
| --- | --- | --- |
| Commands of the contributor | one | two: `powersoftau export challenge` and the contribution |
| Upload | 154.6 GB | 77.3 GB |
| Disk of the contributor | 310 GB | 390 GB (232 GB if the challenge file is downloaded instead of the `.ptau` file) |
| Work left to the coordinator before verifying | none | `powersoftau import response`: 10 minutes with `--gpu` |

At the end of the ceremony:

```sh
# coordinator
ptau-native powersoftau prepare phase2 pot_beacon.ptau pot_final.ptau --gpu
snarkjs powersoftau verify pot_final.ptau
```

`powersoftau contribute` and `powersoftau challenge contribute` lead to a `.ptau` file with
the same points, the same public key and the same hashes, and `snarkjs powersoftau verify`
treats the two alike. The files can still differ in a few bytes that no hash reads, as they
do when both contributions are made with snarkjs, so the checksum of a `.ptau` file depends
on the command that made the contribution
([DESIGN.md](docs/DESIGN.md#the-same-contribution-through-each-command)).

## Status

The code has not been audited by a third party.

A contribution is known to be right only when `snarkjs powersoftau verify` has accepted the
`.ptau` file that holds it. That check does not depend on this program, and no contribution
should be trusted without it, whichever command wrote the file:
`powersoftau import response` validates the points of a response and does not verify that
the response is a contribution ([Imported responses](#imported-responses)).

The same holds for the file of `powersoftau prepare phase2`. With `--gpu`, the program does
not compute again what the GPU returns: `snarkjs powersoftau verify` checks the new
sections against the points of the ceremony, and the file is to be used only after it.
For a prepared file that verification needs memory that grows with the power: more than
the 62 GB of the machine of the figures at power 26 ([Time](#time)). `lagrange-check`, the
second program of this repository, gives a first answer sooner and in bounded memory
([Checking a prepared file](#checking-a-prepared-file)); it does not replace that
verification.

## Hardware requirements

| | CPU only | With `--gpu` |
| --- | --- | --- |
| Memory | 0.1 GB | 2.1 GB (1.6 GB for `powersoftau challenge contribute`) |
| GPU memory | none | 1.2 GB |
| Disk, at power 28 | 310 GB: the input file and the output file, 154.6 GB each (232 GB for `powersoftau challenge contribute`) | the same |

The table is for a contribution. At power 28, `powersoftau export challenge` and
`powersoftau import response` used 0.1 GB of memory each, and the import with `--gpu`
0.6 GB and 1.1 GB of GPU memory. The export needs 310 GB of disk, for the `.ptau` file and
its challenge file, and the import 390 GB, for the old `.ptau` file, the response file and
the new `.ptau` file.

`powersoftau prepare phase2` used 0.16 GB of memory at power 18 on the CPU, and with
`--gpu` 14.2 GB at powers 26 and 28, with 4.6 GB of GPU memory at power 26. Its memory is
that of the largest transform it makes at once, which with `--gpu` is reached at power 25.
Its output is three times its input, and for the largest sizes it keeps a work file of a
third of the input beside it until it ends: at power 28, 154.6 GB of input, 463.9 GB of
output and 51.5 GB of work file.

The files are processed in chunks, so the memory does not grow with the power: only the
disk does, and the files double with each power ([SPEC.md](docs/SPEC.md#5-files)).

The program is developed and tested on Linux x86-64, with one GPU model ([Build](#build)).
On macOS (Apple silicon) it builds and runs on the CPU: a contribution there needs
`--allow-swap` ([Secrets](#secrets)). Contributions of power 28 have been made there.

## Build

Rust 1.88 or later (built and tested with 1.99) and a C compiler.

```sh
cargo build --release                  # CPU only
cargo build --release --features gpu   # with the GPU backend
```

The GPU backend needs the CUDA toolkit: `nvcc` on the `PATH`, or its location in `NVCC`. The
GPU code is compiled for the GPU of the build machine; to build for another one, set
`PTAU_CUDA_ARCH` (`sm_120` for an RTX 5090). It has run on one configuration only: RTX 5090,
CUDA 13.0, driver 580.105.08, Ubuntu 24.04.

The binary is `target/release/ptau-native`. The build also makes
`target/release/lagrange-check` ([Checking a prepared file](#checking-a-prepared-file)).

## Use

```
ptau-native powersoftau contribute <powersoftau.ptau> <new_powersoftau.ptau> [options]
ptau-native ptc <powersoftau.ptau> <new_powersoftau.ptau> [options]

ptau-native powersoftau challenge contribute <curve> <challenge> [response] [options]
ptau-native ptcc <curve> <challenge> [response] [options]

ptau-native powersoftau export challenge <powersoftau.ptau> [challenge] [options]
ptau-native ptec <powersoftau.ptau> [challenge] [options]

ptau-native powersoftau import response <powersoftau.ptau> <response> <new_powersoftau.ptau> [options]
ptau-native ptir <powersoftau.ptau> <response> <new_powersoftau.ptau> [options]

ptau-native powersoftau prepare phase2 <powersoftau.ptau> <new_powersoftau.ptau> [options]
ptau-native pt2 <powersoftau.ptau> <new_powersoftau.ptau> [options]

  -n=<name>, --name=<name>      (new .ptau files only) a name for the contribution, written in
                                the new file: 1 to 64 characters (most emoji count as two)
  -e=<text>, --entropy=<text>   (contributions only) a text of your choice, used as extra
                                randomness. Leave the option out and the program asks you to
                                type the text, which is safer: an option stays visible in the
                                process list and in the shell history
  -t=<n>, --threads=<n>         worker threads (default: all the processors)
  -v, --verbose                 print the progress, and more about what was done
  --allow-swap                  (contributions only) run even if secrets could be written to
                                swap space
  --gpu                         validate the points on the GPU, and multiply them there in a
                                contribution; in a preparation, compute the Lagrange points
                                there (a build with the `gpu` feature); the file written is
                                the same file
```

The command names, the short names `ptc`, `ptcc`, `ptec`, `ptir` and `pt2`, and the options `-n`,
`-e` and `-v` are those of snarkjs; `-t`, `--allow-swap` and `--gpu` are not in snarkjs. In
`powersoftau challenge contribute` the curve is `bls12381` (or `bls12-381`, as in snarkjs),
and without a response name, `.response` replaces the extension of the challenge name. In
`powersoftau export challenge`, without a challenge name the file is `challenge`.

The two conversions and the preparation use no secret and ask for nothing.
`powersoftau export challenge` takes `-t` and `-v` only, `powersoftau import response` `-n`,
`-t`, `-v` and `--gpu`, and `powersoftau prepare phase2` `-t`, `-v` and `--gpu`.

### A contribution

`powersoftau contribute` and `powersoftau challenge contribute` ask for a random text, work,
and print the hashes of the contribution, in the lines of snarkjs under the name of this
program. This is `powersoftau contribute` for the first contribution to a ceremony of power
28:

```
$ ptau-native powersoftau contribute pot28_0000.ptau pot28_0001.ptau --name="first" --gpu
Enter a random text. (Entropy):
[INFO]  ptau-native: Current Challenge Hash: 
		b8e04177 cf3afbe1 c815fa7b 70f6e84b
		729c3b62 282d1aa3 81e3ece7 7458ddbf
		3727b0fb 3ef299d6 a6a337c5 8d606117
		ae988efe 2359f1f2 e69ec6cc 8bfd96a6
[INFO]  ptau-native: Contribution Response Hash imported: 
		f4f9eae7 805bc2cb 9098d32c b84acee9
		ead5552b adc64db5 ac5741bb 4bc2cbc0
		f7ae6654 3e263f16 f2c6aac5 4ecc7528
		b9be6ed4 af9d272e 91987966 7c0f3eff
[INFO]  ptau-native: Next Challenge Hash: 
		2e6cdbe7 bf5bd884 47171044 9e7ef373
		046cfed2 6fd0821b 37a26cf8 04de58a6
		ba1af902 f98a1363 47b47de9 904e6aca
		95d58c3d 5f5683b5 8ba8470b 1aa7ffa2
```

- **Current Challenge Hash**: the state of the ceremony that you contribute to. It is the
  "Next Challenge Hash" of the contribution before yours.
- **Contribution Response Hash**: it identifies your contribution.
  `snarkjs powersoftau verify` lists it, with your name, for every later `.ptau` file of the
  ceremony: that is how you check that your contribution is in the final parameters.
- **Next Challenge Hash**: the state of the ceremony after your contribution.

snarkjs prints the last two; the first is printed so that it can be compared with the
contribution before. `powersoftau challenge contribute` prints the first 64 bytes of the
challenge as the "Claimed Previous Response Hash", then the "Current Challenge Hash" and
the "Contribution Response Hash", which are the BLAKE2b-512 hashes (`b2sum`) of the
challenge file and of the response file.

### A conversion

`powersoftau export challenge` prints the "Last Response Hash", the first 64 bytes of the
challenge file, and the "New Challenge Hash", the hash of the challenge file:
`powersoftau challenge contribute` prints the same hash as its "Current Challenge Hash".

`powersoftau import response` prints the "Contribution Response Hash imported", the hash of
the response file, and the "Next Challenge Hash" of the new `.ptau` file. The first is the
"Contribution Response Hash" that `powersoftau challenge contribute` printed, and
`powersoftau contribute` prints both for the same contribution.

### The preparation of phase 2

`powersoftau prepare phase2` prints no hash: the new file has the records and the hashes
of the old one. It validates every point of the old file, as a contribution does, and
leaves no file if one is not valid. It does not look at what the records say: verify the
old file first.

### Checking a prepared file

`snarkjs powersoftau verify` verifies a prepared file as it does any other. For the new
sections it holds each size in memory, which at the larger powers is more than most
machines have ([Time](#time)). `lagrange-check` checks the new sections alone, in bounded
memory and, with `--gpu`, in much less time. It is built with ptau-native:

```sh
target/release/lagrange-check pot_final.ptau --gpu
```

For each size of each new section it compares a random combination of the Lagrange points
with the same combination computed from the points of the ceremony in the same file, and
it validates every point of both ([DESIGN.md](docs/DESIGN.md#the-check-of-a-prepared-file)).
It prints a line for each size and ends with `Lagrange sections ok`. It returns 1 if a size
does not hold, and 2 if the file or one of its points is not valid.

Without `--gpu` it uses blst alone and no code of ptau-native. With `--gpu` the GPU
multiplies and validates the points, with the code of a contribution, and the CPU adds the
products and computes one in 1024 again.

It is a first check, and it does not verify the ceremony. A prepared file is to be used
after `snarkjs powersoftau verify` has accepted it. Where that cannot run on the prepared
file, verify the file that is prepared, and compare it with the start of the prepared file,
which repeats its bytes but for the count of sections:

```sh
cmp <(tail -c +13 pot_beacon.ptau) <(tail -c +13 pot_final.ptau | head -c $(( $(wc -c < pot_beacon.ptau) - 12 )))
```

### All commands

Nothing is printed while the program works. With `-v` it prints its progress, in `[DEBUG]`
lines such as `processing: tauG1: 65536/536870911`, and at the end details such as the
power, the number of the contribution, how many points the GPU multiplied or validated and
the name of the file written.

Every command writes its output under the name `<output>.partial` and renames it when it is
complete, so a file with the output name is always a whole file. A command that stops
removes the `.partial` file. A process that is killed leaves it: remove it by hand before
the next run. So it is with the work file of `powersoftau prepare phase2`,
`<output>.partial.work`.

## Time

A contribution at power 28, on an Intel Core i9-14900K (32 threads) with 62 GB of memory and
an RTX 5090, files on an NVMe disk:

| | `powersoftau contribute` | `powersoftau challenge contribute` |
| --- | --- | --- |
| ptau-native with `--gpu` | 649.0 s (10 min 49 s) | 669.0 s (11 min 9 s) |
| ptau-native, CPU | 10,281.0 s (2 h 51 min) | 10,044.5 s (2 h 47 min) |
| snarkjs 0.8.0 | about 13 hours (estimate) | about 13 hours (estimate) |

The figure of `powersoftau contribute` with `--gpu` is for a `.ptau` file that already has a
contribution. The first contribution of a ceremony took 820.4 s (13 min 40 s): a `.ptau`
file without contributions has no record that gives its challenge hash, so the program
computes it first, with one more pass over the file.

The two conversions, at power 28 on the same machine:

| | `powersoftau export challenge` | `powersoftau import response` |
| --- | --- | --- |
| ptau-native with `--gpu` | no `--gpu` | 575.7 s (9 min 36 s) |
| ptau-native, CPU | 370.8 s (6 min 11 s) | 4,603.3 s (1 h 17 min) |
| snarkjs 0.8.0 | 449.9 s (7 min 30 s) | 14,201.6 s (3 h 57 min) |

The export only reads, recodes and hashes: its time is that of the disk and of one hash.

The figures of ptau-native are the wall time of the whole command, with the input read from
disk, one run per figure. So are those of snarkjs for the two conversions. Those of snarkjs
for a contribution are estimates, and they depend on the machine: at power 20
`snarkjs powersoftau contribute` took 189 s, and the estimate assumes that its time stays
proportional to the number of points. snarkjs ran with Node 26.

`powersoftau prepare phase2`, on the same machine but for power 28:

| Power | ptau-native with `--gpu` | ptau-native, CPU | snarkjs 0.8.0 |
| --- | --- | --- | --- |
| 18 | 6.7 s | 190.2 s (3 min 10 s) | 678.7 s (11 min 19 s) |
| 23 | 178.5 s (2 min 59 s) | not run | not run |
| 26 | 1,589.3 s (26 min 29 s) | not run | not run |
| 28 | 6,392.0 s (1 h 46 min 32 s) | not run | not run |

The time grows a little faster than the number of points: a ceremony of power `p` takes
about `p 2^p` multiplications of a point. The run at power 28 was made on a second machine
with the same processor, GPU and memory, for lack of disk on the first. From the figure at
power 18, snarkjs would take about 12 days at power 28 (estimate).

`snarkjs powersoftau verify` took 34 minutes at power 28 on this machine. It does not
depend on the command that made the contribution. On a prepared file it also checks the new
sections, and for that it holds each size in memory: it took 380 s and 17.6 GB at power 23
and 809 s and 30.6 GB at power 24. At power 26 it took 5,351 s (1 h 29 min 11 s) on the
second machine, with all its memory and 35.6 GB of a swap file. At that power node needs
more memory of its own than its default: it was run with
`node --max-old-space-size=32000`, and without the option it stopped with
`JavaScript heap out of memory`.

`lagrange-check` took 588 s (9 min 48 s) with `--gpu` on the prepared file of power 26,
and 3,071 s (51 min 11 s) without, with 2.2 GB of memory. On a prepared file of power 28
it took 2,526 s (42 min 6 s) with `--gpu` and 11,954 s (3 h 19 min 14 s) without, with
2.0 GB and 2.2 GB of memory.

Every ptau-native file behind these figures was accepted by `snarkjs powersoftau verify`
(the response files after `powersoftau import response`), or is byte-identical to one that
was, but for the prepared files of power 28. The challenge file, the imported `.ptau`
file and the prepared file of power 18 are those that snarkjs wrote from the same input.
The prepared files of power 28 were checked with `lagrange-check`
([Checking a prepared file](#checking-a-prepared-file)).

## Secrets

A contribution is three secret numbers. Whoever learns them, from any one contributor, has
not broken the ceremony; whoever learns them from every contributor has. The program is
written so that yours leave no trace:

- **Randomness.** 64 bytes from the operating system, hashed with the random text you type.
  The text adds to the randomness of the system and never replaces it.
- **Memory.** Every secret is erased as soon as it has been used, in the memory of the
  machine and in that of the GPU. The process asks the operating system never to move its
  memory to swap space, where a secret would stay on disk after the program ends, and it
  refuses to run if that cannot be guaranteed (`--allow-swap` overrides this). It also turns
  off core dumps and debugger access.
- **Input.** The input file comes from someone else, so every point is checked before a
  secret touches it: its encoding is canonical, it is on the curve, it is in the subgroup
  of order r, and it is not the point at infinity. The first bad point stops the
  contribution and no output is left. A `.ptau` file must also hold the points that its
  last contribution recorded.
- **GPU.** A GPU that computes a wrong product would give a file that looks like any
  other. So the CPU computes one product in 1024 again, at positions drawn at random, and a
  difference stops the contribution.

[DESIGN.md](docs/DESIGN.md#secrets-in-memory) has the detail, and what is not covered.

For a contribution that counts:

- Use a machine that you control and that nobody else is using. On a shared machine, and
  above all on a shared GPU, the people to trust are all its users.
- Type the random text at the prompt. A text given with `-e` stays in the process list and
  in the shell history.
- The text you type stays on the screen: clear the terminal when the program ends.
- With `--gpu`, run `ulimit -l unlimited` first: the memory is locked only without a limit
  on locked memory.
- Check that the "Current Challenge Hash" is the one the coordinator published for your
  turn.

The memory protections exist on Linux only. Elsewhere a contribution runs only with
`--allow-swap`.

## Imported responses

`powersoftau import response` checks the whole response, and a response that fails a check
leaves no new `.ptau` file:

- **Size and challenge.** The response has the size of a response of this power, and its
  first 64 bytes are the challenge hash of the old `.ptau` file.
- **Points.** Every point of the response and of its public key is validated as a
  contribution validates its input: its encoding is canonical, it is on the curve, it is in
  the subgroup of order r, and it is not the point at infinity. The first bad point stops
  the import, with its position and the reason. snarkjs does not validate the points at
  import.
- **GPU.** With `--gpu`, the GPU finds each point from its compressed form and tests the
  subgroup. The CPU then checks every point against the bytes of the response and tests
  the subgroup again for one point in 1024, at positions drawn at random. A point that the
  GPU refuses is refused only if the CPU refuses it too, and with every chunk the GPU gets
  a point outside the subgroup that it must refuse. For the other points the subgroup test is
  that of the GPU: an import without `--gpu` makes it on the CPU for every point.

The import does not verify that the response is a contribution to the challenge: that its
public key is consistent and that the points are the old ones multiplied by the powers of
one secret. `snarkjs powersoftau verify` does, on the new `.ptau` file.

## How it is tested

```sh
cargo test --release                   # 168 tests
cargo test --release --features gpu    # 224 tests, on a machine with the GPU
cargo test --test residue              # the search for secrets, in the debug profile too
```

- **Against snarkjs.** From files that snarkjs wrote with its randomness fixed (`.ptau`
  files, challenge and response files, imported `.ptau` files, prepared files, encodings,
  random draws, key pairs, hash states), each command must write the same bytes, on the CPU
  and on the GPU. For `powersoftau prepare phase2`, also whatever the number of points that
  its transform takes at a time.
- **Bad input.** A point off the curve, outside the subgroup, at infinity or badly encoded,
  anywhere in a section, must be refused with its position and the reason, in a
  contribution, in an import and in a preparation. So must a `.ptau` file that is truncated, reduced, of
  another curve, or whose points or last record were changed, and a response of another
  size or to another challenge.
- **GPU against CPU.** Products, decoded points, transforms and refusals are compared
  between the two, the products with a third multiplication made of plain additions, and
  the Lagrange points with the sum that defines them. A GPU made to fail
  on purpose must stop the contribution or the import.
- **Secrets.** After contributions that succeed and contributions that are refused, with
  `powersoftau contribute` and with `powersoftau challenge contribute`, the memory of the
  process, of the driver and of the GPU is searched for the secrets.
- **Whole ceremonies.** At power 28, a new ceremony with three contributions of
  `powersoftau contribute`, two on the GPU and one on the CPU; at powers 20, 24 and 28,
  response files of `powersoftau challenge contribute` imported with snarkjs; at powers 24
  and 28, `powersoftau export challenge`, `powersoftau challenge contribute` and
  `powersoftau import response` with ptau-native alone, where the challenge file and the
  imported `.ptau` file, on the CPU and on the GPU, are those of snarkjs; at power 13, a
  chain that mixes contributions of ptau-native and of snarkjs.
  `snarkjs powersoftau verify` accepts each `.ptau` file and lists the hashes that
  ptau-native printed. At powers 23, 24 and 26, a file prepared with `--gpu`, which
  `snarkjs powersoftau verify` accepts; at power 18 it is the file that snarkjs prepares.
  At powers 26 and 28, a file prepared with `--gpu`, which `lagrange-check` accepts: at
  power 28 `snarkjs powersoftau verify` needs more memory than these machines have
  ([Time](#time)).
- **The checker.** `lagrange-check` must accept the prepared files of snarkjs, whatever the
  number of points it takes at a time, and refuse a file with a Lagrange point or a point
  of the ceremony changed, with a point that is not valid, or with a section of another
  size, on the CPU and with `--gpu`. With `--gpu` and no GPU it must stop.

[DESIGN.md](docs/DESIGN.md#tests) says where the tests and their files are.

## Limits

- BLS12-381 only, powers 1 to 28. `snarkjs powersoftau verify` has verified the file of
  `powersoftau prepare phase2` up to power 26: at power 28 it was checked with
  `lagrange-check` alone.
- No verification ([Status](#status)) and no beacon.
- `powersoftau prepare phase2` refuses a file cut to a smaller power than its ceremony.
- Stricter than snarkjs on input. A contribution refuses a file with the point at infinity,
  and `powersoftau import response` a response with a point that is not valid. A `.ptau`
  file is refused when its records are not in the form snarkjs writes, and by
  `powersoftau contribute` and `powersoftau export challenge` also when its points are not
  those of its last record. Files that snarkjs writes from valid points pass.
- The GPU backend is CUDA only and uses one GPU.

## Documentation

- [docs/SPEC.md](docs/SPEC.md) specifies a contribution, the two conversions, the
  preparation of phase 2 and their files, precisely enough to write the same bytes, and
  lists every difference from snarkjs, which is the reference.
- [docs/DESIGN.md](docs/DESIGN.md) describes this program: the passes over the files, the
  transform of the preparation, the GPU backend, the handling of secrets in memory and the
  tests.

## Built on

[blst](https://github.com/supranational/blst) for the curve on the CPU,
[sppark](https://github.com/supranational/sppark) for the field on the GPU, and the
RustCrypto `blake2`, `chacha20` and `zeroize` crates.

## License

GPL-3.0-or-later, as snarkjs. See [LICENSE](LICENSE).
