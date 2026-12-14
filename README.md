# ptau-native

A native program for the contribution to a [snarkjs](https://github.com/iden3/snarkjs)
powers-of-tau ceremony on BLS12-381, and for the two conversions between the files of a
contribution. It runs on the CPU or on an NVIDIA GPU and it writes the same files as
snarkjs, byte for byte: a contribution given the same randomness, a conversion given the
same files.

Everything else in a ceremony stays with snarkjs: starting it, verifying every contribution,
the beacon, preparing phase 2.

At power 28 (2^28), the size of the ceremony it is meant for, a contribution takes 11
minutes on an RTX 5090, against about 13 hours with snarkjs on the same machine, and the
import of a response takes 10 minutes, against 4 hours ([Time](#time)).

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

Each of the four commands writes the file that the snarkjs command of the same name writes,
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

The files are processed in chunks, so the memory does not grow with the power: only the
disk does, and the files double with each power ([SPEC.md](docs/SPEC.md#5-files)).

The program is developed and tested on Linux x86-64, with one GPU model ([Build](#build)).
On macOS (Apple silicon) it builds and runs on the CPU: a contribution there needs
`--allow-swap` ([Secrets](#secrets)) and has been tried up to power 24 only.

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

The binary is `target/release/ptau-native`.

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
                                contribution (a build with the `gpu` feature); the file
                                written is the same file
```

The command names, the short names `ptc`, `ptcc`, `ptec` and `ptir`, and the options `-n`,
`-e` and `-v` are those of snarkjs; `-t`, `--allow-swap` and `--gpu` are not in snarkjs. In
`powersoftau challenge contribute` the curve is `bls12381` (or `bls12-381`, as in snarkjs),
and without a response name, `.response` replaces the extension of the challenge name. In
`powersoftau export challenge`, without a challenge name the file is `challenge`.

The two conversions use no secret and ask for nothing. `powersoftau export challenge` takes
`-t` and `-v` only, and `powersoftau import response` `-n`, `-t`, `-v` and `--gpu`.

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

### All commands

Nothing is printed while the program works. With `-v` it prints its progress, in `[DEBUG]`
lines such as `processing: tauG1: 65536/536870911`, and at the end details such as the
power, the number of the contribution, how many points the GPU multiplied or validated and
the name of the file written.

Every command writes its output under the name `<output>.partial` and renames it when it is
complete, so a file with the output name is always a whole file. A command that stops
removes the `.partial` file. A process that is killed leaves it: remove it by hand before
the next run.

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

`snarkjs powersoftau verify` took 34 minutes at power 28 on this machine. It does not
depend on the command that made the contribution.

Every ptau-native file behind these figures was accepted by `snarkjs powersoftau verify`
(the response files after `powersoftau import response`), or is byte-identical to one that
was. The challenge file and the imported `.ptau` file are those that snarkjs wrote from the
same input.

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
cargo test --release                   # 142 tests
cargo test --release --features gpu    # 187 tests, on a machine with the GPU
cargo test --test residue              # the search for secrets, in the debug profile too
```

- **Against snarkjs.** From files that snarkjs wrote with its randomness fixed (`.ptau`
  files, challenge and response files, imported `.ptau` files, encodings, random draws, key
  pairs, hash states), each command must write the same bytes, on the CPU and on the GPU.
- **Bad input.** A point off the curve, outside the subgroup, at infinity or badly encoded,
  anywhere in a section, must be refused with its position and the reason, in a
  contribution and in an import. So must a `.ptau` file that is truncated, reduced, of
  another curve, or whose points or last record were changed, and a response of another
  size or to another challenge.
- **GPU against CPU.** Products, decoded points and refusals are compared between the two,
  and the products with a third multiplication made of plain additions. A GPU made to fail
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
  ptau-native printed.

[DESIGN.md](docs/DESIGN.md#tests) says where the tests and their files are.

## Limits

- BLS12-381 only, powers 1 to 28.
- The contribution and its two conversions only: no verification ([Status](#status)), no
  beacon.
- Stricter than snarkjs on input. A contribution refuses a file with the point at infinity,
  and `powersoftau import response` a response with a point that is not valid. A `.ptau`
  file is refused when its records are not in the form snarkjs writes, and by
  `powersoftau contribute` and `powersoftau export challenge` also when its points are not
  those of its last record. Files that snarkjs writes from valid points pass.
- The GPU backend is CUDA only and uses one GPU.

## Documentation

- [docs/SPEC.md](docs/SPEC.md) specifies a contribution, the two conversions and their
  files, precisely enough to write the same bytes, and lists every difference from snarkjs,
  which is the reference.
- [docs/DESIGN.md](docs/DESIGN.md) describes this program: the passes over the files, the
  GPU backend, the handling of secrets in memory and the tests.

## Built on

[blst](https://github.com/supranational/blst) for the curve on the CPU,
[sppark](https://github.com/supranational/sppark) for the field on the GPU, and the
RustCrypto `blake2`, `chacha20` and `zeroize` crates.

## License

GPL-3.0-or-later, as snarkjs. See [LICENSE](LICENSE).
