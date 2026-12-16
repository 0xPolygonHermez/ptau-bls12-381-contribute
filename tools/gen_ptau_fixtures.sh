#!/usr/bin/env bash
# Makes `.ptau` files with snarkjs, for the tests of tests/ptau.rs and tests/ptau_oracle.rs:
#   tools/gen_ptau_fixtures.sh <snarkjs dir> <out dir> [power...]
# Without powers, the files of tests/ptau, at the powers of 1 and 3: 0000 is a new ceremony; 0001
# and 0002 add one contribution each, made by `snarkjs powersoftau contribute` with its
# operating-system randomness fixed (fixrand.cjs). At the power of 3 also: beacon and prepared,
# made from 0002; after_beacon, a contribution to beacon; reduced, a file that
# `powersoftau truncate` cuts to a power of 2. At both powers also fresh_imported and
# chained_imported: what `powersoftau import response` writes from 0000 and from 0001 with the
# responses of tests/oracle (tools/gen_oracle.sh), the first under the name `fresh`.
# p01_0001, p03_0001, p03_chained_imported and p03_beacon also have their file after `prepare phase2`,
# `<name>_prepared`.
# With powers, for each of them 0000, 0001 and 0002, and 0002 has no name; then imported, which
# is the contribution of 0001 made with `challenge contribute` and `import response` (from a
# power of 14 on, snarkjs leaves other bytes in the unused part of the hash state of the
# record), with its response file, imported.response, and imported_0002, a contribution to it.
# Next to each file that can take a contribution, the challenge that snarkjs exports from it.
# Every file is reproducible. The fixed bytes, the names and the texts are also in the tests:
# change them together.
set -euo pipefail

SNARKJS_DIR=$1; OUT=$2; shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
export PTAU_FIXED_RANDOM=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
SJ="node $SNARKJS_DIR/build/cli.cjs"
SJ_FIXED="node --require $HERE/fixrand.cjs $SNARKJS_DIR/build/cli.cjs"

mkdir -p "$OUT"

chain() {   # <power> <name option of 0002>
    local N; N=$(printf '%02d' "$1")
    $SJ powersoftau new bls12381 "$1" "$OUT/p${N}_0000.ptau" >/dev/null
    $SJ_FIXED powersoftau contribute "$OUT/p${N}_0000.ptau" "$OUT/p${N}_0001.ptau" --name=one -e="first contributor" >/dev/null 2>&1
    $SJ_FIXED powersoftau contribute "$OUT/p${N}_0001.ptau" "$OUT/p${N}_0002.ptau" $2 -e="second contributor" >/dev/null 2>&1
    for F in 0000 0001 0002; do
        $SJ powersoftau export challenge "$OUT/p${N}_$F.ptau" "$OUT/p${N}_$F.challenge" >/dev/null
    done
}

WORK=$(mktemp -d "$OUT/work.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

if [ $# -gt 0 ]; then
    for P in "$@"; do
        chain "$P" ""
        N=$(printf '%02d' "$P")
        $SJ_FIXED powersoftau challenge contribute bls12381 "$OUT/p${N}_0000.challenge" "$OUT/p${N}_imported.response" -e="first contributor" >/dev/null 2>&1
        $SJ powersoftau import response "$OUT/p${N}_0000.ptau" "$OUT/p${N}_imported.response" "$OUT/p${N}_imported.ptau" -n=one >/dev/null 2>&1
        $SJ_FIXED powersoftau contribute "$OUT/p${N}_imported.ptau" "$OUT/p${N}_imported_0002.ptau" -e="second contributor" >/dev/null 2>&1
        for F in imported imported_0002; do
            $SJ powersoftau export challenge "$OUT/p${N}_$F.ptau" "$OUT/p${N}_$F.challenge" >/dev/null
        done
    done
    ls -l "$OUT"
    exit
fi

chain 1 --name=two
chain 3 --name=two
for N in 01 03; do
    $SJ powersoftau import response "$OUT/p${N}_0000.ptau" "$HERE/../tests/oracle/p${N}_fresh.response" "$OUT/p${N}_fresh_imported.ptau" -n=fresh >/dev/null 2>&1
    $SJ powersoftau import response "$OUT/p${N}_0001.ptau" "$HERE/../tests/oracle/p${N}_chained.response" "$OUT/p${N}_chained_imported.ptau" >/dev/null 2>&1
done
$SJ powersoftau beacon "$OUT/p03_0002.ptau" "$OUT/p03_beacon.ptau" 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 10 -n=beacon >/dev/null 2>&1
$SJ powersoftau export challenge "$OUT/p03_beacon.ptau" "$OUT/p03_beacon.challenge" >/dev/null
$SJ_FIXED powersoftau contribute "$OUT/p03_beacon.ptau" "$OUT/p03_after_beacon.ptau" --name=after -e="after the beacon" >/dev/null 2>&1
$SJ powersoftau export challenge "$OUT/p03_after_beacon.ptau" "$OUT/p03_after_beacon.challenge" >/dev/null
$SJ powersoftau prepare phase2 "$OUT/p03_0002.ptau" "$OUT/p03_prepared.ptau" >/dev/null 2>&1
for STEM in p01_0001 p03_0001 p03_chained_imported p03_beacon; do
    $SJ powersoftau prepare phase2 "$OUT/$STEM.ptau" "$OUT/${STEM}_prepared.ptau" >/dev/null 2>&1
done
cp "$OUT/p03_prepared.ptau" "$WORK/t.ptau"
(cd "$WORK" && $SJ powersoftau truncate t.ptau >/dev/null 2>&1)
cp "$WORK/t_02.ptau" "$OUT/p03_reduced.ptau"
ls -l "$OUT"
