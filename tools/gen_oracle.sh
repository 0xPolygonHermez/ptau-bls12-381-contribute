#!/usr/bin/env bash
# Makes oracle pairs with snarkjs: for each power, a challenge file and the response that snarkjs
# writes for it when its operating-system randomness is fixed (fixrand.cjs).
#   tools/gen_oracle.sh <snarkjs dir> <out dir> <power>...
# Per power two pairs: "fresh" (challenge of a new ceremony: every point is a generator) and
# "chained" (challenge after one snarkjs contribution: points are powers of a secret).
# The text of each contribution is the name of its pair without extension, so every pair has its
# own secrets. The fixed bytes and that rule are also in the tests: change them together.
# Every file is reproducible: the earlier contribution of a chained pair uses fixed bytes too.
set -euo pipefail

SNARKJS_DIR=$1; OUT=$2; shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
export PTAU_FIXED_RANDOM=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
SJ="node $SNARKJS_DIR/build/cli.cjs"
SJ_FIXED="node --require $HERE/fixrand.cjs $SNARKJS_DIR/build/cli.cjs"

mkdir -p "$OUT"
WORK=$(mktemp -d "$OUT/work.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

for P in "$@"; do
    N=$(printf '%02d' "$P")
    $SJ powersoftau new bls12381 "$P" "$WORK/new.ptau" >/dev/null
    $SJ powersoftau export challenge "$WORK/new.ptau" "$OUT/p${N}_fresh.challenge" >/dev/null
    $SJ_FIXED powersoftau challenge contribute bls12381 "$OUT/p${N}_fresh.challenge" "$OUT/p${N}_fresh.response" -e="p${N}_fresh" >/dev/null 2>&1

    $SJ_FIXED powersoftau contribute "$WORK/new.ptau" "$WORK/one.ptau" --name=one -e="first contributor" >/dev/null 2>&1
    $SJ powersoftau export challenge "$WORK/one.ptau" "$OUT/p${N}_chained.challenge" >/dev/null
    $SJ_FIXED powersoftau challenge contribute bls12381 "$OUT/p${N}_chained.challenge" "$OUT/p${N}_chained.response" -e="p${N}_chained" >/dev/null 2>&1
    echo "power $P: $(stat -c %s "$OUT/p${N}_fresh.challenge") + $(stat -c %s "$OUT/p${N}_fresh.response") bytes per pair"
done
