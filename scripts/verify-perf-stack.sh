#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Exercise the Ubuntu matrix's two stack dump controls on the host (x86-64
# glibc). Use the same PERF, REF_LIB, RUST_LIB and PROGS as the matrix.
set -euo pipefail

cd "$(dirname "$0")/.."
export PROGS=${PROGS:-$PWD/vendor/perf-backtrace-test-progs}
if [[ ! -e "$PROGS/Makefile" ]]; then
    echo "ERROR: no test programs in $PROGS. Run git submodule update --init vendor/perf-backtrace-test-progs or set PROGS." >&2
    exit 1
fi
export OUT
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
export PROGRAMS='cfi-edge:stack_dump_short cfi-edge:stack_dump'
export EVENT=cpu-clock:u LIBDW=0 STACK=16384

# Stage just the leaf workload, its interpreter and libc.
dir=$OUT/host
root=$dir/rootfs
mkdir -p "$root/work/bin" "$root/lib64"
printf '%s\n' $PROGRAMS >"$dir/programs.txt"
cc -O2 -g -o "$root/work/bin/cfi-edge" "$PROGS/src/c/cfi_edge_main.c" "$PROGS/src/c/cfi_edge.s"
cp -L /lib64/ld-linux-x86-64.so.2 "$(cc -print-file-name=libc.so.6)" "$root/lib64/"
echo /lib64 >"$root/work/libdirs.txt"

matrix=./scripts/perf-ubuntu-matrix.sh
full=$dir/data/cfi-edge.stack_dump.data
short=$dir/data/cfi-edge.stack_dump_short.data
cmp=$dir/cmp
export STEPS=compare KEEP=''

expect_failure() {
    local status=0
    "$matrix" host >"$OUT/failure.log" 2>&1 || status=$?
    if [[ $status != 1 ]] || ! grep -Fq "$1" "$OUT/failure.log"; then
        cat "$OUT/failure.log" >&2
        echo "Expected exit 1 and '$1', got exit $status" >&2
        exit 1
    fi
}

STEPS='record compare' KEEP=1 "$matrix" host
cp "$full" "$OUT/full"
cp "$short" "$OUT/short"

# A successful comparison must have used two different libraries.
PERF=$root/work/bin/cfi-edge expect_failure 'did not load libunwind'
mkdir "$OUT/duplicate"
cp -L "${REF_LIB:-/tmp/perfdiff/ref-lib}"/libunwind{,-x86_64}.so.11 "$OUT/duplicate/"
RUST_LIB=$OUT/duplicate expect_failure 'same libunwind'

# A cached partial build must not silently drop a requested control.
echo cfi-edge:stack_dump >"$dir/programs.txt"
expect_failure 'missing cfi-edge:stack_dump_short'
PROGRAMS='' expect_failure 'missing cfi-edge:stack_dump_short'
printf '%s\n' $PROGRAMS >"$dir/programs.txt"

# An even shorter dump still has the expected leaf-only chain. Only checking
# the recorded size can distinguish it from the intended boundary.
PROGRAMS=cfi-edge:stack_dump STACK=4080 STEPS=record "$matrix" host
mv "$full" "$short"
PROGRAMS=cfi-edge:stack_dump_short expect_failure 'stack dump check failed'
for name in ref rust; do
    grep -qx 1 "$cmp/cfi-edge.stack_dump_short.$name.chain.status"
    grep -Fq 'expected a 4088-byte stack dump' "$cmp/cfi-edge.stack_dump_short.$name.chain"
done
[[ -s $short ]]
cp "$OUT/short" "$short"

# Both backends agree on the wrong result for the full-stack control.
# Keep the failed recording and binaries, but prune the successful short one.
cp "$short" "$full"
expect_failure 'stack dump check failed'
for name in ref rust; do
    grep -qx 1 "$cmp/cfi-edge.stack_dump.$name.chain.status"
done
[[ -s $full && -d $root && ! -e $short ]]

# Retry only the retained data. Preserve the pruned case's results without
# reporting them as new samples.
cp "$OUT/full" "$full"
cp "$root/work/bin/cfi-edge" "$OUT/cfi-edge"
cp "$cmp/cfi-edge.stack_dump_short.summary" "$OUT/old.summary"
cp "$cmp/cfi-edge.stack_dump_short.ref.chain" "$OUT/old.chain"
"$matrix" host
cmp "$OUT/old.summary" "$cmp/cfi-edge.stack_dump_short.summary"
cmp "$OUT/old.chain" "$cmp/cfi-edge.stack_dump_short.ref.chain"
grep -Fq 'pruned' "$OUT/summary.txt"
[[ $(wc -l <"$OUT/summary.raw") == 1 ]]
grep -Fq ' cfi-edge.stack_dump ' "$OUT/summary.raw"
[[ ! -e $full && ! -d $root ]]

# A skipped release must not score old results.
STEPS='record compare' expect_failure 'no rootfs'
[[ ! -s $OUT/summary.raw ]]

# Force a recording failure before perf can create a file. The old pass must
# be discarded and the rootfs must survive for the next recording attempt.
mkdir -p "$root/work/bin" "$root/lib64"
cp "$OUT/cfi-edge" "$root/work/bin/"
ln -s /lib64/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
PROGRAMS=cfi-edge:stack_dump STEPS='record compare' expect_failure 'stack dump check failed'
[[ -d $root && ! -e $full && ! -e $cmp/cfi-edge.stack_dump.summary ]]
echo "PASS: stack dump controls, replay and retention of failed recordings"
