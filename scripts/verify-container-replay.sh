#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Record a program in a container and replay the samples, without perf, on x86-64.
#
#   scripts/verify-container-replay.sh
#
# tests/perf/container_replay.c does the parts of perf that the check needs. The replay
# runs after the container is gone, with a copy of its files. It must give the complete
# callchain and the names from the stripped library's separate debuginfo. Without the
# library, or with another build of it at the same path, the chain must be right up to
# the library, must not have a function of the wrong build and must be the same in both.
#
# Needs the libraries that verify-phase0.sh leaves in $CARGO_TARGET_DIR/abi-stage, root
# and Docker. The container has only the program and this system's libc, so no image is
# downloaded. scripts/verify-perf-container.sh checks more with a real perf.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
stage=${CARGO_TARGET_DIR:-$root/target}/abi-stage
[ -e "$stage/lib/libunwind-x86_64.so.11" ] || {
    echo "ERROR: no libraries in $stage. Run scripts/verify-phase0.sh first." >&2
    exit 1
}
[ "$(id -u)" = 0 ] || {
    echo "ERROR: sampling a container needs root" >&2
    exit 1
}
tmp=$(mktemp -d)
name=ru-container-replay-$$
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker image rm "$name" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT

scripts/build-container-app.sh "$tmp/a" a gcc
scripts/build-container-app.sh "$tmp/b" b gcc -DPADDED
gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/perf/container_replay.c \
    -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-x86_64 -o "$tmp/container_replay"
mkdir -p "$tmp/image/lib" "$tmp/image/lib64"
cp -a "$tmp/a/app" "$tmp/image/"
cp -L /lib64/ld-linux-x86-64.so.2 "$tmp/image/lib64/"
cp -L "$(gcc -print-file-name=libc.so.6)" "$tmp/image/lib/"
tar -C "$tmp/image" -cf - . | docker import - "$name" >/dev/null
docker run -d --name "$name" --network none "$name" /app/app chain 60 >/dev/null
container_replay=(env "LD_LIBRARY_PATH=$stage/lib" "$tmp/container_replay")
"${container_replay[@]}" record "$(docker inspect -f '{{.State.Pid}}' "$name")" "$tmp/samples"
docker rm -f "$name" >/dev/null

# check LABEL ROOT EXPECTED-REGEX
check() {
    local leaves good
    "${container_replay[@]}" replay "$tmp/samples" "$2" >"$tmp/chains"
    if grep -q '\<b_' "$tmp/chains"; then
        echo "$1: a frame comes from the wrong build:" >&2
        grep -m1 '\<b_' "$tmp/chains" >&2
        exit 1
    fi
    leaves=$(grep -c '^a_leaf' "$tmp/chains" || true)
    good=$(grep -cE "$3" "$tmp/chains" || true)
    echo "$1: $good/$leaves samples in a_leaf have the expected callers"
    # A sample in a_leaf's first or last instructions counts too: its CFI is exact.
    if [ "$leaves" -lt 50 ] || [ "$good" != "$leaves" ]; then
        grep '^a_leaf' "$tmp/chains" | grep -vE "$3" | sort | uniq -c | sort -rn | head -5 >&2
        exit 1
    fi
}
top='^a_leaf < a_callback'
cp -a "$tmp/image" "$tmp/full"
cp -a "$tmp/a/usr" "$tmp/full/"
check "matching files" "$tmp/full" "$top < a_lib_inner < a_lib_outer < a_run < main < "
cp -a "$tmp/image" "$tmp/missing"
mv "$tmp/missing/app/libwork.so" "$tmp/"
check "library missing" "$tmp/missing" "$top < \?( < \?)*$"
mv "$tmp/chains" "$tmp/chains-missing"
cp -a "$tmp/image" "$tmp/wrong"
cp "$tmp/b/app/libwork.so" "$tmp/wrong/app/"
cp -a "$tmp/b/usr" "$tmp/wrong/"
check "another build of the library" "$tmp/wrong" "$top < \?( < \?)*$"
cmp "$tmp/chains" "$tmp/chains-missing" || {
    echo "Another build of the library changed the callchains:" >&2
    diff "$tmp/chains-missing" "$tmp/chains" | head -5 >&2
    exit 1
}
echo "PASS: a container recording replays with its own files only"
