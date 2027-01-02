#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

cd "$(dirname "$0")/.."
for arch in ppc64le ppc64; do
    out="${CARGO_TARGET_DIR:-"$PWD/target"}/ref-$arch"
    triple="powerpc64${arch#ppc64}-linux-gnu"
    ./scripts/build-reference.sh "$arch" "$out"
    ./scripts/stage-headers.sh "$out/include"
    cp vendor/libunwind/include/api/libunwind-ppc64.h "$out/include/"
    "${triple}-gcc" -O2 -Wall -Wextra -Werror -I"$out/include" tests/c-abi/test_ppc64_remote.c \
        -L"$out/src" -Wl,-rpath-link,"$out/src" -lunwind-ppc64 -o "$out/check"
    "qemu-$arch" -L "/usr/$triple" -E LD_LIBRARY_PATH="$out/src" "$out/check" --pinned
done
