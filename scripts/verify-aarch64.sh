#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
UPSTREAM="$ROOT/vendor/libunwind"

cc="${AARCH64_CC:-aarch64-linux-gnu-gcc}"
qemu="${AARCH64_QEMU:-qemu-aarch64}"
sysroot="${AARCH64_SYSROOT:-/usr/aarch64-linux-gnu}"
build_dir="${CARGO_TARGET_DIR:-"$ROOT/target"}/aarch64-checks"
mkdir -p "$build_dir"
"$ROOT/scripts/stage-headers.sh" "$build_dir/include"
# Upstream tests include "compiler.h"; expose only that file, not upstream's private headers.
mkdir -p "$build_dir/upstream-test-include"
cp "$UPSTREAM/include/compiler.h" "$build_dir/upstream-test-include/"

echo "==> AArch64 GNU/Linux header layout and getcontext"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$build_dir/include" tests/c-abi/test_aarch64_layout.c \
    -o "$build_dir/test-layout"
"$qemu" -L "$sysroot" "$build_dir/test-layout"

echo "==> Compile upstream AArch64 tests against the public headers"
"$cc" -std=gnu11 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -I"$build_dir/include" -I"$build_dir/upstream-test-include" \
    -fsyntax-only "$UPSTREAM/tests/aarch64-test-lr-fallback.c" "$UPSTREAM/tests/aarch64-test-signal-frame.c"
"$cc" -c "$UPSTREAM/tests/aarch64-test-lr-fallback-asm.S" -o "$build_dir/test-lr-fallback-asm.o"

echo "==> AArch64 musl frame stepping under QEMU"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-$cc}" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER:-$qemu}" \
    cargo test --target aarch64-unknown-linux-musl -p reunwind-arch-aarch64
