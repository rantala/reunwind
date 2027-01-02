#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
UPSTREAM="$ROOT/vendor/libunwind"

# An AArch64 host runs the programs directly, unless AARCH64_QEMU is set.
if [[ $(uname -m) == aarch64 ]]; then
    cc="${AARCH64_CC:-gcc}"
    sysroot="${AARCH64_SYSROOT:-/}"
else
    cc="${AARCH64_CC:-aarch64-linux-gnu-gcc}"
    sysroot="${AARCH64_SYSROOT:-/usr/aarch64-linux-gnu}"
fi
if [[ $(uname -m) == aarch64 && -z "${AARCH64_QEMU:-}" ]]; then
    runner=()
    how="on the host"
    # An inherited runner would emulate the Rust tests.
    unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER
else
    qemu="${AARCH64_QEMU:-qemu-aarch64}"
    runner=("$qemu" -L "$sysroot")
    how="under QEMU"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER:-$qemu}"
    # QEMU user mode before v8.2.9 (including Ubuntu 24.04's
    # 1:8.2.2+ds-0ubuntu1.20) emulates /proc/self/maps without mmap_lock in
    # open_self_maps_1(), racing with concurrent guest mmaps and crashing in
    # open_self_maps_2() on NULL->last (offset 0x20; fixed in QEMU commit
    # bbd5630a75 / v8.2.9 backport dad762774e). Match scripts/cargo-test-qemu.sh
    # by serializing Rust test threads under QEMU.
    export RUST_TEST_THREADS="${RUST_TEST_THREADS:-1}"
fi
build_dir="${CARGO_TARGET_DIR:-"$ROOT/target"}/aarch64-checks"
mkdir -p "$build_dir"
"$ROOT/scripts/stage-headers.sh" "$build_dir/include"
# Upstream tests include "compiler.h"; expose only that file, not upstream's private headers.
mkdir -p "$build_dir/upstream-test-include"
cp "$UPSTREAM/include/compiler.h" "$build_dir/upstream-test-include/"

echo "==> AArch64 GNU/Linux header layout and getcontext"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$build_dir/include" tests/c-abi/test_aarch64_layout.c \
    -o "$build_dir/test-layout"
"${runner[@]}" "$build_dir/test-layout"

echo "==> Compile upstream AArch64 tests against the public headers"
"$cc" -std=gnu11 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -I"$build_dir/include" -I"$build_dir/upstream-test-include" \
    -fsyntax-only "$UPSTREAM/tests/aarch64-test-lr-fallback.c" "$UPSTREAM/tests/aarch64-test-signal-frame.c"
"$cc" -c "$UPSTREAM/tests/aarch64-test-lr-fallback-asm.S" -o "$build_dir/test-lr-fallback-asm.o"

echo "==> AArch64 musl frame stepping $how"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-$cc}" \
    CC_aarch64_unknown_linux_musl="${CC_aarch64_unknown_linux_musl:-$cc}" \
    cargo test --target aarch64-unknown-linux-musl -p reunwind-arch-aarch64
