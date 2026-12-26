#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Verifies the i386 support ("x86" in libunwind): the GNU/Linux header layout under qemu-i386,
# compile checks of the upstream tests with x86 code paths, and the Rust tests of the
# architecture core and the shared crates on i686 musl under qemu-i386.
#
# Environment: X86_CC (default i686-linux-gnu-gcc), X86_QEMU (default qemu-i386),
# X86_SYSROOT (default /usr/i686-linux-gnu), CARGO_TARGET_DIR. Without X86_CC, the C checks
# are skipped.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
UPSTREAM="$ROOT/vendor/libunwind"

cc="${X86_CC:-i686-linux-gnu-gcc}"
qemu="${X86_QEMU:-qemu-i386}"
sysroot="${X86_SYSROOT:-/usr/i686-linux-gnu}"
build_dir="${CARGO_TARGET_DIR:-"$ROOT/target"}/x86-checks"
mkdir -p "$build_dir"
"$ROOT/scripts/stage-headers.sh" "$build_dir/include"
# Upstream tests include "compiler.h"; expose only that file, not upstream's private headers.
mkdir -p "$build_dir/upstream-test-include"
cp "$UPSTREAM/include/compiler.h" "$build_dir/upstream-test-include/"

if command -v "$cc" >/dev/null 2>&1; then
    echo "==> x86 GNU/Linux header layout"
    "$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$build_dir/include" tests/c-abi/test_x86_layout.c \
        -o "$build_dir/test-layout"
    "$qemu" -L "$sysroot" "$build_dir/test-layout"

    echo "==> Compile upstream tests with x86 code paths against the public headers"
    "$cc" -std=gnu11 -D_GNU_SOURCE -I"$build_dir/include" -I"$build_dir/upstream-test-include" \
        -fsyntax-only "$UPSTREAM/tests/Gtest-bt.c" "$UPSTREAM/tests/Gtest-trace.c" \
        "$UPSTREAM/tests/Ltest-sig-first-insn.c"
else
    echo "SKIP: x86 GNU/Linux header layout: $cc not found (install gcc-i686-linux-gnu)"
    echo "SKIP: upstream x86 test compile checks: $cc not found (install gcc-i686-linux-gnu)"
fi

echo "==> i686 musl unwinding under QEMU"
QEMU="$qemu" "$ROOT/scripts/cargo-test-qemu.sh" i686-unknown-linux-musl \
    -p reunwind-arch-x86 -p reunwind-common-x86 -p reunwind-dwarf -p reunwind-os-linux -p reunwind-elf -p reunwind-core
