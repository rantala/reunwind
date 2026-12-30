#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Checks the 32-bit Arm GNU/Linux public header layout and unw_getcontext under QEMU, compiles
# the upstream Arm tests against the staged headers, and runs the Arm core crate tests (and the
# shared crates they use) for armv7-unknown-linux-musleabihf under QEMU.
#
# Environment: ARM_CC (default: clang --target=arm-linux-gnueabihf -fuse-ld=lld), ARM_QEMU
# (default qemu-arm), ARM_SYSROOT (default /usr/arm-linux-gnueabihf), CARGO_TARGET_DIR.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
UPSTREAM="$ROOT/vendor/libunwind"
rust_target=armv7-unknown-linux-musleabihf

read -r -a cc <<<"${ARM_CC:-clang --target=arm-linux-gnueabihf -fuse-ld=lld}"
qemu="${ARM_QEMU:-qemu-arm}"
sysroot="${ARM_SYSROOT:-/usr/arm-linux-gnueabihf}"
build_dir="${CARGO_TARGET_DIR:-"$ROOT/target"}/arm-checks"

skip() {
    printf 'SKIP: %s\n' "$1"
    printf '      %s\n' "$2"
}

have_qemu=1
if ! command -v "$qemu" >/dev/null; then
    have_qemu=0
fi

if ! command -v "${cc[0]}" >/dev/null || [ ! -d "$sysroot" ] || [ "$have_qemu" -eq 0 ]; then
    skip "Arm GNU/Linux C checks need ${cc[0]}, the $sysroot sysroot, and $qemu." \
        "Install clang, lld, qemu-user, and libc6-dev-armhf-cross plus libgcc-<n>-dev-armhf-cross (Debian/Ubuntu), or set ARM_CC, ARM_SYSROOT, and ARM_QEMU."
else
    mkdir -p "$build_dir"
    "$ROOT/scripts/stage-headers.sh" "$build_dir/include"
    # Upstream tests include "compiler.h"; expose only that file, not upstream's private headers.
    mkdir -p "$build_dir/upstream-test-include"
    cp "$UPSTREAM/include/compiler.h" "$build_dir/upstream-test-include/"

    # unw_tdep_getcontext has an Arm-state and a Thumb-state version. Clang warns that the
    # Arm-state version lists PC in STMIA (deprecated in Armv7, still architecturally defined).
    for isa in arm thumb; do
        echo "==> Arm GNU/Linux header layout and getcontext (-m$isa)"
        "${cc[@]}" -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-inline-asm -m"$isa" \
            -I"$build_dir/include" tests/c-abi/test_arm_layout.c -o "$build_dir/test-layout-$isa"
        "$qemu" -L "$sysroot" "$build_dir/test-layout-$isa"
    done

    echo "==> Compile upstream Arm tests against the public headers"
    "${cc[@]}" -std=gnu11 -D_GNU_SOURCE -I"$build_dir/include" -I"$build_dir/upstream-test-include" \
        -Wno-unused-command-line-argument -fsyntax-only "$UPSTREAM/tests/Garm-test-debug-frame-bt.c" \
        "$UPSTREAM/tests/Larm-test-debug-frame-bt.c"
fi

target_libdir="$(rustc --print target-libdir --target "$rust_target" 2>/dev/null || true)"
if [ "$have_qemu" -eq 0 ] || ! command -v clang >/dev/null || [ ! -d "$target_libdir" ]; then
    skip "Arm crate tests need the Rust $rust_target target, clang, lld, and $qemu." \
        "Install them with rustup target add $rust_target and your distribution's clang, lld, and qemu-user packages."
else
    echo "==> Arm, DWARF, ELF, and Linux crate tests for $rust_target under QEMU"
    QEMU="$qemu" "$ROOT/scripts/cargo-test-qemu.sh" "$rust_target" -p reunwind-arch-arm \
        -p reunwind-common-arm -p reunwind-dwarf -p reunwind-os -p reunwind-elf -p reunwind-core
fi
