#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Runs `cargo test` for a Linux musl target under QEMU user-mode emulation. Test binaries are
# linked statically by clang and ld.lld against Rust's self-contained musl objects, so no cross
# gcc or target sysroot is needed.
#
# Usage: scripts/cargo-test-qemu.sh <rust-target> [cargo test arguments...]
#   e.g. scripts/cargo-test-qemu.sh i686-unknown-linux-musl -p reunwind-dwarf
# Environment: CLANG (default clang), QEMU (default qemu-<arch>), CARGO_TARGET_DIR.
set -euo pipefail

if [ "$#" -lt 1 ]; then
    printf 'Usage: %s <rust-target> [cargo test arguments...]\n' "$0" >&2
    exit 2
fi
target=$1
shift
case "$target" in
    i686-unknown-linux-musl) arch=i386 clang_target=i686-unknown-linux-musl ;;
    armv7-unknown-linux-musleabihf) arch=arm clang_target=armv7-unknown-linux-musleabihf ;;
    riscv64gc-unknown-linux-musl) arch=riscv64 clang_target=riscv64-unknown-linux-musl ;;
    aarch64-unknown-linux-musl) arch=aarch64 clang_target=aarch64-unknown-linux-musl ;;
    *)
        printf 'Unsupported target: %s\n' "$target" >&2
        exit 2
        ;;
esac

clang_bin="${CLANG:-clang}"
var="$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')"
cc_var="$(printf '%s' "$target" | tr '-' '_')"
res_inc="$("$clang_bin" -print-resource-dir)/include"
export "CARGO_TARGET_${var}_LINKER=$clang_bin"
# Cargo builds dev-dependencies even for --lib --tests, and criterion pulls alloca's C build
# script, so point cc-rs at clang's builtin headers without needing a target sysroot.
export "CC_${cc_var}=$clang_bin"
export "CFLAGS_${cc_var}=--target=$clang_target -ffreestanding -nostdinc -isystem $res_inc"
if command -v llvm-ar >/dev/null 2>&1; then
    export "AR_${cc_var}=llvm-ar"
elif command -v ar >/dev/null 2>&1; then
    export "AR_${cc_var}=ar"
fi
link_flags="-Ctarget-feature=+crt-static -Clink-self-contained=yes \
-Clink-arg=--target=$clang_target -Clink-arg=-fuse-ld=lld -Clink-arg=-Wno-unused-command-line-argument"
export "CARGO_TARGET_${var}_RUSTFLAGS=$link_flags"
# Doctests take their flags from RUSTDOCFLAGS, not the target RUSTFLAGS.
export RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }$link_flags"
export "CARGO_TARGET_${var}_RUNNER=${QEMU:-qemu-$arch}"
# QEMU user mode can crash on its own (an internal SIGSEGV) while test threads run in parallel.
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-1}"
exec cargo test --target "$target" "$@"
