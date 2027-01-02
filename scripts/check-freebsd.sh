#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
# Lint the packages that build for FreeBSD. No FreeBSD executables are run.
set -euo pipefail
cd "$(dirname "$0")/.."

target=${FREEBSD_TARGET:-x86_64-unknown-freebsd}
# cc-rs builds C dependencies even during Clippy. Use the target ABI for
# these and the link-interface stubs. Freestanding headers need no sysroot.
cc_var=CC_${target//-/_}
if [[ $target != "$(rustc -vV | sed -n 's/^host: //p')" && -z ${!cc_var:-} ]]; then
    clang_target=${target/riscv64gc/riscv64}
    if [[ $target == armv7-* ]]; then clang_target+=-gnueabihf; fi
    compiler="clang --target=$clang_target -ffreestanding -fuse-ld=lld"
    export "$cc_var=${TARGET_CC:-${CC:-$compiler}}"
fi
cargo=(cargo)
clippy=(clippy)
lints=(-D warnings)
if [[ $target == riscv64gc-* || $target == armv7-* ]]; then
    # Rust has no prebuilt standard library for these targets.
    cargo=(cargo +nightly)
    clippy=(clippy -Zbuild-std)
    # A nightly Clippy can have new lints.
    lints=()
fi
"${cargo[@]}" "${clippy[@]}" --locked --target "$target" --all-targets \
    -p reunwind-core -p reunwind-dwarf -p reunwind-elf -p reunwind-os -p reunwind-panic \
    -- "${lints[@]}"
if [[ $target == x86_64-* ]]; then
    "${cargo[@]}" "${clippy[@]}" --locked --target "$target" --all-targets \
        -p reunwind-arch-x86_64 -p reunwind-cabi-build -p reunwind-cabi-common -p reunwind-common-x86_64 \
        -p libunwind-cabi -p libunwind-cabi-x86_64 -p reunwind-ptrace -p reunwind-native-debug \
        -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi -- "${lints[@]}"
fi
if [[ $target == aarch64-* ]]; then
    "${cargo[@]}" "${clippy[@]}" --locked --target "$target" --all-targets \
        -p reunwind-arch-aarch64 -p reunwind-cabi-build -p reunwind-cabi-common -p reunwind-common-aarch64 \
        -p libunwind-cabi -p libunwind-cabi-aarch64 -p reunwind-ptrace -p reunwind-native-debug \
        -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi -- "${lints[@]}"
fi
if [[ $target == riscv64gc-* ]]; then
    "${cargo[@]}" "${clippy[@]}" --locked --target "$target" --all-targets \
        -p reunwind-arch-riscv -p reunwind-cabi-build -p reunwind-cabi-common -p reunwind-common-riscv \
        -p libunwind-cabi -p libunwind-cabi-riscv -p reunwind-ptrace -p reunwind-native-debug \
        -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi -- "${lints[@]}"
fi
if [[ $target == armv7-* ]]; then
    "${cargo[@]}" "${clippy[@]}" --locked --target "$target" --all-targets \
        -p reunwind-arch-arm -p reunwind-cabi-build -p reunwind-cabi-common -p reunwind-common-arm \
        -p libunwind-cabi -p libunwind-cabi-arm -p reunwind-ptrace -p reunwind-native-debug \
        -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi -- "${lints[@]}"
fi
# The tests of these packages still depend on Linux.
"${cargo[@]}" "${clippy[@]}" --locked --target "$target" \
    -p reunwind-arch-aarch64 -p reunwind-arch-arm -p reunwind-arch-loongarch64 \
    -p reunwind-arch-riscv -p reunwind-arch-s390x -p reunwind-arch-x86 \
    -- "${lints[@]}"
