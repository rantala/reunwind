#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
target=aarch64-unknown-linux-gnu
stage="${CARGO_TARGET_DIR:-"$root/target"}/memory-asan-aarch64"
mkdir -p "$stage/bin"
stage="$(realpath "$stage")"
scripts/stage-headers.sh "$stage/include"

runner=()
if [[ $(uname -m) == aarch64 ]]; then
    cc=${AARCH64_CC:-gcc}
else
    cc=${AARCH64_CC:-aarch64-linux-gnu-gcc}
    runner=("${AARCH64_QEMU:-qemu-aarch64}" -L "${AARCH64_SYSROOT:-/usr/aarch64-linux-gnu}")
    # LeakSanitizer cannot trace guest threads under QEMU user mode.
    export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0"
fi
# AARCH64_ASAN_RUNTIME overrides the compiler's libasan.a. GCC 14–16 cross
# archives put the writable real_strcat object in .text and crash under QEMU.
runtime=${AARCH64_ASAN_RUNTIME:-$("$cc" -print-file-name=libasan.a)}
if [[ ! -f $runtime ]]; then
    echo "Missing static AArch64 ASan runtime for $cc" >&2
    echo "Set AARCH64_ASAN_RUNTIME to a libasan.a whose real_strcat object is not in .text." >&2
    exit 1
fi
objdump=$("$cc" -print-prog-name=objdump)
if [[ $objdump != /* ]] && ! command -v "$objdump" >/dev/null; then
    echo "Cannot find objdump ($objdump) to inspect $runtime" >&2
    exit 1
fi
symbols="$stage/asan-symbols.txt"
if ! "$objdump" -t "$runtime" >"$symbols" 2>"$stage/asan-objdump.err"; then
    echo "Cannot read AArch64 ASan runtime $runtime" >&2
    cat "$stage/asan-objdump.err" >&2
    exit 1
fi
if awk '/real_strcat/ && $3 == "O" && $4 == ".text" { found = 1 } END { exit found ? 0 : 1 }' \
    "$symbols"; then
    echo "AArch64 ASan runtime $runtime is unusable under QEMU: its writable real_strcat object is in .text." >&2
    echo "GCC 14-16 cross libasan.a crashes at startup. The native arm64 libgcc package places real_strcat in .bss." >&2
    echo "Set AARCH64_ASAN_RUNTIME to that archive." >&2
    exit 1
fi

# ASan startup uses atomics before the shadow is mapped. Keep those
# operations inline so startup never calls instrumented Rust helpers.
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$cc"
export RUSTFLAGS="-Zsanitizer=address -Zexternal-clangrt -Clink-arg=-lasan -Ctarget-feature=-outline-atomics"
cargo +nightly build -Zbuild-std=core --locked --target "$target" \
    --target-dir "$stage/build" -p libunwind-cabi
lib="$stage/build/$target/debug/libunwind.a"

for name in backtrace metadata; do
    exe="$stage/bin/test-aarch64-$name"
    flags=()
    if [[ $name == metadata ]]; then flags+=(-DUNW_LOCAL_ONLY); fi
    "$cc" -std=gnu11 -O2 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -fasynchronous-unwind-tables -fno-omit-frame-pointer -fsanitize=address \
        -I"$stage/include" "${flags[@]}" -c "tests/c-abi/test_aarch64_$name.c" -o "$exe.o"
    # Both archives provide a weak backtrace. Link libunwind first so
    # the fixture exercises its alias and checks its address via dladdr.
    "$cc" -no-pie -rdynamic "$exe.o" "$lib" -Wl,--whole-archive "$runtime" \
        -Wl,--no-whole-archive -ldl -lm -pthread -o "$exe"
    echo "==> AArch64 ASan $name"
    "${runner[@]}" "$exe" --dump
done
