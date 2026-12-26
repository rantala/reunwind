#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

cd "$(dirname "$0")/.."
stage="${CARGO_TARGET_DIR:-target}/loongarch64-checks"
cc="${LOONGARCH64_CC:-loongarch64-linux-gnu-gcc}"
qemu="${LOONGARCH64_QEMU:-qemu-loongarch64}"
sysroot="${LOONGARCH64_SYSROOT:-/usr/loongarch64-linux-gnu}"

scripts/stage-headers.sh "$stage/include"
for mode in generic local remote; do
    flags=()
    case "$mode" in
        local) flags=(-DUNW_LOCAL_ONLY) ;;
        remote) flags=(-DUNW_REMOTE_ONLY) ;;
    esac
    "$cc" -std=gnu11 -Wall -Wextra -Werror -fsyntax-only -I"$stage/include" \
        "${flags[@]}" tests/c-abi/test_loongarch64_layout.c
done

# Replay the restorer and integer state from a signal delivered in the guest.
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror tests/c-abi/capture_loongarch64_signal.c \
    -o "$stage/capture-signal"
capture=$(mktemp)
trap 'rm -f "$capture"' EXIT
"$qemu" -L "$sysroot" "$stage/capture-signal" > "$capture"
export LOONGARCH64_SIGNAL_CAPTURE="$capture"

# Explicit GCC-driver flavor lets rustc use its bundled LLD. Older GNU ld
# rejects the LoongArch target's --no-rosegment option.
export CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="${CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS:--Clinker-flavor=gcc}"
export CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_LINKER:-$cc}"
export CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_RUNNER="$qemu -L $sysroot"
cargo test --locked --target loongarch64-unknown-linux-gnu -p reunwind-arch-loongarch64 -- --include-ignored
