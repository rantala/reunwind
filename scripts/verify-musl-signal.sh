#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -eu
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
cargo build --release --locked --target "$target" -p libunwind-cabi
out="$(realpath "${CARGO_TARGET_DIR:-target}")/$target/release"
scripts/stage-headers.sh "$out/include"
musl-gcc -static -O2 -Wall -Wextra -Werror -I"$out/include" tests/c-abi/test_musl_signal.c \
    "$out/libunwind.a" -o "$out/test-musl-signal"
timeout 10 "$out/test-musl-signal"
