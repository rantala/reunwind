#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Check the shared x86-64 libraries on musl: local walks, resume and ptrace. Set MUSL_RUNNER
# to run the tests somewhere else, such as an Alpine container. It takes the directory with
# the libraries and the program.
set -euo pipefail

cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-target}/musl-shared
# Rust links musl statically by default.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Ctarget-feature=-crt-static -Clink-self-contained=no"

CC=musl-gcc PTRACE_TARGET=$target PTRACE_RUNNER=${MUSL_RUNNER:-} scripts/verify-ptrace-native.sh
out=$(realpath "$CARGO_TARGET_DIR")/ptrace-native/x86_64
compile=(musl-gcc -std=c11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -I"$out/include"
    tests/c-abi/test_musl_shared.c)
# musl-gcc leaves out .eh_frame_hdr, but Alpine's GCC does not.
for header in --no-eh-frame-hdr --eh-frame-hdr; do
    "${compile[@]}" -DLIBRARY -shared -fPIC "-Wl,$header" -o "$out/lib/libmusl-work.so"
    "${compile[@]}" "-Wl,$header" -L"$out/lib" -lmusl-work -lunwind -o "$out/test-musl-shared"
    if [[ -n ${MUSL_RUNNER:-} ]]; then
        "$MUSL_RUNNER" "$out/lib" "$out/test-musl-shared"
    else
        LD_LIBRARY_PATH="$out/lib" "$out/test-musl-shared"
    fi
done
