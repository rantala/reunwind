#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
# Lint the packages that build for FreeBSD. Nothing is linked or run.
set -euo pipefail
cd "$(dirname "$0")/.."

target=${FREEBSD_TARGET:-x86_64-unknown-freebsd}
cargo clippy --locked --target "$target" --all-targets \
    -p reunwind-os-freebsd -- -D warnings
# The tests of these packages use reunwind-os-linux.
cargo clippy --locked --target "$target" \
    -p reunwind-core -p reunwind-dwarf -p reunwind-elf -p reunwind-panic \
    -p reunwind-arch-aarch64 -p reunwind-arch-arm -p reunwind-arch-loongarch64 \
    -p reunwind-arch-riscv -p reunwind-arch-s390x -p reunwind-arch-x86 \
    -- -D warnings
