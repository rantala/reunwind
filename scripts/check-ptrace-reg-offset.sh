#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Compare exported _UPT_reg_offset rodata between reunwind and libunwind.
set -euo pipefail

if (($# != 2)); then
    echo "usage: $0 rust-libunwind-ptrace.so ref-libunwind-ptrace.so" >&2
    exit 1
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
rust=$1
ref=$2
for so in "$rust" "$ref"; do
    if [[ ! -f $so ]]; then
        echo "Missing $so" >&2
        exit 1
    fi
done
dump() {
    "$root/scripts/dump-elf-symbol.py" "$1" _UPT_reg_offset
}
if cmp -s <(dump "$rust") <(dump "$ref"); then
    echo "OK: _UPT_reg_offset matches between $(basename "$rust") and $(basename "$ref")"
else
    echo "_UPT_reg_offset mismatch: $rust vs $ref" >&2
    rust_words=$(($(dump "$rust" | wc -c) / 4))
    ref_words=$(($(dump "$ref" | wc -c) / 4))
    echo "  rust bytes=$(dump "$rust" | wc -c) ($rust_words i32)" >&2
    echo "  ref  bytes=$(dump "$ref" | wc -c) ($ref_words i32)" >&2
    exit 1
fi
