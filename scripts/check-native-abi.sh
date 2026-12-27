#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

# Compare architecture, SONAME, and defined public ELF symbol descriptors.
# Runtime C fixtures check argument passing and public type layouts.
# Environment: ABI_OBJCOPY (default: llvm-objcopy, then objcopy)
baseline="$1"
library="$2"
output="$3"

abi_exports() {
    sed -n -e "s/.*architecture='\([^']*\)'.*soname='\([^']*\)'.*/\1 \2/p" \
        -e "/<elf-symbol /{ /is-defined='yes'/p; }" "$1" |
        # Libabigail may annotate either name of a verified same-address alias.
        sed -E "s/ alias='(backtrace|unw_backtrace)'//" | LC_ALL=C sort
}

# Rust DWARF describes Rust types (for example `u8*` for `const char*`),
# which never match the C baselines' types. Describe the library from its
# ELF symbols alone, as for a release build without debug info.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
input="$library"
# Save the section list so an early grep exit cannot fail the pipeline.
readelf -S -W "$library" >"$tmp/sections"
if grep -q ' \.debug_info ' "$tmp/sections"; then
    input=""
    if [[ -n "${ABI_OBJCOPY:-}" ]]; then
        # An explicit choice is the only candidate.
        candidates=("$ABI_OBJCOPY")
    else
        candidates=(llvm-objcopy objcopy)
    fi
    for candidate in "${candidates[@]}"; do
        read -r -a stripper <<<"$candidate"
        if ! command -v "${stripper[0]}" >/dev/null; then
            echo "${stripper[0]}: not found" >>"$tmp/strip.log"
            continue
        fi
        if "${stripper[@]}" --strip-debug "$library" "$tmp/$(basename "$library")" \
            2>>"$tmp/strip.log"; then
            input="$tmp/$(basename "$library")"
            break
        fi
    done
    if [[ -z $input ]]; then
        cat "$tmp/strip.log" >&2
        if [[ -n "${ABI_OBJCOPY:-}" ]]; then
            echo "ABI_OBJCOPY=$ABI_OBJCOPY cannot strip debug info from $library" >&2
        else
            echo "Cannot strip debug info from $library; install llvm-objcopy or set ABI_OBJCOPY" >&2
        fi
        exit 1
    fi
fi
abidw "$input" --no-show-locs --no-comp-dir-path --no-corpus-path \
    --drop-undefined-syms --drop-private-types --out-file "$output"
# Older libabigail spells EM_RISCV numerically (ELF gABI, e_machine = 243).
sed -i "1s/architecture='elf-unknown-arch-value-243'/architecture='elf-riscv'/" "$output"
diff -u <(abi_exports "$baseline") <(abi_exports "$output")
# The major version of the ABIXML format.
abi_format() { sed -n "1s/.*<abi-corpus version='\([0-9]*\)\..*/\1/p" "$1"; }
if command -v abidiff >/dev/null; then
    # libabigail 3 writes format 3. It reads libunwind's baselines in format 2, but compares
    # them only with an ELF file.
    if [[ $(abi_format "$baseline") == "$(abi_format "$output")" ]]; then
        abidiff "$baseline" "$output"
    else
        abidiff "$baseline" "$input"
    fi
else
    echo "SKIP: abidiff unavailable; compared SONAME and defined exports"
fi
echo "OK: $(basename "$library") SONAME and defined exports match upstream"
