#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Use tools/elf-unwind-audit to check the unwind tables of every ELF file in
# a directory tree. Compare CFI rows with readelf and llvm-dwarfdump when
# available.
#
# Usage:
#   scripts/elf-unwind-audit.sh [options] [DIR...] [-- elf-unwind-audit options]
# Options:
#   --image IMAGE      extract the ELF-bearing directories of a docker image
#                      first and scan them (the extracted tree is deleted
#                      afterwards unless --keep is given)
#   --platform P       docker platform for --image, e.g. linux/arm64
#   --root DIR         root of the scanned tree (default: the extracted image,
#                      or / when scanning host directories)
#   --label NAME       label for the summary
#   --out DIR          output directory (default: ./elf-unwind-audit-out)
#   --jobs N           worker processes (default: 2)
#   --keep             keep the extracted image tree
#
# Writes records.tsv (all findings) and summary.txt into the output directory.
# Heavy steps run under nice and the idle I/O class.

set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image=""
platform=""
root=""
label=""
out="elf-unwind-audit-out"
jobs=2
keep=0
dirs=()
extra=()

while (($#)); do
    case "$1" in
        --image)
            image=$2
            shift 2
            ;;
        --platform)
            platform=$2
            shift 2
            ;;
        --root)
            root=$2
            shift 2
            ;;
        --label)
            label=$2
            shift 2
            ;;
        --out)
            out=$2
            shift 2
            ;;
        --jobs)
            jobs=$2
            shift 2
            ;;
        --keep)
            keep=1
            shift
            ;;
        --)
            shift
            extra=("$@")
            break
            ;;
        -h | --help)
            sed -n '4,24p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *)
            dirs+=("$1")
            shift
            ;;
    esac
done

slow=(nice -n 19)
if command -v ionice >/dev/null; then
    slow+=(ionice -c 3)
fi

# Overflow checks and debug assertions turn arithmetic bugs on corrupt input into
# panics, which the scan records per file.
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
    CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
    "${slow[@]}" cargo build --release --quiet -p elf-unwind-audit \
    --manifest-path "$repo/Cargo.toml"
target_dir=$(cargo metadata --format-version 1 --no-deps \
    --manifest-path "$repo/Cargo.toml" |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
tool="$target_dir/release/elf-unwind-audit"

mkdir -p "$out"
tree=""
ctr=""
cleanup() {
    if [[ -n $ctr ]]; then
        docker rm -f "$ctr" >/dev/null 2>&1 || true
    fi
    if [[ -n $tree && $keep -eq 0 ]]; then
        # Images such as Fedora Rawhide ship read-only directories.
        chmod -R u+w "$tree"
        rm -rf "$tree"
    fi
}
trap cleanup EXIT

if [[ -n $image ]]; then
    tree=$(mktemp -d "${TMPDIR:-/tmp}/elf-unwind-audit-rootfs.XXXXXX")
    create=(docker create)
    if [[ -n $platform ]]; then
        create+=(--platform "$platform")
    fi
    ctr=$("${create[@]}" "$image" /bin/true)
    # Only directories that hold ELF files; tar exits 2 for members it could not find.
    ps=(0 0)
    "${slow[@]}" docker export "$ctr" |
        "${slow[@]}" tar -x -C "$tree" --no-same-owner --wildcards \
            --exclude='usr/share/*' --exclude='*.py' --exclude='*.pyc' \
            'usr/bin/*' 'usr/sbin/*' 'usr/lib*' 'usr/libexec/*' 'usr/local/*' \
            'bin*' 'sbin*' 'lib*' 'opt/*' 2>/dev/null || ps=("${PIPESTATUS[@]}")
    if ((ps[0] != 0)); then
        exit "${ps[0]}"
    fi
    if ((ps[1] != 0 && ps[1] != 2)); then
        exit "${ps[1]}"
    fi
    dirs+=("$tree")
    root=${root:-$tree}
    label=${label:-$image${platform:+ ($platform)}}
fi

if ((${#dirs[@]} == 0)); then
    echo "elf-unwind-audit.sh: nothing to scan" >&2
    exit 2
fi

args=(scan --jobs "$jobs" --out "$out" --root "${root:-/}")
if [[ -n $label ]]; then
    args+=(--label "$label")
fi
"${slow[@]}" "$tool" "${args[@]}" "${extra[@]}" "${dirs[@]}"
echo "elf-unwind-audit.sh: summary in $out/summary.txt"
