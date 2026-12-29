#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Check unw_flush_cache() when one of the local and generic libraries comes
# from libunwind and the other from this project. The per-target verifiers
# run this with their staged libraries.
#
# usage: verify-mixed-flush.sh <arch> <stage> <reference libdir> [runner...]
#   <arch>    suffix of the generic library, such as x86_64 or riscv
#   <stage>   directory with include/ and lib/ of this project
#   <reference libdir>  libunwind's libraries. Without them, or with "", check
#             only that this project's flush reaches a stand-in for libunwind
#   runner    command that runs a target program, such as qemu-arm -L <sysroot>
# CC selects the target compiler, and LIBDIR a library directory other than
# <stage>/lib.
set -euo pipefail

cd "$(dirname "$0")/.."
arch="$1" stage="$2" ref="$3"
shift 3
libdir="${LIBDIR:-"$stage/lib"}"
local=libunwind.so.11 generic="libunwind-$arch.so.11"
work="$stage/mixed-flush"

# The forwarding itself needs only a stand-in for libunwind's generic library.
forward="$work/forward"
mkdir -p "$forward"
ln -sfn "$(realpath "$libdir/$local")" "$forward/$local"
forward_flags=(-std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/c-abi/test_flush_forward.c)
"${CC:-cc}" -DPEER -shared -fPIC -Wl,-soname,"$generic" "${forward_flags[@]}" -o "$forward/$generic"
"${CC:-cc}" -fPIC -pie "${forward_flags[@]}" -Wl,--no-as-needed "$forward/$local" "$forward/$generic" \
    -pthread -o "$forward/test"
echo "== $arch: flushes forwarded to a peer library"
if [[ $# -gt 0 ]]; then
    "$@" -E "LD_LIBRARY_PATH=$forward" "$forward/test"
else
    LD_LIBRARY_PATH="$forward" "$forward/test"
fi

if [[ ! -f "$ref/$local" || ! -f "$ref/$generic" ]]; then
    echo "SKIP: mixed $arch cache flushes (need both libraries in $ref)"
    exit 0
fi
mkdir -p "$work/rust-generic" "$work/rust-local"
ln -sfn "$(realpath "$ref/$local")" "$work/rust-generic/$local"
ln -sfn "$(realpath "$libdir/$generic")" "$work/rust-generic/$generic"
ln -sfn "$(realpath "$libdir/$local")" "$work/rust-local/$local"
ln -sfn "$(realpath "$ref/$generic")" "$work/rust-local/$generic"

# A position-independent program refers to the libraries' own symbols, without
# copy relocations or canonical PLT addresses.
cflags=(-std=gnu11 -O2 -g -fPIC -pie -Wall -Wextra -Werror -fno-optimize-sibling-calls
    -fasynchronous-unwind-tables -I"$stage/include" tests/c-abi/test_mixed_flush.c
    -L"$libdir" -Wl,-rpath-link,"$libdir" -Wl,--no-as-needed)
local_first=("$libdir/$local" "$libdir/$generic" -ldl)
generic_first=("$libdir/$generic" "$libdir/$local" -ldl)
"${CC:-cc}" "${cflags[@]}" "${local_first[@]}" -o "$work/local-first"
"${CC:-cc}" "${cflags[@]}" "${generic_first[@]}" -o "$work/generic-first"
"${CC:-cc}" -DUNW_LOCAL_ONLY "${cflags[@]}" "${generic_first[@]}" -o "$work/local-only"

# Emulators set the guest's environment with -E and must not load its libraries.
runner=("$@")
check() {
    local name="$1" libs="$2" program="$3" setting env=("${guest_env[@]}" "LD_LIBRARY_PATH=$2")
    shift 3
    local command=(env "${env[@]}")
    if [[ ${#runner[@]} -gt 0 ]]; then
        command=("${runner[@]}")
        for setting in "${env[@]}"; do command+=(-E "$setting"); done
    fi
    echo "== $arch: $name"
    "${command[@]}" "$work/$program" "$@"
}

# Rows of local cursors on libunwind's local library that the fixture cannot
# observe or the flush cannot reach. On the 64-bit targets other than x86-64 that
# library steps the cursors through its own cache, and exports no flush for it.
# On Arm the Rust generic library steps them, but needs EXIDX, which it never caches.
guest_env=()
kept=()
case "$arch" in aarch64 | arm | loongarch64 | riscv | s390x) kept=(--local-kept) ;; esac
check "libunwind local library first, Rust generic library" \
    "$work/rust-generic" local-first "$local" "$generic" "${kept[@]}"
check "Rust generic library first, libunwind local library" \
    "$work/rust-generic" generic-first "$generic" "$generic" "${kept[@]}"
# Only rows from DWARF are cached.
if [[ "$arch" == arm ]]; then guest_env=(UNW_ARM_UNWIND_METHOD=1); fi
check "Rust local library first, libunwind generic library" \
    "$work/rust-local" local-first "$local" "$generic"
check "libunwind generic library first, Rust local library" \
    "$work/rust-local" local-only "$generic" "$local"
for libs in "$libdir" "$ref"; do
    check "matched pair, local library first" "$libs" local-first "$local" "$generic"
    check "matched pair, generic library first" "$libs" generic-first "$generic" "$generic"
    check "matched pair, UNW_LOCAL_ONLY" "$libs" local-only "$generic" "$local"
done
echo "PASS: $arch cache flushes across mixed libraries"
