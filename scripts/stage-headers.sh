#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -eu

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s <output-include-directory>\n' "$0" >&2
    exit 2
fi

root="$(CDPATH='' cd "$(dirname "$0")/.." && pwd)"
upstream="${UPSTREAM_LIBUNWIND:-$root/vendor/libunwind}"
api="$upstream/include/api"
out="$1"

if [ ! -f "$upstream/meson.build" ] || [ ! -f "$api/libunwind-common.h.in" ]; then
    if [ -n "${UPSTREAM_LIBUNWIND:-}" ]; then
        printf 'libunwind sources not found in UPSTREAM_LIBUNWIND=%s.\n' "$upstream" >&2
    else
        printf '%s\n' 'The libunwind submodule is required. Run git submodule update --init vendor/libunwind.' >&2
    fi
    exit 1
fi

# Read the project version from upstream's meson.build, then split it as
# include/api/meson.build does when configuring libunwind-common.h.
if ! version="$(awk -F"'" '
    /^[[:space:]]*version:/ {
        if ($2 !~ /^[0-9]+\.[0-9]+([.-][[:alnum:]]+)*$/)
            exit 1
        print $2
        exit
    }
' "$upstream/meson.build")" || [ -z "$version" ]; then
    printf '%s\n' 'Could not read the upstream libunwind project version.' >&2
    exit 1
fi
major="${version%%.*}"
rest="${version#*.}"
minor="${rest%%[.-]*}"
extra="$(printf '%s' "${rest#"$minor"}" | tr -d '.-')"

mkdir -p "$out"
out_real="$(CDPATH='' cd "$out" && pwd -P)"
root_real="$(CDPATH='' cd "$root" && pwd -P)"
upstream_real="$(CDPATH='' cd "$upstream" && pwd -P)"
# Staging into the sources would overwrite the dispatcher header or the upstream tree.
case "$out_real/" in
    "$root_real/include/" | "$root_real/crates/libunwind-cabi/include/" | "$root_real/vendor/libunwind/"* | "$upstream_real/"*)
        printf 'Refusing to stage headers into the source tree: %s\n' "$out_real" >&2
        exit 1
        ;;
esac

# The manifest lists the headers staged last time, so headers dropped from the list
# below (or renamed upstream) do not linger in a reused output directory.
manifest="$out/.reunwind-headers"
if [ -f "$manifest" ]; then
    while IFS= read -r name; do
        case "$name" in
            *.h) rm -f "$out/$name" ;;
        esac
    done <"$manifest"
fi

headers="libunwind.h libunwind-common.h libunwind-aarch64.h libunwind-arm.h libunwind-loongarch64.h libunwind-ppc64.h libunwind-riscv.h libunwind-s390x.h
libunwind-x86.h libunwind-x86_64.h libunwind-dynamic.h libunwind-ptrace.h libunwind-coredump.h"
cp "$root/include/libunwind.h" "$api/libunwind-aarch64.h" "$api/libunwind-arm.h" \
    "$api/libunwind-loongarch64.h" "$api/libunwind-s390x.h" "$api/libunwind-x86.h" "$api/libunwind-x86_64.h" "$api/libunwind-dynamic.h" \
    "$api/libunwind-ptrace.h" "$api/libunwind-coredump.h" "$out/"
patch --silent "$out/libunwind-aarch64.h" <"$root/include/aarch64-fpsimd.patch"
# The pinned header uses fixed 64-bit types. Permit direct inclusion by
# x86-64 perf without exposing the PowerPC-only getcontext assembly there.
# Guard just the getcontext block. The following proc-info type is shared.
sed -e 's/^#ifndef __powerpc64__$/#if !defined(__powerpc64__) \&\& !defined(__x86_64__)/' \
    -e '/^#if defined(__linux__) \&\& defined(__GLIBC__)$/,/^#endif$/ {
        /^#if /i\
#if defined(__powerpc64__)
        /^#endif$/a\
#endif /* __powerpc64__ */
    }' \
    -e 's/^#if defined(__linux__) \&\& !defined(__GLIBC__)$/#if defined(__powerpc64__) \&\& defined(__linux__) \&\& !defined(__GLIBC__)/' \
    "$api/libunwind-ppc64.h" >"$out/libunwind-ppc64.h"
# Restrict the upstream RISC-V header to RV64. On foreign hosts, use the
# LP64D ABI so consumers such as perf can include the header directly.
sed -e '/^#if __riscv_xlen == 32$/,/^#elif __riscv_xlen == 64$/c\
#if defined __riscv_xlen \&\& __riscv_xlen != 64\
# error "Only 64-bit RISC-V is supported"\
#else' \
    -e 's/^#if __riscv_flen == 64$/#if (!defined __riscv \&\& !defined __riscv__ \&\& !defined __riscv_flen) || (defined __riscv_flen \&\& __riscv_flen == 64)/' \
    "$api/libunwind-riscv.h" >"$out/libunwind-riscv.h"
sed -e "s/@PKG_MAJOR@/$major/g" -e "s/@PKG_MINOR@/$minor/g" \
    -e "s/@PKG_EXTRA@/$extra/g" "$api/libunwind-common.h.in" >"$out/libunwind-common.h"
# A placeholder added upstream would otherwise surface as a stray '@' in C compiles.
if grep -n '@[A-Za-z_][A-Za-z0-9_]*@' "$out/libunwind-common.h" >&2; then
    printf '%s\n' 'libunwind-common.h.in has placeholders that stage-headers.sh does not fill in.' >&2
    rm -f "$out/libunwind-common.h"
    exit 1
fi
printf '%s\n' $headers >"$manifest"
