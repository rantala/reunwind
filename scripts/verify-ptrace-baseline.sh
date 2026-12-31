#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
# Build the native Linux reference and measure its stopped-child C ABI fixture.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
out=${CARGO_TARGET_DIR:-target}/ptrace-baseline
arch=$(uname -m)
libarch=$arch
case "$arch" in
    x86_64) ;;
    i?86)
        arch=x86
        libarch=x86
        out="$out/$arch"
        ;;
    aarch64 | s390x | loongarch64) out="$out/$arch" ;;
    armv7l | armv8l)
        arch=arm
        libarch=arm
        out="$out/$arch"
        ;;
    riscv64)
        out="$out/$arch"
        libarch=riscv
        ;;
    *)
        echo "Unsupported ptrace baseline architecture: $arch" >&2; exit 1
        ;;
esac
case "$#:${1:-}" in
    0:) ;;
    1:--assisted) [[ $arch == loongarch64 ]] || {
        echo "--assisted requires LoongArch64" >&2; exit 1
    } ;;
    1:--batch | 1:--procmaps) [[ $arch == x86_64 ]] || {
        echo "$1 requires x86-64" >&2; exit 1
    } ;;
    1:--regsets) [[ $arch == aarch64 ]] || {
        echo "--regsets requires AArch64" >&2; exit 1
    } ;;
    *)
        echo "Usage: $0 [--batch|--regsets|--procmaps|--assisted]" >&2; exit 1
        ;;
esac
if [[ ! -f vendor/libunwind/meson.build ]]; then
    echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
    exit 1
fi
mkdir -p "$out"
out=$(realpath "$out")
ref="$out/reference"
if [[ ! -f "$ref/build.ninja" ]]; then
    meson setup "$ref" vendor/libunwind -Ddocumentation=disabled -Ddebug_frame=enabled -Dptrace=enabled
fi
ninja -C "$ref" src/libunwind.so.11.0.0 "src/libunwind-$libarch.so.11.0.0" src/libunwind-ptrace.so.0.0.0

build_fixture() {
    local fixture=$1
    shift
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables "$@" \
        -I"$ref/include/api" -Ivendor/libunwind/include/api tests/c-abi/test_ptrace.c \
        "tests/c-abi/${arch}_ptrace_frames.S" -L"$ref/src" -Wl,-rpath-link,"$ref/src" \
        -lunwind-ptrace "-lunwind-$libarch" -lunwind -o "$fixture"
}

run_fixture() {
    local suffix=$1
    shift
    local fixture="$out/test-$arch-ptrace$suffix" trace="$out/parent$suffix.strace"
    build_fixture "$fixture" "$@"

    # Trace the parent only. The fixture itself is the child's ptracer.
    LC_ALL=C timeout "${PTRACE_TIMEOUT:-120}" strace -E LD_LIBRARY_PATH="$ref/src" -o "$trace" \
        -e trace=ptrace,process_vm_readv,wait4,openat,ioctl "$fixture"
    awk '
        /^ptrace\(PTRACE_GETREGSET,/ {
            split($0, args, /, /)
            key = "PTRACE_GETREGSET " args[3]
            if (match($0, / = -1 [[:alnum:]_]+/)) key = key substr($0, RSTART, RLENGTH)
            print key
            next
        }
        /^ptrace\(/ { split($0, args, /[(,]/); print args[2] }
        /^process_vm_readv\(/ { print "process_vm_readv" }
        /^wait4\(/ { print "wait4" }
        /^openat\(.*"\/proc\/[0-9]+\/maps"/ { print "openat(/proc/<pid>/maps)" }
    ' "$trace" | LC_ALL=C sort | uniq -c
    echo "Parent syscall trace: $trace"
}

if [[ ${1:-} == --procmaps ]]; then
    fixture="$out/test-procmaps"
    build_fixture "$fixture" -DPTRACE_PROCMAP_EXPERIMENT tests/c-abi/ptrace_procmap.c \
        -ldw -lelf -Wl,--build-id
    trace="$out/procmaps.strace"
    LC_ALL=C timeout "${PTRACE_TIMEOUT:-120}" strace -E PROCMAP_TRACE=1 -E LD_LIBRARY_PATH="$ref/src" -o "$trace" \
        "$fixture"
    awk '/^write\(2, "BEGIN / { mode=$3; next } /^write\(2, "END / { mode=""; next }
         mode { split($0, args, "("); print mode, args[1] }' "$trace" | sort | uniq -c
    timeout "${PTRACE_TIMEOUT:-120}" env -u PROCMAP_TRACE LD_LIBRARY_PATH="$ref/src" "$fixture"
    exit
fi

if [[ ${1:-} == --regsets ]]; then
    for mode in plain signed; do
        fixture="$out/test-regsets-$mode"
        flags=(-DPTRACE_REGSET_EXPERIMENT tests/c-abi/aarch64_ptrace_cache.c)
        if [[ $mode == signed ]]; then flags+=(-DPTRACE_SIGNED_RA); fi
        build_fixture "$fixture" "${flags[@]}"
        trace="$out/regsets-$mode.strace"
        LC_ALL=C timeout "${PTRACE_TIMEOUT:-120}" strace -E PTRACE_REGSET_TRACE=1 -E LD_LIBRARY_PATH="$ref/src" -o "$trace" \
            -e trace=ptrace,write "$fixture"
        awk '/^write\(2, "BEGIN / { mode=$3 } /^write\(2, "END / { mode="" }
             mode && /PTRACE_GETREGSET/ { split($0, args, /, /); print mode, args[3], $NF }' \
            "$trace" | sort | uniq -c
        timeout "${PTRACE_TIMEOUT:-120}" env -u PTRACE_REGSET_TRACE LD_LIBRARY_PATH="$ref/src" "$fixture"
    done
    exit
fi

if [[ ${1:-} == --batch ]]; then
    fixture="$out/test-x86_64-ptrace-batch"
    trace="$out/parent-batch.strace"
    build_fixture "$fixture" -DPTRACE_BATCH_EXPERIMENT tests/c-abi/ptrace_batch.c
    LC_ALL=C timeout "${PTRACE_TIMEOUT:-120}" strace -E PTRACE_BATCH_TIMING -E PTRACE_BATCH_NO_READV -E LD_LIBRARY_PATH="$ref/src" -o "$trace" \
        -e trace=ptrace,process_vm_readv,wait4,openat,ioctl,write "$fixture"
    awk '
        /^write\(2, "BEGIN / { mode = $3; next }
        /^write\(2, "END walks/ { mode = ""; next }
        mode && /^process_vm_readv\(/ {
            calls[mode]++
            if ($NF ~ /^[0-9]+$/) bytes[mode] += $NF
            sub(/^.*\], 1, \[\{iov_base=/, "")
            split($0, parts, ",")
            key = mode SUBSEP parts[1]
            if (!seen[key]++) distinct[mode]++
        }
        END {
            for (i = 1; i <= 2; i++) {
                m = (i == 1 ? "pinned" : "batched")
                if (!calls[m]) exit 1
                printf "%s: %d reads, %d distinct starts, %d bytes returned\n",
                       m, calls[m], distinct[m], bytes[m]
            }
        }
    ' "$trace"
    echo "Parent syscall trace: $trace"
    timeout "${PTRACE_TIMEOUT:-120}" env -u PTRACE_BATCH_NO_READV PTRACE_BATCH_TIMING=1 LD_LIBRARY_PATH="$ref/src" "$fixture"
    # Emulate Linux without process_vm_readv and exercise the ptrace fallback.
    LC_ALL=C timeout "${PTRACE_TIMEOUT:-120}" strace -E PTRACE_BATCH_TIMING -E PTRACE_BATCH_NO_READV=1 \
        -E LD_LIBRARY_PATH="$ref/src" -o "$out/parent-batch-no-readv.strace" \
        -e trace=process_vm_readv,ptrace -e inject=process_vm_readv:error=ENOSYS "$fixture"
    exit
fi

if [[ ${1:-} == --assisted ]]; then
    run_fixture "-assisted" -DPTRACE_LOONGARCH_ASSISTED
    exit
fi
run_fixture ""
if [[ $arch == aarch64 ]]; then
    run_fixture "-pac" -DPTRACE_SIGNED_RA
fi
