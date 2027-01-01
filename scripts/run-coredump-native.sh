#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
# Runs inside the staged target directory on a native kernel or in a guest.
# dash and BusyBox ash support changing only the soft core limit on Linux.
# shellcheck disable=SC3045
set -eu
stage=$(cd "$(dirname "$0")" && pwd)
arch=$(cat "$stage/arch")
backend=${COREDUMP_CAPTURE_MODE:-gdb}
if [ "$backend" = kernel ]; then
    if [ "$(cat /proc/sys/kernel/core_pattern)" != core ] ||
        [ "$(cat /proc/sys/kernel/core_uses_pid)" != 0 ]; then
        echo "Kernel capture requires core_pattern=core and core_uses_pid=0" >&2
        exit 1
    fi
elif [ "$backend" != gdb ]; then
    echo "Unknown capture mode $backend" >&2
    exit 1
fi
ref=${REF_COREDUMP_LIBDIR:-}
if [ -n "$ref" ]; then
    ref=$(cd "$ref" && pwd)
    for so in libunwind-coredump.so.0 "libunwind-$arch.so.11" libunwind.so.11; do
        test -f "$ref/$so" || {
            echo "Missing pinned library $ref/$so" >&2; exit 1
        }
    done
else
    echo "SKIP: pinned $arch coredump comparison (REF_COREDUMP_LIBDIR unset)"
fi
work=$(cd "${TMPDIR:-/tmp}" && mktemp -d "$PWD/coredump-$arch.XXXXXX")
cleanup() {
    rc=$?
    if [ "$rc" = 0 ]; then
        rm -rf "$work"
    else
        echo "Failed $arch ${mode:-memory} fixture; artifacts kept in $work" >&2
        if [ -f "$work/gdb.log" ]; then cat "$work/gdb.log" >&2; fi
    fi
}
trap cleanup EXIT
cd "$work"
ulimit -S -c 0
LD_LIBRARY_PATH="$stage/lib" "$stage/check-memory"
if [ -n "$ref" ]; then LD_LIBRARY_PATH="$ref" "$stage/check-memory" --reference; fi
modes="plain signal sparse"
[ "$arch" = arm ] || modes="$modes hdr"
paca=0
if [ "$arch" = aarch64 ]; then
    # Linux elf_hwcaps: paca means the CPU supports address authentication.
    if grep -qw paca /proc/cpuinfo; then
        paca=1
        modes="$modes signed"
    else
        echo "SKIP: signed AArch64 frames (the CPU has no pointer authentication)"
    fi
fi
[ "$arch" != x86 ] || modes="$modes vdso"
for mode in $modes; do
    filter=0x3f
    [ "$mode" != sparse ] || filter=0x33
    prog="$stage/capture"
    [ "$mode" != signed ] || prog="$stage/capture-signed"
    [ "$mode" != hdr ] || prog="$stage/capture-hdr"
    rm -f core core-default oracle
    if [ "$backend" = kernel ]; then
        # The capture terminates with SIGTRAP. Only its subshell enables dumps.
        (
            ulimit -S -c unlimited
            echo "$filter" >/proc/self/coredump_filter
            exec "$prog" "$mode" oracle
        ) || :
    else
        set --
        if [ "$mode" = sparse ]; then
            # Emit both sparse files without resuming the target. GDB uses the
            # default 0x33 mask when use-coredump-filter is off.
            filter=0x37
            set -- -ex 'set use-coredump-filter off' -ex 'generate-core-file core-default'
        fi
        (
            echo "$filter" >/proc/self/coredump_filter
            exec gdb -nx -batch -ex 'set debuginfod enabled off' -ex 'handle SIGUSR1 nostop noprint pass' \
                -ex run -ex 'generate-core-file core' "$@" --args "$prog" "$mode" oracle
        ) >gdb.log 2>&1
    fi
    if [ ! -s core ] || [ ! -s oracle ]; then
        echo "Missing core or register oracle for $arch $mode ($backend)" >&2
        exit 1
    fi
    LD_LIBRARY_PATH="$stage/lib" "$stage/walk" core oracle >rust
    "$stage/static-walk" core oracle >static
    diff -u rust static
    LD_LIBRARY_PATH="$stage/lib" "$stage/walk" core oracle --full >full
    if [ "$mode" = sparse ] && [ "$backend" = gdb ]; then
        LD_LIBRARY_PATH="$stage/lib" "$stage/walk" core-default oracle --full >default-full
        diff -u full default-full
        "$stage/static-walk" core-default oracle >default-static
        diff -u rust default-static
        if [ -n "$ref" ]; then
            LD_LIBRARY_PATH="$stage/lib" "$stage/walk" core-default oracle --initial >rust-prefix
            LD_LIBRARY_PATH="$ref" "$stage/walk" core-default oracle --initial >reference-prefix
            diff -u reference-prefix rust-prefix
            echo "PASS: $arch sparse GDB (0x33) initial register state matches pinned libunwind"
        fi
    fi
    # The pinned library searches only the index, which this file does not have.
    if [ -n "$ref" ] && [ "$mode" != hdr ]; then
        set --
        # coredump-aarch64-pac-mask: libc can also sign return addresses
        # on the path through raise() in the signal fixture.
        if [ "$paca" = 1 ] && { [ "$mode" = signed ] || [ "$mode" = signal ]; }; then
            set -- --reference-signed
        fi
        if [ "$mode" = vdso ]; then
            # The pinned i386 walker can repeat a frame after the vDSO signal return.
            set -- --through-interrupt
            LD_LIBRARY_PATH="$stage/lib" "$stage/walk" core oracle "$@" >rust-prefix
        fi
        LD_LIBRARY_PATH="$ref" "$stage/walk" core oracle "$@" >reference
        if [ "$mode" = vdso ]; then diff -u reference rust-prefix; else diff -u reference rust; fi
        echo "PASS: $arch $mode $backend ($filter) workload frames match pinned libunwind"
    fi
    echo "PASS: $arch $mode ($(wc -l <rust) workload frames, $(tail -1 full))"
done
