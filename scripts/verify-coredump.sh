#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
stage=$(realpath "${CARGO_TARGET_DIR:-target}/abi-stage")
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
mkdir -p "$stage/bin"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/c-abi/coredump_records.c \
    -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-coredump -lunwind-x86_64 -lunwind \
    -o "$stage/bin/coredump-records"
LD_LIBRARY_PATH="$stage/lib" "$stage/bin/coredump-records"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/c-abi/coredump_damaged.c \
    -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-coredump -lunwind-x86_64 -lunwind \
    -o "$stage/bin/coredump-damaged"
TMPDIR="$out" LD_LIBRARY_PATH="$stage/lib" "$stage/bin/coredump-damaged"
cc -std=c11 -O1 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -pthread \
    tests/c-abi/coredump_frames.c -o "$out/frames"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/c-abi/test_coredump.c \
    -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-coredump -lunwind-x86_64 -lunwind -o "$out/walk"
cc -std=c11 -O2 -I"$stage/include" tests/c-abi/test_coredump.c "$stage/lib/libunwind-coredump.a" \
    "$stage/lib/libunwind-x86_64.a" "$stage/lib/libunwind.a" -o "$out/static-walk"

if [[ -z ${REF_COREDUMP_LIBDIR:-} ]]; then
    echo "SKIP: pinned core walks (REF_COREDUMP_LIBDIR unset)"
else
    for so in libunwind-coredump.so.0 libunwind-x86_64.so.11 libunwind.so.11; do
        test -f "$REF_COREDUMP_LIBDIR/$so" || {
            echo "Missing pinned library $so" >&2; exit 1
        }
    done
fi
for mode in crash signal debuglink sparse debugframe zlib zstd mini; do
    args=()
    [[ $mode == signal ]] && args=(signal)
    if [[ $mode == debuglink ]]; then
        objcopy --only-keep-debug "$out/frames" "$out/frames.debug"
        objcopy --strip-all --add-gnu-debuglink="$out/frames.debug" "$out/frames"
    fi
    if [[ $mode == debugframe || $mode == z* || $mode == mini ]]; then
        # The walk needs the .debug_frame of the separate file, which can be compressed or
        # embedded as MiniDebugInfo (GDB Manual §18.4). So do its procedure names.
        cc -std=c11 -O1 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -pthread \
            -fno-asynchronous-unwind-tables tests/c-abi/coredump_frames.c -o "$out/frames"
        objcopy --only-keep-debug "$out/frames" "$out/frames.debug"
        if [[ $mode == z* ]]; then
            objcopy --compress-debug-sections="$mode" "$out/frames.debug"
            readelf -SW "$out/frames.debug" 2>/dev/null | grep -Eq '\.debug_frame .* C '
        fi
        link=(--add-gnu-debuglink="$out/frames.debug")
        if [[ $mode == mini ]]; then
            xz -c "$out/frames.debug" >"$out/frames.xz"
            link=(--add-section ".gnu_debugdata=$out/frames.xz")
        fi
        objcopy --strip-all "${link[@]}" "$out/frames"
    fi
    filter=0x3f
    extra_core=()
    walk_args=()
    if [[ $mode == sparse ]]; then
        # Both masks omit the shared probe. 0x37 retains private executable
        # mappings so the pin can unwind every frame on this GDB-written core.
        filter=0x37
        args=(sparse "$out/probe")
        walk_args=(--sparse "$out/probe")
        extra_core=(-ex 'set use-coredump-filter off' -ex "generate-core-file $out/core-default")
    elif [[ $mode == debuglink ]]; then
        walk_args=("$out/frames.debug" "$out/hidden.debug")
    fi
    (
        echo "$filter" >/proc/self/coredump_filter
        exec gdb -nx -batch -ex 'set debuginfod enabled off' \
            -ex 'handle SIGUSR1 nostop noprint pass' -ex run \
            -ex "generate-core-file $out/core" "${extra_core[@]}" --args "$out/frames" "${args[@]}"
    ) >"$out/gdb.log" 2>&1 || {
        cat "$out/gdb.log" >&2; exit 1
    }
    LD_LIBRARY_PATH="$stage/lib" "$out/walk" "$out/core" "${walk_args[@]}" >"$out/rust"
    "$out/static-walk" "$out/core" "${walk_args[@]}" >"$out/static"
    diff -u "$out/rust" "$out/static"
    if [[ $mode == sparse ]]; then
        LD_LIBRARY_PATH="$stage/lib" "$out/walk" "$out/core-default" "${walk_args[@]}" >"$out/default"
        diff -u "$out/rust" "$out/default"
        "$out/static-walk" "$out/core-default" "${walk_args[@]}" >"$out/static"
        diff -u "$out/rust" "$out/static"
    fi
    # The pinned reader does not find the .debug_frame of a separate file.
    if [[ -n ${REF_COREDUMP_LIBDIR:-} && $mode =~ ^(crash|signal|debuglink|sparse)$ ]]; then
        ref_args=()
        if [[ $mode == sparse ]]; then
            ref_args=("${walk_args[@]}")
            LD_LIBRARY_PATH="$stage/lib" "$out/walk" "$out/core-default" --initial "$out/probe" >"$out/rust-prefix"
            LD_LIBRARY_PATH="$REF_COREDUMP_LIBDIR" "$out/walk" "$out/core-default" --initial "$out/probe" >"$out/reference-prefix"
            diff -u "$out/reference-prefix" "$out/rust-prefix"
            echo "PASS: sparse GDB (0x33) initial thread states match pinned libunwind"
        fi
        LD_LIBRARY_PATH="$REF_COREDUMP_LIBDIR" "$out/walk" "$out/core" "${ref_args[@]}" >"$out/reference"
        diff -u "$out/reference" "$out/rust"
        echo "PASS: $mode GDB core ($filter) matches pinned libunwind"
    fi
    echo "PASS: shared and static readers agree on $mode GDB core, $(wc -l <"$out/rust") thread and frame records"
done

LD_LIBRARY_PATH="$stage/lib" python3 tests/c-abi/coredump_boundaries.py "$out"
if [[ -n ${REF_COREDUMP_LIBDIR:-} ]]; then
    mkdir "$out/reference-bounds"
    LD_LIBRARY_PATH="$REF_COREDUMP_LIBDIR" python3 tests/c-abi/coredump_boundaries.py \
        "$out/reference-bounds" --reference
fi

# Exercise register values against the same staged DSOs and archives as the
# multithreaded walks above, including the release and ld.bfd phase-0 builds.
registers="$out/registers"
mkdir "$registers"
ln -s "$stage/include" "$registers/include"
ln -s "$stage/lib" "$registers/lib"
scripts/build-coredump-fixtures.sh x86_64 "$registers" "$stage/lib/libunwind-coredump.a" \
    "$stage/lib/libunwind-x86_64.a" "$stage/lib/libunwind.a"
"$registers/run-fixtures"
