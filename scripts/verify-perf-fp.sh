#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 <perf> <lib-dir> [prebuilt-workload]" >&2
    exit 2
fi
perf=$1
for so in libunwind.so.11 libunwind-x86_64.so.11; do
    if [ ! -r "$2/$so" ]; then
        echo "Missing $2/$so" >&2
        exit 1
    fi
done
export LD_LIBRARY_PATH="$2${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LC_ALL=C PERF_CONFIG=/dev/null DEBUGINFOD_URLS=''
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ "$#" -eq 3 ]; then
    workload=$3
else
    workload=$tmp/perf-fp
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fno-omit-frame-pointer \
        -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
        "$(dirname "$0")/../tests/perf/perf_fp.c" -o "$workload"
fi

for mode in dwarf fp fp,defer; do
    "$perf" record -q -e cpu-clock:u -F 199 --call-graph "$mode" \
        -o "$tmp/$mode.data" -- "$workload"
    if [ "$mode" = fp,defer ]; then
        # Older kernels can cause perf to fall back to ordinary FP sampling.
        # Linux UAPI linux/perf_event.h defines PERF_RECORD_CALLCHAIN_DEFERRED.
        "$perf" script -D -i "$tmp/$mode.data" > "$tmp/raw"
        if ! grep -q PERF_RECORD_CALLCHAIN_DEFERRED "$tmp/raw"; then
            echo "No deferred callchains recorded" >&2
            exit 1
        fi
    fi
    "$perf" script --unwind-style=libunwind --no-inline -F ip,sym \
        -i "$tmp/$mode.data" > "$tmp/$mode.script"
    # perf-record(1) --call-graph: FP and DWARF may report different
    # return PCs. Compare functions in samples that start in the leaf.
    awk -v mode="$mode" '
        function check() {
            if (first == "leaf") {
                samples++
                if (chain == "leaf middle outer main") matches++
            }
            first = chain = ""
            depth = 0
        }
        NF == 0 { check(); next }
        ++depth == 1 { first = chain = $2; next }
        depth <= 4 { chain = chain " " $2 }
        END {
            check()
            printf "%s recovered leaf -> middle -> outer -> main in %d/%d leaf samples\n", mode, matches, samples
            if (!samples || matches != samples) exit 1
        }
    ' "$tmp/$mode.script"
done
