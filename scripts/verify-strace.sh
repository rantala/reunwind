#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Check the stacks that a real strace -f -k prints for processes that have different
# code at the same addresses. strace uses one address space for all of them.
#
#   scripts/verify-strace.sh <strace> <lib-dir>
#
# <strace> is an x86-64 build with --with-libunwind that needs libunwind-x86_64.so.11 and
# libunwind-ptrace.so.0, and <lib-dir> has reunwind's libraries (target/abi-stage/lib
# after verify-phase0.sh). See docs/building.md.
set -euo pipefail

if [ $# != 2 ]; then
    echo "Usage: $0 <strace> <lib-dir>" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
strace=$(realpath "$1")
lib=$(realpath "$2")
if ! LD_LIBRARY_PATH=$lib ldd "$strace" | grep -Fq "$lib/libunwind-ptrace.so.0"; then
    echo "ERROR: $strace does not load $lib/libunwind-ptrace.so.0" >&2
    exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rounds=50
flags=(-std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables -fno-optimize-sibling-calls)
for size in 24 120; do
    "${CC:-cc}" "${flags[@]}" -DFRAME=$size -no-pie "$root/tests/c-abi/strace_frames.c" -ldl -o "$tmp/exec-$size"
    "${CC:-cc}" "${flags[@]}" -DFRAME=$size -DPLUGIN -shared -fPIC "$root/tests/c-abi/strace_frames.c" \
        -o "$tmp/plugin-$size"
done
for mode in exec plugin; do
    # -E keeps the library path out of the traced processes.
    LD_LIBRARY_PATH=$lib timeout 60 "$strace" -f -k -e trace=getppid -e signal=none -E LD_LIBRARY_PATH \
        -o "$tmp/$mode.txt" "$tmp/exec-24" "$mode" "$rounds" "$tmp/$mode-24" "$tmp/$mode-120"
    # Every stack must have the three frames, then a caller in the program and _start last.
    awk -v mode="$mode" -v want=$((2 * rounds)) '
        function finish() {
            if (stack == "") return
            total++
            if (stack !~ /^frame_leaf(_long_name)+ frame_middle frame_outer .* _start $/) {
                if (!bad++) print mode ": wrong stack: " stack > "/dev/stderr"
            }
            stack = ""
        }
        / getppid\(/ { finish(); next }
        /^ > / {
            name = $0
            if (!sub(/^[^(]*\(/, "", name)) name = "?"
            sub(/\+0x.*/, "", name)
            stack = stack name " "
            next
        }
        { finish() }
        END {
            finish()
            if (total != want || bad) {
                print mode ": " bad + 0 " of " total " stacks are wrong, expected " want > "/dev/stderr"
                exit 1
            }
            print "PASS: strace -f -k, " mode ": " total " complete stacks"
        }' "$tmp/$mode.txt"
done
