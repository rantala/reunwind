#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

usage() {
    echo "Usage: $0 {arm|aarch64|loongarch64|ppc64|riscv|s390x|x86} <host-perf> <rust-lib-dir> {<upstream-lib-dir>|--reference-perf <runner>} <symfs> <perf.data>..." >&2
    exit 2
}

[[ $# -ge 6 ]] || usage
arch=$1
case "$arch" in arm | aarch64 | loongarch64 | ppc64 | riscv | s390x | x86) ;; *) usage ;; esac
perf=$(realpath "$2")
rust_lib=$(realpath "$3")
shift 3

host_libdirs=("$rust_lib")
rust_command=(env "LD_LIBRARY_PATH=$rust_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$perf")
if [[ $1 == --reference-perf ]]; then
    [[ $# -ge 4 ]] || usage
    # The runner starts target-native perf with the matching upstream libraries.
    reference_command=("$(realpath "$2")")
    shift 2
else
    reference=$(realpath "$1")
    host_libdirs+=("$reference")
    reference_command=(env "LD_LIBRARY_PATH=$reference:$rust_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$perf")
    shift
fi
symfs=$(realpath "$1")
shift

root=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export LC_ALL=C PERF_CONFIG=/dev/null

for libdir in "${host_libdirs[@]}"; do
    loaded=$(LD_LIBRARY_PATH="$libdir:$rust_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ldd "$perf" |
        awk -v library="libunwind-$arch.so.11" '$1 == library {print $3}')
    if [[ -z $loaded || $(realpath "$loaded") != "$(realpath "$libdir/libunwind-$arch.so.11")" ]]; then
        printf 'perf did not load the %s library from %s\n' "$arch" "$libdir" >&2
        exit 1
    fi
done

replay() {
    local output=$1 data=$2
    shift 2
    local options=(--unwind-style=libunwind --symfs "$symfs")
    # Compare physical frames as in verify-ppc64-vm.py. The guest may
    # have a vDSO with inline debug info but no addr2line executable.
    if [[ $arch == ppc64 ]]; then
        options+=(--no-inline)
    fi
    "$@" script "${options[@]}" --ns -i "$data" \
        -F tid,time,ip,sym,symoff,dso >"$output.script" 2>"$output.trace" || {
            cat "$output.trace" >&2
            return 1
        }
    # Libraries built with the step trace report each step (docs/building.md).
    grep -v '^unwind-step: ' "$output.trace" >&2 || true
    # Exclude only the randomly selected usage tip that perf appends after the report.
    "$@" report "${options[@]}" --stdio --no-children \
        -g graph,0.0,callee,function -i "$data" |
        sed '/^# (Tip:/d' >"$output.report"
}

status=0
for data; do
    replay "$scratch/reference" "$data" "${reference_command[@]}"
    replay "$scratch/rust" "$data" "${rust_command[@]}"
    # A failed unwind can leave timestamps with zero frames for every sample.
    # perf script indents each callchain IP with a tab after the sample header.
    if ! grep -Eq $'^\t[[:blank:]]*[[:xdigit:]]+[[:blank:]]' "$scratch/"*.script; then
        printf 'Neither unwinder produced callchain frames for %s\n' "$data" >&2
        status=1
        continue
    fi
    for output in script report; do
        if diff -u "$scratch/reference.$output" "$scratch/rust.$output" |
            "$root/scripts/annotate-unwind-steps.sh" "$scratch/rust.trace"; then
            printf '%s perf %s matches upstream\n' "$data" "$output"
        else
            status=1
        fi
    done
done
exit "$status"
