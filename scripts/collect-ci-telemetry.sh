#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Collect deterministic x86-64 CI health telemetry (no wall-clock timings):
#   1. Alternate signal-stack usage from tests/c-abi/test_local_stack.c across
#      installed Rust toolchains (vs. the 28 KiB limit).
#   2. Release shared library and static archive sizes.
#   3. reunwind libunwind-ptrace syscall counts on tests/c-abi/test_ptrace.c
#      when strace is available.
#
# Usage:
#   scripts/collect-ci-telemetry.sh [--toolchains "1.88.0 stable beta"] [--summary FILE] [--skip-ptrace]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

toolchains_arg=""
summary_file=""
skip_ptrace=0

usage() {
    sed -n '12,14p' "${BASH_SOURCE[0]}" >&2
    exit 2
}

while (($#)); do
    case "$1" in
        --toolchains)
            (($# >= 2)) || usage
            toolchains_arg=$2
            shift 2
            ;;
        --summary)
            (($# >= 2)) || usage
            summary_file=$2
            shift 2
            ;;
        --skip-ptrace)
            skip_ptrace=1
            shift
            ;;
        -h | --help)
            sed -n '5,14p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) usage ;;
    esac
done

work=$(mktemp -d "${TMPDIR:-/tmp}/reunwind-telemetry.XXXXXX")
trap 'rm -rf "$work"' EXIT

export LC_ALL=C
export DEBUGINFOD_URLS=""
limit_bytes=$((28 * 1024))

toolchains=()
if [[ -n $toolchains_arg ]]; then
    read -r -a toolchains <<<"$toolchains_arg"
elif command -v rustup >/dev/null 2>&1; then
    installed=$(rustup toolchain list | awk '{print $1}')
    for candidate in 1.88.0 stable beta; do
        if grep -Eq "^${candidate}(-|$)" <<<"$installed"; then
            toolchains+=("$candidate")
        fi
    done
fi
if ((${#toolchains[@]} == 0)); then
    toolchains=(default)
fi

"$root/scripts/stage-headers.sh" "$work/include"

stack_rows=()
size_tc=""
size_target=""

for tc in "${toolchains[@]}"; do
    tc_env=()
    if [[ $tc != default ]]; then
        tc_env=(RUSTUP_TOOLCHAIN="$tc")
    fi
    tc_version=$(env "${tc_env[@]}" rustc --version)
    target_dir="$work/target-$tc"
    env "${tc_env[@]}" RUSTFLAGS=-Cforce-unwind-tables=yes CARGO_TARGET_DIR="$target_dir" \
        cargo build --release --locked -p libunwind-cabi >/dev/null
    bin="$work/test-local-stack-$tc"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -fasynchronous-unwind-tables -I"$work/include" "$root/tests/c-abi/test_local_stack.c" \
        "$target_dir/release/libunwind.a" -o "$bin"
    stack_out=$("$bin" release 2>&1)
    used=$(sed -n 's/.*used \([0-9][0-9]*\) alternate-stack bytes.*/\1/p' <<<"$stack_out")
    if [[ -z $used ]]; then
        echo "collect-ci-telemetry.sh: could not parse stack bytes from: $stack_out" >&2
        exit 1
    fi
    headroom=$((limit_bytes - used))
    stack_rows+=("| \`$tc\` | \`$tc_version\` | $used B | $limit_bytes B | $headroom B |")
    if [[ $tc == stable || -z $size_tc ]]; then
        size_tc=$tc
        size_target=$target_dir
    fi
done

tc_env=()
if [[ $size_tc != default ]]; then
    tc_env=(RUSTUP_TOOLCHAIN="$size_tc")
fi
env "${tc_env[@]}" RUSTFLAGS=-Cforce-unwind-tables=yes CARGO_TARGET_DIR="$size_target" \
    cargo build --release --locked \
    -p libunwind-cabi -p libunwind-cabi-x86_64 \
    -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi >/dev/null

size_rows=()
has_size=0
command -v size >/dev/null 2>&1 && has_size=1
for artifact in \
    libunwind.so libunwind.a \
    libunwind_x86_64.so libunwind_x86_64.a \
    libunwind_ptrace.so libunwind_ptrace.a \
    libunwind_coredump.so libunwind_coredump.a \
    libunwind_setjmp.so libunwind_setjmp.a; do
    path="$size_target/release/$artifact"
    bytes=$(wc -c <"$path" | tr -d ' ')
    sections="-"
    if [[ $artifact == *.so ]] && ((has_size)); then
        sections=$(size -B "$path" | awk 'NR == 2 { printf "text=%s data=%s bss=%s", $1, $2, $3 }')
    fi
    size_rows+=("| \`$artifact\` | $bytes B | $sections |")
done

ptrace_summary=""
if ((skip_ptrace == 0)) && command -v strace >/dev/null 2>&1; then
    lib="$work/ptrace-lib"
    mkdir -p "$lib"
    cp "$size_target/release/libunwind.so" "$lib/libunwind.so.11"
    ln -s libunwind.so.11 "$lib/libunwind.so"
    cp "$size_target/release/libunwind_x86_64.so" "$lib/libunwind-x86_64.so.11"
    ln -s libunwind-x86_64.so.11 "$lib/libunwind-x86_64.so"
    cp "$size_target/release/libunwind_ptrace.so" "$lib/libunwind-ptrace.so.0"
    ln -s libunwind-ptrace.so.0 "$lib/libunwind-ptrace.so"
    ptrace_bin="$work/test-ptrace"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables \
        -I"$work/include" "$root/tests/c-abi/test_ptrace.c" \
        "$root/tests/c-abi/x86_64_ptrace_frames.S" \
        -L"$lib" -Wl,-rpath-link,"$lib" -lunwind-ptrace -lunwind-x86_64 -lunwind -o "$ptrace_bin"
    trace="$work/ptrace.strace"
    timeout "${PTRACE_TIMEOUT:-120}" strace -E LD_LIBRARY_PATH="$lib" -o "$trace" \
        -e trace=ptrace,process_vm_readv,wait4,openat,ioctl "$ptrace_bin" >/dev/null
    ptrace_summary=$(awk '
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
    ' "$trace" | sort | uniq -c)
fi

report="$work/telemetry.md"
{
    printf '### Deterministic CI telemetry (x86-64 release)\n\n'
    printf '#### Signal-stack usage (`test_local_stack.c`)\n\n'
    printf '| Toolchain | rustc | Used | Limit | Headroom |\n'
    printf '| --- | --- | ---: | ---: | ---: |\n'
    for row in "${stack_rows[@]}"; do
        printf '%s\n' "$row"
    done
    printf '\n#### Release binary sizes (`%s`)\n\n' "$size_tc"
    printf '| Artifact | File size | Sections |\n'
    printf '| --- | ---: | --- |\n'
    for row in "${size_rows[@]}"; do
        printf '%s\n' "$row"
    done
    printf '\n#### `libunwind-ptrace` syscall counts (`test_ptrace.c`)\n\n'
    if [[ -n $ptrace_summary ]]; then
        printf '```text\n%s\n```\n' "$ptrace_summary"
    elif ((skip_ptrace)); then
        printf '_Skipped (`--skip-ptrace`)._\n'
    else
        printf '_Skipped (`strace` not installed)._\n'
    fi
} >"$report"

cat "$report"
if [[ -n $summary_file ]]; then
    cat "$report" >>"$summary_file"
fi
