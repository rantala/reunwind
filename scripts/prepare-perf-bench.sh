#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/prepare-perf-bench.sh --output DIR [options] -- PERF.DATA...
  --linux DIR           Linux checkout with both perf unwinders (default ../linux)
  --workloads DIR       Workload checkout for revision metadata
                        (default vendor/perf-backtrace-test-progs)
  --make-arg ARG        Extra perf make argument (repeatable)
  --jobs N              Parallel build jobs (default nproc)
  --perf FILE           Use an existing dual-backend perf executable
  --pinned-lib DIR      Use existing pinned libunwind shared libraries
  --rust-lib DIR        Use existing release reunwind shared libraries
  --perf-revision REV   Source revision for a supplied perf
  --pinned-revision REV Source revision for supplied pinned libraries
  --rust-revision REV   Source revision for supplied Rust libraries
  --symfs DIR           Shared symbol root for all recordings
  --asset FILE          Also hash this executable, DSO, or debug file (repeatable)
EOF
}

root=$(cd "$(dirname "$0")/.." && pwd)
linux="$root/../linux"
workloads="$root/vendor/perf-backtrace-test-progs"
jobs=$(nproc)
out='' perf='' pinned='' rust=''
make_args=()
manifest_args=()
while (($#)); do
    case "$1" in
        -h | --help)
            usage; exit 0
            ;;
        --)
            shift; break
            ;;
        --output | --linux | --workloads | --jobs | --perf | --pinned-lib | --rust-lib | --make-arg | \
            --perf-revision | --pinned-revision | --rust-revision | --symfs | --asset)
            if (($# < 2)) || [[ -z "$2" ]]; then
                usage >&2; exit 2
            fi
            case "$1" in
                --output) out=$2 ;;
                --linux) linux=$2 ;;
                --workloads) workloads=$2 ;;
                --jobs) jobs=$2 ;;
                --perf) perf=$2 ;;
                --pinned-lib) pinned=$2 ;;
                --rust-lib) rust=$2 ;;
                --make-arg) make_args+=("$2") ;;
                *) manifest_args+=("$1=$2") ;;
            esac
            shift 2
            ;;
        -*)
            usage >&2; exit 2
            ;;
        *) break ;;
    esac
done
if [[ -z "$out" || ! "$jobs" =~ ^[1-9][0-9]*$ ]] || (($# == 0)); then
    usage >&2
    exit 2
fi
if [[ $(uname -m) != x86_64 || $(uname -s) != Linux ]]; then
    echo "The benchmark preparation expects an x86-64 Linux host." >&2
    exit 1
fi
for data; do
    if [[ ! -s "$data" || ! -f "$data" ]]; then
        printf 'Recording is missing or empty: %s\n' "$data" >&2
        exit 1
    fi
done
upstream="$root/vendor/libunwind"
if [[ -z "$pinned" ]]; then
    if [[ ! -e "$upstream/.git" || ! -f "$upstream/meson.build" ]]; then
        echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
        exit 1
    fi
elif [[ -z "$perf" && ! -f "$upstream/meson.build" ]]; then
    echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
    exit 1
fi

mkdir -p "$out"
out=$(realpath "$out")
exec 9>"$out/.prepare.lock"
if ! flock --nonblock 9; then
    printf 'A benchmark preparation is already running in %s.\n' "$out" >&2
    exit 1
fi
if [[ -e "$out/manifest.json" ]]; then
    printf 'A benchmark is already prepared in %s. Reuse its manifest or select another directory.\n' "$out" >&2
    exit 1
fi
build="$out/build"
mkdir -p "$build"

build_step() {
    local name=$1
    shift
    printf 'Preparing %s\n' "$name"
    printf '%q ' "$@" >>"$out/$name-build.log"
    printf '\n' >>"$out/$name-build.log"
    if ! "$@" >>"$out/$name-build.log" 2>&1; then
        tail -40 "$out/$name-build.log" >&2
        exit 1
    fi
}

read -r -a usage_cc <<<"${CC:-cc}"
build_step usage "${usage_cc[@]}" -std=c11 -O2 -Wall -Wextra -Werror \
    "$root/scripts/perf-bench-usage.c" -o "$out/perf-bench-usage"
mkdir -p "$out/pinned/lib" "$out/rust/lib"
if [[ -z "$pinned" ]]; then
    if [[ $(git -C "$upstream" rev-parse HEAD) != "$(git -C "$root" rev-parse HEAD:vendor/libunwind)" ||
        -n $(git -C "$upstream" status --porcelain --untracked-files=no) ]]; then
        echo "Check out the pinned vendor/libunwind revision before building the reference." >&2
        exit 1
    fi
    if [[ ! -f "$build/pinned/build.ninja" ]]; then
        build_step pinned env "CC=${CC:-cc}" "CXX=${CXX:-c++}" meson setup "$build/pinned" \
            "$upstream" --buildtype=release -Ddocumentation=disabled
    fi
    build_step pinned ninja -C "$build/pinned" -j "$jobs" \
        src/libunwind.so.11.0.0 src/libunwind-x86_64.so.11.0.0
    pinned="$build/pinned/src"
    manifest_args+=(--built-pinned)
fi
for lib in libunwind libunwind-x86_64; do
    cp -L "$pinned/$lib.so.11" "$out/pinned/lib/$lib.so.11"
    ln -sfn "$lib.so.11" "$out/pinned/lib/$lib.so"
done

if [[ -z "$rust" ]]; then
    build_step rust cargo build --manifest-path "$root/Cargo.toml" --locked --release \
        --target-dir "$build/rust" -j "$jobs" -p libunwind-cabi -p libunwind-cabi-x86_64
    cp "$build/rust/release/libunwind.so" "$out/rust/lib/libunwind.so.11"
    cp "$build/rust/release/libunwind_x86_64.so" "$out/rust/lib/libunwind-x86_64.so.11"
    manifest_args+=(--built-rust)
else
    for lib in libunwind libunwind-x86_64; do
        cp -L "$rust/$lib.so.11" "$out/rust/lib/$lib.so.11"
    done
fi

if [[ -z "$perf" ]]; then
    "$root/scripts/stage-headers.sh" "$out/pinned/include"
    mkdir -p "$build/perf"
    build_step perf make -C "$linux/tools/perf" O="$build/perf" -j "$jobs" \
        LIBUNWIND=1 LIBUNWIND_DIR="$out/pinned" "${make_args[@]}"
    perf="$build/perf/perf"
    manifest_args+=(--built-perf)
fi

exec python3 -B "$root/scripts/bench-perf-replay.py" prepare-manifest \
    --output "$out" --perf "$perf" --linux "$linux" --workloads "$workloads" \
    "${manifest_args[@]}" -- "$@"
