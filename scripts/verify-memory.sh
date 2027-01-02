#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [[ $# != 1 || ($1 != asan && $1 != memcheck) ]]; then
    echo "Usage: $0 {asan|memcheck}" >&2
    exit 2
fi
mode=$1
target=x86_64-unknown-linux-gnu
stage="${CARGO_TARGET_DIR:-"$root/target"}/memory-$mode"
mkdir -p "$stage/bin" "$stage/lib"
stage="$(realpath "$stage")"
scripts/stage-headers.sh "$stage/include"
source "$root/scripts/build-name-fixtures.sh"
build_name_fixtures "$stage/bin" "$root/tests/c-abi/test_name_lookup.c"

flags=(-std=gnu11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls
    -fno-omit-frame-pointer -I"$stage/include" -L"$stage/lib" "-Wl,-rpath-link,$stage/lib")
runner=()
toolchain=()
libpath="$stage/lib"
if [[ $mode == asan ]]; then
    cc=${CLANG:-clang}
    runtime=$("$cc" --print-file-name=libclang_rt.asan-x86_64.so)
    if [[ ! -f $runtime ]]; then
        echo "Missing shared ASan runtime for $cc" >&2
        exit 1
    fi
    # The generic cdylibs require --no-undefined. Resolve ASan references
    # against the same shared runtime that Clang loads for the C programs.
    toolchain=(+nightly)
    export RUSTFLAGS="-Zsanitizer=address -Zexternal-clangrt -Clink-arg=$runtime"
    flags+=(-fsanitize=address -shared-libasan)
    libpath="$libpath:$(dirname "$runtime")"
else
    cc=${CC:-cc}
    flags+=(-DRU_TEST_MEMCHECK)
    runner=(valgrind --tool=memcheck --track-origins=yes --error-exitcode=1 --leak-check=full)
fi

remote=(aarch64 arm loongarch64 ppc64 riscv s390x x86)
packages=(-p libunwind-cabi -p libunwind-cabi-x86_64)
for arch in "${remote[@]}"; do
    packages+=(-p "libunwind-cabi-$arch")
done
cargo "${toolchain[@]}" build --locked --target "$target" --target-dir "$stage/build" \
    "${packages[@]}"
for suffix in '' _x86_64 "${remote[@]/#/_}"; do
    name="libunwind${suffix/_/-}.so"
    ln -sfn "$stage/build/$target/debug/libunwind$suffix.so" "$stage/lib/$name.11"
    ln -sfn "$name.11" "$stage/lib/$name"
done

run_fixture() {
    local exe="$stage/bin/$1" src="$2"
    shift 2
    echo "==> $mode $exe"
    "$cc" "${flags[@]}" "tests/c-abi/$src.c" "$@" -o "$exe"
    local args=()
    if [[ $src == test_name_lookup ]]; then
        args=("${NAME_FIXTURES[@]}")
    elif [[ $src == test_arm_remote ]]; then
        args=(--dwarf-step)
    fi
    LD_LIBRARY_PATH="$libpath${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
        "${runner[@]}" "$exe" "${args[@]}"
}

run_fixture test-remote-unwind test_remote_unwind -rdynamic -pthread \
    vendor/libunwind/tests/x64-test-dwarf-expressions.S -lunwind-x86_64 -ldl
run_fixture test-damaged-image test_damaged_image -lunwind-x86_64
run_fixture test-phase3-apis test_phase3_apis -DUNW_LOCAL_ONLY -lunwind -ldl -pthread
run_fixture test-local test_layout_and_symbols -DUNW_LOCAL_ONLY -lunwind
for api in local generic; do
    if [[ $api == local ]]; then
        libs=(-DUNW_LOCAL_ONLY -lunwind)
    else
        libs=(-lunwind-x86_64 -lunwind)
    fi
    run_fixture "test-dyn-cache-$api" test_dyn_cache -pthread "${libs[@]}"
    run_fixture "test-name-lookup-$api" test_name_lookup "${libs[@]}" -ldl -pthread
done
for arch in "${remote[@]}"; do
    run_fixture "test-$arch-remote" "test_${arch}_remote" -O2 "-lunwind-$arch"
done
run_fixture test-arm-remote-vfp test_arm_remote_vfp -O2 -lunwind-arm
