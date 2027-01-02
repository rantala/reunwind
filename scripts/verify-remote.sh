#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

if [[ "$#" -ne 1 || ("$1" != arm && "$1" != aarch64 && "$1" != loongarch64 && "$1" != ppc64 && "$1" != riscv && "$1" != s390x && "$1" != x86) ]]; then
    echo "Usage: $0 {arm|aarch64|loongarch64|ppc64|riscv|s390x|x86}" >&2
    exit 2
fi
arch="$1"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
target_dir="${CARGO_TARGET_DIR:-"$ROOT/target"}"
profile="${REUNWIND_PROFILE:-debug}"
profile_args=()
if [ "$profile" = release ]; then
    profile_args=(--release)
fi
cargo build --target-dir "$target_dir" "${profile_args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-x86_64 -p "libunwind-cabi-$arch"

stage="$target_dir/$arch-remote-stage"
mkdir -p "$stage/lib" "$stage/bin"
stage="$(cd "$stage" && pwd)"
"$ROOT/scripts/stage-headers.sh" "$stage/include"
for suffix in '' _x86_64 "_$arch"; do
    name="libunwind${suffix/_/-}.so"
    cp "$target_dir/$profile/libunwind$suffix.so" "$stage/lib/$name.11"
    ln -sfn "$name.11" "$stage/lib/$name"
done

lib="$stage/lib/libunwind-$arch.so.11"
"$ROOT/scripts/check-symbols.sh" "--$arch-remote" "$lib"
needed="$(readelf -d "$lib")"
if ! grep -qF 'Shared library: [libunwind.so.11]' <<<"$needed"; then
    printf '%s\n' 'ERROR: Foreign backend is missing DT_NEEDED libunwind.so.11' >&2
    exit 1
fi

if command -v abidw >/dev/null 2>&1; then
    baseline_dir="$ROOT/vendor/libunwind/src/abi/$arch/linux-gnu"
    if [[ "$arch" == riscv ]]; then
        baseline_dir="$baseline_dir/64"
    fi
    baselines=("$baseline_dir/libunwind-$arch.abi")
    if [[ "$arch" == ppc64 ]]; then
        baselines=("$baseline_dir"/{le,be}/libunwind-ppc64.abi)
    fi
    abidw "$lib" --no-architecture --no-show-locs --no-comp-dir-path --no-corpus-path \
        --drop-undefined-syms --drop-private-types --out-file "$stage/libunwind-$arch.abi"
    # This ELF runs on x86-64. Compare SONAME and defined symbols with the target baseline
    # after removing native-only entry points and the optional debug-logging variable.
    # The local address space object is a host pointer, including for ELF32 targets.
    abi_exports() {
        sed -n -e "s/.*soname='\([^']*\)'.*/SONAME \1/p" \
            -e "/<elf-symbol /{ /is-defined='yes'/p; }" "$@" | LC_ALL=C sort
    }
    for baseline in "${baselines[@]}"; do
        diff -u \
            <(sed "/_U${arch}_local_addr_space/s/size='4'/size='8'/" "$baseline" | abi_exports |
                grep -Ev "name='(_U${arch}_(dwarf_find_debug_frame|get_exe_image_path|init_local2)|_UI${arch}_debug_level)'") \
            <(abi_exports "$stage/libunwind-$arch.abi")
    done
    echo "OK: Remote SONAME and defined symbols match the projected upstream ABI"
else
    echo "SKIP: Install abidw to compare the remote ABI descriptors"
fi

"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" \
    "$ROOT/tests/c-abi/test_${arch}_remote.c" -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
    "-lunwind-$arch" -o "$stage/bin/test-$arch-remote"
fixture_args=()
if [[ "$arch" == arm ]]; then
    fixture_args=(--dwarf-step)
    # The hosted pin narrows its LP64 decimal result to a C int.
    for spec in 1:1 0x04:0 ' 4:4' '5abc:5' invalid:0 -1:-1 4294967296:0 999999999999:-727379969; do
        UNW_ARM_UNWIND_METHOD="${spec%:*}" LD_LIBRARY_PATH="$stage/lib" \
            "$stage/bin/test-arm-remote" --method "${spec#*:}"
    done
fi
LD_LIBRARY_PATH="$stage/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$stage/bin/test-$arch-remote" "${fixture_args[@]}"
if [[ "$arch" == arm ]]; then
    "${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" \
        "$ROOT/tests/c-abi/test_arm_remote_vfp.c" -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
        -lunwind-arm -o "$stage/bin/test-arm-remote-vfp"
    LD_LIBRARY_PATH="$stage/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
        "$stage/bin/test-arm-remote-vfp"
fi
printf 'Remote perf libraries staged in %s\n' "$stage"
