#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Verify the GNU/Linux s390x C ABI with big-endian C callers.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
target=s390x-unknown-linux-gnu
target_dir="${CARGO_TARGET_DIR:-"$root/target"}"
profile="${REUNWIND_PROFILE:-debug}"
args=()
if [[ "$profile" == release ]]; then args=(--release); fi
cc="${S390X_CC:-s390x-linux-gnu-gcc}"
qemu="${S390X_QEMU:-qemu-s390x}"
sysroot="${S390X_SYSROOT:-/usr/s390x-linux-gnu}"
ref="${REF_S390X_NATIVE_LIBDIR:-}"
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER:-$cc}"
cargo build --locked --target-dir "$target_dir" --target "$target" "${args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-s390x

stage="$target_dir/s390x-native-stage"
mkdir -p "$stage/bin" "$stage/lib"
stage="$(cd "$stage" && pwd)"
libdir="$stage/lib"
scripts/stage-headers.sh "$stage/include"
for name in unwind unwind-s390x; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.so" "$libdir/lib$name.so.11"
    ln -sfn "lib$name.so.11" "$libdir/lib$name.so"
    cp "$target_dir/$target/$profile/lib${name//-/_}.a" "$libdir/lib$name.a"
done
scripts/check-symbols.sh --s390x-native "$libdir/libunwind.so.11"
scripts/check-symbols.sh --s390x-native-generic "$libdir/libunwind-s390x.so.11"
readelf -d "$libdir/libunwind-s390x.so.11" | rg 'Shared library: \[libunwind.so.11\]'
if command -v abidw >/dev/null; then
    for name in unwind unwind-s390x; do
        scripts/check-native-abi.sh "vendor/libunwind/src/abi/s390x/linux-gnu/lib$name.abi" \
            "$libdir/lib$name.so.11" "$stage/lib$name.abi"
    done
fi

cflags=(-std=gnu11 -O2 -g -Wall -Wextra -Werror -fasynchronous-unwind-tables
    -fno-optimize-sibling-calls -I"$stage/include")
build_fixture() {
    local output="$1" variant="$2"
    shift 2
    local flags=() libs=(-lunwind)
    if [[ "$variant" == local ]]; then flags=(-DUNW_LOCAL_ONLY=); fi
    if [[ "$variant" == generic ]]; then libs=(-lunwind-s390x -lunwind); fi
    "$cc" "${cflags[@]}" "${flags[@]}" "$@" -L"$libdir" -Wl,-rpath-link,"$libdir" \
        "${libs[@]}" -pthread -ldl -o "$output"
}
run_guest() {
    local libs="$1"
    shift
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libs" "$@"
}
if [[ -n "$ref" ]]; then
    CC="$cc" scripts/verify-mixed-flush.sh s390x "$stage" "$ref" "$qemu" -L "$sysroot"
else
    echo "SKIP: mixed s390x cache flushes (REF_S390X_NATIVE_LIBDIR unset)"
fi
for variant in local generic; do
    for name in s390x_native s390x_signal native64_proc_info native_reg_state native_cache native_dynamic; do
        fixture="$stage/bin/$variant-$name"
        build_fixture "$fixture" "$variant" "tests/c-abi/test_$name.c"
        run_guest "$libdir" "$fixture"
        if [[ -n "$ref" ]]; then
            ref_args=()
            case "$name" in s390x_signal | native64_proc_info | native_cache | native_dynamic) ref_args=(--pinned) ;; esac
            run_guest "$ref" "$fixture" "${ref_args[@]}"
        fi
        echo "PASS: $variant $name"
    done
    fixture="$stage/bin/$variant-no-frame-header"
    build_fixture "$fixture" "$variant" -Wl,--no-eh-frame-hdr tests/c-abi/test_no_frame_header.c
    run_guest "$libdir" "$fixture"
    if [[ -n "$ref" ]]; then run_guest "$ref" "$fixture"; fi
done
# System V gABI Ch. 4. Remove the ELF64 section table fields to force
# PT_DYNAMIC lookup. The s390x psABI §3.2.5 gives DT_HASH 64-bit entries.
for style in sysv gnu both; do
    so="$stage/bin/sectionless-$style.so"
    "$cc" -shared -fPIC -DRU_LONGPATH_PROBE_LIB -Wl,--hash-style="$style" \
        tests/c-abi/test_name_lookup.c -o "$so"
    printf '\0%.0s' {1..8} | dd of="$so" bs=1 seek=40 conv=notrunc status=none
    printf '\0%.0s' {1..6} | dd of="$so" bs=1 seek=58 conv=notrunc status=none
    for variant in local generic; do
        run_guest "$libdir" "$stage/bin/$variant-s390x_native" "$so"
    done
    echo "PASS: sectionless s390x DSO ($style)"
done
for name in layout generic remote; do
    fixture="$stage/bin/s390x-$name"
    build_fixture "$fixture" generic "tests/c-abi/test_s390x_$name.c"
    run_guest "$libdir" "$fixture"
    if [[ -n "$ref" ]]; then
        ref_args=()
        if [[ $name == remote ]]; then ref_args=(--pinned); fi
        run_guest "$ref" "$fixture" "${ref_args[@]}"
    fi
done
"$cc" "${cflags[@]}" tests/c-abi/test_s390x_generic.c "$libdir/libunwind-s390x.a" \
    "$libdir/libunwind.a" -o "$stage/bin/s390x-static"
if readelf -d "$stage/bin/s390x-static" | rg 'Shared library: \[libunwind'; then
    echo "Static co-link fixture unexpectedly depends on shared libunwind" >&2
    exit 1
fi
"$qemu" -L "$sysroot" "$stage/bin/s390x-static"
echo "PASS: co-linked native s390x archives"

upstream=vendor/libunwind
for name in Ltest-sig-first-insn Ltest-bt Gtest-bt Ltest-trace Gtest-trace \
    Ltest-resume-sig Gtest-resume-sig Ltest-resume-sig-rt Gtest-resume-sig-rt \
    Ltest-init-local-signal test-reg-state; do
    extra=()
    variant=base
    if [[ "$name" == G* ]]; then variant=generic; fi
    case "$name" in
        *-bt | *-trace) extra=(-DHAVE_SIGALTSTACK "$upstream/tests/ident.c") ;;
        Ltest-init-local-signal)
            variant=local
            extra=("$upstream/tests/$name-lib.c")
            ;;
        test-reg-state) variant=local ;;
    esac
    fixture="$stage/bin/$name"
    build_fixture "$fixture" "$variant" -Wno-error -D_GNU_SOURCE -I"$upstream/include" \
        "$upstream/tests/$name.c" "${extra[@]}"
    run_guest "$libdir" "$fixture"
    if [[ -n "$ref" ]]; then run_guest "$ref" "$fixture"; fi
    echo "PASS: $name"
done
