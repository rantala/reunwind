#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Verify the GNU/Linux i386 C ABI with real ILP32 callers.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
target=i686-unknown-linux-gnu
target_dir="${CARGO_TARGET_DIR:-"$root/target"}"
profile="${REUNWIND_PROFILE:-debug}"
args=()
if [[ "$profile" == release ]]; then args=(--release); fi
cc="${X86_CC:-i686-linux-gnu-gcc}"
qemu="${X86_QEMU:-qemu-i386}"
sysroot="${X86_SYSROOT:-/usr/i686-linux-gnu}"
ref="${REF_X86_NATIVE_LIBDIR:-}"
export CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER:-$cc}"
cargo build --locked --target-dir "$target_dir" --target "$target" "${args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-x86

stage="$target_dir/x86-native-stage"
mkdir -p "$stage/bin" "$stage/lib"
stage="$(cd "$stage" && pwd)"
libdir="$stage/lib"
scripts/stage-headers.sh "$stage/include"
for name in unwind unwind-x86; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.so" "$libdir/lib$name.so.11"
    ln -sfn "lib$name.so.11" "$libdir/lib$name.so"
    cp "$target_dir/$target/$profile/lib${name//-/_}.a" "$libdir/lib$name.a"
done
scripts/check-symbols.sh --x86-native "$libdir/libunwind.so.11"
scripts/check-symbols.sh --x86-native-generic "$libdir/libunwind-x86.so.11"
readelf -d "$libdir/libunwind-x86.so.11" | rg 'Shared library: \[libunwind.so.11\]'
if command -v abidw >/dev/null; then
    for name in unwind unwind-x86; do
        scripts/check-native-abi.sh "vendor/libunwind/src/abi/x86/linux-gnu/lib$name.abi" \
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
    if [[ "$variant" == generic ]]; then libs=(-lunwind-x86 -lunwind); fi
    "$cc" "${cflags[@]}" "${flags[@]}" "$@" -L"$libdir" -Wl,-rpath-link,"$libdir" \
        "${libs[@]}" -pthread -o "$output"
}
run_guest() {
    local libs="$1"
    shift
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libs" "$@"
}
if [[ -n "$ref" ]]; then
    # The Rust generic library on libunwind's local library.
    mixed="$stage/mixed-rust-generic"
    mkdir -p "$mixed"
    ln -sfn "$libdir/libunwind-x86.so.11" "$mixed/libunwind-x86.so.11"
    ln -sfn "$ref/libunwind.so.11" "$mixed/libunwind.so.11"
    CC="$cc" scripts/verify-mixed-flush.sh x86 "$stage" "$ref" "$qemu" -L "$sysroot"
else
    echo "SKIP: mixed i386 library checks (REF_X86_NATIVE_LIBDIR unset)"
fi
for variant in local generic; do
    for method in dwarf ebp; do
        flags=(-fomit-frame-pointer)
        if [[ "$method" == ebp ]]; then flags+=(-DUSE_EBP_CHAIN); fi
        fixture="$stage/bin/$variant-$method"
        build_fixture "$fixture" "$variant" "${flags[@]}" tests/c-abi/test_x86_frames.c \
            tests/c-abi/x86_native_frames.S
        run_guest "$libdir" "$fixture" >"$fixture.out"
        if [[ -n "$ref" ]]; then
            run_guest "$ref" "$fixture" >"$fixture.ref"
            diff -u "$fixture.ref" "$fixture.out"
        fi
        if [[ -n "$ref" && "$variant" == generic ]]; then
            run_guest "$mixed" "$fixture" >"$fixture.mixed"
            diff -u "$fixture.out" "$fixture.mixed"
        fi
        echo "PASS: $variant $method frame walk"
    done
    for name in x86_native x86_metadata native32_bias native_reg_state native_cache native_dynamic; do
        fixture="$stage/bin/$variant-$name"
        build_fixture "$fixture" "$variant" "tests/c-abi/test_$name.c"
        run_guest "$libdir" "$fixture"
        if [[ -n "$ref" ]]; then
            ref_args=()
            case "$name" in x86_native | x86_metadata | native32_bias | native_cache | native_dynamic) ref_args=(--pinned) ;; esac
            run_guest "$ref" "$fixture" "${ref_args[@]}"
            case "$variant $name" in
                "generic native_reg_state" | "generic native_dynamic")
                    run_guest "$mixed" "$fixture" "${ref_args[@]}"
                    ;;
            esac
        fi
        echo "PASS: $variant $name"
    done
    fixture="$stage/bin/$variant-no-frame-header"
    build_fixture "$fixture" "$variant" -Wl,--no-eh-frame-hdr tests/c-abi/test_no_frame_header.c
    # x86-unindexed-eh-frame: the pinned library finds no CFI here.
    run_guest "$libdir" "$fixture"
    fixture="$stage/bin/$variant-resume"
    build_fixture "$fixture" "$variant" tests/c-abi/test_x86_resume.c
    for mode in ordinary direct walk; do
        run_guest "$libdir" "$fixture" "$mode"
        if [[ -n "$ref" ]]; then run_guest "$ref" "$fixture" "$mode" --pinned; fi
        if [[ -n "$ref" && "$variant" == generic ]]; then
            # libunwind's local memory accessor does not check the unreadable spill.
            ref_args=()
            if [[ "$mode" == ordinary ]]; then ref_args=(--pinned); fi
            run_guest "$mixed" "$fixture" "$mode" "${ref_args[@]}"
        fi
        echo "PASS: $variant $mode resume"
    done
done
for name in layout context generic remote; do
    fixture="$stage/bin/x86-$name"
    build_fixture "$fixture" generic "tests/c-abi/test_x86_$name.c"
    run_guest "$libdir" "$fixture"
    if [[ -n "$ref" ]]; then
        ref_args=()
        if [[ "$name" == remote ]]; then run_guest "$mixed" "$fixture"; fi
        case "$name" in generic | remote) ref_args=(--pinned) ;; esac
        run_guest "$ref" "$fixture" "${ref_args[@]}"
    fi
done
"$cc" "${cflags[@]}" tests/c-abi/test_x86_generic.c "$libdir/libunwind-x86.a" \
    "$libdir/libunwind.a" -o "$stage/bin/x86-static"
if readelf -d "$stage/bin/x86-static" | rg 'Shared library: \[libunwind'; then
    echo "Static co-link fixture unexpectedly depends on shared libunwind" >&2
    exit 1
fi
"$qemu" -L "$sysroot" "$stage/bin/x86-static"
echo "PASS: co-linked native i386 archives"

upstream=vendor/libunwind
# Linux aligns the signal-handler stack to the i386 psABI. QEMU user-mode
# can deliver a handler with four-byte alignment. Have its C prologue
# realign before calling into either library.
signal_flags=(-mstackrealign)
if ! "$cc" --version | rg -qi clang; then signal_flags+=(-mincoming-stack-boundary=2); fi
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
    build_fixture "$fixture" "$variant" "${signal_flags[@]}" -Wno-error -D_GNU_SOURCE -I"$upstream/include" \
        "$upstream/tests/$name.c" "${extra[@]}"
    run_guest "$libdir" "$fixture"
    if [[ -n "$ref" ]]; then run_guest "$ref" "$fixture"; fi
    echo "PASS: $name"
done
