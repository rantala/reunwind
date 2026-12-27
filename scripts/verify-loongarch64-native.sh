#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Verify the GNU/Linux loongarch64 C ABI with LP64D C callers.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
target=loongarch64-unknown-linux-gnu
target_dir="${CARGO_TARGET_DIR:-"$root/target"}"
profile="${REUNWIND_PROFILE:-debug}"
args=()
if [[ "$profile" == release ]]; then args=(--release); fi
cc="${LOONGARCH64_CC:-loongarch64-linux-gnu-gcc}"
qemu="${LOONGARCH64_QEMU:-qemu-loongarch64}"
sysroot="${LOONGARCH64_SYSROOT:-/usr/loongarch64-linux-gnu}"
ref="${REF_LOONGARCH64_NATIVE_LIBDIR:-}"
objcopy="${LOONGARCH64_OBJCOPY:-$("$cc" -print-prog-name=objcopy)}"
ref_debug=false
if [[ -n "$ref" ]]; then
    if nm -D --defined-only "$ref/libunwind.so.11" | rg ' _ULloongarch64_dwarf_find_debug_frame$' >/dev/null; then
        ref_debug=true
    else
        echo "SKIP: pinned reference was built without .debug_frame support"
    fi
fi
export CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="${CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS:--Clinker-flavor=gcc}"
export CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_LINKER:-$cc}"
cargo build --locked --target-dir "$target_dir" --target "$target" "${args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-loongarch64

stage="$target_dir/loongarch64-native-stage"
mkdir -p "$stage/bin" "$stage/lib"
stage="$(cd "$stage" && pwd)"
libdir="$stage/lib"
scripts/stage-headers.sh "$stage/include"
for name in unwind unwind-loongarch64; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.so" "$libdir/lib$name.so.11"
    ln -sfn "lib$name.so.11" "$libdir/lib$name.so"
    cp "$target_dir/$target/$profile/lib${name//-/_}.a" "$libdir/lib$name.a"
done
scripts/check-symbols.sh --loongarch64-native "$libdir/libunwind.so.11"
scripts/check-symbols.sh --loongarch64-native-generic "$libdir/libunwind-loongarch64.so.11"
readelf -d "$libdir/libunwind-loongarch64.so.11" | rg 'Shared library: \[libunwind.so.11\]'
if command -v abidw >/dev/null; then
    for name in unwind unwind-loongarch64; do
        scripts/check-native-abi.sh "vendor/libunwind/src/abi/loongarch64/linux-gnu/lib$name.abi" \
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
    if [[ "$variant" == generic ]]; then libs=(-lunwind-loongarch64 -lunwind); fi
    "$cc" "${cflags[@]}" "${flags[@]}" "$@" -L"$libdir" -Wl,-rpath-link,"$libdir" \
        "${libs[@]}" -pthread -o "$output"
}
run_guest() {
    local libs="$1"
    shift
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libs" "$@"
}
if [[ -n "$ref" ]]; then
    CC="$cc" scripts/verify-mixed-flush.sh loongarch64 "$stage" "$ref" "$qemu" -L "$sysroot"
else
    echo "SKIP: mixed LoongArch64 cache flushes (REF_LOONGARCH64_NATIVE_LIBDIR unset)"
fi
for variant in local generic; do
    for name in loongarch64_native loongarch64_signal native64_proc_info native_reg_state native_cache native_dynamic; do
        fixture="$stage/bin/$variant-$name"
        build_fixture "$fixture" "$variant" "tests/c-abi/test_$name.c"
        run_guest "$libdir" "$fixture"
        if [[ -n "$ref" ]]; then
            ref_args=()
            case "$name" in loongarch64_signal | native_cache | native_dynamic) ref_args=(--pinned) ;; esac
            run_guest "$ref" "$fixture" "${ref_args[@]}"
        fi
        echo "PASS: $variant $name"
    done
    fixture="$stage/bin/$variant-no-frame-header"
    build_fixture "$fixture" "$variant" -Wl,--no-eh-frame-hdr tests/c-abi/test_no_frame_header.c
    run_guest "$libdir" "$fixture"
    if [[ -n "$ref" ]]; then run_guest "$ref" "$fixture"; fi
    fixture="$stage/bin/$variant-signal-failed-scan"
    build_fixture "$fixture" "$variant" -DFAILED_SCAN tests/c-abi/test_loongarch64_signal.c
    run_guest "$libdir" "$fixture"
    # GCC can put all CFI for these functions in the file-only .debug_frame.
    for name in loongarch64_native native_reg_state native64_proc_info; do
        fixture="$stage/bin/$variant-debug-$name"
        build_fixture "$fixture" "$variant" -fno-asynchronous-unwind-tables -fno-unwind-tables \
            "tests/c-abi/test_$name.c"
        readelf -WS "$fixture" | rg '\.debug_frame ' >/dev/null
        run_guest "$libdir" "$fixture"
        if "$ref_debug"; then run_guest "$ref" "$fixture"; fi
        echo "PASS: $variant .debug_frame $name"
    done
    # The pinned port loses fs0 when the skipped frame spilled it.
    fixture="$stage/bin/$variant-resume-fp"
    build_fixture "$fixture" "$variant" tests/c-abi/test_loongarch64_resume_fp.c
    run_guest "$libdir" "$fixture"
    run_guest "$libdir" "$fixture" signal
    echo "PASS: $variant ordinary and signal-crossed floating-point resume"
done
# The GNU LoongArch linker places non-PIE text above 4 GiB. Exercise that
# link-time address and the .gnu_debuglink lookup after stripping the image.
fixture="$stage/bin/fixed-debug"
build_fixture "$fixture" local -no-pie -fno-asynchronous-unwind-tables -fno-unwind-tables \
    tests/c-abi/test_loongarch64_native.c
"$objcopy" --only-keep-debug "$fixture" "$fixture.dbg"
"$objcopy" --strip-debug --add-gnu-debuglink="$fixture.dbg" "$fixture" "$fixture.stripped"
run_guest "$libdir" "$fixture.stripped"
if "$ref_debug"; then run_guest "$ref" "$fixture.stripped"; fi
echo "PASS: fixed-address executable with separate .debug_frame"
fixture="$stage/bin/loongarch64-remote"
build_fixture "$fixture" generic tests/c-abi/test_loongarch64_remote.c
run_guest "$libdir" "$fixture"
if [[ -n "$ref" ]]; then run_guest "$ref" "$fixture" --pinned; fi
# Use both archive namespaces in one executable to catch duplicate shared
# symbols and ensure generic local cursor dispatch resolves statically.
"$cc" "${cflags[@]}" tests/c-abi/test_loongarch64_native.c "$libdir/libunwind-loongarch64.a" \
    "$libdir/libunwind.a" -o "$stage/bin/loongarch64-static"
if readelf -d "$stage/bin/loongarch64-static" | rg 'Shared library: \[libunwind'; then
    echo "Static co-link fixture unexpectedly depends on shared libunwind" >&2
    exit 1
fi
"$qemu" -L "$sysroot" "$stage/bin/loongarch64-static"
echo "PASS: co-linked native LoongArch64 archives"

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
