#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# An AArch64 host runs the fixtures directly, unless AARCH64_QEMU is set. QEMU user
# mode is still needed there for the CPU models that the host cannot stand in for.
qemu="${AARCH64_QEMU:-qemu-aarch64}"
if [[ $(uname -m) == aarch64 ]]; then
    cc="${AARCH64_CC:-gcc}"
    objcopy="${AARCH64_OBJCOPY:-objcopy}"
    sysroot="${AARCH64_SYSROOT:-/}"
else
    cc="${AARCH64_CC:-aarch64-linux-gnu-gcc}"
    objcopy="${AARCH64_OBJCOPY:-aarch64-linux-gnu-objcopy}"
    sysroot="${AARCH64_SYSROOT:-/usr/aarch64-linux-gnu}"
fi
if [[ $(uname -m) == aarch64 && -z "${AARCH64_QEMU:-}" ]]; then
    runner=()
    how="on the host"
else
    runner=("$qemu" -L "$sysroot")
    how="under QEMU"
fi
# usage: run <library directory> <program> [arguments...]
run() {
    local libdir="$1"
    shift
    if [[ ${#runner[@]} -gt 0 ]]; then
        # QEMU sets the guest's environment with -E and must not load its libraries.
        "${runner[@]}" -E LD_LIBRARY_PATH="$libdir" "$@"
    else
        LD_LIBRARY_PATH="$libdir" "$@"
    fi
}
# usage: run_cpu <QEMU CPU model> <program> [library directory] [arguments...]
run_cpu() {
    local cpu="$1" prog="$2" libdir="${3:-$stage/lib}"
    shift $(($# >= 3 ? 3 : 2))
    if command -v "$qemu" >/dev/null; then
        "$qemu" -cpu "$cpu" -L "$sysroot" -E LD_LIBRARY_PATH="$libdir" "$prog" "$@"
    elif [[ ${#runner[@]} -eq 0 ]]; then
        echo "SKIP: $(basename "$prog") on $cpu (needs $qemu)"
    else
        echo "ERROR: $qemu not found" >&2
        exit 1
    fi
}
target=aarch64-unknown-linux-gnu
target_dir="${CARGO_TARGET_DIR:-"$root/target"}"
profile="${REUNWIND_PROFILE:-debug}"
profile_args=()
if [[ "$profile" == release ]]; then
    profile_args=(--release)
fi
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-$cc}" \
    cargo build --locked --target-dir "$target_dir" --target "$target" "${profile_args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-aarch64

stage="$target_dir/aarch64-native-stage"
mkdir -p "$stage/lib" "$stage/bin"
stage="$(cd "$stage" && pwd)"
scripts/stage-headers.sh "$stage/include"
lib="$stage/lib/libunwind.so.11"
cp "$target_dir/$target/$profile/libunwind.so" "$lib"
ln -sfn libunwind.so.11 "$stage/lib/libunwind.so"
generic="$stage/lib/libunwind-aarch64.so.11"
cp "$target_dir/$target/$profile/libunwind_aarch64.so" "$generic"
ln -sfn libunwind-aarch64.so.11 "$stage/lib/libunwind-aarch64.so"
scripts/check-symbols.sh --aarch64-native "$lib"
scripts/check-symbols.sh --aarch64-native-generic "$generic"
needed="$(readelf -d "$generic")"
if ! rg -q 'Shared library: \[libunwind.so.11\]' <<<"$needed"; then
    echo "ERROR: Native generic library is missing DT_NEEDED libunwind.so.11" >&2
    exit 1
fi
cp "$target_dir/$target/$profile/libunwind.a" "$stage/lib/libunwind.a"
cp "$target_dir/$target/$profile/libunwind_aarch64.a" "$stage/lib/libunwind-aarch64.a"

fixture="$stage/bin/test-aarch64-remote"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/c-abi/test_aarch64_remote.c \
    -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-aarch64 -o "$fixture"
run "$stage/lib" "$fixture"
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" && -f "$REF_AARCH64_NATIVE_LIBDIR/libunwind-aarch64.so.11" ]]; then
    run "$REF_AARCH64_NATIVE_LIBDIR" "$fixture" --pinned
fi

if command -v abidw >/dev/null 2>&1; then
    for name in libunwind libunwind-aarch64; do
        scripts/check-native-abi.sh "vendor/libunwind/src/abi/aarch64/linux-gnu/$name.abi" \
            "$stage/lib/$name.so.11" "$stage/$name.abi"
    done
else
    echo "SKIP: Install abidw to compare the native ABI descriptors"
fi

run_fixture() {
    local name="$1" variant="$2" fixture="$stage/bin/test-aarch64-$1"
    local ref="${REF_AARCH64_NATIVE_LIBDIR:-}"
    local source="tests/c-abi/test_aarch64_$name.c"
    if [[ "$name" == cache || "$name" == reg_state || "$name" == dynamic ]]; then source="tests/c-abi/test_native_$name.c"; fi
    local flags=(-DUNW_LOCAL_ONLY=) libs=(-lunwind) extra=()
    if [[ "$variant" == generic ]]; then
        fixture="$fixture-generic"
        flags=()
        libs=(-lunwind-aarch64 -lunwind)
        if [[ ! -f "$ref/libunwind-aarch64.so.11" ]]; then ref=""; fi
    fi
    if [[ "$name" == phdr ]]; then extra=(-ldl); fi
    # GNU ld 2.46 drops the index on DW_CFA_AARCH64_set_ra_state.
    if [[ "$name" == pac ]]; then
        # Ubuntu 24.04's cross GCC 13 only searches PATH for the target-prefixed
        # linker. Give it a private prefix containing the unprefixed ld.lld.
        local lld
        lld=$(command -v ld.lld) || {
            echo "ERROR: Install LLD for the AArch64 PAC fixture" >&2
            exit 1
        }
        mkdir -p "$stage/link-bin"
        ln -sfn "$lld" "$stage/link-bin/ld.lld"
        extra=(-B"$stage/link-bin/" -fuse-ld=lld -ldl)
    fi
    if [[ "$name" == no_frame_header ]]; then
        source=tests/c-abi/test_no_frame_header.c
        extra=(-Wl,--no-eh-frame-hdr)
    fi
    if [[ "$name" == debug_frame ]]; then
        source=tests/c-abi/test_find_debug_frame.c
        extra=(tests/c-abi/find_debug_frame.S -ldl)
    fi
    "$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
        -pthread "${flags[@]}" -I"$stage/include" "$source" "${extra[@]}" \
        -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" "${libs[@]}" -o "$fixture"
    run "$stage/lib" "$fixture"
    if [[ -n "$ref" ]]; then
        run "$ref" "$fixture" --pinned
    fi
}

for name in native metadata fpreg signal_fpreg phdr cache reg_state local_only tables plt pac debug_frame dynamic no_frame_header; do
    run_fixture "$name" local
done
"$cc" -O2 -shared -fPIC -fomit-frame-pointer -fasynchronous-unwind-tables \
    -fno-optimize-sibling-calls -Wl,--eh-frame-hdr,-z,separate-code \
    tests/c-abi/unlinked.c -o "$stage/lib/unlinked.so"
run "$stage/lib" "$stage/bin/test-aarch64-phdr" "$stage/lib/unlinked.so"
for name in generic native metadata fpreg cache reg_state dynamic tables pac debug_frame no_frame_header; do
    run_fixture "$name" generic
done

# Mixed pairs: the local library exports _Uaarch64_flush_cache besides
# the generic library, so link order picks which DSO flushes the generic
# library's unw_local_addr_space. A Rust entry point given a foreign
# space routes the flush to the peer DSO, and a Rust generic library on
# libunwind's local base hands that base its own local space
# (foreign-addr-space). The fixture asserts the bindings through dladdr
# so a silently re-bound run cannot pass. verify-mixed-flush.sh checks
# cache flushes in both directions across mixed libraries.
ref="${REF_AARCH64_NATIVE_LIBDIR:-}"
if [[ -n "$ref" && -f "$ref/libunwind.so.11" && -f "$ref/libunwind-aarch64.so.11" ]]; then
    mixed_a="$stage/mixed-pinned-generic"
    mixed_b="$stage/mixed-rust-generic"
    mkdir -p "$mixed_a/lib" "$mixed_b/lib"
    ln -sfn "$stage/lib/libunwind.so.11" "$mixed_a/lib/libunwind.so.11"
    ln -sfn "$ref/libunwind-aarch64.so.11" "$mixed_a/lib/libunwind-aarch64.so.11"
    ln -sfn "$ref/libunwind.so.11" "$mixed_b/lib/libunwind.so.11"
    ln -sfn "$stage/lib/libunwind-aarch64.so.11" "$mixed_b/lib/libunwind-aarch64.so.11"
    "$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -I"$stage/include" tests/c-abi/test_mixed_cache.c \
        -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind -lunwind-aarch64 -ldl \
        -o "$stage/bin/test-aarch64-mixed-cache-local-first"
    "$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -I"$stage/include" tests/c-abi/test_mixed_cache.c \
        -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-aarch64 -lunwind -ldl \
        -o "$stage/bin/test-aarch64-mixed-cache-generic-first"
    local_first=(libunwind.so.11 libunwind-aarch64.so.11)
    generic_first=(libunwind-aarch64.so.11 libunwind-aarch64.so.11)
    run "$mixed_a/lib" "$stage/bin/test-aarch64-mixed-cache-local-first" "${local_first[@]}" rust-local
    run "$mixed_a/lib" "$stage/bin/test-aarch64-mixed-cache-generic-first" "${generic_first[@]}" rust-local
    run "$mixed_b/lib" "$stage/bin/test-aarch64-mixed-cache-generic-first" "${generic_first[@]}" rust-generic
    run "$mixed_b/lib" "$stage/bin/test-aarch64-mixed-cache-local-first" "${local_first[@]}" rust-generic
    for libdir in "$stage/lib" "$ref"; do
        run "$libdir" "$stage/bin/test-aarch64-mixed-cache-local-first" "${local_first[@]}"
        run "$libdir" "$stage/bin/test-aarch64-mixed-cache-generic-first" "${generic_first[@]}"
    done
else
    echo "SKIP: mixed AArch64 cache and table checks (need both libraries in REF_AARCH64_NATIVE_LIBDIR)"
fi
CC="$cc" scripts/verify-mixed-flush.sh aarch64 "$stage" "$ref" "${runner[@]}"

# Exercise both archives in a single process, including their overlapping
# symbols and the native generic library's references to the local ABI.
fixture="$stage/bin/test-aarch64-generic-static"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -I"$stage/include" \
    tests/c-abi/test_aarch64_generic.c "$stage/lib/libunwind-aarch64.a" "$stage/lib/libunwind.a" \
    -o "$fixture"
"${runner[@]}" "$fixture"

for library in unwind unwind-aarch64; do
    fixture="$stage/bin/test-aarch64-debug-level-$library"
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror tests/c-abi/test_aarch64_debug_level.c \
        -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" "-l$library" -o "$fixture"
    run "$stage/lib" "$fixture"
    # Only upstream builds configured with debug_logs export this variable.
    ref="${REF_AARCH64_NATIVE_LIBDIR:-}"
    if [[ -n "$ref" && -f "$ref/lib$library.so.11" ]] && nm -D --defined-only "$ref/lib$library.so.11" |
        awk '$3 == "_UIaarch64_debug_level" {found=1} END {exit !found}'; then
        run "$ref" "$fixture"
    fi
done

fixture="$stage/bin/test-aarch64-debug_frame"
"$objcopy" --only-keep-debug "$fixture" "$fixture.debug"
"$objcopy" --strip-debug "$fixture" "$fixture.stripped"
for libdir in "$stage/lib" ${REF_AARCH64_NATIVE_LIBDIR:+"$REF_AARCH64_NATIVE_LIBDIR"}; do
    run "$libdir" "$fixture.stripped" --missing
done
"$objcopy" --add-gnu-debuglink="$fixture.debug" "$fixture.stripped" "$fixture.split"
run "$stage/lib" "$fixture.split"

fixture="$stage/bin/test-aarch64-live-vg"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" \
    tests/c-abi/test_aarch64_live_vg.c -L"$stage/lib" -lunwind -o "$fixture"
for cpu in max cortex-a53; do
    run_cpu "$cpu" "$fixture"
done

# Cortex-A53 has FPSIMD only (no SVE or PAC). The max CPU has pointer
# authentication and 256-byte SVE vectors, which move the scalable record
# from the inline area to the extended signal frame. The runs above cover
# only the features and vector lengths of the host or the guest.
for cpu in max cortex-a53; do
    run_cpu "$cpu" "$stage/bin/test-aarch64-signal_fpreg"
    run_cpu "$cpu" "$stage/bin/test-aarch64-pac"
    run_cpu "$cpu" "$stage/bin/test-aarch64-pac-generic"
    if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
        run_cpu "$cpu" "$stage/bin/test-aarch64-pac" "$REF_AARCH64_NATIVE_LIBDIR" --pinned
        if [[ -f "$REF_AARCH64_NATIVE_LIBDIR/libunwind-aarch64.so.11" ]]; then
            run_cpu "$cpu" "$stage/bin/test-aarch64-pac-generic" "$REF_AARCH64_NATIVE_LIBDIR" --pinned
        fi
    fi
done

fixture="$stage/bin/test-aarch64-backtrace"
# PIE lets dladdr compare the library's backtrace aliases directly.
"$cc" -std=gnu11 -O2 -fPIE -pie -Wall -Wextra -Werror -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$stage/include" tests/c-abi/test_aarch64_backtrace.c -L"$stage/lib" -lunwind -ldl -o "$fixture"
run "$stage/lib" "$fixture" --dump >"$stage/backtrace-rust.txt"
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
    run "$REF_AARCH64_NATIVE_LIBDIR" "$fixture" --dump >"$stage/backtrace-upstream.txt"
    diff -u "$stage/backtrace-upstream.txt" "$stage/backtrace-rust.txt"
    printf 'AArch64 backtrace frame addresses match pinned libunwind\n'
fi

upstream=vendor/libunwind
fixture="$stage/bin/upstream-reg-state"
"$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$stage/include" -I"$upstream/include" "$upstream/tests/test-reg-state.c" -L"$stage/lib" -lunwind -o "$fixture"
run "$stage/lib" "$fixture"
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
    run "$REF_AARCH64_NATIVE_LIBDIR" "$fixture"
fi
for name in test-iterate-phdr-reentry test-iterate-phdr-cache-null; do
    fixture="$stage/bin/$name"
    "$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DHAVE_LINK_H -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
        -I"$stage/include" -I"$upstream/include" "$upstream/tests/$name.c" -L"$stage/lib" -lunwind -pthread -o "$fixture"
    run "$stage/lib" "$fixture" verbose
    if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
        run "$REF_AARCH64_NATIVE_LIBDIR" "$fixture" verbose
    fi
done
"$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -I"$stage/include" -I"$upstream/include" \
    "$upstream/tests/aarch64-test-signal-frame.c" -L"$stage/lib" -lunwind -o "$stage/bin/upstream-signal-frame"
run "$stage/lib" "$stage/bin/upstream-signal-frame"
fixture="$stage/bin/upstream-lr-fallback"
# The test signals its worker thread every 100 us. On a slow machine, a worker that has not
# reached the loop yet never gets there, so give it a second instead of 10 ms.
sed 's/usleep (10000);/usleep (1000000);/' "$upstream/tests/aarch64-test-lr-fallback.c" >"$stage/lr-fallback.c"
"$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$stage/include" -I"$upstream/include" -I"$upstream/tests" "$stage/lr-fallback.c" \
    "$upstream/tests/aarch64-test-lr-fallback-asm.S" -L"$stage/lib" -lunwind -pthread -ldl -o "$fixture"
run "$stage/lib" "$fixture" verbose
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
    run "$REF_AARCH64_NATIVE_LIBDIR" "$fixture" verbose
fi
# VG has no slot in the captured context, so a local cursor reads the live
# vector length. The default QEMU CPU has SVE, but a host may not.
# Pinned libunwind reads it only in its local library (aarch64-saved-vg).
run_vg() {
    local status=0
    run "$@" || status=$?
    # UNW_TEST_EXIT_SKIP in libunwind's tests/unw_test.h. A host or a guest of
    # qemu-vm.sh can lack SVE. QEMU user mode has it by default and must not skip.
    if [[ $status -eq 77 && (${#runner[@]} -eq 0 || ${qemu##*/} != qemu-aarch64*) ]]; then
        echo "SKIP: $(basename "$2") (no SVE on this CPU)"
        return 0
    fi
    return "$status"
}
for library in unwind unwind-aarch64; do
    flags=()
    if [[ $library == unwind ]]; then flags=(-DUNW_LOCAL_ONLY); fi
    fixture="$stage/bin/upstream-vg-fallback-$library"
    "$cc" -std=gnu11 -O2 -D_GNU_SOURCE "${flags[@]}" -I"$stage/include" -I"$upstream/include" \
        "$upstream/tests/aarch64-test-vg-fallback.c" -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
        "-l$library" -o "$fixture"
    run_vg "$stage/lib" "$fixture"
    if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" && $library == unwind ]]; then
        run_vg "$REF_AARCH64_NATIVE_LIBDIR" "$fixture"
    fi
done
# Verify unwinding through SVE signal frames when the compiler and CPU support SVE.
sve_probe() {
    "$cc" -march=armv8-a+sve -x c -c - -o /dev/null <<'EOF' 2>/dev/null
#if !defined(__ARM_FEATURE_SVE) || !defined(__ARM_FEATURE_SVE_VECTOR_OPERATORS)
#error missing SVE vector operators
#endif
#include <arm_sve.h>
int x;
EOF
}
if sve_probe; then
    for test in Garm64-test-sve-signal Larm64-test-sve-signal; do
        libs=(-lunwind)
        if [[ $test == G* ]]; then libs=(-lunwind-aarch64 -lunwind); fi
        fixture="$stage/bin/upstream-$test"
        # Match upstream meson.build (-fno-inline -march=armv8-a+sve); omit
        # configure.ac's UNW_EXTRA_SVE_FLAGS (-fno-stack-clash-protection
        # -fno-ipa-sra), since -fno-stack-clash-protection breaks GCC -O0 CFI.
        "$cc" -std=gnu11 -O0 -g -fno-inline -march=armv8-a+sve -D_GNU_SOURCE \
            -I"$stage/include" -I"$upstream/include" -I"$upstream/tests" \
            "$upstream/tests/$test.c" -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
            "${libs[@]}" -o "$fixture"
        run_vg "$stage/lib" "$fixture"
        if [[ ${#runner[@]} -eq 0 ]]; then
            run_cpu max "$fixture"
        fi
        if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
            if [[ $test == L* || -f "$REF_AARCH64_NATIVE_LIBDIR/libunwind-aarch64.so.11" ]]; then
                run_vg "$REF_AARCH64_NATIVE_LIBDIR" "$fixture"
                if [[ ${#runner[@]} -eq 0 ]]; then
                    run_cpu max "$fixture" "$REF_AARCH64_NATIVE_LIBDIR"
                fi
            fi
        fi
    done
else
    echo "SKIP: Garm64/Larm64-test-sve-signal (compiler lacks SVE vector operators)"
fi
printf 'Native AArch64 fixtures passed %s. Library staged in %s\n' "$how" "$stage"
