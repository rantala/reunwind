#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

cc="${AARCH64_CC:-aarch64-linux-gnu-gcc}"
qemu="${AARCH64_QEMU:-qemu-aarch64}"
sysroot="${AARCH64_SYSROOT:-/usr/aarch64-linux-gnu}"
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
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" && -f "$REF_AARCH64_NATIVE_LIBDIR/libunwind-aarch64.so.11" ]]; then
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_AARCH64_NATIVE_LIBDIR" "$fixture" --pinned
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
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
    if [[ -n "$ref" ]]; then
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$ref" "$fixture" --pinned
    fi
}

for name in native metadata fpreg signal_fpreg phdr cache reg_state local_only tables plt pac debug_frame dynamic no_frame_header; do
    run_fixture "$name" local
done
"$cc" -O2 -shared -fPIC -fomit-frame-pointer -fasynchronous-unwind-tables \
    -fno-optimize-sibling-calls -Wl,--eh-frame-hdr,-z,separate-code \
    tests/c-abi/unlinked.c -o "$stage/lib/unlinked.so"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$stage/bin/test-aarch64-phdr" "$stage/lib/unlinked.so"
for name in generic native metadata fpreg cache reg_state dynamic tables pac debug_frame no_frame_header; do
    run_fixture "$name" generic
done

# Mixed pairs: the local library exports _Uaarch64_flush_cache besides
# the generic library, so link order picks which DSO flushes the generic
# library's unw_local_addr_space. A Rust entry point given libunwind's
# local space only loses the foreign cache flush, and a Rust generic
# library on libunwind's local base hands that base its own local space
# (foreign-addr-space). The fixture asserts the bindings through dladdr
# so a silently re-bound run cannot pass. verify-mixed-flush.sh checks
# what libunwind's flush does to a Rust address space.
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
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$mixed_a/lib" \
        "$stage/bin/test-aarch64-mixed-cache-local-first" "${local_first[@]}" rust-local
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$mixed_a/lib" \
        "$stage/bin/test-aarch64-mixed-cache-generic-first" "${generic_first[@]}" rust-local
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$mixed_b/lib" \
        "$stage/bin/test-aarch64-mixed-cache-generic-first" "${generic_first[@]}" rust-generic
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$mixed_b/lib" \
        "$stage/bin/test-aarch64-mixed-cache-local-first" "${local_first[@]}" rust-generic
    for libdir in "$stage/lib" "$ref"; do
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libdir" \
            "$stage/bin/test-aarch64-mixed-cache-local-first" "${local_first[@]}"
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libdir" \
            "$stage/bin/test-aarch64-mixed-cache-generic-first" "${generic_first[@]}"
    done
    CC="$cc" scripts/verify-mixed-flush.sh aarch64 "$stage" "$ref" "$qemu" -L "$sysroot"
else
    echo "SKIP: mixed AArch64 cache and table checks (need both libraries in REF_AARCH64_NATIVE_LIBDIR)"
fi

# Exercise both archives in a single process, including their overlapping
# symbols and the native generic library's references to the local ABI.
fixture="$stage/bin/test-aarch64-generic-static"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -I"$stage/include" \
    tests/c-abi/test_aarch64_generic.c "$stage/lib/libunwind-aarch64.a" "$stage/lib/libunwind.a" \
    -o "$fixture"
"$qemu" -L "$sysroot" "$fixture"

for library in unwind unwind-aarch64; do
    fixture="$stage/bin/test-aarch64-debug-level-$library"
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror tests/c-abi/test_aarch64_debug_level.c \
        -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" "-l$library" -o "$fixture"
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
    # Only upstream builds configured with debug_logs export this variable.
    ref="${REF_AARCH64_NATIVE_LIBDIR:-}"
    if [[ -n "$ref" && -f "$ref/lib$library.so.11" ]] && nm -D --defined-only "$ref/lib$library.so.11" |
        awk '$3 == "_UIaarch64_debug_level" {found=1} END {exit !found}'; then
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$ref" "$fixture"
    fi
done

fixture="$stage/bin/test-aarch64-debug_frame"
objcopy="${AARCH64_OBJCOPY:-aarch64-linux-gnu-objcopy}"
"$objcopy" --only-keep-debug "$fixture" "$fixture.debug"
"$objcopy" --strip-debug "$fixture" "$fixture.stripped"
for libdir in "$stage/lib" ${REF_AARCH64_NATIVE_LIBDIR:+"$REF_AARCH64_NATIVE_LIBDIR"}; do
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libdir" "$fixture.stripped" --missing
done
"$objcopy" --add-gnu-debuglink="$fixture.debug" "$fixture.stripped" "$fixture.split"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture.split"

fixture="$stage/bin/test-aarch64-live-vg"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" \
    tests/c-abi/test_aarch64_live_vg.c -L"$stage/lib" -lunwind -o "$fixture"
for cpu in max cortex-a53; do
    "$qemu" -cpu "$cpu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
done

# Cortex-A53 has FPSIMD only. The default SVE-capable CPU also exercises
# the scalable record inline and in the extended signal frame.
"$qemu" -cpu cortex-a53 -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$stage/bin/test-aarch64-signal_fpreg"

fixture="$stage/bin/test-aarch64-backtrace"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$stage/include" tests/c-abi/test_aarch64_backtrace.c -L"$stage/lib" -lunwind -ldl -o "$fixture"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture" --dump >"$stage/backtrace-rust.txt"
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_AARCH64_NATIVE_LIBDIR" "$fixture" --dump \
        >"$stage/backtrace-upstream.txt"
    diff -u "$stage/backtrace-upstream.txt" "$stage/backtrace-rust.txt"
    printf 'AArch64 backtrace frame addresses match pinned libunwind\n'
fi

upstream=vendor/libunwind
fixture="$stage/bin/upstream-reg-state"
"$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$stage/include" -I"$upstream/include" "$upstream/tests/test-reg-state.c" -L"$stage/lib" -lunwind -o "$fixture"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_AARCH64_NATIVE_LIBDIR" "$fixture"
fi
for name in test-iterate-phdr-reentry test-iterate-phdr-cache-null; do
    fixture="$stage/bin/$name"
    "$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DHAVE_LINK_H -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
        -I"$stage/include" -I"$upstream/include" "$upstream/tests/$name.c" -L"$stage/lib" -lunwind -pthread -o "$fixture"
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture" verbose
    if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_AARCH64_NATIVE_LIBDIR" "$fixture" verbose
    fi
done
"$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -I"$stage/include" -I"$upstream/include" \
    "$upstream/tests/aarch64-test-signal-frame.c" -L"$stage/lib" -lunwind -o "$stage/bin/upstream-signal-frame"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$stage/bin/upstream-signal-frame"
fixture="$stage/bin/upstream-lr-fallback"
# The test signals its worker thread every 100 us. On a slow machine, a worker that has not
# reached the loop yet never gets there, so give it a second instead of 10 ms.
sed 's/usleep (10000);/usleep (1000000);/' "$upstream/tests/aarch64-test-lr-fallback.c" >"$stage/lr-fallback.c"
"$cc" -std=gnu11 -O2 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$stage/include" -I"$upstream/include" -I"$upstream/tests" "$stage/lr-fallback.c" \
    "$upstream/tests/aarch64-test-lr-fallback-asm.S" -L"$stage/lib" -lunwind -pthread -ldl -o "$fixture"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture" verbose
if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" ]]; then
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_AARCH64_NATIVE_LIBDIR" "$fixture" verbose
fi
# VG has no slot in the captured context, so a local cursor reads the live
# vector length. The default QEMU CPU has SVE. Pinned libunwind reads it only
# in its local library (aarch64-saved-vg).
for library in unwind unwind-aarch64; do
    flags=()
    if [[ $library == unwind ]]; then flags=(-DUNW_LOCAL_ONLY); fi
    fixture="$stage/bin/upstream-vg-fallback-$library"
    "$cc" -std=gnu11 -O2 -D_GNU_SOURCE "${flags[@]}" -I"$stage/include" -I"$upstream/include" \
        "$upstream/tests/aarch64-test-vg-fallback.c" -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
        "-l$library" -o "$fixture"
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
    if [[ -n "${REF_AARCH64_NATIVE_LIBDIR:-}" && $library == unwind ]]; then
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_AARCH64_NATIVE_LIBDIR" "$fixture"
    fi
done
printf 'Native AArch64 fixtures passed under QEMU. Library staged in %s\n' "$stage"
