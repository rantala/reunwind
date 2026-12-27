#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Build native LP64D libraries with the GNU toolchain and exercise their public C ABI.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
cc="${RISCV_CC:-riscv64-linux-gnu-gcc}"
qemu="${RISCV_QEMU:-qemu-riscv64}"
sysroot="${RISCV_SYSROOT:-/usr/riscv64-linux-gnu}"
target=riscv64gc-unknown-linux-gnu
target_dir="${CARGO_TARGET_DIR:-"$root/target"}"
profile="${REUNWIND_PROFILE:-debug}"
args=()
if [[ "$profile" == release ]]; then args=(--release); fi
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER:-$cc}"
cargo build --locked --target-dir "$target_dir" --target "$target" "${args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-riscv

stage="$target_dir/riscv-native-stage"
mkdir -p "$stage/lib" "$stage/bin"
stage="$(cd "$stage" && pwd)"
scripts/stage-headers.sh "$stage/include"
for name in unwind unwind-riscv; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.so" "$stage/lib/lib$name.so.11"
    ln -sfn "lib$name.so.11" "$stage/lib/lib$name.so"
done
generic="$stage/lib/libunwind-riscv.so.11"
scripts/check-symbols.sh --riscv-native "$stage/lib/libunwind.so.11"
scripts/check-symbols.sh --riscv-native-generic "$generic"
readelf -d "$generic" | rg 'Shared library: \[libunwind.so.11\]'

fixture="$stage/bin/test-riscv-remote"
"$cc" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$stage/include" tests/c-abi/test_riscv_remote.c \
    -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-riscv -o "$fixture"
"$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture"
if [[ -n "${REF_RISCV_NATIVE_LIBDIR:-}" ]]; then
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_RISCV_NATIVE_LIBDIR" "$fixture" --pinned
fi

cflags=(-std=gnu11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables
    -fno-optimize-sibling-calls -I"$stage/include")
for mode in no-save-restore save-restore; do
    fixture="$stage/bin/test-riscv-$mode"
    "$cc" "${cflags[@]}" -m"$mode" -DUNW_LOCAL_ONLY tests/c-abi/test_riscv_native.c \
        -L"$stage/lib" -lunwind -o "$fixture"
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture" >"$fixture.out"
    if [[ -n "${REF_RISCV_NATIVE_LIBDIR:-}" ]]; then
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$REF_RISCV_NATIVE_LIBDIR" \
            "$fixture" >"$fixture.ref"
        diff -u "$fixture.ref" "$fixture.out"
    fi
    echo "PASS: local RV64 call chain (-m$mode)"
done

# The same FDE must use the guest vector length and fail cleanly without V.
fixture="$stage/bin/test-riscv-vector-cfi"
"$cc" "${cflags[@]}" -DUNW_LOCAL_ONLY tests/c-abi/test_riscv_vector_cfi.c \
    -L"$stage/lib" -lunwind -o "$fixture"
vector_no_v_probe="$stage/bin/riscv-vector-no-v-probe"
echo 'int main(void){return 0;}' | "$cc" -march=rv64imafd -static -x c - -o "$vector_no_v_probe"
vector_no_v_ok=true
if ! "$qemu" -cpu rv64,v=false -L "$sysroot" "$vector_no_v_probe"; then
    vector_no_v_ok=false
    echo "SKIP: RV64 vector CFA without V (sysroot requires the V extension)"
fi
for bits in 0 128 256; do
    args=(-cpu)
    if ((bits == 0)); then
        if [[ "$vector_no_v_ok" != true ]]; then
            continue
        fi
        args+=(rv64,v=false)
    else
        # QEMU 10.2 rejects the older rv64,v=true,vext_spec=v1.0 string on
        # Ubuntu 26 sysroots; max selects the vector profile and vlen.
        args+=(max,vlen="$bits")
    fi
    "$qemu" "${args[@]}" -L "$sysroot" -E LD_LIBRARY_PATH="$stage/lib" "$fixture" "$((bits / 8))"
done
echo "PASS: RV64 vector CFA and ft0 return address"

# Shared, generic, and static callers use the same staged public headers.
libdir="$stage/lib"
ref="${REF_RISCV_NATIVE_LIBDIR:-}"
if [[ -n "$ref" ]]; then
    CC="$cc" scripts/verify-mixed-flush.sh riscv "$stage" "$ref" "$qemu" -L "$sysroot"
else
    echo "SKIP: mixed RV64 cache flushes (REF_RISCV_NATIVE_LIBDIR unset)"
fi
run_fixture() {
    local source="$1" name="$2" variant="$3"
    shift 3
    local output="$stage/bin/$name"
    local flags=(-DUNW_LOCAL_ONLY=) libs=(-lunwind) pinned_args=()
    case "$source" in */test_riscv_signal.c | */test_native_cache.c | */test_native_dynamic.c) pinned_args=(--pinned) ;; esac
    if [[ "$variant" == generic ]]; then
        flags=()
        libs=(-lunwind-riscv -lunwind)
    fi
    "$cc" "${cflags[@]}" "${flags[@]}" "$source" "$@" -L"$libdir" -Wl,-rpath-link,"$libdir" \
        "${libs[@]}" -pthread -o "$output"
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libdir" "$output"
    if [[ -n "$ref" ]]; then
        "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$ref" "$output" "${pinned_args[@]}"
    fi
    echo "PASS: $name"
}

for variant in local generic; do
    run_fixture tests/c-abi/test_riscv_local_abi.c "rv64-$variant-metadata-resume" "$variant"
    run_fixture tests/c-abi/test_riscv_signal.c "rv64-$variant-signal" "$variant"
    run_fixture tests/c-abi/test_native64_proc_info.c "rv64-$variant-proc-info" "$variant" -fPIE -pie
    for test in cache reg_state dynamic; do
        run_fixture "tests/c-abi/test_native_$test.c" "rv64-$variant-$test" "$variant"
    done
    run_fixture tests/c-abi/test_no_frame_header.c "rv64-$variant-no-frame-header" "$variant" \
        -Wl,--no-eh-frame-hdr
done
run_fixture tests/c-abi/test_riscv_generic.c rv64-generic-space generic
run_fixture tests/c-abi/test_riscv_layout.c rv64-c-layout generic

for name in unwind unwind-riscv; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.a" "$libdir/lib$name.a"
    if command -v abidw >/dev/null; then
        scripts/check-native-abi.sh "vendor/libunwind/src/abi/riscv/linux-gnu/64/lib$name.abi" \
            "$libdir/lib$name.so.11" "$stage/lib$name.abi"
    fi
done
"$cc" "${cflags[@]}" tests/c-abi/test_riscv_generic.c "$libdir/libunwind-riscv.a" \
    "$libdir/libunwind.a" -o "$stage/bin/rv64-static"
"$qemu" -L "$sysroot" "$stage/bin/rv64-static"
echo "PASS: co-linked native RV64 archives"

upstream=vendor/libunwind
for name in Ltest-sig-first-insn Ltest-resume-sig Gtest-resume-sig test-reg-state \
    Ltest-bt Gtest-bt Ltest-trace Gtest-trace Ltest-init-local-signal; do
    extra=()
    variant=local
    if [[ "$name" == G* ]]; then variant=generic; fi
    case "$name" in
        *-bt | *-trace) extra=(-DHAVE_SIGALTSTACK "$upstream/tests/ident.c") ;;
        Ltest-init-local-signal) extra=("$upstream/tests/$name-lib.c") ;;
    esac
    run_fixture "$upstream/tests/$name.c" "$name" "$variant" \
        -D_GNU_SOURCE -I"$upstream/include" "${extra[@]}"
done
