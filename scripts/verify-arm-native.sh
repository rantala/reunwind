#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Cross-build the Linux AAPCS32 hard-float libraries and exercise them under QEMU.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
target=armv7-unknown-linux-gnueabihf
target_dir="${CARGO_TARGET_DIR:-"$root/target"}"
profile="${REUNWIND_PROFILE:-debug}"
args=()
if [[ "$profile" == release ]]; then args=(--release); fi
qemu="${ARM_QEMU:-qemu-arm}"
sysroot="${ARM_SYSROOT:-/usr/arm-linux-gnueabihf}"
ref="${REF_ARM_NATIVE_LIBDIR:-}"
stage="$target_dir/arm-native-stage"
mkdir -p "$stage/lib" "$stage/bin"
stage="$(cd "$stage" && pwd)"

# Cargo also invokes the selected C driver to produce the DT_NEEDED link interface.
if [[ -n "${ARM_CC:-}" ]]; then
    read -r -a compiler <<<"$ARM_CC"
elif command -v arm-linux-gnueabihf-gcc >/dev/null; then
    # GCC 15 cross drivers default to an Armv7-A without an FPU, which
    # rejects the hard-float ABI. VFPv3-D16 is the armhf baseline.
    compiler=(arm-linux-gnueabihf-gcc -mfpu=vfpv3-d16)
else
    compiler=(clang --target=arm-linux-gnueabihf -fuse-ld=lld -Wno-unused-command-line-argument)
fi
cc="$stage/bin/arm-cc"
{
    printf '#!/usr/bin/env bash\nexec'
    printf ' %q' "${compiler[@]}"
    printf ' "$@"\n'
} >"$cc"
chmod +x "$cc"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER="${CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER:-$cc}"
cargo build --locked --target-dir "$target_dir" --target "$target" "${args[@]}" \
    -p libunwind-cabi -p libunwind-cabi-arm

scripts/stage-headers.sh "$stage/include"
for name in unwind unwind-arm; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.so" "$stage/lib/lib$name.so.11"
    ln -sfn "lib$name.so.11" "$stage/lib/lib$name.so"
done
generic="$stage/lib/libunwind-arm.so.11"
scripts/check-symbols.sh --arm-native "$stage/lib/libunwind.so.11"
scripts/check-symbols.sh --arm-native-generic "$generic"
readelf -d "$generic" | rg 'Shared library: \[libunwind.so.11\]'
# The pinned armhf libraries resolve the EHABI personality routines from libgcc_s.
for lib in "$stage/lib/libunwind.so.11" "$generic"; do
    readelf -d "$lib" | rg 'Shared library: \[libgcc_s.so.1\]'
done

cflags=(-std=gnu11 -O2 -g -march=armv7-a -funwind-tables -fno-optimize-sibling-calls
    "-Wl,--eh-frame-hdr" -Wall -Wextra -Werror -I"$stage/include")
if "$cc" --version | rg -qi clang; then
    # The public Arm-state capture macro includes PC in STMIA.
    cflags+=(-Wno-inline-asm)
fi
run_guest() {
    local libdir="$1"
    shift
    "$qemu" -L "$sysroot" -E LD_LIBRARY_PATH="$libdir" "$@"
}
# Only an arm64 kernel supplies the AArch32 compatibility sigpage.
compat="$stage/bin/test-arm-compat-signal"
"$cc" "${cflags[@]}" -marm -DUNW_LOCAL_ONLY tests/c-abi/test_arm_compat_signal.c \
    -L"$stage/lib" -lunwind -o "$compat"
if [[ -n "${ARM_COMPAT_RUNNER:-}" ]]; then
    "$ARM_COMPAT_RUNNER" "$stage/lib" "$compat"
else
    echo "SKIP: live arm64 CONFIG_COMPAT sigpage (ARM_COMPAT_RUNNER unset)"
fi

if [[ -n "$ref" ]]; then
    mixed="$stage/mixed-rust-generic"
    mkdir -p "$mixed"
    ln -sfn "$stage/lib/libunwind-arm.so.11" "$mixed/libunwind-arm.so.11"
    ln -sfn "$ref/libunwind.so.11" "$mixed/libunwind.so.11"
    CC="$cc" scripts/verify-mixed-flush.sh arm "$stage" "$ref" "$qemu" -L "$sysroot"
else
    echo "SKIP: mixed Arm library checks (REF_ARM_NATIVE_LIBDIR unset)"
fi
for test in remote remote_vfp; do
    fixture="$stage/bin/test-arm-$test"
    "$cc" "${cflags[@]}" "tests/c-abi/test_arm_$test.c" \
        -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" -lunwind-arm -o "$fixture"
    run_guest "$stage/lib" "$fixture" --dwarf-step
    if [[ -n "$ref" ]]; then
        run_guest "$mixed" "$fixture" --dwarf-step
    fi
    if [[ "$test" == remote ]]; then
        for spec in 1:1 0x04:0 ' 4:4' '5abc:5' invalid:0 -1:-1; do
            UNW_ARM_UNWIND_METHOD="${spec%:*}" run_guest "$stage/lib" "$fixture" --method "${spec#*:}"
            if [[ -n "$ref" ]]; then
                UNW_ARM_UNWIND_METHOD="${spec%:*}" run_guest "$ref" "$fixture" --method "${spec#*:}"
            fi
        done
    fi
    if [[ -n "$ref" && "$test" == remote ]]; then
        # The VFP fixture also exercises this project's DWARF extensions.
        run_guest "$ref" "$fixture" --pinned
    fi
done

for name in unwind unwind-arm; do
    cp "$target_dir/$target/$profile/lib${name//-/_}.a" "$stage/lib/lib$name.a"
    if command -v abidw >/dev/null; then
        scripts/check-native-abi.sh "vendor/libunwind/src/abi/arm/linux-gnu/lib$name.abi" \
            "$stage/lib/lib$name.so.11" "$stage/lib$name.abi"
    fi
done

# Use the same executable with each library so instruction offsets are comparable.
for variant in local generic; do
    flags=(-DUNW_LOCAL_ONLY=)
    libs=(-lunwind)
    if [[ "$variant" == generic ]]; then
        flags=()
        libs=(-lunwind-arm -lunwind)
    fi
    for isa in arm thumb; do
        fixture="$stage/bin/$variant-mixed-$isa"
        "$cc" "${cflags[@]}" "${flags[@]}" -m"$isa" tests/c-abi/test_arm_native.c \
            tests/c-abi/arm_native_frames.S -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
            "${libs[@]}" -o "$fixture"
        run_guest "$stage/lib" "$fixture" --vfp
        for method in exidx dwarf; do
            run_guest "$stage/lib" "$fixture" "--$method" >"$fixture.out"
            if [[ -n "$ref" ]]; then
                run_guest "$ref" "$fixture" "--$method" >"$fixture.ref"
                diff -u "$fixture.ref" "$fixture.out"
            fi
            if [[ -n "$ref" && "$variant" == generic ]]; then
                run_guest "$mixed" "$fixture" "--$method" >"$fixture.mixed"
                diff -u "$fixture.out" "$fixture.mixed"
            fi
            echo "PASS: $variant $isa capture and $method mixed frame walk"
        done
        fixture="$stage/bin/$variant-resume-$isa"
        "$cc" "${cflags[@]}" -m"$isa" "${flags[@]}" \
            tests/c-abi/test_arm_resume.c tests/c-abi/arm_resume_frames.S \
            -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" "${libs[@]}" -o "$fixture"
        for mode in ordinary direct walk caller caller-direct; do
            run_guest "$stage/lib" "$fixture" "$mode"
            if [[ -n "$ref" && "$variant" == generic ]]; then
                run_guest "$mixed" "$fixture" "$mode" --pinned-local
            fi
        done
        run_guest "$stage/lib" -E UNW_ARM_UNWIND_METHOD=1 "$fixture" second-signal
        # libunwind-arm.h: METHOD_EXIDX | METHOD_LR.
        for mode in leaf-cant leaf-finish; do
            run_guest "$stage/lib" -E UNW_ARM_UNWIND_METHOD=12 "$fixture" "$mode"
        done
    done
    for test in arm_metadata native32_bias native_reg_state native_dynamic native_cache; do
        fixture="$stage/bin/$variant-$test"
        "$cc" "${cflags[@]}" -marm "${flags[@]}" "tests/c-abi/test_$test.c" \
            -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" "${libs[@]}" -pthread -o "$fixture"
        if [[ "$test" == arm_metadata ]]; then
            # arm-method-before-init: native queries on the static local space.
            run_guest "$stage/lib" -E UNW_ARM_UNWIND_METHOD=1 "$fixture" --range
            run_guest "$stage/lib" -E UNW_ARM_UNWIND_METHOD=0 "$fixture" --by-ip
        fi
        guest_env=()
        ref_args=()
        if [[ "$test" == native_cache ]]; then guest_env=(-E UNW_ARM_UNWIND_METHOD=1); fi
        if [[ "$test" == arm_metadata || "$test" == native32_bias || "$test" == native_cache || "$test" == native_dynamic ]]; then ref_args=(--pinned); fi
        run_guest "$stage/lib" "${guest_env[@]}" "$fixture"
        if [[ -n "$ref" ]]; then run_guest "$ref" "${guest_env[@]}" "$fixture" "${ref_args[@]}"; fi
        if [[ -n "$ref" && "$variant $test" == "generic native_dynamic" ]]; then
            run_guest "$mixed" "$fixture" --pinned
        fi
        echo "PASS: $variant $test"
    done
done

"$cc" "${cflags[@]}" tests/c-abi/test_arm_generic.c -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
    -lunwind-arm -lunwind -o "$stage/bin/arm-generic"
run_guest "$stage/lib" "$stage/bin/arm-generic"
if [[ -n "$ref" ]]; then run_guest "$ref" "$stage/bin/arm-generic"; fi
"$cc" "${cflags[@]}" tests/c-abi/test_arm_generic.c "$stage/lib/libunwind-arm.a" \
    "$stage/lib/libunwind.a" -o "$stage/bin/arm-static"
"$qemu" -L "$sysroot" "$stage/bin/arm-static"
echo "PASS: co-linked native Arm archives"

# EHABI32 generic entries can refer to the hidden weak abort-runtime stub.
# Sample one such entry without relying on a timer interrupt landing in it.
for linkage in shared static; do
    fixture="$stage/bin/arm-backtrace-$linkage"
    image="$stage/lib/libunwind.so.11"
    lib="$image"
    if [[ "$linkage" == static ]]; then
        lib="$stage/lib/libunwind.a"
        image="$fixture"
    fi
    "$cc" "${cflags[@]}" -marm -fPIC -DUNW_LOCAL_ONLY tests/c-abi/test_arm_backtrace.c \
        "$lib" -o "$fixture"
    step=$(LC_ALL=C readelf -Ws "$image" | awk '$8 == "_ULarm_step" { addr = $2 } END { print addr }')
    # EHABI32 §6. The next EXIDX start bounds this entry. Ensure the
    # virtual return PC and its preceding Arm instruction are both in it.
    ranges=$(LC_ALL=C readelf -W --unwind "$image" | awk '
        /^0x[[:xdigit:]]+/ {
            sub(/:$/, "", $1)
            if (sample != "") print sample, $1
            start = $1
            sample = ""
        }
        /Personality routine: .*<rust_eh_personality>/ { sample = start }')
    pc=
    while read -r start end; do
        if [[ -n "$end" ]] && ((end - start > 4)); then
            printf -v pc '0x%x' "$((start + 4))"
        fi
    done <<<"$ranges"
    if [[ -z "$pc" || -z "$step" ]]; then
        echo "Cannot locate _ULarm_step and a usable rust_eh_personality entry in $image" >&2
        exit 1
    fi
    run_guest "$stage/lib" "$fixture" "$step" "$pc"
    echo "PASS: libgcc backtrace through $linkage Arm EHABI entry at $pc"
done

upstream=vendor/libunwind
for test in Ltest-sig-first-insn Ltest-bt Gtest-bt Ltest-trace Gtest-trace Ltest-resume-sig Gtest-resume-sig \
    Ltest-resume-sig-rt Gtest-resume-sig-rt Ltest-init-local-signal \
    Larm-test-debug-frame-bt Garm-test-debug-frame-bt test-reg-state; do
    extras=()
    libs=(-lunwind)
    if [[ "$test" == G* ]]; then libs=(-lunwind-arm -lunwind); fi
    case "$test" in
        *-bt | *-trace) extras=(-DHAVE_SIGALTSTACK "$upstream/tests/ident.c") ;;
        Ltest-init-local-signal) extras=(-DUNW_LOCAL_ONLY= "$upstream/tests/$test-lib.c") ;;
        test-reg-state) extras=(-DUNW_LOCAL_ONLY=) ;;
    esac
    fixture="$stage/bin/$test"
    source_file="$upstream/tests/$test.c"
    if [[ "$test" == Ltest-sig-first-insn ]]; then
        # arm-resume-mask: keep the original MIT notice and all checks.
        # Apply the unw_resume(3) mask expectation to Arm in the staged copy.
        sed 's/^# define RESUME_THROUGH_TRAMPOLINE 0$/# define RESUME_THROUGH_TRAMPOLINE 1/' \
            "$source_file" >"$fixture.c"
        source_file="$fixture.c"
    fi
    "$cc" "${cflags[@]}" -Wno-error -marm -D_GNU_SOURCE -I"$upstream/include" \
        -I"$upstream/tests" "$source_file" "${extras[@]}" -L"$stage/lib" -Wl,-rpath-link,"$stage/lib" \
        "${libs[@]}" -o "$fixture"
    run_guest "$stage/lib" "$fixture"
    # The pinned armhf library faults when resuming the caller in this test.
    if [[ -n "$ref" && "$test" != Ltest-sig-first-insn ]]; then run_guest "$ref" "$fixture"; fi
    echo "PASS: $test"
done
