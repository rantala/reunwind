#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
target=${PTRACE_TARGET:-$host}
case "$target" in
    x86_64-*) arch=x86_64 ;;
    i686-*) arch=x86 ;;
    aarch64-*) arch=aarch64 ;;
    armv7-*) arch=arm ;;
    riscv64gc-*) arch=riscv ;;
    s390x-*) arch=s390x ;;
    loongarch64-*) arch=loongarch64 ;;
    *)
        echo "Unsupported native Linux target $target" >&2; exit 1
        ;;
esac
# Use the workspace build for host walks. Even --target "$host" creates
# separate objects whose profiles the host cargo llvm-cov report misses.
target_args=()
build=${CARGO_TARGET_DIR:-target}
if [[ -n ${PTRACE_TARGET:-} || -n ${CARGO_BUILD_TARGET:-} ]]; then
    target_args=(--target "$target")
    build="$build/$target"
fi
cargo build --locked "${target_args[@]}" -p libunwind-ptrace-cabi -p libunwind-cabi -p "libunwind-cabi-$arch"
out=$(realpath "${CARGO_TARGET_DIR:-target}")/ptrace-native/"$arch"
build=$(realpath "$build/debug")
mkdir -p "$out/lib"
scripts/stage-headers.sh "$out/include"
for name in unwind "unwind-$arch" unwind-ptrace; do
    abi=11
    [[ $name == unwind-ptrace ]] && abi=0
    cp "$build/lib${name//-/_}.so" "$out/lib/lib$name.so.$abi"
    ln -sfn "lib$name.so.$abi" "$out/lib/lib$name.so"
done
so="$out/lib/libunwind-ptrace.so.0"
scripts/check-symbols.sh "--ptrace-$arch" "$so"
deps=$(readelf -d "$so")
expected=(libunwind.so.11 "libunwind-$arch.so.11")
# The pinned armhf companions resolve the EHABI personality routines from libgcc_s.
[[ $arch == arm ]] && expected+=(libgcc_s.so.1)
for lib in "${expected[@]}"; do
    grep -Fq "Shared library: [$lib]" <<<"$deps"
done
abi_dir="vendor/libunwind/src/abi/$arch/linux-gnu"
[[ $arch == riscv ]] && abi_dir="$abi_dir/64"
baseline="$abi_dir/libunwind-ptrace.abi"
if command -v abidw >/dev/null; then
    scripts/check-native-abi.sh "$baseline" "$so" "$out/ptrace.abi"
else
    echo "SKIP: $arch ptrace ABI comparison (abidw unavailable)"
fi
fixture_arch=$arch
[[ $arch == riscv ]] && fixture_arch=riscv64
modes=(plain)
[[ $arch == aarch64 ]] && modes+=(signed)
ref=${REF_PTRACE_LIBDIR:-}
if [[ ${1:-} != --build-only ]]; then
    if [[ -n $ref ]]; then
        ref=$(realpath "$ref")
        for so in libunwind-ptrace.so.0 "libunwind-$arch.so.11" libunwind.so.11; do
            test -f "$ref/$so" || {
                echo "Missing pinned library $ref/$so" >&2; exit 1
            }
        done
        scripts/check-ptrace-reg-offset.sh "$out/lib/libunwind-ptrace.so.0" \
            "$ref/libunwind-ptrace.so.0"
    else
        echo "SKIP: pinned $arch ptrace comparison (REF_PTRACE_LIBDIR unset)"
    fi
fi
run_walk() {
    local lib=$1
    shift
    if [[ -n ${PTRACE_RUNNER:-} ]]; then
        timeout "${PTRACE_TIMEOUT:-120}" "$PTRACE_RUNNER" "$lib" "$@"
    else
        LD_LIBRARY_PATH="$lib" timeout "${PTRACE_TIMEOUT:-120}" "$@"
    fi
}
for mode in "${modes[@]}"; do
    flags=()
    [[ $mode == signed ]] && flags+=(-DPTRACE_SIGNED_RA)
    if [[ $arch == x86_64 && $target == "$host" && -z ${PTRACE_RUNNER:-} ]]; then
        # The exec trap precedes the first instruction. No multilib libc needed.
        if printf '.globl _start\n_start: int3\n' | "${CC:-cc}" -m32 -nostdlib -static -x assembler - -o "$out/compat"; then
            flags+=("-DCOMPAT_EXEC=\"$out/compat\"")
        else
            echo "SKIP: i386 exec test (no 32-bit assembler/linker)"
        fi
    fi
    fixture="$out/walk-$mode"
    # musl-gcc does not ask for the header, which the damaged copies below need.
    compile=("${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables -Wl,--eh-frame-hdr
        -I"$out/include" "${flags[@]}" tests/c-abi/test_ptrace.c "tests/c-abi/${fixture_arch}_ptrace_frames.S"
        -L"$out/lib" "-Wl,-rpath-link,$out/lib" -lunwind-ptrace "-lunwind-$arch" -lunwind)
    native=(-DPTRACE_NATIVE_COMPANION)
    if [[ $arch == x86_64 ]]; then
        # Exercise indirect reads with both the original and damaged indexes.
        native+=(-DPTRACE_BACKEND_TEST tests/c-abi/x86_64_ptrace_accessors.c)
    fi
    "${compile[@]}" "${native[@]}" -o "$fixture"
    if [[ -n $ref || ${1:-} == --build-only ]]; then
        "${compile[@]}" -o "$out/compare-$mode"
    fi
    if [[ ${1:-} == --build-only ]]; then continue; fi
    run_walk "$out/lib" "$fixture"
    if [[ -n $ref ]]; then
        # Both libraries unwind the same binary. Native-only register write
        # checks run separately above. Keep strict failures visible on the pin.
        run_walk "$out/lib" "$out/compare-$mode" >"$out/$mode.rust"
        run_walk "$ref" "$out/compare-$mode" >"$out/$mode.reference"
        diff -u "$out/$mode.reference" "$out/$mode.rust"
        echo "PASS: $arch $mode ptrace walk matches pinned libunwind"
    fi
done
# One address space for two programs that differ only in the frame size.
frames=()
for size in 32 128; do
    fixture="$out/shared-space-$size"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -no-pie -fasynchronous-unwind-tables \
        -Wl,--eh-frame-hdr -DFRAME=$size -I"$out/include" tests/c-abi/test_shared_space.c -L"$out/lib" \
        "-Wl,-rpath-link,$out/lib" -lunwind-ptrace "-lunwind-$arch" -lunwind -o "$fixture"
    frames+=("$fixture" "$size")
done
if [[ ${1:-} != --build-only ]]; then run_walk "$out/lib" "${frames[0]}" "${frames[@]}"; fi
if [[ $arch == x86 || $arch == x86_64 ]]; then
    # The walk needs the .debug_frame of a separate file: first without one in
    # the image, then with one that describes only another procedure.
    split="$out/walk-split"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables -I"$out/include" \
        -DPTRACE_DEBUG_FRAME -DPTRACE_NATIVE_COMPANION tests/c-abi/test_ptrace.c \
        "tests/c-abi/${arch}_ptrace_frames.S" -L"$out/lib" "-Wl,-rpath-link,$out/lib" \
        -lunwind-ptrace "-lunwind-$arch" -lunwind -o "$split.full"
    objcopy --only-keep-debug "$split.full" "$split.debug"
    objcopy --strip-all --add-gnu-debuglink="$split.debug" "$split.full" "$split"
    printf '.cfi_sections .debug_frame\n.cfi_startproc\n.globl _start\n_start: nop\n.cfi_endproc\n' |
        "${CC:-cc}" -nostdlib -static -x assembler - -o "$out/other-frame"
    objcopy -O binary --only-section=.debug_frame --set-section-flags .debug_frame=alloc \
        "$out/other-frame" "$out/other-frame.bin"
    objcopy --add-section .debug_frame="$out/other-frame.bin" "$split" "$split-miss"
    if [[ ${1:-} != --build-only ]]; then
        run_walk "$out/lib" "$split"
        run_walk "$out/lib" "$split-miss"
        echo "PASS: $arch ptrace walk with .debug_frame in a separate file"
    fi
    for format in zlib zlib-gnu zstd; do
        objcopy --compress-debug-sections="$format" "$split.full" "$split-$format"
        readelf -SW "$split-$format" | grep -Eq '\.zdebug_frame|\.debug_frame .* C '
        if [[ ${1:-} != --build-only ]]; then
            run_walk "$out/lib" "$split-$format"
            echo "PASS: $arch ptrace walk with a compressed .debug_frame ($format)"
        fi
    done
    xz -c "$split.debug" >"$split.xz"
    objcopy --strip-all --add-section .gnu_debugdata="$split.xz" "$split.full" "$split-mini"
    if [[ ${1:-} != --build-only ]]; then
        run_walk "$out/lib" "$split-mini"
        echo "PASS: $arch ptrace walk with .debug_frame in MiniDebugInfo"
    fi
fi
# LSB Core 5.0 §10.6.2: byte 0 is the version, byte 3 the table encoding and bytes 8 to 11 the
# udata4 entry count. The records stay intact, so the walk must find them without the index.
# Arm uses .ARM.exidx instead.
damages=(version short missing)
[[ $arch == arm ]] && damages=()
objcopy=${OBJCOPY:-$("${CC:-cc}" -print-prog-name=objcopy)}
# A count of 1 leaves out the frames of the walk.
one='\1\0\0\0'
[[ $arch == s390x ]] && one='\0\0\0\1'
for damage in "${damages[@]}"; do
    fixture="$out/walk-hdr-$damage"
    "$objcopy" --dump-section .eh_frame_hdr="$out/hdr.bin" "$out/walk-plain" "$fixture"
    case "$damage" in
        version) printf '\2' | dd of="$out/hdr.bin" bs=1 conv=notrunc status=none ;;
        short) printf '%b' "$one" | dd of="$out/hdr.bin" bs=1 seek=8 conv=notrunc status=none ;;
        missing) printf '\377' | dd of="$out/hdr.bin" bs=1 seek=3 conv=notrunc status=none ;;
    esac
    "$objcopy" --update-section .eh_frame_hdr="$out/hdr.bin" "$fixture"
    if [[ ${1:-} != --build-only ]]; then
        run_walk "$out/lib" "$fixture"
        echo "PASS: $arch ptrace walk with a damaged .eh_frame_hdr ($damage)"
    fi
done
if [[ $arch == x86 ]]; then
    fixture="$out/short-regset"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -I"$out/include" \
        tests/c-abi/test_x86_short_regset.c -L"$out/lib" "-Wl,-rpath-link,$out/lib" \
        -lunwind-ptrace -o "$fixture"
    if [[ ${1:-} != --build-only ]]; then run_walk "$out/lib" "$fixture"; fi
fi
if [[ $arch == riscv ]]; then
    fixture="$out/ptrace-vector"
    "${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -DPTRACE_VECTOR -I"$out/include" \
        tests/c-abi/test_riscv_remote.c -L"$out/lib" "-Wl,-rpath-link,$out/lib" \
        -lunwind-ptrace -lunwind-riscv -o "$fixture"
    if [[ ${1:-} != --build-only ]]; then run_walk "$out/lib" "$fixture"; fi
fi
if [[ $arch == aarch64 ]]; then
    fixture="$out/ptrace-headers"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -I"$out/include" \
        tests/c-abi/test_aarch64_ptrace_headers.c -L"$out/lib" "-Wl,-rpath-link,$out/lib" \
        -lunwind-ptrace -o "$fixture"
    if [[ ${1:-} != --build-only ]]; then run_walk "$out/lib" "$fixture"; fi
    fixture="$out/ptrace-sve"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -I"$out/include" \
        tests/c-abi/test_aarch64_ptrace_sve.c -L"$out/lib" "-Wl,-rpath-link,$out/lib" \
        -lunwind-ptrace -lunwind-aarch64 -lunwind -o "$fixture"
    if [[ ${1:-} != --build-only ]]; then
        run_walk "$out/lib" "$fixture"
    fi
fi
if [[ $arch == x86_64 && $target == "$host" && -z ${PTRACE_RUNNER:-} && ${1:-} != --build-only ]]; then
    # Distinct inodes keep dlopen from sharing a single image.
    fixture="$out/walk-dsos"
    cc_dso=("${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror tests/c-abi/test_ptrace_dsos.c)
    "${cc_dso[@]}" -fPIC -shared -DSHARED -fasynchronous-unwind-tables \
        -fomit-frame-pointer -fno-optimize-sibling-calls -o "$out/frame.so"
    "${cc_dso[@]}" -I"$out/include" -L"$out/lib" "-Wl,-rpath-link,$out/lib" \
        -lunwind-ptrace -lunwind-x86_64 -lunwind -ldl -pthread -o "$fixture"
    frames=()
    for i in {1..16}; do
        cp "$out/frame.so" "$out/frame-$i.so"
        frames+=("$out/frame-$i.so")
    done
    LD_LIBRARY_PATH="$out/lib" timeout 30 "$fixture" "${frames[@]}"
    if [[ -n $ref ]]; then
        LD_LIBRARY_PATH="$ref" timeout 30 "$fixture" "${frames[@]}"
    fi
fi
