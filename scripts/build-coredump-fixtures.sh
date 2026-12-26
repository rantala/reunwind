#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

# The caller stages include/ and lib/ and supplies the three static archives
# in link order (companion, generic, local).
arch=$1
out=$2
shift 2
fixture_arch=$arch
[[ $arch == riscv ]] && fixture_arch=riscv64
cc=("${CC:-cc}" -std=c11 -O1 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -funwind-tables -fasynchronous-unwind-tables)
fixture=tests/c-abi/coredump_registers.c
"${cc[@]}" -DCORE_CAPTURE "$fixture" "tests/c-abi/${fixture_arch}_ptrace_frames.S" -o "$out/capture"
# LSB Core 5.0 §10.6.2: byte 0 of .eh_frame_hdr is the version. The records stay intact.
# An unknown version leaves the companion library only the section to search. Arm
# uses .ARM.exidx instead.
if [[ $arch != arm ]]; then
    objcopy=${OBJCOPY:-$("${CC:-cc}" -print-prog-name=objcopy)}
    "$objcopy" --dump-section .eh_frame_hdr="$out/hdr.bin" "$out/capture" "$out/capture-hdr"
    printf '\2' | dd of="$out/hdr.bin" bs=1 conv=notrunc status=none
    "$objcopy" --update-section .eh_frame_hdr="$out/hdr.bin" "$out/capture-hdr"
fi
if [[ $arch == aarch64 ]]; then
    "${cc[@]}" -DCORE_CAPTURE -DPTRACE_SIGNED_RA -mbranch-protection=pac-ret "$fixture" \
        tests/c-abi/aarch64_ptrace_frames.S -o "$out/capture-signed"
fi
"${cc[@]}" -I"$out/include" "$fixture" -L"$out/lib" -Wl,-rpath-link,"$out/lib" \
    -lunwind-coredump "-lunwind-$arch" -lunwind -o "$out/walk"
"${cc[@]}" -I"$out/include" "$fixture" "$@" -o "$out/static-walk"
"${cc[@]}" -I"$out/include" tests/c-abi/coredump_memory.c -L"$out/lib" -Wl,-rpath-link,"$out/lib" \
    -lunwind-coredump "-lunwind-$arch" -lunwind -o "$out/check-memory"
cp scripts/run-coredump-native.sh "$out/run-fixtures"
echo "$arch" >"$out/arch"
