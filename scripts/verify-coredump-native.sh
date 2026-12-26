#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

cd "$(dirname "$0")/.."
target=${COREDUMP_TARGET:-$(rustc -vV | sed -n 's/^host: //p')}
case "$target" in
    x86_64-*) arch=x86_64 ;;
    i686-*) arch=x86 ;;
    aarch64-*) arch=aarch64 ;;
    armv7-*) arch=arm ;;
    riscv64gc-*) arch=riscv ;;
    s390x-*) arch=s390x ;;
    loongarch64-*) arch=loongarch64 ;;
    *)
        echo "Unsupported native target: $target" >&2; exit 1
        ;;
esac
cargo build --target "$target" --locked -p libunwind-coredump-cabi -p libunwind-cabi -p "libunwind-cabi-$arch"
build=$(realpath "${CARGO_TARGET_DIR:-target}")/"$target"/debug
out=$(realpath "${CARGO_TARGET_DIR:-target}")/coredump-native/"$arch"
mkdir -p "$out/lib"
scripts/stage-headers.sh "$out/include"
for name in unwind "unwind-$arch" unwind-coredump; do
    abi=11
    [[ $name == unwind-coredump ]] && abi=0
    cp "$build/lib${name//-/_}.so" "$out/lib/lib$name.so.$abi"
    ln -sfn "lib$name.so.$abi" "$out/lib/lib$name.so"
done
so="$out/lib/libunwind-coredump.so.0"
scripts/check-symbols.sh "--coredump-$arch" "$so"
needed=$(readelf -d "$so")
expected=(libunwind.so.11 "libunwind-$arch.so.11")
# The pinned armhf companions resolve the EHABI personality routines from libgcc_s.
[[ $arch == arm ]] && expected+=(libgcc_s.so.1)
for lib in "${expected[@]}"; do
    grep -Fq "Shared library: [$lib]" <<<"$needed"
done
abi_dir="vendor/libunwind/src/abi/$arch/linux-gnu"
[[ $arch == riscv ]] && abi_dir="$abi_dir/64"
if command -v abidw >/dev/null; then
    scripts/check-native-abi.sh "$abi_dir/libunwind-coredump.abi" "$so" "$out/core.abi"
else
    echo "SKIP: $arch coredump ABI comparison (abidw unavailable)"
fi
scripts/build-coredump-fixtures.sh "$arch" "$out" "$build/libunwind_coredump.a" \
    "$build/libunwind_$arch.a" "$build/libunwind.a"
[[ ${1:-} == --build-only ]] && exit 0
if [[ -n ${COREDUMP_RUNNER:-} ]]; then exec "$COREDUMP_RUNNER" "$out"; fi
exec "$out/run-fixtures"
