#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

# Check libunwind-setjmp for one target and run its C fixtures.
# Environment: SETJMP_TARGET (Rust target, default: host), CC (its C compiler),
# SETJMP_RUNNER (command that runs its programs, such as "qemu-aarch64 -L <sysroot>"),
# REUNWIND_PROFILE (debug or release, default: debug).
cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
target=${SETJMP_TARGET:-$host}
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
flags=()
if [[ $target == x86_64-*-musl ]]; then
    cc=${CC:-musl-gcc}
    # musl-gcc does not ask the linker for the .eh_frame index.
    # The fixture's stale-frame check fails with the functions of musl itself.
    flags=(-Wl,--eh-frame-hdr -DUNWIND_LONGJMP)
    # Rust links musl statically by default, and then it cannot build shared libraries.
    export RUSTFLAGS="${RUSTFLAGS:-} -Ctarget-feature=-crt-static"
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$cc"
elif [[ $target == *-musl* ]]; then
    echo "Unsupported musl target $target" >&2
    exit 1
else
    cc=${CC:-cc}
fi
profile=${REUNWIND_PROFILE:-debug}
cargo_args=()
if [[ $profile == release ]]; then
    cargo_args=(--release)
    export RUSTFLAGS="${RUSTFLAGS:-} -Cforce-unwind-tables=yes"
elif [[ $profile != debug ]]; then
    echo "Unsupported REUNWIND_PROFILE $profile" >&2
    exit 1
fi
if [[ ! -f vendor/libunwind/meson.build ]]; then
    echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
    exit 1
fi
cargo build --locked --target "$target" "${cargo_args[@]}" -p libunwind-setjmp-cabi -p libunwind-cabi -p "libunwind-cabi-$arch"
build=$(realpath "${CARGO_TARGET_DIR:-target}")/$target/$profile
out=$(realpath "${CARGO_TARGET_DIR:-target}")/setjmp/$target
mkdir -p "$out/lib" "$out/upstream-test-include"
# Upstream tests include "compiler.h"; expose only that file, not upstream's private headers.
cp vendor/libunwind/include/compiler.h "$out/upstream-test-include/"
for name in unwind "unwind-$arch" unwind-setjmp; do
    abi=11
    [[ $name == unwind-setjmp ]] && abi=0
    cp "$build/lib${name//-/_}.so" "$out/lib/lib$name.so.$abi"
    ln -sfn "lib$name.so.$abi" "$out/lib/lib$name.so"
done
so="$out/lib/libunwind-setjmp.so.0"
if [[ $target == *-musl ]]; then
    scripts/check-symbols.sh --setjmp-musl "$so"
else
    scripts/check-symbols.sh "--setjmp-$arch" "$so"
    abi_dir="vendor/libunwind/src/abi/$arch/linux-gnu"
    [[ $arch == riscv ]] && abi_dir="$abi_dir/64"
    if command -v abidw >/dev/null; then
        scripts/check-native-abi.sh "$abi_dir/libunwind-setjmp.abi" "$so" "$out/setjmp.abi"
    else
        echo "SKIP: $arch setjmp ABI comparison (abidw unavailable)"
    fi
fi
deps=$(readelf -d "$so")
for lib in libunwind.so.11 "libunwind-$arch.so.11"; do
    grep -Fq "Shared library: [$lib]" <<<"$deps"
done

read -r -a runner <<<"${SETJMP_RUNNER:-}"
# shellcheck disable=SC2054 # The commas belong to linker arguments.
shared=(-L"$out/lib" -Wl,--disable-new-dtags "-Wl,-rpath,$out/lib" "-Wl,-rpath-link,$out/lib"
    -Wl,--push-state,--no-as-needed -lunwind-setjmp -Wl,--pop-state)
static=(-static "$build/libunwind_setjmp.a" "$build/libunwind.a")
for link in shared static; do
    declare -n libs=$link
    for opt in "-O0" "-O2" "-O2 -fomit-frame-pointer"; do
        read -r -a opt_flags <<<"$opt"
        suffix=${opt// /}
        fixture="$out/setjmp-$link$suffix"
        "$cc" -std=c11 "${opt_flags[@]}" -Wall -Wextra -Werror -Wno-clobbered -fasynchronous-unwind-tables \
            "${flags[@]}" tests/c-abi/test_setjmp.c "${libs[@]}" -pthread -o "$fixture"
        timeout 60 "${runner[@]}" "$fixture"
        "$cc" "${opt_flags[@]}" -fasynchronous-unwind-tables "${flags[@]}" -D_GNU_SOURCE -I"$out/upstream-test-include" \
            vendor/libunwind/tests/test-setjmp.c "${libs[@]}" -o "$fixture-upstream"
        timeout 60 "${runner[@]}" "$fixture-upstream"
        echo "PASS: $target $link$suffix upstream test-setjmp"
    done
done
echo "PASS: $target libunwind-setjmp"
