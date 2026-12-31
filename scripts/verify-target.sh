#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Run every check that an x86-64 host can do for one cross-built target.
#
# Usage: scripts/verify-target.sh <arch>             under QEMU user mode
#        scripts/verify-target.sh <arch> --vm GUEST  on the kernel of a qemu-vm.sh guest
#   arch: aarch64, arm, loongarch64, riscv, s390x or x86
#
# Without --vm: Clippy for the target, the header, C ABI, setjmp and remote verifiers, and the
# ptrace and coredump libraries. Only x86 also runs these, and needs an i386 glibc for it.
# With --vm: the C ABI, ptrace and coredump verifiers on kernel signal frames, a live tracee and
# kernel core files. The guest must be prepared. The script starts and stops it.
#
# Both compare with libunwind, except on loongarch64, where libunwind can loop.
# LOONGARCH64_CC names the LoongArch64 compiler, as in docs/native-targets.md.
set -euo pipefail

usage() {
    sed -n '7,9p' "$0" >&2
    exit 2
}
(($# == 1)) || [[ $# == 3 && $2 == --vm ]] || usage
arch=$1
guest=${3:-}
cd "$(dirname "$0")/.."
root=$PWD
case "$arch" in
    aarch64) triplet=aarch64-linux-gnu target=aarch64-unknown-linux-gnu qemu=qemu-aarch64 ;;
    arm) triplet=arm-linux-gnueabihf target=armv7-unknown-linux-gnueabihf qemu=qemu-arm ;;
    loongarch64) triplet=loongarch64-linux-gnu target=loongarch64-unknown-linux-gnu qemu=qemu-loongarch64 ;;
    riscv) triplet=riscv64-linux-gnu target=riscv64gc-unknown-linux-gnu qemu=qemu-riscv64 ;;
    s390x) triplet=s390x-linux-gnu target=s390x-unknown-linux-gnu qemu=qemu-s390x ;;
    x86) triplet=i686-linux-gnu target=i686-unknown-linux-gnu qemu=qemu-i386 ;;
    *) usage ;;
esac
cc=$triplet-gcc
[[ $arch != loongarch64 ]] || cc=${LOONGARCH64_CC:-$cc}
for tool in "$cc" "$qemu" rg abidw llvm-objcopy meson ninja; do
    command -v "$tool" >/dev/null || {
        echo "verify-target.sh: $tool not found" >&2
        exit 1
    }
done
if [[ ! -f vendor/libunwind/meson.build ]] || [[ $arch != loongarch64 && ! -e vendor/libunwind/.git ]]; then
    echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
    exit 1
fi
export DEBUGINFOD_URLS=
name=${target//-/_}
export "CARGO_TARGET_${name^^}_LINKER=$cc" "CC_$name=$cc"
# The Rust target selects LLD, which GCC 14 for LoongArch64 does not accept.
[[ $arch != loongarch64 ]] || export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Clinker-flavor=gcc"
target_dir=${CARGO_TARGET_DIR:-$root/target}
mkdir -p "$target_dir"
target_dir=$(realpath "$target_dir")

step() { printf '\n==> %s: %s\n' "$arch" "$*"; }

ref=
ref_root=
pin=
need_ref=0
if [[ $arch != loongarch64 ]]; then
    ref_root=$target_dir/reference-$arch
    pin=$(git -C vendor/libunwind rev-parse HEAD)
    if [[ ! -f $ref_root/pin || $(<"$ref_root/pin") != "$pin" ]]; then
        need_ref=1
    fi
    ref=$ref_root/src
    export "REF_${arch^^}_NATIVE_LIBDIR=$ref"
fi

if [[ -n $guest ]]; then
    vm=$target_dir/vm-$guest
    mkdir -p "$vm"
    ref_pid=
    ref_log=
    cleanup() {
        if [[ -n $ref_pid ]]; then
            kill "$ref_pid" 2>/dev/null || true
            wait "$ref_pid" 2>/dev/null || true
        fi
        [[ -z $ref_log ]] || rm -f "$ref_log"
        scripts/qemu-vm.sh stop "$guest"
    }
    trap cleanup EXIT
    if ((need_ref)); then
        step "build the pinned libunwind"
        ref_log=$(mktemp)
        scripts/build-reference.sh "$arch" "$ref_root" >"$ref_log" 2>&1 &
        ref_pid=$!
    fi
    scripts/qemu-vm.sh start "$guest" "$target_dir"
    if [[ -n $ref_pid ]]; then
        ref_rc=0
        wait "$ref_pid" || ref_rc=$?
        ref_pid=
        cat "$ref_log"
        rm -f "$ref_log"
        ref_log=
        ((ref_rc == 0)) || exit "$ref_rc"
        echo "$pin" >"$ref_root/pin"
    fi
    scripts/qemu-vm.sh link "$guest" "$vm/qemu"
    scripts/qemu-vm.sh link-runner "$guest" "$vm/runner"
    if [[ $arch == arm && $guest == aarch64 ]]; then
        step "32-bit Arm C ABI on the $guest kernel"
        ARM_QEMU=$vm/qemu ARM_COMPAT_RUNNER=$vm/runner scripts/verify-arm-native.sh
        echo "PASS: 32-bit Arm checks on the $guest kernel"
        exit
    fi
    # The guest has only BusyBox, so its kernel writes the core files.
    {
        head -n 2 "$vm/qemu"
        printf 'exec %q run %q -E PATH=/bin -E COREDUMP_CAPTURE_MODE=kernel -E REF_COREDUMP_LIBDIR=%q ' \
            "$root/scripts/qemu-vm.sh" "$guest" "$ref"
        # shellcheck disable=SC2016 # The guest's shell expands these.
        printf '%s\n' '/bin/sh -c '\''/bin/busybox --install -s /bin; exec /bin/sh "$1/run-fixtures"'\'' sh "$1"'
    } >"$vm/coredump-runner"
    chmod +x "$vm/coredump-runner"
    step "C ABI on the $guest kernel"
    env "${arch^^}_QEMU=$vm/qemu" ARM_COMPAT_RUNNER= "scripts/verify-$arch-native.sh"
    # A kernel with 64 KiB pages cannot run 32-bit programs.
    if [[ $guest == aarch64 ]] && rustup target list --installed | grep -Fxq armv7-unknown-linux-gnueabihf; then
        step "32-bit Arm C ABI on the $guest kernel"
        ARM_QEMU=$vm/qemu ARM_COMPAT_RUNNER=$vm/runner scripts/verify-arm-native.sh
    fi
    step "ptrace on the $guest kernel"
    CC=$cc PTRACE_TARGET=$target PTRACE_RUNNER=$vm/runner REF_PTRACE_LIBDIR=$ref \
        scripts/verify-ptrace-native.sh
    step "core files of the $guest kernel"
    CC=$cc COREDUMP_TARGET=$target COREDUMP_RUNNER=$vm/coredump-runner scripts/verify-coredump-native.sh
    echo "PASS: $arch checks on the $guest kernel"
    exit
fi

if ((need_ref)); then
    step "build the pinned libunwind"
    scripts/build-reference.sh "$arch" "$ref_root"
    echo "$pin" >"$ref_root/pin"
fi

step "Clippy"
cargo clippy --locked --target "$target" --all-targets \
    -p "reunwind-arch-$arch" -p "reunwind-common-$arch" -p reunwind-cabi-common \
    -p reunwind-core -p reunwind-dwarf -p reunwind-elf -p reunwind-os -p reunwind-ptrace \
    -p libunwind-cabi -p "libunwind-cabi-$arch" \
    -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi -- -D warnings
if [[ $arch != s390x ]]; then
    step "headers and cursor"
    "scripts/verify-$arch.sh"
fi
step "C ABI"
"scripts/verify-$arch-native.sh"
step "release C ABI"
REUNWIND_PROFILE=release RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Cforce-unwind-tables=yes" \
    "scripts/verify-$arch-native.sh"
step "setjmp"
CC=$cc SETJMP_TARGET=$target SETJMP_RUNNER="$qemu -L /usr/$triplet" scripts/verify-setjmp.sh
step "remote unwinding on this host"
scripts/verify-remote.sh "$arch"
mode=(--build-only)
if [[ $arch == x86 ]]; then
    [[ -e /lib/ld-linux.so.2 ]] || {
        echo "verify-target.sh: install an i386 glibc, such as libc6:i386" >&2
        exit 1
    }
    mode=()
fi
step "ptrace"
CC=$cc PTRACE_TARGET=$target REF_PTRACE_LIBDIR=$ref scripts/verify-ptrace-native.sh "${mode[@]}"
step "coredump"
CC=$cc COREDUMP_TARGET=$target REF_COREDUMP_LIBDIR=$ref scripts/verify-coredump-native.sh "${mode[@]}"
echo "PASS: $arch checks"
