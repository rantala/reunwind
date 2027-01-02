#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Cross-build libunwind's shared libraries for the REF_*_NATIVE_LIBDIR comparisons.
#
# Usage: scripts/build-reference.sh <arch> <build-dir>
#   arch: aarch64, arm, loongarch64, ppc64, ppc64le, riscv, s390x or x86
#
# Prints nothing on success. The libraries are in <build-dir>/src. Needs Meson, Ninja and
# the C and C++ cross compilers. CC overrides the compiler (one command without options),
# CXX the C++ compiler (default: CC with g++ for gcc and clang++ for clang), and
# CROSS_PREFIX the prefix of the binutils.
set -euo pipefail

if (($# != 2)); then
    sed -n '5,13p' "$0" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
arch=$1
out=$2
endian=little
options=()
case "$arch" in
    aarch64) prefix=aarch64-linux-gnu- cpu=aarch64 ;;
    arm) prefix=arm-linux-gnueabihf- cpu=arm ;;
    loongarch64) prefix=loongarch64-linux-gnu- cpu=loongarch64 ;;
    ppc64) prefix=powerpc64-linux-gnu- cpu=ppc64 endian=big ;;
    ppc64le) prefix=powerpc64le-linux-gnu- cpu=ppc64 arch=ppc64 ;;
    riscv) prefix=riscv64-linux-gnu- cpu=riscv64 ;;
    s390x) prefix=s390x-linux-gnu- cpu=s390x endian=big ;;
    # An assertion in libunwind stops test_x86_remote.
    x86) prefix=i686-linux-gnu- cpu=x86 options=(-Db_ndebug=true) ;;
    *)
        echo "Unsupported architecture: $arch" >&2
        exit 2
        ;;
esac
if [[ ! -f "$root/vendor/libunwind/meson.build" ]]; then
    echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
    exit 1
fi
prefix=${CROSS_PREFIX:-$prefix}
cc=${CC:-${prefix}gcc}
if [[ -n ${CXX:-} ]]; then
    cxx=$CXX
else
    # Only in the file name: a directory can have gcc in its name, too.
    name=${cc##*/}
    cxx=${name/gcc/g++}
    [[ $cxx != *clang* ]] || cxx=${cxx/clang/clang++}
    cxx=${cc%"$name"}$cxx
fi
unset CC CXX
# Meson ignores new options and compilers in a directory that it has configured.
[[ ! -f $out/meson-private/coredata.dat ]] || rm -rf "$out"
mkdir -p "$out"
cat >"$out/cross.ini" <<END
[binaries]
c = '$cc'
cpp = '$cxx'
ar = '${prefix}ar'
strip = '${prefix}strip'
[host_machine]
system = 'linux'
cpu_family = '$cpu'
cpu = '$cpu'
endian = '$endian'
END
log="$out/build.log"
if ! {
    meson setup "$out" "$root/vendor/libunwind" --cross-file "$out/cross.ini" \
        -Ddocumentation=disabled -Ddebug_frame=enabled -Dptrace=enabled \
        -Dcoredump=enabled "${options[@]}" &&
        ninja -C "$out" src/libunwind.so.11.0.0 "src/libunwind-$arch.so.11.0.0" \
            src/libunwind-ptrace.so.0.0.0 src/libunwind-coredump.so.0.1.0
} >"$log" 2>&1; then
    cat "$log" >&2
    exit 1
fi
