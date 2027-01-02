#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>
# Cross-build perf for a PPC64 guest with the pinned native libunwind.
set -euo pipefail

guest=${2:-ppc64le}
if (($# < 1 || $# > 2)) || [[ ! -f $1/tools/perf/Makefile || ($guest != ppc64 && $guest != ppc64le) ]]; then
    echo "Usage: $0 <linux-tree> [ppc64le|ppc64]" >&2
    exit 2
fi
linux=$(realpath "$1")
cd "$(dirname "$0")/.."
triple=powerpc64${guest#ppc64}-linux-gnu
dest=$(realpath -m "${QEMU_VM_DIR:-$PWD/target/qemu-vm}/$guest/perf")
lib=$dest/root/usr/lib/$triple
if [[ ! -f $lib/libelf.so ]]; then
    echo "Run scripts/qemu-vm.sh prepare $guest first" >&2
    exit 1
fi

scripts/build-reference.sh "$guest" "$dest/ref"
mkdir -p "$dest/include" "$dest/out"
cp "$dest/ref/include/api/"libunwind{,-common}.h \
    vendor/libunwind/include/api/libunwind-{ppc64,dynamic}.h "$dest/include/"
ln -sfn ref/src "$dest/lib"

# Keep perf's feature probes and the final link on the same target libraries.
export PKG_CONFIG_LIBDIR="$lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR="$dest/root"
export C_INCLUDE_PATH="$dest/root/usr/include" LDFLAGS="-L$lib -Wl,-rpath-link,$lib"
make -s -C "$linux/tools/perf" O="$dest/out" -j"$(nproc)" ARCH=powerpc \
    CROSS_COMPILE="$triple-" LIBUNWIND=1 LIBUNWIND_DIR="$dest" \
    NO_RUST=1 BUILD_BPF_SKEL=0 NO_LIBPYTHON=1 NO_LIBPERL=1 NO_JEVENTS=1 \
    NO_LIBTRACEEVENT=1 EXTRA_CFLAGS=-Wno-error=int-conversion WERROR=0
readelf -d "$dest/out/perf" | grep -F 'Shared library: [libunwind-ppc64.so.11]'
