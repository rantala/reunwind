#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Build the container workload tests/perf/container_app.c for verify-perf-container.sh
# and verify-container-replay.sh.
#
#   scripts/build-container-app.sh <dir> <build-name> <compiler> [flags...]
#
# Writes <dir>/app/app, <dir>/app/libwork.so and the library's separate debuginfo below
# <dir>/usr/lib/debug/.build-id. The library itself has no symbol table.
set -euo pipefail

if [ $# -lt 3 ]; then
    echo "Usage: $0 <dir> <build-name> <compiler> [flags...]" >&2
    exit 2
fi
dir=$1 name=$2 cc=$3
shift 3
src=$(cd "$(dirname "$0")/.." && pwd)/tests/perf
flags=(-std=gnu11 -O2 -g -Wall -Wextra -Werror -fomit-frame-pointer
    -fno-optimize-sibling-calls -fasynchronous-unwind-tables "-DBUILD=$name"
    -Wl,--eh-frame-hdr -Wl,--build-id "$@")
mkdir -p "$dir/app"
"$cc" "${flags[@]}" -fPIC -shared "$src/container_lib.c" -Wl,-soname,libwork.so \
    -o "$dir/app/libwork.so"
"$cc" "${flags[@]}" "$src/container_app.c" -L"$dir/app" -lwork -Wl,-rpath,/app \
    -o "$dir/app/app"
id=$(LC_ALL=C readelf -n "$dir/app/libwork.so" | sed -n 's/.*Build ID: //p')
debug=$dir/usr/lib/debug/.build-id/${id:0:2}
mkdir -p "$debug"
objcopy --only-keep-debug "$dir/app/libwork.so" "$debug/${id:2}.debug"
objcopy --strip-all "$dir/app/libwork.so"
