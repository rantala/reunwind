#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail
cd "$(dirname "$0")/.."
for cc in gcc musl-gcc; do
    target=x86_64-unknown-linux-gnu
    if [[ $cc == musl-gcc ]]; then target=x86_64-unknown-linux-musl; fi
    cargo build --release --locked --target "$target" -p libunwind-cabi
    out="$(realpath "${CARGO_TARGET_DIR:-target}")/$target/release"
    scripts/stage-headers.sh "$out/include"
    "$cc" -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -Wl,--eh-frame-hdr -DEXTENDED_SECTIONS \
        -I"$out/include" tests/c-abi/test_sigprof.c "$out/libunwind.a" -ldl -pthread \
        -o "$out/check-extended"
    "$cc" -O2 -shared -fPIC -fomit-frame-pointer -fasynchronous-unwind-tables \
        -fno-optimize-sibling-calls -Wl,--eh-frame-hdr tests/c-abi/unlinked.c -o "$out/extended.so"
    python3 - "$out/extended.so" <<'PY'
from pathlib import Path
import struct
import sys

# System V gABI Ch. 4. Move the section table to EOF, extend it with
# SHT_NULL entries, and place the true count and shstrndx in section zero.
file = Path(sys.argv[1])
data = bytearray(file.read_bytes())
offset, = struct.unpack_from('<Q', data, 40)
size, count, strings = struct.unpack_from('<HHH', data, 58)
assert size == 64 and 0 < strings < count
table = data[offset:offset + size * count]
table.extend(bytes((65299 - count) * size))
struct.pack_into('<QI', table, 32, 65299, strings)
data.extend(bytes(-len(data) % 8))
struct.pack_into('<Q', data, 40, len(data))
struct.pack_into('<HH', data, 60, 0, 0xffff)
data.extend(table)
file.write_bytes(data)

# System V gABI Ch. 4–5. Like BOLT, put the program header table in
# a later PT_LOAD with matching file and virtual offsets. Erase the
# original table and relocate PT_PHDR if the linker emitted one.
PT_LOAD, PT_PHDR, PF_R = 1, 6, 4
# LSB Core 5.0 §§10.6.2, 11.2. The table still fits in its file extent even
# when the advertised memory extent runs beyond the object.
PT_GNU_EH_FRAME = 0x6474e550
start, = struct.unpack_from('<Q', data, 32)
stride, number = struct.unpack_from('<HH', data, 54)
assert stride == 56
headers = data[start:start + number * stride]
data[start:start + len(headers)] = bytes(len(headers))
data.extend(bytes(-len(data) % 4096))
pos = len(data)
length = len(headers) + stride
for i in range(0, len(headers), stride):
    kind, _, _, va, _, _, memsz, _ = struct.unpack_from('<II6Q', headers, i)
    if kind == PT_LOAD:
        assert va + memsz <= pos
    elif kind == PT_PHDR:
        struct.pack_into('<5Q', headers, i + 8, pos, pos, pos, length, length)
    elif kind == PT_GNU_EH_FRAME:
        struct.pack_into('<Q', headers, i + 40, 2**64 - 1)
headers.extend(struct.pack('<II6Q', PT_LOAD, PF_R, pos, pos, pos, length, length, 4096))
struct.pack_into('<Q', data, 32, pos)
struct.pack_into('<H', data, 56, number + 1)
file.with_name('late-phdr.so').write_bytes(data + headers)
PY
    "$out/check-extended" "$out/extended.so"
    if [[ $cc == gcc ]]; then
        # Also require _dl_find_object to work with /proc unavailable.
        "$cc" -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -Wl,--eh-frame-hdr \
            -I"$out/include" tests/c-abi/test_sigprof.c "$out/libunwind.a" -ldl -pthread \
            -o "$out/check-loader"
        cp "$out/late-phdr.so" "$out/loader.so"
        "$out/check-loader" "$out/loader.so"
    fi
    "$out/check-extended" "$out/late-phdr.so"
    echo "PASS: extended ELF sections and relocated program headers ($cc)"
done
