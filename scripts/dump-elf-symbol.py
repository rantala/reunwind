#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

"""Dump raw bytes for a defined ELF dynamic symbol (e.g. _UPT_reg_offset)."""

from __future__ import annotations

import struct
import sys


def u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def shdr_offset_size_link(data: bytes, sh: int) -> tuple[int, int, int]:
    if data[4] == 1:
        return u32(data, sh + 0x10), u32(data, sh + 0x14), u32(data, sh + 0x18)
    return u64(data, sh + 0x18), u64(data, sh + 0x20), u32(data, sh + 0x28)


def vaddr_to_offset(data: bytes, vaddr: int) -> int | None:
    if data[4] == 1:
        e_phoff, e_phentsize, e_phnum = u32(data, 0x1C), u16(data, 0x2A), u16(data, 0x2C)
        for i in range(e_phnum):
            ph = e_phoff + i * e_phentsize
            if u32(data, ph) != 1:
                continue
            p_offset, p_vaddr, p_filesz = u32(data, ph + 4), u32(data, ph + 8), u32(data, ph + 0x10)
            if p_vaddr <= vaddr < p_vaddr + p_filesz:
                return p_offset + (vaddr - p_vaddr)
    else:
        e_phoff, e_phentsize, e_phnum = u64(data, 0x20), u16(data, 0x36), u16(data, 0x38)
        for i in range(e_phnum):
            ph = e_phoff + i * e_phentsize
            if u32(data, ph) != 1:
                continue
            p_offset, p_vaddr, p_filesz = u64(data, ph + 8), u64(data, ph + 0x10), u64(data, ph + 0x28)
            if p_vaddr <= vaddr < p_vaddr + p_filesz:
                return p_offset + (vaddr - p_vaddr)
    return None


def find_symbol(data: bytes, name: bytes) -> tuple[int, int]:
    if data[:4] != b"\x7fELF":
        raise SystemExit("not an ELF file")
    if data[4] == 1:
        e_shoff, e_shentsize, e_shnum, e_shstrndx = (
            u32(data, 0x20),
            u16(data, 0x2E),
            u16(data, 0x30),
            u16(data, 0x32),
        )
        sym_ent = 16
    elif data[4] == 2:
        e_shoff, e_shentsize, e_shnum, e_shstrndx = (
            u64(data, 0x28),
            u16(data, 0x3A),
            u16(data, 0x3C),
            u16(data, 0x3E),
        )
        sym_ent = 24
    else:
        raise SystemExit("unknown ELF class")

    for shi in range(e_shnum):
        sh = e_shoff + shi * e_shentsize
        if u32(data, sh + 4) != 2:  # SHT_SYMTAB
            continue
        sym_off, sym_size, sh_link = shdr_offset_size_link(data, sh)
        link = e_shoff + sh_link * e_shentsize
        str_off, str_size, _ = shdr_offset_size_link(data, link)
        strtab = data[str_off : str_off + str_size]
        for off in range(0, sym_size, sym_ent):
            so = sym_off + off
            st_name = u32(data, so)
            if data[4] == 1:
                st_value = u32(data, so + 4)
                st_size = u32(data, so + 8)
                st_info = data[so + 12]
            else:
                st_info = data[so + 4]
                st_value = u64(data, so + 8)
                st_size = u64(data, so + 16)
            if st_name == 0 or st_value == 0:
                continue
            if st_info & 0x0F not in (0, 1):  # NOTYPE or OBJECT
                continue
            end = strtab.find(b"\0", st_name)
            if end < 0 or strtab[st_name:end] != name:
                continue
            return st_value, st_size
    raise SystemExit(f"symbol {name.decode()} not found")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} ELF.so symbol_name")
    path = sys.argv[1]
    sym = sys.argv[2].encode()
    with open(path, "rb") as f:
        blob = f.read()
    value, size = find_symbol(blob, sym)
    file_off = vaddr_to_offset(blob, value)
    if file_off is None:
        raise SystemExit(f"{path}: cannot map {sym.decode()} at {value:#x}")
    sys.stdout.buffer.write(blob[file_off : file_off + size])


if __name__ == "__main__":
    main()