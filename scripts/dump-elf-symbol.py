#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

"""Dump raw bytes for a defined ELF dynamic symbol (e.g. _UPT_reg_offset)."""

from __future__ import annotations

import struct
import sys


def endian_prefix(data: bytes) -> str:
    if len(data) < 6 or data[:4] != b"\x7fELF":
        raise SystemExit("not an ELF file")
    if data[5] == 1:
        return "<"
    if data[5] == 2:
        return ">"
    raise SystemExit("unknown ELF endianness")


def u16(data: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(f"{endian}H", data, off)[0]


def u32(data: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(f"{endian}I", data, off)[0]


def u64(data: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(f"{endian}Q", data, off)[0]


def shdr_fields(data: bytes, sh: int, endian: str) -> tuple[int, int, int, int]:
    if data[4] == 1:
        return (
            u32(data, sh + 0x10, endian),
            u32(data, sh + 0x14, endian),
            u32(data, sh + 0x18, endian),
            u32(data, sh + 0x24, endian),
        )
    return (
        u64(data, sh + 0x18, endian),
        u64(data, sh + 0x20, endian),
        u32(data, sh + 0x28, endian),
        u64(data, sh + 0x38, endian),
    )


def vaddr_to_offset(data: bytes, vaddr: int) -> int | None:
    endian = endian_prefix(data)
    if data[4] == 1:
        e_phoff = u32(data, 0x1C, endian)
        e_phentsize = u16(data, 0x2A, endian)
        e_phnum = u16(data, 0x2C, endian)
        for i in range(e_phnum):
            ph = e_phoff + i * e_phentsize
            if u32(data, ph, endian) != 1:
                continue
            p_offset = u32(data, ph + 4, endian)
            p_vaddr = u32(data, ph + 8, endian)
            p_filesz = u32(data, ph + 0x10, endian)
            if p_vaddr <= vaddr < p_vaddr + p_filesz:
                return p_offset + (vaddr - p_vaddr)
    else:
        e_phoff = u64(data, 0x20, endian)
        e_phentsize = u16(data, 0x36, endian)
        e_phnum = u16(data, 0x38, endian)
        for i in range(e_phnum):
            ph = e_phoff + i * e_phentsize
            if u32(data, ph, endian) != 1:
                continue
            p_offset = u64(data, ph + 8, endian)
            p_vaddr = u64(data, ph + 0x10, endian)
            p_filesz = u64(data, ph + 0x28, endian)
            if p_vaddr <= vaddr < p_vaddr + p_filesz:
                return p_offset + (vaddr - p_vaddr)
    return None


def find_symbol(data: bytes, name: bytes) -> tuple[int, int]:
    endian = endian_prefix(data)
    if data[4] == 1:
        if len(data) < 52:
            raise SystemExit("truncated ELF32 header")
        e_shoff = u32(data, 0x20, endian)
        e_shentsize = u16(data, 0x2E, endian)
        e_shnum = u16(data, 0x30, endian)
        default_sym_ent = 16
    elif data[4] == 2:
        if len(data) < 64:
            raise SystemExit("truncated ELF64 header")
        e_shoff = u64(data, 0x28, endian)
        e_shentsize = u16(data, 0x3A, endian)
        e_shnum = u16(data, 0x3C, endian)
        default_sym_ent = 24
    else:
        raise SystemExit("unknown ELF class")

    # Prefer SHT_DYNSYM (11) so stripped shared objects work, then fall back to SHT_SYMTAB (2).
    for wanted_type in (11, 2):
        for shi in range(e_shnum):
            sh = e_shoff + shi * e_shentsize
            if u32(data, sh + 4, endian) != wanted_type:
                continue
            sym_off, sym_size, sh_link, sh_entsize = shdr_fields(data, sh, endian)
            if sh_link >= e_shnum:
                continue
            sym_ent = sh_entsize or default_sym_ent
            if sym_ent < default_sym_ent:
                continue
            link = e_shoff + sh_link * e_shentsize
            str_off, str_size, _, _ = shdr_fields(data, link, endian)
            strtab = data[str_off : str_off + str_size]
            for off in range(0, sym_size - (sym_size % sym_ent), sym_ent):
                so = sym_off + off
                st_name = u32(data, so, endian)
                if data[4] == 1:
                    st_value = u32(data, so + 4, endian)
                    st_size = u32(data, so + 8, endian)
                    st_info = data[so + 12]
                    st_shndx = u16(data, so + 14, endian)
                else:
                    st_info = data[so + 4]
                    st_shndx = u16(data, so + 6, endian)
                    st_value = u64(data, so + 8, endian)
                    st_size = u64(data, so + 16, endian)
                if st_name == 0 or st_shndx == 0:  # unnamed or SHN_UNDEF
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
