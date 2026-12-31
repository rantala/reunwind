# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
"""Generate seed corpora for the cargo-fuzz targets.

Run from the repository root: python3 fuzz/gen_seeds.py
Seeds are byte-for-byte inputs for the fuzz targets in fuzz/fuzz_targets/.
The OCaml 5 and libgcrypt seeds copy the CFI byte streams pinned in the
unit tests of crates/reunwind-dwarf/src/cfi.rs. The GCC and LLD seeds are
synthetic reproductions hand-built in the shape of those producers'
output; they are not captured producer bytes.
"""

import os
import struct

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def write(target, name, data):
    path = os.path.join(ROOT, target)
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, name), "wb") as out:
        out.write(bytes(data))


def cie_absptr(initial_insns, order="<"):
    # Version 1 CIE, augmentation "zR", code align 1, data align -8 (0x78),
    # return register 16, FDE encoding absptr (0), then initial instructions.
    body = b"\x00\x00\x00\x00" + bytes([1]) + b"zR\x00" + bytes([1, 0x78, 16, 1, 0])
    body += bytes(initial_insns)
    return struct.pack(order + "I", len(body)) + body


def fde_absptr(cie_field_addr, cie_addr, start, size, insns, aug=b"", order="<"):
    # cie_pointer is the distance back to the CIE (LSB Core 5.0 10.6.1.2).
    body = struct.pack(order + "IQQ", cie_field_addr - cie_addr, start, size)
    body += bytes([len(aug)]) + bytes(aug) + bytes(insns)
    return struct.pack(order + "I", len(body)) + body


def eh_frame(fdes, order="<"):
    cie = cie_absptr([0x0C, 0x07, 0x08, 0x90, 0x01], order)
    out = bytearray(cie)
    for start, size, insns in fdes:
        field_addr = len(out) + 4
        out += fde_absptr(field_addr, 0, start, size, insns, order=order)
    return out


def main():
    # --- LEB128 (DWARF 5 section 7.6) ---
    write("leb128", "zero", [0x00])
    write("leb128", "uleb-max", [0xFF] * 9 + [0x01])
    write("leb128", "sleb-min", [0x80] * 9 + [0x7F])
    write("leb128", "overflow-10th", [0xFF] * 9 + [0x02])
    write("leb128", "truncated", [0x80, 0x80, 0x80])
    write("leb128", "table-example", [0xE5, 0x8E, 0x26])

    # --- DW_EH_PE pointer decoding (LSB Core 5.0 10.5.1) ---
    # Byte 0 encoding, byte 1 selector (bit0: 8-byte, bit2: data base).
    write("eh_pe", "pcrel-sdata4", [0x1B, 0x05] + list(struct.pack("<i", 0x120)))
    write("eh_pe", "omit", [0xFF, 0x01])
    write("eh_pe", "datarel-indirect", [0xB3, 0x05] + list(struct.pack("<i", 16)) + [0] * 12 + list(struct.pack("<Q", 0xDEADBEEF)))
    write("eh_pe", "aligned-udata8", [0x54, 0x01, 0, 0] + list(struct.pack("<Q", 0x1234)))
    write("eh_pe", "bad-encoding", [0x77, 0x01, 1, 2, 3, 4])

    # --- .eh_frame_hdr binary search (LSB Core 5.0 10.6.2) ---
    def raw_table(entries, wide=False, order="<"):
        # Bit 0 selects 64-bit addresses, bit 1 big endian, bits 2..7
        # the count. Query the last entry independently of the payload.
        selector = (len(entries) << 2) | ((order == ">") << 1) | int(wide)
        query = entries[-1][0] if entries else 0
        prefix = struct.pack("<BBH", int(wide), selector, query)
        pair = order + ("qq" if wide else "ii")
        return prefix + b"".join(struct.pack(pair, *entry) for entry in entries)

    table = [(0x100, 0x800), (0x200, 0x840), (0x400, 0x880)]
    table64 = [(0x1000, 0x2000), (0x5000, 0x2100)]
    write("eh_frame_hdr", "sdata4-3-entries", raw_table(table))
    write("eh_frame_hdr", "sdata4-3-entries-be", raw_table(table, order=">"))
    write("eh_frame_hdr", "sdata8-2-entries", raw_table(table64, wide=True))
    write("eh_frame_hdr", "empty", raw_table([]))
    write("eh_frame_hdr", "truncated-entry", raw_table(table)[:-1])

    # A whole header and its records: version 1, pcrel|sdata4 pointer, udata4
    # count, datarel|sdata4 table. The target maps the input at 0x10000. LLD
    # drops the later record of a duplicate start from the index.
    def hdr_image(fdes, indexed, count=None, order="<"):
        frames = eh_frame(fdes, order)
        offsets, at = [], 4 + struct.unpack_from(order + "I", frames, 0)[0]
        while at < len(frames):
            offsets.append(at)
            at += 4 + struct.unpack_from(order + "I", frames, at)[0]
        size = 12 + 8 * len(indexed)
        out = bytearray([1, 0x1B, 0x03, 0x3B]) + struct.pack(order + "i", size - 4)
        out += struct.pack(order + "I", len(indexed) if count is None else count)
        for i in sorted(indexed, key=lambda i: fdes[i][0]):
            out += struct.pack(order + "ii", fdes[i][0] - 0x10000, size + offsets[i])
        return out + frames

    nested = [(0x1000, 0x100, [0x00]), (0x1040, 0x40, [0x00]), (0x1000, 0x140, [0x00])]
    write("eh_frame_hdr", "header-nested", hdr_image(nested, [0, 1]))
    write("eh_frame_hdr", "header-nested-be", hdr_image(nested, [0, 1], order=">"))
    write("eh_frame_hdr", "header-short-count", hdr_image(nested, [0, 1], 1))
    write("eh_frame_hdr", "header-long-count", hdr_image(nested, [0, 1], 0xFFFFFFFF))

    # --- CIE/FDE parsing ---
    # Synthetic reproduction of LLD's nested and duplicate-start layout;
    # not captured LLD output.
    write("cie_fde", "lld-nested-and-duplicate-start", eh_frame([
        (0x1000, 0x100, [0x00]),
        (0x1040, 0x40, [0x00]),  # nested inside the first FDE (LLD)
        (0x1000, 0x80, [0x00]),  # duplicate start (LLD)
    ]))
    write("cie_fde", "single-fde", eh_frame([(0x1000, 0x40, [0x41, 0x0E, 0x10, 0x00])]))
    # Minimal zRS CIE + FDE from the eh_frame unit tests.
    buf = bytearray(40)
    buf[0:4] = struct.pack("<I", 16)
    buf[8] = 1
    buf[9:13] = b"zRS\x00"
    buf[13] = 1
    buf[14] = 0x78
    buf[15] = 16
    buf[16] = 1
    buf[17] = 0x1B
    buf[18] = 0x0C
    buf[19] = 0x07
    buf[20:24] = struct.pack("<I", 16)
    buf[24:28] = struct.pack("<I", 24)
    buf[28:32] = struct.pack("<i", -0x1000)
    buf[32:36] = struct.pack("<i", 0x40)
    write("cie_fde", "zrs-pcrel", buf)
    write("cie_fde", "zero-terminator", [0, 0, 0, 0])
    write("cie_fde", "dwarf64-sentinel", [0xFF, 0xFF, 0xFF, 0xFF] + [0] * 16)
    write("cie_fde", "truncated-cie", cie_absptr([0x0C, 0x07])[:9])

    # --- CFI evaluator: raw programs (selector, CIE length, CIE, FDE) ---
    def raw(selector, cie, fde):
        return bytes([selector, len(cie)]) + bytes(cie) + bytes(fde)

    write("cfi_eval", "wire-single-fde", eh_frame([(0x1000, 0x40, [0x41, 0x0E, 0x10, 0x00])]))
    # OCaml 5 caml_c_call_stack_args: .cfi_escape def_cfa_expression rows with
    # def_cfa_offset while an expression rule is in force (cfi.rs test).
    write("cfi_eval", "ocaml5-cfi-escape", raw(0x02,
        [0x0C, 0x07, 0x08, 0x90, 0x01],
        [0x55, 0x0A, 0x0F, 0x05, 0x77, 0x08, 0x06, 0x23, 0x08, 0x43, 0x0F,
         0x05, 0x73, 0x08, 0x06, 0x23, 0x08, 0x51, 0x0E, 0x10, 0x51, 0x13,
         0x7E, 0x0B, 0x00]))
    # libgcrypt x86-64: def_cfa_register after def_cfa_expression reuses the
    # last offset (cfi.rs test).
    write("cfi_eval", "libgcrypt-def-cfa-register", raw(0x02,
        [0x0C, 0x07, 0x08, 0x90, 0x01],
        [0x41, 0x0E, 0x38, 0x41, 0x0D, 0x00, 0x41, 0x0F, 0x06, 0x77, 0x98,
         0x04, 0x06, 0x23, 0x38, 0x41, 0x0D, 0x07, 0x41, 0x0E, 0x30, 0x41,
         0x0F, 0x02, 0x77, 0x00, 0x41, 0x0E, 0x18, 0x41, 0x0D, 0x06]))
    # Synthetic reproduction of GCC RISC-V output: CIE opens with
    # def_cfa_register sp alone (offset zero). Not captured GCC bytes.
    write("cfi_eval", "gcc-riscv-def-cfa-register", raw(0x02,
        [0x0D, 0x02],
        [0x42, 0x0E, 0x10, 0x42, 0x81, 0x02]))
    # Synthetic reproduction of a GCC 15 RISC-V vector epilogue:
    # vector-register (column 96+) saves and restores around
    # advance_loc, with an oversized register column. Hand-built, not
    # captured GCC 15 output.
    write("cfi_eval", "gcc15-riscv-vector-epilogue", raw(0x02,
        [0x0C, 0x02, 0x00, 0x05, 0x60, 0x01],
        [0x44, 0x05, 0x60, 0x02, 0x05, 0x61, 0x04, 0x41, 0x06, 0x60,
         0x06, 0x61, 0x44, 0x0E, 0x00, 0x00]))
    write("cfi_eval", "remember-overflow", raw(0x02, [0x0C, 0x07, 0x08], [0x0A] * 16))
    # Synthetic reproduction of LLD's duplicate-start layout on the
    # cfi_eval wire format; not captured LLD output.
    write("cfi_eval", "lld-duplicate-start-wire", eh_frame([
        (0x1000, 0x100, [0x41, 0x0E, 0x10]),
        (0x1000, 0x80, [0x41, 0x0E, 0x20]),
        (0x1040, 0x40, [0x00]),
    ]))

    # --- DWARF expression evaluator (selector, program) ---
    write("expr_eval", "breg-deref-plus", [0, 0x77, 0x08, 0x06, 0x35, 0x22, 0x9F])
    write("expr_eval", "cfa-minus-16", [2, 0x40, 0x1C])
    write("expr_eval", "skip-self-loop", [0, 0x2F, 0xFD, 0xFF])
    write("expr_eval", "deref-size-3", [0, 0x38, 0x94, 0x03])
    write("expr_eval", "ocaml-breg-expression", [0, 0x77, 0x08, 0x06, 0x23, 0x08])
    write("expr_eval", "truncated-const", [0, 0x0A, 0x01])
    # AADWARF64 section 4.5: breg20 0 (salt), breg21 0 (addr),
    # DW_OP_AARCH64_operation (0xea), DW_SUB_OP_AARCH64_sign (0), Key IA (0),
    # lit1, plus, stack_value, with selector bit 3 enabling mock signing.
    write("expr_eval", "aarch64-sign-plus", [8, 0x84, 0x00, 0x85, 0x00, 0xEA, 0x00, 0x00, 0x31, 0x22, 0x9F])

    # --- ELF parser ---
    def elf64():
        image = bytearray(120)
        image[0:4] = b"\x7fELF"
        image[4:7] = bytes([2, 1, 1])
        struct.pack_into("<H", image, 16, 3)
        struct.pack_into("<I", image, 20, 1)
        struct.pack_into("<Q", image, 32, 64)
        struct.pack_into("<H", image, 52, 64)
        struct.pack_into("<H", image, 54, 56)
        struct.pack_into("<H", image, 56, 1)
        struct.pack_into("<I", image, 64, 1)
        struct.pack_into("<Q", image, 64 + 16, 0)
        struct.pack_into("<Q", image, 64 + 32, 120)
        return image

    def elf32():
        image = bytearray(84)
        image[0:4] = b"\x7fELF"
        image[4:7] = bytes([1, 1, 1])
        struct.pack_into("<H", image, 16, 3)
        struct.pack_into("<I", image, 20, 1)
        struct.pack_into("<I", image, 28, 52)
        struct.pack_into("<H", image, 40, 52)
        struct.pack_into("<H", image, 42, 32)
        struct.pack_into("<H", image, 44, 1)
        struct.pack_into("<I", image, 52, 1)
        struct.pack_into("<I", image, 52 + 8, 0)
        struct.pack_into("<I", image, 52 + 16, 84)
        return image

    def trailer(raw, bias=0):
        return struct.pack("<QQ", raw, bias)

    # ELF32 gABI Ch. 4 and AAELF32 "Symbol Values": a .text section with a
    # Thumb function at 0x1010 and a mapping symbol, looked up at 0x1012.
    def arm_thumb():
        names = b"\0thumb_function\0$t\0.text\0.symtab\0.strtab\0"
        symbols = bytes(16)
        for name, value, size, info in [
            (b"$t\0", 0x1010, 0, 0),
            (b"thumb_function\0", 0x1011, 8, 0x12),
        ]:
            symbols += struct.pack("<IIIBBH", names.index(name), value, size, info, 0, 1)
        text = 52 + 32
        symtab = text + 0x20
        strtab = symtab + len(symbols)
        shoff = (strtab + len(names) + 3) & ~3
        image = struct.pack("<4s12sHHIIIIIHHHHHH", b"\x7fELF", bytes([1, 1, 1]), 3, 40, 1,
                            0, 52, shoff, 0x5000000, 52, 32, 1, 40, 4, 3)
        image += struct.pack("<8I", 1, text, 0x1000, 0x1000, 0x20, 0x20, 5, 4)
        image += bytes(0x20) + symbols + names
        image = image.ljust(shoff, b"\0") + bytes(40)
        for name, kind, flags, addr, off, size, link, entsize in [
            (b".text\0", 1, 6, 0x1000, text, 0x20, 0, 0),
            (b".symtab\0", 2, 0, 0, symtab, len(symbols), 3, 16),
            (b".strtab\0", 3, 0, 0, strtab, len(names), 0, 0),
        ]:
            image += struct.pack("<10I", names.index(name), kind, flags, addr, off, size, link,
                                 1 if kind == 2 else 0, 4, entsize)
        return image

    # A Linux core: one half-dumped load, and a note segment with an
    # NT_PRSTATUS and an NT_FILE record (linux/elf.h, fs/binfmt_elf.c).
    def core64():
        def note(kind, data):
            data = data + bytes(-len(data) % 4)
            return struct.pack("<III", 5, len(data), kind) + b"CORE\0\0\0\0" + data

        files = struct.pack("<QQ", 2, 4096)
        files += struct.pack("<6Q", 0x400000, 0x401000, 0, 0x7000, 0x9000, 1)
        files += b"/bin/a\0/lib/b.so\0"
        notes = note(1, bytes(336)) + note(0x46494C45, files)
        start = 64 + 2 * 56
        image = struct.pack("<4s12sHHIQQQIHHHHHH", b"\x7fELF", bytes([2, 1, 1]), 4, 62, 1,
                            0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
        image += struct.pack("<IIQQQQQQ", 4, 0, start, 0, 0, len(notes), 0, 4)
        image += struct.pack("<IIQQQQQQ", 1, 5, start + len(notes), 0x7000, 0, 32, 64, 1)
        return image + notes + bytes(range(32))

    write("elf_parse", "arm-thumb-symbol", arm_thumb() + trailer(0x1012, 0x40000))
    write("elf_parse", "core64-notes", core64() + trailer(0x7010))
    write("elf_parse", "elf64-load", elf64())
    write("elf_parse", "elf32-load", elf32())
    write("elf_parse", "bad-magic", b"\x7fELX" + bytes(60))
    write("elf_parse", "truncated-ehdr", b"\x7fELF\x02\x01\x01" + bytes(20))
    write("elf_parse", "huge-phnum", bytes(elf64()[:56]) + struct.pack("<H", 0xFFFF) + bytes(64))


if __name__ == "__main__":
    main()
