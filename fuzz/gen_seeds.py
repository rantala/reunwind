# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
"""Generate seed corpora for the cargo-fuzz targets.

Run from the repository root: python3 fuzz/gen_seeds.py
Pass --check to compare a clean generation with the committed corpus.
Seeds are byte-for-byte inputs for the fuzz targets in fuzz/fuzz_targets/.
The OCaml 5 and libgcrypt seeds copy the CFI byte streams pinned in the
unit tests of crates/reunwind-dwarf/src/cfi.rs. The GCC and LLD seeds are
synthetic reproductions hand-built in the shape of those producers'
output; they are not captured producer bytes.
"""

import argparse
import lzma
import os
import struct
import subprocess
import tempfile
import zlib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def write(target, name, data):
    path = os.path.join(ROOT, target)
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, name), "wb") as out:
        out.write(bytes(data))


def uleb(value):
    # DWARF 5 section 7.6.
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def sleb(value):
    out = bytearray()
    while not -0x40 <= value < 0x40:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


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

    numbers()
    pointers()
    expressions()
    cfi_programs()
    frame_records()
    frame_headers()
    elf_files()
    core_files()
    mappings()
    minidebuginfo()
    arch_steps()


def numbers():
    """LEB128 numbers that decoders get wrong (DWARF 5 section 7.6)."""
    write("leb128", "empty", b"")
    write("leb128", "redundant-zero", [0x80] * 9 + [0x00])
    write("leb128", "eleven-bytes", [0x80] * 10 + [0x00])
    write("leb128", "positive-with-bit-6", [0xFF, 0x00])
    write("leb128", "negative-one", [0x7F])
    write("leb128", "redundant-negative-one", [0xFF] * 9 + [0x7F])
    # Bit 63 is set, but the sign bit of the tenth byte is clear.
    write("leb128", "sleb-sign-mismatch", [0x80] * 9 + [0x01])


def pointers():
    """DW_EH_PE encodings (LSB Core 5.0 section 10.5.1). The selector's bit 0
    chooses 8-byte addresses, bits 1-3 supply the text, data and function
    bases, and bit 4 chooses big endian. The payload is at 0x4000."""
    def pe(name, encoding, selector, payload):
        write("eh_pe", name, bytes([encoding, selector]) + payload)

    pe("absptr-4", 0x00, 0, struct.pack("<I", 0x89ABCDEF))
    pe("absptr-8-be", 0x00, 0x11, struct.pack(">Q", 0x0123456789ABCDEF))
    pe("uleb128", 0x01, 1, uleb(0x12345))
    pe("udata2", 0x02, 1, b"\xfe\xff")
    pe("sleb128-negative", 0x09, 1, sleb(-2))
    pe("sdata2-wraps-32-bits", 0x0A, 0, b"\xfe\xff")
    pe("sdata8", 0x0C, 1, struct.pack("<q", -16))
    pe("textrel", 0x2B, 3, struct.pack("<i", -0x10))
    pe("funcrel", 0x4B, 9, struct.pack("<i", 0x20))
    pe("textrel-without-base", 0x2B, 1, struct.pack("<i", 0x20))
    pe("pcrel-null-is-zero", 0x1B, 1, struct.pack("<i", 0))
    pe("pcrel-wraps-32-bits", 0x1B, 0, struct.pack("<i", -0x4001))
    pe("indirect-4", 0x9B, 0, struct.pack("<iI", 4, 0xCAFEF00D))
    pe("indirect-unmapped", 0x9B, 1, struct.pack("<i", 0x100000))
    pe("indirect-slot-past-end", 0x9B, 1, struct.pack("<iI", 4, 1))
    pe("reserved-application", 0x6B, 1, struct.pack("<i", 1))
    pe("reserved-format", 0x05, 1, bytes(8))
    pe("aligned-truncated", 0x50, 1, bytes(7))


def expressions():
    """DWARF expressions (DWARF 5 section 2.5, opcodes in section 7.7.1). The
    selector's bit 0 chooses 4-byte addresses, bit 1 pushes the CFA
    0x7fff0000, bit 2 chooses big endian and bit 3 enables the mock signer.
    The program is at 0x20000 and register n holds 0x20000 + 16n."""
    def expr(name, program, selector=0):
        write("expr_eval", name, bytes([selector]) + bytes(program))

    def const(value):
        return b"\x11" + sleb(value)

    lit = lambda n: bytes([0x30 + n])
    # Constant operators (section 2.5.1.1), all summed.
    sizes = [(0x08, "B", 200), (0x09, "b", -3), (0x0A, "H", 60000), (0x0B, "h", -500),
             (0x0C, "I", 4000000000), (0x0D, "i", -70000), (0x0E, "Q", 1 << 40), (0x0F, "q", -(1 << 33))]
    for order, selector, name in [("<", 0, "constants"), (">", 4, "constants-be")]:
        program = b""
        for op, kind, value in sizes:
            program += bytes([op]) + struct.pack(order + kind, value)
        expr(name, program + b"\x10" + uleb(300) + const(-400) + b"\x22" * 9, selector)
    expr("addr", b"\x03" + struct.pack("<Q", 0x1122334455667788))
    expr("addr-4", b"\x03" + struct.pack("<I", 0xFEDCBA98), 1)
    # Stack operators (section 2.5.1.3). pick 2 reads the third entry, rot
    # moves the top below the next two.
    expr("stack-operators", lit(1) + lit(2) + lit(3) + b"\x17\x15\x02\x14\x12\x13\x16"
         + b"\x24\x21\x24\x21")
    for name, program in [("dup-empty", b"\x12"), ("drop-empty", b"\x13"), ("over-one", b"\x31\x14"),
                          ("pick-past-bottom", b"\x31\x15\x01"), ("swap-one", b"\x31\x16"),
                          ("rot-two", b"\x31\x32\x17"), ("binary-with-one-operand", b"\x31\x22")]:
        expr(name, program)
    expr("stack-full", b"\x31" * 128 + b"\x22" * 127)
    expr("stack-overflow", b"\x31" * 129)
    # Arithmetic (section 2.5.1.4) at the edges of the generic type.
    minimum = const(-(1 << 63))
    expr("signed-division-overflow", minimum + const(-1) + b"\x1b")
    expr("signed-division-overflow-4", const(-(1 << 31)) + const(-1) + b"\x1b", 1)
    expr("divide-by-zero", b"\x31\x30\x1b")
    expr("modulo-by-zero", b"\x31\x30\x1d")
    expr("modulo-is-unsigned", const(-1) + b"\x3a\x1d")
    expr("absolute-of-minimum", minimum + b"\x19")
    expr("negate-minimum-4", const(-(1 << 31)) + b"\x1f", 1)
    expr("shift-by-width", b"\x31\x08\x40\x24" + b"\x31\x08\x40\x25\x21" + const(-1)
         + b"\x08\x40\x26\x21")
    expr("shift-by-width-4", b"\x31\x08\x20\x24" + const(-1) + b"\x08\x3f\x26\x21", 1)
    expr("logic", b"\x3c\x3a\x1a\x35\x27\x20\x1f\x33\x1e")
    expr("plus-uconst-wraps", const(-1) + b"\x23\x02")
    # Comparisons are signed (section 2.5.1.5): -1 is below 1.
    program = b"\x30"
    for op in range(0x29, 0x2F):
        program += b"\x31\x24" + const(-1) + b"\x31" + bytes([op]) + b"\x21"
    expr("signed-comparisons", program)
    # Branches (section 2.5.1.5). Count down from 5, then run off the end.
    expr("loop-counts-down", b"\x35\x31\x1c\x12\x28" + struct.pack("<h", -6) + b"\x37\x22")
    expr("loop-forever", b"\x31\x28" + struct.pack("<h", -4))
    expr("skip-to-end", b"\x37\x2f" + struct.pack("<h", 0))
    expr("skip-past-end", b"\x37\x2f" + struct.pack("<h", 1))
    expr("skip-before-start", b"\x37\x2f" + struct.pack("<h", -5))
    expr("branch-into-operand", b"\x2f" + struct.pack("<h", 1) + b"\x08\x31")
    # Register locations (section 2.6.1.1.3) and base registers (2.5.1.2).
    expr("regx", b"\x90" + uleb(1000))
    expr("register-then-operator", b"\x53\x31")
    expr("bregx-unknown-register", b"\x92" + uleb(1 << 40) + b"\x00")
    expr("breg-wraps-4", b"\x70" + sleb(-0x20001), 1)
    expr("stack-value-then-operator", b"\x31\x9f\x31")
    # Memory (section 2.5.1.3). The program itself is the only memory.
    expr("deref-own-program", b"\x70\x00\x06" + bytes([0x96] * 8))
    expr("deref-4-be", b"\x70\x00\x06\x96", 5)
    expr("deref-size-5", b"\x70\x03\x94\x05" + b"\x96" * 4)
    expr("deref-size-0", b"\x70\x00\x94\x00")
    expr("deref-size-9", b"\x70\x00\x94\x09" + bytes([0x96] * 8))
    expr("deref-size-8-at-4", b"\x70\x00\x94\x08" + bytes([0x96] * 8), 1)
    expr("deref-null", b"\x30\x06")
    expr("deref-across-end", b"\x70\x00\x06")
    # DW_OP_GNU_encoded_addr takes a DW_EH_PE encoding.
    expr("gnu-encoded-udata4", b"\xf1\x03" + struct.pack("<I", 0x80000001))
    expr("gnu-encoded-indirect", b"\xf1\x9b" + struct.pack("<i", 4) + b"\x96" * 8)
    expr("gnu-encoded-omit", b"\xf1\xff")
    # AADWARF64 section 4.5: a reserved key and a reserved sub-operation.
    expr("aarch64-sign-reserved-key", b"\x84\x00\x85\x00\xea\x00\x05", 8)
    expr("aarch64-reserved-operation", b"\x84\x00\x85\x00\xea\x7f\x00", 8)
    expr("aarch64-sign-without-keys", b"\x84\x00\x85\x00\xea\x00\x00")
    expr("unknown-operator", b"\x31\xff")
    expr("call-frame-cfa-is-rejected", b"\x9c")
    expr("empty", b"")
    expr("cfa-alone", b"", 2)



def cfi_programs():
    """Call frame instructions (DWARF 5 section 6.4.2, opcodes in section
    7.24). Selector 0x10 gives code alignment 1, data alignment -8 and
    8-byte addresses. Bit 6 chooses big endian. The function is at
    0x1000-0x1400 and the programs are at 0x50000."""
    def raw(name, cie, fde, selector=0x10):
        write("cfi_eval", name, bytes([selector, len(cie)]) + bytes(cie) + bytes(fde))

    cie = b"\x0c\x07\x08\x90\x01"
    block = lambda ops: uleb(len(ops)) + ops
    # Every instruction that sets a rule, once each.
    raw("every-rule", cie, b"\x41\x83\x02\x05\x04\x03\x07\x05\x08\x06\x09\x08\x09"
        + b"\x10\x0a" + block(b"\x23\x08") + b"\x11\x0b\x7f" + b"\x14\x0c\x02" + b"\x15\x0d\x7e"
        + b"\x16\x0e" + block(b"\x23\x10") + b"\x2f\x0f\x03" + b"\x2e\x20")
    raw("restores", cie + b"\x83\x04\x05\x40\x05", b"\x83\x02\x05\x40\x06\x86\x01\x41\xc3\x06\x40\xc6")
    raw("signed-cfa", cie, b"\x12\x06\x7e\x41\x13\x7c")
    raw("advances", cie, b"\x02\x10\x0e\x10\x03" + struct.pack("<H", 0x100) + b"\x0e\x18\x04"
        + struct.pack("<I", 0x200) + b"\x0e\x20")
    raw("advances-be", cie, b"\x02\x10\x0e\x10\x03" + struct.pack(">H", 0x100) + b"\x0e\x18\x04"
        + struct.pack(">I", 0x200) + b"\x0e\x20", 0x50)
    raw("advance-to-exact-end", cie, b"\x04" + struct.pack("<I", 0x400) + b"\x0e\x20")
    raw("advance-past-end", cie, b"\x41\x04" + struct.pack("<I", 0x400) + b"\x0e\x20")
    raw("advance-truncated", cie, b"\x04\x01\x00")
    raw("advance-in-cie", cie + b"\x7f\x04\xff\xff\xff\xff", b"\x0e\x20")
    # A pcrel sdata4 operand at 0x50006. Going back is not allowed.
    raw("set-loc", cie, b"\x01" + struct.pack("<i", 0x1100 - 0x50006) + b"\x0e\x20")
    raw("set-loc-backwards", cie, b"\x01" + struct.pack("<i", 0x0F00 - 0x50006) + b"\x0e\x20")
    raw("set-loc-stationary", cie, b"\x01" + struct.pack("<i", 0x1000 - 0x50006) + b"\x0e\x20")
    raw("remember-eight-deep", cie, b"\x0a\x0e\x10" * 8 + b"\x0b" * 8)
    raw("restore-state-of-cie", cie + b"\x0a\x0e\x40", b"\x0b")
    raw("restore-state-underflow", cie, b"\x0a\x0b\x0b")
    raw("offset-overflow", cie, b"\x83" + uleb(1 << 62))
    raw("offset-sf-overflow", cie, b"\x11\x03" + sleb(-(1 << 63)))
    raw("negative-offset-of-minimum", cie, b"\x2f\x03" + uleb(1 << 60))
    raw("cfa-offset-above-signed-range", cie, b"\x0e" + uleb(1 << 63))
    raw("expression-past-end", cie, b"\x0f\x05\x77\x08")
    raw("expression-length-wraps", cie, b"\x10\x03" + uleb((1 << 64) - 1) + b"\x77\x08")
    raw("expression-empty", cie, b"\x0f\x00")
    raw("operand-crosses-into-fde", b"\x0c\x07\x88", b"\x01\x00")
    # A row has room for 72 rules, one of them from the CIE.
    columns = b"".join(b"\x08" + uleb(column) for column in range(100, 172))
    raw("more-rules-than-a-row-holds", cie, columns)
    raw("row-full-then-restored", cie, columns[:-3] + b"\x06\x64" + columns[-3:])
    raw("column-above-32-bits", cie, b"\x08" + uleb(1 << 32))
    raw("reserved-instruction", cie, b"\x41\x17")
    raw("without-cfa", b"", b"\x90\x01")
    raw("cfa-offset-without-cfa", b"", b"\x0e\x10")
    # AADWARF64 section 4.4. RA_SIGN_STATE 3 is reserved.
    raw("aarch64-sign-states", cie, b"\x2d\x41\x2d\x41\x2c\x41\x2b\x01\x00")
    raw("aarch64-reserved-sign-state", cie, b"\x2b\x7f\x00")
    # A chain of registers that name each other, and the CFA register itself.
    raw("register-rule-cycle", cie, b"\x09\x03\x06\x09\x06\x03\x09\x07\x07")

    # An SVE epilogue switches from a scalable CFA to SP plus 16 by offset
    # alone (aarch64-sve-epilogue). AADWARF64 section 4.1: SP is 31, LR is 30
    # and VG is 46. ADDVL SP, SP, #1 and ADD SP, SP, #16 follow the records.
    scalable = b"\x8f\x00\x92\x2e\x00\x38\x1e\x23\x10\x22"
    def sve(offset):
        initial = b"\x0c\x1f\x00"
        out = struct.pack("<I", 4 + 9 + len(initial)) + bytes(4) + b"\x01zR\x00\x01\x78\x1e\x01\x00" + initial
        insns = b"\x0f" + block(scalable) + b"\x44\x0e" + bytes([offset])
        size = 4 + 16 + 1 + len(insns)
        code = 0x50000 + len(out) + 4 + size + 4
        out += struct.pack("<IIQQB", size, len(out) + 4, code, 12, 0) + insns + bytes(4)
        return out + struct.pack("<III", 0x043F503F, 0x910043FF, 0xD65F03C0)
    write("cfi_eval", "sve-epilogue", sve(16))
    write("cfi_eval", "sve-epilogue-other-offset", sve(24))


def frame_records():
    """CIE and FDE records (DWARF 5 section 6.4.1, LSB Core 5.0 section
    10.6.1). The section is at 0x30000."""
    def cie(version=1, aug=b"zR\x00", ra=b"\x10", data=b"\x01\x00", fields=b"", order="<", wide=False, id_=0):
        body = struct.pack(order + ("Q" if wide else "I"), id_) + bytes([version]) + aug + fields
        body += b"\x01\x78" + ra + data + b"\x0c\x07\x08"
        return record(body, order, wide)

    def record(body, order="<", wide=False):
        if wide:
            return b"\xff\xff\xff\xff" + struct.pack(order + "Q", len(body)) + body
        return struct.pack(order + "I", len(body)) + body

    def fde(at, start, size, aug=b"\x00", order="<", cie_at=0):
        return record(struct.pack(order + "IQQ", at + 4 - cie_at, start, size) + aug + b"\x0e\x10", order)

    def one(name, head, **args):
        write("cie_fde", name, head + fde(len(head), 0x1000, 0x40, **args))

    one("big-endian", cie(order=">"), order=">")
    # Augmentations. L takes an LSDA pointer and P a personality pointer. An
    # indirect personality that cannot be read makes the CIE unusable.
    one("lsda-and-personality", cie(aug=b"zPLR\x00", data=b"\x0b\x00" + struct.pack("<Q", 0x1234) + b"\x00\x00"),
        aug=b"\x08" + struct.pack("<Q", 0x5678))
    one("personality-indirect-unmapped", cie(aug=b"zPR\x00", data=b"\x0a\x80" + struct.pack("<Q", 0x1234) + b"\x00"))
    one("signal-and-b-key", cie(aug=b"zRSB\x00"))
    one("unknown-flag-after-z", cie(aug=b"zRX\x00", data=b"\x03\x00\xaa\xbb"))
    one("unknown-augmentation", cie(aug=b"X\x00", data=b""))
    one("augmentation-past-end", cie(data=b"\x7f\x00"))
    one("augmentation-length-wraps", cie(data=uleb((1 << 64) - 1) + b"\x00"))
    one("augmentation-unterminated", struct.pack("<I", 12) + bytes(4) + b"\x01zRzRzRz")
    one("fde-augmentation-past-end", cie(), aug=b"\x7f")
    # LSB Core 5.0 section 10.6.1.1.1: "eh" adds a pointer-sized field.
    one("gcc2-eh-data", cie(aug=b"eh\x00", data=b"", fields=struct.pack("<Q", 0x9999)), aug=b"")
    one("reserved-version", cie(version=2))
    one("return-column-uleb", cie(version=3, ra=uleb(0x80)))
    # CIE pointers.
    head = cie()
    write("cie_fde", "cie-pointer-to-itself", head + record(struct.pack("<IQQ", 4 + 0, 0x1000, 0x40) + b"\x00"))
    write("cie_fde", "cie-pointer-before-section", head + record(struct.pack("<IQQ", 0x1000, 0x1000, 0x40) + b"\x00"))
    first = fde(len(head), 0x1000, 0x40)
    write("cie_fde", "cie-pointer-to-fde",
          head + first + fde(len(head) + len(first), 0x2000, 0x40, cie_at=len(head)))
    # Address ranges.
    write("cie_fde", "range-ends-at-top", head + fde(len(head), (1 << 64) - 0x40, 0x3F))
    write("cie_fde", "range-wraps", head + fde(len(head), (1 << 64) - 0x40, 0x80))
    write("cie_fde", "range-empty", head + fde(len(head), 0x1000, 0))
    narrow = cie(data=b"\x01\x0b")
    write("cie_fde", "range-negative-sdata4",
          narrow + record(struct.pack("<Iii", len(narrow) + 4, 0x1000, -0x40) + b"\x00\x00"))
    # Record lengths (DWARF 5 section 7.4).
    write("cie_fde", "length-reserved", head + b"\xf0\xff\xff\xff" + bytes(8))
    write("cie_fde", "length-past-end", head + fde(len(head), 0x1000, 0x40)[:-1])
    write("cie_fde", "length-shorter-than-id", head + struct.pack("<I", 2) + bytes(2))
    write("cie_fde", "dwarf64-length-wraps", b"\xff\xff\xff\xff" + struct.pack("<Q", (1 << 64) - 8) + bytes(16))
    write("cie_fde", "records-after-terminator", head + bytes(4) + fde(len(head) + 4, 0x1000, 0x40))

    # .debug_frame: an absolute CIE pointer and an all-ones CIE id.
    def debug(version, fields, wide=False, word="Q", extra=b""):
        out = cie(version, b"\x00", data=b"", fields=fields, wide=wide, id_=(1 << (64 if wide else 32)) - 1)
        for start, pointer in [(0x1000, 0), (0x2000, 0x7000), (0x3000, 0)]:
            body = struct.pack("<Q" if wide else "<I", pointer) + extra + struct.pack("<2" + word, start, 0x40)
            out += record(body + b"\x0e\x10", wide=wide)
        return out

    # The middle FDE names a CIE outside the section and is skipped.
    write("cie_fde", "debug-frame-v3", debug(3, b""))
    write("cie_fde", "debug-frame-v4-addr4", debug(4, b"\x04\x00", word="I"))
    write("cie_fde", "debug-frame-v4-segment", debug(4, b"\x08\x02", extra=b"\x07\x00"))
    write("cie_fde", "debug-frame-v4-addr2", debug(4, b"\x02\x00", word="H"))
    write("cie_fde", "debug-frame-dwarf64", debug(4, b"\x08\x00", wide=True))
    write("cie_fde", "debug-frame-zero-padding", cie(3, b"\x00", data=b"", id_=0xFFFFFFFF) + bytes(200)
          + record(struct.pack("<IQQ", 0, 0x1000, 0x40) + b"\x0e\x10") + bytes(6))


def frame_headers():
    """.eh_frame_hdr images (LSB Core 5.0 section 10.6.2) at 0x10000. The
    target looks up 0x1000, 0x1040, 0x1090 and 0x1110 among others."""
    fdes = [(0x1000, 0x40, [0x00]), (0x1040, 0x40, [0x00]), (0x1080, 0x80, [0x00])]

    def header(name, encodings=b"\x1b\x03\x3b", version=1, count=None, pairs=None, edit=None, order="<"):
        frames = eh_frame(fdes, order)
        count_size = {0x03: 4, 0x04: 8, 0x02: 2, 0x01: 1, 0xFF: 0}[encodings[1]]
        wide = encodings[2] == 0x3C
        pairs = [0, 1, 2] if pairs is None else pairs
        size = 8 + count_size + (16 if wide else 8) * len(pairs)
        out = bytes([version]) + encodings + struct.pack(order + "i", size - 4)
        number = len(pairs) if count is None else count
        out += number.to_bytes(count_size, "little" if order == "<" else "big") if count_size else b""
        at, offsets = 4 + struct.unpack_from(order + "I", frames)[0], []
        while at < len(frames):
            offsets.append(at)
            at += 4 + struct.unpack_from(order + "I", frames, at)[0]
        entries = [(fdes[i][0] - 0x10000, size + offsets[i]) for i in pairs]
        # The CIE starts immediately after the table.
        for entry in edit(entries, size) if edit else entries:
            out += struct.pack(order + ("qq" if wide else "ii"), *entry)
        write("eh_frame_hdr", name, out + frames)

    header("header-udata8-count", b"\x1b\x04\x3b")
    header("header-uleb-count", b"\x1b\x01\x3b")
    header("header-sdata8-table", b"\x1b\x03\x3c")
    header("header-without-table", b"\x1b\xff\xff", pairs=[])
    header("header-version-2", version=2)
    header("header-zero-count", count=0)
    header("header-unsorted", pairs=[2, 0, 1])
    header("header-equal-keys", edit=lambda e, _: [(e[0][0], e[2][1]), e[0], e[1]])
    # Keys that no longer match the records, as after moving the code.
    header("header-displaced-keys", edit=lambda e, _: [(key + 0x200, at) for key, at in e])
    header("header-entry-names-the-header", edit=lambda e, _: [(key, 0) for key, _ in e])
    header("header-entry-names-the-cie", edit=lambda e, cie: [(key, cie) for key, _ in e])
    header("header-entry-unmapped", edit=lambda e, _: [e[0], (e[1][0], 0x7FFFFFFF), e[2]])
    header("header-entry-wraps", edit=lambda e, _: [e[0], e[1], (e[2][0], -0x7FFFFFFF)])


def seed_sections(order, wide, sections, machine=62):
    """An ELF file of any class and byte order (gABI chapter 4). Each section is
    (name, type, flags, address, data, link, entsize, align). One PT_LOAD maps
    the whole file at 0x1000."""
    names = b"\x00"
    offsets = []
    for name, *_ in sections + [(b".shstrtab",)]:
        offsets.append(len(names))
        names += name + b"\x00"
    sections = sections + [(b".shstrtab", 3, 0, 0, names, 0, 0, 1)]
    at = 64 + 56 if wide else 52 + 32
    header = at
    headers = [bytes(64 if wide else 40)]
    body = b""
    for name, (_, kind, flags, addr, data, link, entsize, align) in zip(offsets, sections):
        place = header + len(body)
        if addr is None:
            addr = 0x1000 + place
        fields = (name, kind, flags, addr, place, len(data), link, 0, align, entsize)
        headers.append(struct.pack(order + ("IIQQQQIIQQ" if wide else "10I"), *fields))
        body += data + bytes(-len(data) % 8)
    shoff = header + len(body)
    size = shoff + sum(map(len, headers))
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    out = ident + struct.pack(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), 3, machine, 1, 0, header - (56 if wide else 32),
                              shoff, 0, 64 if wide else 52, 56 if wide else 32, 1, 64 if wide else 40,
                              len(headers), len(headers) - 1)
    if wide:
        out += struct.pack(order + "IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000, size, size, 4096)
    else:
        out += struct.pack(order + "8I", 1, 0, 0x1000, 0x1000, size, size, 5, 4096)
    return bytearray(out + body + b"".join(headers))


def elf_files():
    """ELF files with the metadata that a profiler reads, then damaged."""
    def emit(name, image, raw=0, bias=0):
        write("elf_parse", name, bytes(image) + struct.pack("<QQ", raw, bias))

    def note(order, size=4, owner=b"GNU\x00", kind=3):
        return struct.pack(order + "III", len(owner), size, kind) + owner + b"\xde\xad\xbe\xef"

    def symbol(order, wide, name, value, size, shndx, info=0x12):
        if wide:
            return struct.pack(order + "IBBHQQ", name, info, 0, shndx, value, size)
        return struct.pack(order + "IIIBBH", name, value, size, info, 0, shndx)

    strings = b"\x00first\x00second\x00"

    def metadata(order, wide, machine=62, entsize=None, strings=strings, link=2, align=4, crc=b"\x78\x56\x34\x12"):
        symbols = bytes(24 if wide else 16)
        symbols += symbol(order, wide, 1, 0x8000, 0x10, 1)
        # An unsized label past the sized function.
        symbols += symbol(order, wide, 7, 0x8020, 0, 1)
        stated = struct.pack(order + ("IIQQ" if wide else "III"), *((2, 0, 4096, 1) if wide else (2, 4096, 1)))
        return seed_sections(order, wide, [
            (b".text", 1, 6, 0x8000, bytes(64), 0, 0, 4),
            (b".strtab", 3, 0, 0, strings, 0, 0, 1),
            (b".symtab", 2, 0, 0, symbols, link, (24 if wide else 16) if entsize is None else entsize, 8),
            (b".eh_frame_hdr", 1, 2, None, b"\x01\x1b\x03\x3b" + bytes(8), 0, 0, 4),
            (b".eh_frame", 1, 2, None, bytes(4), 0, 0, 8),
            (b".debug_frame", 1, 0x800, 0, stated + b"zstd", 0, 0, 1),
            (b".note.gnu.build-id", 7, 2, None, note(order), 0, 0, align),
            (b".gnu_debuglink", 1, 0, 0, b"lib.debug\x00\x00\x00" + crc, 0, 0, 4),
            (b".gnu_debugdata", 1, 0, 0, b"\xfd7zXZ", 0, 0, 1),
        ], machine)

    emit("elf64-metadata", metadata("<", True), 0x8004, 0x40000)
    emit("elf64-metadata-be", metadata(">", True, 22), 0x8024, 0x40000)
    emit("elf32-metadata", metadata("<", False, 3), 0x8004, 0x40000)
    emit("elf64-address-past-sized-symbol", metadata("<", True), 0x8018)
    emit("elf64-symbol-entsize-zero", metadata("<", True, entsize=0), 0x8004)
    emit("elf64-symbol-entsize-huge", metadata("<", True, entsize=(1 << 64) - 24), 0x8004)
    emit("elf64-symbol-strings-unterminated", metadata("<", True, strings=b"\x00first"), 0x8004)
    emit("elf64-symbol-strings-link", metadata("<", True, link=0xFFFFFFFF), 0x8004)
    emit("elf64-note-align-odd", metadata("<", True, align=6), 0x8004)
    emit("elf64-note-align-huge", metadata("<", True, align=1 << 63), 0x8004)

    # Header fields of the 64-bit file (gABI chapter 4): e_shoff at 40,
    # e_phentsize at 54, e_phnum at 56, e_shentsize at 58, e_shnum at 60 and
    # e_shstrndx at 62.
    good = metadata("<", True)
    shoff = struct.unpack_from("<Q", good, 40)[0]

    def damage(name, *edits, raw=0x8004, bias=0):
        image = bytearray(good)
        for at, fmt, value in edits:
            struct.pack_into("<" + fmt, image, at, value)
        emit(name, image, raw, bias)

    damage("elf64-shoff-wraps", (40, "Q", (1 << 64) - 32))
    damage("elf64-shentsize-zero", (58, "H", 0))
    damage("elf64-shentsize-overlapping", (58, "H", 63))
    damage("elf64-shstrndx-reserved", (62, "H", 0xFFF1))
    # Extended numbering takes the counts from section zero: sh_size at 32,
    # sh_link at 40 and sh_info at 44.
    damage("elf64-extended-numbering", (56, "H", 0xFFFF), (60, "H", 0), (62, "H", 0xFFFF),
           (shoff + 32, "Q", 11), (shoff + 40, "I", 10), (shoff + 44, "I", 1))
    damage("elf64-extended-numbering-huge", (56, "H", 0xFFFF), (60, "H", 0), (62, "H", 0xFFFF),
           (shoff + 32, "Q", (1 << 64) - 1), (shoff + 40, "I", 10), (shoff + 44, "I", 0xFFFFFFFF))
    # .eh_frame_hdr is section 4: its offset and size wrap around the file.
    header = shoff + 4 * 64
    damage("elf64-section-range-wraps", (header + 24, "Q", (1 << 64) - 8), (header + 32, "Q", 16))
    # .debug_frame is section 6. An unknown ch_type at the start of its data.
    frame = struct.unpack_from("<Q", good, shoff + 6 * 64 + 24)[0]
    damage("elf64-compression-reserved", (frame, "I", 3))
    damage("elf64-compression-header-truncated", (shoff + 6 * 64 + 32, "Q", 23))
    damage("elf64-load-wraps", (64 + 16, "Q", (1 << 64) - 0x1000), (64 + 40, "Q", 0x2000))
    link = struct.unpack_from("<Q", good, shoff + 8 * 64 + 24)[0]
    damage("elf64-debuglink-traversal", (link, "9s", b"../x/y.dbg"))
    damage("elf64-debuglink-parent", (link, "9s", b"..\x00"))

    # An old compressed section states a big-endian size.
    emit("elf64-zdebug-frame", seed_sections("<", True, [
        (b".zdebug_frame", 1, 0, 0, b"ZLIB" + struct.pack(">Q", 0x200) + b"\x78\x9c", 0, 0, 1)]))

    # A file without section headers: PT_DYNAMIC finds the symbols (gABI
    # chapter 5). DT_GNU_HASH ends at a chain entry with bit 0 set.
    def dynamic(gnu_hash, chain=1, strsz=7, buckets=1, pltgot=0x1234, entries=None):
        symtab, strtab, table = 0x200, 0x240, 0x1C0
        image = bytearray(0x280)
        image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
        struct.pack_into("<HHIQQQIHHHHHH", image, 16, 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, 0x1000, 0x1000, 0x280, 0x280, 4096)
        tags = [(0x6FFFFEF5 if gnu_hash else 4, 0x1000 + table), (6, 0x1000 + symtab), (5, 0x1000 + strtab),
                (10, strsz), (11, 24), (3, pltgot), (0, 0)]
        struct.pack_into("<IIQQQQQQ", image, 120, 2, 6, 176, 0x10B0, 0x10B0, 112, 112, 8)
        for i, tag in enumerate(tags):
            struct.pack_into("<QQ", image, 176 + 16 * i, *tag)
        if gnu_hash:
            # nbuckets, symoffset, bloom_size, bloom_shift, one bloom word.
            struct.pack_into("<IIIIQII", image, table, buckets, 1, 1, 0, 0, 1, chain)
        else:
            struct.pack_into("<IIIII", image, table, buckets, 2, 1, 0, 0)
        image[symtab + 24:symtab + 48] = struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x1150, 16)
        image[strtab:strtab + 7] = b"\x00first\x00"
        return image

    emit("elf64-dynamic-gnu-hash", dynamic(True), 0x1153, 0x4000)
    emit("elf64-dynamic-sysv-hash", dynamic(False), 0x1153, 0x4000)
    emit("elf64-dynamic-gnu-chain-unterminated", dynamic(True, chain=0), 0x1153)
    emit("elf64-dynamic-gnu-buckets-huge", dynamic(True, buckets=0xFFFFFFFF), 0x1153)
    emit("elf64-dynamic-sysv-buckets-huge", dynamic(False, buckets=0xFFFFFFFF), 0x1153)
    emit("elf64-dynamic-strings-past-end", dynamic(True, strsz=0x1000), 0x1153)


def core_files():
    """Linux cores (core(5)) whose headers or notes do not add up."""
    def note(kind, data, owner=b"CORE\x00", owner_size=None, data_size=None):
        out = struct.pack("<III", len(owner) if owner_size is None else owner_size,
                          len(data) if data_size is None else data_size, kind)
        return out + owner + bytes(-len(owner) % 4) + data + bytes(-len(data) % 4)

    def files(count=1, page=4096, entries=((0x7000, 0x9000, 0),), names=b"/bin/a\x00", word="Q"):
        out = struct.pack("<2" + word, count, page)
        for entry in entries:
            out += struct.pack("<3" + word, *entry)
        return out + names

    def core(name, notes, loads=((0x7000, 32, 64),), note_size=None, raw=0x7004, wide=True):
        count = 1 + len(loads)
        header, entry, word = (64, 56, "Q") if wide else (52, 32, "I")
        start = header + count * entry

        def segment(kind, flags, offset, address, file_size, size, align):
            if wide:
                return struct.pack("<IIQQQQQQ", kind, flags, offset, address, 0, file_size, size, align)
            return struct.pack("<8I", kind, offset, address, 0, file_size, size, flags, align)

        image = b"\x7fELF" + bytes([2 if wide else 1, 1, 1]) + bytes(9) + struct.pack(
            "<HHI3" + word + "I6H", 4, 62 if wide else 3, 1, 0, header, 0, 0, header, entry, count, 0, 0, 0)
        image += segment(4, 0, start, 0, len(notes) if note_size is None else note_size, 0, 4)
        for i, (address, file_size, size) in enumerate(loads):
            image += segment(1, 5, start + len(notes) + 32 * i, address, file_size, size, 1)
        image += notes + b"".join(bytes([0x10 * (i + 1) + j % 16 for j in range(32)]) for i in range(len(loads)))
        write("elf_parse", name, image + struct.pack("<QQ", raw, 0))

    nt_file = 0x46494C45
    core("core-overlapping-loads", note(1, bytes(336)), ((0x7000, 32, 64), (0x7010, 32, 64)), raw=0x701C)
    core("core-load-ends-at-top", b"", (((1 << 64) - 32, 32, 32),), raw=(1 << 64) - 8)
    # An ELF32 load can end at 4 GiB and no later.
    top = 1 << 32
    core("core32-load-ends-at-4-gib", note(nt_file, files(word="I")), ((top - 32, 32, 32),), raw=top - 8, wide=False)
    core("core32-load-crosses-4-gib", b"", ((top - 16, 32, 32),), raw=top - 8, wide=False)
    core("core-load-wraps", b"", (((1 << 64) - 16, 32, 32),), raw=(1 << 64) - 8)
    core("core-load-larger-in-file", b"", ((0x7000, 32, 16),), raw=0x7004)
    core("core-load-file-range-wraps", b"", ((0x7000, (1 << 64) - 1, (1 << 64) - 1),))
    core("core-note-name-huge", note(1, bytes(8)) + note(1, bytes(8), owner_size=0xFFFFFFFF))
    core("core-note-data-past-end", note(1, bytes(8)) + note(1, bytes(8), data_size=0x1000))
    core("core-note-segment-past-end", note(1, bytes(8)), note_size=1 << 40)
    core("core-file-note-count-wraps", note(nt_file, files(count=(1 << 64) // 24 + 1)))
    core("core-file-note-page-zero", note(nt_file, files(page=0)))
    core("core-file-note-offset-wraps", note(nt_file, files(page=1 << 63, entries=((0x7000, 0x9000, 2),))))
    core("core-file-note-reversed-range", note(nt_file, files(entries=((0x9000, 0x7000, 0),))))
    core("core-file-note-missing-name", note(nt_file, files(count=2, entries=((0x7000, 0x8000, 0), (0x8000, 0x9000, 1)))))


def mappings():
    """proc(5) maps lines, and FreeBSD kinfo_vmentry records in a core note."""
    write("mappings", "maps-lines", b"""\
55d0c0000000-55d0c0001000 r-xp 00001000 fd:01 1234                       /usr/bin/a b (deleted)
7ffd10000000-7ffd10021000 rw-p 00000000 00:00 0                          [stack]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
""")
    write("mappings", "maps-damaged", b"""\
1000
1000-
-2000 r-xp 0 0:0 0
1000-2000 r-xp
1000-2000 r-xp 0 00 0
1000-2000 r-xp 0 0:0 -1
1000-2000 r-xp 0 0:0 18446744073709551616
10000000000000000-20000000000000000 r-xp 0 0:0 0
1000-200g r-xp 0 0:0 0
\x00\xff\x80-1 r 0 0:0 0
3000-4000 r 0 0:0 0
""")

    # FreeBSD sys/user.h: kve_structsize, kve_type, kve_start, kve_end,
    # kve_offset, kve_vn_fileid, kve_vn_fsid_freebsd11, kve_flags, kve_resident,
    # kve_private_resident, kve_protection, kve_ref_count, kve_shadow_count,
    # kve_vn_type, kve_vn_size, kve_vn_rdev_freebsd11, kve_vn_mode, kve_status,
    # kve_vn_fsid, kve_vn_rdev, _kve_ispare[8], kve_path.
    def entry(order, start, end, path, size=None):
        path = path + bytes(-len(path) % 8)
        length = 136 + len(path)
        head = struct.pack(order + "iiQQQQIiiiiiiiQIHHQQ", length if size is None else size, 2, start, end, 0x2000,
                           77, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 88, 0)
        return head + bytes(136 - len(head)) + path

    for order, name in [("<", "vmmap-records"), (">", "vmmap-records-be")]:
        write("mappings", name, struct.pack(order + "i", 1160)
              + entry(order, 0x1000, 0x2000, b"/bin/a\x00") + entry(order, 0x3000, 0x3000, b"\x00")
              + bytes(4) + entry(order, 0x5000, 0x6000, b"\x00"))
    for name, second in [
        ("vmmap-size-past-end", entry("<", 0x3000, 0x4000, b"\x00", size=0x7FFFFFFF)),
        ("vmmap-size-below-header", entry("<", 0x3000, 0x4000, b"\x00", size=64)),
        ("vmmap-reversed-range", entry("<", 0x4000, 0x3000, b"\x00")),
    ]:
        write("mappings", name, struct.pack("<i", 1160) + entry("<", 0x1000, 0x2000, b"/bin/a\x00") + second)
    write("mappings", "vmmap-struct-too-small", struct.pack("<i", 8) + entry("<", 0x1000, 0x2000, b"\x00"))


def minidebuginfo():
    """.gnu_debugdata sections (GDB Manual section 18.4): .xz files as in
    vendor's copy of the .xz file format, sections 2.1, 3 and 4. The first
    four hold a bare ELF64 header and copy the streams in
    crates/reunwind-os/src/maps/embedded.rs."""
    default = bytes.fromhex(
        "fd377a585a000004e6d6b44602002101160000007"
        "42fe5a3e0003f00165d003f914584683d89a6da9ca6ac2e2bcc81e34ae07a0000000000"
        "7a28e9dd267344e200013240caa02abb1fb6f37d010000000004595a")
    write("minidebuginfo", "crc64", default)
    write("minidebuginfo", "crc32-x86-filter", bytes.fromhex(
        "fd377a585a0000016922de36020104002101160"
        "00d86351fe0003f00165d003f914584683d89a6da9ca6ac2e2bcc81e34ae07a0000000000"
        "09bb600400012e4097fd5d5d9042990d010000000001595a"))
    write("minidebuginfo", "dictionary-64-mib", bytes.fromhex(
        "fd377a585a000004e6d6b446020021011c00000010cf58cc"
        "e0003f00165d003f914584683d89a6da9ca6ac2e2bcc81e34ae07a0000000000"
        "7a28e9dd267344e200013240caa02abb1fb6f37d010000000004595a"))
    write("minidebuginfo", "two-blocks-without-check", bytes.fromhex(
        "fd377a585a000000ff12d9410200210116000000742fe5a3"
        "e0002700135d003f914584683d89a6da9ca6ac2e2bcbc7a000000000"
        "0200210116000000742fe5a3e0001700095d00006c4663242eee000000000000"
        "000227281d18000081e2e3a9a8000afc020000000000595a"))

    def block_header(*filters):
        # Section 3.1.2: the low two flag bits hold the filter count minus one.
        body = bytes([len(filters) - 1]) + b"".join(filters)
        size = (len(body) + 1 + 3) // 4
        body = bytes([size]) + body + bytes(size * 4 - 1 - len(body))
        return body + struct.pack("<I", zlib.crc32(body))

    def xz(content, lzma2=b"\x21\x01\x16", size=None, unpadded=None, records=1, backward=None, delta=False):
        # One block of uncompressed LZMA2 chunks with a CRC32 check.
        magic = b"\xfd7zXZ\x00"
        flags = b"\x00\x01"
        if delta:
            # Section 5.3.3: distance one, with a zero before the first byte.
            header = block_header(b"\x03\x01\x00", lzma2)
            stored = bytes((a - b) & 0xFF for a, b in zip(content, b"\x00" + content))
        else:
            header, stored = block_header(lzma2), content
        block = header + b"\x01" + struct.pack(">H", len(stored) - 1) + stored + b"\x00"
        total = len(block) + 4
        block += bytes(-len(block) % 4) + struct.pack("<I", zlib.crc32(content))
        index = b"\x00" + uleb(records) + uleb(total if unpadded is None else unpadded)
        index += uleb(len(content) if size is None else size)
        index += bytes(-len(index) % 4)
        index += struct.pack("<I", zlib.crc32(index))
        footer = struct.pack("<I", len(index) // 4 - 1 if backward is None else backward) + flags
        return (magic + flags + struct.pack("<I", zlib.crc32(flags)) + block + index
                + struct.pack("<I", zlib.crc32(footer)) + footer + b"YZ")

    header64 = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 3, 62, 1) + bytes(40)
    header32 = b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack("<HHI", 3, 40, 1) + bytes(28)
    write("minidebuginfo", "stored-elf64", xz(header64))
    write("minidebuginfo", "stored-elf32", xz(header32))
    write("minidebuginfo", "stored-other-file", xz(b"#!/bin/sh\n"))
    write("minidebuginfo", "index-size-larger", xz(header64, size=65))
    write("minidebuginfo", "index-size-smaller", xz(header64, size=63))
    write("minidebuginfo", "index-size-one-tib", xz(header64, size=1 << 40))
    write("minidebuginfo", "index-size-zero", xz(header64, size=0))
    write("minidebuginfo", "index-records-huge", xz(header64, records=(1 << 63) - 1))
    write("minidebuginfo", "footer-backward-size-huge", xz(header64, backward=0xFFFFFFFF))
    # Dictionary size 40 is 4 GiB - 1. Filter 3 is delta, which no preset uses.
    write("minidebuginfo", "dictionary-4-gib", xz(header64, b"\x21\x01\x28"))
    delta = xz(header64, delta=True)
    # This stream must be valid, so the decoder rejects the unsupported filter.
    assert lzma.decompress(delta) == header64
    write("minidebuginfo", "delta-filter", delta)
    write("minidebuginfo", "two-streams", xz(header64) + xz(header64))
    write("minidebuginfo", "stream-padding", xz(header64) + bytes(4))
    write("minidebuginfo", "empty", b"")



def arch_steps():
    """Code and stack images for fuzz_targets/arch_step.rs, which documents the
    header. Offsets count from the start of the image at 0x10000."""
    AARCH64, ARM, RISCV, LOONGARCH64, S390X, X86, X86_64 = range(7)
    NULL_PC, START, TOP, BIG, SIGNAL_ROW, PAC, THUMB = (1 << bit for bit in range(7))
    BASE = 0x10000

    def arch(name, number, image, pc, sp, fp=0, lr=0, start=0, stop=0xFFFF, flags=0, program=b"", entries=0):
        head = struct.pack("<BB6HBB", number, flags, pc, sp, fp, lr, start, stop, len(program), entries)
        write("arch_step", name, head + program + bytes(image))

    def image(size, *parts, order="<"):
        out = bytearray(size)
        for at, fmt, *values in parts:
            struct.pack_into(order + fmt, out, at, *values)
        return out

    def words(at, *values):
        return (at, "%dI" % len(values)) + values

    # Every signal frame interrupts code at BASE + 0x40 with the SP given.
    def signal_chain(prefix, number, code, size, frame, **args):
        # Two nested signal frames, then one that interrupts itself. Also stop
        # the walk at the last thing that the frame holds.
        first, second = 0x80, 0x80 + size
        parts = code + frame(first, BASE, BASE + second) + frame(second, BASE, BASE + second)
        memory = image(second + size, *parts, order=args.pop("order", "<"))
        arch(prefix + "-nested-signals-then-loop", number, memory, 0, first, **args)
        arch(prefix + "-stop-in-signal-frame", number, memory, 0, first, stop=frame(first, 0, 0)[-1][0], **args)

    # --- AArch64. mov x8, #139; svc #0, then a siginfo and a ucontext whose
    # registers start at 184 (arch/arm64/include/uapi/asm/sigcontext.h). ---
    restorer = [words(0, 0xD2801168, 0xD4000001)]
    def frame64(sp, pc, caller):
        x0 = sp + 128 + 184
        return [(x0 + 29 * 8, "4Q", 0, BASE + 0x40, caller, pc),
                (sp + 592, "II", 0x46508001, 528)]
    signal_chain("aarch64", AARCH64, restorer, 592 + 528 + 16, frame64)
    arch("aarch64-signal-frame-truncated", AARCH64, image(0x180, *restorer), 0, 0x80)
    arch("aarch64-signal-frame-at-top", AARCH64, image(0x40, *restorer), 0, 0x3F, flags=TOP)
    arch("aarch64-half-a-trampoline", AARCH64, image(4, words(0, 0xD2801168)), 0, 0)
    arch("aarch64-stop-in-trampoline", AARCH64, image(0x80, *restorer), 0, 0x40, stop=4)
    arch("aarch64-stop-at-top", AARCH64, image(8, *restorer), 0, 0, stop=7, flags=TOP)
    # AAPCS64 section 6.4.6: frame records at 0x40 and 0x80. The first step
    # takes LR. The last record ends the chain, or links back or to itself.
    for name, link in [("aarch64-frame-records", 0), ("aarch64-frame-record-links-back", BASE + 0x40),
                       ("aarch64-frame-record-links-to-itself", BASE + 0x80),
                       ("aarch64-frame-record-overlaps", BASE + 0x88),
                       ("aarch64-frame-record-link-at-top", (1 << 64) - 16)]:
        arch(name, AARCH64, image(0x100, (0x40, "2Q", BASE + 0x80, BASE + 0x10), (0x80, "2Q", link, BASE + 0x20)),
             0x8, 0x20, 0x40, 0xC)
    arch("aarch64-signed-frame-record", AARCH64,
         image(0x80, (0x40, "2Q", 0, 0x007F << 48 | BASE + 0x10)), 0x8, 0x20, 0x40, 0xC, flags=PAC)
    # sub sp, sp, #32 before the PC, then the same inside a loop, where the
    # depth is unknown.
    leaf = (0xD10083FF, 0xD503201F, 0x910083FF, 0xD65F03C0)
    arch("aarch64-leaf-with-allocation", AARCH64, image(0x80, words(0, *leaf)), 4, 0x40, lr=0x20, flags=START)
    arch("aarch64-leaf-allocates-in-loop", AARCH64, image(0x80, words(0, 0xD10083FF, 0x17FFFFFF)), 4, 0x40, lr=0x20,
         flags=START)
    arch("aarch64-null-call", AARCH64, image(0x40), 0, 0x20, lr=0x10, flags=NULL_PC)
    cfi64 = b"\x0c\x1f\x10\x9e\x01"
    arch("aarch64-cfi-loop", AARCH64, image(0x100, (0x28, "Q", BASE + 4), (0x38, "Q", BASE + 4), (0x48, "Q", 2)),
         0, 0x20, program=cfi64)
    arch("aarch64-cfi-repeats-frame", AARCH64, image(0x40), 0, 0x20, program=b"\x0c\x1f\x00\x09\x1e\x20")
    arch("aarch64-cfa-expression-reads-unmapped", AARCH64, image(0x40), 0, 0x20,
         program=b"\x0f\x02\x30\x06\x9e\x01")
    arch("aarch64-stop-in-cfi-slot", AARCH64, image(0x40), 0, 0x20, stop=0x2B, program=cfi64)

    # --- Arm. EHABI32 sections 6, 7 and 10. An index entry is a prel31
    # function start and an inline entry or a prel31 table reference. ---
    def exidx(entries, tables=(), stack=(), size=0x200, at=0x100):
        parts = [words(at + 8 * i, start if start >> 31 else (start - (at + 8 * i)) & 0x7FFFFFFF,
                       value if value & 0x80000000 or value == 1 else (value - (at + 8 * i + 4)) & 0x7FFFFFFF)
                 for i, (start, value) in enumerate(entries)]
        return image(size, *parts, *[words(place, *values) for place, *values in tables],
                     *[words(place, *values) for place, *values in stack])

    def ehabi(name, entries, tables=(), stack=(), **args):
        arch(name, ARM, exidx(entries, tables, stack), args.pop("pc", 4), args.pop("sp", 0x180), start=0x100,
             entries=args.pop("count", len(entries)), **args)

    # 0xb0 is Finish and 0xa8 pops r4 and lr.
    pop_lr = 0x80A8B0B0
    ehabi("arm-ehabi-chain", [(0, pop_lr), (0x40, pop_lr), (0x80, 1)],
          stack=[(0x180, 4, BASE + 0x44), (0x188, 4, BASE + 0x84)])
    ehabi("arm-ehabi-recursion", [(0, pop_lr)], stack=[(0x180,) + (4, BASE + 4) * 16], count=1)
    ehabi("arm-ehabi-refuse", [(0, 0x808000B0)])
    ehabi("arm-ehabi-spare", [(0, 0x80D8B0B0)])
    ehabi("arm-ehabi-reserved-personality", [(0, 0x83B0B0B0)])
    ehabi("arm-ehabi-reserved-header-bits", [(0, 0xF0B0B0B0)])
    ehabi("arm-ehabi-start-with-bit-31", [(0x80000000, pop_lr)], count=1)
    ehabi("arm-ehabi-unsorted-index", [(0x80, pop_lr), (0, pop_lr), (0x40, 1)], pc=0x84)
    ehabi("arm-ehabi-index-past-image", [(0, pop_lr)], count=255)
    # A compact table entry: 0xb2 adds 0x204 + (uleb128 << 2) to vsp.
    ehabi("arm-ehabi-vsp-wraps", [(0, 0x140)], [(0x140, 0x8101B2FF, 0xFFFFFF0F)])
    ehabi("arm-ehabi-uleb-past-entry", [(0, 0x140)], [(0x140, 0x8100B2FF)])
    ehabi("arm-ehabi-words-past-image", [(0, 0x140)], [(0x140, 0x81FFB0B0)])
    ehabi("arm-ehabi-table-names-itself", [(0, 0x140)], [(0x140, 0)])
    # A generic personality with its data, and a pop of sp itself.
    ehabi("arm-ehabi-generic-personality", [(0, 0x140)], [(0x140, 0x7FFFFEC4, 0x00A8B0B0)],
          [(0x180, 4, BASE + 0x44)])
    ehabi("arm-ehabi-pops-sp", [(0, 0x808600B0)], stack=[(0x180, BASE + 0x1F0, BASE + 0x44)])
    ehabi("arm-ehabi-pops-vfp", [(0, 0x80C983A8)], stack=[(0x1A0, 4, BASE + 0x44)])
    ehabi("arm-ehabi-sp-from-r11", [(0, 0x809BA8B0)], stack=[(0x190, 4, BASE + 0x44)], fp=0x190)
    ehabi("arm-ehabi-stop-in-index", [(0, pop_lr), (0x40, 1)], stop=0x108)
    ehabi("arm-thumb-ehabi", [(1, pop_lr)], stack=[(0x180, 4, BASE + 0x45)], flags=THUMB)
    # mov r7, #119; svc #0: a ucontext whose arm_r0 is at 32. Its VFP record
    # at 232 states a size that is not a multiple of eight.
    svc = [words(0, 0xE3A07077, 0xEF000000)]
    def frame32(sp, pc, caller):
        return [(sp + 32 + 13 * 4, "3I", caller, BASE + 0x40, pc), (sp + 232, "II", 0x56465001, 281)]
    signal_chain("arm", ARM, svc, 256, frame32)
    # Thumb: movs r7, #173; svc #0, sampled at the svc.
    arch("arm-thumb-realtime-signal", ARM,
         image(0x200, (0, "HH", 0x27AD, 0xDF00), (0x80 + 128 + 32 + 52, "3I", BASE + 0x180, 0, BASE + 0x40)),
         2, 0x80, flags=THUMB)
    arch("arm-signal-frame-at-top", ARM, image(0x40, *svc), 0, 0x3C, flags=TOP)
    arch("arm-null-call", ARM, image(0x40), 0, 0x20, lr=0x10, flags=NULL_PC)

    # --- RV64. li a7, 139; ecall, a siginfo, and sc_regs at 176 with the PC,
    # ra and sp first (arch/riscv/include/uapi/asm/sigcontext.h). ---
    ecall = [words(0, 0x08B00893, 0x00000073)]
    def frame_riscv(sp, pc, caller):
        return [(sp + 128 + 176, "3Q", pc, BASE + 0x40, caller)]
    signal_chain("riscv", RISCV, ecall, 1024, frame_riscv)
    arch("riscv-signal-frame-truncated", RISCV, image(0x1B8, *ecall), 0, 0x80)
    # c.addi sp, -16; c.sdsp ra, 8(sp), then an instruction to scan past.
    def riscv(name, *parcels, pc=None, stack=((0x48, BASE + 0x20),), lr=0x10, **args):
        arch(name, RISCV, image(0x80, (0, "%dH" % len(parcels)) + parcels, *[(at, "Q", value) for at, value in stack]),
             2 * len(parcels) if pc is None else pc, 0x40, lr=lr, flags=START, **args)
    riscv("riscv-prologue", 0x1141, 0xE406)
    riscv("riscv-prologue-then-zcb", 0x1141, 0xE406, 0x9D4D)
    riscv("riscv-prologue-deallocates-too-much", 0x1141, 0xE406, 0x0141, 0x0141)
    riscv("riscv-prologue-misaligned-depth", 0x1161, 0xE406)
    riscv("riscv-prologue-sp-from-register", 0x1141, 0xE406, 0x812A)
    riscv("riscv-prologue-odd-return-address", 0x1141, 0xE406, stack=((0x48, BASE + 0x21),))
    riscv("riscv-prologue-pc-before-start", 0x1141, 0xE406, pc=0, start=4)
    riscv("riscv-prologue-pc-inside-instruction", 0x0113, 0xFF01, pc=2)
    riscv("riscv-stop-in-prologue", 0x1141, 0xE406, stop=2)
    arch("riscv-recursion-by-link-register", RISCV, image(0x80), 0x20, 0x40, lr=0x20)
    arch("riscv-cfi-return-column-only", RISCV, image(0x80), 0, 0x40, lr=0x20, program=b"\x0c\x02\x10")
    arch("riscv-cfi-odd-return-address", RISCV, image(0x80, (0x48, "Q", BASE + 0x21)), 0, 0x40,
         program=b"\x0c\x02\x10\x81\x01")
    # DWARF 5 sections 6.4.2 and 2.5.1. Each val_expression counts down
    # from 400, dereferencing the self-pointer at the CFA 11 times per
    # iteration. Recover ra = CFA and sp = CFA + 8 (RISC-V psABI, Integer
    # Register Convention). The next CFA is outside the image.
    loop = b"\x16" + b"\x06" * 11 + b"\x16\x31\x1c\x12\x28"
    expr = b"\x0a" + struct.pack("<H", 400) + loop + struct.pack("<h", -len(loop) - 2) + b"\x13"
    rules = bytes([0x16, 1, len(expr)]) + expr
    rules += bytes([0x16, 2, len(expr) + 2]) + expr + b"\x23\x08"
    arch("riscv-cfi-two-long-expressions", RISCV, image(0x48, (0x40, "Q", BASE + 0x40)),
         4, 0x40, program=b"\x0c\x02\x00" + rules)

    # --- LoongArch64. li.w a7, 139; syscall 0, a siginfo, and sc_pc at 176
    # before r0-r31 (arch/loongarch/include/uapi/asm/sigcontext.h). ---
    syscall = [words(0, 0x03822C0B, 0x002B0000)]
    def frame_loongarch(sp, pc, caller):
        return [(sp + 128 + 176, "5Q", pc, 0, BASE + 0x40, 0, caller)]
    signal_chain("loongarch64", LOONGARCH64, syscall, 1024, frame_loongarch)
    # addi.d sp, sp, -32; st.d ra, sp, 24.
    def loongarch64(name, *code, stack=BASE + 0x20, lr=0x10, **args):
        arch(name, LOONGARCH64, image(0x80, words(0, *code), (0x58, "Q", stack)), 4 * len(code), 0x40, lr=lr,
             flags=START, **args)
    loongarch64("loongarch64-prologue", 0x02FF8063, 0x29C06061)
    loongarch64("loongarch64-prologue-then-branch", 0x02FF8063, 0x29C06061, 0x50000000)
    loongarch64("loongarch64-prologue-overwrites-save", 0x02FF8063, 0x29C06061, 0x29806060)
    loongarch64("loongarch64-prologue-misaligned-return", 0x02FF8063, 0x29C06061, stack=BASE + 0x22)
    loongarch64("loongarch64-stop-in-prologue", 0x02FF8063, 0x29C06061, stop=4)
    loongarch64("loongarch64-cfi-repeats-frame", 0x02FF8063, lr=4, program=b"\x0c\x03\x00")

    # --- s390x is big endian. svc 119 finds its registers through a pointer
    # at 168, and svc 173 has a ucontext at 296 (arch/s390 signal.c). ---
    def frame_s390x(sp, pc, caller):
        context = sp + 160 + 8 + 128 + 40
        return [(context, "2Q", 0, pc), (context + 16 + 15 * 8, "Q", caller)]
    signal_chain("s390x", S390X, [(0, "BB", 0x0A, 173)], 1024, frame_s390x, order=">")
    legacy = lambda pointer: image(0x300, (0, "BB", 0x0A, 119), (0x80 + 168, "Q", pointer),
                                   (0x180, "2Q", 0, BASE + 0x40), (0x190 + 15 * 8, "Q", BASE + 0x200), order=">")
    arch("s390x-legacy-signal", S390X, legacy(BASE + 0x180), 0, 0x80)
    arch("s390x-legacy-signal-pointer-wraps", S390X, legacy((1 << 64) - 8), 0, 0x80)
    arch("s390x-null-call", S390X, image(0x40), 0, 0x20, lr=0x10, flags=NULL_PC)
    arch("s390x-cfi-odd-return-address", S390X, image(0x100, (0x40 + 112, "Q", BASE + 0x11), order=">"), 0, 0x40,
         program=b"\x0c\x0f" + uleb(160) + b"\x11\x0e\x06")

    # --- i386. pop eax; mov eax, 119; int 0x80. The sigcontext follows the
    # signal number, with ebp at 24, esp at 28 and eip at 56. ---
    sigreturn = [(0, "8B", 0x58, 0xB8, 0x77, 0, 0, 0, 0xCD, 0x80)]
    def frame_x86(sp, pc, caller):
        return [(sp + 4 + 24, "2I", BASE + 0x60, caller), (sp + 4 + 56, "I", pc)]
    signal_chain("x86", X86, sigreturn, 256, frame_x86)
    arch("x86-signal-frame-at-top", X86, image(0x40, *sigreturn), 0, 0x3C, flags=TOP)
    def x86(name, *parts, pc=0x10, sp=0x20, fp=0x40, **args):
        arch(name, X86, image(0x100, *parts), pc, sp, fp, **args)
    x86("x86-frame-records", words(0x40, BASE + 0x80, BASE + 0x11), words(0x80, 0, BASE + 0x12))
    x86("x86-frame-record-links-back", words(0x40, BASE + 0x80, BASE + 0x11), words(0x80, BASE + 0x40, BASE + 0x12))
    x86("x86-frame-record-below-stack", words(0x40, BASE + 0x80, BASE + 0x11), sp=0x60)
    arch("x86-frame-record-at-top", X86, image(0x40), 0, 0x20, 0x3C, flags=TOP)
    # A call of a null pointer: call eax ends at the address on the stack.
    x86("x86-null-call", (0x10, "BB", 0xFF, 0xD0), words(0x20, BASE + 0x12), words(0x40, 0, BASE + 0x13), flags=NULL_PC)
    x86("x86-null-call-without-call", words(0x20, BASE + 0x12), words(0x40, 0, BASE + 0x13), flags=NULL_PC)
    x86("x86-cfi-stack-wraps", flags=TOP, program=b"\x0c\x04\xff\xff\x03\x88\x01")

    # --- x86-64 heuristics: pop rbx; pop rbp; ret, a push and mov prologue,
    # and an epilogue that jumps to itself. ---
    def x86_64(name, *code, pc=0, flags=0, size=0x20):
        arch(name, X86_64, image(size, (0, "%dB" % len(code)) + code), pc, 0x10, flags=flags)
    x86_64("x86-64-epilogue", 0x5B, 0x5D, 0xC3)
    x86_64("x86-64-epilogue-leave", 0xC9, 0xC3)
    x86_64("x86-64-epilogue-unterminated", *[0x5B] * 32)
    x86_64("x86-64-epilogue-at-top", *[0x5B] * 32, flags=TOP)
    x86_64("x86-64-epilogue-pops-stack-pointer", 0x5C, 0xC3)
    x86_64("x86-64-epilogue-add-negative", 0x48, 0x83, 0xC4, 0xF8, 0xC3)
    x86_64("x86-64-prologue", 0x55, 0x53, 0x48, 0x83, 0xEC, 0x18, 0x90, pc=6, flags=START)
    # Intel SDM Vol. 2, PUSH: each one-byte push of rax saves eight bytes.
    arch("x86-64-long-prologue", X86_64, b"\x50" * 9000 + b"\x90", 9000, 0x10, flags=START)
    x86_64("x86-64-prologue-mid-instruction", 0x55, 0x48, 0x83, 0xEC, 0x18, 0x90, pc=3, flags=START)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare without changing the corpus")
    if parser.parse_args().check:
        corpus = ROOT
        with tempfile.TemporaryDirectory() as ROOT:
            main()
            raise SystemExit(subprocess.call(["diff", "-qr", corpus, ROOT]))
    else:
        main()
