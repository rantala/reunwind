#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

"""Generate the LA64 encoding table used by the LoongArch64 prologue scan.

Reads Appendix B, Table 93 ("Table of instruction encoding") from the HTML
edition of the LoongArch Reference Manual, Volume 1 (version 1.10):
https://loongson.github.io/LoongArch-Documentation/LoongArch-Vol1-EN.html

Usage: scripts/gen-loongarch-encodings.py <LoongArch-Vol1-EN.html> \
           > crates/reunwind-arch-loongarch64/src/encoding.rs
"""

import html
import re
import sys

# Branches and jumps (major opcodes 0x10-0x1b) are decoded by the scanner
# itself. Privileged instructions, which user code cannot execute, and the
# debug-mode DBCL are left out so that the scan treats them as unknown.
CONTROL = {"BEQZ", "BNEZ", "BCEQZ", "BCNEZ", "JIRL", "B", "BL", "BEQ", "BNE", "BLT", "BGE", "BLTU", "BGEU"}
PRIVILEGED = re.compile(r"^(CSR|IOCSR|CACOP|LDDIR|LDPTE|TLB|ERTN|IDLE|INVTLB|DBCL)")
# Rows whose rd field (bits 4:0) is a general-purpose source, not a destination.
STORES = re.compile(r"^(ST|STX|STPTR|STGT|STLE)\.[BHWD]$")
# Rows that write memory at an address formed from rj (§§2.2.5, 2.2.7, 3.2.6, 3.2.7).
MEMORY_WRITES = re.compile(r"^(F?ST(X|PTR|GT|LE)?|SC(REL)?|AM[A-Z_]+)\.")
# RDTIME{L/H}.W and RDTIME.D also write the counter ID to rj (§2.2.10.4).
WRITES_RJ = re.compile(r"^RDTIME")
# Bytes written by each memory-writing row, from its name suffix (§§2.2.5,
# 2.2.7, 3.2.6, 3.2.7). SC.Q writes the pair rd and rk (§2.2.7.5).
WIDTHS = {"B": 1, "H": 2, "W": 4, "WU": 4, "S": 4, "D": 8, "DU": 8, "Q": 16}
# Rows whose rd or fd is not computed from their register operands: loads,
# atomics, timers, CPUCFG and moves from condition-flag or control registers.
NOT_COMPUTED = re.compile(r"^(LD|FLD|LL|SC|AM|RDTIME|CPUCFG|MOVCF|MOVFCSR)")
# Rows whose destination keeps bits of its previous value: §2.2.3.8 BSTRINS
# inserts into rd, §2.2.1.4 LU32I.D keeps bits 31:0 of rd, and §3.2.4.3
# MOVGR2FR.W leaves bits 63:32 of fd uncertain and MOVGR2FRH.W keeps 31:0.
# §3.2.4.6 MOVCF2FR writes only bit 0 of fd.
FROM_DEST = re.compile(r"^(BSTRINS\.|LU32I\.D$|MOVGR2FRH?\.W$|MOVCF2FR$)")
# §3.1.3.1: an FP register that receives a single-precision or word result,
# such as from FLD.S, FADD.S or FTINT.W.D, may keep any value in bits 63:32.
SINGLE_FD = re.compile(r"^[A-Z0-9]+\.[SW](\.|$)")
# The register a memory-writing row stores (§§2.2.5, 2.2.7, 3.2.6): rk for
# the AM* atomics, rd and rk for SC.Q, fd for FP stores and rd otherwise.
FLAGS = [
    "WRITES_RD", "WRITES_RJ", "WRITES_MEMORY", "INDEXED", "WRITES_FD", "FROM_RJ", "FROM_RK",
    "FROM_DEST", "FROM_FJ", "FROM_FK", "FROM_FA", "STORES_RD", "STORES_RK", "STORES_FD",
]
BIT = {flag: 1 << index for index, flag in enumerate(FLAGS)}


def rows(path):
    text = open(path, encoding="utf-8").read()
    start = text.index("Table of instruction encoding</caption>")
    table = text[start : text.index("</table>", start)]
    for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
        cells = []
        for attrs, body in re.findall(r"<t[dh]([^>]*)>(.*?)</t[dh]>", row, re.S):
            span = re.search(r'colspan="(\d+)"', attrs)
            cells.append((int(span.group(1)) if span else 1, " ".join(html.unescape(re.sub(r"<[^>]+>", " ", body)).split())))
        if cells and re.fullmatch(r"[A-Z][A-Z0-9._]*(\.cond\.[SD])?", cells[0][1]):
            yield cells


def main():
    entries = []
    for cells in rows(sys.argv[1]):
        name = cells[0][1]
        if name in CONTROL or PRIVILEGED.match(name):
            continue
        operands = cells[1][1] if cells[1][0] == 1 and cells[1][1] not in "01" else ""
        fields = cells[2:] if operands else cells[1:]
        mask = match = 0
        bit = 32
        for span, value in fields:
            if span == 1 and value in ("0", "1"):
                bit -= 1
                mask |= 1 << bit
                match |= int(value) << bit
            else:
                bit -= span
        if bit != 0:
            sys.exit(f"{name}: fields cover {32 - bit} bits")
        memory = MEMORY_WRITES.match(name)
        flags = set()
        if operands.startswith("rd") and not STORES.match(name):
            flags.add("WRITES_RD")
        if operands.startswith("fd") and not memory:
            flags.add("WRITES_FD")
        if WRITES_RJ.match(name):
            flags.add("WRITES_RJ")
        if re.match(r"^F?STX\.", name):
            flags.add("INDEXED")
        if memory:
            flags.add("WRITES_MEMORY")
            if name.startswith("F"):
                flags.add("STORES_FD")
            if name.startswith("AM") or name == "SC.Q":
                flags.add("STORES_RK")
            if not name.startswith(("F", "AM")):
                flags.add("STORES_RD")
        if flags & {"WRITES_RD", "WRITES_FD"} and not NOT_COMPUTED.match(name):
            sources = operands.split(", ")[1:]
            for field in ("rj", "rk", "fj", "fk", "fa"):
                if field in sources:
                    flags.add("FROM_" + field.upper())
        if (flags & {"WRITES_RD", "WRITES_FD"} and FROM_DEST.match(name)) or (
            "WRITES_FD" in flags and SINGLE_FD.match(name)
        ):
            flags.add("FROM_DEST")
        effect = sum(BIT[flag] for flag in flags)
        width = WIDTHS[name.rsplit(".", 1)[1]] if memory else 0
        entries.append((mask, match, (effect, width), name))
    for i, (m1, v1, e1, n1) in enumerate(entries):
        for m2, v2, e2, n2 in entries[i + 1 :]:
            if (m1 & m2) & (v1 ^ v2) == 0 and e1 != e2:
                sys.exit(f"{n1} and {n2} overlap with different effects")
    print("// SPDX-License-Identifier: MIT OR Apache-2.0")
    print("// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>")
    print()
    print("//! LA64 base encodings from LoongArch Reference Manual Volume 1 v1.10,")
    print("//! Appendix B, Table 93, without branches, privileged instructions and DBCL.")
    print("//! Generated by `scripts/gen-loongarch-encodings.py`. Do not edit.")
    print()
    docs = {
        "WRITES_RD": "Bits 4:0 name a general-purpose destination rather than a source or\n/// an FP, condition-flag or hint field.",
        "WRITES_RJ": "Bits 9:5 name a second general-purpose destination.",
        "WRITES_MEMORY": "The instruction writes memory at an address formed from rj.",
        "INDEXED": "The store address is rj + rk (§§2.2.5.2 and 3.2.6.2).",
        "WRITES_FD": "Bits 4:0 name a floating-point destination fd.",
        "FROM_RJ": "The destination is computed from the general-purpose register rj (bits 9:5).",
        "FROM_RK": "The destination is computed from the general-purpose register rk (bits 14:10).",
        "FROM_DEST": "The destination keeps bits of its previous value.",
        "FROM_FJ": "The destination is computed from the floating-point register fj (bits 9:5).",
        "FROM_FK": "The destination is computed from the floating-point register fk (bits 14:10).",
        "FROM_FA": "The destination is computed from the floating-point register fa (bits 19:15).",
        "STORES_RD": "The value stored comes from the general-purpose register rd.",
        "STORES_RK": "The value stored comes from the general-purpose register rk.",
        "STORES_FD": "The value stored comes from the floating-point register fd.",
    }
    for flag in FLAGS:
        print(f"/// {docs[flag]}")
        print(f"pub(crate) const {flag}: u16 = {BIT[flag]};")
    print()
    print("/// `(mask, match, effects, width)` for each row, where `width` is the")
    print("/// number of bytes a memory-writing row stores.")
    print("#[rustfmt::skip]")
    print(f"pub(crate) const ENCODINGS: [(u32, u32, u16, u8); {len(entries)}] = [")
    for mask, match, (effect, width), name in entries:
        names = " | ".join(flag for flag in FLAGS if effect & BIT[flag]) or "0"
        print(f"    (0x{mask:08x}, 0x{match:08x}, {names}, {width}), // {name}")
    print("];")


main()
