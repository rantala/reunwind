#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

"""Replay synthetic PPC64 samples with host perf."""

import argparse
import os
from pathlib import Path
from struct import pack, pack_into
import subprocess
from tempfile import TemporaryDirectory


SP = 0x20000000


def samples(binary, triple):
    symbols = {}
    for line in subprocess.check_output([f"{triple}-nm", binary], text=True).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)

    if binary.name == "red_zone":
        # ppc64-red-zone-cfa: r31 is saved below the sample. The fixed
        # and dynamic allocations are 32 bytes each. Only the original
        # back chain leads to the saved LR at CFA+16 (ELFv2 §2.2.2).
        leaf = symbols["loader_leaf"] + 8
        lr = symbols["loader_call"] + 32
        chain = ["loader_leaf", "loader_call"]
        slots = {0: SP + 64, 80: symbols["_start"] + 4}
        yield leaf, lr, 0, 0, slots, [*chain, "_start"]
        # With no usable back chain, retain only the known frames.
        yield leaf, lr, 0, 0, {0: SP}, chain

        # A wrapper saves LR but passes r31 through. By the time loader_call
        # needs r31, the spill at sampled SP-8 is 56 bytes below its r1.
        lr = symbols["loader_wrapper"] + 16
        chain = ["loader_leaf", "loader_wrapper", "loader_call"]
        slots = {0: SP + 48, 48: SP + 112,
                 64: symbols["loader_call"] + 36, 128: symbols["_start"] + 4}
        yield leaf, lr, 0, 0, slots, [*chain, "_start"]
        yield leaf, lr, 0, 0, {**slots, 48: SP + 48}, chain
        # The next call has an explicit, invalid r31 save at the same address.
        yield leaf, lr + 4, 0, 0, slots, chain
        return

    # Reconstruct the stacks in src/ppc64le/{edge,savegpr}.S. Both
    # workloads store LR at caller SP + 16 (ELFv2 §2.2.2).
    spin = symbols["spin"] + 4
    if binary.name == "edge":
        # ELFv2 §2.3.2.1: r12 identifies the global entry. The first
        # FDE starts at the local entry, after the TOC setup pair.
        entry = symbols["ppc_entry"]
        for offset in (0, 4, 8):
            yield entry + offset, symbols["_start"] + 24, 0, entry, {}, ["ppc_entry", "_start"]
        slots = {0: SP + 32, 32: SP + 64, 48: symbols["ppc_entry"] + 32,
                 80: symbols["_start"] + 24}
        yield spin, symbols["ppc_backchain"] + 16, 0, entry, slots, [
            "spin", "ppc_backchain", "ppc_entry", "_start"]
        return

    # In spin, ppc_save_frame has allocated 64 bytes above the loop's 32.
    frame = symbols["ppc_save_frame"]
    loop_pc = symbols["ppc_save_loop"] + 20
    start_pc = symbols["_start"] + 12
    slots = {0: SP + 64, 64: SP + 96, 80: loop_pc, 112: start_pc}
    outer = ["ppc_save_loop", "_start"]
    yield spin, frame + 32, loop_pc, 0, slots, ["spin", "ppc_save_frame", *outer]

    # Sample before each instruction. Neither helper owns a stack frame.
    # The save routine returns to the instruction after bl. The restore
    # routine is tail-called and must skip the stale LR until mtlr executes.
    save, restore = "_savegpr0_29", "_restgpr0_29"
    for offset in range(0, 20, 4):
        slots = {0: SP + 32, 48: start_pc}
        if offset == 16:
            slots[16] = loop_pc
        yield symbols[save] + offset, frame + 8, loop_pc, 0, slots, [save, "ppc_save_frame", *outer]
    for offset in range(0, 24, 4):
        slots = {0: SP + 32, 16: loop_pc, 48: start_pc}
        lr = frame + 32 if offset < 12 else loop_pc
        yield symbols[restore] + offset, lr, loop_pc if offset else 0, 0, slots, [restore, *outer]


def linkage_samples(binary, triple, base):
    # ELFv1 §3.5.11 and ELFv2 §2.3.6. Locate the linker-generated stub
    # and its real bl call site instead of assuming fixed text addresses.
    disasm = subprocess.check_output(
        [f"{triple}-objdump", "-d", "--no-show-raw-insn", binary], text=True)
    instructions = [line.split() for line in disasm.splitlines()]
    for fields in instructions:
        if len(fields) == 4 and fields[1] == "bl" and fields[3].endswith(".plt_call.lib_inner>"):
            lr = base + int(fields[0].rstrip(":"), 16) + 4
            entry = base + int(fields[2], 16)
            stub = fields[3][1:-1]
            break
    else:
        raise SystemExit("missing lib_outer call to the lib_inner linkage stub")

    # Sample through the final branch, excluding alignment padding.
    # The stub has no frame. A zero saved LR terminates lib_outer.
    pc = entry
    for fields in instructions:
        if len(fields) >= 2 and fields[0] == f"{pc - base:x}:":
            yield pc, lr, 0, 0, {}, [stub, "lib_outer"]
            if fields[1] in ("bctr", "b"):
                return
            pc += 4
    raise SystemExit(f"missing final branch in {stub}")


def recording(arch, binary, base, ip, lr, r0, r12, slots, *, check_exec=False):
    order = ">" if arch == "ppc64" else "<"

    def words(*values):
        return pack(f"{order}{len(values)}Q", *values)

    def record(kind, payload, flags=0):
        # Linux perf_event.h, perf_event_header and PERF_RECORD_MISC_USER.
        payload += bytes(-len(payload) % 8)
        return pack(order + "IHH", kind, 2 | flags, 8 + len(payload)) + payload

    stack = bytearray(512)
    for offset, value in slots.items():
        pack_into(order + "Q", stack, offset, value)

    # Linux perf_event.h, perf_event_attr (VER7) and PERF_RECORD_SAMPLE.
    # Software CPU clock, IP, TID, TIME, CALLCHAIN, PERIOD, REGS_USER,
    # STACK_USER. The recorded callchain is empty, so perf must unwind.
    attr = bytearray(128 + 16)  # perf_file_attr includes the ID section.
    sample_type = sum(1 << bit for bit in (0, 1, 2, 5, 8, 12, 13))
    pack_into(order + "IIQQQ", attr, 0, 1, 128, 0, 1, sample_type)
    # Linux arch/powerpc/include/uapi/asm/perf_regs.h: R0, R1, R12, NIP, LINK.
    regs = sum(1 << bit for bit in (0, 1, 12, 32, 36))
    pack_into(order + "QI", attr, 80, regs, len(stack))
    # Force a collision with a live host PID. Offline replay must use
    # HEADER_ARCH even if /proc/<pid>/exe is readable on the host.
    pid = os.getpid() if check_exec else 123
    ids = pack(order + "II", pid, pid)

    def mapping(start):
        return record(1, ids + words(start, 65536, 0) + bytes(binary) + b"\0")  # MMAP

    # Linux PERF_RECORD_MMAP. The stack mapping extends below r1, but
    # PERF_SAMPLE_STACK_USER does not. Perf distinguishes a missing
    # word in a known mapping from an address with no mapping at all.
    stack_map = record(1, ids + words(SP - 65536, 131072, 0) + b"[stack]\0")
    data = record(3, ids + b"edge\0")  # PERF_RECORD_COMM
    after_exec = check_exec and binary.name == "red_zone"
    if after_exec:
        # Linux perf_event.h, PERF_RECORD_MISC_COMM_EXEC. An old mapping
        # below the new one must not supply the .eh_frame_hdr base.
        data += mapping(base - 65536)
        data += record(3, ids + b"exec\0", 1 << 13)
    # A real exec can map the stack before the first ELF image.
    image = mapping(base)
    data += stack_map + image if check_exec else image + stack_map
    if after_exec:
        data += record(3, ids + b"renamed\0")  # A plain COMM preserves the map.
    # PERF_SAMPLE_REGS_ABI_64 precedes the five registers.
    sample = words(ip) + ids + words(10**9, 1, 0, 2, r0, SP, r12, ip, lr, len(stack))
    data += record(9, sample + stack + words(len(stack)))

    # Linux tools/perf/Documentation/perf.data-file-format.txt, file
    # header and feature sections. perf uses HEADER_HOSTNAME (3) to
    # detect the bitmap word size for cross-endian data (util/header.c).
    features = {
        3: pack(order + "I64s", 64, b"guest"),
        6: pack(order + "I64s", 64, arch.encode()),  # HEADER_ARCH
        7: pack(order + "II", 1, 1),  # HEADER_NRCPUS
    }
    header_size = 104
    offset = header_size + len(attr)
    cursor = offset + len(data) + 16 * len(features)
    header = words(int.from_bytes(b"PERFILE2", "little"), header_size, len(attr),
                   header_size, len(attr), offset, len(data), 0, 0,
                   sum(1 << bit for bit in features), 0, 0, 0)
    sections = bytearray()
    for payload in features.values():
        sections += words(cursor, len(payload))
        cursor += len(payload)
    return header + attr + data + sections + b"".join(features.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("ppc64le", "ppc64"), default="ppc64le")
    parser.add_argument("--check-exec", action="store_true",
                        help="map the stack first and check that exec replaces old mappings")
    parser.add_argument("perf", type=Path)
    parser.add_argument("libdir", type=Path)
    args = parser.parse_args()
    triple = "powerpc64-linux-gnu" if args.arch == "ppc64" else "powerpc64le-linux-gnu"
    root = Path(__file__).resolve().parents[1]
    progs = Path(os.environ.get("PROGS", root / "vendor/perf-backtrace-test-progs"))
    env = dict(os.environ, LD_LIBRARY_PATH=str(args.libdir.resolve()), PERF_CONFIG="/dev/null")
    # Check the resolved DSO as well as the chain. A system perf with a
    # different backend could otherwise succeed on exactly this recording.
    library = args.libdir.resolve() / "libunwind-ppc64.so.11"
    loaded = subprocess.check_output(["ldd", args.perf.resolve()], env=env, text=True)
    if f"libunwind-ppc64.so.11 => {library} (" not in loaded:
        raise SystemExit(f"perf did not load {library}")
    with TemporaryDirectory() as tmp:
        data = Path(tmp) / "perf.data"
        base = 0x10000000
        workloads = ["edge", "savegpr", "red_zone", "libwork.so"]
        if args.arch == "ppc64le":
            workloads.append("libwork-now.so")
        for name in workloads:
            binary = Path(tmp) / name
            if name.endswith(".so"):
                # With immediate binding and RELRO, GNU ld can place .plt
                # below .got and needs addis to reach the slot from r2.
                binding = "now" if name == "libwork-now.so" else "lazy"
                subprocess.run([f"{triple}-gcc", "-shared", "-fPIC", "-O2",
                                "-fasynchronous-unwind-tables",
                                f"-Wl,--eh-frame-hdr,-z,relro,-z,{binding}",
                                "-o", binary, progs / "src/c/libwork.c"], check=True)
                cases = linkage_samples(binary, triple, base)
            else:
                source = (root / "tests/perf/ppc64_red_zone.S" if name == "red_zone"
                          else progs / f"src/ppc64le/{name}.S")
                subprocess.run([f"{triple}-gcc", "-mabi=elfv2", "-nostdlib", "-static",
                                f"-Wl,--eh-frame-hdr,-Ttext-segment={base:#x}",
                                "-o", binary, source], check=True)
                cases = samples(binary, triple)
            for ip, lr, r0, r12, slots, expected in cases:
                data.write_bytes(recording(args.arch, binary, base, ip, lr, r0, r12, slots,
                                           check_exec=args.check_exec))
                output = subprocess.check_output(
                    [args.perf.resolve(), "script", "--unwind-style=libunwind", "-i", data,
                     "-F", "ip,sym"], env=env, text=True)
                chain = [line.split()[-1] for line in output.splitlines() if line.strip()]
                if chain != expected:
                    raise SystemExit(f"{name} at {ip:#x}: expected {expected}, got {chain}")
                print(f"{args.arch} {ip:#x}:", " -> ".join(chain))


if __name__ == "__main__":
    main()
