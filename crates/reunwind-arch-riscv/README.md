<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-riscv

Unwind 64-bit RISC-V register captures with DWARF rows and signal
frames. The `no_std` cursor works with RV64 target snapshots on another
host. Use little-endian memory for the Linux LP64D target. Native helpers
in `local` are available on RV64 Linux and FreeBSD.

Vector CFA expressions can request the read-only `vlenb` CSR through
DWARF column 7202. Remote readers must supply it from the capture or
return `BadReg`. Native Linux reads the CSR when the auxiliary vector
advertises V. The first such read may activate the thread's vector state.

When a frame has no CFI, pass the start of the procedure containing
`cursor.lookup_ip()` to `step_without_info`. It scans up to 4 KiB of
straight-line RV64GCV code before the PC. If the computed entry SP lacks
16-byte alignment, the cursor discards the scan and tries the link register.
It tracks SP adjustments by an
immediate or by a register holding a known constant, such as the
`lui a0, 2; addi a0, a0, -656; sub sp, sp, a0` of a large frame, and stack
saves and reloads of RA and s0–s11, including compressed forms. Constants
are followed through LUI, ADDI, ADDIW, SLLI, ADD, SUB and their compressed
forms; a call forgets those in registers it may change (deviation
`riscv-prologue-register-adjust`).
An ordinary call through RA can return to the next instruction. A call
through t0, such as the `jal t0, __riscv_save_<n>` of a GCC or LLVM
`-msave-restore` prologue, is followed into the routine until it returns
through t0. The routine may change only temporaries and argument
registers, and its stack adjustment and saves apply to the caller's frame
(deviation `riscv-prologue-save-routine`).

A save records the first SP-relative doubleword store of a register that
still holds its value from procedure entry. A later store that overwrites
or tears a save with another value, or any store below SP, cancels the scan
(deviation `riscv-prologue-store-tracking`). Stores through a copy of SP or
a frame pointer such as `addi s0, sp, N` are checked the same way. A store
through a register that may point into the frame at an unknown offset,
such as one computed from SP or left by a call, cancels the scan. Once a
frame address has been passed in a0–a7, in t2 or t3–t6 (a static chain
or LLVM fastcc arguments), or stored to memory, every later call or ECALL
may return it in a0 or a1. A store through either then cancels the scan,
even when the callee returned an unrelated pointer. The scan does not know
how many arguments a callee takes, so a stale frame address left in one of
those registers, such as the `addi a1,sp,8` of an array lookup before a
one-argument call, counts as passed.

Some frame addresses are not followed:

- pointers loaded from memory;
- copies made through floating-point or vector registers, such as
  `fmv.d.x` and back.

A store through such a copy is not checked against the saves.

Branches, other jumps, unknown SP changes and unreadable code cancel the
scan. So does any instruction the scanner does not model, such as a custom
or reserved opcode or one longer than 32 bits (deviation
`riscv-prologue-unknown-insn`). Pinned libunwind skips such instructions.
Code built with Zcmp is out of scope: its `cm.push` and `cm.pop` reuse the
C.FSDSP encoding, which the scanner decodes as an RV64GC floating-point store.

The native cursor uses ELF symbols. Remote C callers can supply the start
through the offset returned by `get_proc_name`, and can use
`step_without_info_with` or `step_without_info_remote_with` to read a
memory-backed return address separately from prologue instruction scanning
(for example, to terminate cleanly on a bounded perf stack snapshot).
Without a usable scan the cursor keeps SP and consumes the live link
register once. That register holds the caller only until the procedure's
first ordinary call. After it, the next frame is the call's return site in
the same procedure.

```rust
use reunwind_arch_riscv::{Cursor, PC, RA, SP, SliceMemory};

let mut regs = [0; PC as usize + 1];
regs[PC as usize] = 0x1002;
regs[SP as usize] = 0x8000;
regs[RA as usize] = 0x2040;
let mut cursor = Cursor::new(&regs).unwrap();
// C.ADDI sp,-16 (RISC-V Unprivileged ISA 20260120 §§28.5.2 and 28.8).
let memory = SliceMemory::new(0x1000, &[0x41, 0x11]);
assert!(cursor.step_without_info(Some(0x1000), &memory, &regs).unwrap());
assert_eq!(cursor.pc(), 0x2040);
assert_eq!(cursor.sp(), 0x8010);
assert!(!cursor.step_without_info_remote(&memory, &regs).unwrap());
```

The `RegisterReader` supplies x1–x31 by number and the PC as `PC`. Register x0 always
reads as zero. For LP64D, f0–f31 use numbers 32–63 and hold raw floating-point
bits. An explicit DWARF rule can use captured fs0–fs11 across frames
that leave those registers untouched. This does not create public save
locations for the captured values. The public PC register and the DWARF alternate return-address column
both have number 64. In CFI this number designates a rule for recovering a
return address. The `regnum` module maps register numbers between the two
interfaces (RISC-V psABI, DWARF Register Numbers).

Check `is_signal_trampoline` before selecting a DWARF row, since the CFI of
the vDSO trampoline of Linux can omit the saved registers. FreeBSD's has none.
Signal frames have the layout of the operating system that the crate is built
for. `step_dwarf` accepts
eight-byte addresses. DWARF rules and signal frames can supply floating-point
register locations.
