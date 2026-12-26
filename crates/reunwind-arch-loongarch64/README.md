<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-loongarch64

Apply DWARF call-frame rows to a LoongArch64 integer register capture.
Initialize the cursor with the sampled PC and stack pointer. Supply the
original general-purpose registers by DWARF number and little-endian target
memory to each step. The cursor tracks saved register locations across calls.

The sampled PC is a separate argument because the libunwind public register
number for PC (33) denotes floating-point register f1 in DWARF. A leaf
frame can return through its live r1. After an ordinary return, the next
frame needs a rule to recover its own return address.

When a frame has no CFI, pass the start of the procedure containing
`cursor.lookup_ip()` to `step_without_info`. It scans up to 4 KiB of
straight-line LA64 code before the PC. It tracks ADDI.D and ADDU16I.D
adjustments of SP, ADD.D and SUB.D adjustments by constants built with
LU12I.W, ORI and ADDI.D, saves and reloads of ra, fp, s0–s8 and fs0–fs7
through SP or a register known to point into the frame (such as fp), and
every other write to them. A save is the first doubleword
store of a register that still holds its entry value. Reloading a register
from its own save ends the save; a load from elsewhere keeps it. Calls are
followed.
The caller's SP is the entry SP, which must be 16-byte aligned, and its PC
is the saved ra or, if the procedure has not written ra, the live one.

Branches, other jumps, other writes to SP, stores below SP, stores that
overwrite or tear a save, stores through SP at an unknown offset, unreadable
code, a misaligned return address and any instruction outside the base ISA
of the LoongArch Reference Manual Volume 1 (such as LSX, LASX and LBT) keep
the frame and end the walk. So does a store through a register that may
point into the frame at an unknown offset, such as one computed from SP by
an operation the scan does not follow or left by a call. Atomics, SC and
the bounds-checked stores write the width their name gives (16 bytes for
SC.Q). A frame address copied through an FP register, with MOVGR2FR,
FMOV, FSEL or any other FP operation and back with MOVFR2GR, is
followed. A single-precision or word result, such as from FLD.S, leaves
the upper half of the register possibly holding the copy. Once one has been passed in a0–a7, fa0–fa7 or the GCC static
chain t8, or stored to memory, every later call, SYSCALL or BREAK may
return it in a0, a1, fa0 or fa1. A store through such a register then
ends the walk, even when the callee returned an unrelated value. The scan
does not know how many arguments a callee takes, so a stale frame address
left in one of those registers, such as the `addi.d a1,sp,0` of an array
lookup before a call without arguments, counts as passed. A load
through a possible frame address only replaces its destination. Pointers loaded
from memory are not tracked, so a store through one is not checked
against the saves. Stack-clash-protected large frames probe the stack in
a loop, whose branch also ends the walk. Pinned libunwind ends
the walk at every frame without CFI (deviation `loongarch64-prologue-scan`).

The native cursor uses ELF symbols. Remote C callers supply the start
through the offset returned by `get_proc_name`. The base-ISA encoding
table is generated from Volume 1, Appendix B by
`scripts/gen-loongarch-encodings.py`.

At the Linux signal restorer entry, call `step_linux_signal` before applying
a DWARF row. It recovers the interrupted PC, SP and integer register
locations from the signal frame. The next lookup uses the exact interrupted PC.

On native LoongArch64 Linux, `local::LocalCursor` reads a live ucontext
and tracks CFI save locations for all 32 floating-point columns as well
as the GPRs. The C ABI retains a register's previous location when a row
omits its rule. Ordinary resume restores the LP64D callee-saved f24–f31.
After an optional LBT record, signal recovery uses the low doubleword of
each FPU, LSX or LASX register. An invalid extension leaves FP registers
unavailable while the integer context can still be recovered.

Run `cargo test -p reunwind-arch-loongarch64` for the host tests.
`scripts/verify-loongarch64.sh` checks the GNU/Linux target headers and runs
the cursor tests under QEMU, including a replay checked against a signal
handler's `ucontext_t`.
