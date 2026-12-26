// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux RV64 signal trampoline recognition and integer context recovery.
//!
//! Linux enters every signal handler with `ra` pointing at `__vdso_rt_sigreturn` in the vDSO
//! (arch/riscv/kernel/signal.c and vdso/rt_sigreturn.S), or, without an MMU, at a copy of its
//! two instructions in the signal frame. RISC-V never adopted `SA_RESTORER`
//! (include/uapi/asm-generic/signal-defs.h), so a C library cannot supply its own restorer:
//! glibc has none, and musl's unused `__restore_rt` (src/signal/riscv64/restore.s) holds the
//! same two instructions. QEMU's linux-user mode returns through its own vDSO or trampoline
//! page, which hold them too.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::{Cursor, NUM_REGS, SP, WORD_SIZE};

// `li a7, 139`: `addi x17, x0, __NR_rt_sigreturn` (RISC-V Unprivileged ISA §2.4 ADDI, an I-type
// OP-IMM instruction; __NR_rt_sigreturn is 139 in include/uapi/asm-generic/unistd.h). 139 does
// not fit the 6-bit signed immediate of `c.li` (§28.5.1), so there is no compressed form.
const LI_A7_RT_SIGRETURN: u32 = 0x08b0_0893;
// `ecall` (RISC-V Unprivileged ISA §2.8), which has no compressed form either.
const ECALL: u32 = 0x0000_0073;
const INSN_SIZE: u64 = 4;
// Instructions start on any 2-byte boundary when the C extension is present (RISC-V
// Unprivileged ISA §1.5), so the trampoline need not be 4-byte aligned.
const INSN_ALIGN: u64 = 2;

// rt_sigframe { struct siginfo info; struct ucontext uc; } (arch/riscv/kernel/signal.c), with
// the frame at the trampoline's stack pointer. siginfo is SI_MAX_SIZE = 128 bytes
// (include/uapi/asm-generic/siginfo.h).
pub const SIGINFO_SIZE: u64 = 128;

/// Offset of `uc_mcontext` in the kernel's `struct ucontext` (arch/riscv/include/uapi/asm/
/// ucontext.h): `uc_flags`, `uc_link`, `stack_t uc_stack`, an 8-byte `sigset_t uc_sigmask`
/// padded to 128 bytes, then `struct sigcontext`, whose Q-extension FP state makes it 16-byte
/// aligned (uapi/asm/sigcontext.h, uapi/asm/ptrace.h). `sc_regs`, a `user_regs_struct` of pc and
/// then x1–x31, starts it. On RV64 the preceding fields take 8 + 8 + 24 + 8 + 120 = 168 bytes,
/// rounded up to 176 for alignment.
pub const SIGCONTEXT_OFFSET: u64 = 176;

impl Cursor {
    /// Recognize the Linux signal trampoline (`li a7, 139; ecall`) at either of its two
    /// instructions.
    pub fn is_linux_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.try_is_linux_signal_trampoline(memory).unwrap_or(false)
    }

    /// Like `is_linux_signal_trampoline`, but propagate instruction-read errors for
    /// explicit `unw_is_signal_frame` queries.
    pub fn try_is_linux_signal_trampoline(
        &self,
        memory: &dyn MemoryAccess,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 || !self.pc.is_multiple_of(INSN_ALIGN) {
            return Ok(false);
        }
        // DEVIATION(riscv-sigreturn-ecall, unw_is_signal_frame man page): The trampoline is a
        // signal frame whether the PC is at its `li a7, 139` or at its `ecall`, so both are
        // recognized. libunwind compares the two instructions starting at the PC only, so a
        // frame stopped at the `ecall`, by a profiling sample or a ptrace stop there or by a
        // second signal arriving between the two instructions, is not a signal frame to it.
        // Interop impact: such a frame unwinds through its rt_sigframe here; libunwind steps it
        // with the trampoline's CFI (the kernel's describes no saved registers) or its
        // fallbacks, none of which read the rt_sigframe, and does not reach the interrupted
        // frame.
        // Why: libunwind's RISC-V check has read the instruction pair at the PC since the port
        // added it (commit abd15da8); commit 3705baed dropped its 8-byte alignment test so that
        // any even PC is checked, but kept the single position.
        match read_instruction(memory, self.pc)? {
            LI_A7_RT_SIGRETURN => {
                let next = self
                    .pc
                    .checked_add(INSN_SIZE)
                    .ok_or(UnwindError::BadFrame)?;
                Ok(read_instruction(memory, next)? == ECALL)
            }
            ECALL => {
                let prev = self
                    .pc
                    .checked_sub(INSN_SIZE)
                    .ok_or(UnwindError::BadFrame)?;
                Ok(read_instruction(memory, prev)? == LI_A7_RT_SIGRETURN)
            }
            _ => Ok(false),
        }
    }

    /// Step through a Linux signal trampoline using the rt_sigframe on its stack. The
    /// interrupted PC is an activation address and is used as-is for the next CFI lookup.
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        match self.try_is_linux_signal_trampoline(memory) {
            Ok(true) => {}
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => return Err(UnwindError::NoInfo),
        }
        reunwind_core::FrameSource::Signal.note();

        let word = u64::from(WORD_SIZE);
        let base = self
            .sp
            .checked_add(SIGINFO_SIZE + SIGCONTEXT_OFFSET)
            .ok_or(UnwindError::BadFrame)?;
        base.checked_add(NUM_REGS as u64 * word - 1)
            .ok_or(UnwindError::BadFrame)?;
        // user_regs_struct holds PC then x1–x31. The following __riscv_d_ext_state
        // starts with f0–f31 in order (Linux uapi/asm/{ptrace,sigcontext}.h).
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (index, slot) in locations.iter_mut().enumerate() {
            *slot = RegisterLocation::Mem(
                base.checked_add(index as u64 * word)
                    .ok_or(UnwindError::BadFrame)?,
            );
        }
        let pc = memory.read_u64(base)?;
        let sp_slot = base.checked_add(SP * word).ok_or(UnwindError::BadFrame)?;
        let sp = memory.read_u64(sp_slot)?;
        self.finish_step(locations, pc, RegisterLocation::Mem(base), sp, true)
    }
}

fn read_instruction(memory: &dyn MemoryAccess, address: u64) -> Result<u32, UnwindError> {
    // RISC-V Unprivileged ISA §1.5: instructions are stored as 16-bit little-endian parcels,
    // lowest parcel first, whatever the data endianness.
    let mut bytes = [0; INSN_SIZE as usize];
    memory.read_bytes(address, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}
