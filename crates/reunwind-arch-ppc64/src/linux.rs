// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Linux PowerPC64 signal delivery and rt_sigreturn.

use super::{COLUMNS, Cursor, LR, Loc, SP};
use reunwind_core::{FrameSource, MemoryAccess, UnwindError};

// Linux arch/powerpc/kernel/vdso/sigtramp64.S and powerpc syscall.tbl.
// Power ISA Book I: bctrl; addi r1,r1,128; li r0,__NR_rt_sigreturn; sc.
const TRAMPOLINE: [u32; 4] = [0x4e80_0421, 0x3821_0080, 0x3800_00ac, 0x4400_0002];

impl Cursor {
    /// libunwind's signal query identifies the return PC of the handler.
    pub fn signal_trampoline(&self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        let pc = self.pc();
        if pc == 0 || !pc.is_multiple_of(4) || pc.checked_add(11).is_none() {
            return Ok(false);
        }
        Ok(memory.read_u32(pc)? == TRAMPOLINE[1]
            && memory.read_u32(pc + 4)? == TRAMPOLINE[2]
            && memory.read_u32(pc + 8)? == TRAMPOLINE[3])
    }

    // DEVIATION(ppc64-sigtramp, DWARF 5 §6.4.4): Recover the interrupted
    // context at each instruction of the Linux trampoline, including bctrl.
    // Why: Outside the handler's return PC libunwind (commit 80cf9885)
    // relies on CFI or the back chain, which can miss the interrupted PC.
    // The vDSO row with VMX saves exceeds our fixed CFI rule capacity.
    fn signal_position(&self, memory: &dyn MemoryAccess) -> Result<Option<usize>, UnwindError> {
        let pc = self.pc();
        if pc == 0 || !pc.is_multiple_of(4) {
            return Ok(None);
        }
        let word = memory.read_u32(pc)?;
        let Some(index) = TRAMPOLINE.iter().position(|&insn| insn == word) else {
            return Ok(None);
        };
        let Some(start) = pc.checked_sub(4 * index as u64) else {
            return Ok(None);
        };
        if start.checked_add(15).is_none() {
            return Ok(None);
        }
        // bctrl starts the trampoline since Linux v5.9 (commit 0138ba5783ae).
        // Older kernels have a nop there, and the restorer can also stand
        // alone on the stack.
        for (i, &insn) in TRAMPOLINE.iter().enumerate().skip(1) {
            if i == index {
                continue;
            }
            if memory.read_u32(start + 4 * i as u64)? != insn {
                return Ok(None);
            }
        }
        Ok(Some(index))
    }

    /// Try a signal step before DWARF lookup. Missing code bytes do not
    /// preclude a DWARF row, but a failed context read must reach the caller.
    pub fn try_step_linux_signal(
        &mut self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<bool>, UnwindError> {
        match self.signal_position(memory) {
            Ok(Some(0 | 1)) => self.step_linux_signal(memory).map(Some),
            // After addi the sampled r1 points past the linkage area.
            Ok(Some(_)) => self.restore_signal(memory, 0).map(Some),
            Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
            _ => Ok(None),
        }
    }

    /// Restore the interrupted context before the trampoline adjusts r1.
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        self.restore_signal(memory, 128)
    }

    fn restore_signal(
        &mut self,
        memory: &dyn MemoryAccess,
        linkage: u64,
    ) -> Result<bool, UnwindError> {
        FrameSource::Signal.note();
        let Loc::Val(sp) = self.location(SP) else {
            return Err(UnwindError::BadFrame);
        };
        // Linux arch/powerpc/kernel/vdso/sigtramp64.S, PTREGS. The
        // linkage area is followed by ucontext.uc_mcontext.regs.
        let ptr = sp
            .checked_add(linkage + 168 + 56)
            .ok_or(UnwindError::BadFrame)?;
        let regs = memory.read_u64(ptr)?;
        if regs == 0 || !regs.is_multiple_of(8) {
            return Err(UnwindError::BadFrame);
        }
        // Linux powerpc UAPI asm/{ptrace,sigcontext,elf}.h: PT_R0..R31,
        // PT_NIP, PT_CTR, PT_LNK and PT_XER. The 48-word GPR block is
        // followed by the FPR block. libunwind-ppc64.h numbers F0..F31
        // immediately after R31. CR fields are packed, not scalar slots.
        let slot = |index: u64| regs.checked_add(index * 8).ok_or(UnwindError::BadFrame);
        let mut next = [Loc::Null; COLUMNS];
        for i in 0..32 {
            next[i] = Loc::Mem(slot(i as u64)?);
            next[32 + i] = Loc::Mem(slot(48 + i as u64)?);
        }
        next[LR as usize] = Loc::Mem(slot(36)?);
        next[66] = Loc::Mem(slot(35)?);
        next[76] = Loc::Mem(slot(37)?);
        let sp = memory.read_u64(slot(SP)?)?;
        let pc = memory.read_u64(slot(32)?)?;
        self.advance(next, pc, sp, true)
    }
}
