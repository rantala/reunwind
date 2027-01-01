// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! AArch64 signal frames and procedure linkage table entries.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::context::{
    ABI_CURSOR_MATCHES_INSIDE, SIGINFO_SIZE, TRAMPOLINE, UCONTEXT_GPRS, signal_fp_base,
    signal_vector_granule,
};
use crate::{Cursor, NUM_REGS, PC, SP};

// A64 instructions are 4 bytes wide.
const INSN_SIZE: u64 = 4;
const REG_SIZE: u64 = 8;

impl Cursor {
    /// Recognize the four-instruction AArch64 PLT sequence at any of its instructions.
    pub fn is_plt_entry(&self, memory: &dyn MemoryAccess) -> bool {
        // Arm SysV ABI for AArch64, Procedure Linkage Table: ADRP x16, LDR x17,[x16],
        // ADD x16,x16, BR x17. Masks exclude the immediates and ADD's optional LSL #12 (Arm A64 ISA).
        const PLT: [(u32, u32); 4] = [
            (0x9f00_001f, 0x9000_0010),
            (0xffc0_03ff, 0xf940_0211),
            (0xff80_03ff, 0x9100_0210),
            (u32::MAX, 0xd61f_0220),
        ];
        self.pc != 0
            && self.pc.is_multiple_of(INSN_SIZE)
            && (0..PLT.len() as u64).any(|index| {
                let Some(start) = self.pc.checked_sub(index * INSN_SIZE) else {
                    return false;
                };
                PLT.iter().enumerate().all(|(i, &(mask, opcode))| {
                    start
                        .checked_add(i as u64 * INSN_SIZE)
                        .and_then(|addr| read_instruction(memory, addr).ok())
                        .is_some_and(|insn| insn & mask == opcode)
                })
            })
    }

    /// Recognize the kernel's signal trampoline. The standalone cursor can stop at any of
    /// its instructions. On Linux, libunwind-compatible cursors match only its start.
    pub fn is_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.try_is_signal_trampoline(memory).unwrap_or(false)
    }

    /// Like `is_signal_trampoline`, but distinguish unreadable code
    /// from a non-matching sequence for explicit signal-frame queries.
    pub fn try_is_signal_trampoline(&self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        self.signal_trampoline(memory, false)
    }

    pub(super) fn signal_trampoline(
        &self,
        memory: &dyn MemoryAccess,
        allow_missing_code: bool,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 || !self.pc.is_multiple_of(INSN_SIZE) {
            return Ok(false);
        }
        // DEVIATION(aarch64-signal-read, unw_is_signal_frame man page): Return
        // ENOINFO for unavailable instructions. Preserve accessor stop requests.
        // Why: libunwind (commit 80cf9885) reports EINVAL for unreadable code.
        // The documented ENOINFO distinguishes failed classification from
        // invalid arguments without requiring code bytes for ordinary stepping.
        let read = |addr| {
            read_instruction(memory, addr).map_err(|e| match e {
                UnwindError::StopUnwind => e,
                _ => UnwindError::NoInfo,
            })
        };
        // Perf samples can omit code entirely. Once a trampoline instruction
        // matches, require its other instructions before assuming an ordinary
        // frame (see docs/intended-behaviour.md). Explicit accessor stops always
        // terminate the probe.
        let first = match read(self.pc) {
            Err(UnwindError::NoInfo) if allow_missing_code => return Ok(false),
            other => other?,
        };
        let Some(index) = TRAMPOLINE.iter().position(|&insn| insn == first) else {
            return Ok(false);
        };
        // DEVIATION(aarch64-sigreturn-svc, unw_is_signal_frame man page): The standalone
        // cursor recognizes a sample at the SVC instruction and restores the interrupted
        // registers from rt_sigframe. The C ABI retains upstream's start-of-pair check.
        // On FreeBSD both recognize every instruction.
        // Why: PR #1098 (commit ef97ad7c) fixed false signal frames by comparing the
        // exact Linux instruction pair at the IP. Here the same pair can also end at the IP.
        if index != 0 && self.libunwind_remote && !ABI_CURSOR_MATCHES_INSIDE {
            return Ok(false);
        }
        let Some(start) = self.pc.checked_sub(index as u64 * INSN_SIZE) else {
            return Ok(false);
        };
        // Check every readable slot before reporting an unreadable prefix as NoInfo:
        // a readable mismatch rules out the trampoline across a page boundary.
        let mut missing = false;
        for (i, &insn) in TRAMPOLINE.iter().enumerate() {
            if i == index {
                continue;
            }
            let Some(addr) = start.checked_add(i as u64 * INSN_SIZE) else {
                return Ok(false);
            };
            match read(addr) {
                Ok(word) if word != insn => return Ok(false),
                Ok(_) => {}
                Err(UnwindError::NoInfo) => missing = true,
                Err(e) => return Err(e),
            }
        }
        if missing {
            return Err(UnwindError::NoInfo);
        }
        Ok(true)
    }

    /// Step through the signal trampoline using the signal frame on its stack.
    /// The interrupted PC is an activation address and is used as-is for the next CFI lookup.
    pub fn step_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        self.try_step_signal(memory)?.ok_or(UnwindError::NoInfo)
    }

    /// Probe and step a signal frame once. Return None for ordinary code or
    /// absent code, and propagate errors after identifying a possible restorer.
    pub fn try_step_signal(
        &mut self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<bool>, UnwindError> {
        if !self.signal_trampoline(memory, true)? {
            return Ok(None);
        }

        // Truncated perf samples may contain only the integer context.
        // Never substitute live handler registers for missing vector state.
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
        // -UNW_ESTOPUNWIND from signal vector-record reads instead of skipping them.
        let fp = match self.sp.checked_add(SIGINFO_SIZE) {
            Some(uc) => match signal_fp_base(memory, uc) {
                Ok(fp) => fp,
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => None,
            },
            None => None,
        };
        self.step_signal_with_base(memory, fp).map(Some)
    }

    pub(crate) fn step_signal_with_base(
        &mut self,
        memory: &dyn MemoryAccess,
        fp: Option<u64>,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::Signal.note();
        let base = self
            .sp
            .checked_add(SIGINFO_SIZE + UCONTEXT_GPRS)
            .ok_or(UnwindError::BadFrame)?;
        base.checked_add(NUM_REGS as u64 * REG_SIZE - 1)
            .ok_or(UnwindError::BadFrame)?;
        // The kernel sigcontext stores x0–x30, SP and PC consecutively in DWARF order.
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (index, slot) in locations.iter_mut().enumerate() {
            *slot = RegisterLocation::Mem(
                base.checked_add(index as u64 * REG_SIZE)
                    .ok_or(UnwindError::BadFrame)?,
            );
        }
        let pc_slot = base
            .checked_add(PC * REG_SIZE)
            .ok_or(UnwindError::BadFrame)?;
        let sp_slot = base
            .checked_add(SP * REG_SIZE)
            .ok_or(UnwindError::BadFrame)?;
        let pc = memory.read_u64(pc_slot)?;
        let sp = memory.read_u64(sp_slot)?;
        // DEVIATION(aarch64-signal-vg, AADWARF64 §4.1): Replace the handler's
        // VG with sve_context.vl divided by eight, including a record reached
        // through extra_context. A missing, truncated, or malformed record
        // leaves VG unavailable and the integer registers are still restored.
        // Pinned libunwind stores the address of that u16 inside __reserved
        // only, scales it when the register is read, and fails the signal
        // step when the scan returns an error. Interop impact: a perf snapshot
        // that truncates __reserved still reaches the interrupted caller here;
        // the pin stops at the trampoline. A streaming length stored only in
        // the extra area is visible here and not to the pin. Without a
        // record, a local pinned cursor reads the handler's own VG.
        // Why: commit 7001a99f scans only the 4096-byte reserved area and
        // returns its read error from the signal step. Linux sigcontext.h
        // places an oversized SVE record in extra_context. SME documentation
        // §4 enters the handler with streaming mode off, so the handler's VG
        // is not the interrupted length. AADWARF64 §4.1 defines VG as the
        // current vector size in bits divided by 64, which is vl in bytes
        // divided by eight. The pin reads the live VG since commit 3dfb1000,
        // which cannot know a length changed at signal entry.
        let vg = signal_vector_granule(memory, self.sp)?;
        let stepped = self.finish_step(locations, vg, pc, sp, true)?;
        // Linux arm64 sigcontext.h: the validated FPSIMD record holds
        // 32 consecutive 16-byte slots. Its full extent fits in __reserved.
        self.fp = core::array::from_fn(|i| {
            fp.map_or(RegisterLocation::Null, |base| {
                RegisterLocation::Mem(base + 16 * i as u64)
            })
        });
        self.wide_fp = u32::MAX;
        // The C ABI reports the actual rt_sigframe slots for these two saved registers.
        if self.libunwind_remote {
            self.locations[PC as usize] = locations[PC as usize];
            self.locations[SP as usize] = locations[SP as usize];
        }
        Ok(stepped)
    }
}

pub(super) fn read_instruction(
    memory: &dyn MemoryAccess,
    address: u64,
) -> Result<u32, UnwindError> {
    // Arm Architecture Reference Manual, A64 instruction set: instructions are little-endian.
    let mut bytes = [0; INSN_SIZE as usize];
    memory.read_bytes(address, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Return `true` only when `pc` is definitely not inside the AArch64 signal trampoline.
///
/// Unreadable code or any instruction matching an entry of `TRAMPOLINE` returns `false`
/// so callers fall back to full `Cursor::signal_trampoline` classification (including
/// partial-match `-UNW_ENOINFO` handling).
pub fn definitely_not_signal_trampoline(pc: u64, memory: &dyn MemoryAccess) -> bool {
    if pc == 0 || !pc.is_multiple_of(INSN_SIZE) {
        return true;
    }
    match read_instruction(memory, pc) {
        Ok(insn) => !TRAMPOLINE.contains(&insn),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    #[test]
    fn definitely_not_signal_trampoline_classifies_conservatively() {
        let nop = 0xd503_201fu32.to_le_bytes();
        let mem_nop = SliceMemory::new(0x1000, &nop);
        assert!(definitely_not_signal_trampoline(0, &mem_nop));
        assert!(definitely_not_signal_trampoline(0x1002, &mem_nop));
        assert!(definitely_not_signal_trampoline(0x1000, &mem_nop));
        // Unreadable address must fall back (false).
        assert!(!definitely_not_signal_trampoline(0x2000, &mem_nop));
        // Every word in TRAMPOLINE must fall back (false).
        for &word in &TRAMPOLINE {
            let bytes = word.to_le_bytes();
            let mem = SliceMemory::new(0x1000, &bytes);
            assert!(!definitely_not_signal_trampoline(0x1000, &mem));
        }
    }
}
