// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! RV64 signal trampoline recognition and register recovery from the kernel's signal frame.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::context::{SIGINFO_SIZE, TRAMPOLINE};
use crate::{Cursor, NUM_REGS, PC, SP, context_offset};

// Instructions start on any 2-byte boundary when the C extension is present (RISC-V
// Unprivileged ISA 20260120 §1.5), so the trampoline need not be 4-byte aligned.
const INSN_ALIGN: u64 = 2;
// RISC-V Unprivileged ISA 20260120 §1.5: instructions consist of one or two 16-bit parcels.
const PARCEL_SIZE: usize = 2;

impl Cursor {
    /// Recognize the kernel's signal trampoline at any of its instructions.
    pub fn is_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.try_is_signal_trampoline(memory).unwrap_or(false)
    }

    /// Like `is_signal_trampoline`, but propagate instruction-read errors for
    /// explicit `unw_is_signal_frame` queries.
    pub fn try_is_signal_trampoline(&self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        if self.pc == 0 || !self.pc.is_multiple_of(INSN_ALIGN) {
            return Ok(false);
        }
        // DEVIATION(riscv-sigreturn-ecall, unw_is_signal_frame man page): The trampoline is a
        // signal frame whichever of its instructions the PC is at, on Linux `li a7, 139` or
        // `ecall`, so all are recognized. libunwind compares the two instructions starting at the
        // PC only, so a frame stopped at the `ecall`, by a profiling sample or a ptrace stop
        // there or by a second signal arriving between the two instructions, is not a signal
        // frame to it.
        // Interop impact: such a frame unwinds through its rt_sigframe here; libunwind steps it
        // with the trampoline's CFI (the kernel's describes no saved registers) or its
        // fallbacks, none of which read the rt_sigframe, and does not reach the interrupted
        // frame.
        // Why: libunwind's RISC-V check has read the instruction pair at the PC since the port
        // added it (commit abd15da8); commit 3705baed dropped its 8-byte alignment test so that
        // any even PC is checked, but kept the single position.
        let Some(first) = read_parcels(memory, self.pc)? else {
            return Ok(false);
        };
        let Some(index) = TRAMPOLINE.iter().position(|&insn| matches(first, insn)) else {
            return Ok(false);
        };
        let before: u64 = TRAMPOLINE[..index].iter().copied().map(size).sum();
        let Some(start) = self.pc.checked_sub(before) else {
            return Ok(false);
        };
        let mut offset = 0u64;
        for (i, &insn) in TRAMPOLINE.iter().enumerate() {
            let Some(address) = start.checked_add(offset) else {
                return Ok(false);
            };
            if i != index {
                let Some(word) = read_parcels(memory, address)? else {
                    return Ok(false);
                };
                if !matches(word, insn) {
                    return Ok(false);
                }
            }
            offset += size(insn);
        }
        Ok(true)
    }

    /// Step through the signal trampoline using the signal frame on its stack. The
    /// interrupted PC is an activation address and is used as-is for the next CFI lookup.
    pub fn step_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        match self.try_is_signal_trampoline(memory) {
            Ok(true) => {}
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => return Err(UnwindError::NoInfo),
        }
        reunwind_core::FrameSource::Signal.note();

        let context = self
            .sp
            .checked_add(SIGINFO_SIZE)
            .ok_or(UnwindError::BadFrame)?;
        let slot = |reg| {
            let offset = context_offset(reg).ok_or(UnwindError::BadReg)?;
            context.checked_add(offset).ok_or(UnwindError::BadFrame)
        };
        // x0 has no slot.
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (reg, location) in (0..).zip(&mut locations).skip(1) {
            *location = RegisterLocation::Mem(slot(reg)?);
        }
        let pc_slot = slot(PC)?;
        let sp_slot = slot(SP)?;
        let pc = memory.read_u64(pc_slot)?;
        let sp = memory.read_u64(sp_slot)?;
        self.finish_step(
            locations,
            RegisterLocation::Null,
            pc,
            RegisterLocation::Mem(pc_slot),
            sp,
            true,
        )
    }
}

/// The size of an instruction. RISC-V Unprivileged ISA 20260120 §1.5: the low two bits of a 16-bit
/// instruction are not both set.
const fn size(insn: u32) -> u64 {
    if insn & 3 == 3 { 4 } else { 2 }
}

fn matches(parcels: u32, insn: u32) -> bool {
    let mask = if size(insn) == 2 { 0xffff } else { u32::MAX };
    parcels & mask == insn
}

fn read_parcels(memory: &dyn MemoryAccess, address: u64) -> Result<Option<u32>, UnwindError> {
    // RISC-V Unprivileged ISA 20260120 §1.5: instructions are stored as 16-bit little-endian parcels,
    // lowest parcel first, whatever the data endianness. Read the second parcel only when
    // the low two bits indicate a 32-bit instruction so a compressed instruction at page end
    // does not fault on unmapped bytes past it.
    let mut low = [0; PARCEL_SIZE];
    memory.read_bytes(address, &mut low)?;
    let lo = u16::from_le_bytes(low);
    if lo & 3 != 3 {
        return Ok(Some(u32::from(lo)));
    }
    let Some(high_addr) = address.checked_add(PARCEL_SIZE as u64) else {
        return Ok(None);
    };
    let mut high = [0; PARCEL_SIZE];
    memory.read_bytes(high_addr, &mut high)?;
    let hi = u16::from_le_bytes(high);
    Ok(Some(u32::from(lo) | (u32::from(hi) << 16)))
}
