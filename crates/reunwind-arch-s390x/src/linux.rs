// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux s390x signal frames from arch/s390/include/uapi/asm/{ucontext,sigcontext}.h.

use crate::{Cursor, F0, PC, REGISTER_COUNT, SAVE_AREA, SP};
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

/// Offsets in Linux arch/s390/kernel/signal.c's rt_sigframe and UAPI ucontext.
pub const RT_UCONTEXT: u64 = SAVE_AREA + 8 + 128;
pub const MCONTEXT: u64 = 40;
/// Linux UAPI _sigregs contains a PSW, 16 GPRs, 16 access registers and FP state.
pub const PSW_ADDR: u64 = 8;
pub const GPRS: u64 = 16;
pub const FPC: u64 = GPRS + 16 * 8 + 16 * 4;
pub const FPRS: u64 = FPC + 8;

pub fn register_slot(mcontext: u64, reg: u64) -> Result<u64, UnwindError> {
    let offset = match reg {
        0..=15 => GPRS + reg * 8,
        F0..PC => FPRS + (reg - F0) * 8,
        PC => PSW_ADDR,
        _ => return Err(UnwindError::BadReg),
    };
    mcontext.checked_add(offset).ok_or(UnwindError::BadFrame)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalReturn {
    Legacy,
    Realtime,
}

impl Cursor {
    pub(crate) fn restorer(
        &self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<SignalReturn>, UnwindError> {
        if self.pc == 0 || !self.pc.is_multiple_of(2) {
            return Ok(None);
        }
        // IBM z/Architecture Principles of Operation, SVC (0A); Linux s390
        // syscall.tbl gives sigreturn=119 and rt_sigreturn=173.
        let mut insn = [0; 2];
        memory.read_bytes(self.pc, &mut insn)?;
        Ok(match insn {
            [0x0a, 119] => Some(SignalReturn::Legacy),
            [0x0a, 173] => Some(SignalReturn::Realtime),
            _ => None,
        })
    }
    /// unw_is_signal_frame(3) returns a positive target-specific value:
    /// the s390x ABI distinguishes sigreturn (1) from rt_sigreturn (2).
    pub fn signal_frame_kind(&self, memory: &dyn MemoryAccess) -> Result<i32, UnwindError> {
        Ok(match self.restorer(memory)? {
            None => 0,
            Some(SignalReturn::Legacy) => 1,
            Some(SignalReturn::Realtime) => 2,
        })
    }
    pub fn signal_trampoline(&self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        self.restorer(memory).map(|kind| kind.is_some())
    }
    pub fn is_linux_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.signal_trampoline(memory).unwrap_or(false)
    }
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        let kind = self.restorer(memory)?.ok_or(UnwindError::NoInfo)?;
        self.restore_signal(kind, memory)
    }
    pub(crate) fn restore_signal(
        &mut self,
        kind: SignalReturn,
        memory: &dyn MemoryAccess,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::Signal.note();
        let base = match kind {
            SignalReturn::Realtime => self
                .sp
                .checked_add(RT_UCONTEXT + MCONTEXT)
                .ok_or(UnwindError::BadFrame)?,
            // struct sigframe starts with the save area, oldmask, and _sigregs pointer.
            SignalReturn::Legacy => memory.read_u64(
                self.sp
                    .checked_add(SAVE_AREA + 8)
                    .ok_or(UnwindError::BadFrame)?,
            )?,
        };
        let mut locations = [RegisterLocation::Null; REGISTER_COUNT];
        for (reg, location) in locations.iter_mut().enumerate() {
            *location = RegisterLocation::Mem(register_slot(base, reg as u64)?);
        }
        let pc = memory.read_u64(register_slot(base, PC)?)?;
        let sp = memory.read_u64(register_slot(base, SP)?)?;
        self.advance(locations, pc, sp, sp, true)
    }
}
