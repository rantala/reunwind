// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Signal trampoline recognition and context recovery.
//!
//! The kernel delivers a signal with SP pointing at the signal frame and r14 pointing at a
//! trampoline that passes that frame to `sigreturn(2)`.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::{Cursor, PC, SP, THUMB_BIT, WORD_MASK};

// A native FreeBSD library unwinds FreeBSD frames. All other builds unwind Linux frames,
// including the generic library for another host.
#[cfg_attr(target_os = "freebsd", path = "signal/freebsd.rs")]
#[cfg_attr(not(target_os = "freebsd"), path = "signal/linux.rs")]
mod system;
use system::{CORE_REGISTERS, find_context};

const REG_SIZE: u64 = 4;
/// The CPSR follows the PC in the saved registers.
const CPSR_INDEX: u64 = PC + 1;
/// CPSR T bit: the interrupted code ran in Thumb state (AAPCS32 §6.1.1).
const CPSR_T: u64 = 1 << 5;

/// Location of a signal handler's context and type of kernel return frame.
#[derive(Clone, Copy, Debug)]
pub struct SignalContext {
    pub ucontext: u64,
    /// Whether a Linux frame starts with a `siginfo_t`. FreeBSD has only one kind of frame.
    pub realtime: bool,
}

impl SignalContext {
    /// Address of the saved r0-r15 and CPSR.
    pub fn core_registers(self) -> Result<u64, UnwindError> {
        self.ucontext
            .checked_add(CORE_REGISTERS)
            .filter(|base| *base <= WORD_MASK - (CPSR_INDEX * REG_SIZE + REG_SIZE - 1))
            .ok_or(UnwindError::BadFrame)
    }

    /// Address of the saved d0-d31, if the frame has them.
    pub fn vfp_registers(self, memory: &dyn MemoryAccess) -> Option<u64> {
        system::vfp_registers(self.ucontext, memory)
    }

    /// Like [`Self::vfp_registers`], propagating an explicit accessor stop.
    pub fn try_vfp_registers(self, memory: &dyn MemoryAccess) -> Result<Option<u64>, UnwindError> {
        // DEVIATION(arm-estopunwind-lr-fallback, unw_step man page): Propagate
        // `-UNW_ESTOPUNWIND` from procedure, memory, register, signal-probe,
        // VFP-record, and dynamic-list callbacks even with METHOD_LR, keeping them
        // distinct from EHABI `EXIDX_CANTUNWIND` and "Refuse to unwind" bytecode.
        // Pinned libunwind conflates both through `has_stopunwind` and can step
        // through LR instead of returning `-UNW_ESTOPUNWIND`.
        // Why: Upstream propagated `find_proc_info` errors in commit 112c9273, while
        // Arm's `has_stopunwind` LR fallback (updated in commit ed07f2b7) handles
        // `-UNW_ESTOPUNWIND` uniformly across EXIDX refusal and callback errors.
        let watch = reunwind_core::StopWatch::new(memory);
        let base = self.vfp_registers(&watch);
        watch.result()?;
        Ok(base)
    }
}

impl Cursor {
    /// Recognize a signal trampoline at any of its instructions up to the system call: on
    /// Linux the kernel's Arm and Thumb sequences (arch/arm/kernel/sigreturn_codes.S) and the
    /// `SA_RESTORER` sequences of musl and glibc in Arm or Thumb-2 state, and on FreeBSD the
    /// Arm sequence in the shared page. A PC with bit 0 set is only matched as Thumb.
    pub fn is_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        find_context(self, memory).is_some()
    }

    /// Identify the signal context that the trampoline at the PC returns to.
    pub fn signal_context(&self, memory: &dyn MemoryAccess) -> Option<SignalContext> {
        find_context(self, memory)
    }

    /// Like [`Self::signal_context`], propagating an explicit accessor stop.
    pub fn try_signal_context(
        &self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<SignalContext>, UnwindError> {
        // DEVIATION(arm-estopunwind-lr-fallback, unw_step man page): Propagate
        // -UNW_ESTOPUNWIND from signal restorer instruction probes.
        let watch = reunwind_core::StopWatch::new(memory);
        let context = self.signal_context(&watch);
        watch.result()?;
        Ok(context)
    }

    /// Step through a trampoline using the signal frame at SP. The interrupted PC is an
    /// activation address and is used as-is for the next lookup; it gets bit 0 set if the saved
    /// CPSR says the code ran in Thumb state.
    pub fn step_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        let signal = self
            .try_signal_context(memory)?
            .ok_or(UnwindError::NoInfo)?;
        self.step_signal_context(memory, signal)
    }

    /// Recover the register slots after identifying the trampoline.
    pub fn step_signal_context(
        &mut self,
        memory: &dyn MemoryAccess,
        signal: SignalContext,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::Signal.note();
        let base = signal.core_registers()?;
        let slot = |reg: u64| base + reg * REG_SIZE;
        let pc = u64::from(memory.read_u32(slot(PC))?);
        let sp = u64::from(memory.read_u32(slot(SP))?);
        let cpsr = u64::from(memory.read_u32(slot(CPSR_INDEX))?);
        let pc = if cpsr & CPSR_T != 0 {
            pc | THUMB_BIT
        } else {
            pc
        };
        // The context stores r0-r15 consecutively in DWARF order.
        let locations = core::array::from_fn(|index| RegisterLocation::Mem(slot(index as u64)));
        let vfp = signal
            .try_vfp_registers(memory)?
            .map_or(crate::VfpRegisters::EMPTY, crate::VfpRegisters::signal);
        let stepped = self.finish_step(locations, pc, sp, true)?;
        self.vfp = vfp;
        if self.remote {
            self.locations[SP as usize] = locations[SP as usize];
        }
        Ok(stepped)
    }
}
