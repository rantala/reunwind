// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native cursor backed by the Linux s390x mcontext and fault-checked memory.

use crate::linux::{MCONTEXT, SignalReturn, register_slot};
use crate::{CFA, Cursor, F0, PC, SP};
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};
pub use reunwind_os::local_dwarf::LocalMemory;
use reunwind_os::mem_validate;

#[derive(Clone, Copy, Debug)]
struct Context(u64);
impl RegisterReader for Context {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        // `read_dwarf_reg` is DWARF-keyed; `register_slot` takes public numbers.
        let public = crate::public_reg(reg).ok_or(UnwindError::BadReg)?;
        LocalMemory.read_u64(register_slot(self.0, public)?)
    }
}

/// Native cursor that reads registers from the original Linux context and saved stack slots.
#[derive(Clone, Debug)]
pub struct LocalCursor {
    cursor: Cursor,
    context: Context,
    signal: Option<(u64, SignalReturn)>,
}

// Linux arch/s390/kernel/signal.c, setup_rt_frame: the stack frame
// starts with the interrupted SP as its back chain, followed by the
// restorer slot and siginfo_t. A standalone ucontext has no such prefix.
fn live_signal_frame(uc: u64, sp: u64) -> Option<(u64, SignalReturn)> {
    let frame = uc.checked_sub(crate::linux::RT_UCONTEXT)?;
    if sp == 0
        || !frame.is_multiple_of(8)
        || mem_validate::read_u64(frame)? != sp
        || mem_validate::read_u64(uc.checked_add(8)?)? != 0 // uc_link
        || !(1..=64).contains(&mem_validate::read_u32(uc - 128)?)
    // Linux siginfo.si_signo
    {
        return None;
    }
    Some((frame, SignalReturn::Realtime))
}

impl LocalCursor {
    /// Start at a Linux `ucontext_t` address. Set `signal` for an interrupted instruction.
    pub fn from_context(address: u64, signal: bool) -> Result<Self, UnwindError> {
        let context = Context(address.checked_add(MCONTEXT).ok_or(UnwindError::BadFrame)?);
        let mut cursor = Cursor::new(&context)?;
        cursor.set_activation(signal);
        // DEVIATION(direct-signal-resume, unw_resume man page): Restore the live signal context even without walking a trampoline.
        // Why: Direct resume crashes on x86-64 or loses registers and the mask on s390x at commit 80cf9885.
        let signal = if signal {
            live_signal_frame(address, cursor.sp())
        } else {
            None
        };
        Ok(Self {
            cursor,
            context,
            signal,
        })
    }

    pub const fn pc(&self) -> u64 {
        self.cursor.pc()
    }
    pub const fn metadata_lookup_ip(&self) -> u64 {
        self.cursor.lookup_ip()
    }
    pub const fn signal_frame(&self) -> Option<(u64, SignalReturn)> {
        self.signal
    }
    pub fn is_signal_frame(&self) -> Result<i32, UnwindError> {
        self.cursor.signal_frame_kind(&LocalMemory)
    }
    pub fn context_register_address(&self, reg: u64) -> Result<u64, UnwindError> {
        if reg < F0 || reg == PC {
            register_slot(self.context.0, reg)
        } else {
            Err(UnwindError::BadReg)
        }
    }
    pub fn context_fpreg_address(&self, reg: u64) -> Result<u64, UnwindError> {
        if (F0..PC).contains(&reg) {
            register_slot(self.context.0, reg)
        } else {
            Err(UnwindError::BadReg)
        }
    }
    pub fn read_register(&self, reg: u64) -> Result<u64, UnwindError> {
        self.cursor.read_reg(reg, &LocalMemory, &self.context)
    }
    pub fn save_location(&self, reg: u64, generic: bool) -> RegisterLocation {
        match self.cursor.save_location(reg) {
            RegisterLocation::Reg(r) if !generic => register_slot(self.context.0, r as u64)
                .map_or(RegisterLocation::Null, RegisterLocation::Mem),
            other => other,
        }
    }

    /// # Safety
    /// SAFETY: The caller owns the live context and any stack or signal-frame slot updated here.
    pub unsafe fn write_register(&mut self, reg: u64, value: u64) -> Result<(), UnwindError> {
        if matches!(reg, SP | CFA) {
            return Err(UnwindError::ReadOnlyReg);
        }
        let slot = match self.cursor.location(reg) {
            RegisterLocation::Mem(addr) => addr,
            RegisterLocation::Reg(r) => register_slot(self.context.0, r as u64)?,
            RegisterLocation::Val(_) if reg == PC => {
                self.cursor.set_pc(value);
                return Ok(());
            }
            RegisterLocation::Val(_) => return Err(UnwindError::ReadOnlyReg),
            RegisterLocation::Null => return Err(UnwindError::BadReg),
        };
        // SAFETY: The caller owns the live save slot and permits this register update.
        if !unsafe { mem_validate::write(slot, &value.to_ne_bytes()) } {
            return Err(UnwindError::BadFrame);
        }
        if reg == PC {
            self.cursor.set_pc(value);
        }
        Ok(())
    }

    pub fn apply_dwarf_row(&mut self, row: &CfiRegState) -> Result<bool, UnwindError> {
        self.apply_dwarf_row_with_expr(row, &LocalMemory)
    }

    pub fn apply_dwarf_row_with_expr(
        &mut self,
        row: &CfiRegState,
        expr_memory: &dyn reunwind_core::MemoryAccess,
    ) -> Result<bool, UnwindError> {
        let signal = if row.is_signal_frame {
            self.cursor
                .restorer(&LocalMemory)
                .ok()
                .flatten()
                .map(|kind| (self.cursor.sp(), kind))
        } else {
            None
        };
        let stepped =
            self.cursor
                .step_dwarf_remote(row, expr_memory, &LocalMemory, &self.context)?;
        // Upstream Ltest-sig-first-insn (RESUME_THROUGH_TRAMPOLINE == 0 outside
        // x86/x86-64): only the immediately interrupted frame resumes via
        // sigreturn; stepping into a caller clears the signal frame.
        self.signal = if stepped { signal } else { None };
        Ok(stepped)
    }
    /// Recover the caller using Linux signal-frame recovery or a row supplied by `lookup`.
    /// Returns false at the end of the stack.
    pub fn step_with(
        &mut self,
        lookup: impl FnOnce(u64) -> Result<CfiRegState, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.cursor.pc() == 0 {
            if !self.cursor.is_interrupted() {
                return Ok(false);
            }
            let stepped = self
                .cursor
                .step_null_activation(&LocalMemory, &self.context);
            if matches!(stepped, Ok(true)) || !self.cursor.is_interrupted() {
                self.signal = None;
            }
            return stepped;
        }
        if let Ok(Some(kind)) = self.cursor.restorer(&LocalMemory) {
            let frame = self.cursor.sp();
            let step = self.cursor.restore_signal(kind, &LocalMemory)?;
            self.signal = Some((frame, kind));
            return Ok(step);
        }
        match lookup(self.cursor.step_lookup_ip()) {
            Ok(row) => self.apply_dwarf_row(&row),
            Err(UnwindError::NoInfo) => {
                // No CFI terminates the walk with PC zero. There is no
                // caller to resume and the interrupted frame is no longer current.
                let stepped = self
                    .cursor
                    .step_without_info_remote(&LocalMemory, &self.context)?;
                self.signal = None;
                Ok(stepped)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::{GPRS, PSW_ADDR, RT_UCONTEXT};

    #[test]
    fn signal_provenance_survives_lookup_error_but_not_end_of_stack() {
        // Model the rt_sigframe prefix checked by live_signal_frame, including
        // siginfo.si_signo and the interrupted SP in the back chain.
        const MC: u64 = RT_UCONTEXT + MCONTEXT;
        let mut frame = [0u64; ((MC + GPRS) / 8 + SP + 1) as usize];
        let instruction = 0u16;
        let pc = core::ptr::addr_of!(instruction) as u64;
        frame[0] = 0x8000;
        frame[(crate::SAVE_AREA as usize + 8) / 8] = 1 << 32; // big-endian si_signo
        frame[((MC + PSW_ADDR) / 8) as usize] = pc;
        frame[((MC + GPRS) / 8 + SP) as usize] = frame[0];
        let base = frame.as_ptr() as u64;
        let mut cursor = LocalCursor::from_context(base + RT_UCONTEXT, true).unwrap();
        let signal = Some((base, SignalReturn::Realtime));
        assert_eq!(cursor.signal_frame(), signal);
        assert_eq!(
            cursor.step_with(|_| Err(UnwindError::BadFrame)),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(cursor.pc(), pc);
        assert_eq!(cursor.signal_frame(), signal);
        assert_eq!(cursor.step_with(|_| Err(UnwindError::NoInfo)), Ok(false));
        assert_eq!(cursor.pc(), 0);
        assert_eq!(cursor.signal_frame(), None);
    }
}
