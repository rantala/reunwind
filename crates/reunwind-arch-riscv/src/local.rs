// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Local RV64 LP64D cursors backed by the platform's `ucontext_t` and fault-checked stack reads.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};
pub use reunwind_os::local_dwarf::LocalMemory;
use reunwind_os::local_dwarf::with_proc_symbol;
use reunwind_os::mem_validate;

use super::context::SIGINFO_SIZE;
use super::{Cursor, F0, NUM_REGS, PC, SP, context_offset};

/// The address of a `ucontext_t`.
#[derive(Clone, Copy, Debug)]
struct ContextRegisters(u64);

impl ContextRegisters {
    fn slot(self, reg: u64) -> Result<u64, UnwindError> {
        let offset = context_offset(reg).ok_or(UnwindError::BadReg)?;
        self.0.checked_add(offset).ok_or(UnwindError::BadFrame)
    }
}

impl RegisterReader for ContextRegisters {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        if reg == super::VLENB {
            if !reunwind_os::local_dwarf::vector_enabled() {
                return Err(UnwindError::BadReg);
            }
            let bytes: u64;
            // SAFETY: Linux riscv_get_elf_hwcap masks V when disabled
            // at exec. PR_RISCV_V_SET_CONTROL cannot turn it off for an
            // enabled thread (Linux Documentation/arch/riscv/vector.rst).
            // vlenb is a read-only implementation constant (ISA 20260120 §31.3.6).
            unsafe {
                core::arch::asm!("csrr {bytes}, 0xc22", bytes = out(reg) bytes, options(nomem, nostack));
            }
            return Ok(bytes);
        }
        if reg == 0 {
            Ok(0)
        } else {
            LocalMemory.read_u64(self.slot(reg)?)
        }
    }
}

/// Native cursor that reads registers from the original context and saved stack slots.
#[derive(Clone, Debug)]
pub struct LocalCursor {
    cursor: Cursor,
    context: ContextRegisters,
    signal_frame: Option<u64>,
}

impl LocalCursor {
    /// Initialize from unw_getcontext or from the ucontext passed to a SA_SIGINFO handler.
    pub fn from_context(address: u64, signal: bool) -> Result<Self, UnwindError> {
        let context = ContextRegisters(address);
        let mut cursor = Cursor::new(&context)?;
        // unw_init_local(3): ordinary contexts contain a return address, while
        // UNW_INIT_SIGNAL_FRAME identifies the exact interrupted instruction.
        cursor.activation = signal;
        Ok(Self {
            cursor,
            context,
            signal_frame: if signal {
                Some(
                    address
                        .checked_sub(SIGINFO_SIZE)
                        .ok_or(UnwindError::BadFrame)?,
                )
            } else {
                None
            },
        })
    }

    pub const fn pc(&self) -> u64 {
        self.cursor.pc()
    }

    pub const fn metadata_lookup_ip(&self) -> u64 {
        self.cursor.lookup_ip()
    }

    pub const fn signal_frame_address(&self) -> Option<u64> {
        self.signal_frame
    }

    pub fn is_signal_frame(&self) -> bool {
        self.cursor.is_signal_trampoline(&LocalMemory)
    }

    /// Like `is_signal_frame`, propagating unreadable-instruction errors for `unw_is_signal_frame(3)`.
    pub fn try_is_signal_frame(&self) -> Result<bool, UnwindError> {
        self.cursor.try_is_signal_trampoline(&LocalMemory)
    }

    /// Address of a captured integer register slot. Register 0 (x0, hardwired
    /// to zero) has no slot in the capture and returns `BadReg`, like
    /// out-of-range registers and PC.
    pub fn context_register_address(&self, reg: u64) -> Result<u64, UnwindError> {
        if reg < F0 || reg == PC {
            self.context.slot(reg)
        } else {
            Err(UnwindError::BadReg)
        }
    }

    pub fn context_fpreg_address(&self, reg: u64) -> Result<u64, UnwindError> {
        if (F0..NUM_REGS as u64).contains(&reg) {
            self.context.slot(reg)
        } else {
            Err(UnwindError::BadReg)
        }
    }

    /// Address of the FCSR in the original context.
    pub fn context_fcsr(&self) -> Result<u64, UnwindError> {
        self.context
            .0
            .checked_add(super::CONTEXT_FCSR as u64)
            .ok_or(UnwindError::BadFrame)
    }

    pub fn read_register(&self, reg: u64) -> Result<u64, UnwindError> {
        self.cursor.read_reg(reg, &LocalMemory, &self.context)
    }

    pub fn save_location(&self, reg: u64, generic: bool) -> RegisterLocation {
        // The native RISC-V C ABI reports UNW_SLT_NONE for floating-point registers.
        if (F0..PC).contains(&reg) {
            return RegisterLocation::Null;
        }
        let location = if reg == PC {
            self.cursor.pc_location()
        } else {
            self.cursor.location(reg)
        };
        if !generic && let RegisterLocation::Reg(reg) = location {
            return self
                .context
                .slot(reg as u64)
                .map_or(RegisterLocation::Null, RegisterLocation::Mem);
        }
        location
    }

    /// # Safety
    /// SAFETY: The caller owns the live context and any save slot it changes.
    pub unsafe fn write_register(&mut self, reg: u64, value: u64) -> Result<(), UnwindError> {
        match reg {
            0 | SP => return Err(UnwindError::ReadOnlyReg),
            PC => {
                self.cursor.set_pc(value);
                return Ok(());
            }
            _ => {}
        }
        let addr = match self.cursor.location(reg) {
            RegisterLocation::Reg(reg) => self.context.slot(reg as u64)?,
            RegisterLocation::Mem(addr) => addr,
            RegisterLocation::Val(_) => return Err(UnwindError::ReadOnlyReg),
            RegisterLocation::Null => return Err(UnwindError::BadReg),
        };
        // SAFETY: The caller owns the live save slot and permits this register update.
        unsafe { mem_validate::write(addr, &value.to_ne_bytes()) }
            .then_some(())
            .ok_or(UnwindError::BadFrame)
    }

    pub fn apply_dwarf_row(&mut self, row: &CfiRegState) -> Result<bool, UnwindError> {
        self.apply_dwarf_row_with_expr(row, &LocalMemory)
    }

    pub fn apply_dwarf_row_with_expr(
        &mut self,
        row: &CfiRegState,
        expr_memory: &dyn reunwind_core::MemoryAccess,
    ) -> Result<bool, UnwindError> {
        let signal = (row.is_signal_frame && self.is_signal_frame()).then(|| self.cursor.sp());
        // Local and generic ABI cursors both retain the location of untouched
        // registers and keep UNW_RISCV_PC's save location until a signal frame.
        let stepped =
            self.cursor
                .step_dwarf_remote(row, expr_memory, &LocalMemory, &self.context)?;
        // Native RV64 resumes through the signal frame only at the interrupted
        // frame (libunwind's Ltest-sig-first-insn). Its callers are ordinary
        // psABI continuations, even when their registers reside on a signal stack.
        self.signal_frame = if stepped { signal } else { None };
        Ok(stepped)
    }

    /// Recover the caller using signal-frame recovery or a row supplied by `lookup`.
    /// Returns false at the end of the stack.
    pub fn step_with(
        &mut self,
        lookup: impl FnOnce(u64) -> Result<CfiRegState, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.pc() == 0 {
            if !self.cursor.is_activation() {
                return Ok(false);
            }
            let stepped = self
                .cursor
                .step_without_info(None, &LocalMemory, &self.context)?;
            self.signal_frame = None;
            return Ok(stepped);
        }
        if self.is_signal_frame() {
            let frame = self.cursor.sp();
            let stepped = self.cursor.step_signal(&LocalMemory)?;
            if stepped {
                self.signal_frame = Some(frame);
            }
            return Ok(stepped);
        }
        match lookup(self.cursor.lookup_ip()) {
            Ok(row) => self.apply_dwarf_row(&row),
            Err(UnwindError::NoInfo) => {
                let ip = self.cursor.lookup_ip();
                let start = with_proc_symbol(ip, |symbol| ip.checked_sub(symbol.offset))
                    .ok()
                    .flatten();
                let stepped = self
                    .cursor
                    .step_without_info(start, &LocalMemory, &self.context)?;
                self.signal_frame = None;
                Ok(stepped)
            }
            Err(error) => Err(error),
        }
    }
}
