// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Local LoongArch64 register access through a Linux ucontext and fault-checked stack reads.

use crate::{CFA, Cursor, PC, RA, SP};
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};
use reunwind_os::local_dwarf::{LocalMemory, with_proc_symbol};
use reunwind_os::mem_validate;

use crate::linux::register_slot;
pub use crate::linux::{MCONTEXT, SIGINFO_BYTES};

#[derive(Clone, Copy, Debug)]
struct Context(u64);

impl RegisterReader for Context {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        LocalMemory.read_u64(register_slot(self.0, reg)?)
    }
}

#[derive(Clone, Debug)]
pub struct LocalCursor {
    frame: Cursor,
    context: Context,
    signal_frame: Option<u64>,
}

impl LocalCursor {
    pub fn from_context(address: u64, signal: bool) -> Result<Self, UnwindError> {
        let context = Context(address.checked_add(MCONTEXT).ok_or(UnwindError::BadFrame)?);
        let mut frame = Cursor::new(context.read_dwarf_reg(PC)?, context.read_dwarf_reg(SP)?);
        frame.set_activation(signal);
        // A caller may supply a copy of the ucontext. Only stepping a
        // signal trampoline establishes the address of a live kernel frame.
        // Intended: the FP records after it are not used. See docs/intended-behaviour.md.
        Ok(Self {
            frame,
            context,
            signal_frame: None,
        })
    }

    pub const fn pc(&self) -> u64 {
        self.frame.pc()
    }
    pub const fn metadata_lookup_ip(&self) -> u64 {
        self.frame.lookup_ip()
    }
    pub const fn signal_frame(&self) -> Option<u64> {
        self.signal_frame
    }
    pub fn eh_argument(&self, reg: u64) -> Option<u64> {
        self.frame.eh_reg(reg)
    }

    pub fn resume_register(&self, reg: u64) -> Result<u64, UnwindError> {
        if let Some(value) = self.frame.eh_reg(reg) {
            return Ok(value);
        }
        if reg == RA {
            return crate::read(self.frame.link_location(), &LocalMemory, &self.context);
        }
        self.frame.read_reg(reg, &LocalMemory, &self.context)
    }

    pub fn is_signal_frame(&self) -> Result<bool, UnwindError> {
        self.frame.signal_trampoline(&LocalMemory)
    }

    pub fn context_register_address(&self, reg: u64) -> Result<u64, UnwindError> {
        register_slot(self.context.0, reg)
    }

    pub fn context_fpreg_address(&self, _: u64) -> Result<u64, UnwindError> {
        // libunwind-loongarch64.h assigns no public FP register numbers.
        Err(UnwindError::BadReg)
    }

    pub fn read_register(&self, reg: u64) -> Result<u64, UnwindError> {
        self.frame.read_public_reg(reg, &LocalMemory, &self.context)
    }

    fn resolve_location(&self, location: RegisterLocation) -> RegisterLocation {
        match location {
            RegisterLocation::Reg(reg) => register_slot(self.context.0, reg as u64)
                .map_or(RegisterLocation::Null, RegisterLocation::Mem),
            other => other,
        }
    }

    pub fn save_location(&self, reg: u64, generic: bool) -> RegisterLocation {
        let location = self.frame.save_location(reg);
        if generic {
            location
        } else {
            self.resolve_location(location)
        }
    }

    /// # Safety
    /// SAFETY: The caller owns the live context and any save slot it changes.
    pub unsafe fn write_register(&mut self, reg: u64, value: u64) -> Result<(), UnwindError> {
        if matches!(reg, SP | CFA) {
            return Err(UnwindError::ReadOnlyReg);
        }
        if self.frame.set_eh_reg(reg, value) {
            return Ok(());
        }
        match self.resolve_location(self.frame.location(reg)) {
            RegisterLocation::Mem(addr) => {
                // SAFETY: The caller owns the live save slot and permits this register update.
                if !unsafe { mem_validate::write(addr, &value.to_ne_bytes()) } {
                    return Err(UnwindError::BadFrame);
                }
            }
            RegisterLocation::Val(_) => return Err(UnwindError::ReadOnlyReg),
            _ => return Err(UnwindError::BadReg),
        }
        // libunwind-loongarch64.h: r1 doubles as UNW_REG_IP. Writes to
        // either it or the separate public PC register also select a new IP.
        if matches!(reg, RA | PC) {
            self.frame.set_pc(value);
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
        let signal = (row.is_signal_frame && self.is_signal_frame().unwrap_or(false))
            .then(|| self.frame.sp());
        let stepped =
            self.frame
                .apply_row::<true>(row, expr_memory, &LocalMemory, &self.context, true)?;
        // The LoongArch64 unw_resume ABI uses rt_sigreturn only for the
        // interrupted frame. Older callers resume with the current signal mask.
        self.signal_frame = if stepped { signal } else { None };
        Ok(stepped)
    }

    pub fn step_with(
        &mut self,
        lookup: impl FnOnce(u64) -> Result<CfiRegState, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.pc() == 0 {
            if !self.frame.is_activation() {
                return Ok(false);
            }
            let stepped = self
                .frame
                .step_without_info_local(None, &LocalMemory, &self.context);
            if matches!(stepped, Ok(true)) || !self.frame.is_activation() {
                self.signal_frame = None;
            }
            return crate::dwarf_step_result(stepped);
        }
        if self.is_signal_frame().unwrap_or(false) {
            let frame = self.frame.sp();
            // Integer recovery only needs sc_pc and sc_regs. A truncated
            // optional extension must not discard those independent saves.
            let fp = SignalFp::from_frame(frame).unwrap_or(None);
            let step = self.frame.step_linux_signal(&LocalMemory)?;
            if let Some(fp) = fp {
                for (index, location) in self.frame.locations[crate::GPRS..].iter_mut().enumerate()
                {
                    *location = RegisterLocation::Mem(fp.slot(index));
                }
            }
            self.signal_frame = Some(frame);
            return Ok(step);
        }
        let ip = self.frame.step_lookup_ip();
        let result = match lookup(ip) {
            Ok(row) => self.apply_dwarf_row(&row),
            // Without CFI, scan from the ELF symbol that contains the PC.
            Err(UnwindError::NoInfo) => {
                let start = with_proc_symbol(ip, |symbol| ip.checked_sub(symbol.offset))
                    .ok()
                    .flatten();
                let stepped =
                    self.frame
                        .step_without_info_local(start, &LocalMemory, &self.context);
                // DEVIATION(loongarch64-signal-retry, unw_resume man page): A
                // failed scan leaves the interrupted frame available for resume.
                // Why: libunwind (commit 80cf9885) loses the restored mask and t0
                // when the next step stops without moving the cursor.
                if matches!(stepped, Ok(true)) || self.pc() == 0 {
                    self.signal_frame = None;
                }
                stepped
            }
            Err(error) => Err(error),
        };
        crate::dwarf_step_result(result)
    }
}

// Linux UAPI asm/sigcontext.h: an sctx_info precedes each extension. Its
// size includes the header and alignment padding. Only the low doubleword
// of each scalar, LSX or LASX register is preserved by the LP64D PCS.
#[derive(Clone, Copy, Debug)]
struct SignalFp {
    base: u64,
    stride: u64,
}

impl SignalFp {
    fn slot(self, index: usize) -> u64 {
        self.base + index as u64 * self.stride
    }

    fn from_frame(frame: u64) -> Result<Option<Self>, UnwindError> {
        const HEADER: u64 = 16;
        // sc_extcontext is 16-byte aligned after sc_pc, sc_regs and sc_flags.
        let mut header = frame
            .checked_add(SIGINFO_BYTES + MCONTEXT + 272)
            .ok_or(UnwindError::BadFrame)?;
        // Linux emits at most one LBT record before the floating-point record.
        for _ in 0..2 {
            let base = header.checked_add(HEADER).ok_or(UnwindError::BadFrame)?;
            let magic = LocalMemory.read_u32(header)?;
            if magic == 0 {
                return Ok(None);
            }
            let size = u64::from(LocalMemory.read_u32(header + 4)?);
            let end = header.checked_add(size).ok_or(UnwindError::BadFrame)?;
            if size < HEADER || !size.is_multiple_of(HEADER) {
                return Err(UnwindError::BadFrame);
            }
            let stride = match magic {
                0x4650_5501 => 8,  // FPU_CTX_MAGIC
                0x5358_0001 => 16, // LSX_CTX_MAGIC
                0x4153_5801 => 32, // LASX_CTX_MAGIC
                0x4254_0001 => {
                    // Linux UAPI asm/sigcontext.h, struct lbt_context:
                    // four u64 registers, u32 eflags and u32 ftop.
                    if size < HEADER + 4 * 8 + 2 * 4 {
                        return Err(UnwindError::BadFrame);
                    }
                    header = end;
                    continue;
                } // LBT_CTX_MAGIC
                _ => return Ok(None),
            };
            if size < HEADER + 32 * stride + 16 {
                // fcc, fcsr and padding
                return Err(UnwindError::BadFrame);
            }
            return Ok(Some(Self { base, stride }));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_integer_recovery_is_independent_of_lbt_and_fp_records() {
        // Linux UAPI asm/sigcontext.h and asm/ptrace.h. sc_extcontext
        // follows the integer state. LBT occupies 64 bytes with padding.
        const CONTEXT: usize = (SIGINFO_BYTES + MCONTEXT) as usize;
        const EXT: usize = CONTEXT + 272;
        const FP: usize = EXT + 64;
        // Linux arch/loongarch/vdso/sigreturn.S, ori a7,zero,139 and syscall 0.
        let trampoline = [0x0382_2c0bu32, 0x002b_0000];
        for (magic, stride) in [
            (0x4650_5501u32, 8usize),
            (0x5358_0001, 16),
            (0x4153_5801, 32),
        ] {
            for (lbt_size, truncated) in [(64u32, false), (48, false), (64, true)] {
                let mut image = [0u64; 224];
                image[CONTEXT / 8] = 0x4000;
                image[CONTEXT / 8 + 1 + SP as usize] = 0x8000;
                image[EXT / 8] = 0x4254_0001 | (u64::from(lbt_size) << 32);
                let size = 32 + 32 * stride - if truncated { 16 } else { 0 };
                image[FP / 8] = u64::from(magic) | ((size as u64) << 32);
                image[(FP + 16 + 24 * stride) / 8] = 0xabcd;
                let mut cursor = LocalCursor {
                    frame: Cursor::new(trampoline.as_ptr() as u64, image.as_ptr() as u64),
                    context: Context(0),
                    signal_frame: None,
                };
                assert_eq!(cursor.step_with(|_| Err(UnwindError::NoInfo)), Ok(true));
                assert_eq!((cursor.pc(), cursor.frame.sp()), (0x4000, 0x8000));
                let expected = if lbt_size == 64 && !truncated {
                    Ok(0xabcd)
                } else {
                    Err(UnwindError::BadReg)
                };
                // LoongArch DWARF ABI: fs0 is f24, column 56.
                assert_eq!(cursor.resume_register(56), expected);
                core::hint::black_box((&image, &trampoline));
            }
        }
    }
}
