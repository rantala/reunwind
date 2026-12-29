// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Little-endian VFP unwind locations for modern D and legacy S DWARF columns.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{CfiRegState, FrameRules, RegRule, RegisterLocation, RegisterReader};

use crate::{NUM_REGS, WORD_MASK, register_location};

/// AADWARF32 §4.1: legacy S0–S31 use columns 64–95, and D0–D31 use columns 256–287.
const S0: u64 = 64;
const S31: u64 = 95;
const D0: u64 = 256;
const D31: u64 = 287;
const D_COUNT: usize = (D31 - D0 + 1) as usize;

/// The AAPCS32 VFP register usage convention preserves D8–D15 across a subroutine call.
const PRESERVED_D: core::ops::RangeInclusive<usize> = 8..=15;

#[derive(Clone, Copy, Debug)]
struct WordLocation {
    location: RegisterLocation,
    /// Select bits 32–63 of an aliased D register (AADWARF32 §4.1).
    high: bool,
}

impl WordLocation {
    const fn new(location: RegisterLocation) -> Self {
        Self {
            location,
            high: false,
        }
    }

    fn memory_address(self, addr: u64) -> Result<u64, UnwindError> {
        let word_bytes = size_of::<u32>() as u64;
        addr.checked_add(u64::from(self.high) * word_bytes)
            .filter(|&addr| addr <= WORD_MASK - (word_bytes - 1))
            .ok_or(UnwindError::Invalid)
    }

    fn read(
        self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        let shift = if self.high { u32::BITS } else { 0 };
        match self.location {
            RegisterLocation::Null => Err(UnwindError::BadReg),
            RegisterLocation::Reg(reg) => {
                let reg = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
                Ok((registers.read_dwarf_reg(reg)? >> shift) & WORD_MASK)
            }
            RegisterLocation::Mem(addr) => {
                memory.read_u32(self.memory_address(addr)?).map(u64::from)
            }
            RegisterLocation::Val(bits) => Ok((bits >> shift) & WORD_MASK),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum DLocation {
    Whole(RegisterLocation),
    Words([WordLocation; 2]),
}

impl DLocation {
    const UNKNOWN: Self = Self::Whole(RegisterLocation::Null);

    fn location(self) -> Option<RegisterLocation> {
        let [low, high] = match self {
            Self::Whole(location) => return Some(location),
            Self::Words(words) => words,
        };
        match (low.location, high.location) {
            (RegisterLocation::Null, _) | (_, RegisterLocation::Null) => {
                Some(RegisterLocation::Null)
            }
            (RegisterLocation::Reg(a), RegisterLocation::Reg(b))
                if a == b && !low.high && high.high =>
            {
                Some(RegisterLocation::Reg(a))
            }
            (RegisterLocation::Mem(a), RegisterLocation::Mem(b)) => {
                let a = low.memory_address(a).ok()?;
                let b = high.memory_address(b).ok()?;
                (a + size_of::<u32>() as u64 == b).then_some(RegisterLocation::Mem(a))
            }
            _ => None,
        }
    }

    fn words(self) -> [WordLocation; 2] {
        match self {
            Self::Whole(location) => [
                WordLocation::new(location),
                WordLocation {
                    location,
                    high: true,
                },
            ],
            Self::Words(words) => words,
        }
    }

    fn read(
        self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        match self {
            Self::Whole(RegisterLocation::Null) => Err(UnwindError::BadReg),
            Self::Whole(RegisterLocation::Reg(reg)) => {
                // VFP register sources are always 64-bit (a D register or a pair
                // read through two halves), unlike core registers which mask to
                // their 32-bit width in `read_location`.
                let reg = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
                registers.read_dwarf_reg(reg)
            }
            Self::Whole(RegisterLocation::Mem(addr)) => {
                if addr > WORD_MASK - (size_of::<u64>() as u64 - 1) {
                    return Err(UnwindError::Invalid);
                }
                memory.read_u64(addr)
            }
            Self::Whole(RegisterLocation::Val(bits)) => Ok(bits),
            Self::Words([low, high]) => {
                Ok(low.read(memory, registers)? | (high.read(memory, registers)? << u32::BITS))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct VfpRegisters([DLocation; D_COUNT]);

impl VfpRegisters {
    pub(crate) const EMPTY: Self = Self([DLocation::UNKNOWN; D_COUNT]);

    pub(crate) fn signal(base: u64) -> Self {
        // Callers hand over a record-validated base; an overflowing slot address
        // reads back as Invalid instead of wrapping into target space.
        Self(core::array::from_fn(|i| {
            DLocation::Whole(RegisterLocation::Mem(base.saturating_add(i as u64 * 8)))
        }))
    }

    pub(crate) fn set_stack_slots(&mut self, first: u8, count: u64, sp: u64) {
        for (index, location) in self
            .0
            .iter_mut()
            .skip(usize::from(first))
            .take(count as usize)
            .enumerate()
        {
            *location =
                DLocation::Whole(RegisterLocation::Mem(sp.saturating_add(index as u64 * 8)));
        }
    }

    pub(crate) fn captured() -> Self {
        Self(core::array::from_fn(|index| {
            DLocation::Whole(RegisterLocation::Reg(D0 as i32 + index as i32))
        }))
    }

    pub(crate) fn location(&self, reg: u64) -> Option<RegisterLocation> {
        self.double(reg).location()
    }

    pub(crate) fn read(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Option<Result<u64, UnwindError>> {
        match reg {
            D0..=D31 => Some(self.0[(reg - D0) as usize].read(memory, registers)),
            S0..=S31 => {
                let (index, word) = legacy_word(reg);
                Some(self.0[index].words()[word].read(memory, registers))
            }
            _ => None,
        }
    }

    /// The registers that a subroutine preserves, with the others unavailable.
    pub(crate) fn preserved(&self) -> Self {
        let mut caller = Self::EMPTY;
        caller.0[PRESERVED_D].copy_from_slice(&self.0[PRESERVED_D]);
        caller
    }

    pub(crate) fn caller(
        &self,
        row: &CfiRegState,
        rules: &FrameRules<'_>,
        core_regs: &[RegisterLocation; NUM_REGS],
        remote: bool,
    ) -> Result<Self, UnwindError> {
        let mut caller = if row.is_signal_frame {
            Self::EMPTY
        } else if remote {
            *self
        } else {
            self.preserved()
        };

        for (reg, _) in row.reg_rules() {
            // Integer unwinding remains available if a VFP expression depends on unavailable data,
            // but an explicit StopUnwind from any accessor must always stop the step.
            match reg {
                D0..=D31 => {
                    let index = (reg - D0) as usize;
                    caller.0[index] = match rules.register_with(
                        reg,
                        caller.0[index],
                        |reg| self.double(reg),
                        DLocation::Whole,
                    ) {
                        Ok(loc) => loc,
                        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                        Err(_) => DLocation::UNKNOWN,
                    };
                }
                S0..=S31 => {
                    let (index, word) = legacy_word(reg);
                    // A modern rule defines the whole D register when both forms appear.
                    if row.reg_rule(D0 + index as u64) != RegRule::Default {
                        continue;
                    }
                    let mut words = caller.0[index].words();
                    words[word] = match rules.register_with(
                        reg,
                        words[word],
                        |reg| self.word(reg, core_regs),
                        WordLocation::new,
                    ) {
                        Ok(loc) => loc,
                        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                        Err(_) => WordLocation::new(RegisterLocation::Null),
                    };
                    caller.0[index] = DLocation::Words(words);
                }
                _ => {}
            }
        }
        Ok(caller)
    }

    fn double(&self, reg: u64) -> DLocation {
        match reg {
            D0..=D31 => self.0[(reg - D0) as usize],
            // Under AADWARF32 §4.1 the even legacy columns also alias D0–D15.
            S0..=S31 if reg.is_multiple_of(2) => self.0[legacy_word(reg).0],
            _ => DLocation::UNKNOWN,
        }
    }

    /// Resolve a source for a 32-bit core register before applying the caller's
    /// VFP rules (DWARF 5 §6.4.1, AADWARF32 §4.1). Keep saved words addressable,
    /// but snapshot a live D-register half since a core location has no half selector.
    pub(super) fn core_source(
        &self,
        reg: u64,
        required: bool,
        core_regs: &[RegisterLocation; NUM_REGS],
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<RegisterLocation, UnwindError> {
        // DEVIATION(arm-vfp-register-source, DWARF 5 §6.4.1): Resolve the source
        // through the current frame's VFP locations before restoring the caller.
        let word = self.word(reg, core_regs);
        match word.location {
            RegisterLocation::Null if required && matches!(reg, S0..=S31 | D0..=D31) => {
                Err(UnwindError::BadReg)
            }
            RegisterLocation::Mem(addr) if word.high => match word.memory_address(addr) {
                Ok(high_addr) => Ok(RegisterLocation::Mem(high_addr)),
                Err(_) if !required => Ok(RegisterLocation::Null),
                Err(_) => Err(UnwindError::BadFrame),
            },
            RegisterLocation::Reg(r) if r >= D0 as i32 => {
                // A missing FP accessor gives BadReg. Linux perf's Arm accessor
                // reports unsupported reads as Invalid. Preserve other errors.
                match word.read(memory, registers) {
                    Err(
                        UnwindError::BadReg | UnwindError::Invalid | UnwindError::NoFpRegisters,
                    ) if !required => Ok(RegisterLocation::Null),
                    result => result.map(RegisterLocation::Val),
                }
            }
            RegisterLocation::Val(_) => word.read(memory, registers).map(RegisterLocation::Val),
            location => Ok(location),
        }
    }

    fn word(&self, reg: u64, core_regs: &[RegisterLocation; NUM_REGS]) -> WordLocation {
        match reg {
            S0..=S31 => {
                let (index, word) = legacy_word(reg);
                self.0[index].words()[word]
            }
            D0..=D31 => self.double(reg).words()[0],
            _ => WordLocation::new(register_location(core_regs, reg)),
        }
    }
}

/// AADWARF32 §4.1: S[2n] and S[2n+1] alias the low and high words of D[n].
fn legacy_word(reg: u64) -> (usize, usize) {
    let word = (reg - S0) as usize;
    (word / 2, word % 2)
}
