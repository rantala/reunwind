// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{CfiRegState, FrameRules, RegisterLocation, RegisterReader};

mod encoding;
mod linux;
#[cfg(all(target_os = "linux", target_arch = "loongarch64"))]
pub mod local;
mod prologue;

/// Return-address column r1 (LoongArch DWARF ABI, "CIE").
pub const RA: u64 = 1;
/// Stack pointer r3 (LoongArch DWARF ABI, "CFA" and "CIE").
pub const SP: u64 = 3;
/// Public PC slot in `libunwind-loongarch64.h`. DWARF column 33 is the FP register f1.
pub const PC: u64 = 33;
/// Public CFA pseudo-register in `libunwind-loongarch64.h`.
pub const CFA: u64 = PC + 1;
// LoongArch DWARF ABI, "DWARF Register Numbers": r0–r31 occupy columns 0–31.
const GPRS: usize = 32;
// LoongArch DWARF ABI, "DWARF Register Numbers": f0–f31 follow r0–r31.
const COLUMNS: usize = if cfg!(target_arch = "loongarch64") {
    GPRS + 32
} else {
    GPRS
};
// libunwind-loongarch64.h: UNW_TDEP_EH is r4 and UNW_TDEP_NUM_EH_REGS is four.
const EH_FIRST: u64 = 4;
const EH_COUNT: usize = 4;

/// Register locations refer to the original capture or the supplied target memory.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: [RegisterLocation; COLUMNS],
    pc: u64,
    pc_location: RegisterLocation,
    // The public IP alias can remain writable after DWARF has consumed r1.
    ip_save: Option<RegisterLocation>,
    sp: u64,
    activation: bool,
    eh_args: [Option<u64>; EH_COUNT],
}

impl Cursor {
    pub fn new(pc: u64, sp: u64) -> Self {
        Self {
            locations: core::array::from_fn(|r| {
                if r < GPRS {
                    RegisterLocation::Reg(r as i32)
                } else {
                    RegisterLocation::Null
                }
            }),
            pc,
            pc_location: RegisterLocation::Reg(PC as i32),
            ip_save: None,
            sp,
            activation: true,
            eh_args: [None; EH_COUNT],
        }
    }

    pub const fn pc(&self) -> u64 {
        self.pc
    }

    pub const fn sp(&self) -> u64 {
        self.sp
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    /// Ordinary local captures contain a return address. Signal and remote captures
    /// start at the instruction that was actually executing (unw_init_local2(3)).
    pub fn set_activation(&mut self, activation: bool) {
        self.activation = activation;
    }

    /// Whether this frame represents an initial or signal-interrupted instruction.
    pub const fn is_activation(&self) -> bool {
        self.activation
    }

    /// DWARF 5 §6.4.4: select the call site's row when the PC is a return address.
    pub const fn lookup_ip(&self) -> u64 {
        if self.activation {
            self.pc
        } else {
            self.pc.saturating_sub(1)
        }
    }

    pub const fn step_lookup_ip(&self) -> u64 {
        self.lookup_ip()
    }

    /// Backing storage for a numbered public register. R1 and the captured PC
    /// have distinct locations, even when both contain the same return address.
    pub fn location(&self, reg: u64) -> RegisterLocation {
        match reg {
            PC => self.pc_location,
            RA => self.ip_save.unwrap_or(self.locations[RA as usize]),
            CFA => RegisterLocation::Val(self.sp),
            0..=31 => usize::try_from(reg)
                .ok()
                .and_then(|r| self.locations.get(r))
                .copied()
                .unwrap_or(RegisterLocation::Null),
            _ => RegisterLocation::Null,
        }
    }

    /// Where unw_resume(3) finds the value of physical r1. A signal context saves it
    /// apart from the IP. After an ordinary step it holds the return address.
    pub fn link_location(&self) -> RegisterLocation {
        match self.locations[RA as usize] {
            RegisterLocation::Null => self.ip_save.unwrap_or(RegisterLocation::Null),
            saved => saved,
        }
    }

    /// unw_get_save_loc(3) reports a register or memory address for saved values.
    pub fn save_location(&self, reg: u64) -> RegisterLocation {
        match self.location(reg) {
            RegisterLocation::Val(_) => RegisterLocation::Null,
            loc => loc,
        }
    }

    /// unw_set_reg(3) stages exception arguments in the cursor until unw_resume.
    pub fn set_eh_reg(&mut self, reg: u64, value: u64) -> bool {
        let Some(index) = eh_index(reg) else {
            return false;
        };
        self.eh_args[index] = Some(value);
        true
    }

    pub fn eh_reg(&self, reg: u64) -> Option<u64> {
        self.eh_args[eh_index(reg)?]
    }

    /// The public IP alias R1 reads the cursor's logical IP. UNW_LOONGARCH64_PC
    /// names the physical PC slot (libunwind-loongarch64.h, unw_get_reg(3)).
    ///
    /// `$r0` is intentionally read from its save location like any other register, as
    /// libunwind does, although [`Self::read_reg`] returns the hard-wired zero to CFI.
    /// See docs/intended-behaviour.md.
    pub fn read_public_reg(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        if let Some(value) = self.eh_reg(reg) {
            return Ok(value);
        }
        match reg {
            RA => Ok(self.pc),
            SP | CFA => Ok(self.sp),
            _ => read(self.location(reg), memory, registers),
        }
    }

    /// Read a general-purpose register by DWARF number in the current frame.
    pub fn read_reg(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        // LoongArch Procedure Call Standard, "General-purpose registers": r0 is zero.
        if reg == 0 {
            return Ok(0);
        }
        if reg == SP {
            return Ok(self.sp);
        }
        let index = usize::try_from(reg).map_err(|_| UnwindError::BadReg)?;
        let location = self.locations.get(index).ok_or(UnwindError::BadReg)?;
        read(*location, memory, registers)
    }

    /// Recover the caller. A missing return address ends the walk. Errors leave the cursor intact.
    pub fn step_dwarf(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.apply_row::<false>(row, unwind_data, memory, registers, false)
    }

    /// Apply a row using the C ABI's retained locations for unspecified registers.
    pub fn step_dwarf_remote(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.apply_row::<false>(row, unwind_data, memory, registers, true)
    }

    /// The LoongArch64 unw_step(3) ABI ends a walk with no unwind information,
    /// leaving the last frame available to the caller.
    pub fn step_without_info_remote(
        &mut self,
        _memory: &dyn MemoryAccess,
        _registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        Ok(false)
    }

    fn caller_locations(&self, public_abi: bool) -> [RegisterLocation; COLUMNS] {
        if public_abi {
            return self.locations;
        }
        // LoongArch PCS, "General-purpose registers": r2 is the thread
        // pointer, r22–r31 are callee-saved. A leaf can return through r1.
        let mut saved = [RegisterLocation::Null; COLUMNS];
        saved[2] = self.locations[2];
        saved[22..GPRS].copy_from_slice(&self.locations[22..GPRS]);
        saved[RA as usize] = self.locations[RA as usize];
        saved
    }

    fn apply_row<const TRACK_FP: bool>(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        public_abi: bool,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 && !self.activation {
            return Ok(false);
        }
        // LoongArch LP64 data model and DWARF ABI, "CIE": accept GPR return columns
        // (including column 0 used by Linux's __vdso_rt_sigreturn) and reject FP columns.
        if row.addr_size != size_of::<u64>() as u8 || row.return_addr_reg >= GPRS as u64 {
            return Err(UnwindError::BadFrame);
        }
        let current = FrameRegisters::<TRACK_FP> {
            cursor: self,
            memory,
            registers,
        };
        let mut previous = self.locations;
        // A DWARF source names the current register value, even when the
        // public register has a separate writable backing location.
        previous[0] = RegisterLocation::Val(0);
        previous[SP as usize] = RegisterLocation::Val(self.sp);
        let prev_slice = if TRACK_FP {
            &previous[..]
        } else {
            &previous[..GPRS]
        };
        let rules = FrameRules::new(row, unwind_data, memory, &current, prev_slice)?;
        let mut next = self.caller_locations(public_abi);
        if !TRACK_FP {
            next[GPRS..].fill(RegisterLocation::Null);
        }
        next[SP as usize] = RegisterLocation::Val(rules.cfa());
        let prev_r0 = next[0];
        if row.return_addr_reg == 0 {
            next[0] = RegisterLocation::Null;
        }
        if TRACK_FP {
            rules.apply_registers(&mut next)?;
        } else {
            rules.apply_registers(&mut next[..GPRS])?;
        }
        let return_address = if row.return_addr_reg == 0 {
            let ra = next[0];
            next[0] = prev_r0;
            ra
        } else {
            next[row.return_addr_reg as usize]
        };
        let activation = row.is_signal_frame && return_address != RegisterLocation::Null;
        let pc = match return_address {
            RegisterLocation::Null => 0,
            location => read(location, memory, registers)?,
        };
        if !public_abi && pc == 0 && !activation {
            self.pc = 0;
            self.activation = false;
            return Ok(false);
        }
        // DEVIATION(misaligned-ip, unw_step man page): Vol. 1 §1.2 aligns
        // instructions to words. Keep the exact PC of a fault.
        if !activation && !pc.is_multiple_of(prologue::INSN_BYTES) {
            return Err(UnwindError::InvalidIp);
        }
        // For signal frames (e.g. __vdso_rt_sigreturn), CFA points to sigcontext while an
        // explicit rule on SP restores the interrupted stack pointer.
        let sp = if public_abi && !row.is_signal_frame {
            rules.cfa()
        } else {
            read(next[SP as usize], memory, registers)?
        };
        if (pc != 0 || activation) && (pc, sp) == (self.pc, self.sp) {
            return Err(UnwindError::BadFrame);
        }
        self.ip_save = public_abi.then_some(return_address);
        if row.is_signal_frame {
            self.pc_location = return_address;
        }
        // When RA was consumed as the return column, keep the public IP save separate
        // from the caller's DWARF r1. When another column (such as column 0 in a signal
        // frame) supplied the return address, preserve r1's recovered location.
        if row.return_addr_reg == RA {
            next[RA as usize] = RegisterLocation::Null;
        }
        self.locations = next;
        self.pc = pc;
        self.sp = sp;
        self.activation = activation;
        Ok(pc != 0 || activation)
    }
}

/// The LoongArch64 unw_step(3) ABI ends a walk when DWARF cannot recover
/// an older frame. An explicit accessor stop and a misaligned caller are errors.
/// unw_apply_reg_state(3) reports the underlying row error directly.
pub fn dwarf_step_result(result: Result<bool, UnwindError>) -> Result<bool, UnwindError> {
    match result {
        Err(UnwindError::StopUnwind | UnwindError::InvalidIp) | Ok(_) => result,
        Err(_) => Ok(false),
    }
}

fn eh_index(reg: u64) -> Option<usize> {
    let index = reg.checked_sub(EH_FIRST)?;
    (index < EH_COUNT as u64).then_some(index as usize)
}

struct FrameRegisters<'a, const TRACK_FP: bool> {
    cursor: &'a Cursor,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
}

impl<const TRACK_FP: bool> RegisterReader for FrameRegisters<'_, TRACK_FP> {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        if !TRACK_FP && reg >= GPRS as u64 {
            return Err(UnwindError::BadReg);
        }
        self.cursor.read_reg(reg, self.memory, self.registers)
    }
}

fn read(
    location: RegisterLocation,
    memory: &dyn MemoryAccess,
    registers: &dyn RegisterReader,
) -> Result<u64, UnwindError> {
    match location {
        RegisterLocation::Null => Err(UnwindError::BadReg),
        RegisterLocation::Reg(reg) => registers.read_dwarf_reg(reg as u64),
        RegisterLocation::Mem(address) => memory.read_u64(address),
        RegisterLocation::Val(value) => Ok(value),
    }
}
