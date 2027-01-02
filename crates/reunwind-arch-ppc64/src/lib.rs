// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

mod helpers;
mod linkage;
mod linux;

use reunwind_core::{FrameSource, MemoryAccess, UnwindError};
use reunwind_dwarf::{
    CfaRule, CfiRegState, FrameRules, RegRule, RegisterLocation as Loc, RegisterReader,
};

// OpenPOWER ELFv2 §§2.2, 2.4.1 and libunwind-ppc64.h (ppc64_regnum_t).
// NIP and FRAME_POINTER are public pseudo-registers, distinct from LR.
pub const SP: u64 = 1;
pub const LR: u64 = 65;
pub const FRAME_POINTER: u64 = 113;
pub const PC: u64 = 114;
// Scalar .eh_frame columns through XER. Column 64 is reserved.
const COLUMNS: usize = 77;
type Locations = [Loc; COLUMNS];

/// Whether a row saves r31 in its frame's register save areas. ELFv2 §§2.2.2,
/// 2.2.3.4: the GPR save area lies below the FPR save area, so r31 is at CFA-8
/// only without FPR saves. Both fit in the 288-byte protected zone.
fn saves_r31(row: &CfiRegState) -> bool {
    matches!(row.reg_rule(31), RegRule::Offset(at) if (-288..0).contains(&at) && at % 8 == 0)
}

/// A snapshot of the current frame. Locations refer to the original sample.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: Locations,
    pc: u64,
    exact: bool,
    // The r31 location still refers to a frameless leaf's spill below sampled SP.
    leaf_r31: bool,
}

impl Cursor {
    /// Start at the interrupted instruction. Read other registers lazily.
    pub fn new(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let sp = registers.read_dwarf_reg(SP)?;
        let pc = registers.read_dwarf_reg(PC)?;
        let mut locations = core::array::from_fn(|r| Loc::Reg(r as i32));
        locations[64] = Loc::Null;
        locations[SP as usize] = Loc::Val(sp);
        Ok(Self {
            locations,
            pc,
            exact: true,
            leaf_r31: false,
        })
    }

    pub const fn pc(&self) -> u64 {
        self.pc
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    /// DWARF 5 §6.4.4. Return addresses point just beyond the call.
    pub const fn lookup_ip(&self) -> u64 {
        if self.exact {
            self.pc
        } else {
            self.pc.saturating_sub(1)
        }
    }

    /// Current scalar location in public register numbering.
    pub fn location(&self, reg: u64) -> Loc {
        match reg {
            PC => Loc::Val(self.pc),
            FRAME_POINTER => self.locations[SP as usize],
            r if r < COLUMNS as u64 => self.locations[r as usize],
            _ => Loc::Null,
        }
    }

    /// Recover the caller without updating the cursor until all required
    /// reads have succeeded, including a return address saved in memory.
    pub fn step_dwarf(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        // ELFv2 §2.4.1 and DWARF 5 §6.4.1. The CIE names the return column.
        if row.addr_size != 8 || row.return_addr_reg >= COLUMNS as u64 || row.return_addr_reg == 64
        {
            return Err(UnwindError::BadFrame);
        }
        let current = Current {
            frame: self,
            memory,
            registers,
        };
        let reader = RowRegisters {
            current: &current,
            row,
        };
        let rules = FrameRules::new(row, unwind_data, memory, &reader, &self.locations)?;
        let mut next = self.locations;
        // ELFv2 §2.2.1: LR is volatile. Only an interrupted frame can
        // supply an implicit return through LR. Keep its recovered location
        // readable in the caller, but require a new rule to use it again.
        if !self.exact {
            next[LR as usize] = Loc::Null;
        }
        next[SP as usize] = Loc::Val(rules.cfa());
        rules.apply_registers(&mut next)?;
        let ra = next[row.return_addr_reg as usize];
        // DEVIATION(ppc64-step-retry, unw_step man page): Leave the cursor
        // intact when reading a saved LR fails, so a retry uses the same CFA.
        // Why: After -UNW_ESTOPUNWIND at CFA+16 the pinned libunwind
        // (commit 80cf9885) changes the sampled frame before returning.
        let pc = if ra == Loc::Null {
            0
        } else {
            current.read(ra)?
        };
        let sp = current.read(next[SP as usize])?;
        let leaf_r31 = self.carries_leaf_r31(row, sp);
        let stepped = self.advance(next, pc, sp, row.is_signal_frame)?;
        self.leaf_r31 = leaf_r31;
        Ok(stepped)
    }

    // ELFv1 §3.5.13 and ELFv2 §§2.2.1–2.2.2. A wrapper can allocate
    // a frame and save LR without touching the nonvolatile r31. Only
    // carry the original spill through ordinary, increasing r1 frames.
    fn carries_leaf_r31(&self, row: &CfiRegState, sp: u64) -> bool {
        let Loc::Val(old) = self.location(SP) else {
            return false;
        };
        if row.is_signal_frame || row.return_addr_reg != LR || row.reg_rule(SP) != RegRule::Default
        {
            return false;
        }
        if self.exact {
            // Before the frame is allocated or after its release, the CFA is
            // r1. A stack clash probe loop has a CFA relative to r12 instead.
            return sp == old && sp != 0 && sp.is_multiple_of(16) && saves_r31(row);
        }
        self.leaf_r31
            && sp > old
            && matches!(row.cfa, CfaRule::RegisterOffset { reg: SP, offset } if offset % 16 == 0)
            && row.reg_rule(LR) == RegRule::Offset(16)
            && matches!(row.reg_rule(31), RegRule::Default | RegRule::SameValue)
    }

    /// PowerPC64 ELF ABI §3.2.2 and ELFv2 §2.2.2. The back chain at
    /// 0(r1) points to the caller's stack frame, whose linkage area
    /// contains the saved LR at offset 16 in both ABIs.
    pub fn step_back_chain(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        FrameSource::FramePointer.note();
        let Loc::Val(sp) = self.location(SP) else {
            return Err(UnwindError::BadFrame);
        };
        let caller = memory.read_u64(sp)?;
        if caller == 0 {
            return self.advance_without_info(self.locations, 0, sp);
        }
        if caller <= sp || !caller.is_multiple_of(16) {
            return Err(UnwindError::BadFrame);
        }
        let saved = caller.checked_add(16).ok_or(UnwindError::BadFrame)?;
        let pc = memory.read_u64(saved)?;
        self.advance_without_info(self.locations, pc, caller)
    }

    fn advance_without_info(
        &mut self,
        mut locations: Locations,
        pc: u64,
        sp: u64,
    ) -> Result<bool, UnwindError> {
        // A back chain or instruction pattern gives us a return PC
        // without a DWARF rule for the caller's LR.
        locations[LR as usize] = Loc::Null;
        self.advance(locations, pc, sp, false)
    }

    fn advance(
        &mut self,
        mut locations: Locations,
        pc: u64,
        sp: u64,
        exact: bool,
    ) -> Result<bool, UnwindError> {
        if pc != 0 && pc == self.pc && self.location(SP) == Loc::Val(sp) {
            return Err(UnwindError::BadFrame);
        }
        locations[SP as usize] = Loc::Val(sp);
        *self = Self {
            locations,
            pc,
            exact,
            leaf_r31: false,
        };
        Ok(pc != 0)
    }
}

struct Current<'a> {
    frame: &'a Cursor,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
}

impl Current<'_> {
    fn read(&self, loc: Loc) -> Result<u64, UnwindError> {
        match loc {
            Loc::Reg(r) => self.registers.read_dwarf_reg(r as u64),
            Loc::Mem(addr) => self.memory.read_u64(addr),
            Loc::Val(v) => Ok(v),
            Loc::Null => Err(UnwindError::BadReg),
        }
    }
}

impl RegisterReader for Current<'_> {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.read(self.frame.location(reg))
    }
}

/// A leaf may have saved the caller's frame pointer below the start
/// of PERF_SAMPLE_STACK_USER. Keep the recovered value local to this row.
struct RowRegisters<'a> {
    current: &'a Current<'a>,
    row: &'a CfiRegState,
}

impl RegisterReader for RowRegisters<'_> {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        match self.current.read_dwarf_reg(reg) {
            Err(UnwindError::OutsideSample) if reg == 31 => {}
            result => return result,
        }

        // DEVIATION(ppc64-red-zone-cfa, SysV PowerPC64 ELFv1 §3.5.13): Recover
        // a missing r31 from the back chain and fixed frame size, including
        // across wrappers that preserve the leaf's spill. Apply the full
        // DWARF row, including all nonvolatile register saves.
        // Why: When perf cannot read the leaf spill below SP, libunwind
        // (commit 80cf9885) computes the CFA from zero and loses the chain.
        let frame = self.current.frame;
        let row = self.row;
        let CfaRule::RegisterOffset { reg: 31, offset } = row.cfa else {
            return Err(UnwindError::OutsideSample);
        };
        // ELFv1 §3.2.2, ELFv2 §2.2.2. Require an ordinary linked frame
        // with LR at CFA+16 and r31 below the CFA. A dynamic allocation moves
        // r1 but preserves the back chain at 0(r1).
        let sp = self.current.read_dwarf_reg(SP)?;
        if frame.exact
            || row.is_signal_frame
            || row.return_addr_reg != LR
            || row.reg_rule(LR) != RegRule::Offset(16)
            || !saves_r31(row)
            || row.reg_rule(SP) != RegRule::Default
            || offset <= 0
            || offset % 16 != 0
            || sp == 0
            || !sp.is_multiple_of(16)
            || !frame.leaf_r31
        {
            return Err(UnwindError::OutsideSample);
        }
        let caller = match self.current.memory.read_u64(sp) {
            Ok(addr) => addr,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            // An optional probe must not turn a short sample into a failed walk.
            Err(_) => return Err(UnwindError::OutsideSample),
        };
        if !caller.is_multiple_of(16) || caller.checked_add(16).is_none() {
            return Err(UnwindError::OutsideSample);
        }
        let base = caller
            .checked_sub(offset as u64)
            .filter(|&base| base >= sp)
            .ok_or(UnwindError::OutsideSample)?;
        FrameSource::FramePointer.note();
        Ok(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    struct Sample;
    impl RegisterReader for Sample {
        fn read_dwarf_reg(&self, r: u64) -> Result<u64, UnwindError> {
            match r {
                PC => Ok(0x1000),
                SP => Ok(0x2000),
                LR => Ok(0x3000),
                _ => Err(UnwindError::BadReg),
            }
        }
    }

    #[test]
    fn truncated_spill_and_invalid_column_leave_frame_intact() {
        let mut cursor = Cursor::new(&Sample).unwrap();
        let mut row = CfiRegState::new(LR, 8, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: SP,
            offset: 64,
        };
        row.set_reg_rule(LR, RegRule::Offset(16)).unwrap();
        let mem = SliceMemory::new(0x2050, &[0; 7]);
        assert!(cursor.step_dwarf(&row, &mem, &mem, &Sample).is_err());
        row.return_addr_reg = u64::MAX;
        assert_eq!(
            cursor.step_dwarf(&row, &mem, &mem, &Sample),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(cursor.lookup_ip(), 0x1000);
        assert_eq!(cursor.location(SP), Loc::Val(0x2000));
    }

    #[test]
    fn leaf_consumes_live_link_once() {
        let mut cursor = Cursor::new(&Sample).unwrap();
        let mut row = CfiRegState::new(LR, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
        let mem = SliceMemory::new(0, &[]);
        assert!(cursor.step_dwarf(&row, &mem, &mem, &Sample).unwrap());
        assert_eq!(cursor.lookup_ip(), 0x2fff);
        assert_eq!(cursor.location(LR), Loc::Reg(LR as i32));
        assert!(!cursor.step_dwarf(&row, &mem, &mem, &Sample).unwrap());
    }

    #[test]
    fn a_recovered_link_is_readable_but_not_an_implicit_return() {
        let mut cursor = Cursor::new(&Sample).unwrap();
        let mut row = CfiRegState::new(LR, 8, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: SP,
            offset: 64,
        };
        row.set_reg_rule(LR, RegRule::Offset(16)).unwrap();
        let spill = 0x3000u64.to_le_bytes();
        let mem = SliceMemory::new(0x2050, &spill);
        assert!(cursor.step_dwarf(&row, &mem, &mem, &Sample).unwrap());
        assert_eq!(cursor.location(LR), Loc::Mem(0x2050));
        let mut caller = cursor.clone();
        let outer = 0x4000u64.to_le_bytes();
        let mem = SliceMemory::new(0x2090, &outer);
        assert!(caller.step_dwarf(&row, &mem, &mem, &Sample).unwrap());
        assert_eq!(caller.pc(), 0x4000);
        assert_eq!(caller.location(LR), Loc::Mem(0x2090));
        row.set_reg_rule(LR, RegRule::Default).unwrap();
        assert!(!cursor.step_dwarf(&row, &mem, &mem, &Sample).unwrap());
    }
}
