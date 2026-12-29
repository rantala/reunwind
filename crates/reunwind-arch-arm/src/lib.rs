// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::FrameRules;
pub use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

pub mod ehabi;
pub mod signal;
mod vfp;

use vfp::VfpRegisters;

/// Arm-state frame pointer r11 (AAPCS32 §6.1.1 and AADWARF32 §4.1).
pub const FP: u64 = 11;
/// Stack pointer r13 (AAPCS32 §6.1.1 and AADWARF32 §4.1).
pub const SP: u64 = 13;
/// Link register r14 (AAPCS32 §6.1.1 and AADWARF32 §4.1).
pub const LR: u64 = 14;
/// Program counter r15 (AAPCS32 §6.1.1 and AADWARF32 §4.1).
pub const PC: u64 = 15;

/// Bit 0 of a code address selects Thumb state (AAPCS32 §6.3).
const THUMB_BIT: u64 = 1;
/// Core registers are 32 bits wide (AAPCS32 §6.1.1).
const WORD_MASK: u64 = u32::MAX as u64;
/// Bytes in a core register and in an address (AAPCS32 §5).
const WORD_SIZE: u8 = 4;

const NUM_REGS: usize = PC as usize + 1;

/// A 32-bit Arm frame cursor. Locations are relative to the original register capture and memory.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: [RegisterLocation; NUM_REGS],
    pc_location: RegisterLocation,
    vfp: VfpRegisters,
    pc: u64,
    sp: u64,
    // Activation frames (initial capture and interrupted code) use the exact PC for lookups.
    activation: bool,
    remote: bool,
    // Preserve public LR save locations without reusing them as callers.
    lr_consumed: bool,
}

impl Cursor {
    /// Initialize from a sample using DWARF register numbers r0-r15. Register values are
    /// truncated to 32 bits.
    pub fn new(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let pc = registers.read_dwarf_reg(PC)? & WORD_MASK;
        let sp = registers.read_dwarf_reg(SP)? & WORD_MASK;
        let mut locations = core::array::from_fn(|index| RegisterLocation::Reg(index as i32));
        locations[PC as usize] = RegisterLocation::Val(pc);
        locations[SP as usize] = RegisterLocation::Val(sp);
        Ok(Self {
            locations,
            pc_location: RegisterLocation::Val(pc),
            vfp: VfpRegisters::captured(),
            pc,
            sp,
            activation: true,
            remote: false,
            lr_consumed: false,
        })
    }

    /// Initialize a cursor using libunwind's remote register-location defaults.
    pub fn new_remote(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let mut cursor = Self::new(registers)?;
        cursor.remote = true;
        cursor.locations[PC as usize] = RegisterLocation::Reg(PC as i32);
        cursor.pc_location = RegisterLocation::Reg(PC as i32);
        cursor.locations[SP as usize] = RegisterLocation::Reg(SP as i32);
        Ok(cursor)
    }

    /// Start a native cursor at a captured register array. libunwind-arm.h places
    /// r0-r15 in consecutive words; a signal context uses the same order.
    pub fn from_context(
        memory: &dyn MemoryAccess,
        core: u64,
        signal: Option<signal::SignalContext>,
    ) -> Result<Self, UnwindError> {
        // With a signal context the CPSR word at PC+1 is also read, so its last
        // byte must fit the 32-bit target space as well.
        let last = if signal.is_some() {
            (PC + 1) * 4 + 3
        } else {
            PC * 4 + 3
        };
        if core.checked_add(last).is_none_or(|end| end > WORD_MASK) {
            return Err(UnwindError::Invalid);
        }
        let locations = core::array::from_fn(|i| RegisterLocation::Mem(core + i as u64 * 4));
        let sp = u64::from(memory.read_u32(core + SP * 4)?);
        let mut pc = u64::from(memory.read_u32(core + PC * 4)?);
        if signal.is_some() && memory.read_u32(core + (PC + 1) * 4)? & (1 << 5) != 0 {
            // A signal context stores Thumb state in CPSR.T, Arm ARM §A2.5.
            pc |= THUMB_BIT;
        }
        let vfp = match signal {
            Some(context) => context
                .try_vfp_registers(memory)?
                .map_or(VfpRegisters::EMPTY, VfpRegisters::signal),
            None => VfpRegisters::captured(),
        };
        Ok(Self {
            pc_location: locations[PC as usize],
            locations,
            vfp,
            pc,
            sp,
            activation: signal.is_some(),
            remote: true,
            lr_consumed: false,
        })
    }

    /// The frame's PC, including the Thumb interworking bit when it is known (see the crate
    /// documentation).
    pub const fn pc(&self) -> u64 {
        self.pc
    }

    /// Location reported for the current frame's instruction pointer.
    pub const fn pc_location(&self) -> RegisterLocation {
        self.pc_location
    }

    /// Stack pointer of the current frame.
    pub const fn sp(&self) -> u64 {
        self.sp
    }

    /// Whether this is the sampled frame or an interrupted frame.
    pub const fn is_activation(&self) -> bool {
        self.activation
    }

    /// Set the cursor's current instruction pointer.
    pub fn set_pc(&mut self, pc: u32) {
        self.pc = u64::from(pc);
        self.locations[PC as usize] = RegisterLocation::Val(self.pc);
    }

    /// Resolve unwind information at the stopped PC, or inside the preceding call instruction
    /// for a frame that was left through a call. Bit 0 is cleared first.
    pub const fn lookup_ip(&self) -> u64 {
        let address = self.pc & !THUMB_BIT;
        if self.activation {
            address
        } else {
            address.saturating_sub(1)
        }
    }

    /// Recoverable location of a register in the original capture or target memory.
    pub fn location(&self, reg: u64) -> RegisterLocation {
        register_location(&self.locations, reg)
    }

    /// Return the location of a DWARF VFP D register. Returns `None` if its two words have
    /// independent locations, and `Some(RegisterLocation::Null)` if it is unavailable.
    pub fn vfp_location(&self, reg: u64) -> Option<RegisterLocation> {
        self.vfp.location(reg)
    }

    /// Read a DWARF register. VFP columns return raw bits from the captured D registers
    /// or from saved locations described by the last DWARF row.
    pub fn read_reg(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        if reg == PC {
            Ok(self.pc)
        } else if let Some(value) = self.vfp.read(reg, memory, registers) {
            value
        } else {
            read_location(self.location(reg), memory, registers)
        }
    }

    /// Apply a DWARF row for the current frame. Returns false at the end of the stack and keeps
    /// the current frame on errors.
    pub fn step_dwarf(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        if (self.pc & !THUMB_BIT) == 0 && !self.activation {
            return Ok(false);
        }
        // AADWARF32 §4.1: only r0-r15 are integer registers, and Arm addresses are 4 bytes.
        if row.return_addr_reg > PC || row.addr_size != WORD_SIZE {
            return Err(UnwindError::BadFrame);
        }

        let current = FrameRegisters {
            cursor: self,
            memory,
            registers,
        };
        let rules = FrameRules::new(row, unwind_data, memory, &current, &self.locations)?;
        // A signal frame row that describes r15 itself restores the interrupted PC from it,
        // independently of r14 (glibc's Arm `__default_rt_sa_restorer` CFI).
        let pc_column = if row.is_signal_frame && row.reg_rule(PC) != RegRule::Default {
            PC
        } else {
            row.return_addr_reg
        };
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (index, location) in locations.iter_mut().enumerate() {
            let reg = index as u64;
            // AADWARF32 §4.4 and §4.5 with AAPCS32 §6.1.1: the caller's SP is the CFA, the
            // callee-saved r4-r11 default to same value, and a leaf captured at its activation
            // still holds its return address in the incoming link register.
            let default = match reg {
                SP => RegisterLocation::Val(rules.cfa()),
                4..=FP => self.locations[index],
                LR if self.activation && row.return_addr_reg == LR => self.locations[index],
                _ if self.remote => self.locations[index],
                _ => RegisterLocation::Null,
            };
            // DEVIATION(arm-vfp-register-source, DWARF 5 §6.4.1): Recover core registers
            // from VFP sources. With LR saved in S0, the pinned local library ends the
            // walk and the generic library returns `-UNW_EBADREG`. We reach the caller.
            // An unavailable live VFP source leaves its destination undefined unless
            // the step needs it for SP or the return address.
            // Why: Upstream treats unrepresentable source registers as undefined
            // (issue #1080, commit e5ccbc37). AADWARF32 §4.1 defines S0 as column 64,
            // which we can read from the low half of D0.
            *location = rules.register_with(
                reg,
                Ok(default),
                |source| {
                    self.vfp.core_source(
                        source,
                        reg == SP || reg == pc_column,
                        &self.locations,
                        memory,
                        registers,
                    )
                },
                Ok,
            )??;
        }

        let ra = locations[pc_column as usize];
        if ra == RegisterLocation::Null {
            return self.finish_step(locations, 0, self.sp, false);
        }
        if !row.is_signal_frame && pc_column == LR && self.reuses_lr(ra) {
            return Ok(false);
        }
        let pc = read_location(ra, memory, registers)?;
        if !row.is_signal_frame {
            check_return_address(pc)?;
        }
        let sp = read_location(locations[SP as usize], memory, registers)?;

        // During an ordinary return, the value recovered from LR is the caller's PC.
        if self.remote {
            locations[PC as usize] = ra;
        } else if !row.is_signal_frame && pc_column == LR {
            locations[LR as usize] = RegisterLocation::Null;
        }
        let vfp = self.vfp.caller(row, &rules, &self.locations, self.remote)?;
        let stepped = self.finish_step(locations, pc, sp, row.is_signal_frame)?;
        self.vfp = vfp;
        Ok(stepped)
    }

    // DEVIATION(arm-consumed-lr, EHABI32 §10.3): An implicit Finish or
    // DWARF return cannot reuse the previous frame's LR as SP advances.
    // Why: The pin (commit 80cf9885) can repeat a frame. Distinct slots
    // containing the same address still describe valid recursion.
    fn reuses_lr(&self, source: RegisterLocation) -> bool {
        self.lr_consumed && source == self.locations[LR as usize]
    }

    /// Fall back to the captured link register when EHABI explicitly refuses the frame.
    /// Consumes LR once. Its value may have been clobbered: later frames must
    /// be justified by their own unwind information. A zero current PC is terminal.
    pub fn step_link_register(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::LinkRegister.note();
        let lr = self.locations[LR as usize];
        // DEVIATION(null-call-recovery, unw_step man page): Distinguish an
        // initial or signal-interrupted PC of zero from a zero return address
        // ending the walk. On armhf, RV64, LoongArch64, and s390x, recover the
        // caller from the live link register instead of stopping (or crashing,
        // as pinned local armhf does on a signal context at PC zero). On
        // x86-64, recover it from the top of the stack also when the walk
        // reaches the zero PC through a signal trampoline. On i386, recover it
        // from the top of the stack instead of through EBP.
        // Why: An indirect call to zero faults before the callee runs, leaving
        // the return address in the link register or on the stack; pinned
        // libunwind already recovers callers on AArch64, and on x86-64 when the
        // cursor starts at the zero PC (commit 80cf9885). On i386 it follows
        // EBP, which omits the function that made the call, and finds no caller
        // if that function keeps no frame pointer.
        if (self.pc & !THUMB_BIT) == 0 && !self.activation {
            return Ok(false);
        }
        if lr == RegisterLocation::Null || self.lr_consumed {
            if (self.pc & !THUMB_BIT) == 0 {
                self.activation = false;
            }
            return Ok(false);
        }
        let pc = read_location(lr, memory, registers)?;
        check_return_address(pc)?;
        // DEVIATION(arm-cantunwind-same-frame, unw_step man page): End the walk when
        // LR points to the current instruction. The EHABI fallback leaves SP unchanged.
        // The Thumb state bit in LR does not change the address (AAPCS32 §6.3).
        // Why: libunwind issue #757 discusses end-of-stack stops on Arm EXIDX.
        // PR #1002, commit ed07f2b7, consumes LR to prevent an infinite loop on
        // CANTUNWIND, but can still report the same frame once before stopping.
        if pc & !THUMB_BIT == self.pc & !THUMB_BIT {
            if (self.pc & !THUMB_BIT) == 0 {
                self.activation = false;
            }
            return Ok(false);
        }
        let mut locations = self.locations;
        locations[PC as usize] = lr;
        locations[LR as usize] = RegisterLocation::Null;
        self.finish_step(locations, pc, self.sp, false)
    }

    fn finish_step(
        &mut self,
        mut locations: [RegisterLocation; NUM_REGS],
        pc: u64,
        sp: u64,
        activation: bool,
    ) -> Result<bool, UnwindError> {
        // AAPCS32 §6.3: an ordinary return may carry LR's Thumb tag where a
        // sampled PC did not. A signal restore can explicitly switch ISA state.
        let same_pc = if activation {
            pc == self.pc
        } else {
            (pc ^ self.pc) & !THUMB_BIT == 0
        };
        if ((pc & !THUMB_BIT) != 0 || activation) && same_pc && sp == self.sp {
            return Err(UnwindError::BadFrame);
        }
        if !self.remote {
            locations[PC as usize] = RegisterLocation::Val(pc);
        }
        let pc_location = locations[PC as usize];
        locations[SP as usize] = RegisterLocation::Val(sp);
        *self = Self {
            locations,
            pc_location,
            // A link-register fallback retains the previous frame's VFP save locations.
            vfp: self.vfp,
            pc,
            sp,
            activation,
            remote: self.remote,
            lr_consumed: self.remote
                && !activation
                && (pc_location == locations[LR as usize]
                    || self.reuses_lr(locations[LR as usize])),
        };
        Ok((pc & !THUMB_BIT) != 0 || activation)
    }
}

struct FrameRegisters<'a> {
    cursor: &'a Cursor,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
}

impl RegisterReader for FrameRegisters<'_> {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.cursor.read_reg(reg, self.memory, self.registers)
    }
}

// DEVIATION(misaligned-ip, unw_step man page): Arm ARM (DDI 0406C) §A2.3.1 leaves a branch to
// an address ending in 0b10 unpredictable: bit 0 selects Thumb state, and an Arm instruction is
// word aligned. An interrupted Thumb PC has no such tag, so check only return addresses.
fn check_return_address(pc: u64) -> Result<(), UnwindError> {
    if pc & 3 == 2 {
        Err(UnwindError::InvalidIp)
    } else {
        Ok(())
    }
}

fn register_location(locations: &[RegisterLocation; NUM_REGS], reg: u64) -> RegisterLocation {
    usize::try_from(reg)
        .ok()
        .and_then(|index| locations.get(index).copied())
        .unwrap_or(RegisterLocation::Null)
}

/// Read a 32-bit register value: saved slots are single words (AAPCS32 §6.1.1).
fn read_location(
    location: RegisterLocation,
    memory: &dyn MemoryAccess,
    registers: &dyn RegisterReader,
) -> Result<u64, UnwindError> {
    match location {
        RegisterLocation::Null => Err(UnwindError::BadReg),
        RegisterLocation::Reg(reg) => {
            let reg = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
            Ok(registers.read_dwarf_reg(reg)? & WORD_MASK)
        }
        RegisterLocation::Mem(addr) if addr > WORD_MASK - (u64::from(WORD_SIZE) - 1) => {
            Err(UnwindError::BadFrame)
        }
        RegisterLocation::Mem(addr) => memory.read_u32(addr).map(u64::from),
        RegisterLocation::Val(value) => Ok(value & WORD_MASK),
    }
}
