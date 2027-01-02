// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::FrameRules;
pub use reunwind_dwarf::{
    AArch64SignKey, CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader,
};

#[cfg_attr(target_os = "freebsd", path = "context/freebsd.rs")]
#[cfg_attr(not(target_os = "freebsd"), path = "context/linux.rs")]
mod context;
#[cfg(all(test, not(target_os = "freebsd")))]
#[path = "context/freebsd.rs"]
#[allow(dead_code)]
mod freebsd_context;
mod leaf;
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "freebsd"),
    target_endian = "little"
))]
pub mod local;
mod signal;
pub use signal::definitely_not_signal_trampoline;

/// Offset of x0 in the platform's `unw_context_t` and `ucontext_t`.
pub const CONTEXT_GPRS: usize = context::UCONTEXT_GPRS as usize;
/// Offset of the `ucontext_t` in the kernel's signal frame.
pub const SIGNAL_CONTEXT: u64 = context::SIGINFO_SIZE;
/// Bytes of the signal frame that must be readable to resume through it.
#[cfg(target_arch = "aarch64")]
pub const SIGNAL_FRAME_BYTES: usize = context::SIGNAL_FRAME_BYTES;

/// Frame pointer (x29, AAPCS64 §6.1.1 and AADWARF64 §4.1).
pub const FP: u64 = 29;
/// Link register (x30, AAPCS64 §6.1.1 and AADWARF64 §4.1).
pub const LR: u64 = 30;
/// Stack pointer (AADWARF64 §4.1).
pub const SP: u64 = 31;
/// Program counter (AADWARF64 §4.1, note 9).
pub const PC: u64 = 32;
/// Saved processor state (libunwind-aarch64.h, UNW_AARCH64_PSTATE).
pub const PSTATE: u64 = 33;
// AADWARF64 §4.1 Note 8, initialized to DW_AARCH64_RA_NOT_SIGNED.
const RA_SIGN_STATE: u64 = 34;
/// SVE vector granule (AADWARF64 §4.1).
pub const VG: u64 = 46;

// AADWARF64 §4.1 and AAPCS64 §6.1.2: V-register DWARF columns are 64 through 95.
const FIRST_FP: u64 = 64;
const FP_COUNT: usize = 32;
// DEVIATION(aarch64-elr-mode, AADWARF64 §4.1): Reject ELR_mode as
// a DWARF source. It has no slot in the kernel's register sets.
// Why: libunwind (commit 80cf9885) resolves column 33 as the
// public PSTATE register and can install condition flags as a caller PC.
const ELR_MODE: u64 = 33;
const FIRST_Z: u64 = 96;

// AADWARF64 §4.1 Note 7: Vn occupies the least significant 128 bits of Zn.
fn vector_column(reg: u64) -> u64 {
    match reg.checked_sub(FIRST_Z) {
        Some(i) if i < FP_COUNT as u64 => FIRST_FP + i,
        _ => reg,
    }
}

fn fp_index(reg: u64) -> Option<usize> {
    let index = reg.checked_sub(FIRST_FP)?;
    (index < FP_COUNT as u64).then_some(index as usize)
}

const NUM_REGS: usize = PSTATE as usize + 1;

/// An AArch64 frame cursor. Locations are relative to the original register capture and memory.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: [RegisterLocation; NUM_REGS],
    fp: [RegisterLocation; FP_COUNT],
    // AADWARF64 §4.1: track a full 128-bit V slot separately from
    // a low 64-bit D spill, including across DW_CFA_register redirects.
    wide_fp: u32,
    // VG is outside the contiguous Linux sigcontext register block.
    vg: RegisterLocation,
    pc: u64,
    sp: u64,
    libunwind_remote: bool,
    // Activation frames (initial capture and interrupted code) use the exact PC for CFI lookup.
    activation: bool,
}

impl Cursor {
    /// Initialize from a sample using separate DWARF PC and LR registers.
    pub fn new(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let pc = registers.read_dwarf_reg(PC)?;
        let sp = registers.read_dwarf_reg(SP)?;
        let mut locations = core::array::from_fn(|index| RegisterLocation::Reg(index as i32));
        locations[PC as usize] = RegisterLocation::Val(pc);
        locations[SP as usize] = RegisterLocation::Val(sp);
        Ok(Self {
            locations,
            fp: core::array::from_fn(|i| RegisterLocation::Reg(FIRST_FP as i32 + i as i32)),
            wide_fp: u32::MAX,
            vg: RegisterLocation::Reg(VG as i32),
            pc,
            sp,
            libunwind_remote: false,
            activation: true,
        })
    }

    /// Initialize a libunwind-compatible remote cursor.
    ///
    /// A volatile integer register keeps its location when the CFI supplies no rule for it.
    /// Explicit CFI rules, including `DW_CFA_undefined`, still take precedence.
    /// The recovered link register's location remains available to `unw_get_save_loc`.
    pub fn new_remote(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        Self::new_libunwind(registers)
    }

    fn new_libunwind(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let mut cursor = Self::new(registers)?;
        cursor.libunwind_remote = true;
        Ok(cursor)
    }

    /// Instruction pointer of the current frame.
    pub const fn pc(&self) -> u64 {
        self.pc
    }

    /// Whether this frame represents an initial or interrupted execution context.
    pub const fn is_activation(&self) -> bool {
        self.activation
    }

    /// Resolve CFI at the stopped PC or inside the preceding call instruction.
    pub const fn lookup_ip(&self) -> u64 {
        if self.activation {
            self.pc
        } else {
            self.pc.saturating_sub(1)
        }
    }

    /// Recoverable location of a register in the original capture or target memory.
    pub fn location(&self, reg: u64) -> RegisterLocation {
        if reg == VG {
            return self.vg;
        }
        register_location(&self.locations, reg)
    }

    /// Current vector save and its byte width (AAPCS64 §6.1.2).
    pub fn fpreg_location(&self, reg: u64) -> Result<(RegisterLocation, usize), UnwindError> {
        let i = fp_index(reg).ok_or(UnwindError::BadReg)?;
        Ok((
            self.fp[i],
            if self.wide_fp & (1 << i) != 0 { 16 } else { 8 },
        ))
    }

    // DEVIATION(aarch64-simd-sources, AADWARF64 §4.1): Resolve integer
    // CFI sources through the current SIMD bank, including earlier spills.
    // Why: libunwind's generic library (commit 80cf9885) returns EBADREG
    // when an interrupted function saves LR in D0. Note 5 specifies the
    // least significant 64 bits for a save without other size information.
    fn dwarf_location(&self, reg: u64) -> Result<RegisterLocation, UnwindError> {
        if reg == RA_SIGN_STATE {
            return Ok(RegisterLocation::Val(0));
        }
        if reg == ELR_MODE {
            return Err(UnwindError::BadReg);
        }
        Ok(match fp_index(vector_column(reg)) {
            Some(i) => self.fp[i],
            None => self.location(reg),
        })
    }

    /// Read a current-frame register using its recovered location.
    pub fn read_reg(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        read_location(self.location(reg), memory, registers)
    }

    /// Override a register value in the cursor without modifying the original capture.
    pub fn set_reg(&mut self, reg: u64, value: u64) -> Result<(), UnwindError> {
        if reg > PC {
            return Err(UnwindError::BadReg);
        }
        match reg {
            PC => self.pc = value,
            SP => self.sp = value,
            _ => {}
        }
        self.locations[reg as usize] = RegisterLocation::Val(value);
        Ok(())
    }

    /// Apply a DWARF row for the current frame. The optional target instruction mask
    /// (Linux arm64 NT_ARM_PAC_MASK) removes PAC bits only from a signed return address.
    /// Returns false at the end of the stack and keeps the current frame on read errors.
    pub fn step_dwarf(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        instruction_pac_mask: Option<u64>,
    ) -> Result<bool, UnwindError> {
        self.step_dwarf_with(row, unwind_data, memory, registers, |pc| {
            Ok(pc & !instruction_pac_mask.ok_or(UnwindError::NoInfo)?)
        })
    }

    /// Like [Self::step_dwarf], calling `strip_pac` only for a signed, nonzero return.
    pub fn step_dwarf_with(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        strip_pac: impl FnOnce(u64) -> Result<u64, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 && !self.activation {
            return Ok(false);
        }
        if row.return_addr_reg > PC {
            return Err(UnwindError::BadFrame);
        }

        let current = FrameRegisters {
            cursor: self,
            memory,
            registers,
        };
        let rules = FrameRules::new(row, unwind_data, memory, &current, &self.locations)?;
        let recover = |reg, default| {
            rules.register_with(reg, Ok(default), |source| self.dwarf_location(source), Ok)?
        };
        // DEVIATION(aarch64-saved-vg, AADWARF64 §4.1): Apply VG save rules
        // and retain the location across rows with no rule. Pinned local
        // and remote cursors report no VG save location. Losing the saved
        // value can truncate a streaming caller's walk. A local cursor also
        // starts with the live VG in the generic library, where the pin has none.
        // Why: AADWARF64 “Changes in vector length” requires an FDE to describe
        // the old VG. The upstream frame-record fix (issue #1061, commit
        // 9ad21817) preserves VG in the fallback but does not cover this save.
        // Commit 3dfb1000 reads the live VG only in the local library.
        let vg = recover(VG, self.vg)?;
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        // libunwind-aarch64.h: retain the public PSTATE location across
        // ordinary rows. AADWARF64 §4.1 assigns column 33 to ELR_mode.
        if self.libunwind_remote {
            locations[PSTATE as usize] = self.locations[PSTATE as usize];
        }
        // AAPCS64 §6.1.1 and AADWARF64 §4.2–4.3: default to the caller's
        // SP (the CFA), preserve the callee-saved GPRs, and use the incoming
        // link register for a leaf when unwinding from a captured activation.
        if self.libunwind_remote {
            locations[..=18].copy_from_slice(&self.locations[..=18]);
        }
        locations[19..=FP as usize].copy_from_slice(&self.locations[19..=FP as usize]);
        if self.libunwind_remote || (self.activation && row.return_addr_reg == LR) {
            locations[LR as usize] = self.locations[LR as usize];
        }
        locations[SP as usize] = RegisterLocation::Val(rules.cfa());

        let mut fp = self.fp;
        let mut wide_fp = self.wide_fp;
        if !self.libunwind_remote {
            // AAPCS64 §6.1.2: a subroutine preserves only the low 64 bits of V8–V15. A
            // signal frame row describes every register of the interrupted code that it saves.
            for (i, location) in fp.iter_mut().enumerate() {
                if row.is_signal_frame || !(8..=15).contains(&i) {
                    *location = RegisterLocation::Null;
                }
            }
            wide_fp = 0;
        }
        let mut ra_sign_rule = RegRule::Default;
        // Apply explicit rules in one pass over the sparse sorted row so ordinary
        // frames never probe all 34 GPRs; Z-register aliases still check their V rule.
        for (reg, rule) in row.reg_rules() {
            if reg <= PC {
                let slot = &mut locations[reg as usize];
                *slot = rules.apply_rule_with(
                    reg,
                    rule,
                    Ok(*slot),
                    |source| self.dwarf_location(source),
                    Ok,
                )??;
            } else if reg == RA_SIGN_STATE {
                ra_sign_rule = rule;
            } else if let Some(i) = {
                let v = vector_column(reg);
                fp_index(v).map(|i| (v, i))
            } {
                let (v, i) = i;
                // DEVIATION(aarch64-fpreg-width, AADWARF64 §4.1): Keep DWARF
                // memory saves at D-register width on both local and remote walks.
                // Why: libunwind (commit 80cf9885) transfers more than the
                // saved 64 bits and can overwrite the neighboring save.
                // DEVIATION(aarch64-z-alias, AADWARF64 §4.1): Use the low 128
                // bits of a Z spill if no separate V rule describes this lane.
                // Why: libunwind (commit 80cf9885) ignores Z8–Z15 saves, so
                // unw_get_fpreg and resume can use the callee's register.
                if v != reg && row.reg_rule(v) != RegRule::Default {
                    continue;
                }
                let default = Ok((fp[i], if wide_fp & (1 << i) != 0 { 16 } else { 8 }));
                let (location, width) = rules.apply_rule_with(
                    reg,
                    rule,
                    default,
                    |source| match self.fpreg_location(vector_column(source)) {
                        Ok(slot) => Ok(slot),
                        Err(_) => self.dwarf_location(source).map(|loc| (loc, 8)),
                    },
                    |loc| {
                        Ok((
                            loc,
                            if reg != v && matches!(loc, RegisterLocation::Mem(_)) {
                                16
                            } else {
                                8
                            },
                        ))
                    },
                )??;
                fp[i] = location;
                wide_fp = (wide_fp & !(1 << i)) | (u32::from(width == 16) << i);
            }
        }

        let ra = locations[row.return_addr_reg as usize];
        if ra == RegisterLocation::Null {
            let stepped = self.finish_step(locations, vg, 0, self.sp, false)?;
            self.fp = fp;
            self.wide_fp = wide_fp;
            return Ok(stepped);
        }
        let mut pc = read_location(ra, memory, registers)?;
        if pc != 0 {
            // DEVIATION(aarch64-pac-ret-pc, AADWARF64 §4.4): Accept ordinary
            // rules for the signing state and the SP+PC instructions used by
            // `-mbranch-protection=pac-ret+pc`, which the pin rejects.
            // Why: libunwind's SP toggle (commit f67ef286) alone cannot describe
            // a saved signing state. Leaving PAC bits in PC breaks the next lookup.
            let signed = if ra_sign_rule == RegRule::Default {
                row.ra_sign_state.is_signed()
            } else {
                let state = rules.apply_rule_with(
                    RA_SIGN_STATE,
                    ra_sign_rule,
                    Ok(RegisterLocation::Val(0)),
                    |source| self.dwarf_location(source),
                    Ok,
                )??;
                // DWARF 5 §6.4.2.3. An explicit undefined rule removes
                // the initial signing state. Never guess whether to strip PAC.
                if state == RegisterLocation::Null {
                    return Err(UnwindError::BadFrame);
                }
                // AADWARF64 §4.1 Note 8 defines only the low four bits.
                match read_location(state, memory, registers)? & 0xf {
                    0 => false,
                    1 | 2 => true,
                    _ => return Err(UnwindError::BadVersion),
                }
            };
            if signed {
                pc = strip_pac(pc)?;
            }
        }
        let sp = read_location(locations[SP as usize], memory, registers)?;

        // During an ordinary return, the value recovered from LR is the caller's
        // PC. A signal row can recover the interrupted LR and PC independently.
        // libunwind's remote get_save_loc still exposes the original saved LR slot.
        if !self.libunwind_remote && !row.is_signal_frame && row.return_addr_reg == LR {
            locations[LR as usize] = RegisterLocation::Null;
        }
        let stepped = self.finish_step(locations, vg, pc, sp, row.is_signal_frame)?;
        self.fp = fp;
        self.wide_fp = wide_fp;
        Ok(stepped)
    }

    /// Recover a frame when no unwind info covers its PC.
    ///
    /// Use the captured link register on an activation frame. For an older frame, follow
    /// the frame record and approximate the caller's SP with its frame pointer.
    pub fn step_frame_pointer(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_frame_pointer_with(memory, registers, core::convert::identity, None)
    }

    /// As in [Self::step_frame_pointer], with a remote procedure start
    /// for recovering the caller SP from a leaf's instructions.
    pub fn step_frame_pointer_from(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        start: u64,
    ) -> Result<bool, UnwindError> {
        self.step_frame_pointer_masked(memory, registers, Some(start), 0)
    }

    /// Recover a remote leaf or frame record using the target's instruction
    /// PAC mask (Linux arm64 NT_ARM_PAC_MASK). Use zero if unavailable.
    pub fn step_frame_pointer_masked(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        start: Option<u64>,
        instruction_mask: u64,
    ) -> Result<bool, UnwindError> {
        let caller_sp = if self.activation {
            match start {
                Some(start) => leaf::remote_sp(memory, start, self.pc, self.sp)?,
                None => None,
            }
        } else {
            None
        };
        // DEVIATION(aarch64-fallback-pac, AAPCS64 §6.4.6): Strip the
        // reported instruction PAC bits from both LR and frame records.
        // Why: libunwind's symbol-free fallback (commit 80cf9885) keeps
        // signed addresses, preventing lookup of the caller's FDE.
        self.step_frame_pointer_with(memory, registers, |pc| pc & !instruction_mask, caller_sp)
    }

    fn step_frame_pointer_with(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        strip_pac: impl FnOnce(u64) -> u64,
        caller_sp: Option<u64>,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::FramePointer.note();
        if self.pc == 0 && !self.activation {
            return Ok(false);
        }
        let mut locations = self.locations;
        // DEVIATION(aarch64-frameless-leaf, AAPCS64 §6.4.6): Use the live LR
        // once on an activation without CFI, including when X29 is zero.
        // The pinned fallback stops at a zero X29. If the interrupted
        // function has overwritten LR, this can report a spurious caller.
        // If the symbol or code is unavailable or the bounded scan cannot
        // determine SP, we retain the sampled SP. For an allocating leaf
        // this can make subsequent SP-relative caller rules inaccurate.
        // Why: A leaf can omit its frame record and keep LR intact. The frame
        // chain used by the fallback (issue #1061, commit 26020f94) is needed
        // only for older frames.
        if self.activation {
            let pc = strip_pac(self.read_reg(LR, memory, registers)?);
            return self.finish_step(locations, self.vg, pc, caller_sp.unwrap_or(self.sp), false);
        }
        let fp = self.read_reg(FP, memory, registers)?;
        if fp == 0 {
            return self.finish_step(locations, self.vg, 0, self.sp, false);
        }

        // AAPCS64 §6.4.6: the frame record contains two 64-bit words, the link to the
        // older record followed by its return address. A zero link ends the chain after this
        // record's return address has been recovered.
        const WORD: u64 = size_of::<u64>() as u64;
        let lr_slot = fp.checked_add(WORD).ok_or(UnwindError::BadFrame)?;
        let last = lr_slot.checked_add(WORD - 1).ok_or(UnwindError::BadFrame)?;
        if fp < self.sp {
            return Err(UnwindError::BadFrame);
        }
        let caller_fp = memory.read_u64(fp)?;
        // DEVIATION(aarch64-frame-record-validity, AAPCS64 §6.4.6): A predecessor must
        // advance to a disjoint record on the full-descending stack. Its address supplies
        // a caller SP, which must be quad-word aligned (AAPCS64 §6.4.5). libunwind accepts
        // backward, stationary, and misaligned links; we reject the invalid frame.
        // Why: libunwind's symbol-free fallback approximates SP using the link alone
        // (issue #1061, commit 26020f94), which can otherwise let a corrupt record repeat.
        if caller_fp != 0 && (caller_fp <= last || !caller_fp.is_multiple_of(2 * WORD)) {
            return Err(UnwindError::BadFrame);
        }
        let pc = strip_pac(memory.read_u64(lr_slot)?);
        locations[FP as usize] = RegisterLocation::Mem(fp);
        locations[LR as usize] = RegisterLocation::Mem(lr_slot);
        self.finish_step(locations, self.vg, pc, caller_fp, false)
    }

    fn finish_step(
        &mut self,
        mut locations: [RegisterLocation; NUM_REGS],
        vg: RegisterLocation,
        pc: u64,
        sp: u64,
        activation: bool,
    ) -> Result<bool, UnwindError> {
        // DEVIATION(aarch64-return-pc, AAPCS64 §6.5): Require a word-aligned
        // ordinary return PC after PAC removal. Preserve exact fault PCs.
        // Why: libunwind (commit 80cf9885) accepts misaligned return addresses
        // even though A64 instructions are 4-byte aligned (Arm ARM, A64 ISA).
        if !activation && !pc.is_multiple_of(4) {
            return Err(UnwindError::InvalidIp);
        }
        if (pc != 0 || activation) && pc == self.pc && sp == self.sp {
            return Err(UnwindError::BadFrame);
        }
        locations[PC as usize] = RegisterLocation::Val(pc);
        locations[SP as usize] = RegisterLocation::Val(sp);
        self.locations = locations;
        self.vg = vg;
        self.pc = pc;
        self.sp = sp;
        self.activation = activation;
        Ok(pc != 0 || activation)
    }
}

struct FrameRegisters<'a> {
    cursor: &'a Cursor,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
}

impl RegisterReader for FrameRegisters<'_> {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        read_location(
            self.cursor.dwarf_location(reg)?,
            self.memory,
            self.registers,
        )
    }

    fn aarch64_sign(&self, key: AArch64SignKey, addr: u64, salt: u64) -> Result<u64, UnwindError> {
        self.registers.aarch64_sign(key, addr, salt)
    }
}

fn register_location(locations: &[RegisterLocation; NUM_REGS], reg: u64) -> RegisterLocation {
    usize::try_from(reg)
        .ok()
        .and_then(|index| locations.get(index).copied())
        .unwrap_or(RegisterLocation::Null)
}

fn read_location(
    location: RegisterLocation,
    memory: &dyn MemoryAccess,
    registers: &dyn RegisterReader,
) -> Result<u64, UnwindError> {
    match location {
        RegisterLocation::Null => Err(UnwindError::BadReg),
        RegisterLocation::Reg(reg) => {
            let column = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
            registers.read_dwarf_reg(column)
        }
        RegisterLocation::Mem(addr) => memory.read_u64(addr),
        RegisterLocation::Val(value) => Ok(value),
    }
}
