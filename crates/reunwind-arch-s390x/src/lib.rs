// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::FrameRules;
pub use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

pub mod linux;
#[cfg(all(target_os = "linux", target_arch = "s390x"))]
pub mod local;

// s390x ELF ABI §1.2.1, libunwind-s390x.h (s390x_regnum_t).
pub const RA: u64 = 14;
pub const SP: u64 = 15;
pub const F0: u64 = 16;
pub const PC: u64 = 32;
pub const CFA: u64 = 33;
/// Register save area, s390x ELF ABI §§1.2.2, 1.6.3.
pub const SAVE_AREA: u64 = 160;
/// s390x ELF ABI Table 1.18, PSW address.
const DWARF_PC: u64 = 65;
const REGISTER_COUNT: usize = PC as usize + 1;

/// DWARF numbering interleaves even and odd floating-point registers in two
/// banks. libunwind-s390x.h numbers them in hardware order (ELF ABI Table 1.18).
pub fn public_reg(column: u64) -> Option<u64> {
    match column {
        0..=15 => Some(column),
        16..=31 => Some((column & !7) + ((column & 3) << 1) + ((column & 4) >> 2)),
        DWARF_PC => Some(PC),
        _ => None,
    }
}

/// Inverse of [`public_reg`]: DWARF column for a public register number.
fn dwarf_reg(public: u64) -> Option<u64> {
    match public {
        0..=15 => Some(public),
        16..=31 => Some((public & !7) + ((public & 0b110) >> 1) + ((public & 1) << 2)),
        PC => Some(DWARF_PC),
        _ => None,
    }
}

/// Captured register locations are always expressed in the public C ABI numbering.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: [RegisterLocation; REGISTER_COUNT],
    pc: u64,
    sp: u64,
    cfa: u64,
    position: Position,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Position {
    Capture,
    Return,
    Interrupted,
}

impl Cursor {
    /// Initialize using the captured SP and PSW address in libunwind register numbering.
    ///
    /// `RegisterReader` is keyed by DWARF register numbers (DWARF 5 §6.4.1), so the
    /// public SP/PC captured here are translated to their DWARF columns first
    /// (PSW address column 65, ELF ABI Table 1.18).
    pub fn new(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let sp = registers.read_dwarf_reg(dwarf_reg(SP).ok_or(UnwindError::BadReg)?)?;
        Ok(Self {
            locations: core::array::from_fn(|i| RegisterLocation::Reg(i as i32)),
            pc: registers.read_dwarf_reg(DWARF_PC)?,
            sp,
            cfa: sp,
            // Remote samples name the interrupted instruction. Native
            // captures set their mode in LocalCursor::from_context.
            position: Position::Interrupted,
        })
    }

    /// Instruction pointer of the current frame.
    pub const fn pc(&self) -> u64 {
        self.pc
    }
    /// Stack pointer of the current frame.
    pub const fn sp(&self) -> u64 {
        self.sp
    }
    pub fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }
    /// Whether this cursor sits at an initial or signal-interrupted instruction.
    pub const fn is_interrupted(&self) -> bool {
        matches!(self.position, Position::Interrupted)
    }

    /// A signal capture points at an exact instruction, an ordinary return
    /// address at the instruction after the call (DWARF 5 §6.4.4).
    pub fn set_activation(&mut self, activation: bool) {
        self.position = if activation {
            Position::Interrupted
        } else {
            Position::Capture
        };
    }
    /// Address for metadata lookup, backed up one byte for ordinary captures
    /// and return addresses (DWARF 5 §6.4.4).
    pub const fn lookup_ip(&self) -> u64 {
        self.step_lookup_ip()
    }

    /// The s390x ABI consults the preceding instruction's unwind row for
    /// both an ordinary capture and a return address (DWARF 5 §6.4.4).
    pub const fn step_lookup_ip(&self) -> u64 {
        match self.position {
            Position::Interrupted => self.pc,
            _ => self.pc.saturating_sub(1),
        }
    }
    /// Recoverable location of a register in the original capture or target memory.
    pub fn location(&self, reg: u64) -> RegisterLocation {
        if reg == CFA {
            return RegisterLocation::Val(self.cfa);
        }
        usize::try_from(reg)
            .ok()
            .and_then(|i| self.locations.get(i))
            .copied()
            .unwrap_or(RegisterLocation::Null)
    }
    pub fn save_location(&self, reg: u64) -> RegisterLocation {
        // Intended: unw_get_save_loc(3) reports only callee-saved registers
        // (r6–r13, r15/SP, f8–f15) on Linux s390x, returning UNW_SLT_NONE for
        // volatile registers, r14 (even when spilled) and IP, matching pinned
        // libunwind. See docs/intended-behaviour.md.
        match reg {
            6..=13 | SP | 24..=31 => self.location(reg),
            _ => RegisterLocation::Null,
        }
    }

    /// Read a current-frame register using its recovered location.
    pub fn read_reg(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        match reg {
            PC => Ok(self.pc),
            SP => Ok(self.sp),
            CFA => Ok(self.cfa),
            _ => read(self.location(reg), memory, registers),
        }
    }

    /// Apply an eight-byte-address DWARF row, using the ELF ABI register defaults.
    /// Returns true for a recovered caller and false at the end of the walk.
    pub fn step_dwarf_remote(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 && !self.is_interrupted() {
            return Ok(false);
        }
        let return_reg = public_reg(row.return_addr_reg).ok_or(UnwindError::BadFrame)?;
        if row.addr_size != 8 {
            return Err(UnwindError::BadFrame);
        }
        let current = FrameRegisters {
            cursor: self,
            memory,
            registers,
        };
        let rules = FrameRules::new(row, unwind_data, memory, &current, &[])?;
        let cfa = rules.cfa();
        let mut next = self.locations;
        for column in (0..PC).chain(core::iter::once(DWARF_PC)) {
            let reg = public_reg(column).ok_or(UnwindError::BadFrame)?;
            // ELF ABI §1.6.4 specifies same_value for r15. A spill
            // rule can restore it independently of the computed CFA.
            // DEVIATION(s390x-register-defaults, DWARF 5 §6.4.1): Drop
            // unspecified volatile saves and stop on an unspecified PSW
            // return column (65), even after a PC write.
            // Why: libunwind (commit 80cf9885) retains unspecified values.
            // The s390x ELF ABI §1.6.4 leaves them undefined.

            // Match public numbers after mapping the interleaved FPR columns.
            let default = match reg {
                0..=5 | 16..=23 => RegisterLocation::Null,
                _ => self.location(reg),
            };
            let slot = next.get_mut(reg as usize).ok_or(UnwindError::BadFrame)?;
            *slot = rules.register_with(
                column,
                default,
                |source| match public_reg(source) {
                    // ELF ABI Table 1.18: column 65 is the current PSW address.
                    Some(PC) => RegisterLocation::Val(self.pc),
                    Some(r) => self.location(r),
                    None => RegisterLocation::Null,
                },
                core::convert::identity,
            )?;
        }
        // DEVIATION(s390x-register-defaults, DWARF 5 §6.4.1): s390x ELF ABI
        // §1.6.4 leaves column 65 undefined. End the walk (DWARF 5 §6.4.4)
        // without consuming the writable PSW slot retained for unw_set_reg.
        let ra = if return_reg == PC && row.reg_rule(DWARF_PC) == RegRule::Default {
            RegisterLocation::Null
        } else {
            next[return_reg as usize]
        };
        let pc = if ra == RegisterLocation::Null {
            0
        } else {
            read(ra, memory, registers)?
        };
        // A Null return address ends the walk; an unreadable SP rule then keeps
        // the current SP instead of turning end-of-walk into an error.
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): An
        // explicit stop is still returned, with the cursor unchanged.
        let sp = match read(next[SP as usize], memory, registers) {
            Ok(sp) => sp,
            Err(e) if pc == 0 && e != UnwindError::StopUnwind => self.sp,
            Err(e) => return Err(e),
        };
        // unw_set_reg(IP) updates the capture's PSW slot. An ordinary
        // return consumes r14 independently of that writable IP location.
        self.advance(
            next,
            pc,
            sp,
            cfa,
            row.is_signal_frame && ra != RegisterLocation::Null,
        )
    }

    /// Recover the caller after a null indirect call (`PC == 0`) on an
    /// interrupted activation using the live `%r14` (s390x ELF ABI §1.2.1).
    pub fn step_null_activation(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::LinkRegister.note();
        // DEVIATION(null-call-recovery, unw_step man page): Distinguish an
        // initial or signal-interrupted PC of zero from a zero return address
        // ending the walk. Recover the caller from the live r14.
        // Why: An indirect call to zero faults before the callee runs, leaving
        // the return address in r14; libunwind (commit 80cf9885) already
        // recovers callers on x86-64, AArch64, and frame-pointer i386.
        if self.pc != 0 || !self.is_interrupted() {
            return Ok(false);
        }
        let ra = self.location(RA);
        let pc = match ra {
            RegisterLocation::Null => 0,
            loc => read(loc, memory, registers)?,
        };
        if pc == 0 {
            self.position = Position::Return;
            return Ok(false);
        }
        let mut next = self.locations;
        next[RA as usize] = RegisterLocation::Null;
        self.advance(next, pc, self.sp, self.sp, false)
    }

    /// unw_step(3) returns zero at the end of the chain. ELF ABI §1.2.2.1
    /// makes the stack back-chain optional; an arbitrary stack word cannot
    /// establish that a procedure maintained a chain.
    pub fn step_without_info_remote(
        &mut self,
        _memory: &dyn MemoryAccess,
        _registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.pc = 0;
        self.position = Position::Return;
        Ok(false)
    }

    fn advance(
        &mut self,
        locations: [RegisterLocation; REGISTER_COUNT],
        pc: u64,
        sp: u64,
        cfa: u64,
        activation: bool,
    ) -> Result<bool, UnwindError> {
        // DEVIATION(s390x-frame-alignment, unw_step man page): Reject impossible callers.
        // Why: libunwind (commit 80cf9885) accepts odd PCs and misaligned ordinary frames.
        // z/Architecture Principles of Operation §5 (instruction address)
        // requires halfword alignment. ELF ABI §1.2.2 aligns SP to 8 bytes.
        if !pc.is_multiple_of(2) {
            return Err(UnwindError::InvalidIp);
        }
        if pc != 0 && !activation && (sp == 0 || !sp.is_multiple_of(8)) {
            return Err(UnwindError::BadFrame);
        }
        if (pc != 0 || activation) && (pc, sp) == (self.pc, self.sp) {
            return Err(UnwindError::BadFrame);
        }
        *self = Self {
            locations,
            pc,
            sp,
            cfa,
            position: if activation {
                Position::Interrupted
            } else {
                Position::Return
            },
        };
        Ok(pc != 0 || activation)
    }
}

struct FrameRegisters<'a> {
    cursor: &'a Cursor,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
}
impl RegisterReader for FrameRegisters<'_> {
    fn read_dwarf_reg(&self, column: u64) -> Result<u64, UnwindError> {
        self.cursor.read_reg(
            public_reg(column).ok_or(UnwindError::BadReg)?,
            self.memory,
            self.registers,
        )
    }
}
fn read(
    location: RegisterLocation,
    memory: &dyn MemoryAccess,
    registers: &dyn RegisterReader,
) -> Result<u64, UnwindError> {
    match location {
        RegisterLocation::Null => Err(UnwindError::BadReg),
        RegisterLocation::Mem(addr) => memory.read_u64(addr),
        RegisterLocation::Val(value) => Ok(value),
        // Locations hold public register numbers; `RegisterReader` is DWARF-keyed.
        RegisterLocation::Reg(reg) => {
            let public = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
            let column = dwarf_reg(public).ok_or(UnwindError::BadReg)?;
            registers.read_dwarf_reg(column)
        }
    }
}
