// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwRegnum, UnwindError};
use reunwind_dwarf::FrameRules;
pub use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

pub mod linux;

/// `%eax` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const EAX: u64 = 0;
/// `%ecx` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const ECX: u64 = 1;
/// `%edx` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const EDX: u64 = 2;
/// `%ebx` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const EBX: u64 = 3;
/// `%esp` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const ESP: u64 = 4;
/// `%ebp` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const EBP: u64 = 5;
/// `%esi` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const ESI: u64 = 6;
/// `%edi` (i386 psABI v1.2 §2.4.2, Table 2.14).
pub const EDI: u64 = 7;
/// Return address column, which the cursor also uses for `%eip` (i386 psABI v1.2 §2.4.2,
/// Table 2.14, note 10: the return address is at 0(%esp) on entry, not in a register).
pub const EIP: u64 = 8;

/// Number of DWARF register columns the cursor tracks (`EAX..=EIP`).
pub const NUM_REGS: usize = EIP as usize + 1;

/// Address width of i386 code and unwind tables (i386 psABI v1.2 §2.1.1, Table 2.1: pointers
/// are 4 bytes).
const ADDR_SIZE: u8 = 4;
const ADDR_MASK: u64 = u32::MAX as u64;

/// libunwind's `UNW_X86_EAX` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_EAX: UnwRegnum = 0;
/// libunwind's `UNW_X86_EDX` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_EDX: UnwRegnum = 1;
/// libunwind's `UNW_X86_ECX` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_ECX: UnwRegnum = 2;
/// libunwind's `UNW_X86_EBX` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_EBX: UnwRegnum = 3;
/// libunwind's `UNW_X86_ESI` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_ESI: UnwRegnum = 4;
/// libunwind's `UNW_X86_EDI` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_EDI: UnwRegnum = 5;
/// libunwind's `UNW_X86_EBP` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_EBP: UnwRegnum = 6;
/// libunwind's `UNW_X86_ESP`, also `UNW_TDEP_SP` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_ESP: UnwRegnum = 7;
/// libunwind's `UNW_X86_EIP`, also `UNW_TDEP_IP` (`x86_regnum_t`, libunwind-x86.h).
pub const UNW_X86_EIP: UnwRegnum = 8;

/// libunwind's register number for each DWARF register column of the cursor. libunwind keeps
/// the exception argument registers `%eax` and `%edx` consecutive, so its order differs from
/// the psABI's (libunwind-x86.h, the comment on `x86_regnum_t`).
pub const DWARF_TO_UNW: [UnwRegnum; NUM_REGS] = [
    UNW_X86_EAX,
    UNW_X86_ECX,
    UNW_X86_EDX,
    UNW_X86_EBX,
    UNW_X86_ESP,
    UNW_X86_EBP,
    UNW_X86_ESI,
    UNW_X86_EDI,
    UNW_X86_EIP,
];

/// libunwind's register number for a DWARF register the cursor tracks.
pub const fn dwarf_to_unw(dwarf_reg: u64) -> Option<UnwRegnum> {
    if dwarf_reg < NUM_REGS as u64 {
        Some(DWARF_TO_UNW[dwarf_reg as usize])
    } else {
        None
    }
}

/// The DWARF register for one of libunwind's integer register numbers (`UNW_X86_EAX` to
/// `UNW_X86_EIP`).
pub const fn unw_to_dwarf(unw_reg: UnwRegnum) -> Option<u64> {
    let mut dwarf = 0;
    while dwarf < NUM_REGS {
        if DWARF_TO_UNW[dwarf] == unw_reg {
            return Some(dwarf as u64);
        }
        dwarf += 1;
    }
    None
}

// Intel386 psABI §2.4.2 Table 2.14: XMM0..7, MXCSR.
const SIMD_COLUMNS: [u64; 9] = [21, 22, 23, 24, 25, 26, 27, 28, 39];

fn captured_simd() -> [PackedLocation; 9] {
    SIMD_COLUMNS.map(|column| PackedLocation::Reg(column as u8))
}

// Intel386 psABI v1.2 §2.4.2 Table 2.14 lists EFLAGS, ST0 to ST7 and ES to GS.
// The table skips 37 and 38. Follow GDB's i386_svr4_reg_to_regnum
// (gdb/i386-tdep.c) for the x87 control and status words, respectively.
const OTHER_COLUMNS: [u64; 17] = [
    9, 11, 12, 13, 14, 15, 16, 17, 18, 37, 38, 40, 41, 42, 43, 44, 45,
];

/// [`RegisterLocation`] in eight bytes. The C cursor has little room to spare.
#[derive(Clone, Copy, Debug)]
enum PackedLocation {
    Null,
    Reg(u8),
    Mem(u32),
    Val(u32),
}

impl PackedLocation {
    /// Columns are below 64, and CFI at a 32-bit address size yields 32-bit addresses and
    /// values. The last address stands for one out of range, since no register fits there.
    fn new(location: RegisterLocation) -> Self {
        match location {
            RegisterLocation::Null => Self::Null,
            RegisterLocation::Reg(column) => u8::try_from(column).map_or(Self::Null, Self::Reg),
            RegisterLocation::Mem(address) => Self::Mem(address.try_into().unwrap_or(u32::MAX)),
            RegisterLocation::Val(value) => u32::try_from(value).map_or(Self::Null, Self::Val),
        }
    }

    fn get(self) -> RegisterLocation {
        match self {
            Self::Null => RegisterLocation::Null,
            Self::Reg(column) => RegisterLocation::Reg(column.into()),
            Self::Mem(address) => RegisterLocation::Mem(address.into()),
            Self::Val(value) => RegisterLocation::Val(value.into()),
        }
    }
}

fn captured_others() -> [PackedLocation; OTHER_COLUMNS.len()] {
    OTHER_COLUMNS.map(|column| PackedLocation::Reg(column as u8))
}

/// An i386 frame cursor. Locations are relative to the original register capture and memory.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: [RegisterLocation; NUM_REGS],
    simd: [PackedLocation; 9],
    others: [PackedLocation; OTHER_COLUMNS.len()],
    pc: u64,
    pc_location: RegisterLocation,
    sp: u64,
    sp_location: RegisterLocation,
    // Activation frames (initial capture and interrupted code) use the exact PC for CFI lookup.
    activation: bool,
    // Set once a walk ends at EIP == 0 or an unusable EBP chain; false on fresh
    // captures so an initial EIP == 0 can still recover callers through EBP.
    exhausted: bool,
}

impl Cursor {
    /// Initialize from a sample of DWARF registers, of which `%eip` and `%esp` must be present.
    pub fn new(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        Self::from_capture(registers, true)
    }

    /// Use the exact PC for a remote sample or signal context, and the
    /// preceding call site for an ordinary local capture (unw_init_local(3),
    /// DWARF 5 §6.4.4).
    pub fn from_capture(
        registers: &dyn RegisterReader,
        exact_pc: bool,
    ) -> Result<Self, UnwindError> {
        let pc = registers.read_dwarf_reg(EIP)? & ADDR_MASK;
        let sp = registers.read_dwarf_reg(ESP)? & ADDR_MASK;
        let mut locations = core::array::from_fn(|index| RegisterLocation::Reg(index as i32));
        locations[EIP as usize] = RegisterLocation::Val(pc);
        locations[ESP as usize] = RegisterLocation::Val(sp);
        Ok(Self {
            simd: captured_simd(),
            others: captured_others(),
            locations,
            pc,
            pc_location: RegisterLocation::Reg(EIP as UnwRegnum),
            sp,
            sp_location: RegisterLocation::Reg(ESP as UnwRegnum),
            activation: exact_pc,
            exhausted: false,
        })
    }

    /// DWARF 5 §6.4.1 location of an XMM or MXCSR save. A register
    /// location refers to the current capture (including signal saves).
    pub fn simd_location(&self, column: u64) -> RegisterLocation {
        match column {
            21..=28 => self.simd[(column - 21) as usize].get(),
            39 => self.simd[8].get(),
            _ => RegisterLocation::Null,
        }
    }

    /// Location of EFLAGS, an x87 register, FCW, FSW or a segment selector by DWARF column. Without a
    /// rule it is the register in the current capture (including signal saves), as for
    /// [`Self::simd_location`]. A register location can also name an integer column.
    pub fn other_location(&self, column: u64) -> RegisterLocation {
        OTHER_COLUMNS
            .iter()
            .position(|&c| c == column)
            .and_then(|i| self.others.get(i))
            .map_or(RegisterLocation::Null, |saved| saved.get())
    }

    /// Location of a column that holds one word.
    fn word_location(&self, column: u64) -> RegisterLocation {
        match column {
            EIP => self.pc_location,
            ESP => self.sp_location,
            0..EIP => self.location(column),
            39 => self.simd_location(column),
            9 | 37 | 38 | 40..=45 => self.other_location(column),
            _ => RegisterLocation::Null,
        }
    }

    /// Instruction pointer of the current frame.
    pub const fn pc(&self) -> u64 {
        self.pc
    }

    /// Stack pointer of the current frame.
    pub const fn sp(&self) -> u64 {
        self.sp
    }

    /// Location holding the current frame’s recovered instruction pointer.
    pub const fn pc_location(&self) -> RegisterLocation {
        self.pc_location
    }

    /// Location reported for the current frame’s stack pointer.
    pub const fn sp_location(&self) -> RegisterLocation {
        // unw_get_save_loc exposes the caller's stack address for a
        // computed CFA. DWARF must still use its value, never dereference it.
        match self.sp_location {
            RegisterLocation::Val(sp) => RegisterLocation::Mem(sp),
            saved => saved,
        }
    }

    /// Set the cursor's IP while retaining its current lookup convention.
    pub fn set_pc(&mut self, pc: u32) {
        self.pc = u64::from(pc);
        self.locations[EIP as usize] = RegisterLocation::Val(self.pc);
        // The written value is now where the current IP lives, matching
        // `locations[EIP]` so save-location reporting stays consistent.
        self.pc_location = RegisterLocation::Val(self.pc);
        self.exhausted = !self.activation && pc == 0;
    }

    /// Update the cursor's cached IP while preserving [`Cursor::pc_location`]
    /// for later writes and save-location queries.
    ///
    /// Callers must invoke this only after successfully writing `pc` through to
    /// the backing register or memory slot described by `pc_location`; otherwise
    /// use [`Cursor::set_pc`].
    pub fn set_pc_preserving_location(&mut self, pc: u32) {
        self.pc = u64::from(pc);
        self.locations[EIP as usize] = RegisterLocation::Val(self.pc);
        self.exhausted = !self.activation && pc == 0;
    }

    /// Whether this cursor has already terminated at a zero return address or broken chain.
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Whether this frame represents a stopped instruction or signal context.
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
        register_location(&self.locations, reg)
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

    /// Apply a DWARF row for the current frame. Returns false at the end of the stack and
    /// keeps the current frame on errors.
    pub fn step_dwarf(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_with_defaults(row, unwind_data, memory, registers, false)
    }

    /// Apply a DWARF row with libunwind's remote default register locations.
    pub fn step_dwarf_remote(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_with_defaults(row, unwind_data, memory, registers, true)
    }

    fn step_with_defaults(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        remote: bool,
    ) -> Result<bool, UnwindError> {
        if self.exhausted {
            return Ok(false);
        }
        if row.return_addr_reg > EIP || row.addr_size != ADDR_SIZE {
            return Err(UnwindError::BadFrame);
        }

        let current = FrameRegisters {
            cursor: self,
            memory,
            registers,
        };
        let rules = FrameRules::new(row, unwind_data, memory, &current, &self.locations)?;
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (index, location) in locations.iter_mut().enumerate() {
            let reg = index as u64;
            // i386 psABI v1.2 §2.2.1 Table 2.3: %ebx, %ebp, %esi and %edi are preserved across
            // calls, the caller's %esp is the CFA (DWARF 5 §6.4.1), and %eax, %ecx, %edx and
            // the return address have no value the caller can rely on.
            let default = match reg {
                ESP => RegisterLocation::Val(rules.cfa()),
                EBX | EBP | ESI | EDI => self.locations[index],
                _ if remote && reg != EIP => self.locations[index],
                _ => RegisterLocation::Null,
            };
            // DWARF 5 §6.4.2.3: register and same_value inherit the
            // previous location. The materialized ESP/EIP values are for
            // reads (including expressions), not the register save slots.
            *location = rules.register_with(
                reg,
                default,
                |source| match source {
                    0..=EIP => self.word_location(source),
                    _ => RegisterLocation::Null,
                },
                core::convert::identity,
            )?;
        }

        let ra = locations[row.return_addr_reg as usize];
        if ra == RegisterLocation::Null {
            locations[EIP as usize] = RegisterLocation::Null;
            locations[ESP as usize] = self.sp_location;
            return self.finish_step(locations, 0, self.sp, false);
        }
        let pc = read_location(ra, memory, registers)?;
        let sp = read_location(locations[ESP as usize], memory, registers)?;
        locations[EIP as usize] = ra;
        // DEVIATION(x86-simd-cfi, SysV Intel386 psABI v1.2 §2.2.1): Use
        // explicit XMM and MXCSR rules. Only the MXCSR control bits
        // are preserved by default. Status bits are unspecified.
        // Why: libunwind (commit 80cf9885) does not track these DWARF save locations.
        let mut simd = [PackedLocation::Null; 9];
        for (i, column) in SIMD_COLUMNS.into_iter().enumerate() {
            let default = if column == 39 {
                self.simd[i].get()
            } else {
                RegisterLocation::Null
            };
            let location = match rules.register_with(
                column,
                default,
                |source| match (column, source) {
                    (39, _) => self.word_location(source),
                    (_, 21..=28) => self.simd_location(source),
                    _ => RegisterLocation::Null,
                },
                core::convert::identity,
            ) {
                Ok(location) => location,
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => RegisterLocation::Null,
            };
            simd[i] = PackedLocation::new(location);
        }
        // DWARF 5 §6.4.1: rules for the remaining registers. Compilers emit none for the
        // selectors, so without one the location stays.
        let mut others = self.others;
        for (saved, column) in others.iter_mut().zip(OTHER_COLUMNS) {
            let location = match rules.register_with(
                column,
                saved.get(),
                |source| match (column, source) {
                    (11..=18, 11..=18) => self.other_location(source),
                    (11..=18, _) => RegisterLocation::Null,
                    _ => self.word_location(source),
                },
                core::convert::identity,
            ) {
                Ok(location) => location,
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => RegisterLocation::Null,
            };
            *saved = PackedLocation::new(location);
        }
        let stepped = self.finish_step(locations, pc, sp, row.is_signal_frame)?;
        self.simd = simd;
        self.others = others;
        Ok(stepped)
    }

    /// Step a frame without unwind info by following the `%ebp` frame chain: `%ebp` points at
    /// the caller's saved `%ebp`, with the return address above it and the caller's stack
    /// beyond that (i386 psABI v1.2 §2.2.2, Table 2.2). Callee-saved `%ebx`, `%esi` and
    /// `%edi` keep their incoming locations (`x86-ebp-resume`); scratch registers become
    /// unknown.
    ///
    /// Returns false, keeping the current frame, where `%ebp` cannot address a frame record:
    /// it is unknown, zero (which marks the deepest frame, i386 psABI v1.2 §2.3.1), below the
    /// stack pointer, or unreadable. A zero return address ends the stack as in
    /// [`Cursor::step_dwarf`].
    pub fn step_frame_pointer(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::FramePointer.note();
        if self.exhausted {
            return Ok(false);
        }
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
        // -UNW_ESTOPUNWIND from reading EBP, saved EBP, or the saved return address
        // during the i386 frame-pointer walk instead of ending the walk with 0.
        let ebp = match self.read_reg(EBP, memory, registers) {
            Ok(ebp) => ebp,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => {
                self.exhausted = true;
                return Ok(false);
            }
        };
        // DEVIATION(x86-frame-pointer-below-sp, SysV Intel386 psABI v1.2 §2.2.2): The stack
        // grows down and `%esp` points to the end of the latest allocated frame, so a frame
        // record (Table 2.2) lies at or above it, and a `%ebp` below `%esp` holds some other
        // value. reunwind ends the frame-pointer walk there; libunwind's x86 walk reads a
        // frame record at any `%ebp`. Interop impact: where `%ebp` holds a scratch value or a
        // sanitizer's fake-stack address, the chain ends here instead of continuing with
        // whatever lies at that address; as the stack pointer grows with every step, the walk
        // also cannot loop.
        // Why: libunwind's x86-64 walk rejects a `%rbp` below the CFA since commit 73b46bb0,
        // after ASAN's fake stack made it dereference poisoned memory, and commit 6b59ebd9 made
        // a failed x86 frame-chain read end the stack, but the x86 walk never compared `%ebp`
        // with the stack pointer.
        if ebp == 0 || ebp < self.sp {
            self.exhausted = true;
            return Ok(false);
        }
        // The record holds the saved %ebp at 0(%ebp) and the return address at 4(%ebp).
        let (Some(ra_addr), Some(caller_sp)) = (add32(ebp, 4), add32(ebp, 8)) else {
            self.exhausted = true;
            return Ok(false);
        };
        let ra = match (memory.read_u32(ebp), memory.read_u32(ra_addr)) {
            (Ok(_), Ok(ra)) => ra,
            (Err(UnwindError::StopUnwind), _) | (_, Err(UnwindError::StopUnwind)) => {
                return Err(UnwindError::StopUnwind);
            }
            _ => {
                self.exhausted = true;
                return Ok(false);
            }
        };
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        // DEVIATION(x86-ebp-resume, unw_resume man page): Keep recovered
        // EBX, ESI and EDI locations through both native and remote
        // frame-pointer steps (Intel386 psABI §2.2.1 preserved registers).
        // This assumes the EBP-only frame left them unchanged. The chain
        // does not describe spills. If a PIC callee saved EBX and reused
        // it for its own GOT, resume can install the callee's GOT address.
        // Why: At commit 80cf9885, resuming across an EBP-only frame after
        // a CFI step lost EBX, ESI and EDI that the caller expects to survive.
        for reg in [EBX, ESI, EDI] {
            locations[reg as usize] = self.location(reg);
        }
        locations[EBP as usize] = RegisterLocation::Mem(ebp);
        locations[EIP as usize] = RegisterLocation::Mem(ra_addr);
        let stepped = self.finish_step(locations, u64::from(ra), caller_sp, false)?;
        self.simd[..8].fill(PackedLocation::Null);
        Ok(stepped)
    }

    /// Step an activation at `%eip` 0, where a call through a null pointer faulted. CALL has
    /// pushed the return address by then, so it is at the top of the stack (i386 psABI v1.2
    /// §2.2.2, Table 2.2). No callee ran, so every other register still has the caller's value.
    ///
    /// Follows `%ebp` ([`Cursor::step_frame_pointer`]) if the top word does not point behind a
    /// call instruction, for example after a return to zero.
    pub fn step_null_call(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        if self.exhausted {
            return Ok(false);
        }
        // DEVIATION(null-call-recovery, unw_step man page): Take the caller from the top of the
        // stack. libunwind follows EBP.
        let Some(caller_sp) = add32(self.sp, 4) else {
            return self.step_frame_pointer(memory, registers);
        };
        let ra = match memory.read_u32(self.sp) {
            Ok(ra) => u64::from(ra),
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => return self.step_frame_pointer(memory, registers),
        };
        if !follows_call(memory, ra)? {
            return self.step_frame_pointer(memory, registers);
        }
        reunwind_core::FrameSource::StackTop.note();
        let mut locations = self.locations;
        locations[EIP as usize] = RegisterLocation::Mem(self.sp);
        locations[ESP as usize] = RegisterLocation::Val(caller_sp);
        self.finish_step(locations, ra, caller_sp, false)
    }

    fn finish_step(
        &mut self,
        mut locations: [RegisterLocation; NUM_REGS],
        pc: u64,
        sp: u64,
        activation: bool,
    ) -> Result<bool, UnwindError> {
        if (pc != 0 || activation) && pc == self.pc && sp == self.sp {
            return Err(UnwindError::BadFrame);
        }
        let pc_location = locations[EIP as usize];
        let sp_location = match locations[ESP as usize] {
            // Frame-pointer recovery computes the caller SP directly.
            RegisterLocation::Null => RegisterLocation::Val(sp),
            saved => saved,
        };
        locations[EIP as usize] = RegisterLocation::Val(pc);
        locations[ESP as usize] = RegisterLocation::Val(sp);
        *self = Self {
            simd: self.simd,
            others: self.others,
            locations,
            pc,
            pc_location,
            sp,
            sp_location,
            activation,
            exhausted: !activation && pc == 0,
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
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        match reg {
            0..=EIP => self.cursor.read_reg(reg, self.memory, self.registers),
            9 | 39 => read_location(self.cursor.word_location(reg), self.memory, self.registers),
            37 | 38 | 40..=45 => {
                read_location_half(self.cursor.word_location(reg), self.memory, self.registers)
            }
            _ => Err(UnwindError::BadReg),
        }
    }
}

/// Whether a near call instruction ends at `address` (Intel SDM Vol. 2A, CALL): `E8 rel32`, or
/// `FF /2` with a 32-bit ModRM operand. Unreadable bytes are not a call.
fn follows_call(memory: &dyn MemoryAccess, address: u64) -> Result<bool, UnwindError> {
    let byte = |distance: u64| {
        let Some(address) = address.checked_sub(distance) else {
            return Ok(None);
        };
        match memory.read_u8(address) {
            Ok(value) => Ok(Some(value)),
            Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
            Err(_) => Ok(None),
        }
    };
    if byte(5)? == Some(0xe8) {
        return Ok(true);
    }
    for length in [2, 3, 4, 6, 7] {
        if byte(length)? != Some(0xff) {
            continue;
        }
        let Some(modrm) = byte(length - 1)? else {
            continue;
        };
        if modrm >> 3 & 7 != 2 {
            continue;
        }
        // Intel SDM Vol. 2A §2.1.5, Tables 2-2 and 2-3: the SIB byte and displacement.
        let (mode, rm) = (modrm >> 6, modrm & 7);
        let sib = mode != 3 && rm == 4;
        if sib && length < 3 {
            continue;
        }
        let displacement = match mode {
            0 if rm == 5 => 4,
            0 if sib && byte(length - 2)?.is_some_and(|sib| sib & 7 == 5) => 4,
            1 => 1,
            2 => 4,
            _ => 0,
        };
        if length == 2 + u64::from(sib) + displacement {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `base + offset` if it stays within the 32-bit address space.
fn add32(base: u64, offset: u64) -> Option<u64> {
    base.checked_add(offset).filter(|&sum| sum <= ADDR_MASK)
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
            let reg = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
            Ok(registers.read_dwarf_reg(reg)? & ADDR_MASK)
        }
        RegisterLocation::Mem(addr) => {
            add32(addr, 3).ok_or(UnwindError::Invalid)?;
            memory.read_u32(addr).map(u64::from)
        }
        RegisterLocation::Val(value) => Ok(value & ADDR_MASK),
    }
}

fn read_location_half(
    location: RegisterLocation,
    memory: &dyn MemoryAccess,
    registers: &dyn RegisterReader,
) -> Result<u64, UnwindError> {
    match location {
        RegisterLocation::Mem(addr) => {
            add32(addr, 1).ok_or(UnwindError::Invalid)?;
            memory.read_u16(addr).map(u64::from)
        }
        other => read_location(other, memory, registers).map(|value| value & 0xffff),
    }
}
