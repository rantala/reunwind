// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwRegnum, UnwindError};
use reunwind_dwarf::FrameRules;
pub use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

#[cfg_attr(target_os = "freebsd", path = "context/freebsd.rs")]
#[cfg_attr(not(target_os = "freebsd"), path = "context/linux.rs")]
mod context;
#[cfg(all(
    target_arch = "riscv64",
    any(target_os = "linux", target_os = "freebsd")
))]
pub mod local;
mod prologue;
pub mod regnum;
mod signal;

/// Offset of the `ucontext_t` in the kernel's signal frame.
pub const SIGNAL_CONTEXT: u64 = context::SIGINFO_SIZE;
/// Offset of the FCSR in the platform's `ucontext_t`.
pub const CONTEXT_FCSR: usize = context::FCSR as usize;
/// Offsets of `fp_flags` and `mc_flags` in the `ucontext_t` of FreeBSD.
#[cfg(all(target_arch = "riscv64", target_os = "freebsd"))]
pub const CONTEXT_FP_FLAGS: [u64; 2] = [context::FP_FLAGS, context::FLAGS];

/// Offset of a register in the platform's `ucontext_t`. x0 has none.
pub const fn context_offset(reg: u64) -> Option<u64> {
    if reg >= F0 && reg < NUM_REGS as u64 {
        return Some(context::FPRS + (reg - F0) * context::FPR_STRIDE);
    }
    context::gpr_offset(reg)
}

/// Usual CIE return-address column `ra` (x1, RISC-V psABI, Integer Register Convention).
pub const RA: u64 = 1;
/// Stack pointer `sp` (x2, RISC-V psABI, Integer Register Convention).
pub const SP: u64 = 2;
/// Global pointer `gp` (x3, RISC-V psABI, Integer Register Convention).
pub const GP: u64 = 3;
/// Thread pointer `tp` (x4, RISC-V psABI, Integer Register Convention).
pub const TP: u64 = 4;
/// `t0` (x5), the alternate link register (RISC-V Unprivileged ISA 20260120 §2.5.1).
const T0: u64 = 5;
/// Frame pointer `s0`/`fp` (x8, RISC-V psABI, Integer Register Convention).
pub const FP: u64 = 8;
/// The program counter, `UNW_RISCV_PC` (`libunwind-riscv.h`). No DWARF register names it.
pub const PC: u64 = regnum::UNW_RISCV_PC as u64;
/// DWARF alternate frame return column (RISC-V psABI, DWARF Register Numbers), meant for signal frames.
pub const ALTERNATE_RETURN_COLUMN: u64 = 64;

/// RISC-V psABI, DWARF Register Numbers maps CSR 0xc22 to column 4096 + 0xc22.
/// The read-only vector register size is in bytes (ISA 20260120 §31.3.6).
pub const VLENB: u64 = 4096 + 0xc22;

/// Shadow stack pointer CSR (`ssp`, CSR 0x011 + 4096; RISC-V psABI, DWARF Register Numbers,
/// RISC-V Unprivileged ISA, Zicfiss).
pub const SSP: u64 = 4096 + 0x011;

/// x0–x31 (RISC-V psABI, Integer Register Convention).
const NUM_GPRS: usize = 32;
/// `zero` (x0) is hardwired to 0 (RISC-V psABI, Integer Register Convention).
const ZERO: usize = 0;
/// Callee-saved `s1` (x9, RISC-V psABI, Integer Register Convention).
const S1: u64 = 9;
/// Callee-saved `s2`–`s11` (x18–x27, RISC-V psABI, Integer Register Convention).
const S2: u64 = 18;
const S11: u64 = 27;

/// Saved integer registers and addresses are 64 bits in the LP64 ABIs
/// (RISC-V psABI, Named ABIs and C/C++ Type Sizes and Alignments).
const WORD_SIZE: u8 = size_of::<u64>() as u8;

/// Integer and floating-point registers are DWARF columns 0–63 (RISC-V psABI, DWARF Register Numbers).
const NUM_REGS: usize = regnum::UNW_RISCV_F31 as usize + 1;
const F0: u64 = regnum::UNW_RISCV_F0 as u64;
/// Callee-saved FP registers (RISC-V psABI, Floating-Point Register Convention).
const FS0: u64 = F0 + FP;
const FS1: u64 = F0 + S1;
const FS2: u64 = F0 + S2;
const FS11: u64 = F0 + S11;

/// An RV64 frame cursor. Locations are relative to the original register capture and memory.
#[derive(Clone, Debug)]
pub struct Cursor {
    locations: [RegisterLocation; NUM_REGS],
    pc: u64,
    pc_location: RegisterLocation,
    sp: u64,
    // Activation frames (initial capture and interrupted code) use the exact PC for CFI lookup.
    activation: bool,
    // A row returning via t0 has already unwound the millicode call.
    returned_via_t0: bool,
    // Captured floating-point sources are available to explicit DWARF
    // rules even when the public cursor starts with GPRs alone.
    captured_fp: u32,
    // Zicfiss shadow stack pointer (CSR ssp, column 4113) for the current frame.
    // Defaults to the captured register in frame 0 and is cleared unless CFI updates it.
    ssp: RegisterLocation,
}

impl Cursor {
    /// Initialize an RV64 cursor from a captured register set, reading the PC as [`PC`].
    pub fn new(registers: &dyn RegisterReader) -> Result<Self, UnwindError> {
        let pc = registers.read_dwarf_reg(PC)?;
        let sp = registers.read_dwarf_reg(SP)?;
        // libunwind's RV64 cursor starts with integer register locations. A DWARF
        // rule or a signal frame can provide a floating-point save location.
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (index, location) in locations[..NUM_GPRS].iter_mut().enumerate() {
            *location = RegisterLocation::Reg(index as UnwRegnum);
        }
        locations[ZERO] = RegisterLocation::Val(0);
        Ok(Self {
            locations,
            pc,
            pc_location: RegisterLocation::Reg(regnum::UNW_RISCV_PC),
            sp,
            activation: true,
            returned_via_t0: false,
            captured_fp: u32::MAX,
            ssp: RegisterLocation::Reg(SSP as UnwRegnum),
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

    /// Location from which the current PC was recovered.
    pub const fn pc_location(&self) -> RegisterLocation {
        self.pc_location
    }

    /// Replace the current PC in the cursor.
    pub fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
        self.returned_via_t0 = false;
    }

    /// Whether this frame represents an initial or signal-interrupted instruction.
    pub const fn is_activation(&self) -> bool {
        self.activation
    }

    /// The address whose CFI describes this frame.
    ///
    /// An activation (the captured frame, or code a signal interrupted) resumes at its PC, so
    /// the PC itself is looked up. Any other frame's PC is a return address, which follows the
    /// call that created the next frame: `jal` and `jalr` are 4 bytes long and `c.jalr`
    /// is 2 bytes (RISC-V Unprivileged ISA 20260120 §§2.5.1 and 28.4). The return address minus 1
    /// lies inside the call whichever its length, so the lookup finds the call's own FDE and CFI
    /// row even when the call ends its function, as a call to a function that does not return
    /// can, and the return address belongs to the next function (DWARF 5 §6.4.4). Subtracting 4
    /// instead would land before a compressed call, in an instruction that may have a different
    /// CFI row.
    pub const fn lookup_ip(&self) -> u64 {
        if self.activation {
            self.pc
        } else {
            self.pc.saturating_sub(1)
        }
    }

    /// Recoverable location of a register in the original capture or target memory.
    pub fn location(&self, reg: u64) -> RegisterLocation {
        if reg == PC {
            RegisterLocation::Val(self.pc)
        } else {
            register_location(&self.locations, reg)
        }
    }

    /// Read a current-frame register using its recovered location.
    pub fn read_reg(
        &self,
        reg: u64,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<u64, UnwindError> {
        if reg == SP {
            Ok(self.sp)
        } else {
            read_location(self.location(reg), memory, registers)
        }
    }

    /// Use the current frame's link register when a remote frame has no usable CFI.
    /// At function entry x1 holds the return address (RISC-V psABI, Integer Register Convention).
    ///
    /// Unlike `step_dwarf`, this consumes the RA location before reading it: on
    /// error the RA location is already `Null` and `pc_location` already holds
    /// the consumed location, so retrying cannot fall back to the same RA.
    /// This matches the remote fallback contract in `libunwind-riscv`.
    pub fn step_without_info_remote(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_without_info_remote_with(memory, registers, |addr| memory.read_u64(addr))
    }

    /// Like [`Self::step_without_info_remote`], with a separate reader for a
    /// memory-backed return address.
    ///
    /// Preserves the same consume-before-read contract as [`Self::step_without_info_remote`]:
    /// the RA location is replaced with `Null` and moved into `pc_location` before
    /// reading so a failing step cannot fall back to the same RA on retry.
    pub fn step_without_info_remote_with(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        read_saved_pc: impl FnOnce(u64) -> Result<u64, UnwindError>,
    ) -> Result<bool, UnwindError> {
        self.step_link_register(memory, registers, true, true, read_saved_pc)
    }

    /// Consume the link register's location. `inherited` tells that the callee left it there,
    /// and that no save by this frame itself is known.
    fn step_link_register(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        inherited: bool,
        consume_on_error: bool,
        read_saved_pc: impl FnOnce(u64) -> Result<u64, UnwindError>,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::LinkRegister.note();
        // DEVIATION(null-call-recovery, unw_step man page): Distinguish an
        // initial or signal-interrupted PC of zero from a zero return address
        // ending the walk. Recover the caller from the live link register.
        // Why: An indirect call to zero faults before the callee runs, leaving
        // the return address in the link register; libunwind (commit
        // 80cf9885) already recovers callers on x86-64, AArch64, and
        // frame-pointer i386.
        if self.pc == 0 && !self.activation {
            return Ok(false);
        }
        let location = self.locations[RA as usize];
        let result = match location {
            RegisterLocation::Null => Ok(0),
            RegisterLocation::Mem(address) => read_saved_pc(address),
            _ => read_location(location, memory, registers),
        };
        let pc = match result {
            Ok(pc) => pc,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(error) => {
                if consume_on_error {
                    self.locations[RA as usize] = RegisterLocation::Null;
                    self.pc_location = location;
                }
                return Err(error);
            }
        };
        // DEVIATION(riscv-consumed-ra, unw_step man page): End the walk when a frame without CFI
        // inherits the link register that already supplied its own PC. A call sets ra to the
        // address after it (RISC-V psABI, Integer Register Convention and Unprivileged ISA
        // 20260120 §2.5.1), so ra holds no other caller here.
        // libunwind reports the same frame a second time and then ends the walk.
        // Why: libunwind (commit 80cf9885) keeps the RA location after a CFI step. A save
        // found in this frame's own prologue still allows recursion from one call site.
        let pc = if inherited && !self.activation && pc == self.pc {
            0
        } else {
            pc
        };
        check_return_address(pc)?;
        self.locations[RA as usize] = RegisterLocation::Null;
        self.pc_location = location;
        self.pc = pc;
        self.captured_fp = 0;
        self.ssp = RegisterLocation::Null;
        self.activation = false;
        self.returned_via_t0 = false;
        Ok(pc != 0)
    }

    /// Apply a DWARF row for the current frame. Returns false at the end of the stack and keeps
    /// the current frame on errors.
    ///
    /// The row's address size must be eight bytes. Check [`Cursor::is_signal_trampoline`]
    /// first: the Linux vDSO's CFI for its signal trampoline describes no saved registers.
    pub fn step_dwarf(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_with_defaults(row, unwind_data, memory, registers, false, |addr| {
            memory.read_u64(addr)
        })
    }

    /// Apply a DWARF row with libunwind's remote default for columns with no rule.
    pub fn step_dwarf_remote(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_dwarf_remote_with(row, unwind_data, memory, registers, |addr| {
            memory.read_u64(addr)
        })
    }

    /// Like [`Self::step_dwarf_remote`], with a separate reader for the final
    /// memory-backed return address. A bounded stack snapshot can end at this
    /// slot without changing the semantics of CFA or DWARF expression reads.
    pub fn step_dwarf_remote_with(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        read_saved_pc: impl FnOnce(u64) -> Result<u64, UnwindError>,
    ) -> Result<bool, UnwindError> {
        self.step_with_defaults(row, unwind_data, memory, registers, true, read_saved_pc)
    }

    fn step_with_defaults(
        &mut self,
        row: &CfiRegState,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        remote: bool,
        read_saved_pc: impl FnOnce(u64) -> Result<u64, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 && !self.activation {
            return Ok(false);
        }
        let return_column = row.return_addr_reg;
        // The return address is in an integer register or, in a signal frame, in the alternate
        // frame return column (RISC-V psABI, DWARF Register Numbers).
        if return_column >= NUM_GPRS as u64 && return_column != ALTERNATE_RETURN_COLUMN {
            return Err(UnwindError::BadFrame);
        }
        if row.addr_size != WORD_SIZE {
            return Err(UnwindError::BadFrame);
        }
        // The alternate column has no corresponding hardware register to use as a default.
        if return_column == ALTERNATE_RETURN_COLUMN
            && row.reg_rule(return_column) == RegRule::Default
        {
            return Err(UnwindError::NoInfo);
        }

        let current = FrameRegisters {
            cursor: self,
            memory,
            registers,
        };
        let rules = FrameRules::new(row, unwind_data, memory, &current, &self.locations)?;
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        let mut captured_fp = 0;
        // x0 is never restored: it reads as zero in every frame.
        for (index, location) in locations.iter_mut().enumerate().skip(1) {
            let reg = index as u64;
            // RISC-V psABI, Integer Register Convention and Frame Pointer Convention.
            // The CFA is the entry sp. Calls preserve s0–s11 and leave gp and tp unchanged.
            // A return column can use its current value until a step consumes it.
            // A helper reached through the alternate link in t0 leaves ra available until
            // its CFI describes a spill.
            // DEVIATION(riscv-fp-register-source, DWARF 5 §6.4.1): Keep
            // captured FP sources for explicit rules and preserve unspilled
            // fs0–fs11 across calls without publishing new save locations.
            // Why: libunwind (commit 80cf9885) loses returns saved in FP
            // registers. LP64D preserves fs0–fs11 (RISC-V psABI,
            // Floating-Point Register Convention).
            if matches!(reg, FS0 | FS1 | FS2..=FS11) && row.reg_rule(reg) == RegRule::Default {
                captured_fp |= self.captured_fp & (1 << (reg - F0));
            }
            let default = match reg {
                SP => RegisterLocation::Val(rules.cfa()),
                GP | TP | FP | S1 | S2..=S11 | FS0 | FS1 | FS2..=FS11 => self.locations[index],
                _ if reg == return_column || (reg == RA && return_column == T0) => {
                    self.locations[index]
                }
                _ if remote => self.locations[index],
                _ => RegisterLocation::Null,
            };
            *location = rules.register_with(
                reg,
                default,
                |source| current.source(source),
                core::convert::identity,
            )?;
        }

        let ra = if return_column == ALTERNATE_RETURN_COLUMN {
            rules.register_with(
                return_column,
                RegisterLocation::Null,
                |source| current.source(source),
                core::convert::identity,
            )?
        } else {
            register_location(&locations, return_column)
        };
        let pc_location = if remote && return_column != ALTERNATE_RETURN_COLUMN {
            self.pc_location
        } else {
            ra
        };
        let ssp = match rules.register_with(
            SSP,
            RegisterLocation::Null,
            |source| current.source(source),
            core::convert::identity,
        ) {
            Ok(loc) => loc,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => RegisterLocation::Null,
        };
        if ra == RegisterLocation::Null {
            return self.finish_step(
                locations,
                RegisterLocation::Null,
                0,
                pc_location,
                self.sp,
                false,
            );
        }
        let pc = match ra {
            RegisterLocation::Mem(address) => read_saved_pc(address)?,
            _ => read_location(ra, memory, registers)?,
        };
        let sp = read_location(locations[SP as usize], memory, registers)?;

        // An ordinary return consumes the link register as the caller's PC. A signal row can
        // recover the interrupted link register and PC independently.
        if !remote && !row.is_signal_frame && return_column < NUM_GPRS as u64 {
            locations[return_column as usize] = RegisterLocation::Null;
        }
        let stepped = self.finish_step(locations, ssp, pc, pc_location, sp, row.is_signal_frame)?;
        self.captured_fp = captured_fp;
        self.returned_via_t0 = return_column == T0 && !row.is_signal_frame;
        Ok(stepped)
    }

    fn finish_step(
        &mut self,
        mut locations: [RegisterLocation; NUM_REGS],
        ssp: RegisterLocation,
        pc: u64,
        pc_location: RegisterLocation,
        sp: u64,
        activation: bool,
    ) -> Result<bool, UnwindError> {
        // Keep the exact PC of a fault.
        if !activation {
            check_return_address(pc)?;
        }
        if (pc != 0 || activation) && pc == self.pc && sp == self.sp {
            return Err(UnwindError::BadFrame);
        }
        locations[ZERO] = RegisterLocation::Val(0);
        *self = Self {
            locations,
            pc,
            pc_location,
            sp,
            activation,
            returned_via_t0: false,
            captured_fp: 0,
            ssp,
        };
        Ok(pc != 0 || activation)
    }
}

// DEVIATION(misaligned-ip, unw_step man page): Unprivileged ISA 20260120 §1.5 aligns
// RV64GC instructions to halfwords.
fn check_return_address(pc: u64) -> Result<(), UnwindError> {
    if pc.is_multiple_of(2) {
        Ok(())
    } else {
        Err(UnwindError::InvalidIp)
    }
}

/// The current frame's registers by DWARF number, for CFA rules and DWARF expressions.
struct FrameRegisters<'a> {
    cursor: &'a Cursor,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
}

impl FrameRegisters<'_> {
    fn source(&self, reg: u64) -> RegisterLocation {
        if reg == SSP {
            return self.cursor.ssp;
        }
        // DEVIATION(riscv-fp-register-source, DWARF 5 §6.4.1): Use
        // captured f0–f31 for explicit rules in the initial frame.
        // Why: libunwind (commit 80cf9885) loses a return address saved
        // in ft0. RISC-V psABI, DWARF Register Numbers defines these source columns.
        if (F0..NUM_REGS as u64).contains(&reg) && self.cursor.captured_fp & (1 << (reg - F0)) != 0
        {
            RegisterLocation::Reg(reg as UnwRegnum)
        } else {
            register_location(&self.cursor.locations, reg)
        }
    }
}

impl RegisterReader for FrameRegisters<'_> {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        // DWARF 64 is the alternate frame return column, not the PC this crate numbers 64.
        match reg {
            VLENB => self.registers.read_dwarf_reg(reg),
            SP => Ok(self.cursor.sp),
            _ => read_location(self.source(reg), self.memory, self.registers),
        }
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
            let reg = u64::try_from(reg).map_err(|_| UnwindError::BadReg)?;
            registers.read_dwarf_reg(reg)
        }
        RegisterLocation::Mem(addr) => memory.read_u64(addr),
        RegisterLocation::Val(value) => Ok(value),
    }
}
