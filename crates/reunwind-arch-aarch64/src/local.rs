// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native AArch64 unwinding from a public unwind context or signal context.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{AArch64SignKey, CfiRegState, RegisterLocation, RegisterReader};
pub use reunwind_os::local_dwarf::{
    LocalMemory, dwarf_row, find_proc_fde, find_proc_fde_with, find_proc_fde_with_bases,
    proc_fde_in_eh_frame_header, visit_dwarf_rows, with_proc_symbol,
};
use reunwind_os::mem_validate;

use crate::{Cursor, FP, LR, NUM_REGS, PC, PSTATE, RA_SIGN_STATE, SP, VG, fp_index};

mod fallback;
use crate::context::{
    self, SIGINFO_SIZE, UCONTEXT_GPRS, captured_fp, signal_fp_base, signal_vector_granule,
};

const REG_BYTES: usize = size_of::<u64>();

/// A cursor for the integer and SIMD registers of the current AArch64 process.
#[derive(Clone, Debug)]
pub struct LocalCursor {
    cursor: Cursor,
    registers: CapturedRegisters,
    capture_regs_address: u64,
    stepped: bool,
    signal_frame: Option<u64>,
    fp_base: Option<u64>,
}

impl LocalCursor {
    /// Copy the integer registers from an `unw_context_t` or signal `ucontext_t`.
    ///
    /// Set `signal_frame` for the kernel-provided context passed to a signal handler.
    /// The public `unw_getcontext` macro leaves PSTATE uninitialized, so other contexts
    /// are read only through PC. The captured stack must remain live when stepping.
    pub fn from_ucontext(address: u64, signal_frame: bool) -> Result<Self, UnwindError> {
        Self::from_context(address, signal_frame, true, Cursor::new)
    }

    /// Like `from_ucontext`, with libunwind's default register rules.
    pub fn from_libunwind_context(address: u64, signal_frame: bool) -> Result<Self, UnwindError> {
        Self::from_context(address, signal_frame, true, Cursor::new_libunwind)
    }

    /// Initialize from the integer-only capture used internally by unw_backtrace.
    pub fn from_backtrace_capture(address: u64) -> Result<Self, UnwindError> {
        Self::from_context(address, false, false, Cursor::new_libunwind)
    }

    fn from_context(
        address: u64,
        signal_frame: bool,
        has_fp_storage: bool,
        init: impl FnOnce(&dyn RegisterReader) -> Result<Cursor, UnwindError>,
    ) -> Result<Self, UnwindError> {
        let regs_address = address
            .checked_add(UCONTEXT_GPRS)
            .ok_or(UnwindError::Invalid)?;
        let mut bytes = [0; NUM_REGS * REG_BYTES];
        let count = if signal_frame {
            NUM_REGS
        } else {
            PC as usize + 1
        };
        LocalMemory.read_bytes(regs_address, &mut bytes[..count * REG_BYTES])?;
        let (fp_base, initialized_fp) = if signal_frame {
            (signal_fp_base(&LocalMemory, address)?, u32::MAX)
        } else if has_fp_storage {
            let (base, initialized) = captured_fp(address)?;
            (Some(base), if initialized { u32::MAX } else { 0 })
        } else {
            (None, 0)
        };
        let registers = CapturedRegisters {
            values: core::array::from_fn(|index| {
                let offset = index * REG_BYTES;
                let mut value = [0; REG_BYTES];
                value.copy_from_slice(&bytes[offset..offset + REG_BYTES]);
                u64::from_ne_bytes(value)
            }),
            has_pstate: signal_frame,
            fp_base,
            initialized_fp,
        };
        let mut cursor = init(&registers)?;
        let signal_frame = if signal_frame {
            Some(
                address
                    .checked_sub(SIGINFO_SIZE)
                    .ok_or(UnwindError::BadFrame)?,
            )
        } else {
            None
        };
        cursor.vg = if let Some(frame) = signal_frame {
            // DEVIATION(aarch64-signal-vg, AADWARF64 §4.1): Use the same
            // interrupted VL as trampoline traversal, including extra_context.
            // Why: commit 7001a99f only searches the inline signal records,
            // and commit 3dfb1000 reads the handler's VG if there is none.
            signal_vector_granule(&LocalMemory, frame)?
        } else {
            reunwind_os::local_dwarf::live_vector_granule()
                .map_or(RegisterLocation::Null, RegisterLocation::Val)
        };
        if fp_base.is_none() {
            cursor.fp.fill(RegisterLocation::Null);
        }
        Ok(Self {
            cursor,
            registers,
            capture_regs_address: regs_address,
            stepped: false,
            signal_frame,
            fp_base,
        })
    }

    /// The PC of the current frame.
    pub const fn pc(&self) -> u64 {
        self.cursor.pc()
    }

    /// Resolve procedure metadata inside an ordinary call or at an interrupted PC.
    pub fn metadata_lookup_ip(&self) -> u64 {
        if !self.stepped && self.signal_frame.is_none() {
            self.pc().saturating_sub(1)
        } else {
            self.cursor.lookup_ip()
        }
    }

    /// Interpret the captured PC as a call's return address for CFI lookup.
    pub fn set_return_address_lookup(&mut self) {
        self.cursor.activation = false;
    }

    /// The kernel signal frame to restore, when this walk started in or crossed a signal context.
    pub const fn signal_frame_address(&self) -> Option<u64> {
        self.signal_frame
    }

    /// Address of V0 in the signal frame, used for signal resume.
    pub fn signal_fpreg_base(&self) -> Option<u64> {
        self.signal_frame.and(self.fp_base)
    }

    /// Locate the first Z register and its byte stride in the signal frame when SVE is live
    /// and resuming needs them to agree with the V registers.
    pub fn signal_sve_registers(&self) -> Result<Option<(u64, u64)>, UnwindError> {
        let frame = self.signal_frame.ok_or(UnwindError::BadFrame)?;
        let ucontext = frame
            .checked_add(SIGINFO_SIZE)
            .ok_or(UnwindError::BadFrame)?;
        context::signal_sve_registers(ucontext)
    }

    /// Whether the current frame is the signal trampoline.
    pub fn is_signal_frame(&self) -> bool {
        self.cursor.is_signal_trampoline(&LocalMemory)
    }

    /// Explicit query for unw_is_signal_frame(3), including unavailable code.
    pub fn try_is_signal_frame(&self) -> Result<bool, UnwindError> {
        self.cursor.try_is_signal_trampoline(&LocalMemory)
    }

    /// Classify the current PC using fault-checked local instruction reads.
    pub fn is_plt_entry(&self) -> bool {
        self.cursor.is_plt_entry(&LocalMemory)
    }

    /// Get the original register or memory location for a saved register.
    pub fn location(&self, reg: u64) -> RegisterLocation {
        match fp_index(reg) {
            Some(index) => self.cursor.fp[index],
            None => self.cursor.location(reg),
        }
    }

    /// Locate a register in the original context or its saved stack slot for the C ABI.
    pub fn save_location(&self, reg: u64) -> RegisterLocation {
        if reg == PC || (reg == SP && !self.stepped) {
            let registers = self
                .signal_frame
                .map_or(Some(self.capture_regs_address), |frame| {
                    frame.checked_add(SIGINFO_SIZE + UCONTEXT_GPRS)
                });
            return self.context_slot(reg, registers);
        }
        match self.location(reg) {
            RegisterLocation::Reg(reg) => self.captured_slot(reg as u64),
            location => location,
        }
    }

    /// unw_get_save_loc(3) through the generic ABI describes untouched GPRs
    /// as registers accessible through access_reg, including the original PC.
    pub fn generic_save_location(&self, reg: u64) -> RegisterLocation {
        if reg == VG {
            // DEVIATION(aarch64-saved-vg, AADWARF64 §4.1): The context
            // has no live VG slot. A DW_CFA_register save can still name
            // an ordinary register available via access_reg.
            return match self.location(reg) {
                RegisterLocation::Reg(source) if source == VG as i32 => RegisterLocation::Null,
                location => location,
            };
        }
        if reg > PSTATE && fp_index(reg).is_none() {
            return RegisterLocation::Null;
        }
        if reg == PC || (reg == SP && !self.stepped) {
            let location = self.save_location(reg);
            if location == self.context_slot(reg, Some(self.capture_regs_address)) {
                return RegisterLocation::Reg(reg as i32);
            }
            return location;
        }
        if reg == PSTATE {
            return match self.location(PSTATE) {
                RegisterLocation::Reg(source)
                    if source == PSTATE as i32 && !self.registers.has_pstate =>
                {
                    RegisterLocation::Null
                }
                location => location,
            };
        }
        self.location(reg)
    }

    fn context_slot(&self, reg: u64, registers: Option<u64>) -> RegisterLocation {
        if reg > PSTATE || (reg == PSTATE && !self.registers.has_pstate) {
            return RegisterLocation::Null;
        }
        registers
            .and_then(|registers| registers.checked_add(reg * REG_BYTES as u64))
            .map_or(RegisterLocation::Null, RegisterLocation::Mem)
    }

    /// Replace a register value in the cursor.
    pub fn set_reg(&mut self, reg: u64, value: u64) -> Result<(), UnwindError> {
        self.cursor.set_reg(reg, value)
    }

    /// Read an integer register using its AArch64 DWARF number.
    pub fn read_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.cursor.read_reg(reg, &LocalMemory, &self.registers)
    }

    fn captured_slot(&self, reg: u64) -> RegisterLocation {
        if let Some(i) = fp_index(reg) {
            return self
                .fp_base
                .and_then(|base| base.checked_add(i as u64 * 16))
                .map_or(RegisterLocation::Null, RegisterLocation::Mem);
        }
        self.context_slot(reg, Some(self.capture_regs_address))
    }

    /// Backing slot in the original context for a native local accessor.
    /// The public IP alias is x30 here, irrespective of the current frame PC.
    pub fn context_register_address(&self, reg: u64) -> Result<u64, UnwindError> {
        match self.context_slot(reg, Some(self.capture_regs_address)) {
            RegisterLocation::Mem(address) => Ok(address),
            _ => Err(UnwindError::BadReg),
        }
    }

    /// The original context's FPSIMD slot, even after crossing a signal frame.
    pub fn context_fpreg_address(&self, reg: u64) -> Result<u64, UnwindError> {
        fp_index(reg)
            .and_then(|i| self.registers.fp_base?.checked_add(i as u64 * 16))
            .ok_or(UnwindError::BadReg)
    }

    /// Update the captured register used by DWARF rules after an accessor write.
    pub fn update_captured_register(&mut self, reg: u64, value: u64) {
        if let Some(slot) = self.registers.values.get_mut(reg as usize) {
            *slot = value;
        }
    }

    /// Read the saved low 64 bits of a callee-saved SIMD/FP register.
    pub fn read_fpreg_low64(&self, reg: u64) -> Result<u64, UnwindError> {
        let index = fp_index(reg).ok_or(UnwindError::BadReg)?;
        let location = match self.cursor.fp[index] {
            RegisterLocation::Reg(source) if fp_index(source as u64).is_some() => {
                self.captured_slot(source as u64)
            }
            location => location,
        };
        super::read_location(location, &LocalMemory, &self.registers)
    }

    /// Read a preserved register for resume, skipping untouched legacy capture slots.
    pub fn resume_fpreg(&self, reg: u64) -> Result<u64, UnwindError> {
        if let RegisterLocation::Reg(source) = self.location(reg)
            && let Some(index) = fp_index(source as u64)
            && self.registers.initialized_fp & (1 << index) == 0
        {
            return Err(UnwindError::BadReg);
        }
        self.read_fpreg_low64(reg)
    }

    /// Both halves of a full V save, or only the defined D lane for
    /// a narrow spill. Skip untouched slots from legacy integer captures.
    pub fn resume_vector(&self, reg: u64) -> Result<(u64, Option<u64>), UnwindError> {
        let low = self.resume_fpreg(reg)?;
        let high = match self.fp_slot(reg) {
            Some((address, 16)) => {
                Some(LocalMemory.read_u64(address.checked_add(8).ok_or(UnwindError::BadFrame)?)?)
            }
            _ => None,
        };
        Ok((low, high))
    }

    // DEVIATION(aarch64-fpreg-width, AADWARF64 §4.1): Linux context slots are
    // independent 128-bit V registers. A DWARF memory save holds only the low
    // 64 bits by default. Accessing it must preserve the neighboring save.
    // Why: libunwind (commit 80cf9885) indexes the context in
    // 64-bit words and copies a long double for a memory save.
    fn fp_slot(&self, reg: u64) -> Option<(u64, usize)> {
        let (location, width) = self.cursor.fpreg_location(reg).ok()?;
        match location {
            RegisterLocation::Mem(address) => Some((address, width)),
            RegisterLocation::Reg(source) => match self.captured_slot(source as u64) {
                RegisterLocation::Mem(address) => Some((
                    address,
                    if fp_index(source as u64).is_some() {
                        width
                    } else {
                        width.min(REG_BYTES)
                    },
                )),
                _ => None,
            },
            _ => None,
        }
    }

    /// Read a native unw_fpreg_t, zero-extending a DWARF D-register save.
    pub fn read_fpreg(&self, reg: u64) -> Result<[u8; 16], UnwindError> {
        let index = fp_index(reg).ok_or(UnwindError::BadReg)?;
        let location = self.cursor.fp[index];
        let mut bytes = [0; 16];
        if let RegisterLocation::Val(value) = location {
            bytes[..REG_BYTES].copy_from_slice(&value.to_ne_bytes());
        } else {
            let (address, width) = self.fp_slot(reg).ok_or(UnwindError::BadReg)?;
            LocalMemory.read_bytes(address, &mut bytes[..width])?;
        }
        Ok(bytes)
    }

    /// # Safety
    /// SAFETY: The cursor's register save locations must refer to writable live
    /// context or frame slots that the caller may modify.
    pub unsafe fn write_fpreg(&mut self, reg: u64, bytes: &[u8; 16]) -> Result<(), UnwindError> {
        let index = fp_index(reg).ok_or(UnwindError::BadReg)?;
        let location = self.cursor.fp[index];
        if matches!(location, RegisterLocation::Val(_)) {
            return Err(UnwindError::ReadOnlyReg);
        }
        let (address, width) = self.fp_slot(reg).ok_or(UnwindError::BadReg)?;
        // SAFETY: The caller owns the live save slot and permits this register update.
        if !unsafe { mem_validate::write(address, &bytes[..width]) } {
            return Err(UnwindError::BadFrame);
        }
        if let RegisterLocation::Reg(source) = location {
            if let Some(index) = fp_index(source as u64) {
                self.registers.initialized_fp |= 1 << index;
            } else if let Some(slot) = self.registers.values.get_mut(source as usize) {
                *slot = u128::from_ne_bytes(*bytes) as u64;
            }
        }
        Ok(())
    }

    /// Record that a captured V-register slot in the context buffer was written through
    /// `access_fpreg`, so subsequent DWARF reads and resume treat it as initialized.
    pub fn mark_captured_fpreg_initialized(&mut self, reg: u64) {
        if let Some(index) = fp_index(reg) {
            self.registers.initialized_fp |= 1 << index;
        }
    }

    /// Advance through a signal trampoline, a loaded ELF's DWARF row, or a frame record.
    pub fn step(&mut self) -> Result<bool, UnwindError> {
        // SAFETY: No foreign iterator is used by the standalone cursor.
        self.step_with(|ip| unsafe { dwarf_row(ip, None).map(|(_, _, row)| row) })
    }

    /// Step using the address space's DWARF lookup for ordinary frames.
    pub fn step_with(
        &mut self,
        lookup: impl FnOnce(u64) -> Result<CfiRegState, UnwindError>,
    ) -> Result<bool, UnwindError> {
        let stepped = self.step_frame(lookup)?;
        self.stepped = true;
        Ok(stepped)
    }

    fn step_frame(
        &mut self,
        lookup: impl FnOnce(u64) -> Result<CfiRegState, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.cursor.pc() == 0 {
            if !self.cursor.is_activation() {
                return Ok(false);
            }
            return self.step_without_cfi();
        }
        let lookup_ip = self.metadata_lookup_ip();
        self.step_frame_after_cache(lookup_ip, lookup)
    }

    fn step_frame_after_cache(
        &mut self,
        lookup_ip: u64,
        lookup: impl FnOnce(u64) -> Result<CfiRegState, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.cursor.signal_trampoline(&LocalMemory, true)? {
            let frame = self.cursor.sp;
            let ucontext = frame
                .checked_add(SIGINFO_SIZE)
                .ok_or(UnwindError::BadFrame)?;
            let base = signal_fp_base(&LocalMemory, ucontext)?;
            let stepped = self.cursor.step_signal_with_base(&LocalMemory, base)?;
            if stepped {
                self.signal_frame = Some(frame);
                self.fp_base = base;
            }
            return Ok(stepped);
        }
        // unw_init_local(3), DWARF 5 §6.4.4. The captured LR is still
        // available for a leaf even when the lookup uses the call site.
        match lookup(lookup_ip) {
            Ok(row) => self.apply_dwarf_row(&row),
            Err(UnwindError::NoInfo) => self.step_without_cfi(),
            Err(error) => Err(error),
        }
    }

    /// Apply a saved DWARF row with the same register and PAC rules as an ordinary step.
    pub fn apply_dwarf_row(&mut self, row: &CfiRegState) -> Result<bool, UnwindError> {
        let window = core::cell::Cell::new(mem_validate::PageReadWindow::<256>::new());
        let mem = WindowMemory(&window);
        self.apply_dwarf_row_inner(row, &mem, &mem)
    }

    pub fn apply_dwarf_row_with_expr(
        &mut self,
        row: &CfiRegState,
        expr_memory: &dyn reunwind_core::MemoryAccess,
    ) -> Result<bool, UnwindError> {
        let window = core::cell::Cell::new(mem_validate::PageReadWindow::<256>::new());
        let mem = WindowMemory(&window);
        self.apply_dwarf_row_inner(row, expr_memory, &mem)
    }

    fn apply_dwarf_row_inner(
        &mut self,
        row: &CfiRegState,
        expr_memory: &dyn reunwind_core::MemoryAccess,
        stack_memory: &dyn reunwind_core::MemoryAccess,
    ) -> Result<bool, UnwindError> {
        let signal = if row.is_signal_frame
            && self
                .cursor
                .signal_trampoline(&LocalMemory, true)
                .unwrap_or(false)
        {
            let frame = self.cursor.sp;
            frame
                .checked_add(SIGINFO_SIZE)
                .and_then(|ucontext| signal_fp_base(&LocalMemory, ucontext).ok())
                .map(|base| (frame, base))
        } else {
            None
        };
        let stepped =
            self.cursor
                .step_dwarf_with(row, expr_memory, stack_memory, &self.registers, |pc| {
                    Ok(strip_pac(pc))
                })?;
        if stepped && let Some((frame, base)) = signal {
            self.signal_frame = Some(frame);
            self.fp_base = base;
        }
        self.stepped = true;
        Ok(stepped)
    }
}

struct WindowMemory<'a>(&'a core::cell::Cell<mem_validate::PageReadWindow<256>>);

impl MemoryAccess for WindowMemory<'_> {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        reunwind_core::ByteOrder::NATIVE
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        let mut buf = [0u8; 1];
        self.read_bytes(addr, &mut buf)?;
        Ok(buf[0])
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        let mut buf = [0u8; 2];
        self.read_bytes(addr, &mut buf)?;
        Ok(u16::from_ne_bytes(buf))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)?;
        Ok(u64::from_ne_bytes(buf))
    }

    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), UnwindError> {
        let mut w = self.0.get();
        let ok = w.read_bytes(addr, out);
        self.0.set(w);
        ok.then_some(()).ok_or(UnwindError::Invalid)
    }
}

/// Compact AArch64 CFI summary extracted under the shard lock for the fast `unw_backtrace` path.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FastFrame {
    cfa_is_fp: bool,
    cfa_off: i64,
    lr_rule: FastLr,
    fp_rule: FastFp,
    ra_signed: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FastLr {
    End,
    SameValue,
    Offset(i64),
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FastFp {
    Keep,
    Undefined,
    Offset(i64),
}

impl FastFrame {
    // 64-bit layout:
    //   bit  0     : cfa_is_fp (0 = SP, 1 = FP)
    //   bit  1     : ra_signed
    //   bits 2..4  : lr_kind   (0 = End, 1 = SameValue, 2 = Offset)
    //   bits 4..6  : fp_kind   (0 = Keep, 1 = Undefined, 2 = Offset)
    //   bits 6..30 : cfa_off   (24-bit signed, ±8 MiB)
    //   bits 30..47: lr_off    (17-bit signed, ±64 KiB)
    //   bits 47..64: fp_off    (17-bit signed, ±64 KiB)
    const CFA_MIN: i64 = -(1 << 23);
    const CFA_MAX: i64 = (1 << 23) - 1;
    const OFF17_MIN: i64 = -(1 << 16);
    const OFF17_MAX: i64 = (1 << 16) - 1;

    /// Pack this compact rule into a `u64` for lock-free caching, or return `None` if an offset
    /// exceeds the bit-field bounds.
    pub fn pack(self) -> Option<u64> {
        if !(Self::CFA_MIN..=Self::CFA_MAX).contains(&self.cfa_off) {
            return None;
        }
        let (lr_kind, lr_off) = match self.lr_rule {
            FastLr::End => (0u64, 0i64),
            FastLr::SameValue => (1, 0),
            FastLr::Offset(off) if (Self::OFF17_MIN..=Self::OFF17_MAX).contains(&off) => (2, off),
            FastLr::Offset(_) => return None,
        };
        let (fp_kind, fp_off) = match self.fp_rule {
            FastFp::Keep => (0u64, 0i64),
            FastFp::Undefined => (1, 0),
            FastFp::Offset(off) if (Self::OFF17_MIN..=Self::OFF17_MAX).contains(&off) => (2, off),
            FastFp::Offset(_) => return None,
        };
        Some(
            u64::from(self.cfa_is_fp)
                | (u64::from(self.ra_signed) << 1)
                | (lr_kind << 2)
                | (fp_kind << 4)
                | (((self.cfa_off as u64) & 0xff_ffff) << 6)
                | (((lr_off as u64) & 0x1_ffff) << 30)
                | (((fp_off as u64) & 0x1_ffff) << 47),
        )
    }

    /// Unpack a rule previously produced by [`Self::pack`].
    #[inline(always)]
    pub fn unpack(packed: u64) -> Self {
        let cfa_is_fp = (packed & 1) != 0;
        let ra_signed = (packed & 2) != 0;
        let lr_kind = (packed >> 2) & 3;
        let fp_kind = (packed >> 4) & 3;
        let cfa_off = ((packed << 34) as i64) >> 40;
        let lr_off = ((packed << 17) as i64) >> 47;
        let fp_off = (packed as i64) >> 47;
        let lr_rule = match lr_kind {
            0 => FastLr::End,
            1 => FastLr::SameValue,
            _ => FastLr::Offset(lr_off),
        };
        let fp_rule = match fp_kind {
            0 => FastFp::Keep,
            1 => FastFp::Undefined,
            _ => FastFp::Offset(fp_off),
        };
        Self {
            cfa_is_fp,
            cfa_off,
            lr_rule,
            fp_rule,
            ra_signed,
        }
    }
    /// Extract a compact rule when `row` describes an ordinary frame whose CFA is `SP + off` or
    /// `FP + off` with simple `LR`, `FP`, and default `RA_SIGN_STATE` rules.
    pub fn from_row(row: &CfiRegState) -> Option<Self> {
        use reunwind_dwarf::{CfaRule, RegRule};
        if row.is_signal_frame
            || row.addr_size != 8
            || row.return_addr_reg != LR
            || row.reg_rule(SP) != RegRule::Default
            || row.reg_rule(RA_SIGN_STATE) != RegRule::Default
        {
            return None;
        }
        // Reject any rule on another column that evaluates an expression or
        // reads ELR_mode, since full `step_dwarf_with` fails on those errors.
        for (_reg, rule) in row.reg_rules() {
            if matches!(
                rule,
                RegRule::Expression { .. } | RegRule::ValExpression { .. }
            ) || matches!(rule, RegRule::Register(src) if src == crate::ELR_MODE)
            {
                return None;
            }
        }
        let (cfa_is_fp, cfa_off) = match row.cfa {
            CfaRule::RegisterOffset { reg: SP, offset } => (false, offset),
            CfaRule::RegisterOffset { reg: FP, offset } => (true, offset),
            _ => return None,
        };
        let lr_rule = match row.reg_rule(LR) {
            RegRule::Undefined => FastLr::End,
            RegRule::Default | RegRule::SameValue => FastLr::SameValue,
            RegRule::Offset(off) => FastLr::Offset(off),
            _ => return None,
        };
        let fp_rule = match row.reg_rule(FP) {
            RegRule::Default | RegRule::SameValue => FastFp::Keep,
            RegRule::Undefined => FastFp::Undefined,
            RegRule::Offset(off) => FastFp::Offset(off),
            _ => return None,
        };
        Some(Self {
            cfa_is_fp,
            cfa_off,
            lr_rule,
            fp_rule,
            ra_signed: row.ra_sign_state.is_signed(),
        })
    }

    /// Advance `(pc, sp, fp, lr)` using `window`, returning `Some(false)` at normal end-of-stack,
    /// `Some(true)` on advance, or `None` to fall back to the full cursor walk.
    pub fn step<const N: usize>(
        self,
        pc: &mut u64,
        sp: &mut u64,
        fp: &mut Option<FastLoc>,
        lr: &mut Option<FastLoc>,
        window: &mut mem_validate::PageReadWindow<N>,
    ) -> Option<bool> {
        let base = if self.cfa_is_fp {
            match (*fp)? {
                FastLoc::Val(v) => v,
                FastLoc::Mem(addr) => window.read_u64(addr)?,
            }
        } else {
            *sp
        };
        let new_sp = base.checked_add_signed(self.cfa_off)?;
        let mut new_pc = match self.lr_rule {
            FastLr::End => return Some(false),
            FastLr::Offset(off) => {
                let addr = new_sp.checked_add_signed(off)?;
                window.read_u64(addr)?
            }
            FastLr::SameValue => match (*lr)? {
                FastLoc::Val(v) => v,
                FastLoc::Mem(addr) => window.read_u64(addr)?,
            },
        };
        if new_pc != 0 && self.ra_signed {
            new_pc = strip_pac(new_pc);
        }
        if new_pc == 0 {
            return Some(false);
        }
        if !new_pc.is_multiple_of(4) || (new_pc == *pc && new_sp == *sp) {
            return None;
        }
        *fp = match self.fp_rule {
            FastFp::Keep => *fp,
            FastFp::Undefined => None,
            FastFp::Offset(off) => {
                let addr = new_sp.checked_add_signed(off)?;
                Some(match window.read_cached_u64(addr) {
                    Some(val) => FastLoc::Val(val),
                    None => FastLoc::Mem(addr),
                })
            }
        };
        *lr = None;
        *pc = new_pc;
        *sp = new_sp;
        Some(true)
    }
}

/// Register location tracked by [`FastFrame::step`].
#[derive(Copy, Clone, Debug)]
pub enum FastLoc {
    Val(u64),
    Mem(u64),
}

impl RegisterReader for LocalCursor {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        if reg == crate::ELR_MODE {
            return Err(UnwindError::BadReg);
        }
        let reg = crate::vector_column(reg);
        match fp_index(reg) {
            Some(_) => self.read_fpreg_low64(reg),
            None => self.read_reg(reg),
        }
    }

    fn aarch64_sign(&self, key: AArch64SignKey, addr: u64, salt: u64) -> Result<u64, UnwindError> {
        reunwind_os::local_dwarf::aarch64_sign(key, addr, salt)
    }
}

#[derive(Clone, Debug)]
struct CapturedRegisters {
    values: [u64; NUM_REGS],
    has_pstate: bool,
    fp_base: Option<u64>,
    initialized_fp: u32,
}

impl RegisterReader for CapturedRegisters {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        if let Some(i) = fp_index(reg) {
            // The compact legacy capture does not populate any V slots.
            if self.initialized_fp & (1 << i) == 0 {
                return Err(UnwindError::BadReg);
            }
            let addr = self
                .fp_base
                .and_then(|base| base.checked_add(i as u64 * 16))
                .ok_or(UnwindError::BadReg)?;
            return LocalMemory.read_u64(addr);
        }
        if reg == PSTATE && !self.has_pstate {
            return Err(UnwindError::BadReg);
        }
        self.values
            .get(reg as usize)
            .copied()
            .ok_or(UnwindError::BadReg)
    }

    fn aarch64_sign(&self, key: AArch64SignKey, addr: u64, salt: u64) -> Result<u64, UnwindError> {
        reunwind_os::local_dwarf::aarch64_sign(key, addr, salt)
    }
}

// Arm Architecture Reference Manual, XPACLRI: remove an instruction PAC from LR.
// The HINT encoding executes as a no-op on hardware without pointer authentication.
fn strip_pac(mut pc: u64) -> u64 {
    // SAFETY: XPACLRI modifies only its x30 input and output and accesses no memory.
    unsafe {
        core::arch::asm!("hint #7", inout("x30") pc, options(nomem, nostack, preserves_flags));
    }
    pc
}

fn find_symbol_range(ip: u64) -> Option<core::ops::Range<u64>> {
    with_proc_symbol(ip, |symbol| {
        let start = ip.checked_sub(symbol.offset)?;
        let end = start.checked_add(symbol.st_size)?;
        (ip < end).then_some(start..end)
    })
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_dwarf::{CfaRule, RegRule};

    fn simple_row(addr_size: u8, sig: bool) -> CfiRegState {
        let mut row = CfiRegState::new(LR, addr_size, sig);
        row.cfa = CfaRule::RegisterOffset {
            reg: SP,
            offset: 16,
        };
        row.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();
        row.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
        row
    }

    #[test]
    fn fast_frame_from_row_validates_addr_size_and_unrelated_rules() {
        assert!(FastFrame::from_row(&simple_row(8, false)).is_some());
        assert!(FastFrame::from_row(&simple_row(4, false)).is_none());
        assert!(FastFrame::from_row(&simple_row(8, true)).is_none());

        let mut ra_sign = simple_row(8, false);
        ra_sign
            .set_reg_rule(RA_SIGN_STATE, RegRule::ValOffset(1))
            .unwrap();
        assert!(FastFrame::from_row(&ra_sign).is_none());

        let mut bad_reg = simple_row(8, false);
        bad_reg
            .set_reg_rule(19, RegRule::Register(crate::ELR_MODE))
            .unwrap();
        assert!(FastFrame::from_row(&bad_reg).is_none());

        let mut expr = simple_row(8, false);
        expr.set_reg_rule(
            19,
            RegRule::Expression {
                addr: 0x100,
                len: 1,
            },
        )
        .unwrap();
        assert!(FastFrame::from_row(&expr).is_none());

        let mut val_expr = simple_row(8, false);
        val_expr
            .set_reg_rule(
                19,
                RegRule::ValExpression {
                    addr: 0x100,
                    len: 1,
                },
            )
            .unwrap();
        assert!(FastFrame::from_row(&val_expr).is_none());
    }

    #[test]
    fn fast_frame_step_advances_and_terminates_cleanly() {
        let frame = FastFrame::from_row(&simple_row(8, false)).unwrap();
        let mut stack = [0x1111u64, 0x2220u64];
        let sp_init = stack.as_mut_ptr() as u64;
        let mut pc = 0x5000u64;
        let mut sp = sp_init;
        let mut fp = Some(FastLoc::Val(0x9000));
        let mut lr = Some(FastLoc::Val(0x6000));
        let mut window = mem_validate::PageReadWindow::<1024>::new();
        assert_eq!(
            frame.step(&mut pc, &mut sp, &mut fp, &mut lr, &mut window),
            Some(true)
        );
        assert_eq!(pc, 0x2220);
        assert_eq!(sp, sp_init + 16);

        let mut unaligned_stack = [0x1111u64, 0x2222u64];
        let mut unaligned_pc = 0x5000u64;
        let mut unaligned_sp = unaligned_stack.as_mut_ptr() as u64;
        let mut unaligned_fp = Some(FastLoc::Val(0x9000));
        let mut unaligned_lr = Some(FastLoc::Val(0x6000));
        window.invalidate();
        assert_eq!(
            frame.step(
                &mut unaligned_pc,
                &mut unaligned_sp,
                &mut unaligned_fp,
                &mut unaligned_lr,
                &mut window,
            ),
            None
        );
        assert_eq!(unaligned_pc, 0x5000);
        assert_eq!(unaligned_sp, unaligned_stack.as_mut_ptr() as u64);

        let mut end_row = simple_row(8, false);
        end_row.set_reg_rule(LR, RegRule::Undefined).unwrap();
        let end_frame = FastFrame::from_row(&end_row).unwrap();
        assert_eq!(
            end_frame.step(&mut pc, &mut sp, &mut fp, &mut lr, &mut window),
            Some(false)
        );
    }

    #[test]
    fn fast_frame_pack_unpack_round_trip_and_bounds() {
        let cases = [
            FastFrame {
                cfa_is_fp: false,
                cfa_off: FastFrame::CFA_MIN,
                lr_rule: FastLr::End,
                fp_rule: FastFp::Keep,
                ra_signed: false,
            },
            FastFrame {
                cfa_is_fp: true,
                cfa_off: FastFrame::CFA_MAX,
                lr_rule: FastLr::SameValue,
                fp_rule: FastFp::Undefined,
                ra_signed: true,
            },
            FastFrame {
                cfa_is_fp: false,
                cfa_off: 16,
                lr_rule: FastLr::Offset(FastFrame::OFF17_MIN),
                fp_rule: FastFp::Offset(FastFrame::OFF17_MAX),
                ra_signed: true,
            },
            FastFrame {
                cfa_is_fp: true,
                cfa_off: -32,
                lr_rule: FastLr::Offset(FastFrame::OFF17_MAX),
                fp_rule: FastFp::Offset(FastFrame::OFF17_MIN),
                ra_signed: false,
            },
        ];
        for frame in cases {
            let packed = frame.pack().expect("in-bounds frame must pack");
            assert_eq!(FastFrame::unpack(packed), frame);
        }

        let base = FastFrame {
            cfa_is_fp: false,
            cfa_off: 16,
            lr_rule: FastLr::Offset(-8),
            fp_rule: FastFp::Offset(-16),
            ra_signed: false,
        };
        assert!(
            FastFrame {
                cfa_off: FastFrame::CFA_MIN - 1,
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                cfa_off: FastFrame::CFA_MAX + 1,
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                lr_rule: FastLr::Offset(FastFrame::OFF17_MIN - 1),
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                lr_rule: FastLr::Offset(FastFrame::OFF17_MAX + 1),
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                fp_rule: FastFp::Offset(FastFrame::OFF17_MIN - 1),
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                fp_rule: FastFp::Offset(FastFrame::OFF17_MAX + 1),
                ..base
            }
            .pack()
            .is_none()
        );
    }
}
