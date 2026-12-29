// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Straight-line LA64 frame recovery when no DWARF row is available.
//! Instruction references are to the LoongArch Reference Manual, Volume 1
//! v1.10 ("Vol. 1"). Register roles follow the LoongArch Procedure Call
//! Standard v20251210 ("PCS").

use reunwind_core::{MemoryAccess, StopWatch, UnwindError};
use reunwind_dwarf::{RegisterLocation, RegisterReader};

use crate::encoding::{
    ENCODINGS, FROM_DEST, FROM_FA, FROM_FJ, FROM_FK, FROM_RJ, FROM_RK, INDEXED, STORES_FD,
    STORES_RD, STORES_RK, WRITES_FD, WRITES_MEMORY, WRITES_RD, WRITES_RJ,
};
use crate::{COLUMNS, Cursor, GPRS, RA, SP, read};

// Bound the work on a signal stack and the number of remote memory reads,
// as for the RV64 scan.
const MAX_SCAN_BYTES: u64 = 4096;
// Vol. 1 §1.2: every instruction is 32 bits wide and word aligned.
pub(crate) const INSN_BYTES: u64 = 4;
// PCS "General-purpose registers": r22 is $fp/$s9 and r23–r31 are $s0–$s8,
// all preserved across calls.
const FP: u64 = 22;
const S8: u64 = 31;
// LoongArch DWARF ABI, "DWARF Register Numbers": f0–f31 are columns 32–63.
// PCS "Floating-point registers": f24–f31 ($fs0–$fs7) are preserved.
const F0: u64 = 32;
const FS0: u64 = F0 + 24;
const FS7: u64 = F0 + 31;
const REGS: usize = 64;
// PCS "The stack": the stack pointer is 16-byte aligned at procedure entry.
const STACK_ALIGN: u64 = 16;
const WORD: u64 = 8;

const fn tracked(reg: u64) -> bool {
    reg == RA || matches!(reg, FP..=S8 | FS0..=FS7)
}

impl Cursor {
    /// Steps a frame without CFI, given the start of the procedure containing
    /// [`Self::lookup_ip`]. Returns false and keeps the frame when the start
    /// is unknown or the straight-line code before the PC cannot be followed.
    ///
    /// Errors leave the cursor intact. A loop (same PC and SP) is `BadFrame`.
    pub fn step_without_info(
        &mut self,
        start: Option<u64>,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.scan_caller::<false>(start, memory, registers, false)
    }

    /// Like [`Self::step_without_info`], retaining the C ABI's writable
    /// r1/IP alias and the independent captured PC slot.
    pub fn step_without_info_public(
        &mut self,
        start: Option<u64>,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.scan_caller::<false>(start, memory, registers, true)
    }

    #[cfg(all(target_os = "linux", target_arch = "loongarch64"))]
    pub(crate) fn step_without_info_local(
        &mut self,
        start: Option<u64>,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.scan_caller::<true>(start, memory, registers, true)
    }

    fn scan_caller<const TRACK_FP: bool>(
        &mut self,
        start: Option<u64>,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        public_abi: bool,
    ) -> Result<bool, UnwindError> {
        // DEVIATION(loongarch64-prologue-scan, LoongArch PCS "The stack"): Without CFI, scan up to
        // 4 KiB of straight-line LA64 code from the procedure start to the PC. Track adjustments of
        // sp by immediates and by constants built in registers, and saves, reloads and other writes
        // of ra, fp, s0–s8 and fs0–fs7 through sp or a register known to point into the frame,
        // taking the first doubleword store of an unmodified register as its save. Follow calls.
        // The caller's SP is the entry SP, which the PCS requires to be 16-byte aligned, and its PC
        // is the saved ra or, if the procedure has not written ra, the live one. Any branch, other
        // jump, other write to sp, store below sp, store that overwrites or tears a save, store
        // into the frame at an unknown offset, unreadable code, misaligned return address or
        // instruction outside the base ISA keeps libunwind's end of the walk. libunwind ends the
        // walk at every frame without CFI. Interop impact: a sample in code built without unwind
        // tables, such as musl or hand-written assembly, continues into its callers here.
        // Why: the LoongArch port (commit c5f1d12c) falls back on nothing when dwarf_step fails;
        // unlike its RISC-V and AArch64 counterparts it has no prologue analysis.
        // DEVIATION(null-call-recovery, unw_step man page): Distinguish an
        // initial or signal-interrupted PC of zero from a zero return address
        // ending the walk. Zero instructions executed at address zero, so
        // recover the caller directly from the live r1.
        // Why: An indirect call to zero faults before the callee runs, leaving
        // the return address in r1; pinned libunwind already recovers callers
        // on x86-64, AArch64, and frame-pointer i386 (commit 80cf9885).
        if self.pc == 0 && !self.activation {
            return Ok(false);
        }
        let null_activation = self.pc == 0 && self.activation;
        let frame = if null_activation {
            Some(Frame::default())
        } else {
            match start {
                Some(start) => Frame::scan(memory, start, self.pc)?,
                None => None,
            }
        };
        let Some(frame) = frame else {
            return Ok(false);
        };
        if null_activation {
            reunwind_core::FrameSource::LinkRegister.note();
        } else {
            reunwind_core::FrameSource::PrologueScan.note();
        }
        let Some(cfa) = self.sp.checked_add(frame.depth) else {
            if null_activation {
                self.activation = false;
            }
            return Ok(false);
        };
        if !cfa.is_multiple_of(STACK_ALIGN) {
            if null_activation {
                self.activation = false;
            }
            return Ok(false);
        }
        let mut next = self.caller_locations(public_abi);
        if !TRACK_FP {
            next[GPRS..].fill(RegisterLocation::Null);
        }
        // Floating-point locations exist only where the cursor tracks them.
        for reg in (RA..=RA).chain(FP..=S8).chain(FS0..=FS7) {
            if (!TRACK_FP && reg >= GPRS as u64) || reg as usize >= COLUMNS {
                continue;
            }
            next[reg as usize] = match frame.saved[reg as usize] {
                Some(distance) => RegisterLocation::Mem(cfa - distance),
                None if frame.written & (1 << reg) != 0 => RegisterLocation::Null,
                None => self.locations[reg as usize],
            };
        }
        let return_address = next[RA as usize];
        let pc = match return_address {
            RegisterLocation::Null => {
                if null_activation {
                    self.activation = false;
                }
                return Ok(false);
            }
            location => read(location, memory, registers)?,
        };
        if pc == 0 {
            self.pc = 0;
            self.activation = false;
            return Ok(false);
        }
        // Vol. 1 §1.2: a return address is word aligned.
        if !pc.is_multiple_of(INSN_BYTES) {
            if null_activation {
                self.activation = false;
            }
            return Ok(false);
        }
        if (pc, cfa) == (self.pc, self.sp) {
            return Err(UnwindError::BadFrame);
        }
        // The caller's own ra is not preserved across the call (PCS).
        next[RA as usize] = RegisterLocation::Null;
        next[SP as usize] = RegisterLocation::Val(cfa);
        self.locations = next;
        self.pc = pc;
        self.ip_save = public_abi.then_some(return_address);
        if !public_abi {
            self.pc_location = return_address;
        }
        self.sp = cfa;
        self.activation = false;
        Ok(true)
    }
}

struct Frame {
    // Distances below the entry SP (the CFA). A later allocation changes
    // the depth but leaves earlier saves in place.
    depth: u64,
    // Indexed by DWARF register number: r0–r31, then f0–f31.
    saved: [Option<u64>; REGS],
    // Tracked registers that no longer hold their entry values.
    written: u64,
    // Known values of r0–r31 other than sp.
    values: [Option<Value>; GPRS],
    // f0–f31 that may hold a frame address copied from a general-purpose register.
    fp_frame: u32,
    // A frame address was passed to a callee or stored to memory, so a later
    // call, SYSCALL or BREAK may return it.
    escaped: bool,
}

/// A general-purpose register value the scan can follow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Const(u64),
    /// The entry SP (CFA) plus an offset, as for fp or a copy of sp.
    Frame(i64),
    /// Possibly an address in or near the frame, at an unknown offset.
    Maybe,
}

impl Default for Frame {
    fn default() -> Self {
        Self {
            depth: 0,
            saved: [None; REGS],
            written: 0,
            values: [None; GPRS],
            fp_frame: 0,
            escaped: false,
        }
    }
}

fn field(insn: u32, shift: u32) -> u64 {
    u64::from((insn >> shift) & 31)
}

/// Sign-extends the `bits`-wide field at bit 10 (Vol. 1 §1.2, si12, si14 and si16).
fn signed(insn: u32, bits: u32) -> i64 {
    i64::from(((insn << (22 - bits)) as i32) >> (32 - bits))
}

impl Frame {
    /// Scans `[start, pc)`. An explicit accessor stop during the scan is an
    /// error; any other failure means the frame is unknown.
    fn scan(memory: &dyn MemoryAccess, start: u64, pc: u64) -> Result<Option<Self>, UnwindError> {
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): An explicit stop
        // from access_mem while scanning ends the walk, as described at `procedure_start`.
        let watch = StopWatch::new(memory);
        let frame = Self::scan_with(&watch, start, pc);
        watch.result()?;
        Ok(frame)
    }

    fn scan_with(memory: &dyn MemoryAccess, start: u64, pc: u64) -> Option<Self> {
        // Vol. 1 §2.1.6: instruction words are little-endian.
        if !(start | pc).is_multiple_of(INSN_BYTES) || pc.checked_sub(start)? > MAX_SCAN_BYTES {
            return None;
        }
        let mut frame = Self::default();
        let mut buf = [0; 128];
        let mut addr = start;
        while addr < pc {
            let len = buf.len().min((pc - addr) as usize);
            memory.read_bytes(addr, &mut buf[..len]).ok()?;
            for &bytes in buf[..len].as_chunks::<4>().0 {
                frame.step(u32::from_le_bytes(bytes))?;
            }
            addr += len as u64;
        }
        Some(frame)
    }

    fn adjust(&mut self, delta: i64) -> Option<()> {
        let depth = self.depth.checked_add_signed(delta.checked_neg()?)?;
        // SP must stay representable as a signed frame offset even
        // across a temporary allocation that is later undone.
        i64::try_from(depth).ok()?;
        self.depth = depth;
        // A live save must not refer to storage the procedure released.
        if delta > 0 && self.saved.iter().flatten().any(|&slot| slot > self.depth) {
            return None;
        }
        Some(())
    }

    fn write(&mut self, reg: u64) -> Option<()> {
        // A write to sp other than a tracked adjustment replaces the stack base.
        if reg == SP {
            return None;
        }
        if tracked(reg) {
            self.written |= 1 << reg;
        }
        if let Some(value) = self.values.get_mut(reg as usize) {
            *value = None;
        }
        if let Some(fp) = reg.checked_sub(F0) {
            self.fp_frame &= !(1 << fp);
        }
        Some(())
    }

    /// Writes rd with a value computed from `sources`: `exact` if known,
    /// otherwise a possible frame address if any source may point into the frame.
    fn derive(&mut self, rd: u64, sources: &[u64], exact: Option<Value>) -> Option<()> {
        let maybe = sources.iter().any(|&reg| self.points_into_frame(reg));
        self.set(rd, exact.or(maybe.then_some(Value::Maybe)))
    }

    /// Writes rd with a value the scan may know.
    fn set(&mut self, rd: u64, value: Option<Value>) -> Option<()> {
        self.write(rd)?;
        if rd != 0 {
            self.values[rd as usize] = value;
        }
        Some(())
    }

    fn value(&self, reg: u64) -> Option<Value> {
        // PCS "General-purpose registers": r0 is always zero.
        match reg {
            0 => Some(Value::Const(0)),
            SP => Some(Value::Frame(-i64::try_from(self.depth).ok()?)),
            _ => self.values[reg as usize],
        }
    }

    /// The offset from sp of an address `imm` past `base`: `Some(None)` when
    /// `base` does not point into the frame, and `None` when it may but the
    /// offset is unknown.
    fn frame_offset(&self, base: u64, imm: i64) -> Option<Option<i64>> {
        match self.value(base) {
            Some(Value::Frame(offset)) => {
                let depth = i64::try_from(self.depth).ok()?;
                Some(Some(offset.checked_add(depth)?.checked_add(imm)?))
            }
            Some(Value::Maybe) => None,
            _ => Some(None),
        }
    }

    /// A call, SYSCALL or BREAK may replace every register the PCS does not
    /// preserve: a0–a7, t0–t8 and r21. A frame address in one of them may
    /// survive or move. PCS "Parameter passing": a0–a7 and fa0–fa7 pass
    /// arguments, and a0–a1 and fa0–fa1 return values, so once a frame
    /// address was passed or stored, any of those may hold one afterwards.
    /// GCC also passes a nested function's static chain in t8 (r20); LLVM's
    /// fastcc passes no arguments in other temporaries.
    fn clobber(&mut self) {
        if (4..=11)
            .chain(20..=20)
            .any(|reg| self.points_into_frame(reg))
            || self.fp_frame & 0xff != 0
        {
            self.escaped = true;
        }
        for value in &mut self.values[4..=21] {
            *value = match value {
                Some(Value::Frame(_) | Value::Maybe) => Some(Value::Maybe),
                _ => None,
            };
        }
        if self.escaped {
            self.values[4] = Some(Value::Maybe);
            self.values[5] = Some(Value::Maybe);
            self.fp_frame |= 0b11;
        }
    }

    /// Notes a store of the register with DWARF number `source`, which may
    /// make a frame address reachable from a callee.
    fn escape(&mut self, source: u64) {
        let frame = match source.checked_sub(F0) {
            Some(fp) => self.fp_frame & (1 << fp) != 0,
            None => self.points_into_frame(source),
        };
        if frame {
            self.escaped = true;
        }
    }

    fn call(&mut self) -> Option<()> {
        self.clobber();
        self.write(RA)
    }

    /// A store of `width` bytes at `imm(base)`, where `base` holds a frame
    /// address.
    fn store_at(&mut self, source: Option<u64>, base: u64, imm: i64, width: u64) -> Option<()> {
        let offset = self.frame_offset(base, imm)??;
        self.store(source, offset, width)
    }

    fn points_into_frame(&self, reg: u64) -> bool {
        matches!(self.value(reg), Some(Value::Frame(_) | Value::Maybe))
    }

    /// A store of `width` bytes at `offset` from sp. `source` is the DWARF
    /// number of the stored register. The first doubleword store of a
    /// tracked register that still holds its entry value records its save;
    /// storing that value again to the same slot changes nothing. No other
    /// store may overwrite or tear a save, and the procedure owns nothing
    /// below sp (PCS "The stack").
    fn store(&mut self, source: Option<u64>, offset: i64, width: u64) -> Option<()> {
        if offset < 0 {
            return None;
        }
        if let Some(source) = source {
            self.escape(source);
        }
        let unchanged =
            source.filter(|&reg| tracked(reg) && width == WORD && self.written & (1 << reg) == 0);
        let distance = i128::from(self.depth) - i128::from(offset);
        let start = i128::from(offset);
        let end = start + i128::from(width);
        for (reg, slot) in self.saved.iter().enumerate() {
            let Some(saved) = *slot else { continue };
            let at = i128::from(self.depth) - i128::from(saved);
            let disjoint = end <= at || at + i128::from(WORD) <= start;
            let same = unchanged == Some(reg as u64) && i128::from(saved) == distance;
            if !disjoint && !same {
                return None;
            }
        }
        if let Some(reg) = unchanged
            && self.saved[reg as usize].is_none()
        {
            let distance = u64::try_from(distance).ok()?;
            if distance < WORD {
                return None;
            }
            self.saved[reg as usize] = Some(distance);
        }
        Some(())
    }

    /// A doubleword load from `offset` past sp. Reloading a register from
    /// its own save restores its entry value, as in an epilogue, and ends the
    /// save. A load from elsewhere leaves the save in place.
    fn load(&mut self, reg: u64, offset: i64) -> Option<()> {
        let distance = i128::from(self.depth) - i128::from(offset);
        let own = self.saved[reg as usize].is_some_and(|slot| i128::from(slot) == distance);
        self.write(reg)?;
        if own {
            self.saved[reg as usize] = None;
            self.written &= !(1 << reg);
        }
        Some(())
    }

    fn step(&mut self, insn: u32) -> Option<()> {
        // Vol. 1 §1.2: rd is bits 4:0, rj is bits 9:5 and rk is bits 14:10.
        let rd = field(insn, 0);
        let rj = field(insn, 5);
        let rk = field(insn, 10);
        let si12 = signed(insn, 12);
        match insn >> 22 {
            // §2.2.1.2 ADDI.D: sp adjustments, and known constants and frame
            // addresses such as `addi.d fp, sp, N`.
            0x00b if rd == SP && rj == SP => return self.adjust(si12),
            0x00b => {
                let value = match self.value(rj) {
                    Some(Value::Const(c)) => Some(Value::Const(c.wrapping_add_signed(si12))),
                    Some(Value::Frame(o)) => o.checked_add(si12).map(Value::Frame),
                    _ => None,
                };
                return self.derive(rd, &[rj], value);
            }
            // §2.2.1.9 ORI with a zero-extended ui12. ORI rd, rj, 0 copies rj.
            0x00e => {
                let ui12 = u64::from((insn >> 10) & 0xfff);
                let value = match self.value(rj) {
                    Some(Value::Const(c)) => Some(Value::Const(c | ui12)),
                    value if ui12 == 0 => value,
                    _ => None,
                };
                return self.derive(rd, &[rj], value);
            }
            _ => {}
        }
        // §2.2.1.4 LU12I.W: si20 in bits 24:5, shifted and sign-extended.
        if insn >> 25 == 0b000_1010 {
            let value = i64::from(((insn >> 5) << 12) as i32);
            return self.set(rd, Some(Value::Const(value as u64)));
        }
        match insn & 0xffff_8000 {
            // §2.2.1.1 ADD.D and SUB.D: sp may move by a known constant, as in
            // large frames built with LU12I.W and ORI.
            0x0010_8000 | 0x0011_8000 => {
                let sub = insn & 0xffff_8000 == 0x0011_8000;
                let (a, b) = (self.value(rj), self.value(rk));
                if rd == SP {
                    let delta = match (rj, b, a, sub) {
                        (SP, Some(Value::Const(c)), _, false) => c as i64,
                        (SP, Some(Value::Const(c)), _, true) => (c as i64).checked_neg()?,
                        (_, _, Some(Value::Const(c)), false) if rk == SP => c as i64,
                        _ => return None,
                    };
                    return self.adjust(delta);
                }
                let value = match (a, b, sub) {
                    (Some(Value::Const(x)), Some(Value::Const(y)), false) => {
                        Some(Value::Const(x.wrapping_add(y)))
                    }
                    (Some(Value::Const(x)), Some(Value::Const(y)), true) => {
                        Some(Value::Const(x.wrapping_sub(y)))
                    }
                    (Some(Value::Frame(o)), Some(Value::Const(c)), false)
                    | (Some(Value::Const(c)), Some(Value::Frame(o)), false) => {
                        o.checked_add(c as i64).map(Value::Frame)
                    }
                    (Some(Value::Frame(o)), Some(Value::Const(c)), true) => {
                        o.checked_sub(c as i64).map(Value::Frame)
                    }
                    _ => None,
                };
                return self.derive(rd, &[rj, rk], value);
            }
            // §2.2.1.8 OR, including MOVE (OR rd, rj, zero).
            0x0015_0000 => {
                let value = match (self.value(rj), self.value(rk)) {
                    (Some(Value::Const(x)), Some(Value::Const(y))) => Some(Value::Const(x | y)),
                    (value, Some(Value::Const(0))) | (Some(Value::Const(0)), value) => value,
                    (a, b) if a == b => a,
                    _ => None,
                };
                return self.derive(rd, &[rj, rk], value);
            }
            _ => {}
        }
        // §2.2.5.1 LD.D and ST.{B/H/W/D} with si12, §3.2.6.1 FLD.D and
        // FST.{S/D}, through sp or a register known to point into the frame.
        // A load at an unknown offset only writes its destination.
        let op = insn >> 22;
        if matches!(op, 0x0a3..=0x0a7 | 0x0ad..=0x0af) {
            let reg = if op >= 0x0ad { F0 + rd } else { rd };
            match self.frame_offset(rj, si12) {
                Some(Some(offset)) => {
                    return match op {
                        0x0a3 | 0x0ae => self.load(reg, offset),
                        0x0ad => self.store(Some(reg), offset, 4),
                        _ => self.store(Some(reg), offset, 1 << (op & 3)),
                    };
                }
                None if matches!(op, 0x0a3 | 0x0ae) => return self.write(reg),
                None => return None,
                Some(None) => {}
            }
        }
        // §2.2.5.3 LDPTR.D and STPTR.{W/D} scale si14 by four.
        let op = insn >> 24;
        if matches!(op, 0x25..=0x27) {
            match self.frame_offset(rj, signed(insn, 14) << 2) {
                Some(Some(offset)) if op == 0x26 => return self.load(rd, offset),
                Some(Some(offset)) => return self.store(Some(rd), offset, 4 << ((op >> 1) & 1)),
                None if op == 0x26 => return self.write(rd),
                None => return None,
                Some(None) => {}
            }
        }
        // §§2.2.10.1 and 2.2.10.2 SYSCALL and BREAK: the kernel or a debugger may change
        // the registers the PCS does not preserve, as a call does.
        if matches!(insn & 0xffff_8000, 0x002a_0000 | 0x002b_0000) {
            self.clobber();
            return Some(());
        }
        // §§2.2.5.2 and 3.2.6.2: LDX.D and FLDX.D use the same sum as
        // indexed stores. Resolve both operands before writing rd.
        let op = insn & 0xffff_8000;
        if matches!(op, 0x380c_0000 | 0x3834_0000) {
            let reg = if op == 0x380c_0000 { rd } else { F0 + rd };
            let (base, index) = match (self.value(rj), self.value(rk)) {
                (Some(Value::Frame(_)), Some(Value::Const(c))) => (rj, c),
                (Some(Value::Const(c)), Some(Value::Frame(_))) => (rk, c),
                _ => return self.write(reg),
            };
            return self.load(reg, self.frame_offset(base, index as i64)??);
        }
        // §§2.2.5.2 and 3.2.6.2 STX.{B/H/W/D} and FSTX.{S/D} store at rj + rk,
        // which clang uses with a constant index for large frames.
        let width = match insn & 0xffff_8000 {
            0x3810_0000 => Some((Some(rd), 1)),
            0x3814_0000 => Some((Some(rd), 2)),
            0x3818_0000 => Some((Some(rd), 4)),
            0x381c_0000 => Some((Some(rd), WORD)),
            0x3838_0000 => Some((Some(F0 + rd), 4)),
            0x383c_0000 => Some((Some(F0 + rd), WORD)),
            _ => None,
        };
        if let Some((source, width)) = width {
            if let Some(source) = source {
                self.escape(source);
            }
            return match (self.value(rj), self.value(rk)) {
                (Some(Value::Frame(_)), Some(Value::Const(c))) => {
                    self.store_at(source, rj, c as i64, width)
                }
                (Some(Value::Const(c)), Some(Value::Frame(_))) => {
                    self.store_at(source, rk, c as i64, width)
                }
                _ if self.points_into_frame(rj) || self.points_into_frame(rk) => None,
                _ => Some(()),
            };
        }
        match insn >> 26 {
            // §2.2.1.2 ADDU16I.D sp, sp, si16 adds si16 << 16.
            0x04 if rd == SP && rj == SP => return self.adjust(signed(insn, 16) << 16),
            // §§2.2.4.4 and 2.2.4.5: BL and JIRL with rd = ra are calls,
            // which return to the next instruction with ra and the other
            // registers that are not preserved (PCS) replaced.
            0x15 => return self.call(),
            0x13 if rd == RA => return self.call(),
            // §2.2.4: any other branch or jump has no unique continuation.
            0x10..=0x1b => return None,
            _ => {}
        }
        let Some(&(_, _, effects, width)) = ENCODINGS
            .iter()
            .find(|&&(mask, value, _, _)| insn & mask == value)
        else {
            // DEVIATION(loongarch64-prologue-scan, LoongArch PCS "The stack"): An instruction
            // outside the LA64 base ISA of Vol. 1, such as an LSX, LASX or LBT instruction,
            // stops the scan, as described in `Cursor::step_without_info`.
            return None;
        };
        // §§2.2.6 and 2.2.7: atomics, SC and the bounds-checked stores write
        // `width` bytes at rj (SC.{W/D} at rj + si14 * 4). Through a known
        // frame address, check that span against the saves; through a
        // possible one, or as an index, it may hit a save.
        if effects & WRITES_MEMORY != 0 {
            if effects & INDEXED != 0 && self.points_into_frame(rk) {
                return None;
            }
            for (flag, source) in [(STORES_RD, rd), (STORES_RK, rk), (STORES_FD, F0 + rd)] {
                if effects & flag != 0 {
                    self.escape(source);
                }
            }
            let imm = if matches!(insn >> 24, 0x21 | 0x23) {
                signed(insn, 14) << 2
            } else {
                0
            };
            if let Some(offset) = self.frame_offset(rj, imm)? {
                self.store(None, offset, u64::from(width))?;
            }
        }
        // A result computed from a possible frame address may be one, in a
        // general-purpose or, through §3.2.4 moves such as MOVGR2FR.D,
        // FMOV.D, FSEL and MOVFR2GR.D, a floating-point register.
        let fp_frame = self.fp_frame;
        let fp = |reg: u64| fp_frame & (1 << reg) != 0;
        let fa = field(insn, 15);
        let computed = (effects & FROM_RJ != 0 && self.points_into_frame(rj))
            || (effects & FROM_RK != 0 && self.points_into_frame(rk))
            || (effects & FROM_FJ != 0 && fp(rj))
            || (effects & FROM_FK != 0 && fp(rk))
            || (effects & FROM_FA != 0 && fp(fa));
        if effects & WRITES_RD != 0 {
            let keeps = effects & FROM_DEST != 0 && self.points_into_frame(rd);
            self.set(rd, (computed || keeps).then_some(Value::Maybe))?;
        }
        if effects & WRITES_RJ != 0 {
            self.write(rj)?;
        }
        if effects & WRITES_FD != 0 {
            let keeps = effects & FROM_DEST != 0 && fp(rd);
            self.write(F0 + rd)?;
            self.fp_frame |= u32::from(computed || keeps) << rd;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::{F0, Frame};
    use reunwind_core::SliceMemory;

    #[test]
    fn floating_point_saves_are_tracked() {
        // ADDI.D sp,sp,-16; ST.D ra,sp,0; FST.D fs0,sp,8; FMOV.D fs0,fa0
        // (LoongArch Reference Manual Volume 1 §§2.2.5.1 and 3.2.6.1).
        let mut code = [0; 16];
        for (bytes, insn) in code.as_chunks_mut::<4>().0.iter_mut().zip([
            0x02ffc063u32,
            0x29c00061,
            0x2bc02078,
            0x01149818,
        ]) {
            *bytes = insn.to_le_bytes();
        }
        let frame = Frame::scan(&SliceMemory::new(0x1000, &code), 0x1000, 0x1010)
            .unwrap()
            .unwrap();
        let fs0 = F0 + 24;
        assert_eq!(frame.saved[fs0 as usize], Some(8));
        assert_ne!(frame.written & (1 << fs0), 0);
    }
}
