// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Straight-line RV64GC frame recovery when no DWARF row is available.
//! Instruction references are to the 20260120 RISC-V Unprivileged ISA.

use super::{
    Cursor, FP, MemoryAccess, NUM_GPRS, RA, RegisterLocation, RegisterReader, S1, S2, S11, SP, T0,
    UnwindError, WORD_SIZE, ZERO,
};
use reunwind_core::StopWatch;

// Bound the work on a signal stack and the number of remote memory reads.
// Matches the unw_step fallback at the pinned libunwind ABI (85558977, #1061).
const MAX_SCAN_BYTES: u64 = 4096;

// Bound a save routine reached through the alternate link register. The
// millicode save routines in GCC's libgcc and LLVM's compiler-rt run at most
// 26 instructions, including the jumps that share their store sequences.
const MAX_HELPER_INSNS: usize = 64;

#[derive(Default)]
struct Frame {
    // Distances below the entry SP (CFA, psABI Frame Pointer Convention). A later
    // allocation changes the depth but leaves earlier saves in place.
    depth: u64,
    saved: [Option<u64>; NUM_GPRS],
    // t0 after an immediately preceding AUIPC t0, for a far call through t0.
    far_link: Option<u64>,
    // A procedure calls at most one save routine, from its prologue.
    helper_called: bool,
    // Tracked registers that no longer hold their entry values.
    written: u32,
    // Integer registers other than sp that may point into the frame.
    bases: [Option<Base>; NUM_GPRS],
    // Integer registers known to hold a constant, such as a frame size built
    // with LUI and ADDI before `sub sp, sp, a1`.
    values: [Option<u64>; NUM_GPRS],
    // A frame address was passed to a callee or stored to memory, so a later
    // call or ECALL may return it.
    escaped: bool,
}

/// Where a register may point.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    /// The entry SP (CFA) plus an offset, as for `addi s0, sp, N`.
    Frame(i64),
    /// Somewhere in or near the frame, at an unknown offset.
    Maybe,
}

/// A call may change ra, t0–t6 and a0–a7 (RISC-V psABI, Integer Register Convention).
const fn clobbered(reg: usize) -> bool {
    matches!(reg, 1 | 5..=7 | 10..=17 | 28..=31)
}

/// x1 carries the return address and calls preserve s0–s11
/// (RISC-V psABI, Integer Register Convention).
const fn tracked(reg: u64) -> bool {
    matches!(reg, RA | FP | S1 | S2..=S11)
}

// How a save routine continues after one instruction.
enum Flow {
    Next,
    Jump(i64),
    Return,
}

/// Reads one little-endian instruction parcel (RISC-V Unprivileged ISA §1.5).
fn read_parcel(memory: &dyn MemoryAccess, addr: u64) -> Option<u16> {
    let mut bytes = [0; 2];
    memory.read_bytes(addr, &mut bytes).ok()?;
    Some(u16::from_le_bytes(bytes))
}

/// The JAL offset imm[20|10:1|11|19:12] in bits 31:12 (RISC-V Unprivileged ISA §2.5.1).
fn jal_offset(insn: u32) -> i64 {
    i64::from(((insn as i32) >> 11) & !0xf_ffff)
        | i64::from(insn & 0xf_f000)
        | i64::from((insn >> 9) & 0x800)
        | i64::from((insn >> 20) & 0x7fe)
}

/// The C.J offset imm[11|4|9:8|10|6|7|3:1|5] in bits 12:2 (RISC-V Unprivileged ISA §28.4).
fn c_j_offset(insn: u16) -> i64 {
    let i = u32::from(insn);
    let offset = ((i >> 1) & 0x800)
        | ((i >> 7) & 0x10)
        | ((i >> 1) & 0x300)
        | ((i << 2) & 0x400)
        | ((i >> 1) & 0x40)
        | ((i << 1) & 0x80)
        | ((i >> 2) & 0xe)
        | ((i << 3) & 0x20);
    i64::from(((offset << 20) as i32) >> 20)
}

/// C.LW and C.SW uimm[5:3|2|6] (RISC-V Unprivileged ISA §28.3.2).
fn c_word_offset(insn: u16) -> u16 {
    ((insn >> 7) & 0x38) | ((insn >> 4) & 0x4) | ((insn << 1) & 0x40)
}

/// C.LD, C.SD and C.FSD uimm[5:3|7:6] (RISC-V Unprivileged ISA §28.3.2).
fn c_double_offset(insn: u16) -> u16 {
    ((insn >> 7) & 0x38) | ((insn << 1) & 0xc0)
}

/// The C.ADDI16SP adjustment nzimm[9|4|6|8:7|5] (RISC-V Unprivileged ISA §28.5.2).
fn c_addi16sp_delta(insn: u16) -> i64 {
    let sign = i64::from((insn as i16) << 3 >> 15);
    (sign << 9)
        | i64::from(
            ((insn & 0x40) >> 2) | ((insn & 0x20) << 1) | ((insn & 0x18) << 4) | ((insn & 4) << 3),
        )
}

impl Frame {
    /// Scans `[addr, pc)`. An explicit accessor stop during the scan is an
    /// error; any other failure means the frame is unknown.
    fn scan(memory: &dyn MemoryAccess, addr: u64, pc: u64) -> Result<Option<Self>, UnwindError> {
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): An explicit stop
        // from access_mem while scanning ends the walk, as described at `procedure_start`.
        let watch = StopWatch::new(memory);
        let frame = Self::scan_with(&watch, addr, pc);
        watch.result()?;
        Ok(frame)
    }

    fn scan_with(memory: &dyn MemoryAccess, mut addr: u64, pc: u64) -> Option<Self> {
        // §1.5: 16-bit little-endian parcels, low parcel first. Read only
        // complete instructions that precede the PC, even at a page boundary.
        if (addr | pc) & 1 != 0 || pc.checked_sub(addr)? > MAX_SCAN_BYTES {
            return None;
        }
        let mut frame = Self::default();
        // Batch fault-checked local reads without putting the entire scan on
        // the signal stack. A 32-bit instruction can straddle two batches.
        let mut buf = [0; 128];
        let mut pending = None;
        while addr < pc {
            let len = buf.len().min((pc - addr) as usize);
            memory.read_bytes(addr, &mut buf[..len]).ok()?;
            for (index, &bytes) in buf[..len].as_chunks::<2>().0.iter().enumerate() {
                let parcel = u16::from_le_bytes(bytes);
                let at = addr + 2 * index as u64;
                if let Some((start, low)) = pending.take() {
                    frame.standard(memory, start, low | (u32::from(parcel) << 16))?;
                } else if parcel & 3 != 3 {
                    frame.far_link = None;
                    frame.compressed(parcel)?;
                } else if parcel & 0x1f != 0x1f {
                    pending = Some((at, u32::from(parcel)));
                } else {
                    // DEVIATION(riscv-prologue-unknown-insn, RISC-V Unprivileged ISA 20260120 ch. 36): Stop
                    // the scan at any instruction outside the RV64GCV subset modeled here, such as
                    // a custom or reserved opcode or one longer than 32 bits, whose effect on sp
                    // and the saved registers is unknown. libunwind skips such an instruction and
                    // applies the adjustments it recognized around it. Interop impact: here the
                    // fallback keeps the sampled SP and consumes the live ra, which holds the
                    // caller only until the procedure's first ordinary call; after it, the next
                    // frame repeats the procedure at the call's return site. libunwind continues
                    // with an SP that is wrong if the skipped instruction changed sp, and misses
                    // saves made by vendor instructions such as paired stores.
                    // Why: the scan added in commit 85558977 cancels only on branches, jumps and
                    // the standard writes to sp that it lists.
                    return None;
                }
            }
            addr += len as u64;
        }
        pending.is_none().then_some(frame)
    }

    fn adjust(&mut self, delta: i64) -> Option<()> {
        let depth = self.depth.checked_add_signed(delta.checked_neg()?)?;
        // Keep depth representable as a signed frame offset so `base(SP)` never overflows
        // and silently turns a stack pointer into a non-frame base.
        if i64::try_from(depth).is_err() {
            return None;
        }
        self.depth = depth;
        // A live save must not refer to storage the procedure released.
        if delta > 0 && self.saved.iter().flatten().any(|&slot| slot > self.depth) {
            return None;
        }
        Some(())
    }

    /// Records a write to an integer register. Any write to sp other than a
    /// tracked adjustment replaces the stack base.
    fn write(&mut self, reg: u64) -> Option<()> {
        if reg == SP {
            return None;
        }
        if tracked(reg) {
            self.written |= 1 << reg;
        }
        self.bases[reg as usize] = None;
        self.values[reg as usize] = None;
        Some(())
    }

    /// The constant in `reg`, if known. x0 is hardwired to zero (§2.1).
    fn value(&self, reg: u64) -> Option<u64> {
        match reg {
            0 => Some(0),
            _ => self.values[reg as usize],
        }
    }

    /// Records the constant just written to rd. Writes to x0 are discarded.
    fn set_constant(&mut self, rd: u64, value: Option<u64>) -> Option<()> {
        if rd != 0 {
            self.values[rd as usize] = value;
        }
        Some(())
    }

    /// Adjusts sp by a register holding a known constant, as for
    /// `add sp, sp, a1` (`negate` for `sub sp, sp, a1`).
    fn adjust_by(&mut self, reg: u64, negate: bool) -> Option<()> {
        let delta = self.value(reg)? as i64;
        self.adjust(if negate { delta.checked_neg()? } else { delta })
    }

    fn base(&self, reg: u64) -> Option<Base> {
        match reg {
            SP => Some(Base::Frame(-i64::try_from(self.depth).ok()?)),
            0 => None,
            _ => self.bases[reg as usize],
        }
    }

    /// Writes rd with a value derived from `sources`: an exact frame address
    /// if known, otherwise a possible one if any source may point into the frame.
    fn derive(&mut self, rd: u64, sources: &[u64], exact: Option<Base>) -> Option<()> {
        let maybe = sources.iter().any(|&reg| self.base(reg).is_some());
        self.write(rd)?;
        if rd != 0 {
            self.bases[rd as usize] = exact.or(maybe.then_some(Base::Maybe));
        }
        Some(())
    }

    /// `base + imm`, where `base` may point into the frame.
    fn offset(&self, base: u64, imm: i64) -> Option<Base> {
        match self.base(base)? {
            Base::Frame(offset) => Some(offset.checked_add(imm).map_or(Base::Maybe, Base::Frame)),
            Base::Maybe => Some(Base::Maybe),
        }
    }

    /// The sp-relative offset of `imm(base)`: `Ok(None)` when `base` does not
    /// point into the frame, `Err(())` when it may but the offset is unknown.
    fn frame_offset(&self, base: u64, imm: i64) -> Result<Option<i64>, ()> {
        match self.offset(base, imm) {
            None => Ok(None),
            Some(Base::Maybe) => Err(()),
            Some(Base::Frame(offset)) => {
                let depth = i64::try_from(self.depth).map_err(|_| ())?;
                offset.checked_add(depth).map(Some).ok_or(())
            }
        }
    }

    /// A store of `width` bytes at `imm(base)`.
    fn store_at(&mut self, source: Option<u64>, base: u64, imm: i64, width: u64) -> Option<()> {
        self.escape(source);
        match self.frame_offset(base, imm).ok()? {
            Some(offset) => self.store(source, offset, width),
            None => Some(()),
        }
    }

    /// A load into rd from `imm(base)`.
    fn load_at(&mut self, rd: u64, base: u64, imm: i64, doubleword: bool) -> Option<()> {
        match self.frame_offset(base, imm) {
            Ok(Some(offset)) if doubleword && rd != 0 => self.reload(rd, offset),
            _ => self.write(rd),
        }
    }

    /// Notes a store of `source`, which may make a frame address reachable
    /// from a callee.
    fn escape(&mut self, source: Option<u64>) {
        if source.is_some_and(|reg| self.base(reg).is_some()) {
            self.escaped = true;
        }
    }

    /// A call or ECALL may change the registers the psABI does not preserve;
    /// a frame address held in one may survive or move. Under the RISC-V psABI
    /// Integer Calling Convention, a0–a7 pass arguments and a0–a1 return values, so once a frame address
    /// was passed or stored, a0 and a1 may hold one afterwards. GCC and LLVM
    /// also pass a nested function's static chain in t2, and LLVM's fastcc
    /// passes arguments 9–12 in t3–t6. A frame address left in t0, t1 or ra
    /// is not passed.
    fn clobber(&mut self) {
        if (7..=7)
            .chain(10..=17)
            .chain(28..=31)
            .any(|reg| self.bases[reg].is_some())
        {
            self.escaped = true;
        }
        for (reg, base) in self.bases.iter_mut().enumerate() {
            if clobbered(reg) && base.is_some() {
                *base = Some(Base::Maybe);
            }
        }
        for (reg, value) in self.values.iter_mut().enumerate() {
            if clobbered(reg) {
                *value = None;
            }
        }
        if self.escaped {
            self.bases[10] = Some(Base::Maybe);
            self.bases[11] = Some(Base::Maybe);
        }
    }

    /// Applies a store of `width` bytes at `offset` from sp. `source` names
    /// the integer register stored, if any. The first doubleword store of a
    /// tracked register that still holds its entry value records its save.
    /// Storing that value again to the same slot changes nothing. No other
    /// store may overwrite or tear a save.
    fn store(&mut self, source: Option<u64>, offset: i64, width: u64) -> Option<()> {
        // DEVIATION(riscv-prologue-store-tracking, RISC-V Unprivileged ISA 20260120 §2.6): Record a save
        // only for the first SP-relative SD of a register that still holds its value from procedure
        // entry. Stop the scan when any later store overwrites or tears a save with another value,
        // or stores below sp. A load ends a save only when it reloads the register from that save.
        // libunwind takes the last SP-relative SD of ra or s0–s11 as its save, whatever the
        // register then held, ends a save at any SP-relative LD of the register, and ignores other
        // stores. Interop impact: where a procedure spills a modified s-register or a copy of ra to
        // a local, loads a stack argument into an s-register, or overwrites a save slot, libunwind
        // reports a local or the live register as the caller's value; here the original save stays
        // or the walk falls back to the live ra.
        // Why: the scan added in commit 85558977 tracks only SD and LD of the saved registers.
        // RISC-V psABI, Integer Calling Convention. Code cannot rely on data below sp surviving.
        if offset < 0 {
            return None;
        }
        self.escape(source);
        let unchanged = source.filter(|&reg| {
            tracked(reg) && width == u64::from(WORD_SIZE) && self.written & (1 << reg) == 0
        });
        let distance = i128::from(self.depth) - i128::from(offset);
        let start = i128::from(offset);
        let end = start + i128::from(width);
        for (reg, slot) in self.saved.iter().enumerate() {
            let Some(saved) = *slot else { continue };
            // The save occupies [depth - saved, depth - saved + 8) from sp.
            let at = i128::from(self.depth) - i128::from(saved);
            let disjoint = end <= at || at + i128::from(WORD_SIZE) <= start;
            let same = unchanged == Some(reg as u64) && i128::from(saved) == distance;
            if !disjoint && !same {
                return None;
            }
        }
        if let Some(reg) = unchanged
            && self.saved[reg as usize].is_none()
        {
            let distance = u64::try_from(distance).ok()?;
            if distance < u64::from(WORD_SIZE) {
                return None;
            }
            self.saved[reg as usize] = Some(distance);
        }
        Some(())
    }

    /// A save routine may store only tracked registers that still hold their
    /// entry values, as doublewords within the frame.
    fn helper_save(&mut self, reg: u64, offset: i64) -> Option<Flow> {
        if !tracked(reg) || self.written & (1 << reg) != 0 {
            return None;
        }
        self.store(Some(reg), offset, u64::from(WORD_SIZE))?;
        Some(Flow::Next)
    }

    /// Records a value a save routine writes to rd, computed from `sources`.
    /// Under the RISC-V psABI Integer Register Convention, only temporaries and arguments (t1–t6, a0–a7)
    /// are free to change. The routine must leave sp to the tracked
    /// adjustments, t0 as its return address (RISC-V Unprivileged ISA §2.5.1),
    /// and ra, gp, tp and s0–s11 alone so that their saves hold the caller's
    /// values. A result computed from a frame address may point into the frame.
    fn set_value(
        &mut self,
        values: &mut [Option<u64>; NUM_GPRS],
        rd: u64,
        value: Option<u64>,
        sources: &[u64],
    ) -> Option<Flow> {
        match rd {
            // A write to x0 is a HINT with no architectural effect (§2.9).
            0 => Some(Flow::Next),
            6 | 7 | 10..=17 | 28..=31 => {
                values[rd as usize] = value;
                let maybe = sources.iter().any(|&reg| self.base(reg).is_some());
                self.bases[rd as usize] = maybe.then_some(Base::Maybe);
                Some(Flow::Next)
            }
            _ => None,
        }
    }

    fn reload(&mut self, reg: u64, offset: i64) -> Option<()> {
        // A load into sp replaces the stack base. Reloading a register from
        // its own save restores its entry value, as in an epilogue, and ends
        // the save. A load from elsewhere, such as a stack argument, leaves
        // the save in place.
        let distance = i128::from(self.depth) - i128::from(offset);
        let own = self.saved[reg as usize].is_some_and(|slot| i128::from(slot) == distance);
        self.write(reg)?;
        if own {
            self.saved[reg as usize] = None;
            self.written &= !(1 << reg);
        }
        Some(())
    }

    /// Follows a routine called through t0 from `addr` until it returns
    /// through t0 (RISC-V Unprivileged ISA §2.5.1). Only straight-line stack
    /// adjustments, saves, constants and forward or backward plain jumps are
    /// accepted, so the routine's effect on the frame is known exactly.
    fn helper(&mut self, memory: &dyn MemoryAccess, mut addr: u64) -> Option<()> {
        if core::mem::replace(&mut self.helper_called, true) {
            return None;
        }
        // The routine starts with the caller's constants and returns its own.
        let mut values = self.values;
        values[ZERO] = Some(0);
        for _ in 0..MAX_HELPER_INSNS {
            // §1.5: instructions are aligned to 16-bit parcels.
            if addr & 1 != 0 {
                return None;
            }
            let low = read_parcel(memory, addr)?;
            let (flow, len) = if low & 3 != 3 {
                (self.helper_compressed(&mut values, low)?, 2)
            } else if low & 0x1f != 0x1f {
                let high = read_parcel(memory, addr.checked_add(2)?)?;
                let insn = u32::from(low) | (u32::from(high) << 16);
                (self.helper_standard(&mut values, insn)?, 4)
            } else {
                return None;
            };
            addr = match flow {
                Flow::Next => addr.checked_add(len)?,
                Flow::Jump(offset) => addr.checked_add_signed(offset)?,
                Flow::Return => {
                    values[ZERO] = None;
                    self.values = values;
                    return Some(());
                }
            };
        }
        None
    }

    fn helper_standard(&mut self, values: &mut [Option<u64>; NUM_GPRS], insn: u32) -> Option<Flow> {
        // §§2.4–2.6, 4.2 and ch. 36, with the field layout of `standard`.
        let rd = u64::from((insn >> 7) & 31);
        let rs1 = u64::from((insn >> 15) & 31);
        let rs2 = u64::from((insn >> 20) & 31);
        let imm = i64::from(insn as i32 >> 20);
        let value = |reg: u64| values[reg as usize];
        match (insn & 0x7f, (insn >> 12) & 7) {
            // §2.4.1 ADDI, including LI and MV.
            (0x13, 0) if rd == SP && rs1 == SP => self.adjust(imm).map(|()| Flow::Next),
            (0x13, 0) => {
                let sum = value(rs1).map(|v| v.wrapping_add_signed(imm));
                self.set_value(values, rd, sum, &[rs1])
            }
            // §4.2.1 SLLI with a six-bit shift amount.
            (0x13, 1) if insn >> 26 == 0 => {
                let shifted = value(rs1).map(|v| v << ((insn >> 20) & 63));
                self.set_value(values, rd, shifted, &[rs1])
            }
            // §2.4.2 ADD. A known constant can adjust sp.
            (0x33, 0) if insn >> 25 == 0 => {
                if rd == SP {
                    let delta = match (rs1, rs2) {
                        (SP, SP) => None,
                        (SP, other) | (other, SP) => value(other),
                        _ => None,
                    }?;
                    self.adjust(delta as i64).map(|()| Flow::Next)
                } else {
                    let sum = value(rs1).zip(value(rs2)).map(|(a, b)| a.wrapping_add(b));
                    self.set_value(values, rd, sum, &[rs1, rs2])
                }
            }
            // §4.3 SD to the frame.
            (0x23, 3) if rs1 == SP => self.helper_save(rs2, (imm & !31) | rd as i64),
            // §§2.4.1 and 4.2.1 LUI, sign-extended on RV64, including the
            // `lui t2, 0` that GCC's libgcc emits before returning when built
            // for Zicfilp.
            (0x37, _) => {
                let upper = i64::from((insn & !0xfff) as i32) as u64;
                self.set_value(values, rd, Some(upper), &[])
            }
            // §2.5.1 J, and JR t0 back to the caller.
            (0x6f, _) if rd == 0 => Some(Flow::Jump(jal_offset(insn))),
            (0x67, 0) if rd == 0 && rs1 == T0 && imm == 0 => Some(Flow::Return),
            // §34.1.2: LPAD is AUIPC with rd = x0, so it writes no register.
            (0x17, _) if rd == 0 => Some(Flow::Next),
            _ => None,
        }
    }

    fn helper_compressed(
        &mut self,
        values: &mut [Option<u64>; NUM_GPRS],
        insn: u16,
    ) -> Option<Flow> {
        // §28.8, with the field layout of `compressed`.
        let rd = u64::from((insn >> 7) & 31);
        let rs2 = u64::from((insn >> 2) & 31);
        let sign = i64::from((insn as i16) << 3 >> 15);
        let imm = (sign << 5) | rs2 as i64;
        let value = |reg: u64| values[reg as usize];
        match (insn & 3, insn >> 13) {
            // §28.7: a zero C.ADDI or C.SLLI, and C.MV or C.ADD into x0, are HINTs.
            (1, 0) if imm == 0 => Some(Flow::Next),
            (2, 0) if insn & 0x107c == 0 => Some(Flow::Next),
            (2, 4) if rd == 0 && rs2 != 0 => Some(Flow::Next),
            // C.SRLI and C.SRAI with a zero shift.
            (1, 4) if insn & 0x187c == 0 => Some(Flow::Next),
            // §§28.5.1 and 28.5.2 C.ADDI, C.LI, C.LUI, C.ADDI16SP and C.SLLI.
            (1, 0) if rd == SP => self.adjust(imm).map(|()| Flow::Next),
            (1, 0) => {
                let sum = value(rd).map(|v| v.wrapping_add_signed(imm));
                self.set_value(values, rd, sum, &[rd])
            }
            (1, 2) => self.set_value(values, rd, Some(imm as u64), &[]),
            (1, 3) if rd == SP => match c_addi16sp_delta(insn) {
                0 => None,
                delta => self.adjust(delta).map(|()| Flow::Next),
            },
            // §28.5.1 C.LUI loads nzimm[17:12] and reserves zero.
            (1, 3) if imm != 0 => self.set_value(values, rd, Some((imm << 12) as u64), &[]),
            (2, 0) => {
                let shift = (u32::from(insn >> 7) & 0x20) | rs2 as u32;
                self.set_value(values, rd, value(rd).map(|v| v << shift), &[rd])
            }
            // §28.4 C.J and C.JR t0.
            (1, 5) => Some(Flow::Jump(c_j_offset(insn))),
            (2, 4) if insn & 0x1000 == 0 && rs2 == 0 => (rd == T0).then_some(Flow::Return),
            // §28.5.3 C.MV and C.ADD.
            (2, 4) if insn & 0x1000 == 0 => self.set_value(values, rd, value(rs2), &[rs2]),
            (2, 4) if rd == SP && rs2 != 0 && rs2 != SP => {
                self.adjust(value(rs2)? as i64).map(|()| Flow::Next)
            }
            (2, 4) if rd != 0 && rs2 != 0 => {
                let sum = value(rd).zip(value(rs2)).map(|(a, b)| a.wrapping_add(b));
                self.set_value(values, rd, sum, &[rd, rs2])
            }
            // §28.3.1 C.SDSP.
            (2, 7) => {
                let offset = ((insn >> 7) & 0x38) | ((insn >> 1) & 0x1c0);
                self.helper_save(rs2, i64::from(offset))
            }
            _ => None,
        }
    }

    fn standard(&mut self, memory: &dyn MemoryAccess, at: u64, insn: u32) -> Option<()> {
        // §§2.2–2.4 and ch. 36: opcode, rd, funct3, rs1 and rs2. The
        // signed I immediate is bits 31:20. S splits it across 31:25 and 11:7.
        let rd = u64::from((insn >> 7) & 31);
        let rs1 = u64::from((insn >> 15) & 31);
        let rs2 = u64::from((insn >> 20) & 31);
        let imm = i64::from(insn as i32 >> 20);
        let far_link = self.far_link.take();
        match (insn & 0x7f, (insn >> 12) & 7) {
            // §2.4.1 ADDI sp,sp,imm, and ADDI of a frame address such as
            // `addi s0, sp, N`.
            (0x13, 0) if rd == SP && rs1 == SP => self.adjust(imm),
            (0x13, 0) => {
                let sum = self.value(rs1).map(|v| v.wrapping_add_signed(imm));
                self.derive(rd, &[], self.offset(rs1, imm))?;
                self.set_constant(rd, sum)
            }
            // §§4.2.1 and 2.4.1: SLLI with a six-bit shift amount, ADDIW and
            // LUI build constants such as large frame sizes.
            (0x13, 1) if insn >> 26 == 0 => {
                let shifted = self.value(rs1).map(|v| v << ((insn >> 20) & 63));
                self.derive(rd, &[rs1], None)?;
                self.set_constant(rd, shifted)
            }
            (0x1b, 0) => {
                let sum = self
                    .value(rs1)
                    .map(|v| v.wrapping_add_signed(imm) as i32 as u64);
                self.derive(rd, &[rs1], None)?;
                self.set_constant(rd, sum)
            }
            (0x37, _) => {
                self.write(rd)?;
                self.set_constant(rd, Some(i64::from((insn & !0xfff) as i32) as u64))
            }
            // §2.4.2 ADD and SUB (funct7 0 and 0100000) adjust sp by a known
            // constant, as in `sub sp, sp, a1` for a large frame.
            // DEVIATION(riscv-prologue-register-adjust, RISC-V Unprivileged ISA 20260120 §2.4.2): Apply
            // ADD, SUB and C.ADD of sp and a register that holds a constant built with LUI,
            // ADDI, ADDIW, SLLI, ADD, SUB, C.LI, C.LUI, C.ADDI, C.ADDIW, C.SLLI, C.MV or
            // C.ADD. Constants also pass into and out of a save routine, which builds them only
            // with LUI, ADDI, SLLI, ADD and the compressed forms other than C.ADDIW, and adjusts
            // sp by a register only with ADD and C.ADD. Clang allocates frames of 8 KiB or more
            // with `lui a0, N; addi a0, a0, M; sub sp, sp, a0`, and GCC with `li t0, -N;
            // add sp, sp, t0`. libunwind cancels the scan at these register adjustments of sp,
            // keeps the sampled SP and consumes the live ra.
            // Interop impact: in such a frame libunwind reports the callee's SP as the
            // caller's, and after the procedure's first call the return site in the procedure
            // itself as the caller; here the walk continues from the caller's frame.
            // Why: the scan added in commit 85558977 tracks only immediate adjustments of sp.
            (0x33, 0) if rd == SP && insn >> 25 == 0 => match (rs1, rs2) {
                (SP, SP) => None,
                (SP, other) | (other, SP) => self.adjust_by(other, false),
                _ => None,
            },
            (0x33, 0) if rd == SP && insn >> 25 == 0b010_0000 && rs1 == SP && rs2 != SP => {
                self.adjust_by(rs2, true)
            }
            (0x33, 0) if insn >> 25 & !0b010_0000 == 0 => {
                let (a, b) = (self.value(rs1), self.value(rs2));
                let result = a.zip(b).map(|(a, b)| {
                    if insn >> 25 == 0 {
                        a.wrapping_add(b)
                    } else {
                        a.wrapping_sub(b)
                    }
                });
                self.derive(rd, &[rs1, rs2], None)?;
                self.set_constant(rd, result)
            }
            // §§2.6, 4.3 SB, SH, SW, SD and LD, through sp or a register that
            // may point into the frame. Loading sp replaces the stack base.
            (0x23, width @ 0..=3) => {
                self.store_at(Some(rs2), rs1, (imm & !31) | rd as i64, 1 << width)
            }
            (0x03, width @ 0..=6) => self.load_at(rd, rs1, imm, width == 3),
            (0x03, _) => None,
            // §§24.1, 21.5, 22.3 and 23.1: FSH, FSW, FSD and FSQ. Vector stores
            // share the opcode (§31.7) and have no fixed extent.
            (0x27, width @ 1..=4) => self.store_at(None, rs1, (imm & !31) | rd as i64, 1 << width),
            (0x27, _) if self.base(rs1).is_some() => None,
            // §§13.2 and 13.4: LR, SC and the AMOs write rd; all but LR write
            // the word or doubleword at rs1. Zabha (ch. 16) adds byte and
            // halfword AMOs and Zacas (ch. 15) AMOCAS.Q, which writes the
            // even/odd pair rd and rd + 1.
            (0x2f, width @ 0..=4) => {
                let funct5 = insn >> 27;
                if funct5 != 0b00010 {
                    // The AMOs and SC store a value computed from rs2, and
                    // AMOCAS.Q the even/odd pair rs2 and rs2 + 1.
                    self.escape(Some(rs2));
                    if funct5 == 0b00101 && width == 4 && rs2 != 0 && rs2 & 1 == 0 {
                        self.escape(Some(rs2 + 1));
                    }
                    self.store_at(None, rs1, 0, 1 << width)?;
                }
                // §15.1: AMOCAS.Q reserves odd rd and rs2, and rd = x0 writes neither.
                if funct5 == 0b00101 && width == 4 {
                    if (rd | rs2) & 1 != 0 {
                        return None;
                    }
                    if rd != 0 {
                        self.write(rd + 1)?;
                    }
                }
                self.write(rd)
            }
            (0x2f, _) => None,
            // §20.7: CBO.ZERO zeroes, and CBO.INVAL may discard, a whole cache
            // block around rs1, whose extent the scan does not know.
            (0x0f, 2) if self.base(rs1).is_some() => None,
            // §2.5.1: follow ordinary calls, which return to the next instruction.
            (0x6f, _) | (0x67, 0) if rd == RA => {
                self.clobber();
                self.write(RA)
            }
            // §2.5.1: t0 links millicode, such as register save routines.
            // DEVIATION(riscv-prologue-save-routine, RISC-V Unprivileged ISA 20260120 §2.5.1): Follow a
            // routine called through the alternate link register t0 until it returns through
            // t0, and apply its stack adjustments and saves to the caller's frame. With
            // -msave-restore, GCC and LLVM open the prologue with `jal t0, __riscv_save_<n>`
            // (or AUIPC t0 and JALR t0 when out of range, §2.5.1). libunwind cancels the scan
            // there, keeps the sampled SP and takes the PC from the live ra. Interop impact:
            // libunwind leaves the caller's SP and s0–s11 at the callee's values, and after the
            // procedure's first ordinary call it also reports the return site in the procedure
            // itself as the caller. Here the walk continues from the caller's frame.
            // Why: the scan added in commit 85558977 follows only calls linked through ra.
            (0x6f, _) if rd == T0 => {
                self.write(T0)?;
                self.helper(memory, at.checked_add_signed(jal_offset(insn))?)
            }
            (0x67, 0) if rd == T0 && rs1 == T0 => {
                self.write(T0)?;
                self.helper(memory, far_link?.checked_add_signed(imm)? & !1)
            }
            (0x17, _) if rd == T0 => {
                // §2.4.1 AUIPC: the U immediate is bits 31:12 of a signed 32-bit offset.
                self.write(T0)?;
                self.far_link = at.checked_add_signed(i64::from((insn & !0xfff) as i32));
                Some(())
            }
            (0x63 | 0x6f | 0x67, _) => None,
            // §§2.6–2.8, 21.5 and 22.3: stores, fences and traps have no
            // integer destination. In particular S-type bits 11:7 are not rd.
            (0x27 | 0x0f, _) => Some(()),
            // §2.8: ECALL may change registers as a call does; EBREAK traps.
            (0x73, 0) if insn == 0x73 => {
                self.clobber();
                Some(())
            }
            (0x73, 0) => (insn == 0x0010_0073).then_some(()),
            // Ch. 36: other RV64G integer destinations. A result computed from
            // a frame address may still point into the frame.
            (0x13 | 0x1b, _) => self.derive(rd, &[rs1], None),
            (0x33 | 0x3b, _) => self.derive(rd, &[rs1, rs2], None),
            (0x17 | 0x73, _) => self.write(rd),
            // §§21.7–21.9 and ch. 36: of the OP-FP instructions, only the
            // comparisons, conversions to integer, FMV.X.* and FCLASS
            // (funct5 10100, 11000 and 11100) write an integer rd.
            (0x53, _) if matches!(insn >> 27, 0b10100 | 0b11000 | 0b11100) => self.write(rd),
            // Floating and vector loads, other floating-point operations and
            // fused operations write no integer register.
            (0x07 | 0x43 | 0x47 | 0x4b | 0x4f | 0x53, _) => Some(()),
            // §§31.6, 31.15.2, 31.15.3 and 31.16.1: VSETVL* and the VWXUNARY0
            // group (funct6 010000 under OPMVV: VMV.X.S, VCPOP.M and VFIRST.M)
            // write an integer rd. Other vector instructions write v or f registers.
            (0x57, 7) => self.write(rd),
            (0x57, 2) if insn >> 26 == 0b01_0000 => self.write(rd),
            (0x57, _) => Some(()),
            // DEVIATION(riscv-prologue-unknown-insn, RISC-V Unprivileged ISA 20260120 ch. 36): Any other
            // instruction cancels the scan.
            _ => None,
        }
    }

    fn compressed(&mut self, insn: u16) -> Option<()> {
        // §28.8: quadrant in bits 1:0, funct3 in 15:13, full register
        // fields in 11:7 and 6:2. Compact register fields name x8–x15.
        let rd = u64::from((insn >> 7) & 31);
        let rs2 = u64::from((insn >> 2) & 31);
        let rd_compact = 8 + u64::from((insn >> 7) & 7);
        let rs2_compact = 8 + u64::from((insn >> 2) & 7);
        let sign = i64::from((insn as i16) << 3 >> 15);
        match (insn & 3, insn >> 13) {
            // §28.5.2: C.ADDI and C.ADDI16SP. The latter encodes
            // nzimm[9|4|6|8:7|5] and reserves a zero adjustment.
            (1, 0) if rd == SP => self.adjust((sign << 5) | rs2 as i64),
            (1, 0) if insn & 0x107c != 0 => {
                let imm = (sign << 5) | rs2 as i64;
                let sum = self.value(rd).map(|v| v.wrapping_add_signed(imm));
                self.derive(rd, &[], self.offset(rd, imm))?;
                self.set_constant(rd, sum)
            }
            (1, 3) if rd == SP => {
                let delta = c_addi16sp_delta(insn);
                (delta != 0).then_some(())?;
                self.adjust(delta)
            }
            // §28.7: a zero C.ADDI, C.SLLI, C.SRLI or C.SRAI is a HINT and
            // writes no register.
            (1, 0) if insn & 0x107c == 0 => Some(()),
            (2, 0) if insn & 0x107c == 0 => Some(()),
            (1, 4) if insn & 0x187c == 0 => Some(()),
            // §28.3.1 C.SDSP and C.FSDSP uimm[5:3|8:6], C.SWSP uimm[5:2|7:6],
            // and C.LDSP. C.LDSP and C.LWSP reserve rd = x0.
            (2, 7) => {
                let offset = ((insn >> 7) & 0x38) | ((insn >> 1) & 0x1c0);
                self.store(Some(rs2), i64::from(offset), 8)
            }
            (2, 5) => {
                let offset = ((insn >> 7) & 0x38) | ((insn >> 1) & 0x1c0);
                self.store(None, i64::from(offset), 8)
            }
            (2, 6) => {
                let offset = ((insn >> 7) & 0x3c) | ((insn >> 1) & 0xc0);
                self.store(Some(rs2), i64::from(offset), 4)
            }
            (2, 2 | 3) if rd == 0 => None,
            (2, 3) => {
                let offset = ((insn >> 7) & 0x20) | ((insn >> 2) & 0x18) | ((insn << 4) & 0x1c0);
                self.reload(rd, i64::from(offset))
            }
            // §§28.4, 28.5.6: C.JALR links ra and C.EBREAK writes nothing;
            // both set bit 12. C.JR, C.J and conditional branches have no
            // unique continuation.
            (2, 4) if rs2 == 0 && insn & 0x1000 != 0 => match rd {
                0 => Some(()),
                _ => {
                    self.clobber();
                    self.write(RA)
                }
            },
            (2, 4) if rs2 == 0 => None,
            (1, 5..=7) => None,
            // §§28.3, 28.5.1–28.5.3: C.LI, C.LUI and C.LWSP write rd. C.LI
            // loads imm[5:0] and C.LUI nzimm[17:12], which reserves zero.
            // C.MV copies rs2; C.ADDIW, C.SLLI and C.ADD compute from rd and
            // rs2. C.ADD sp, rs2 adjusts sp by a known constant.
            (1, 2) => {
                self.write(rd)?;
                self.set_constant(rd, Some(((sign << 5) | rs2 as i64) as u64))
            }
            // §10.1 table 10: C.MOP.n uses zero-immediate C.LUI with
            // odd n in 1..=15. C.SSPUSH ra (C.MOP.1, §34.2.4) stores to
            // the shadow stack without changing the integer registers.
            (1, 3) if sign == 0 && rs2 == 0 => (rd < 16 && rd & 1 != 0).then_some(()),
            (1, 3) => {
                let upper = ((sign << 5) | rs2 as i64) << 12;
                self.write(rd)?;
                self.set_constant(rd, Some(upper as u64))
            }
            (2, 2) => self.write(rd),
            (2, 4) if insn & 0x1000 == 0 => {
                let value = self.value(rs2);
                self.derive(rd, &[], self.base(rs2))?;
                self.set_constant(rd, value)
            }
            // DEVIATION(riscv-prologue-register-adjust, RISC-V Unprivileged ISA 20260120 §2.4.2): C.ADD
            // sp, rs2 with a known constant adjusts the frame, as ADD does in `standard`.
            (2, 4) if rd == SP && rs2 != SP => self.adjust_by(rs2, false),
            (2, 4) => {
                let sum = self
                    .value(rd)
                    .zip(self.value(rs2))
                    .map(|(a, b)| a.wrapping_add(b));
                self.derive(rd, &[rd, rs2], None)?;
                self.set_constant(rd, sum)
            }
            // §28.5.2 reserves C.ADDIW with rd = x0.
            (1, 1) if rd == 0 => None,
            (1, 1) => {
                let imm = (sign << 5) | rs2 as i64;
                let sum = self
                    .value(rd)
                    .map(|v| v.wrapping_add_signed(imm) as i32 as u64);
                self.derive(rd, &[rd], None)?;
                self.set_constant(rd, sum)
            }
            (2, 0) => {
                let shift = (u32::from(insn >> 7) & 0x20) | rs2 as u32;
                let shifted = self.value(rd).map(|v| v << shift);
                self.derive(rd, &[rd], None)?;
                self.set_constant(rd, shifted)
            }
            // §§28.5.3, 29.5.4: C.SRLI, C.SRAI, C.ANDI and Zcb unary ops
            // (C.ZEXT.*, C.SEXT.*, C.NOT: bits 12, 11:10 and 6:5 all set)
            // compute rd' from rd' alone; C.SUB, C.XOR, C.OR, C.AND, C.SUBW,
            // C.ADDW and Zcb C.MUL (bits 11:10 set) from rd' and rs2'.
            (1, 4) if insn & 0x1c60 == 0x1c60 => self.derive(rd_compact, &[rd_compact], None),
            (1, 4) if insn & 0x0c00 == 0x0c00 => {
                self.derive(rd_compact, &[rd_compact, rs2_compact], None)
            }
            (1, 4) => self.derive(rd_compact, &[rd_compact], None),
            // §§28.3.2 and 28.5.2: C.ADDI4SPN writes sp + nzuimm[5:4|9:6|2|3]
            // to rd', and reserves a zero immediate. C.LW and C.LD load rd'
            // from rs1' (bits 9:7) plus uimm[5:3|2|6] or uimm[5:3|7:6]; C.SW,
            // C.SD and C.FSD store there. Funct3 4 is reserved in RV64GC.
            (0, 0) if insn >> 5 == 0 => None,
            (0, 0) => {
                let uimm = ((insn >> 7) & 0x30)
                    | ((insn >> 1) & 0x3c0)
                    | ((insn >> 4) & 0x4)
                    | ((insn >> 2) & 0x8);
                self.derive(rs2_compact, &[], self.offset(SP, i64::from(uimm)))
            }
            (0, 2) => self.load_at(
                rs2_compact,
                rd_compact,
                i64::from(c_word_offset(insn)),
                false,
            ),
            (0, 3) => self.load_at(
                rs2_compact,
                rd_compact,
                i64::from(c_double_offset(insn)),
                true,
            ),
            (0, 6) => {
                let offset = i64::from(c_word_offset(insn));
                self.store_at(Some(rs2_compact), rd_compact, offset, 4)
            }
            (0, 7) => {
                let offset = i64::from(c_double_offset(insn));
                self.store_at(Some(rs2_compact), rd_compact, offset, 8)
            }
            (0, 5) => self.store_at(None, rd_compact, i64::from(c_double_offset(insn)), 8),
            (0, 4) => None,
            // C.FLD and C.FLDSP write no integer register.
            _ => Some(()),
        }
    }
}

impl Cursor {
    /// Step without CFI, given the procedure start for [`Self::lookup_ip`].
    /// If the start is unknown or the scan cannot establish the frame, use
    /// the same one-shot link-register fallback as [`Self::step_without_info_remote`].
    pub fn step_without_info(
        &mut self,
        start: Option<u64>,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.step_without_info_with(start, memory, registers, |addr| memory.read_u64(addr))
    }

    /// Like [`Self::step_without_info`], with a separate reader for a
    /// memory-backed return address so a bounded stack snapshot can end at
    /// the prologue-saved RA slot without affecting instruction scanning.
    pub fn step_without_info_with(
        &mut self,
        start: Option<u64>,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
        read_saved_pc: impl FnOnce(u64) -> Result<u64, UnwindError>,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 {
            if !self.activation {
                return Ok(false);
            }
            return self.step_without_info_remote_with(memory, registers, read_saved_pc);
        }
        // RISC-V Unprivileged ISA §§2.5.1 and 28.4: a call linking
        // t0 uses a four-byte JAL or JALR. After unwinding the helper
        // through its CFI, scan only the instructions preceding that
        // call. An actual sample at the return PC includes the helper.
        let end = if self.returned_via_t0 {
            self.pc.saturating_sub(4)
        } else {
            self.pc
        };
        let frame = match start {
            Some(addr) => Frame::scan(memory, addr, end)?,
            None => None,
        };
        let mut next = self.clone();
        let mut scanned = false;
        if let Some(frame) = frame
            && let Some(cfa) = next.sp.checked_add(frame.depth)
            // RISC-V psABI, Integer Calling Convention. A standard LP64D
            // caller enters with 128-bit alignment. Ignore an implausible scan.
            && cfa.is_multiple_of(16)
        {
            scanned = true;
            for (reg, (location, slot)) in next.locations.iter_mut().zip(frame.saved).enumerate() {
                if let Some(distance) = slot {
                    // Every save lies between the sampled SP and the CFA.
                    *location = RegisterLocation::Mem(cfa - distance);
                } else if reg < 32 && frame.written & (1u32 << reg) != 0 {
                    // Clobbered without being saved: caller's value is unavailable.
                    *location = RegisterLocation::Null;
                }
            }
            // Subsequent rules use the CFA for SP (RISC-V psABI, Frame Pointer Convention).
            next.locations[SP as usize] = RegisterLocation::Val(cfa);
            next.sp = cfa;
        }
        let inherited = next.locations[RA as usize] == self.locations[RA as usize];
        let result = next.step_link_register(memory, registers, inherited, false, read_saved_pc);
        if scanned {
            reunwind_core::FrameSource::PrologueScan.note();
        }
        match result {
            Ok(stepped) => {
                *self = next;
                Ok(stepped)
            }
            Err(error) => {
                // Keep live-RA one-shot consumption when no prologue was scanned;
                // a scanned prologue stages all mutations until RA is read and validated.
                if !scanned && !matches!(error, UnwindError::StopUnwind | UnwindError::InvalidIp) {
                    self.pc_location = self.locations[RA as usize];
                    self.locations[RA as usize] = RegisterLocation::Null;
                }
                Err(error)
            }
        }
    }
}
