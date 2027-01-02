// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Calls across TOCs without an unwind row. See PowerPC64 ELFv1
//! §§3.5.11, 5.2.4 and OpenPOWER ELFv2 §2.3.6, Function Calls.

use super::{Current, Cursor, LR, Loc, SP};
use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterReader;

// Power ISA Book I, Branch (I-form). AA=0 makes the signed displacement
// relative to the branch itself. LK distinguishes bl from a tail branch.
fn branch(from: u64, insn: u32, link: bool) -> Option<u64> {
    if insn & 0xfc00_0003 != 0x4800_0000 | u32::from(link) {
        return None;
    }
    let displacement = ((insn << 6) as i32 >> 6) & !3;
    from.checked_add_signed(i64::from(displacement))
}

// Power ISA Book I, DS-form std/ld. The caller restores r2 from the
// TOC save slot at 40(r1) in ELFv1 or 24(r1) in ELFv2.
const RESTORE_V1: u32 = 0xe841_0028;
const RESTORE_V2: u32 = 0xe841_0018;

// Number of instruction bytes, excluding alignment padding. Zero means
// the sequence does not match the caller's TOC restore.
fn stub_size(memory: &dyn MemoryAccess, start: u64, restore: u32) -> Result<u64, UnwindError> {
    let at = |n| memory.read_u32(start.checked_add(n).ok_or(UnwindError::InvalidIp)?);
    // Power ISA Book I: std r2,slot(r1); mtctr r12; bcctr 20,0 (bctr).
    const MTCTR: u32 = 0x7d89_03a6;
    const BCTR: u32 = 0x4e80_0420;
    if at(0)? != restore | 0x1000_0000 {
        return Ok(0);
    }
    let load = at(4)?;
    // ELFv2 §2.3.6 and Power ISA Book I: when the displacement does not
    // fit ld r12,disp(r2), GNU ld computes the slot address in two parts
    // with addis r12,r2,ha followed by ld r12,lo(r12).
    if restore == RESTORE_V2 && load >> 16 == 0x3d82 {
        if at(8)? & 0xffff_0003 != 0xe98c_0000 || at(12)? != MTCTR {
            return Ok(0);
        }
        return Ok(if at(16)? == BCTR { 20 } else { 0 });
    }
    if load & 0xffff_0003 != 0xe982_0000 || at(8)? != MTCTR {
        return Ok(0);
    }
    if restore == RESTORE_V2 {
        return Ok(if at(12)? == BCTR { 16 } else { 0 });
    }
    // ELFv1 §3.2.5. The second descriptor word holds the callee TOC.
    let Some(toc) = (load as i16).checked_add(8) else {
        return Ok(0);
    };
    if at(12)? != 0xe842_0000 | u32::from(toc as u16) {
        return Ok(0);
    }
    // Power ISA Book I: bctr, or cmpldi r2,0; bnectr+; b resolver.
    Ok(match at(16)? {
        BCTR => 20,
        0x2822_0000 if at(20)? == 0x4ce2_0420 && at(24)? & 0xfc00_0003 == 0x4800_0000 => 28,
        _ => 0,
    })
}

impl Cursor {
    /// Match libunwind's PPC64 PLT query at any of the four instructions
    /// in a short ELFv2 stub. The pinned query returns false for the
    /// longer addis form and on big-endian targets.
    pub fn is_plt_entry(&self, memory: &dyn MemoryAccess) -> bool {
        let pc = self.pc();
        memory.byte_order() == ByteOrder::Little
            && pc != 0
            && pc.is_multiple_of(4)
            && [0, 4, 8, 12].into_iter().any(|offset| {
                pc.checked_sub(offset)
                    .is_some_and(|start| stub_size(memory, start, RESTORE_V2) == Ok(16))
            })
    }
}

impl Current<'_> {
    fn indirect_entry(&self, restore: u32) -> Result<bool, UnwindError> {
        // Power ISA Book I, bctrl. libunwind-ppc64.h: UNW_PPC64_CTR.
        let ctr = self.read_dwarf_reg(66)?;
        let pc = self.frame.pc;
        if ctr == 0 || !ctr.is_multiple_of(4) {
            return Ok(false);
        }
        if pc == ctr {
            return Ok(true);
        }
        let first = self.memory.read_u32(ctr)?;
        if branch(ctr, first, false) == Some(pc) {
            return Ok(true);
        }
        // ELFv2 §2.3.2.1: r12 still identifies the global entry after
        // the TOC setup. frame_dummy can tail-branch from the local entry.
        let Some(local) = ctr.checked_add(8) else {
            return Ok(false);
        };
        if restore != RESTORE_V2
            || self.read_dwarf_reg(12)? != ctr
            || !super::helpers::toc_setup(first, self.memory.read_u32(ctr + 4)?)
        {
            return Ok(false);
        }
        if pc == ctr + 4 || pc == local {
            return Ok(true);
        }
        let insn = self.memory.read_u32(local)?;
        if branch(local, insn, false) == Some(pc) {
            return Ok(true);
        }
        // Power ISA Book I: the destructor's early return test and mflr
        // leave SP and LR intact. Match only instructions already executed.
        // nop, lbz r9,disp(r2), cmpwi r9,0, bnelr, mflr r0.
        let Some(bytes @ 4..=20) = pc.checked_sub(local) else {
            return Ok(false);
        };
        Ok(insn == 0x6000_0000
            && (bytes <= 4 || self.memory.read_u32(local + 4)? >> 16 == 0x8922)
            && (bytes <= 8 || self.memory.read_u32(local + 8)? == 0x2c09_0000)
            && (bytes <= 12 || self.memory.read_u32(local + 12)? == 0x4c82_0020)
            && (bytes <= 16 || self.memory.read_u32(local + 16)? == 0x7c08_02a6))
    }

    /// Only the interrupted frame can still have the call's LR and CTR.
    pub(super) fn linkage_return(&self) -> Result<Option<(u64, Loc)>, UnwindError> {
        let lr = self.read_dwarf_reg(LR)?;
        let pc = self.frame.pc;
        if lr < 4 || !lr.is_multiple_of(4) || lr == pc {
            return Ok(None);
        }
        let restore = self.memory.read_u32(lr)?;
        if !matches!(restore, RESTORE_V1 | RESTORE_V2) {
            return Ok(None);
        }
        let call = self.memory.read_u32(lr - 4)?;
        // DEVIATION(ppc64-linkage, SysV PowerPC64 ELFv1 §3.5.11): Verify the
        // call and stub without reading an earlier function. At the first
        // std the caller's TOC is still in r2, in either ABI.
        // Why: libunwind (commit 80cf9885) can skip a caller if preceding
        // code is unavailable, or read the TOC slot before it is written.
        if let Some(start) = branch(lr - 4, call, true) {
            // GNU ld's longest form above has seven four-byte instructions.
            let Some(offset @ 0..=24) = pc.checked_sub(start) else {
                return Ok(None);
            };
            if offset >= stub_size(self.memory, start, restore)? {
                return Ok(None);
            }
            if pc == start {
                return Ok(Some((lr, self.frame.location(2))));
            }
        } else if call != 0x4e80_0421 || !self.indirect_entry(restore)? {
            return Ok(None);
        }
        let toc = self
            .read_dwarf_reg(SP)?
            .checked_add(u64::from(restore as u16))
            .ok_or(UnwindError::BadFrame)?;
        Ok(Some((lr, Loc::Mem(toc))))
    }
}
