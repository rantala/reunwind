// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Frameless global entries (OpenPOWER ELFv2 §2.3.2.1) and register save
//! and restore helpers (ELFv2 §2.3.3, PowerPC64 ELFv1 §3.5.9) without CFI.

use super::{Current, Cursor, LR, Loc, SP};
use reunwind_core::{FrameSource, MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterReader;

// Power ISA Book I, DS-form ld/std and D-form lfd/stfd with RA=r1. The ELF
// ABI places GPR or FPR N at 8*(N-32) from the base, with the LR save slot
// at 16(r1). The GPR helpers for functions with FPR saves use r12 instead.
const LD: u32 = 0xe801_0000;
const STD: u32 = 0xf801_0000;
const LFD: u32 = 0xc801_0000;
const STFD: u32 = 0xd801_0000;
const LOAD_LR_SLOT: u32 = LD | 16;
const STORE_LR_SLOT: u32 = STD | 16;
const fn slot(op: u32, reg: u32) -> u32 {
    op | (reg << 21) | (((reg as i32 - 32) * 8) as u16 as u32)
}

// Power ISA Book I, Move To Special Purpose Register (mtspr LR,r0)
// and Branch Conditional to Link Register (bclr 20,0).
const MTLR: u32 = 0x7c08_03a6;
const BLR: u32 = 0x4e80_0020;

// ELFv2 §2.3.3.1 and §2.3.3.2. Save entries 14..31 share a tail. Restore
// entries 14..29 and 30..31 have different schedules for loading r0 and LR.
// _savegpr0_N, _restgpr0_N and their _savefpr_N, _restfpr_N counterparts.
const fn save(op: u32) -> [u32; 20] {
    let mut code = [0; 20];
    let mut i = 0;
    while i < 18 {
        code[i] = slot(op, 14 + i as u32);
        i += 1;
    }
    code[18] = STORE_LR_SLOT;
    code[19] = BLR;
    code
}
const fn restore(op: u32) -> [u32; 21] {
    let mut code = [0; 21];
    let mut i = 0;
    while i < 15 {
        code[i] = slot(op, 14 + i as u32);
        i += 1;
    }
    code[15] = LOAD_LR_SLOT;
    code[16] = slot(op, 29);
    code[17] = MTLR;
    code[18] = slot(op, 30);
    code[19] = slot(op, 31);
    code[20] = BLR;
    code
}
const fn restore_short(op: u32) -> [u32; 5] {
    [slot(op, 30), LOAD_LR_SLOT, slot(op, 31), MTLR, BLR]
}

// ELFv2 §2.3.3.1. _savegpr1_N and _restgpr1_N leave LR and its slot alone.
const fn gpr1(op: u32) -> [u32; 19] {
    let mut code = [0; 19];
    let mut i = 0;
    while i < 18 {
        // Change the RA field from r1 to r12.
        code[i] = slot(op, 14 + i as u32) ^ ((1 ^ 12) << 16);
        i += 1;
    }
    code[18] = BLR;
    code
}

// ELFv2 §2.3.3.3. _savevr_N and _restvr_N address v20..v31 from r0.
// Power ISA Book I: li r12,16*(N-32), then stvx or lvx vN,r12,r0.
const LVX: u32 = 0x7c0c_00ce;
const STVX: u32 = 0x7c0c_01ce;
const fn vector(op: u32) -> [u32; 25] {
    let mut code = [0; 25];
    let mut i = 0;
    while i < 12 {
        let reg = 20 + i as u32;
        code[2 * i] = 0x3980_0000 | ((reg as i32 - 32) * 16) as u16 as u32;
        code[2 * i + 1] = op | (reg << 21);
        i += 1;
    }
    code[24] = BLR;
    code
}

// Each sequence with the index of its last shared entry point.
const HELPERS: [(&[u32], usize); 10] = [
    (&save(STD), 17),
    (&restore(LD), 15),
    (&restore_short(LD), 1),
    (&gpr1(STD), 17),
    (&gpr1(LD), 17),
    (&save(STFD), 17),
    (&restore(LFD), 15),
    (&restore_short(LFD), 1),
    (&vector(STVX), 22),
    (&vector(LVX), 22),
];

/// Match through the final blr and back to at least the last entry
/// point. A lone blr, mtlr or LR spill is not enough. Each instruction
/// occurs once per template, so the sampled word fixes its position.
fn remaining(
    memory: &dyn MemoryAccess,
    pc: u64,
    insn: u32,
    code: &'static [u32],
    last_entry: usize,
) -> Result<Option<&'static [u32]>, UnwindError> {
    let Some(index) = code.iter().position(|&word| word == insn) else {
        return Ok(None);
    };
    for i in (index + 1..code.len()).chain((last_entry..index).rev()) {
        // Power ISA Book I: the helper consists of four-byte instructions.
        let Some(addr) = pc.checked_add_signed((i as i64 - index as i64) * 4) else {
            return Ok(None);
        };
        match memory.read_u32(addr) {
            Ok(word) if word == code[i] => {}
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => return Ok(None),
        }
    }
    Ok(Some(&code[index..]))
}

// OpenPOWER ELFv2 §2.3.2.1, Function Prologue. Power ISA Book I,
// addis r2,r12,ha (or lis r2,ha) and addi r2,r2,lo. Compare the
// D-form opcode and register fields, leaving the relocation bits free.
const ADDIS: u32 = 0x3c4c;
const LIS: u32 = 0x3c40;
const ADDI: u32 = 0x3842;

pub(super) fn toc_setup(first: u32, second: u32) -> bool {
    matches!(first >> 16, ADDIS | LIS) && second >> 16 == ADDI
}

fn global_entry(current: &Current<'_>, insn: u32) -> Result<bool, UnwindError> {
    let pc = current.frame.pc;
    let other = match insn >> 16 {
        ADDIS | LIS => pc.checked_add(4),
        ADDI => pc.checked_sub(4),
        _ => return Ok(false),
    };
    let Some(other) = other else {
        return Ok(false);
    };
    // r12 must hold the global entry address throughout this pair.
    let entry = pc.min(other);
    match current.read_dwarf_reg(12) {
        Ok(addr) if addr == entry => {}
        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
        _ => return Ok(false),
    }
    match current.memory.read_u32(other) {
        Ok(word) if entry == pc => Ok(toc_setup(insn, word)),
        Ok(word) => Ok(toc_setup(word, insn)),
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        Err(_) => Ok(false),
    }
}

impl Cursor {
    /// Recover a caller without CFI. Recognize an interrupted register
    /// helper, ELFv2 global entry or linkage stub before using the back chain.
    pub fn step_without_info(
        &mut self,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        if self.exact && self.pc.is_multiple_of(4) {
            let insn = match memory.read_u32(self.pc) {
                Ok(word) => word,
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => return self.step_back_chain(memory),
            };
            let current = Current {
                frame: self,
                memory,
                registers,
            };
            // DEVIATION(ppc64-gpr-helpers, SysV PowerPC64 ELFv2 §2.3.3.1): Keep
            // r1 unchanged in the GPR, FPR and vector save and restore helpers.
            // _restgpr0_N and _restfpr_N return to their caller's caller, even
            // before mtlr installs the saved LR. The others return to the
            // prologue or epilogue through the live LR, with r0 intact.
            // Why: libunwind (commit 80cf9885) follows the back chain on
            // both byte orders and skips callers in samples inside the helpers.
            for (code, last) in HELPERS {
                if let Some(tail) = remaining(memory, self.pc, insn, code, last)? {
                    return self.step_helper(tail, memory, registers);
                }
            }
            // Check linkage before the global entry fallback. A bctrl
            // with a matching TOC restore also tells us where to find r2.
            match current.linkage_return() {
                Ok(Some((lr, toc))) => {
                    FrameSource::LinkRegister.note();
                    let sp = current.read_dwarf_reg(SP)?;
                    let mut next = self.locations;
                    next[2] = toc;
                    return self.advance_without_info(next, lr, sp);
                }
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                _ => {}
            }
            // DEVIATION(ppc64-global-entry, SysV PowerPC64 ELFv2 §2.3.2.1): Use
            // the live LR and unchanged SP during TOC setup before the local entry.
            // Why: When CFI starts at the local entry, libunwind (commit 80cf9885)
            // follows the back chain and skips the immediate caller.
            if global_entry(&current, insn)? {
                FrameSource::PrologueScan.note();
                let pc = current.read_dwarf_reg(LR)?;
                let sp = current.read_dwarf_reg(SP)?;
                return self.advance_without_info(self.locations, pc, sp);
            }
        }
        self.step_back_chain(memory)
    }

    fn step_helper(
        &mut self,
        tail: &[u32],
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        FrameSource::PrologueScan.note();
        let current = Current {
            frame: self,
            memory,
            registers,
        };
        let sp = current.read_dwarf_reg(SP)?;
        let mut next = self.locations;
        // The sampled instruction has not executed. Model only the
        // remaining loads. Saves preserve every register including r0.
        let mut ra = self.location(LR);
        for &word in tail {
            match word {
                LOAD_LR_SLOT => {
                    next[0] = Loc::Mem(sp.checked_add(16).ok_or(UnwindError::BadFrame)?);
                }
                MTLR => ra = next[0],
                // Loads into GPR or FPR N at 8*(N-32) from r1 or r12. Columns
                // 32..=63 are the FPRs (libunwind-ppc64.h). Vector registers
                // are not tracked.
                _ if matches!(word >> 26, 50 | 58) => {
                    let fpr = if word >> 26 == 50 { 32 } else { 0 };
                    let reg = ((word >> 21) & 31) as usize + fpr;
                    let base = u64::from((word >> 16) & 31);
                    next[reg] = match current.read_dwarf_reg(base) {
                        Ok(base) => base
                            .checked_add_signed(i64::from(word as i16))
                            .map_or(Loc::Null, Loc::Mem),
                        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                        // The return address does not depend on r12.
                        Err(_) => Loc::Null,
                    };
                }
                _ => {}
            }
        }
        let pc = current.read(ra)?;
        // A load of r31 that is still pending reads below the sampled SP.
        let leaf_r31 = next[31] == Loc::Mem(sp.wrapping_sub(8));
        let stepped = self.advance_without_info(next, pc, sp)?;
        self.leaf_r31 = leaf_r31;
        Ok(stepped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    #[test]
    fn all_shared_entries_match_from_every_instruction() {
        for (code, last) in HELPERS {
            let mut bytes = [0; 4 * 25];
            for (slot, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(code) {
                slot.copy_from_slice(&word.to_le_bytes());
            }
            for (i, &insn) in code.iter().enumerate() {
                let start = i.min(last) * 4;
                let end = code.len() * 4;
                let mem = SliceMemory::new(start as u64, &bytes[start..end]);
                assert_eq!(
                    remaining(&mem, i as u64 * 4, insn, code, last),
                    Ok(Some(&code[i..]))
                );
            }
        }
    }

    #[test]
    fn templates_match_the_linker_output() {
        // GNU ld 2.42, objdump of _savegpr1_31, _restfpr_29, _savefpr_31,
        // _savevr_20 and _restvr_31.
        let at = |helper: usize, index: usize| &HELPERS[helper].0[index..];
        assert_eq!(at(3, 17), [0xfbec_fff8, BLR]);
        assert_eq!(at(4, 17), [0xebec_fff8, BLR]);
        assert_eq!(at(5, 17), [0xdbe1_fff8, 0xf801_0010, BLR]);
        assert_eq!(
            at(6, 14),
            [
                0xcb81_ffe0,
                0xe801_0010,
                0xcba1_ffe8,
                MTLR,
                0xcbc1_fff0,
                0xcbe1_fff8,
                BLR
            ]
        );
        assert_eq!(at(8, 0)[..2], [0x3980_ff40, 0x7e8c_01ce]);
        assert_eq!(at(9, 22), [0x3980_fff0, 0x7fec_00ce, BLR]);
    }

    #[test]
    fn lone_return_and_wrapping_probes_do_not_match() {
        let bytes = BLR.to_le_bytes();
        let mem = SliceMemory::new(0, &bytes);
        assert_eq!(remaining(&mem, 0, BLR, HELPERS[0].0, 17), Ok(None));
        assert_eq!(
            remaining(&mem, u64::MAX - 3, STORE_LR_SLOT, HELPERS[0].0, 17),
            Ok(None)
        );
    }
}
