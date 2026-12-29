// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Execute the unwinding instructions of every `.ARM.exidx` entry (EHABI32 "Frame unwinding
//! instructions") with reunwind, and compare the caller's frame with the `.debug_frame`
//! rows of the same functions.

use std::collections::BTreeMap;

use reunwind_arch_arm::Cursor;
use reunwind_arch_arm::ehabi::{IndexEntry, Personality};
use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};
use reunwind_dwarf::{RegisterLocation, RegisterReader, evaluate_cfi_ranges};

use crate::analyze::{CfiSection, Ctx};
use crate::cfi::{Kind, NCfa, NRow, NRule};
use crate::image::Image;

const LR: u64 = 14;
const PC: u64 = 15;

/// Register `n` holds `FRAME + n * SPACING`, so a stack address tells which register it was
/// computed from. No frame reaches the next register's value.
const FRAME: u64 = 0x1000_0000;
const SPACING: u64 = 0x0100_0000;

/// A thread stopped in the body of a function, with synthetic registers and stack.
struct Thread {
    pc: u64,
    endian: ByteOrder,
}

impl RegisterReader for Thread {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        match reg {
            0..=LR => Ok(FRAME + reg * SPACING),
            PC => Ok(self.pc),
            _ => Err(UnwindError::BadReg),
        }
    }
}

impl MemoryAccess for Thread {
    fn byte_order(&self) -> ByteOrder {
        self.endian
    }

    fn read_u8(&self, _: u64) -> Result<u8, UnwindError> {
        Err(UnwindError::Invalid)
    }

    fn read_u16(&self, _: u64) -> Result<u16, UnwindError> {
        Err(UnwindError::Invalid)
    }

    /// Each stack word holds another word address, distinct from the values of the registers.
    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        u32::try_from(addr | 0x4000_0000).map_err(|_| UnwindError::Invalid)
    }

    fn read_u64(&self, _: u64) -> Result<u64, UnwindError> {
        Err(UnwindError::Invalid)
    }
}

/// Split a stack address into the register it was computed from and the offset.
fn symbolic(addr: u64) -> Option<(u64, i64)> {
    // Half of the spacing on each side allows for negative offsets.
    let from = addr.checked_sub(FRAME - SPACING / 2)?;
    let reg = from / SPACING;
    (reg <= LR).then_some((reg, (from % SPACING) as i64 - (SPACING / 2) as i64))
}

/// Execute the entry at `addr` for a function that starts at `start`.
fn execute(
    img: &Image,
    addr: u64,
    start: u64,
) -> Result<(Personality, Option<Cursor>), UnwindError> {
    let thread = Thread {
        pc: start,
        endian: img.byte_order(),
    };
    let entry = IndexEntry::at(img, addr)?;
    let personality = entry.decode(img)?.personality;
    let mut cursor = Cursor::new_remote(&thread)?;
    let stepped = cursor.apply_exidx_entry(&entry, img, &thread, &thread)?;
    Ok((personality, stepped.is_some().then_some(cursor)))
}

fn describe(cursor: &Cursor) -> String {
    let mut s = match symbolic(cursor.sp()) {
        Some((reg, offset)) => format!("CFA=r{reg}{offset:+}"),
        None => "CFA=loaded".to_string(),
    };
    for reg in (4..=11).chain([LR]) {
        if let RegisterLocation::Mem(slot) = saved(cursor, reg) {
            let offset = slot.wrapping_sub(cursor.sp()) as i64;
            s.push_str(&format!(" r{reg}=c{offset:+}"));
        }
    }
    s
}

/// Where the caller's `reg` is. The return address is found as the caller's PC.
fn saved(cursor: &Cursor, reg: u64) -> RegisterLocation {
    if reg == LR {
        cursor.pc_location()
    } else {
        cursor.location(reg)
    }
}

/// Whether a DWARF row gives the same caller SP and saved core registers.
fn agrees(row: &NRow, cursor: &Cursor) -> bool {
    let NCfa::RegOff(reg, offset) = row.cfa else {
        return false;
    };
    symbolic(cursor.sp()) == Some((reg, offset))
        && (4..=11).chain([LR]).all(|reg| {
            let slot = match saved(cursor, reg) {
                RegisterLocation::Mem(slot) => Some(slot),
                _ => None,
            };
            match row.regs.get(&reg) {
                Some(&NRule::Off(offset)) => slot == cursor.sp().checked_add_signed(offset),
                None | Some(NRule::Same) => slot.is_none(),
                Some(_) => false,
            }
        })
}

/// The number of registers that a row restores from the stack.
fn saves(row: &NRow) -> usize {
    row.regs
        .values()
        .filter(|rule| matches!(rule, NRule::Off(_)))
        .count()
}

/// Maximum distinct body rows retained per `.debug_frame` FDE for EHABI comparison.
const MAX_EHABI_ROWS_PER_FDE: usize = 64;

/// Collect the maximum-save body rows of one `.debug_frame` FDE with bounded memory.
///
/// Resets the retained set whenever a row saves more registers than earlier rows, deduplicates
/// identical retained rows, and caps storage at `MAX_EHABI_ROWS_PER_FDE`. The boolean reports
/// whether additional distinct max-save rows were dropped past the cap.
fn collect_debug_body_rows(
    debug_img: &Image,
    fde: &reunwind_dwarf::FdeInfo,
    bases: &reunwind_dwarf::PointerBases,
) -> Option<(Vec<NRow>, bool)> {
    if fde.cie.is_signal_frame {
        return None;
    }
    let mut rows: Vec<NRow> = Vec::new();
    let mut most = 0usize;
    let mut truncated = false;
    let evaluated = evaluate_cfi_ranges(debug_img, fde, bases, |_, _, state| {
        let row = NRow::from_state(state);
        let saved = saves(&row);
        if rows.is_empty() || saved > most {
            most = saved;
            rows.clear();
            truncated = false;
            rows.push(row);
        } else if saved == most && !rows.contains(&row) {
            if rows.len() < MAX_EHABI_ROWS_PER_FDE {
                rows.push(row);
            } else {
                truncated = true;
            }
        }
        0
    });
    if evaluated.is_err() {
        return None;
    }
    Some((rows, truncated))
}

/// Execute `entries`, given as the address of each entry and the start of its function, in
/// table order. `EXIDX_CANTUNWIND` entries have no instructions.
pub fn audit_execution(
    ctx: &mut Ctx,
    img: &Image,
    debug_img: &Image,
    entries: &[(u64, u64)],
    sections: &[CfiSection],
) {
    // The bodies of functions with .debug_frame CFI, by their start.
    let mut bodies: BTreeMap<u64, (Vec<NRow>, bool)> = BTreeMap::new();
    for section in sections.iter().filter(|s| s.kind == Kind::Debug) {
        for fde in section.fdes.iter().filter(|f| f.live) {
            let Some((rows, truncated)) =
                collect_debug_body_rows(debug_img, &fde.info, &section.bases)
            else {
                continue;
            };
            if truncated {
                ctx.count("arm:ehabi-debug-frame-rows-truncated", 1);
            }
            bodies.insert(fde.info.start_ip, (rows, truncated));
        }
    }
    for (i, &(addr, start)) in entries.iter().enumerate() {
        let (personality, cursor) = match execute(img, addr, start) {
            Ok(done) => done,
            Err(UnwindError::StopUnwind) => continue,
            Err(e) => {
                ctx.anom(
                    &format!("arm-exidx-execution-error:{e:?}"),
                    addr,
                    format!("fn {start:#x}"),
                    &[],
                );
                continue;
            }
        };
        let model = match personality {
            Personality::Compact(_) => "compact",
            Personality::Generic(_) => "generic",
        };
        let Some(cursor) = cursor else {
            ctx.count(format!("arm:ehabi-refuses-to-unwind:{model}"), 1);
            continue;
        };
        ctx.count(format!("arm:ehabi-executed:{model}"), 1);
        match symbolic(cursor.sp()) {
            Some((_, ..0)) => ctx.anom(
                "arm-ehabi-caller-sp-below-frame",
                addr,
                format!("fn {start:#x}: {}", describe(&cursor)),
                &[],
            ),
            // AAPCS32 §6.2.1.2 aligns SP at public interfaces. System call wrappers are leaves.
            Some((_, offset)) if offset % 8 != 0 => {
                ctx.count("arm:ehabi-caller-sp-not-8-aligned", 1);
            }
            Some(_) => {}
            // The restorers of signal frames pop SP.
            None => ctx.count("arm:ehabi-caller-sp-loaded-from-stack", 1),
        }
        // The linker merges equal neighbours, so an entry can describe several functions.
        let end = entries.get(i + 1).map_or(u64::MAX, |&(_, next)| next);
        if end <= start {
            continue;
        }
        for (function, (rows, truncated)) in bodies.range(start..end) {
            ctx.count(format!("arm:ehabi-compared-with-debug-frame:{model}"), 1);
            if !rows.iter().any(|row| agrees(row, &cursor)) {
                if *truncated {
                    ctx.count("arm:ehabi-comparison-incomplete", 1);
                    continue;
                }
                let row = rows.last().map(NRow::describe).unwrap_or_default();
                ctx.anom(
                    "arm-ehabi-differs-from-debug-frame",
                    addr,
                    format!("fn {function:#x} ({model}): {} vs {row}", describe(&cursor)),
                    &[],
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Execute an inline or `.ARM.extab` entry for a function at 0x1000.
    fn run(word: u32, table: &[u32]) -> Result<String, UnwindError> {
        let mut img = Image::new(ByteOrder::Little);
        // The entry is at 0x2000 and its table at 0x3000. EHABI32 "Index table entries".
        let words = [0x7fff_f000, word];
        let bytes = |words: &[u32]| words.iter().flat_map(|w| w.to_le_bytes()).collect();
        img.add(0x2000, bytes(&words));
        img.add(0x3000, bytes(table));
        execute(&img, 0x2000, 0x1000)
            .map(|(_, cursor)| cursor.map_or_else(|| "refused".into(), |c| describe(&c)))
    }

    #[test]
    fn executed_entries_name_the_saved_registers() {
        // vsp += 8; pop {r4, r14}; finish.
        assert_eq!(run(0x8001_a8b0, &[]).unwrap(), "CFA=r13+16 r4=c-8 r14=c-4");
        // vsp = r7; vsp += 4; pop {r4-r7, r14} through the generic model.
        assert_eq!(
            run(0xffc, &[0x7fff_e000, 0x0197_00ab, 0xb0b0_b0b0]).unwrap(),
            "CFA=r7+24 r4=c-20 r5=c-16 r6=c-12 r7=c-8 r14=c-4"
        );
        assert_eq!(run(1, &[]).unwrap_err(), UnwindError::StopUnwind);
        assert_eq!(run(0x8080_00b0, &[]).unwrap(), "refused");
        // Spare encoding 0xb1 0x00.
        assert_eq!(run(0x80b1_00b0, &[]).unwrap_err(), UnwindError::BadFrame);
    }

    #[test]
    fn rows_agree_only_with_the_same_frame() {
        let thread = Thread {
            pc: 0x1000,
            endian: ByteOrder::Little,
        };
        let mut img = Image::new(ByteOrder::Little);
        assert!(img.add(0x2000, vec![0, 0xf0, 0xff, 0x7f, 0xb0, 0xa8, 0x01, 0x80]));
        let entry = IndexEntry::at(&img, 0x2000).unwrap();
        let mut cursor = Cursor::new_remote(&thread).unwrap();
        cursor
            .apply_exidx_entry(&entry, &img, &thread, &thread)
            .unwrap();
        let row = |cfa, r4, lr| NRow {
            cfa: NCfa::RegOff(13, cfa),
            // The alignment push of r3 is not part of the caller's frame.
            regs: [(3, -12), (4, r4), (14, lr)]
                .map(|(reg, at)| (reg, NRule::Off(at)))
                .into(),
        };
        assert!(agrees(&row(16, -8, -4), &cursor));
        assert!(!agrees(&row(24, -8, -4), &cursor));
        assert!(!agrees(&row(16, -4, -8), &cursor));
    }

    #[test]
    fn debug_body_row_collection_is_bounded() {
        use reunwind_dwarf::{CieInfo, FdeInfo, PointerBases};

        // Synthetic FDE with 100 distinct max-save rows (each advancing PC and changing CFA
        // offset while saving r4) exceeds MAX_EHABI_ROWS_PER_FDE and must truncate cleanly.
        let mut insns = Vec::new();
        // DW_CFA_def_cfa r13, 0; DW_CFA_offset r4, 1 (offset = -4).
        insns.extend_from_slice(&[0x0c, 13, 0, 0x84, 1]);
        for i in 1u8..=100 {
            // DW_CFA_advance_loc 1; DW_CFA_def_cfa_offset (i * 4).
            insns.push(0x41);
            insns.push(0x0e);
            let off = u32::from(i) * 4;
            if off < 128 {
                insns.push(off as u8);
            } else {
                insns.push((off as u8 & 0x7f) | 0x80);
                insns.push((off >> 7) as u8);
            }
        }
        let mut img = Image::new(ByteOrder::Little);
        img.add(0x4000, insns.clone());
        let fde = FdeInfo {
            fde_addr: 0x4000,
            start_ip: 0x1000,
            end_ip: 0x2000,
            initial_location: 0x1000,
            expression_bias: 0,
            lsda: 0,
            insns_start: 0x4000,
            insns_end: 0x4000 + insns.len() as u64,
            cie: CieInfo {
                version: 1,
                addr_size: 4,
                segment_size: 0,
                code_align_factor: 2,
                data_align_factor: -4,
                return_addr_reg: 14,
                has_z_augmentation: false,
                is_signal_frame: false,
                is_b_key_frame: false,
                fde_encoding: 0,
                lsda_encoding: 0xff,
                handler: 0,
                initial_insns_start: 0x4000,
                initial_insns_end: 0x4000,
            },
        };
        let (rows, truncated) =
            collect_debug_body_rows(&img, &fde, &PointerBases::default()).unwrap();
        assert!(truncated);
        assert_eq!(rows.len(), MAX_EHABI_ROWS_PER_FDE);
    }
}
