// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Synthetic `.ARM.exidx` / `.ARM.extab` tables (EHABI32 §6, §7, §10).

#![cfg(test)]

use reunwind_arch_arm::ehabi::{EntryContent, IndexTable, Personality};
use reunwind_arch_arm::{Cursor, FP, LR, PC, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{RegisterLocation, RegisterReader};

const TABLES: u64 = 0x1_0000;
const STACK: u64 = 0x8000;
const FUNCTION: u64 = 0x2000;
const PERSONALITY: u64 = 0x4000;
const LIVE_LR: u64 = 0x2f01;

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64, lr: u64) -> Registers {
    let mut regs = Registers([0; PC as usize + 1]);
    for (index, value) in regs.0.iter_mut().enumerate() {
        *value = 0x100 + index as u64;
    }
    regs.0[PC as usize] = pc;
    regs.0[SP as usize] = sp;
    regs.0[LR as usize] = lr;
    regs
}

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// The second word of an index entry, or the contents of its `.ARM.extab` entry.
enum Spec {
    CantUnwind,
    Inline(u32),
    /// Compact model words in `.ARM.extab` (EHABI32 §7.3).
    Compact(Vec<u32>),
    /// Generic model: personality routine address and the words that follow it (EHABI32 §7.2).
    Generic(u64, Vec<u32>),
}

/// R_ARM_PREL31 (AAELF32): a 31-bit place-relative offset; bit 31 is left clear.
fn prel31(place: u64, target: u64) -> u32 {
    (target.wrapping_sub(place) as u32) & 0x7fff_ffff
}

/// Lays out the index table at `TABLES`, followed by the `.ARM.extab` entries it references.
fn tables(entries: &[(u64, Spec)]) -> (Vec<u8>, IndexTable) {
    let len = entries.len() as u64 * 8;
    let mut index = Vec::new();
    let mut extab: Vec<u32> = Vec::new();
    for (number, (start, spec)) in entries.iter().enumerate() {
        let place = TABLES + number as u64 * 8;
        index.push(prel31(place, *start));
        let extab_addr = TABLES + len + extab.len() as u64 * 4;
        match spec {
            Spec::CantUnwind => index.push(1),
            Spec::Inline(word) => index.push(*word),
            Spec::Compact(entry) => {
                index.push(prel31(place + 4, extab_addr));
                extab.extend(entry);
            }
            Spec::Generic(personality, entry) => {
                index.push(prel31(place + 4, extab_addr));
                extab.push(prel31(extab_addr, *personality));
                extab.extend(entry);
            }
        }
    }
    index.extend(extab);
    (words(&index), IndexTable { addr: TABLES, len })
}

/// Encodes unwinding instructions with `__aeabi_unwind_cpp_pr0` inline when they fit in three
/// bytes, otherwise with `__aeabi_unwind_cpp_pr1` in `.ARM.extab`, padding with Finish (0xb0).
fn compact(insns: &[u8]) -> Spec {
    if insns.len() <= 3 {
        let mut bytes = [0xb0; 3];
        bytes[..insns.len()].copy_from_slice(insns);
        return Spec::Inline(u32::from_be_bytes([0x80, bytes[0], bytes[1], bytes[2]]));
    }
    let extra = (insns.len() - 2).div_ceil(4);
    let mut bytes = vec![0xb0; 2 + extra * 4];
    bytes[..insns.len()].copy_from_slice(insns);
    let mut entry = vec![u32::from_be_bytes([0x81, extra as u8, bytes[0], bytes[1]])];
    entry.extend(
        bytes[2..]
            .chunks(4)
            .map(|chunk| u32::from_be_bytes(chunk.try_into().unwrap())),
    );
    Spec::Compact(entry)
}

/// Unwinds one activation frame at `FUNCTION + 0x10` described by `spec`.
fn unwind_spec(
    spec: Spec,
    stack: &[u32],
    registers: &Registers,
) -> (Result<bool, UnwindError>, Cursor, Vec<u8>) {
    let (data, table) = tables(&[(FUNCTION, spec)]);
    let unwind_data = SliceMemory::new(TABLES, &data);
    let stack = words(stack);
    let memory = SliceMemory::new(STACK, &stack);
    let mut cursor = Cursor::new(registers).unwrap();
    let result = cursor.step_ehabi(&table, &unwind_data, &memory, registers);
    (result, cursor, stack)
}

fn unwind(insns: &[u8], stack: &[u32]) -> (Result<bool, UnwindError>, Cursor, Vec<u8>) {
    unwind_spec(
        compact(insns),
        stack,
        &captured(FUNCTION + 0x10, STACK, LIVE_LR),
    )
}

fn reg(cursor: &Cursor, stack: &[u8], reg: u64) -> Result<u64, UnwindError> {
    let registers = captured(FUNCTION + 0x10, STACK, LIVE_LR);
    cursor.read_reg(reg, &SliceMemory::new(STACK, stack), &registers)
}

fn assert_unchanged(cursor: &Cursor) {
    assert_eq!(cursor.pc(), FUNCTION + 0x10);
    assert_eq!(cursor.lookup_ip(), FUNCTION + 0x10);
    assert_eq!(cursor.location(SP), RegisterLocation::Val(STACK));
    assert_eq!(cursor.location(LR), RegisterLocation::Reg(LR as i32));
}

#[test]
fn index_lookup_binary_searches_function_starts() {
    let entries: Vec<(u64, Spec)> = (0..37)
        .map(|number| {
            // Function starts below and above the table: negative and positive prel31 offsets.
            // EHABI32 §6 allows a Thumb function start to carry bit 0.
            let start = 0x2000 + number * 0x1_0000 / 4;
            (start | (number & 1), Spec::CantUnwind)
        })
        .collect();
    let (data, table) = tables(&entries);
    let memory = SliceMemory::new(TABLES, &data);
    assert_eq!(
        table.lookup(&memory, 0x1fff),
        Err(UnwindError::NoInfo),
        "before the first function"
    );
    for number in 0..37u64 {
        let start = 0x2000 + number * 0x4000;
        for ip in [start, start + 1, start + 0x3ffe] {
            let entry = table.lookup(&memory, ip).unwrap();
            assert_eq!(entry.addr, TABLES + number * 8, "ip {ip:#x}");
            assert_eq!(entry.start_ip, start);
            let end = (number < 36).then_some(start + 0x4000);
            assert_eq!(entry.end_ip, end);
            assert_eq!(entry.content, EntryContent::CantUnwind);
        }
    }
    let last = table.lookup(&memory, u64::from(u32::MAX)).unwrap();
    assert_eq!(last.addr, TABLES + 36 * 8);
}

#[test]
fn index_entries_hold_cantunwind_inline_or_table_references() {
    let (data, table) = tables(&[
        (0x2000, Spec::CantUnwind),
        (0x2100, Spec::Inline(0x80a8_b0b0)),
        (0x2200, Spec::Compact(vec![0x80a8_b0b0])),
        (0x2300, Spec::Generic(PERSONALITY, vec![0x00a8_b0b0])),
    ]);
    let memory = SliceMemory::new(TABLES, &data);
    let content = |ip| table.lookup(&memory, ip).unwrap().content;
    assert_eq!(content(0x2000), EntryContent::CantUnwind);
    assert_eq!(content(0x2100), EntryContent::Inline(0x80a8_b0b0));
    assert_eq!(content(0x2200), EntryContent::Table(TABLES + 32));
    assert_eq!(content(0x2300), EntryContent::Table(TABLES + 36));
}

#[test]
fn malformed_index_tables_are_errors() {
    let (data, table) = tables(&[(0x2000, Spec::CantUnwind), (0x2100, Spec::CantUnwind)]);
    let memory = SliceMemory::new(TABLES, &data);
    let empty = IndexTable {
        addr: TABLES,
        len: 0,
    };
    assert_eq!(empty.lookup(&memory, 0x2000), Err(UnwindError::NoInfo));
    // Index entries are two words (EHABI32 §6).
    let ragged = IndexTable {
        addr: TABLES,
        len: 12,
    };
    assert_eq!(ragged.lookup(&memory, 0x2000), Err(UnwindError::Invalid));
    // Arm addresses are 32 bits wide.
    let wide = IndexTable {
        addr: 1 << 32,
        len: 8,
    };
    assert_eq!(wide.lookup(&memory, 0x2000), Err(UnwindError::Invalid));
    let crossing = IndexTable {
        addr: u64::from(u32::MAX) - 7,
        len: 16,
    };
    assert_eq!(crossing.lookup(&memory, 0x2000), Err(UnwindError::Invalid));
    // A table that claims more entries than memory holds.
    let truncated = IndexTable {
        addr: TABLES,
        len: table.len + 8,
    };
    assert_eq!(truncated.lookup(&memory, 0x2100), Err(UnwindError::Invalid));
    // A prel31 offset that leaves the 32-bit address space.
    let mut wrapping = data.clone();
    wrapping[..4].copy_from_slice(&prel31(TABLES, TABLES.wrapping_sub(0x2_0000)).to_le_bytes());
    let memory = SliceMemory::new(TABLES, &wrapping);
    let single = IndexTable {
        addr: TABLES,
        len: 8,
    };
    assert_eq!(single.lookup(&memory, 0x2000), Err(UnwindError::BadFrame));
}

#[test]
fn decodes_every_personality_form() {
    let (data, table) = tables(&[
        (0x2000, Spec::CantUnwind),
        (0x2100, Spec::Inline(0x80a8_b0b0)),
        (0x2200, Spec::Inline(0x8100_a8b0)),
        (0x2300, Spec::Inline(0x8101_a8b0)),
        (0x2400, Spec::Inline(0x83a8_b0b0)),
        (0x2500, Spec::Compact(vec![0x80a8_b0b0])),
        (
            0x2600,
            Spec::Compact(vec![0x8102_a801, 0xb0b0_b0b0, 0xb0b0_b0b0]),
        ),
        (0x2700, Spec::Compact(vec![0x8201_a801, 0xb0b0_b0b0])),
        (
            0x2800,
            Spec::Generic(PERSONALITY, vec![0x01a8_01b0, 0xb0b0_b0b0]),
        ),
        (0x2900, Spec::Compact(vec![0x8f00_b0b0])),
    ]);
    let memory = SliceMemory::new(TABLES, &data);
    let decode = |ip| table.lookup(&memory, ip).unwrap().decode(&memory);
    let extab = TABLES + 10 * 8;

    assert_eq!(decode(0x2000), Err(UnwindError::StopUnwind));
    let inline = decode(0x2100).unwrap();
    assert_eq!(inline.personality, Personality::Compact(0));
    assert_eq!(inline.handler_data, None);
    assert_eq!(decode(0x2200).unwrap().personality, Personality::Compact(1));
    // An inline entry has no room for additional instruction words.
    assert_eq!(decode(0x2300), Err(UnwindError::BadFrame));
    // Personality routine indices 3-15 are reserved (EHABI32 §7.3).
    assert_eq!(decode(0x2400), Err(UnwindError::BadFrame));
    let pr0 = decode(0x2500).unwrap();
    assert_eq!(pr0.personality, Personality::Compact(0));
    assert_eq!(pr0.handler_data, Some(extab + 4));
    let pr1 = decode(0x2600).unwrap();
    assert_eq!(pr1.personality, Personality::Compact(1));
    assert_eq!(pr1.handler_data, Some(extab + 4 + 12));
    let pr2 = decode(0x2700).unwrap();
    assert_eq!(pr2.personality, Personality::Compact(2));
    assert_eq!(pr2.handler_data, Some(extab + 16 + 8));
    let generic = decode(0x2800).unwrap();
    assert_eq!(generic.personality, Personality::Generic(PERSONALITY));
    assert_eq!(generic.handler_data, Some(extab + 24 + 12));
    assert_eq!(decode(0x2900), Err(UnwindError::BadFrame));
}

#[test]
fn popping_pc_requires_a_representable_final_vsp() {
    // EHABI32 §10.3: pop {pc}, Finish. Even the last complete word
    // needs a representable post-pop vsp, unlike a DWARF offset rule.
    let recipe = 0x8088_00b0;
    for spec in [Spec::Inline(recipe), Spec::Compact(vec![recipe])] {
        let (data, table) = tables(&[(FUNCTION, spec)]);
        let unwind_data = SliceMemory::new(TABLES, &data);
        for sp in [0xffff_fff8, 0xffff_fffc, 0xffff_fffe] {
            let regs = captured(FUNCTION + 0x10, sp, LIVE_LR);
            let mut cursor = Cursor::new(&regs).unwrap();
            let slot = 0x3000u32.to_le_bytes();
            let stack = SliceMemory::new(sp, &slot);
            let result = cursor.step_ehabi(&table, &unwind_data, &stack, &regs);
            if sp == 0xffff_fff8 {
                assert_eq!(result, Ok(true));
                assert_eq!((cursor.pc(), cursor.sp()), (0x3000, sp + 4));
            } else {
                assert_eq!(result, Err(UnwindError::BadFrame));
                assert_eq!((cursor.pc(), cursor.sp()), (FUNCTION + 0x10, sp));
            }
        }
    }
}

// Differential case for arm-exidx-reserved-bits.
#[test]
fn reserved_index_and_compact_bits_leave_cursor_unchanged() {
    let regs = captured(FUNCTION + 0x10, STACK, LIVE_LR);
    let bytes = words(&[0x444, 0x3001]);
    let stack = SliceMemory::new(STACK, &bytes);
    for bit in 28..=31 {
        for external in [false, true] {
            let word = 0x80a8_b0b0 | (1 << bit);
            let spec = if external {
                Spec::Compact(vec![word])
            } else {
                Spec::Inline(word)
            };
            let (mut data, table) = tables(&[(FUNCTION, spec)]);
            if bit == 31 {
                data[3] |= 0x80;
            }
            let memory = SliceMemory::new(TABLES, &data);
            let mut cursor = Cursor::new(&regs).unwrap();
            assert_eq!(
                cursor.step_ehabi(&table, &memory, &stack, &regs),
                Err(UnwindError::BadFrame)
            );
            assert_unchanged(&cursor);
        }
    }
}

#[test]
fn truncated_table_entries_are_errors() {
    // A `.ARM.extab` entry whose additional words run past the end of the table data.
    let (data, table) = tables(&[(FUNCTION, Spec::Compact(vec![0x8102_a801, 0]))]);
    let memory = SliceMemory::new(TABLES, &data);
    let registers = captured(FUNCTION + 0x10, STACK, LIVE_LR);
    let stack = words(&[0x444, 0x3001]);
    let stack = SliceMemory::new(STACK, &stack);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        cursor.step_ehabi(&table, &memory, &stack, &registers),
        Err(UnwindError::Invalid)
    );
    assert_unchanged(&cursor);

    // An index entry that points past the end of the table data.
    let mut bad = data.clone();
    bad[4..8].copy_from_slice(&prel31(TABLES + 4, TABLES + 0x100).to_le_bytes());
    let memory = SliceMemory::new(TABLES, &bad);
    assert_eq!(
        cursor.step_ehabi(&table, &memory, &stack, &registers),
        Err(UnwindError::Invalid)
    );
    assert_unchanged(&cursor);
}

#[test]
fn every_personality_form_runs_its_instructions() {
    // Each entry pops {r4, r14} (0xa8), skips two words (0x01), and finishes. The long forms
    // continue in the next words, most significant byte first (EHABI32 §10.2).
    let stack = [0x444, 0x3001, 0xdead, 0xbeef, 0xa0];
    let forms = [
        Spec::Inline(0x80a8_01b0),
        Spec::Compact(vec![0x80a8_01b0]),
        Spec::Compact(vec![0x8101_a801, 0xb0b0_b0b0]),
        Spec::Compact(vec![0x8201_a801, 0xb0b0_b0b0]),
        Spec::Generic(PERSONALITY, vec![0x00a8_01b0]),
        Spec::Generic(PERSONALITY, vec![0x01a8_01b0, 0xb0b0_b0b0]),
    ];
    for (number, form) in forms.into_iter().enumerate() {
        let registers = captured(FUNCTION + 0x10, STACK, LIVE_LR);
        let (result, cursor, stack) = unwind_spec(form, &stack, &registers);
        assert_eq!(result, Ok(true), "form {number}");
        assert_eq!(cursor.pc(), 0x3001, "form {number}");
        assert_eq!(reg(&cursor, &stack, 4), Ok(0x444));
        assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 16), "form {number}");
        assert_eq!(reg(&cursor, &stack, 0), Err(UnwindError::BadReg));
    }

    // a8 00 | 00 b1 01 b0 | b0 b0 b0 b0: vsp += 4 twice, then pop {r0}. Executing a word's
    // bytes least significant first would finish before popping r0.
    for form in [
        Spec::Compact(vec![0x8102_a800, 0x00b1_01b0, 0xb0b0_b0b0]),
        Spec::Generic(PERSONALITY, vec![0x02a8_0000, 0xb101_b0b0, 0xb0b0_b0b0]),
    ] {
        let registers = captured(FUNCTION + 0x10, STACK, LIVE_LR);
        let (result, cursor, stack) = unwind_spec(form, &stack, &registers);
        assert_eq!(result, Ok(true));
        assert_eq!(cursor.pc(), 0x3001);
        assert_eq!(reg(&cursor, &stack, 0), Ok(0xa0));
        assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 20));
    }
}

#[test]
fn vsp_adjustments_and_non_core_pops_only_move_vsp() {
    let cases: &[(&[u8], u64)] = &[
        // 00xxxxxx and 01xxxxxx: vsp += / -= (xxxxxx << 2) + 4.
        (&[0x00], 0x8004),
        (&[0x3f], 0x8100),
        (&[0x3f, 0x3f], 0x8200),
        (&[0x40], 0x7ffc),
        (&[0x7f], 0x7f00),
        // 10110010 uleb128: vsp += 0x204 + (uleb128 << 2).
        (&[0xb2, 0x00], 0x8204),
        (&[0xb2, 0x81, 0x01], 0x8408),
        // 10110011 sssscccc: FSTMFDX D[ssss]-D[ssss+cccc], 8N + 4 bytes.
        (&[0xb3, 0x12], 0x801c),
        (&[0xb3, 0x0f], 0x8084),
        // ehabi-pac-instructions: 10110100 pops the Return Address Authentication Code.
        (&[0xb4], 0x8004),
        // 10110101: use vsp as the authentication modifier.
        (&[0xb5], 0x8000),
        // 10111nnn: FSTMFDX D[8]-D[8+nnn].
        (&[0xb8], 0x800c),
        (&[0xbf], 0x8044),
        // 11000nnn (nnn != 6, 7): iWMMXt wR[10]-wR[10+nnn], 8 bytes each.
        (&[0xc0], 0x8008),
        (&[0xc5], 0x8030),
        // 11000110 sssscccc: iWMMXt wR[ssss]-wR[ssss+cccc].
        (&[0xc6, 0x23], 0x8020),
        (&[0xc6, 0xf0], 0x8008),
        // 11000111 0000iiii: iWMMXt wCGR under mask, 4 bytes each.
        (&[0xc7, 0x0b], 0x800c),
        // 11001000 sssscccc: VPUSH D[16+ssss]-D[16+ssss+cccc], 8N bytes.
        (&[0xc8, 0x02], 0x8018),
        (&[0xc8, 0xf0], 0x8008),
        // 11001001 sssscccc: VPUSH D[ssss]-D[ssss+cccc].
        (&[0xc9, 0x0f], 0x8080),
        (&[0xc9, 0xff], 0x8080),
        // 11010nnn: VPUSH D[8]-D[8+nnn].
        (&[0xd0], 0x8008),
        (&[0xd7], 0x8040),
        // Finish ends the sequence even before the end of the entry.
        (&[0xb0, 0x00], 0x8000),
    ];
    for &(insns, sp) in cases {
        let (result, cursor, stack) = unwind(insns, &[]);
        assert_eq!(result, Ok(true), "{insns:x?}");
        assert_eq!(reg(&cursor, &stack, SP), Ok(sp), "{insns:x?}");
        assert_eq!(cursor.pc(), LIVE_LR, "{insns:x?}");
        assert_eq!(cursor.lookup_ip(), LIVE_LR - 2);
    }
}

#[test]
fn reserved_spare_and_truncated_instructions_are_refused() {
    let cases: &[&[u8]] = &[
        // Reserved register-to-register move prefixes.
        &[0x9d],
        &[0x9f],
        // Spare 10110001 forms.
        &[0xb1, 0x00],
        &[0xb1, 0x10],
        &[0xb1, 0xff],
        // ehabi-reserved-register-ranges: out-of-range registers are Reserved (EHABI32 §10.3 e).
        &[0xb3, 0xf1],
        &[0xb3, 0x88],
        &[0xc6, 0xf1],
        &[0xc8, 0xf1],
        &[0xc8, 0x1f],
        // Spare (was Pop FPA) and other spare opcodes.
        &[0xb6],
        &[0xb7],
        &[0xc7, 0x00],
        &[0xc7, 0x10],
        &[0xca],
        &[0xcf],
        &[0xd8],
        &[0xe0],
        &[0xff],
        // An instruction cut short by the end of the entry.
        &[0x00, 0x00, 0x80],
        &[0x00, 0x00, 0xb1],
        &[0x00, 0x00, 0xb2],
        &[0x00, 0x00, 0xb3],
        &[0x00, 0x00, 0xc6],
        &[0x00, 0x00, 0xc7],
        &[0x00, 0x00, 0xc8],
        &[0x00, 0x00, 0xc9],
        &[0x00, 0xb2, 0x80, 0x80, 0x80, 0x80],
        // vsp increments beyond the 32-bit address space.
        &[0xb2, 0xff, 0xff, 0xff, 0xff, 0x0f],
        &[0xb2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
    ];
    for &insns in cases {
        let (result, cursor, _) = unwind(insns, &[]);
        assert_eq!(result, Err(UnwindError::BadFrame), "{insns:x?}");
        assert_unchanged(&cursor);
    }
    // 10000000 00000000: Refuse to unwind, like EXIDX_CANTUNWIND.
    let (result, cursor, _) = unwind(&[0x80, 0x00], &[]);
    assert_eq!(result, Err(UnwindError::StopUnwind));
    assert_unchanged(&cursor);
}

#[test]
fn vsp_stays_inside_the_32_bit_address_space() {
    for (sp, insns) in [(0x10, &[0x7f]), (0xffff_fff0, &[0x3f])] {
        let registers = captured(FUNCTION + 0x10, sp, LIVE_LR);
        let (result, cursor, _) = unwind_spec(compact(insns), &[], &registers);
        assert_eq!(result, Err(UnwindError::BadFrame), "sp {sp:#x}");
        assert_eq!(cursor.pc(), FUNCTION + 0x10);
    }
}

#[test]
fn restores_vfp_stack_saves_and_skips_fstmfdx_padding() {
    // EHABI32 §10.3: FSTMFDX saves D8 with a trailing word; VPUSH saves D19 next.
    let (result, cursor, stack) = unwind(&[0xb8, 0xc8, 0x30], &[1, 2, 0xffff_ffff, 3, 4]);
    assert_eq!(result, Ok(true));
    assert_eq!(reg(&cursor, &stack, 256 + 8), Ok(1 | 2 << 32));
    assert_eq!(reg(&cursor, &stack, 256 + 19), Ok(3 | 4 << 32));
    assert_eq!(cursor.sp(), STACK + 20);
    // AAPCS32 §6.1.2.1: only D8-D15 survive the call without a save.
    for (d, location) in [
        (0, RegisterLocation::Null),
        (7, RegisterLocation::Null),
        (9, RegisterLocation::Reg(256 + 9)),
        (16, RegisterLocation::Null),
    ] {
        assert_eq!(cursor.vfp_location(256 + d), Some(location), "D{d}");
    }
}

#[test]
fn pops_core_registers_lowest_first() {
    // 1000iiii iiiiiiii: pop {r4, r11, r14}.
    let (result, cursor, stack) = unwind(&[0x84, 0x81], &[0x444, 0xbbb, 0x3005]);
    assert_eq!(result, Ok(true));
    assert_eq!(cursor.pc(), 0x3005);
    assert_eq!(cursor.location(4), RegisterLocation::Mem(STACK));
    assert_eq!(cursor.location(FP), RegisterLocation::Mem(STACK + 4));
    assert_eq!(reg(&cursor, &stack, FP), Ok(0xbbb));
    assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 12));
    // The return address came from r14, which leaves the caller's r14 unknown.
    assert_eq!(cursor.location(LR), RegisterLocation::Null);
    // Callee-saved registers that were not popped keep their values (AAPCS32 §6.1.1),
    // argument and scratch registers do not.
    assert_eq!(reg(&cursor, &stack, 5), Ok(0x105));
    for scratch in [0, 1, 2, 3, 12] {
        assert_eq!(cursor.location(scratch), RegisterLocation::Null);
    }

    // 10100nnn and 10101nnn: pop r4-r[4+nnn], optionally r14.
    let (result, cursor, stack) = unwind(&[0xa3], &[4, 5, 6, 7]);
    assert_eq!(result, Ok(true));
    assert_eq!(cursor.pc(), LIVE_LR);
    assert_eq!(reg(&cursor, &stack, 7), Ok(7));
    assert_eq!(reg(&cursor, &stack, 8), Ok(0x108));
    assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 16));
    let (result, cursor, stack) = unwind(&[0xaf], &[4, 5, 6, 7, 8, 9, 10, 11, 0x3001]);
    assert_eq!(result, Ok(true));
    assert_eq!(cursor.pc(), 0x3001);
    assert_eq!(reg(&cursor, &stack, FP), Ok(11));
    assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 36));
    let (_, cursor, stack) = unwind(&[0xa0], &[4]);
    assert_eq!(reg(&cursor, &stack, 4), Ok(4));
    assert_eq!(reg(&cursor, &stack, 5), Ok(0x105));

    // 10110001 0000iiii: pop {r0, r3}.
    let (result, cursor, stack) = unwind(&[0xb1, 0x09], &[0xa0, 0xa3]);
    assert_eq!(result, Ok(true));
    assert_eq!(reg(&cursor, &stack, 0), Ok(0xa0));
    assert_eq!(reg(&cursor, &stack, 3), Ok(0xa3));
    assert_eq!(cursor.location(1), RegisterLocation::Null);
    assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 8));
}

#[test]
fn popping_pc_keeps_lr_and_popping_sp_replaces_vsp_after_the_instruction() {
    // pop {r15}: the caller's PC is popped, so the live r14 stays the caller's r14.
    let (result, cursor, stack) = unwind(&[0x88, 0x00], &[0x3000]);
    assert_eq!(result, Ok(true));
    assert_eq!(cursor.pc(), 0x3000);
    assert_eq!(reg(&cursor, &stack, LR), Ok(LIVE_LR));

    // pop {r4, r13}, then vsp += 4 from the loaded stack pointer.
    let (result, cursor, stack) = unwind(&[0x82, 0x01, 0x00], &[0x444, 0x9000]);
    assert_eq!(result, Ok(true));
    assert_eq!(reg(&cursor, &stack, 4), Ok(0x444));
    assert_eq!(reg(&cursor, &stack, SP), Ok(0x9004));

    // pop {r4-r15}, like glibc's `.save {r0-r15}` signal restorers.
    let mut saved: Vec<u32> = (4..16).map(|reg| 0x500 + reg).collect();
    saved[(SP - 4) as usize] = 0x9000;
    saved[(LR - 4) as usize] = 0x4001;
    saved[(PC - 4) as usize] = 0x3002;
    let (result, cursor, stack) = unwind(&[0x8f, 0xff], &saved);
    assert_eq!(result, Ok(true));
    assert_eq!(cursor.pc(), 0x3002);
    assert_eq!(reg(&cursor, &stack, SP), Ok(0x9000));
    assert_eq!(reg(&cursor, &stack, LR), Ok(0x4001));
    assert_eq!(reg(&cursor, &stack, 12), Ok(0x50c));

    // A popped PC of zero ends the stack.
    let (result, cursor, _) = unwind(&[0x88, 0x00], &[0]);
    assert_eq!(result, Ok(false));
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn sets_vsp_from_a_frame_pointer() {
    // vsp = r11; vsp -= 8; pop {r4, r14}: the frame record sits below r11.
    let mut registers = captured(FUNCTION + 0x10, STACK, LIVE_LR);
    registers.0[FP as usize] = STACK + 0x10;
    let (result, cursor, stack) = unwind_spec(
        compact(&[0x9b, 0x41, 0xa8]),
        &[0, 0, 0x444, 0x3001],
        &registers,
    );
    assert_eq!(result, Ok(true));
    assert_eq!(cursor.pc(), 0x3001);
    assert_eq!(reg(&cursor, &stack, 4), Ok(0x444));
    assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 0x10));

    // Thumb code uses r7 as its frame pointer.
    let mut registers = captured(FUNCTION + 0x10, STACK, LIVE_LR);
    registers.0[7] = STACK + 0x20;
    let (result, cursor, stack) = unwind_spec(compact(&[0x97]), &[], &registers);
    assert_eq!(result, Ok(true));
    assert_eq!(reg(&cursor, &stack, SP), Ok(STACK + 0x20));
}

#[test]
fn steps_through_a_call_chain() {
    // C at 0x2200 is a leaf, A at 0x2000 pushes {r4, r12, r14}, and B at 0x2100 cannot be
    // unwound. A's call is its last instruction, so its return address is B's first one.
    let (data, table) = tables(&[
        (0x2000, compact(&[0x85, 0x01])),
        (0x2101, Spec::CantUnwind),
        (0x2200, compact(&[0xb0])),
        (0x2300, compact(&[0x9c])),
    ]);
    let unwind_data = SliceMemory::new(TABLES, &data);
    let stack = words(&[0x444, 0xccc, 0x3001]);
    let memory = SliceMemory::new(STACK, &stack);

    let registers = captured(0x2211, STACK, 0x2101);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.lookup_ip(), 0x2210);
    assert!(
        cursor
            .step_ehabi(&table, &unwind_data, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x2101);
    assert_eq!(cursor.lookup_ip(), 0x20ff);
    assert_eq!(cursor.location(12), RegisterLocation::Null);
    // The caller's r14 is unknown, so a second leaf-style Finish has no return address.
    let mut leaf = cursor.clone();
    let entry = table.lookup(&unwind_data, 0x2200).unwrap();
    let entry = entry.decode(&unwind_data).unwrap();
    assert_eq!(
        leaf.apply_ehabi(&entry, &unwind_data, &memory, &registers),
        Ok(false)
    );
    assert_eq!((leaf.pc(), leaf.sp()), (0x2101, STACK));
    // An explicit use of a missing register as vsp still fails.
    let entry = table.lookup(&unwind_data, 0x2300).unwrap();
    let entry = entry.decode(&unwind_data).unwrap();
    assert_eq!(
        leaf.apply_ehabi(&entry, &unwind_data, &memory, &registers),
        Err(UnwindError::BadReg)
    );

    assert!(
        cursor
            .step_ehabi(&table, &unwind_data, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3001);
    assert_eq!(cursor.read_reg(12, &memory, &registers), Ok(0xccc));
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(STACK + 12));

    // EXIDX_CANTUNWIND stops the unwind and keeps the frame.
    let registers = captured(0x2105, STACK, 0x3001);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        cursor.step_ehabi(&table, &unwind_data, &memory, &registers),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!(cursor.pc(), 0x2105);
    // No entry covers code before the first function.
    let registers = captured(0x1000, STACK, 0x3001);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        cursor.step_ehabi(&table, &unwind_data, &memory, &registers),
        Err(UnwindError::NoInfo)
    );
}

#[test]
fn remote_finish_cannot_repeat_an_implicit_lr_as_sp_advances() {
    // arm-consumed-lr: EHABI32 §10.3, vsp += 8 then finish.
    let (data, table) = tables(&[(0x2000, compact(&[0x01, 0xb0]))]);
    let memory = SliceMemory::new(TABLES, &data);
    let regs = captured(0x2011, STACK, 0x2021);
    let mut c = Cursor::new_remote(&regs).unwrap();
    assert_eq!(c.step_ehabi(&table, &memory, &memory, &regs), Ok(true));
    assert_eq!(c.step_ehabi(&table, &memory, &memory, &regs), Ok(false));
    assert_eq!((c.pc(), c.sp()), (0x2021, STACK + 8));

    // After LR fallback there is no public LR slot to reuse either.
    let mut c = Cursor::new_remote(&regs).unwrap();
    assert_eq!(c.step_link_register(&memory, &regs), Ok(true));
    assert_eq!(c.step_ehabi(&table, &memory, &memory, &regs), Ok(false));
    assert_eq!((c.pc(), c.sp()), (0x2021, STACK));
}
