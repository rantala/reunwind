// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use reunwind_dwarf::pe::{DW_EH_PE_PCREL, DW_EH_PE_SDATA4};
use reunwind_dwarf::{
    ByteOrder, CfaRule, PointerBases, SliceMemory, TableFormat, UnwindError, evaluate_cfi,
    evaluate_cfi_ranges, parse_fde, read_encoded_pointer, read_sleb128, read_uleb128,
    search_unwind_table,
};

// DWARF 5 §7.6, Figures C.1–C.2. Emit seven-bit groups until the
// remaining value fits in the final signed or unsigned group.
fn leb128(mut value: i128, signed: bool) -> Vec<u8> {
    let last = if signed { -64..64 } else { 0..128 };
    let mut bytes = Vec::new();
    while !last.contains(&value) {
        bytes.push(value as u8 | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8 & 0x7f);
    bytes
}

proptest! {
    #![proptest_config(ProptestConfig::with_failure_persistence(
        FileFailurePersistence::WithSource("proptest-regressions")
    ))]

    #[test]
    fn leb128_round_trip_and_truncation(bits in any::<u64>()) {
        for signed in [false, true] {
            let value = if signed { i128::from(bits as i64) } else { i128::from(bits) };
            let bytes = leb128(value, signed);
            let mem = SliceMemory::new(0, &bytes);
            let len = bytes.len() as u64;
            // Leave all bytes mapped so only the decoder's section bound stops it.
            for end in 0..=len {
                let mut addr = 0;
                let decoded = if signed {
                    read_sleb128(&mem, &mut addr, Some(end)).map(i128::from)
                } else {
                    read_uleb128(&mem, &mut addr, Some(end)).map(i128::from)
                };
                let expected = if end == len { Ok(value) } else { Err(UnwindError::BadFrame) };
                prop_assert_eq!(decoded, expected);
                prop_assert_eq!(addr, end);
            }
        }
    }

    #[test]
    fn relative_pointer_wraps_at_target_width(
        pc in any::<u32>(),
        delta in prop_oneof![Just(0i32), any::<i32>()],
    ) {
        // LSB Core 5.0 §10.5.1, signed displacement from the encoded field.
        let bytes = delta.to_le_bytes();
        let mem = SliceMemory::new(u64::from(pc), &bytes);
        for addr_size in [4, 8] {
            let bases = PointerBases { addr_size, ..PointerBases::default() };
            let mut addr = mem.base();
            let encoding = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
            let result = read_encoded_pointer(&mem, &mut addr, None, encoding, &bases);
            let sum = i64::from(pc) + i64::from(delta);
            let expected = match (delta, addr_size) {
                (0, _) => 0,
                (_, 4) => u64::from(sum as u32),
                _ => sum as u64,
            };
            prop_assert_eq!(result, Ok(Some(expected)));
            prop_assert_eq!(addr, mem.base() + bytes.len() as u64);
        }
    }

    #[test]
    fn single_ip_matches_cfi_ranges(
        rows in prop::collection::vec((1..=63u8, 0..=127u8), 1..=16),
    ) {
        // LSB Core 5.0 §10.6.1 and DWARF 5 §6.4.1. A version 1 CIE with
        // unit code alignment, followed by one FDE with absolute addresses.
        // AMD64 psABI §3.6.2 assigns RSP column 7 and RIP column 16.
        let mut bytes = vec![
            12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0x78, 16,
            0x0c, 7, 8, // DW_CFA_def_cfa (DWARF 5 §7.24)
        ];
        let start = 0x1000u64;
        let size: u64 = rows.iter().map(|&(width, _)| u64::from(width)).sum();
        let fde_addr = bytes.len() as u64;
        // The FDE length excludes its own four-byte field. Pad the record
        // to an address boundary with DW_CFA_nop (DWARF 5 §6.4.1, §7.24).
        let record_size = (24 + 3 * rows.len()).next_multiple_of(8);
        bytes.extend(((record_size - 4) as u32).to_le_bytes());
        bytes.extend((fde_addr as u32 + 4).to_le_bytes());
        bytes.extend(start.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        for &(width, offset) in &rows {
            // DW_CFA_def_cfa_offset, DW_CFA_advance_loc (DWARF 5 §7.24).
            bytes.extend([0x0e, offset, 0x40 | width]);
        }
        bytes.resize(fde_addr as usize + record_size, 0);
        let mem = SliceMemory::new(0, &bytes);
        let bases = PointerBases::new_64(None);
        let fde = parse_fde(&mem, fde_addr, None, &bases).unwrap();
        let mut ranges = Vec::new();
        evaluate_cfi_ranges(&mem, &fde, &bases, |lo, hi, state| {
            ranges.push((lo, hi, *state));
            0
        }).unwrap();
        prop_assert_eq!(ranges.len(), rows.len());
        let mut pc = start;
        for ((lo, hi, state), (width, offset)) in ranges.into_iter().zip(rows) {
            prop_assert_eq!((lo, hi), (pc, pc + u64::from(width)));
            let cfa = CfaRule::RegisterOffset { reg: 7, offset: i64::from(offset) };
            prop_assert_eq!(state.cfa, cfa);
            for ip in [lo, hi - 1] {
                prop_assert_eq!(evaluate_cfi(&mem, &fde, ip, &bases), Ok(state));
            }
            pc = hi;
        }
    }

    #[test]
    fn table_search_matches_linear_lookup(
        starts in prop::collection::btree_set(-128i32..=128, 0..=32),
        query in -129i32..=129,
        big_endian in any::<bool>(),
    ) {
        // LSB Core 5.0 §10.6.2. Each row has a relative start and FDE address.
        let base = 0x1000u64;
        let order = if big_endian { ByteOrder::Big } else { ByteOrder::Little };
        let mut table = Vec::new();
        let mut expected = Err(UnwindError::NoInfo);
        for (index, &start) in starts.iter().enumerate() {
            let fde = 0x200 + index as i32 * 16;
            for field in [start, fde] {
                table.extend(if big_endian { field.to_be_bytes() } else { field.to_le_bytes() });
            }
            if start <= query {
                expected = Ok(base + fde as u64);
            }
        }
        let mem = SliceMemory::with_byte_order(base, &table, order);
        let ip = base.wrapping_add_signed(i64::from(query));
        let result = search_unwind_table(
            &mem, base, starts.len() as u64, base, TableFormat::Sdata4Segbase, ip,
        );
        prop_assert_eq!(result, expected);
    }
}
