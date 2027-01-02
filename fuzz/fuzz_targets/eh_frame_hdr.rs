// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::{
    parse_eh_frame_hdr, search_eh_frame_table, search_remote_unwind_table, search_unwind_table,
    search_unwind_table_sized, FdeInfo, PointerBases, TableFormat,
};

const BASE: u64 = 0x1_0000;
const MAX_INPUT: usize = 8192;

/// Parse the input as a version-one header followed by its records, then
/// search it (LSB Core 5.0 section 10.6.2).
fn header(
    data: &[u8],
    order: ByteOrder,
    lookup: &mut impl FnMut(u64, u64, Result<FdeInfo, UnwindError>),
) {
    let mem = SliceMemory::with_byte_order(BASE, data, order);
    let end = BASE + data.len() as u64;
    let bases = PointerBases::new_64(Some(BASE));
    let Ok(whole) = parse_eh_frame_hdr(&mem, BASE, end, &bases) else {
        return;
    };
    // The records can follow the header. Ending it there exercises an exact
    // table as well as one with room for entries missing from the count.
    let exact = (BASE..end)
        .contains(&whole.eh_frame_ptr)
        .then_some(whole.eh_frame_ptr);
    let ips = [
        0,
        0x1000,
        0x1040,
        0x1090,
        0x1110, // Only the longer duplicate in the nested seeds covers this IP.
        BASE + u64::from(data[data.len() - 1]),
    ];
    for hdr_end in [Some(end), exact].into_iter().flatten() {
        let Ok(hdr) = parse_eh_frame_hdr(&mem, BASE, hdr_end, &bases) else {
            continue;
        };
        for ip in ips {
            if let Some(table) = &hdr.table {
                let _ = search_eh_frame_table(&mem, table, &bases, ip);
            }
            for scan in [None, Some((BASE, end))] {
                let result = hdr.find_fde(&mem, scan, &bases, ip);
                if let Ok(fde) = result {
                    assert!((fde.start_ip..fde.end_ip).contains(&ip));
                }
                if scan.is_some() {
                    lookup(hdr_end, ip, result);
                }
            }
        }
    }
}

fn exercise(
    data: &[u8],
    mut lookup: impl FnMut(u64, u64, Result<FdeInfo, UnwindError>),
) -> Result<u64, UnwindError> {
    if data.len() < 4 || data.len() > MAX_INPUT {
        return Err(UnwindError::Invalid);
    }
    // LSB Core 5.0 §10.6.2: byte 1 encodes the .eh_frame pointer. It
    // cannot tell us the byte order of the containing ELF file.
    for order in [ByteOrder::Little, ByteOrder::Big] {
        header(data, order, &mut lookup);
    }

    // Raw tables have a separate format, flags/count and u16 query prefix.
    let order = if data[1] & 2 != 0 {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let format = match data[0] % 3 {
        0 => TableFormat::Sdata4Segbase,
        1 => TableFormat::Sdata8Segbase,
        _ => TableFormat::Sdata4IpOffset,
    };
    let addr_size = if data[1] & 1 == 0 { 4 } else { 8 };
    let ip = BASE + u64::from(u16::from_le_bytes([data[2], data[3]]));
    let table = &data[4..];
    let entry_size: u64 = match format {
        TableFormat::Sdata8Segbase => 16,
        _ => 8,
    };
    // Bounded: entry count never exceeds complete entries in the input.
    let max_entries = (table.len() as u64) / entry_size;
    let entry_count = u64::from(data[1] >> 2).min(max_entries);
    let mem = SliceMemory::with_byte_order(BASE, table, order);
    // Binary search does O(log n) bounded reads.
    let _ = search_unwind_table_sized(&mem, BASE, entry_count, BASE, format, ip, addr_size);
    let _ = search_unwind_table_sized(&mem, BASE, entry_count, BASE, format, ip, 4);
    let _ = search_unwind_table_sized(&mem, BASE, entry_count, BASE, format, ip, 8);
    let _ = search_remote_unwind_table(&mem, BASE, entry_count, BASE, format, ip, addr_size, Ok);
    search_unwind_table(&mem, BASE, entry_count, BASE, format, ip)
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data, |_, _, _| {});
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_lookups_reach_the_nested_and_duplicate_records() {
        let outer = 0x1000..0x1100;
        let inner = 0x1040..0x1080;
        let duplicate = 0x1000..0x1140;
        // LSB Core 5.0 §10.6.2: 12-byte prefix and two 8-byte index pairs.
        // A complete index makes a miss final. A suspect count allows a
        // bounded scan for the wider duplicate (eh-frame-hdr-scan-fallback).
        let exact = BASE + 12 + 2 * 8;
        for (seed, middle, exact_tail) in [
            (
                include_bytes!("../corpus/eh_frame_hdr/header-nested"),
                inner.clone(),
                Err(UnwindError::NoInfo),
            ),
            (
                include_bytes!("../corpus/eh_frame_hdr/header-nested-be"),
                inner.clone(),
                Err(UnwindError::NoInfo),
            ),
            (
                include_bytes!("../corpus/eh_frame_hdr/header-long-count"),
                inner,
                Ok(duplicate.clone()),
            ),
            (
                include_bytes!("../corpus/eh_frame_hdr/header-short-count"),
                outer.clone(),
                Ok(duplicate.clone()),
            ),
        ] {
            let mut lookups = Vec::new();
            let _ = exercise(seed, |end, ip, result| {
                lookups.push((end, ip, result.map(|fde| fde.start_ip..fde.end_ip)));
            });
            let whole = BASE + seed.len() as u64;
            for end in [whole, exact] {
                assert!(lookups.contains(&(end, 0x1000, Ok(outer.clone()))));
                assert!(lookups.contains(&(end, 0x1040, Ok(middle.clone()))));
                assert!(lookups.contains(&(end, 0x1090, Ok(outer.clone()))));
            }
            assert!(lookups.contains(&(whole, 0x1110, Ok(duplicate.clone()))));
            assert!(lookups.contains(&(exact, 0x1110, exact_tail)));
        }
    }

    #[test]
    fn raw_seeds_reach_the_last_entry() {
        for (seed, offset) in [
            (
                &include_bytes!("../corpus/eh_frame_hdr/sdata4-3-entries")[..],
                0x880,
            ),
            (
                &include_bytes!("../corpus/eh_frame_hdr/sdata4-3-entries-be")[..],
                0x880,
            ),
            (
                &include_bytes!("../corpus/eh_frame_hdr/sdata8-2-entries")[..],
                0x2100,
            ),
        ] {
            assert_eq!(exercise(seed, |_, _, _| {}), Ok(BASE + offset));
        }
    }

    #[test]
    fn empty_table_reaches_the_search() {
        let seed = include_bytes!("../corpus/eh_frame_hdr/empty");
        assert_eq!(exercise(seed, |_, _, _| {}), Err(UnwindError::NoInfo));
    }

    #[test]
    fn truncated_last_pair_leaves_two_searchable_entries() {
        let seed = include_bytes!("../corpus/eh_frame_hdr/truncated-entry");
        assert_eq!(exercise(seed, |_, _, _| {}), Ok(BASE + 0x840));
    }

    #[test]
    fn query_is_independent_of_the_first_table_entry() {
        let mut seed = *include_bytes!("../corpus/eh_frame_hdr/sdata4-3-entries");
        for (ip, fde) in [(0x100u16, 0x800), (0x280, 0x840), (0x400, 0x880)] {
            seed[2..4].copy_from_slice(&ip.to_le_bytes());
            assert_eq!(exercise(&seed, |_, _, _| {}), Ok(BASE + fde));
        }
    }

    #[test]
    fn cie_entries_point_to_the_first_record() {
        // LSB Core 5.0 section 10.6.2: pcrel header pointer, datarel table.
        let seed = include_bytes!("../corpus/eh_frame_hdr/header-entry-names-the-cie");
        let word = |at| u32::from_le_bytes(seed[at..at + 4].try_into().unwrap());
        let cie = 4 + word(4);
        assert_eq!(cie, 12 + 8 * word(8));
        assert_eq!(word(cie as usize + 4), 0);
        assert_eq!(word(8), 3);
        for i in 0..3 {
            assert_eq!(word(16 + i * 8), cie);
        }
    }

    type Lookups = [Result<u64, UnwindError>; 4];

    /// Look up four addresses in the table alone, then with the records to
    /// scan. A result is the start of the FDE.
    fn lookups(data: &[u8]) -> Result<[Lookups; 2], UnwindError> {
        let end = BASE + data.len() as u64;
        let bases = PointerBases::new_64(Some(BASE));
        let parse = |order| {
            let mem = SliceMemory::with_byte_order(BASE, data, order);
            Ok((mem, parse_eh_frame_hdr(&mem, BASE, end, &bases)?))
        };
        // Only the right byte order puts the records inside the seed.
        let (mem, header) = match parse(ByteOrder::Big)? {
            big if (BASE..end).contains(&big.1.eh_frame_ptr) => big,
            _ => parse(ByteOrder::Little)?,
        };
        Ok([None, Some((BASE, end))].map(|scan| {
            [0x1000, 0x1040, 0x1090, 0x1110]
                .map(|ip| Ok(header.find_fde(&mem, scan, &bases, ip)?.start_ip))
        }))
    }

    #[test]
    fn header_seeds_have_their_outcomes() {
        use UnwindError::*;
        // The FDEs start at 0x1000, 0x1040 and 0x1080, and end at 0x1100.
        let found = [Ok(0x1000), Ok(0x1040), Ok(0x1080), Err(NoInfo)];
        // A miss reports the damage in the table when there was any.
        let scanned = [Ok(0x1000), Ok(0x1040), Ok(0x1080), Err(BadFrame)];
        let nested = [Ok(0x1000), Ok(0x1040), Ok(0x1000), Ok(0x1000)];
        let expected = [
            ("empty", Err(BadVersion)),
            ("header-displaced-keys", Ok([found, found])),
            ("header-entry-names-the-cie", Ok([[Err(NoInfo); 4], found])),
            (
                "header-entry-names-the-header",
                Ok([[Err(BadFrame); 4], scanned]),
            ),
            (
                "header-entry-unmapped",
                Ok([[found[0], Err(Invalid), found[2], found[3]], found]),
            ),
            (
                "header-entry-wraps",
                Ok([[found[0], found[1], Err(Invalid), Err(Invalid)], scanned]),
            ),
            (
                "header-equal-keys",
                Ok([[found[0], found[1], Err(NoInfo), Err(NoInfo)], found]),
            ),
            ("header-long-count", Ok([[Err(BadFrame); 4], nested])),
            (
                "header-nested",
                Ok([[nested[0], nested[1], Err(NoInfo), Err(NoInfo)], nested]),
            ),
            (
                "header-nested-be",
                Ok([[nested[0], nested[1], Err(NoInfo), Err(NoInfo)], nested]),
            ),
            ("header-sdata8-table", Ok([found, found])),
            (
                "header-short-count",
                Ok([
                    [Ok(0x1000), Ok(0x1000), Ok(0x1000), Err(NoInfo)],
                    [Ok(0x1000); 4],
                ]),
            ),
            ("header-udata8-count", Ok([found, found])),
            ("header-uleb-count", Ok([found, found])),
            ("header-unsorted", Ok([found, found])),
            ("header-version-2", Err(BadVersion)),
            ("header-without-table", Ok([[Err(NoInfo); 4], found])),
            ("header-zero-count", Ok([[Err(NoInfo); 4], found])),
            // Raw tables, which have no header.
            ("sdata4-3-entries", Err(BadVersion)),
            ("sdata4-3-entries-be", Err(BadVersion)),
            (
                "sdata8-2-entries",
                Ok([[Err(NoInfo); 4], [Err(BadFrame); 4]]),
            ),
            ("truncated-entry", Err(BadVersion)),
        ];
        reunwind_fuzz::check_seeds("eh_frame_hdr", &expected, lookups);
    }
}
