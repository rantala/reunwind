// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::{ByteOrder, SliceMemory};
use reunwind_dwarf::{
    parse_eh_frame_hdr, search_eh_frame_table, search_remote_unwind_table, search_unwind_table,
    search_unwind_table_sized, PointerBases, TableFormat,
};

const BASE: u64 = 0x1_0000;
const MAX_INPUT: usize = 8192;

/// Parse the input as a version-one header followed by its records, then
/// search it (LSB Core 5.0 section 10.6.2).
fn header(data: &[u8], order: ByteOrder) {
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
                if let Ok(fde) = hdr.find_fde(&mem, scan, &bases, ip) {
                    assert!((fde.start_ip..fde.end_ip).contains(&ip));
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 || data.len() > MAX_INPUT {
        return;
    }
    let order = if data[1] & 2 != 0 {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    header(data, order);
    let format = match data[0] % 3 {
        0 => TableFormat::Sdata4Segbase,
        1 => TableFormat::Sdata8Segbase,
        _ => TableFormat::Sdata4IpOffset,
    };
    let addr_size = if data[1] & 1 == 0 { 4 } else { 8 };
    let table = &data[2..];
    let entry_size: u64 = match format {
        TableFormat::Sdata8Segbase => 16,
        _ => 8,
    };
    // Bounded: entry count never exceeds complete entries in the input.
    let max_entries = (table.len() as u64) / entry_size;
    let entry_count = u64::from(data[1] >> 2) % (max_entries + 1);
    let ip = BASE.wrapping_add(u64::from(data[2]) * 0x37);
    let mem = SliceMemory::with_byte_order(BASE, table, order);
    // Binary search does O(log n) bounded reads.
    let _ = search_unwind_table(&mem, BASE, entry_count, BASE, format, ip);
    let _ = search_unwind_table_sized(&mem, BASE, entry_count, BASE, format, ip, addr_size);
    let _ = search_unwind_table_sized(&mem, BASE, entry_count, BASE, format, ip, 4);
    let _ = search_unwind_table_sized(&mem, BASE, entry_count, BASE, format, ip, 8);
    let _ = search_remote_unwind_table(&mem, BASE, entry_count, BASE, format, ip, addr_size, Ok);
});
