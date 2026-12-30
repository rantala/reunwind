// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::{ByteOrder, SliceMemory};
use reunwind_dwarf::eh_frame::visit_section_fdes;
use reunwind_dwarf::{parse_cie, parse_fde, scan_section_for_fde, DebugFrameSection, PointerBases};

const BASE: u64 = 0x3_0000;
const MAX_INPUT: usize = 16384;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mem = SliceMemory::with_byte_order(BASE, data, order);
        let bases = PointerBases::new_64(Some(BASE));
        let len = data.len() as u64;
        // CIE parsing at the section start, as .eh_frame and as .debug_frame.
        let _ = parse_cie(&mem, BASE, false, &bases);
        let _ = parse_cie(&mem, BASE, true, &bases);
        // FDE parsing at the start and at a fuzzer-chosen record offset.
        let _ = parse_fde(&mem, BASE, None, &bases);
        let section = DebugFrameSection { start: BASE, len };
        let _ = parse_fde(&mem, BASE, Some(section), &bases);
        if !data.is_empty() {
            let off = u64::from(data[0]) % len;
            let _ = parse_fde(&mem, BASE + off, None, &bases);
            let _ = parse_fde(&mem, BASE + off, Some(section), &bases);
        }
        // Whole-section scans: each record consumes at least 4 bytes, so the
        // input length bounds the work.
        for is_debug in [false, true] {
            let ip = BASE + 0x100;
            let _ = scan_section_for_fde(&mem, BASE, len, is_debug, 0, &bases, ip);
            let mut visited = 0usize;
            let _ = visit_section_fdes(&mem, BASE, len, is_debug, 0, &bases, |_| {
                visited += 1;
                visited < 4096
            });
        }
    }
});
