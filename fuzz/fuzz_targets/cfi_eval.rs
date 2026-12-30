// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::{ByteOrder, SliceMemory};
use reunwind_dwarf::eh_frame::{visit_section_fdes, CieInfo, FdeInfo};
use reunwind_dwarf::pe::DW_EH_PE_OMIT;
use reunwind_dwarf::{evaluate_cfi, evaluate_cfi_ranges, PointerBases};

const BASE: u64 = 0x5_0000;
const CODE_BASE: u64 = 0x1000;
const MAX_INPUT: usize = 16384;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let order = if data.first().is_some_and(|b| b & 0x40 != 0) {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let bases = PointerBases::new_64(Some(BASE));
    let mem = SliceMemory::with_byte_order(BASE, data, order);
    // Path 1: evaluate FDEs of a wire-format section. Walking the records
    // reaches an FDE after its CIE, which an .eh_frame CIE pointer requires
    // (LSB Core 5.0 section 10.6.1.2). The FDE count bounds repeated CIE runs.
    for is_debug in [false, true] {
        let mut fdes = 0usize;
        let len = data.len() as u64;
        let _ = visit_section_fdes(&mem, BASE, len, is_debug, 0, &bases, |fde| {
            let _ = evaluate_cfi(&mem, &fde, fde.start_ip, &bases);
            let _ = evaluate_cfi(&mem, &fde, fde.end_ip.saturating_sub(1), &bases);
            let mut rows = 0usize;
            let _ = evaluate_cfi_ranges(&mem, &fde, &bases, |_, _, _| {
                rows += 1;
                i32::from(rows > 4096)
            });
            fdes += 1;
            fdes < 16
        });
    }
    // Path 2: raw CFI bytecode (covers .cfi_escape producer bytes) under a
    // synthetic CIE. Byte 0 picks alignment factors, byte 1 is the CIE
    // program length, and the rest is the CIE program then the FDE program.
    if data.len() >= 2 {
        let selector = data[0];
        let program = &data[2..];
        let split = (usize::from(data[1])).min(program.len());
        let prog_mem = SliceMemory::with_byte_order(BASE, program, order);
        let code_align = u64::from(selector & 0x3) + 1;
        let data_align = i64::from((selector >> 2) & 0x7) - 4;
        let data_align = if data_align == 0 { -8 } else { data_align * 4 };
        let fde = FdeInfo {
            fde_addr: BASE,
            start_ip: CODE_BASE,
            end_ip: CODE_BASE + 0x400,
            initial_location: CODE_BASE,
            expression_bias: 0,
            lsda: 0,
            cie: CieInfo {
                version: 1,
                addr_size: if selector & 0x20 != 0 { 4 } else { 8 },
                segment_size: 0,
                code_align_factor: code_align,
                data_align_factor: data_align,
                return_addr_reg: u64::from((selector >> 5) & 0x3) + 1,
                has_z_augmentation: true,
                is_signal_frame: selector & 0x80 != 0,
                is_b_key_frame: false,
                fde_encoding: 0x1b,
                lsda_encoding: DW_EH_PE_OMIT,
                handler: 0,
                initial_insns_start: BASE,
                initial_insns_end: BASE + split as u64,
            },
            insns_start: BASE + split as u64,
            insns_end: BASE + program.len() as u64,
        };
        // Bounded: interpreter walks each byte once; remember-state depth 8,
        // register rules capped at 72 entries.
        let _ = evaluate_cfi(&prog_mem, &fde, CODE_BASE, &bases);
        let _ = evaluate_cfi(&prog_mem, &fde, CODE_BASE + 0x200, &bases);
        let mut rows = 0usize;
        let _ = evaluate_cfi_ranges(&prog_mem, &fde, &bases, |_, _, _| {
            rows += 1;
            if rows > 4096 {
                1
            } else {
                0
            }
        });
    }
});
