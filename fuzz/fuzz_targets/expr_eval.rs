// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::{ByteOrder, SliceMemory};
use reunwind_dwarf::eval_expression;

const BASE: u64 = 0x2_0000;
const MAX_INPUT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT {
        return;
    }
    let selector = data[0];
    let program = &data[1..];
    let order = if selector & 4 != 0 {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let mem = SliceMemory::with_byte_order(BASE, program, order);
    // Register file: deterministic pseudo-values so DW_OP_breg/reg reads vary.
    let mut regs = [0u64; 32];
    for (i, reg) in regs.iter_mut().enumerate() {
        *reg = BASE + (i as u64) * 0x10;
    }
    let addr_size = if selector & 1 == 0 { 8 } else { 4 };
    let initial = (selector & 2 != 0).then_some(0x7fff_0000u64);
    // Bounded: evaluator caps steps at 8192 and stack depth at 128.
    let _ = eval_expression(
        &mem,
        &mem,
        &regs,
        addr_size,
        BASE,
        program.len() as u64,
        initial,
    );
    let _ = eval_expression(&mem, &mem, &regs, 8, BASE, program.len() as u64, None);
    let _ = eval_expression(&mem, &mem, &regs, 4, BASE, program.len() as u64, None);
});
