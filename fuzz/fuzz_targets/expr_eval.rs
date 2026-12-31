// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::{eval_expression, AArch64SignKey, RegisterReader};

const BASE: u64 = 0x2_0000;
const MAX_INPUT: usize = 4096;

struct FuzzRegs {
    values: [u64; 32],
    allow_aarch64_sign: bool,
}

impl RegisterReader for FuzzRegs {
    fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError> {
        self.values.read_dwarf_reg(dwarf_reg)
    }

    fn aarch64_sign(&self, key: AArch64SignKey, addr: u64, salt: u64) -> Result<u64, UnwindError> {
        if self.allow_aarch64_sign {
            Ok(((key as u64) << 56) ^ addr.rotate_left(7) ^ salt)
        } else {
            Err(UnwindError::BadVersion)
        }
    }
}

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
    let mut values = [0u64; 32];
    for (i, reg) in values.iter_mut().enumerate() {
        *reg = BASE + (i as u64) * 0x10;
    }
    let regs = FuzzRegs {
        values,
        allow_aarch64_sign: selector & 8 != 0,
    };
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
    let _ = eval_expression(
        &mem,
        &mem,
        &regs.values,
        8,
        BASE,
        program.len() as u64,
        None,
    );
    let _ = eval_expression(
        &mem,
        &mem,
        &regs.values,
        4,
        BASE,
        program.len() as u64,
        None,
    );
});
