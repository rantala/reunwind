// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::{
    eval_expression, AArch64SignKey, CfaRule, CfiRegState, ExprResult, FrameRules, RegRule,
    RegisterLocation, RegisterReader,
};

const BASE: u64 = 0x2_0000;
const MAX_INPUT: usize = 4096;

fn extra_index(col: u64) -> Option<usize> {
    usize::try_from(col.checked_sub(64)?)
        .ok()
        .filter(|&i| i < 4)
}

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

fn exercise(data: &[u8]) -> Result<ExprResult, UnwindError> {
    if data.is_empty() || data.len() > MAX_INPUT {
        return Err(UnwindError::Invalid);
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
    let result = eval_expression(
        &mem,
        &mem,
        &regs,
        addr_size,
        BASE,
        program.len() as u64,
        initial,
    );
    if let Ok(ExprResult::Value(value) | ExprResult::Address(value)) = result {
        assert!(addr_size == 8 || value <= u64::from(u32::MAX));
    }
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

    let bias = if selector & 16 != 0 { 0x4000_0000 } else { 0 };
    let locations = [RegisterLocation::Reg(0); 32];
    let extra = [RegisterLocation::Null; 4];

    let mut cfa_row = CfiRegState::new(16, addr_size, false);
    cfa_row.expression_bias = bias;
    cfa_row.cfa = CfaRule::Expression {
        addr: BASE,
        len: program.len() as u64,
    };
    let _ = FrameRules::new(&cfa_row, &mem, &mem, &regs, &locations);

    let mut reg_row = CfiRegState::new(16, addr_size, false);
    reg_row.expression_bias = bias;
    reg_row.cfa = CfaRule::RegisterOffset { reg: 7, offset: 16 };
    let _ = reg_row.set_reg_rule(
        16,
        RegRule::Expression {
            addr: BASE,
            len: program.len() as u64,
        },
    );
    let _ = reg_row.set_reg_rule(
        6,
        RegRule::ValExpression {
            addr: BASE,
            len: program.len() as u64,
        },
    );
    let _ = reg_row.set_reg_rule(
        64,
        RegRule::ValExpression {
            addr: BASE,
            len: program.len() as u64,
        },
    );
    if let Ok(rules) = FrameRules::new(&reg_row, &mem, &mem, &regs, &locations) {
        let rules = rules.with_extra_columns(&extra, extra_index);
        let mut next = locations;
        let _ = rules.apply_registers(&mut next);
        let mut next_extra = extra;
        let _ = rules.apply_extra_registers(&mut next_extra);
    }
    result
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;
    use ExprResult::*;

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("aarch64-reserved-operation", Err(BadVersion)),
            ("aarch64-sign-plus", Ok(Value(0x102a941))),
            ("aarch64-sign-reserved-key", Err(BadVersion)),
            ("aarch64-sign-without-keys", Err(BadVersion)),
            ("absolute-of-minimum", Ok(Address(0x8000000000000000))),
            ("addr", Ok(Address(0x1122334455667788))),
            ("addr-4", Ok(Address(0xfedcba98))),
            ("binary-with-one-operand", Err(BadFrame)),
            ("branch-into-operand", Ok(Address(1))),
            ("breg-deref-plus", Err(Invalid)),
            ("breg-wraps-4", Ok(Address(0xffffffff))),
            ("bregx-unknown-register", Err(BadReg)),
            ("call-frame-cfa-is-rejected", Err(BadVersion)),
            ("cfa-alone", Ok(Address(0x7fff0000))),
            ("cfa-minus-16", Ok(Address(0x7ffefff0))),
            ("constants", Ok(Address(0xfeee6aff5d))),
            ("constants-be", Ok(Address(0xfeee6aff5d))),
            ("deref-4-be", Ok(Address(0x70000696))),
            ("deref-across-end", Err(Invalid)),
            ("deref-null", Err(Invalid)),
            ("deref-own-program", Ok(Address(0x9696969696060070))),
            ("deref-size-0", Err(BadFrame)),
            ("deref-size-3", Err(Invalid)),
            ("deref-size-5", Ok(Address(0x9696969605))),
            ("deref-size-8-at-4", Err(BadFrame)),
            ("deref-size-9", Err(BadFrame)),
            ("divide-by-zero", Err(BadFrame)),
            ("drop-empty", Err(BadFrame)),
            ("dup-empty", Err(BadFrame)),
            ("empty", Err(BadFrame)),
            ("gnu-encoded-indirect", Ok(Address(0x9696969696969696))),
            ("gnu-encoded-omit", Err(BadFrame)),
            ("gnu-encoded-udata4", Ok(Address(0x80000001))),
            ("logic", Ok(Address(0x2a))),
            ("loop-counts-down", Ok(Address(7))),
            ("loop-forever", Err(BadFrame)),
            ("modulo-by-zero", Err(BadFrame)),
            ("modulo-is-unsigned", Ok(Address(5))),
            ("negate-minimum-4", Ok(Address(0x80000000))),
            ("ocaml-breg-expression", Err(Invalid)),
            ("over-one", Err(BadFrame)),
            ("pick-past-bottom", Err(BadFrame)),
            ("plus-uconst-wraps", Ok(Address(1))),
            ("register-then-operator", Err(BadFrame)),
            ("regx", Ok(Register(0x3e8))),
            ("rot-two", Err(BadFrame)),
            ("shift-by-width", Ok(Address(0xffffffffffffffff))),
            ("shift-by-width-4", Ok(Address(0xffffffff))),
            ("signed-comparisons", Ok(Address(7))),
            ("signed-division-overflow", Ok(Address(0x8000000000000000))),
            ("signed-division-overflow-4", Ok(Address(0x80000000))),
            ("skip-before-start", Err(BadFrame)),
            ("skip-past-end", Err(BadFrame)),
            ("skip-self-loop", Err(BadFrame)),
            ("skip-to-end", Ok(Address(7))),
            ("stack-full", Ok(Address(0x80))),
            ("stack-operators", Ok(Address(0x40003))),
            ("stack-overflow", Err(BadFrame)),
            ("stack-value-then-operator", Err(BadFrame)),
            ("swap-one", Err(BadFrame)),
            ("truncated-const", Err(BadFrame)),
            ("unknown-operator", Err(BadVersion)),
        ];
        reunwind_fuzz::check_seeds("expr_eval", &expected, exercise);
    }
}
