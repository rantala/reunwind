// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::eh_frame::{visit_section_fdes, CieInfo, FdeInfo};
use reunwind_dwarf::pe::DW_EH_PE_OMIT;
use reunwind_dwarf::{
    evaluate_cfi, evaluate_cfi_ranges, CfaRule, CfiRegState, FrameRules, PointerBases, RegRule,
    RegisterLocation,
};

const BASE: u64 = 0x5_0000;
const CODE_BASE: u64 = 0x1000;
const MAX_INPUT: usize = 16384;
const MAX_ROWS: usize = 4096;
/// Rows to evaluate again on their own. Each one reruns the program.
const MAX_CHECKED_ROWS: usize = 8;

/// The rows of one FDE: how many there are, and the last one.
#[derive(Debug, PartialEq)]
struct Rows {
    count: usize,
    cfa: CfaRule,
    rules: Vec<(u64, RegRule)>,
}

/// The rows of the input as `.eh_frame`, as `.debug_frame` and as a raw program.
type Outcome = [Vec<Result<Rows, UnwindError>>; 3];

fn extra_index(col: u64) -> Option<usize> {
    usize::try_from(col.checked_sub(64)?)
        .ok()
        .filter(|&i| i < 8)
}

fn apply_row(mem: &SliceMemory<'_>, row: &CfiRegState, bias: u64) {
    let mut row = *row;
    row.expression_bias = bias;
    let regs = [0x8000u64; 32];
    let locations = [RegisterLocation::Reg(0); 32];
    let extra = [RegisterLocation::Null; 8];
    if let Ok(rules) = FrameRules::new(&row, mem, mem, &regs, &locations) {
        let rules = rules.with_extra_columns(&extra, extra_index);
        let mut next = locations;
        let _ = rules.apply_registers(&mut next);
        let mut next_extra = extra;
        let _ = rules.apply_extra_registers(&mut next_extra);
    }
}

/// Visit the rows of `fde` and check that a lookup inside a row finds it.
fn visit_rows(
    mem: &SliceMemory<'_>,
    fde: &FdeInfo,
    bases: &PointerBases,
) -> Result<Rows, UnwindError> {
    let mut count = 0;
    let mut next = fde.start_ip;
    let mut last = None;
    let result = evaluate_cfi_ranges(mem, fde, bases, |start, end, row| {
        // DWARF 5 section 6.4.1: rows are contiguous and stay in the function.
        assert!(start == next && start < end && end <= fde.end_ip);
        if count < MAX_CHECKED_ROWS {
            for ip in [start, end - 1] {
                assert_eq!(
                    evaluate_cfi(mem, fde, ip, bases).as_ref(),
                    Ok(row),
                    "{ip:#x}"
                );
            }
        }
        next = end;
        last = Some(*row);
        count += 1;
        i32::from(count == MAX_ROWS)
    });
    match result {
        Ok(0) => assert_eq!(next, fde.end_ip),
        Ok(_) => assert_eq!(count, MAX_ROWS),
        Err(error) => return Err(error),
    }
    // An empty function has no rows.
    let last = last.ok_or(UnwindError::NoInfo)?;
    Ok(Rows {
        count,
        cfa: last.cfa,
        rules: last.reg_rules().collect(),
    })
}

fn exercise(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    if data.len() > MAX_INPUT {
        return outcome;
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
            let bias = if is_debug { 0x1_0000 } else { 0 };
            if let Ok(row) = evaluate_cfi(&mem, &fde, fde.start_ip, &bases) {
                apply_row(&mem, &row, 0);
                if bias != 0 {
                    apply_row(&mem, &row, bias);
                }
            }
            if let Ok(row) = evaluate_cfi(&mem, &fde, fde.end_ip.saturating_sub(1), &bases) {
                apply_row(&mem, &row, bias);
            }
            outcome[usize::from(is_debug)].push(visit_rows(&mem, &fde, &bases));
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
        let bias = if selector & 0x10 != 0 { 0x1_0000 } else { 0 };
        // Bounded: interpreter walks each byte once; remember-state depth 8,
        // register rules capped at 72 entries.
        if let Ok(row) = evaluate_cfi(&prog_mem, &fde, CODE_BASE, &bases) {
            apply_row(&prog_mem, &row, 0);
            if bias != 0 {
                apply_row(&prog_mem, &row, bias);
            }
        }
        if let Ok(row) = evaluate_cfi(&prog_mem, &fde, CODE_BASE + 0x200, &bases) {
            apply_row(&prog_mem, &row, bias);
        }
        outcome[2].push(visit_rows(&prog_mem, &fde, &bases));
    }
    outcome
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;
    use CfaRule::RegisterOffset;
    use RegRule::*;

    fn rows(count: usize, cfa: CfaRule, rules: &[(u64, RegRule)]) -> Result<Rows, UnwindError> {
        Ok(Rows {
            count,
            cfa,
            rules: rules.to_vec(),
        })
    }

    /// The return address and 71 more columns, without the one restored.
    fn full_row() -> Vec<(u64, RegRule)> {
        let mut rules = vec![(0x10, Offset(-8))];
        rules.extend((101..172).map(|column| (column, SameValue)));
        rules
    }

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            (
                "aarch64-reserved-sign-state",
                [vec![], vec![], vec![Err(BadVersion)]],
            ),
            (
                "aarch64-sign-states",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        4,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            (
                "advance-in-cie",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        1,
                        RegisterOffset {
                            reg: 7,
                            offset: 0x20,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            ("advance-past-end", [vec![], vec![], vec![Err(BadFrame)]]),
            (
                "advance-to-exact-end",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        1,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            ("advance-truncated", [vec![], vec![], vec![Err(BadFrame)]]),
            (
                "advances",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        4,
                        RegisterOffset {
                            reg: 7,
                            offset: 0x20,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            (
                "advances-be",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        4,
                        RegisterOffset {
                            reg: 7,
                            offset: 0x20,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            (
                "cfa-offset-above-signed-range",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            (
                "cfa-offset-without-cfa",
                [vec![], vec![], vec![rows(1, CfaRule::Undefined, &[])]],
            ),
            (
                "column-above-32-bits",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            (
                "every-rule",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        2,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[
                            (3, Offset(-0x10)),
                            (4, Offset(-0x18)),
                            (5, Undefined),
                            (6, SameValue),
                            (8, Register(9)),
                            (
                                0xa,
                                Expression {
                                    addr: 0x50015,
                                    len: 2,
                                },
                            ),
                            (0xb, Offset(8)),
                            (0xc, ValOffset(-0x10)),
                            (0xd, ValOffset(0x10)),
                            (
                                0xe,
                                ValExpression {
                                    addr: 0x50023,
                                    len: 2,
                                },
                            ),
                            (0xf, Offset(0x18)),
                            (0x10, Offset(-8)),
                        ],
                    )],
                ],
            ),
            (
                "expression-empty",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        1,
                        CfaRule::Expression {
                            addr: 0x50007,
                            len: 0,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            (
                "expression-length-wraps",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            ("expression-past-end", [vec![], vec![], vec![Err(BadFrame)]]),
            (
                "gcc-riscv-def-cfa-register",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        3,
                        RegisterOffset {
                            reg: 2,
                            offset: 0x10,
                        },
                        &[(1, Offset(-0x20))],
                    )],
                ],
            ),
            (
                "gcc15-riscv-vector-epilogue",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        4,
                        RegisterOffset { reg: 2, offset: 0 },
                        &[(0x60, Offset(-0x10))],
                    )],
                ],
            ),
            (
                "libgcrypt-def-cfa-register",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        9,
                        RegisterOffset {
                            reg: 6,
                            offset: 0x18,
                        },
                        &[(0x10, Offset(-0x10))],
                    )],
                ],
            ),
            (
                "lld-duplicate-start-wire",
                [
                    vec![
                        rows(
                            2,
                            RegisterOffset {
                                reg: 7,
                                offset: 0x10,
                            },
                            &[(0x10, Offset(-8))],
                        ),
                        rows(
                            2,
                            RegisterOffset {
                                reg: 7,
                                offset: 0x20,
                            },
                            &[(0x10, Offset(-8))],
                        ),
                        rows(
                            1,
                            RegisterOffset { reg: 7, offset: 8 },
                            &[(0x10, Offset(-8))],
                        ),
                    ],
                    vec![],
                    vec![Err(BadFrame)],
                ],
            ),
            (
                "more-rules-than-a-row-holds",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            (
                "negative-offset-of-minimum",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            (
                "ocaml5-cfi-escape",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        5,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[(0x10, Offset(-0x10))],
                    )],
                ],
            ),
            ("offset-overflow", [vec![], vec![], vec![Err(BadFrame)]]),
            ("offset-sf-overflow", [vec![], vec![], vec![Err(BadFrame)]]),
            (
                "operand-crosses-into-fde",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            (
                "register-rule-cycle",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        1,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[
                            (3, Register(6)),
                            (6, Register(3)),
                            (7, Register(7)),
                            (0x10, Offset(-8)),
                        ],
                    )],
                ],
            ),
            (
                "remember-eight-deep",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        1,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            ("remember-overflow", [vec![], vec![], vec![Err(NoMem)]]),
            (
                "reserved-instruction",
                [vec![], vec![], vec![Err(BadVersion)]],
            ),
            (
                "restore-state-of-cie",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        1,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            (
                "restore-state-underflow",
                [vec![], vec![], vec![Err(BadFrame)]],
            ),
            (
                "restores",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        2,
                        RegisterOffset { reg: 7, offset: 8 },
                        &[
                            (3, Offset(-0x20)),
                            (0x10, Offset(-8)),
                            (0x40, Offset(-0x28)),
                        ],
                    )],
                ],
            ),
            (
                "row-full-then-restored",
                [
                    vec![],
                    vec![],
                    vec![rows(1, RegisterOffset { reg: 7, offset: 8 }, &full_row())],
                ],
            ),
            (
                "set-loc",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        2,
                        RegisterOffset {
                            reg: 7,
                            offset: 0x20,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            ("set-loc-backwards", [vec![], vec![], vec![Err(BadFrame)]]),
            ("set-loc-stationary", [vec![], vec![], vec![Err(BadFrame)]]),
            (
                "signed-cfa",
                [
                    vec![],
                    vec![],
                    vec![rows(
                        2,
                        RegisterOffset {
                            reg: 6,
                            offset: 0x20,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                ],
            ),
            (
                "sve-epilogue",
                [
                    vec![rows(
                        2,
                        RegisterOffset {
                            reg: 0x1f,
                            offset: 0x10,
                        },
                        &[],
                    )],
                    vec![],
                    vec![Err(BadFrame)],
                ],
            ),
            (
                "sve-epilogue-other-offset",
                [
                    vec![rows(
                        2,
                        CfaRule::Expression {
                            addr: 0x5002f,
                            len: 0xa,
                        },
                        &[],
                    )],
                    vec![],
                    vec![Err(BadFrame)],
                ],
            ),
            (
                "wire-single-fde",
                [
                    vec![rows(
                        2,
                        RegisterOffset {
                            reg: 7,
                            offset: 0x10,
                        },
                        &[(0x10, Offset(-8))],
                    )],
                    vec![],
                    vec![Err(BadFrame)],
                ],
            ),
            (
                "without-cfa",
                [
                    vec![],
                    vec![],
                    vec![rows(1, CfaRule::Undefined, &[(0x10, Offset(-8))])],
                ],
            ),
        ];
        reunwind_fuzz::check_seeds("cfi_eval", &expected, exercise);
    }
}
