// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Apply a DWARF call-frame row to register locations (DWARF 5 §6.4.2).

use reunwind_core::{MemoryAccess, UnwRegnum, UnwindError};

use crate::{
    CfaRule, CfiRegState, ExprResult, RegRule, RegisterReader, address_mask, expr::eval_relocated,
};

/// Where a register's value resides in an unwind frame.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RegisterLocation {
    /// Undefined or unrecoverable.
    Null,
    /// Live in a register from the initial context.
    Reg(UnwRegnum),
    /// Saved in target memory.
    Mem(u64),
    /// A materialized value, such as the CFA.
    Val(u64),
}

/// A DWARF row evaluated against the current frame to find caller register locations.
pub struct FrameRules<'a> {
    row: &'a CfiRegState,
    unwind_data: &'a dyn MemoryAccess,
    memory: &'a dyn MemoryAccess,
    registers: &'a dyn RegisterReader,
    locations: &'a [RegisterLocation],
    extra: ExtraColumns<'a>,
    cfa: u64,
}

/// Locations of columns far above the dense ones, with the index of each column.
#[derive(Copy, Clone)]
struct ExtraColumns<'a> {
    locations: &'a [RegisterLocation],
    index: fn(u64) -> Option<usize>,
}

impl<'a> FrameRules<'a> {
    /// Compute the CFA. Expression bytes and target memory may reside in different address spaces.
    pub fn new(
        row: &'a CfiRegState,
        unwind_data: &'a dyn MemoryAccess,
        memory: &'a dyn MemoryAccess,
        registers: &'a dyn RegisterReader,
        locations: &'a [RegisterLocation],
    ) -> Result<Self, UnwindError> {
        let cfa = match row.cfa {
            // DEVIATION(missing-cfa-rule, DWARF 5 §6.4.1): Return UNW_EBADFRAME
            // when CFI never defines a CFA. The pinned libunwind asserts in builds
            // with assertions enabled and tries to evaluate a missing rule otherwise.
            // Why: libunwind's CFA evaluator assumes every non-register CFA rule is
            // an expression (commit 27f5f9fa).
            CfaRule::Undefined => return Err(UnwindError::BadFrame),
            CfaRule::RegisterOffset { reg, offset } => {
                registers.read_dwarf_reg(reg)?.wrapping_add_signed(offset)
                    & address_mask(row.addr_size)
            }
            CfaRule::Expression { addr, len } => {
                match eval_relocated(
                    unwind_data,
                    memory,
                    registers,
                    row.addr_size,
                    addr,
                    len,
                    None,
                    row.expression_bias,
                )? {
                    ExprResult::Address(value) | ExprResult::Value(value) => value,
                    ExprResult::Register(reg) => {
                        registers.read_dwarf_reg(reg)? & address_mask(row.addr_size)
                    }
                }
            }
        };
        Ok(Self {
            row,
            unwind_data,
            memory,
            registers,
            locations,
            extra: ExtraColumns {
                locations: &[],
                index: |_| None,
            },
            cfa,
        })
    }

    /// Add the current locations of registers whose columns lie beyond the dense slice.
    /// `index` gives the position of such a column in `locations`.
    #[must_use]
    pub const fn with_extra_columns(
        mut self,
        locations: &'a [RegisterLocation],
        index: fn(u64) -> Option<usize>,
    ) -> Self {
        self.extra = ExtraColumns { locations, index };
        self
    }

    pub const fn cfa(&self) -> u64 {
        self.cfa
    }

    /// Apply the row's rule for a register, with the caller providing the architecture default.
    pub fn register(
        &self,
        reg: u64,
        default: RegisterLocation,
    ) -> Result<RegisterLocation, UnwindError> {
        self.register_with(
            reg,
            default,
            |reg| self.previous(reg),
            core::convert::identity,
        )
    }

    /// Apply the explicit rules in one pass over the row. The caller initializes
    /// `next` with its architecture defaults. Register sources still use the
    /// previous frame's locations, and columns outside `next` are ignored.
    /// If evaluation fails, locations updated before the error remain in `next`.
    pub fn apply_registers(&self, next: &mut [RegisterLocation]) -> Result<(), UnwindError> {
        for (reg, rule) in self.row.reg_rules() {
            if reg >= next.len() as u64 {
                break;
            }
            let slot = &mut next[reg as usize];
            *slot = self.apply_rule(
                reg,
                rule,
                *slot,
                |reg| self.previous(reg),
                core::convert::identity,
            )?;
        }
        Ok(())
    }

    /// Apply the explicit rules for the extra columns. A register whose rule cannot be
    /// evaluated becomes unavailable, except an explicit `StopUnwind` which ends the step.
    pub fn apply_extra_registers(&self, next: &mut [RegisterLocation]) -> Result<(), UnwindError> {
        for (reg, rule) in self.row.reg_rules() {
            if let Some(slot) = (self.extra.index)(reg).and_then(|index| next.get_mut(index)) {
                *slot = match self.apply_rule(
                    reg,
                    rule,
                    *slot,
                    |reg| self.previous(reg),
                    core::convert::identity,
                ) {
                    Ok(loc) => loc,
                    Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                    Err(_) => RegisterLocation::Null,
                };
            }
        }
        Ok(())
    }

    /// Apply a rule for a register whose location may require architecture-specific composition.
    ///
    /// `previous` resolves a DWARF column in the current frame. `location` converts a plain
    /// memory, value, or undefined location into the caller's representation.
    pub fn register_with<T>(
        &self,
        reg: u64,
        default: T,
        previous: impl FnOnce(u64) -> T,
        location: impl FnOnce(RegisterLocation) -> T,
    ) -> Result<T, UnwindError> {
        self.apply_rule(reg, self.row.reg_rule(reg), default, previous, location)
    }

    /// Apply a pre-fetched rule for a register whose location may require
    /// architecture-specific composition.
    pub fn apply_rule_with<T>(
        &self,
        reg: u64,
        rule: RegRule,
        default: T,
        previous: impl FnOnce(u64) -> T,
        location: impl FnOnce(RegisterLocation) -> T,
    ) -> Result<T, UnwindError> {
        self.apply_rule(reg, rule, default, previous, location)
    }

    fn apply_rule<T>(
        &self,
        reg: u64,
        rule: RegRule,
        default: T,
        previous: impl FnOnce(u64) -> T,
        location: impl FnOnce(RegisterLocation) -> T,
    ) -> Result<T, UnwindError> {
        Ok(match rule {
            RegRule::Default => default,
            RegRule::Undefined => location(RegisterLocation::Null),
            RegRule::SameValue => previous(reg),
            RegRule::Offset(offset) => location(RegisterLocation::Mem(self.cfa_plus(offset))),
            // DEVIATION(dw-cfa-val-offset, DWARF 5 §6.4.2.3): The restored register
            // holds CFA plus offset directly.
            RegRule::ValOffset(offset) => location(RegisterLocation::Val(self.cfa_plus(offset))),
            // DEVIATION(dw-cfa-register-current-frame, DWARF 5 §6.4.1): `DW_CFA_register`
            // means the caller's value is in register `source` of the frame being unwound, so
            // it resolves to that register's location in this frame (`self.previous`), before
            // any rule of this row restores `source` itself. libunwind resolves it to the
            // location `source` gets in the caller after the step, which for
            // `push %rbx; mov 8(%rsp), %rbx; .cfi_register %rip, %rbx` yields the caller's
            // %rbx as the return address. Interop impact: such frames unwind to the real
            // caller here; libunwind reports the stale register value as a frame (perf shows a
            // bogus frame and ends the chain there). Compilers rarely emit `DW_CFA_register`
            // for the return address, so mostly hand-written CFI is affected.
            // Why: libunwind's `apply_reg_state` started resolving `DW_CFA_register` through
            // the new locations in commit 58d3457f (PR #86), which reworked `Gparser.c` for
            // AArch64 PLT recognition; no upstream fix exists yet.
            RegRule::Register(source) => previous(source),
            RegRule::Expression { addr, len } => match self.expression(addr, len)? {
                ExprResult::Address(addr) => location(RegisterLocation::Mem(addr)),
                ExprResult::Value(value) => location(RegisterLocation::Val(value)),
                ExprResult::Register(source) => previous(source),
            },
            RegRule::ValExpression { addr, len } => match self.expression(addr, len)? {
                ExprResult::Address(value) | ExprResult::Value(value) => {
                    location(RegisterLocation::Val(value))
                }
                // DEVIATION(val-expression-register, DWARF 5 §6.4.2.3): An expression
                // that names a register (`DW_OP_reg<n>`) restores that register's
                // contents. libunwind restores the register's number, so a
                // `%rbp` rule of `DW_OP_reg12` gives the caller %rbp = 12, and a
                // later frame-pointer CFA ends the walk.
                // Why: libunwind added DW_CFA_val_expression by reusing the location
                // evaluator of DW_CFA_expression and taking the location's payload as
                // the value, which for a register location is its number (commit 4eb880e1).
                //
                // A failed register read fails the step instead of silently
                // downgrading the location to Null.
                ExprResult::Register(source) => location(RegisterLocation::Val(
                    self.registers.read_dwarf_reg(source)? & address_mask(self.row.addr_size),
                )),
            },
        })
    }

    /// DWARF 5 §6.4.2.3 `offset(N)` / `val_offset(N)`: CFA + N, wrapping at the address width.
    fn cfa_plus(&self, offset: i64) -> u64 {
        self.cfa.wrapping_add_signed(offset) & address_mask(self.row.addr_size)
    }

    fn previous(&self, reg: u64) -> RegisterLocation {
        usize::try_from(reg)
            .ok()
            .and_then(|index| self.locations.get(index))
            .or_else(|| self.extra.locations.get((self.extra.index)(reg)?))
            .copied()
            .unwrap_or(RegisterLocation::Null)
    }

    fn expression(&self, addr: u64, len: u64) -> Result<ExprResult, UnwindError> {
        eval_relocated(
            self.unwind_data,
            self.memory,
            self.registers,
            self.row.addr_size,
            addr,
            len,
            Some(self.cfa),
            self.row.expression_bias,
        )
    }
}

impl core::fmt::Debug for FrameRules<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameRules")
            .field("row", self.row)
            .field("cfa", &self.cfa)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory with nothing readable: the rules under test only compute locations.
    struct NoMemory;

    impl MemoryAccess for NoMemory {
        fn read_u8(&self, _addr: u64) -> Result<u8, UnwindError> {
            Err(UnwindError::Invalid)
        }
        fn read_u16(&self, _addr: u64) -> Result<u16, UnwindError> {
            Err(UnwindError::Invalid)
        }
        fn read_u32(&self, _addr: u64) -> Result<u32, UnwindError> {
            Err(UnwindError::Invalid)
        }
        fn read_u64(&self, _addr: u64) -> Result<u64, UnwindError> {
            Err(UnwindError::Invalid)
        }
    }

    /// Every register reads as the stack pointer value `0x7000`.
    struct StackPointer;

    impl RegisterReader for StackPointer {
        fn read_dwarf_reg(&self, _dwarf_reg: u64) -> Result<u64, UnwindError> {
            Ok(0x7000)
        }
    }

    #[test]
    fn pie_cfa_reads_the_relocated_constant() {
        // cfi-expr-edge expr_addr: DWARF 5 §7.7.1, breg7 0, addr, deref, plus.
        let expr = [0x77, 0, 0x03, 0x70, 0x20, 0, 0, 0, 0, 0, 0, 0x06, 0x22];
        let data = 48u64.to_le_bytes();
        let mut row = CfiRegState::new(16, 8, false);
        row.cfa = CfaRule::Expression {
            addr: 0,
            len: expr.len() as u64,
        };
        let code = crate::SliceMemory::new(0, &expr);
        for bias in [0, 0x5555_0000_0000, 0u64.wrapping_sub(0x1000)] {
            row.expression_bias = bias;
            let target = crate::SliceMemory::new(bias.wrapping_add(0x2070), &data);
            let rules = FrameRules::new(&row, &code, &target, &StackPointer, &[]).unwrap();
            assert_eq!(rules.cfa(), 0x7000 + 48);
        }
    }

    /// Asserts deviation `missing-cfa-rule`: a row without a CFA returns UNW_EBADFRAME.
    #[test]
    fn undefined_cfa_returns_bad_frame() {
        let row = CfiRegState::new(16, 8, false);
        assert!(matches!(
            FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &[]),
            Err(UnwindError::BadFrame)
        ));
    }

    #[test]
    fn applying_explicit_rules_preserves_defaults_and_uses_previous_locations() {
        let mut row = CfiRegState::new(1, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: 0, offset: 8 };
        row.set_reg_rule(0, RegRule::Offset(-8)).unwrap();
        row.set_reg_rule(1, RegRule::Register(0)).unwrap();
        row.set_reg_rule(3, RegRule::SameValue).unwrap();
        row.set_reg_rule(64, RegRule::Undefined).unwrap();
        let previous = [
            RegisterLocation::Reg(0),
            RegisterLocation::Reg(1),
            RegisterLocation::Reg(2),
            RegisterLocation::Reg(3),
        ];
        let mut next = [
            RegisterLocation::Null,
            RegisterLocation::Null,
            RegisterLocation::Val(7),
            RegisterLocation::Null,
        ];
        let rules = FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &previous).unwrap();
        rules.apply_registers(&mut next).unwrap();
        assert_eq!(
            next,
            [
                RegisterLocation::Mem(0x7000),
                RegisterLocation::Reg(0),
                RegisterLocation::Val(7),
                RegisterLocation::Reg(3),
            ]
        );
    }

    #[test]
    fn four_byte_addresses_wrap_the_cfa_and_saved_slots() {
        const SP: u64 = 4;
        const RA: u64 = 8;
        let mut row = CfiRegState::new(RA, 4, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: SP,
            offset: -0x7008,
        };
        row.set_reg_rule(RA, RegRule::Offset(4)).unwrap();
        row.set_reg_rule(5, RegRule::ValOffset(-4)).unwrap();
        let locations = [RegisterLocation::Null; 9];
        let rules = FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &locations).unwrap();

        assert_eq!(rules.cfa(), 0xffff_fff8);
        assert_eq!(
            rules.register(RA, RegisterLocation::Null),
            Ok(RegisterLocation::Mem(0xffff_fffc))
        );
        assert_eq!(
            rules.register(5, RegisterLocation::Null),
            Ok(RegisterLocation::Val(0xffff_fff4))
        );
    }

    /// Asserts deviation `val-expression-register` with the rule of the `cfi-reg-expr`
    /// workload's `val_expr_reg_opreg` scenario.
    #[test]
    fn val_expression_register_result_reads_the_named_register() {
        struct ByNumber;

        impl RegisterReader for ByNumber {
            fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError> {
                Ok(0x5000 + dwarf_reg)
            }
        }

        // AMD64 psABI §3.6.2 and DWARF 5 §7.7.1, Table 7.9.
        const RBX: u64 = 3;
        const RSP: u64 = 7;
        // DW_OP_reg3 (%rbx), the val_expr_reg_opreg form: the expression
        // names a register location, and val_expression wants its contents.
        let expr = [0x50 + RBX as u8];
        let expr_mem = crate::SliceMemory::new(0x9000, &expr);
        let mut row = CfiRegState::new(16, 8, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: RSP,
            offset: 8,
        };
        row.set_reg_rule(
            6,
            RegRule::ValExpression {
                addr: 0x9000,
                len: expr.len() as u64,
            },
        )
        .unwrap();
        let rules = FrameRules::new(&row, &expr_mem, &NoMemory, &ByNumber, &[]).unwrap();
        assert_eq!(
            rules.register(6, RegisterLocation::Null).unwrap(),
            RegisterLocation::Val(0x5000 + RBX)
        );
    }

    #[test]
    fn extra_columns_exchange_locations_with_the_dense_ones() {
        let index = |column| (130..=131).contains(&column).then(|| column as usize - 130);
        let mut row = CfiRegState::new(1, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: 2, offset: 8 };
        row.set_reg_rule(0, RegRule::Register(4)).unwrap();
        row.set_reg_rule(1, RegRule::Register(130)).unwrap();
        row.set_reg_rule(130, RegRule::Offset(-16)).unwrap();
        // Nothing can read this expression.
        let unreadable = RegRule::Expression {
            addr: 0x9000,
            len: 4,
        };
        row.set_reg_rule(131, unreadable).unwrap();
        let dense: [RegisterLocation; 3] =
            core::array::from_fn(|r| RegisterLocation::Reg(r as UnwRegnum));
        let extra = [RegisterLocation::Val(5), RegisterLocation::Val(6)];
        let rules = FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &dense)
            .unwrap()
            .with_extra_columns(&extra, index);
        let mut next = dense;
        rules.apply_registers(&mut next).unwrap();
        let caller = [RegisterLocation::Null, extra[0], dense[2]];
        assert_eq!(next, caller);
        let mut next = extra;
        rules.apply_extra_registers(&mut next).unwrap();
        assert_eq!(
            next,
            [RegisterLocation::Mem(0x6ff8), RegisterLocation::Null]
        );
    }

    /// The AMD64 psABI §3.6.2 numbers registers that a libunwind cursor cannot name: xmm16–31
    /// are columns 67–82, k0–7 are 118–125, r16–31 are 130–145 and AMX uses 146–154. Their
    /// saves must neither fail a step nor reach another register.
    #[test]
    fn rules_for_registers_outside_the_cursor_have_no_effect() {
        const RA: u64 = 16;
        const RBX: u64 = 3;
        let mut row = CfiRegState::new(RA, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: 7, offset: 8 };
        row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
        let locations: [RegisterLocation; 17] =
            core::array::from_fn(|r| RegisterLocation::Reg(r as UnwRegnum));
        let mut expected = locations;
        expected[RA as usize] = RegisterLocation::Mem(0x7000);

        // An expression that cannot be read shows that nothing evaluates it.
        let unreadable = RegRule::Expression {
            addr: 0x9000,
            len: 4,
        };
        for column in (67..=82).chain(118..=125).chain(130..=154) {
            let mut row = row;
            for rule in [unreadable, RegRule::Offset(-64), RegRule::Undefined] {
                row.set_reg_rule(column, rule).unwrap();
                let rules =
                    FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &locations).unwrap();
                let mut next = locations;
                rules.apply_registers(&mut next).unwrap();
                assert_eq!(next, expected, "column {column}");
            }
            // A register saved in one of them is lost, and only that register.
            row.set_reg_rule(RBX, RegRule::Register(column)).unwrap();
            let rules =
                FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &locations).unwrap();
            let mut next = locations;
            rules.apply_registers(&mut next).unwrap();
            assert_eq!(next[RBX as usize], RegisterLocation::Null);
            assert_eq!(next[RA as usize], expected[RA as usize]);
        }
    }

    /// Asserts deviation `dw-cfa-register-current-frame` with the `cfi_reg_ra` case of the perf
    /// differential workloads (`cfi-edge`), where libunwind reports the caller's `%rbx`:
    ///
    /// ```text
    /// push %rbx
    /// .cfi_rel_offset %rbx, 0
    /// mov 8(%rsp), %rbx
    /// .cfi_register %rip, %rbx
    /// ```
    #[test]
    fn register_rule_reads_the_unwound_frames_register() {
        const RBX: u64 = 3;
        const RSP: u64 = 7;
        const RA: u64 = 16;
        let mut row = CfiRegState::new(RA, 8, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: RSP,
            offset: 16,
        };
        row.set_reg_rule(RBX, RegRule::Offset(-16)).unwrap();
        row.set_reg_rule(RA, RegRule::Register(RBX)).unwrap();
        // In the frame being unwound every register is still live in itself.
        let locations: [RegisterLocation; 17] =
            core::array::from_fn(|r| RegisterLocation::Reg(r as UnwRegnum));
        let rules = FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &locations).unwrap();
        assert_eq!(rules.cfa(), 0x7010);
        // The caller's %rbx comes from the stack slot ...
        assert_eq!(
            rules.register(RBX, RegisterLocation::Null).unwrap(),
            RegisterLocation::Mem(0x7000)
        );
        // ... but the return address is in this frame's %rbx, not in that slot.
        assert_eq!(
            rules.register(RA, RegisterLocation::Null).unwrap(),
            RegisterLocation::Reg(RBX as UnwRegnum)
        );
    }

    /// Asserts deviation `dw-cfa-register-current-frame` with the innermost frame of the
    /// `cfi-reg-expr` workload's `reg_chain` scenario. It keeps the caller's %r12 in %r13
    /// and the return address in %r14, whose old value is on the stack.
    #[test]
    fn chained_register_rules_read_the_unwound_frames_registers() {
        const RSP: u64 = 7;
        const R12: u64 = 12;
        const R13: u64 = 13;
        const R14: u64 = 14;
        const RA: u64 = 16;
        let mut row = CfiRegState::new(RA, 8, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: RSP,
            offset: 24,
        };
        row.set_reg_rule(R12, RegRule::Register(R13)).unwrap();
        row.set_reg_rule(R13, RegRule::Offset(-16)).unwrap();
        row.set_reg_rule(R14, RegRule::Offset(-24)).unwrap();
        row.set_reg_rule(RA, RegRule::Register(R14)).unwrap();
        let locations: [RegisterLocation; 17] =
            core::array::from_fn(|r| RegisterLocation::Reg(r as UnwRegnum));
        let rules = FrameRules::new(&row, &NoMemory, &NoMemory, &StackPointer, &locations).unwrap();
        let mut next = locations;
        rules.apply_registers(&mut next).unwrap();
        assert_eq!(next[R12 as usize], RegisterLocation::Reg(R13 as UnwRegnum));
        assert_eq!(next[R13 as usize], RegisterLocation::Mem(0x7008));
        assert_eq!(next[R14 as usize], RegisterLocation::Mem(0x7000));
        assert_eq!(next[RA as usize], RegisterLocation::Reg(R14 as UnwRegnum));
    }

    #[test]
    fn extra_columns_propagate_stop_unwind() {
        struct StopRegs;
        impl RegisterReader for StopRegs {
            fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
                if reg == 7 {
                    Ok(0x1000)
                } else {
                    Err(UnwindError::StopUnwind)
                }
            }
        }
        // Expression for extra column 118: DW_OP_breg3(0) -> reads reg 3 -> StopUnwind.
        let expr = [0x73u8, 0x00];
        let mem = reunwind_core::SliceMemory::new(0x2000, &expr);
        let mut row = CfiRegState::new(16, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: 7, offset: 8 };
        row.set_reg_rule(
            118,
            RegRule::Expression {
                addr: 0x2000,
                len: expr.len() as u64,
            },
        )
        .unwrap();
        let dense = [RegisterLocation::Null; 17];
        let extra = [RegisterLocation::Reg(118)];
        let mut next = extra;
        let rules = FrameRules::new(&row, &mem, &mem, &StopRegs, &dense)
            .unwrap()
            .with_extra_columns(&extra, |col| (col == 118).then_some(0));
        assert_eq!(
            rules.apply_extra_registers(&mut next),
            Err(UnwindError::StopUnwind)
        );
    }
}
