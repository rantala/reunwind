// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF Call Frame Information (CFI) bytecode interpreter (DWARF 5 §6.4, §7.24).

use reunwind_core::{MemoryAccess, UnwindError};

use crate::eh_frame::FdeInfo;
use crate::leb128::{read_sleb128, read_uleb128};
use crate::pe::{PointerBases, read_encoded_pointer};

// High 2-bit primary opcode masks (DWARF 5 §7.24, Table 7.29).
const DW_CFA_HIGH_MASK: u8 = 0xc0;
const DW_CFA_LOW_MASK: u8 = 0x3f;
const DW_CFA_ADVANCE_LOC: u8 = 0x40;
const DW_CFA_OFFSET: u8 = 0x80;
const DW_CFA_RESTORE: u8 = 0xc0;

// Extended opcodes (DWARF 5 §7.24, Table 7.29).
const DW_CFA_NOP: u8 = 0x00;
const DW_CFA_SET_LOC: u8 = 0x01;
const DW_CFA_ADVANCE_LOC1: u8 = 0x02;
const DW_CFA_ADVANCE_LOC2: u8 = 0x03;
const DW_CFA_ADVANCE_LOC4: u8 = 0x04;
const DW_CFA_OFFSET_EXTENDED: u8 = 0x05;
const DW_CFA_RESTORE_EXTENDED: u8 = 0x06;
const DW_CFA_UNDEFINED: u8 = 0x07;
const DW_CFA_SAME_VALUE: u8 = 0x08;
const DW_CFA_REGISTER: u8 = 0x09;
const DW_CFA_REMEMBER_STATE: u8 = 0x0a;
const DW_CFA_RESTORE_STATE: u8 = 0x0b;
const DW_CFA_DEF_CFA: u8 = 0x0c;
const DW_CFA_DEF_CFA_REGISTER: u8 = 0x0d;
const DW_CFA_DEF_CFA_OFFSET: u8 = 0x0e;
const DW_CFA_DEF_CFA_EXPRESSION: u8 = 0x0f;
const DW_CFA_EXPRESSION: u8 = 0x10;
const DW_CFA_OFFSET_EXTENDED_SF: u8 = 0x11;
const DW_CFA_DEF_CFA_SF: u8 = 0x12;
const DW_CFA_DEF_CFA_OFFSET_SF: u8 = 0x13;
const DW_CFA_VAL_OFFSET: u8 = 0x14;
const DW_CFA_VAL_OFFSET_SF: u8 = 0x15;
const DW_CFA_VAL_EXPRESSION: u8 = 0x16;

// Architecture & GNU extensions.
/// Sets the signing state from two operands (`DW_CFA_AARCH64_set_ra_state`,
/// AADWARF64 §4.4, Alpha). Clang 24 emits it for `pac-ret+pc`.
const DW_CFA_AARCH64_SET_RA_STATE: u8 = 0x2b;
/// Toggles signing with SP and PC (`DW_CFA_AARCH64_negate_ra_state_with_pc`,
/// AADWARF64 §4.4, deprecated). Clang 23 emits it for `pac-ret+pc`.
const DW_CFA_AARCH64_NEGATE_RA_STATE_WITH_PC: u8 = 0x2c;
/// Toggles signing with SP (`DW_CFA_AARCH64_negate_ra_state`, AADWARF64 §4.4).
const DW_CFA_AARCH64_NEGATE_RA_STATE: u8 = 0x2d;
/// GNU exception argument stack size (`DW_CFA_GNU_args_size = 0x2e`, LSB Core 5.0 §10.5.2, Table 10-7).
const DW_CFA_GNU_ARGS_SIZE: u8 = 0x2e;
/// GNU negative extended offset (`DW_CFA_GNU_negative_offset_extended = 0x2f`, LSB Core 5.0 §10.5.2, Table 10-7).
const DW_CFA_GNU_NEGATIVE_OFFSET_EXTENDED: u8 = 0x2f;

/// Maximum number of explicit rules held in one CFI row without allocation.
// AMD64 psABI §3.6.2: a Clang no_caller_saved_registers frame
// can save RIP, nine GPRs, all 32 vector registers and eight opmasks.
// Leave space for the six other GPRs and the 16 APX registers without
// indexing by column number.
const MAX_CFI_RULES: usize = 72;

/// Maximum nested `DW_CFA_remember_state` depth without heap allocation.
const MAX_STATE_STACK: usize = 8;
// Reserve the second half only after four nested DW_CFA_remember_state
// instructions. Each saved row can hold all MAX_CFI_RULES sparse entries.
const STACK_HALF: usize = MAX_STATE_STACK / 2;

/// Rule computing the Canonical Frame Address (DWARF 5 §6.4.1).
#[repr(C, u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CfaRule {
    /// No CFA rule has been defined yet.
    Undefined = 0,
    /// `CFA = reg + offset` (`DW_CFA_def_cfa*`).
    RegisterOffset { reg: u64, offset: i64 } = 1,
    /// `CFA = eval(expression)` (`DW_CFA_def_cfa_expression`).
    Expression { addr: u64, len: u64 } = 2,
}

const _: () = assert!(size_of::<CfaRule>() == align_of::<u64>() + 16);

impl CfaRule {
    const MAX_TAG: u8 = 2;
}

/// Rule computing a caller's saved register value (DWARF 5 §6.4.1).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum RegRule {
    /// Unspecified / architectural default (callee-saved registers keep same value).
    #[default]
    Default,
    /// Value is not recoverable (`DW_CFA_undefined`).
    Undefined,
    /// Caller register was not modified (`DW_CFA_same_value`).
    SameValue,
    /// Saved in memory at `CFA + offset` (`DW_CFA_offset*`).
    Offset(i64),
    /// Value is `CFA + offset` itself (`DW_CFA_val_offset*`).
    ValOffset(i64),
    /// Saved in another DWARF register `src_reg` (`DW_CFA_register`).
    Register(u64),
    /// Saved in memory at the address computed by a DWARF expression (`DW_CFA_expression`).
    Expression { addr: u64, len: u64 },
    /// Value computed directly by a DWARF expression (`DW_CFA_val_expression`).
    ValExpression { addr: u64, len: u64 },
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum RuleKind {
    Vacant = 0,
    Undefined = 1,
    SameValue = 2,
    Offset = 3,
    ValOffset = 4,
    Register = 5,
    Expression = 6,
    ValExpression = 7,
}

impl RuleKind {
    const MAX_TAG: u8 = Self::ValExpression as u8;
}

/// A rule in 16 bytes, since the interpreter keeps several rows on the stack.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct RuleEntry {
    /// Offset, source register or expression address.
    operand: u64,
    column: u32,
    /// Little-endian expression length. No real expression comes near its limit of 16 MiB.
    len: [u8; 3],
    kind: RuleKind,
}

const _: () = assert!(size_of::<RuleEntry>() == 16);

impl RuleEntry {
    const EMPTY: Self = Self {
        operand: 0,
        column: 0,
        len: [0; 3],
        kind: RuleKind::Vacant,
    };

    /// Encode a rule, or `None` for the default. An expression too long to encode is an error.
    fn new(column: u32, rule: RegRule) -> Result<Option<Self>, UnwindError> {
        let (kind, operand, len) = match rule {
            RegRule::Default => return Ok(None),
            RegRule::Undefined => (RuleKind::Undefined, 0, 0),
            RegRule::SameValue => (RuleKind::SameValue, 0, 0),
            RegRule::Offset(offset) => (RuleKind::Offset, offset as u64, 0),
            RegRule::ValOffset(offset) => (RuleKind::ValOffset, offset as u64, 0),
            RegRule::Register(reg) => (RuleKind::Register, reg, 0),
            RegRule::Expression { addr, len } => (RuleKind::Expression, addr, len),
            RegRule::ValExpression { addr, len } => (RuleKind::ValExpression, addr, len),
        };
        let [a, b, c, 0, 0, 0, 0, 0] = len.to_le_bytes() else {
            return Err(UnwindError::BadFrame);
        };
        Ok(Some(Self {
            operand,
            column,
            len: [a, b, c],
            kind,
        }))
    }

    fn rule(self) -> RegRule {
        let first = self.operand;
        let [a, b, c] = self.len;
        let second = u64::from(u32::from_le_bytes([a, b, c, 0]));
        match self.kind {
            RuleKind::Vacant => RegRule::Default,
            RuleKind::Undefined => RegRule::Undefined,
            RuleKind::SameValue => RegRule::SameValue,
            RuleKind::Offset => RegRule::Offset(first as i64),
            RuleKind::ValOffset => RegRule::ValOffset(first as i64),
            RuleKind::Register => RegRule::Register(first),
            RuleKind::Expression => RegRule::Expression {
                addr: first,
                len: second,
            },
            RuleKind::ValExpression => RegRule::ValExpression {
                addr: first,
                len: second,
            },
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct RegisterRules {
    entries: [RuleEntry; MAX_CFI_RULES],
    len: u8,
}

impl RegisterRules {
    // Pass &RegisterRules::EMPTY directly for CIE execution so the empty
    // initial row lives in constant storage even on the minimum toolchain.
    const EMPTY: Self = Self {
        entries: [RuleEntry::EMPTY; MAX_CFI_RULES],
        len: 0,
    };

    #[inline]
    fn find(&self, column: u64) -> Result<usize, usize> {
        let Ok(key) = u32::try_from(column) else {
            return Err(usize::from(self.len));
        };
        let active = &self.entries[..usize::from(self.len)];
        if active.len() <= 12 {
            for (index, entry) in active.iter().enumerate() {
                if entry.column >= key {
                    return if entry.column == key {
                        Ok(index)
                    } else {
                        Err(index)
                    };
                }
            }
            return Err(active.len());
        }
        active.binary_search_by_key(&key, |entry| entry.column)
    }

    #[inline]
    fn get(&self, column: u64) -> RegRule {
        self.find(column)
            .map_or(RegRule::Default, |index| self.entries[index].rule())
    }

    fn set(&mut self, column: u64, rule: RegRule) -> Result<(), UnwindError> {
        let key = u32::try_from(column).map_err(|_| UnwindError::BadFrame)?;
        let len = usize::from(self.len);
        match (self.find(column), RuleEntry::new(key, rule)?) {
            (Ok(index), Some(entry)) => self.entries[index] = entry,
            (Ok(index), None) => {
                self.entries.copy_within(index + 1..len, index);
                self.entries[len - 1] = RuleEntry::EMPTY;
                self.len = (len - 1) as u8;
            }
            (Err(index), Some(entry)) => {
                if len == self.entries.len() {
                    return Err(UnwindError::BadFrame);
                }
                self.entries.copy_within(index..len, index + 1);
                self.entries[index] = entry;
                self.len = (len + 1) as u8;
            }
            (Err(_), None) => {}
        }
        Ok(())
    }
}

/// AArch64 `RA_SIGN_STATE` values (AADWARF64 §4.1, Note 8).
///
/// PAC bits are removed with the kernel's mask or XPACLRI, never by
/// authentication, so rows do not record the PC used as a diversifier.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum RaSignState {
    /// `DW_AARCH64_RA_NOT_SIGNED`.
    #[default]
    NotSigned = 0,
    /// `DW_AARCH64_RA_SIGNED_SP`.
    SignedSp = 1,
    /// `DW_AARCH64_RA_SIGNED_SP_PC`.
    SignedSpPc = 2,
}

impl RaSignState {
    /// Highest defined value. AADWARF64 reserves 3 to 15.
    pub const MAX: u8 = Self::SignedSpPc as u8;

    /// Whether the return address carries PAC bits.
    pub const fn is_signed(self) -> bool {
        !matches!(self, Self::NotSigned)
    }

    fn from_operand(value: u64) -> Result<Self, UnwindError> {
        match value {
            0 => Ok(Self::NotSigned),
            1 => Ok(Self::SignedSp),
            2 => Ok(Self::SignedSpPc),
            _ => Err(UnwindError::BadVersion),
        }
    }

    const fn toggle(self, signed: Self) -> Self {
        if self.is_signed() {
            Self::NotSigned
        } else {
            signed
        }
    }
}

/// Snapshot of CFA and register rules at a specific PC within an FDE.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CfiRegState {
    /// CFA computation rule.
    pub cfa: CfaRule,
    regs: RegisterRules,
    /// Return address register column from the CIE.
    pub return_addr_reg: u64,
    /// Target pointer size in bytes (`4` or `8`).
    pub addr_size: u8,
    /// Whether the CIE augmentation marked this frame as a signal trampoline (`'S'`).
    pub is_signal_frame: bool,
    /// AArch64 return address signing state. Always unsigned on other targets.
    pub ra_sign_state: RaSignState,
    /// GNU exception-handling argument stack size (`DW_CFA_GNU_args_size`).
    pub gnu_args_size: u64,
    /// Load bias of object addresses in this row, including copied expressions.
    pub expression_bias: u64,
}

impl CfiRegState {
    /// Construct an empty initial CFI state for the given CIE parameters.
    #[inline]
    pub const fn new(return_addr_reg: u64, addr_size: u8, is_signal_frame: bool) -> Self {
        Self {
            cfa: CfaRule::Undefined,
            regs: RegisterRules::EMPTY,
            return_addr_reg,
            addr_size,
            is_signal_frame,
            ra_sign_state: RaSignState::NotSigned,
            gnu_args_size: 0,
            expression_bias: 0,
        }
    }

    /// Serialize `self` into `dst` with every byte—including struct and enum padding—initialized
    /// to zero, so callers can safely expose the raw byte copy across the C ABI.
    pub fn write_raw_initialized(&self, dst: &mut [u8; size_of::<Self>()]) {
        use core::mem::{align_of, offset_of, size_of};

        dst.fill(0);
        // `CfaRule` is `#[repr(C, u8)]` with discriminant at offset 0 and two 8-byte fields
        // aligned at `align_of::<u64>()` (checked by the compile-time assertion above).
        let cfa = offset_of!(Self, cfa);
        let payload = cfa + align_of::<u64>();
        match self.cfa {
            CfaRule::Undefined => dst[cfa] = 0,
            CfaRule::RegisterOffset { reg, offset } => {
                dst[cfa] = 1;
                dst[payload..payload + 8].copy_from_slice(&reg.to_ne_bytes());
                dst[payload + 8..payload + 16].copy_from_slice(&offset.to_ne_bytes());
            }
            CfaRule::Expression { addr, len } => {
                dst[cfa] = 2;
                dst[payload..payload + 8].copy_from_slice(&addr.to_ne_bytes());
                dst[payload + 8..payload + 16].copy_from_slice(&len.to_ne_bytes());
            }
        }
        let entries_off = offset_of!(Self, regs) + offset_of!(RegisterRules, entries);
        // SAFETY: `RuleEntry` is `#[repr(C)]` without padding (`8 + 4 + 3 + 1 == 16`), so every
        // byte of `self.regs.entries` is initialized. Copying `entries` and writing `len`
        // separately leaves `RegisterRules`'s trailing padding zeroed from `dst.fill(0)`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&raw const self.regs.entries).cast::<u8>(),
                dst.as_mut_ptr().add(entries_off),
                size_of::<[RuleEntry; MAX_CFI_RULES]>(),
            );
        }
        dst[offset_of!(Self, regs) + offset_of!(RegisterRules, len)] = self.regs.len;
        let ra_off = offset_of!(Self, return_addr_reg);
        dst[ra_off..ra_off + 8].copy_from_slice(&self.return_addr_reg.to_ne_bytes());
        dst[offset_of!(Self, addr_size)] = self.addr_size;
        dst[offset_of!(Self, is_signal_frame)] = u8::from(self.is_signal_frame);
        dst[offset_of!(Self, ra_sign_state)] = self.ra_sign_state as u8;
        let args_off = offset_of!(Self, gnu_args_size);
        dst[args_off..args_off + 8].copy_from_slice(&self.gnu_args_size.to_ne_bytes());
        let bias_off = offset_of!(Self, expression_bias);
        dst[bias_off..bias_off + 8].copy_from_slice(&self.expression_bias.to_ne_bytes());
    }

    /// Check that every `bool`, enum discriminant, and `addr_size` byte in a raw byte copy of
    /// `Self` holds a valid representation before performing a typed `read_unaligned`.
    ///
    /// # Safety
    /// `base` must point to `size_of::<Self>()` readable initialized bytes (need not be aligned).
    pub unsafe fn has_valid_raw_fields(base: *const u8) -> bool {
        use core::mem::{offset_of, size_of};

        // SAFETY: The caller guarantees `size_of::<Self>()` readable bytes at `base`.
        // `CfaRule` is `#[repr(C, u8)]` so its discriminant byte sits at offset 0 of `cfa`.
        unsafe {
            let cfa_tag = base.add(offset_of!(Self, cfa)).read();
            let signal = base.add(offset_of!(Self, is_signal_frame)).read();
            let signed = base.add(offset_of!(Self, ra_sign_state)).read();
            let width = base.add(offset_of!(Self, addr_size)).read();
            if cfa_tag > CfaRule::MAX_TAG
                || signal > 1
                || signed > RaSignState::MAX
                || !matches!(width, 4 | 8)
            {
                return false;
            }
            let entries_base = offset_of!(Self, regs) + offset_of!(RegisterRules, entries);
            let kind_off = offset_of!(RuleEntry, kind);
            let col_off = offset_of!(RuleEntry, column);
            let stride = size_of::<RuleEntry>();
            let mut seen_vacant = false;
            let mut active_count = 0usize;
            let mut prev_col: Option<u32> = None;
            for i in 0..MAX_CFI_RULES {
                let entry = base.add(entries_base + i * stride);
                let kind_tag = entry.add(kind_off).read();
                if kind_tag > RuleKind::MAX_TAG {
                    return false;
                }
                if kind_tag == RuleKind::Vacant as u8 {
                    seen_vacant = true;
                } else {
                    if seen_vacant {
                        return false;
                    }
                    let col = entry.add(col_off).cast::<u32>().read_unaligned();
                    if prev_col.is_some_and(|prev| col <= prev) {
                        return false;
                    }
                    prev_col = Some(col);
                    active_count += 1;
                }
            }
            let len = base
                .add(offset_of!(Self, regs) + offset_of!(RegisterRules, len))
                .read();
            usize::from(len) == active_count
        }
    }

    /// Look up the rule for `dwarf_reg`, returning `RegRule::Default` if none was specified.
    #[inline]
    pub fn reg_rule(&self, dwarf_reg: u64) -> RegRule {
        self.regs.get(dwarf_reg)
    }

    /// Iterate over explicitly specified rules in DWARF column order.
    #[inline]
    pub fn reg_rules(&self) -> impl Iterator<Item = (u64, RegRule)> + '_ {
        self.regs.entries[..usize::from(self.regs.len)]
            .iter()
            .map(|entry| (u64::from(entry.column), entry.rule()))
    }

    /// The byte address and length of each DWARF 5 §6.4.1 expression, in CFA then
    /// register order.
    pub fn expressions(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let cfa = match self.cfa {
            CfaRule::Expression { addr, len } => Some((addr, len)),
            _ => None,
        };
        cfa.into_iter()
            .chain(self.reg_rules().filter_map(|(_, rule)| match rule {
                RegRule::Expression { addr, len } | RegRule::ValExpression { addr, len } => {
                    Some((addr, len))
                }
                _ => None,
            }))
    }

    /// Set a rule, or remove it with `RegRule::Default`.
    pub fn set_reg_rule(&mut self, dwarf_reg: u64, rule: RegRule) -> Result<(), UnwindError> {
        self.regs.set(dwarf_reg, rule)
    }
}

#[derive(Copy, Clone)]
struct SavedFrameState {
    cfa: CfaRule,
    cfa_offset: i64,
    regs: RegisterRules,
    ra_sign_state: RaSignState,
    gnu_args_size: u64,
}

/// Evaluate CIE initial instructions and FDE instructions up to `target_ip` (DWARF 5 §6.4.2).
///
/// `target_ip` should already be adjusted (`ip - 1` for non-signal caller frames) so that
/// instructions with location `loc <= target_ip` are applied and instructions with
/// `loc > target_ip` stop execution.
pub fn evaluate_cfi<M: MemoryAccess + ?Sized>(
    mem: &M,
    fde: &FdeInfo,
    target_ip: u64,
    bases: &PointerBases,
) -> Result<CfiRegState, UnwindError> {
    let mut state = CfiRegState::new(
        fde.cie.return_addr_reg,
        fde.cie.addr_size,
        fde.cie.is_signal_frame,
    );

    state.expression_bias = fde.expression_bias;
    let mut loc = fde.start_ip;
    let mut initial_regs = RegisterRules::EMPTY;
    let mut noop = |_: u64, _: u64, _: &CfiRegState| 0i32;

    // DWARF 5 §6.4.2: execute CIE initial instructions and FDE instructions as one program so
    // the saved-state stack and last CFA offset carry across the CIE/FDE boundary.
    let _ = run_cfi_program(
        mem,
        fde,
        fde.cie.initial_insns_start,
        fde.cie.initial_insns_end,
        true,
        Some(target_ip),
        &mut loc,
        &mut state,
        &mut initial_regs,
        bases,
        &mut noop,
        None,
    )?;

    Ok(state)
}

/// Evaluate an entire FDE and invoke `on_range(start_ip, end_ip, &state)` for every
/// contiguous PC sub-range `[start_ip, end_ip)` inside `[fde.start_ip, fde.end_ip)`
/// (backing `unw_reg_states_iterate(3)`).
///
/// Stops immediately and returns the callback's non-zero value if `on_range` returns `!= 0`.
pub fn evaluate_cfi_ranges<M, F>(
    mem: &M,
    fde: &FdeInfo,
    bases: &PointerBases,
    mut on_range: F,
) -> Result<i32, UnwindError>
where
    M: MemoryAccess + ?Sized,
    F: FnMut(u64, u64, &CfiRegState) -> i32,
{
    let mut state = CfiRegState::new(
        fde.cie.return_addr_reg,
        fde.cie.addr_size,
        fde.cie.is_signal_frame,
    );

    state.expression_bias = fde.expression_bias;
    let mut loc = fde.start_ip;
    let mut initial_regs = RegisterRules::EMPTY;

    let stop = run_cfi_program(
        mem,
        fde,
        fde.cie.initial_insns_start,
        fde.cie.initial_insns_end,
        true,
        None,
        &mut loc,
        &mut state,
        &mut initial_regs,
        bases,
        &mut on_range,
        None,
    )?;
    if stop != 0 {
        return Ok(stop);
    }

    if loc < fde.end_ip {
        let rc = on_range(loc, fde.end_ip, &state);
        if rc != 0 {
            return Ok(rc);
        }
    }

    Ok(0)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn run_cfi_program<M, F>(
    mem: &M,
    fde: &FdeInfo,
    start: u64,
    end: u64,
    mut is_cie: bool,
    target_ip: Option<u64>,
    loc: &mut u64,
    state: &mut CfiRegState,
    initial_regs: &mut RegisterRules,
    bases: &PointerBases,
    on_advance: &mut F,
    prefix: Option<(&mut [SavedFrameState; STACK_HALF], i64)>,
) -> Result<i32, UnwindError>
where
    M: MemoryAccess + ?Sized,
    F: FnMut(u64, u64, &CfiRegState) -> i32,
{
    let mut cur = start;
    let mut end = end;
    let mut local = [SavedFrameState {
        cfa: CfaRule::Undefined,
        cfa_offset: 0,
        regs: RegisterRules::EMPTY,
        ra_sign_state: RaSignState::NotSigned,
        gnu_args_size: 0,
    }; STACK_HALF];
    // DWARF 5 §6.4.2. The second invocation continues the same program,
    // including restores into the first half and the last CFA offset even
    // when an expression currently defines the CFA (see with_cfa_register).
    let first_half_only = prefix.is_none();
    let (mut sp, mut cfa_offset, mut stack) = match prefix {
        Some((saved, offset)) => (STACK_HALF, offset, [Some(saved), Some(&mut local)]),
        None => {
            let offset = match state.cfa {
                CfaRule::RegisterOffset { offset, .. } => offset,
                _ => 0,
            };
            (0, offset, [Some(&mut local), None])
        }
    };

    // DEVIATION(set-loc-relocation, DWARF 5 §6.4.2.1): The `DW_CFA_set_loc` operand is an
    // address like the FDE's initial_location (DWARF 5 §6.4.1), decoded with the CIE's FDE
    // pointer encoding (LSB Core 5.0 §10.6.1.1). When `start_ip` was moved away from
    // initial_location, by the load offset of a `.debug_frame` FDE or to an `UNW_DYN_ALIAS`
    // copy, the operand is moved by the same amount, and a function-relative operand is
    // decoded against the unmoved initial_location. libunwind instead uses the operand as
    // decoded, so after a `DW_CFA_set_loc` with an absolute address in the `.debug_frame` of a
    // shared object its rows apply from the link-time address. Interop impact: such FDEs give
    // the rules of the right row here; GCC and GNU as emit `DW_CFA_advance_loc*` instead, so
    // only hand-written or other producers' CFI is affected.
    // Why: libunwind moves only the start and end of a `.debug_frame` FDE by the segment base
    // since it began reading `.debug_frame` (commit 3842dac7), leaving the addresses in its
    // CFA program unrelocated.
    let set_loc_bias = fde.start_ip.wrapping_sub(fde.initial_location);
    let mut fde_bases = *bases;
    fde_bases.addr_size = fde.cie.addr_size;
    fde_bases.func_base = Some(fde.initial_location);

    loop {
        while cur < end {
            if !is_cie
                && let Some(limit_ip) = target_ip
                && *loc > limit_ip
            {
                break;
            }

            let prev_loc = *loc;
            let op = mem.read_u8(cur)?;
            cur += 1;

            let advance = |delta: u64| {
                delta
                    .checked_mul(fde.cie.code_align_factor)
                    .and_then(|step| prev_loc.checked_add(step))
                    .ok_or(UnwindError::BadFrame)
            };
            match op & DW_CFA_HIGH_MASK {
                DW_CFA_ADVANCE_LOC => {
                    *loc = advance(u64::from(op & DW_CFA_LOW_MASK))?;
                }
                DW_CFA_OFFSET => {
                    let reg = u64::from(op & DW_CFA_LOW_MASK);
                    let fact = read_uleb128(mem, &mut cur, Some(end))?;
                    let off = scale_unsigned_offset(fact, fde.cie.data_align_factor)?;
                    state.set_reg_rule(reg, RegRule::Offset(off))?;
                }
                DW_CFA_RESTORE => {
                    let reg = u64::from(op & DW_CFA_LOW_MASK);
                    state.set_reg_rule(reg, initial_regs.get(reg))?;
                }
                _ => match op {
                    DW_CFA_NOP => {}
                    DW_CFA_SET_LOC => {
                        // DWARF 4/5 §6.4.2.1: skip optional segment selector before the address,
                        // matching `parse_fde_within` (§6.4.1).
                        if fde.cie.segment_size != 0 {
                            cur = cur
                                .checked_add(u64::from(fde.cie.segment_size))
                                .ok_or(UnwindError::BadFrame)?;
                            if cur > end {
                                return Err(UnwindError::BadFrame);
                            }
                        }
                        let new_loc = read_encoded_pointer(
                            mem,
                            &mut cur,
                            Some(end),
                            fde.cie.fde_encoding,
                            &fde_bases,
                        )?
                        .ok_or(UnwindError::BadFrame)?
                        .wrapping_add(set_loc_bias)
                            & crate::address_mask(fde.cie.addr_size);
                        // DWARF 5 §6.4.2.1 requires a strictly greater address.
                        if new_loc <= prev_loc {
                            return Err(UnwindError::BadFrame);
                        }
                        *loc = new_loc;
                    }
                    DW_CFA_ADVANCE_LOC1 => {
                        if cur >= end {
                            return Err(UnwindError::BadFrame);
                        }
                        let delta = u64::from(mem.read_u8(cur)?);
                        cur += 1;
                        *loc = advance(delta)?;
                    }
                    DW_CFA_ADVANCE_LOC2 => {
                        if cur.checked_add(2).ok_or(UnwindError::BadFrame)? > end {
                            return Err(UnwindError::BadFrame);
                        }
                        let delta = u64::from(mem.read_u16(cur)?);
                        cur += 2;
                        *loc = advance(delta)?;
                    }
                    DW_CFA_ADVANCE_LOC4 => {
                        if cur.checked_add(4).ok_or(UnwindError::BadFrame)? > end {
                            return Err(UnwindError::BadFrame);
                        }
                        let delta = u64::from(mem.read_u32(cur)?);
                        cur += 4;
                        *loc = advance(delta)?;
                    }
                    DW_CFA_OFFSET_EXTENDED => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let fact = read_uleb128(mem, &mut cur, Some(end))?;
                        let off = scale_unsigned_offset(fact, fde.cie.data_align_factor)?;
                        state.set_reg_rule(reg, RegRule::Offset(off))?;
                    }
                    DW_CFA_RESTORE_EXTENDED => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        state.set_reg_rule(reg, initial_regs.get(reg))?;
                    }
                    DW_CFA_UNDEFINED => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        state.set_reg_rule(reg, RegRule::Undefined)?;
                    }
                    DW_CFA_SAME_VALUE => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        state.set_reg_rule(reg, RegRule::SameValue)?;
                    }
                    DW_CFA_REGISTER => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let src_reg = read_uleb128(mem, &mut cur, Some(end))?;
                        state.set_reg_rule(reg, RegRule::Register(src_reg))?;
                    }
                    DW_CFA_REMEMBER_STATE => {
                        if sp >= MAX_STATE_STACK {
                            return Err(UnwindError::NoMem);
                        }
                        let half = stack[sp / STACK_HALF]
                            .as_deref_mut()
                            .ok_or(UnwindError::NoMem)?;
                        half[sp % STACK_HALF] = SavedFrameState {
                            cfa: state.cfa,
                            cfa_offset,
                            regs: state.regs,
                            ra_sign_state: state.ra_sign_state,
                            gnu_args_size: state.gnu_args_size,
                        };
                        sp += 1;
                        if sp == STACK_HALF && first_half_only {
                            // At most one continuation. No instruction or callback is replayed.
                            return run_cfi_program(
                                mem,
                                fde,
                                cur,
                                end,
                                is_cie,
                                target_ip,
                                loc,
                                state,
                                initial_regs,
                                bases,
                                on_advance,
                                Some((half, cfa_offset)),
                            );
                        }
                    }
                    DW_CFA_RESTORE_STATE => {
                        sp = sp.checked_sub(1).ok_or(UnwindError::BadFrame)?;
                        let half = stack[sp / STACK_HALF]
                            .as_deref()
                            .ok_or(UnwindError::BadFrame)?;
                        let saved = &half[sp % STACK_HALF];
                        state.cfa = saved.cfa;
                        cfa_offset = saved.cfa_offset;
                        state.regs = saved.regs;
                        state.ra_sign_state = saved.ra_sign_state;
                        state.gnu_args_size = saved.gnu_args_size;
                    }
                    DW_CFA_DEF_CFA => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let off = read_uleb128(mem, &mut cur, Some(end))?;
                        let off_i64 = unsigned_cfa_offset(off)?;
                        cfa_offset = off_i64;
                        state.cfa = CfaRule::RegisterOffset {
                            reg,
                            offset: off_i64,
                        };
                    }
                    DW_CFA_DEF_CFA_REGISTER => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        state.cfa = with_cfa_register(reg, cfa_offset);
                    }
                    DW_CFA_DEF_CFA_OFFSET | DW_CFA_DEF_CFA_OFFSET_SF => {
                        cfa_offset = if op == DW_CFA_DEF_CFA_OFFSET {
                            unsigned_cfa_offset(read_uleb128(mem, &mut cur, Some(end))?)?
                        } else {
                            read_sleb128(mem, &mut cur, Some(end))?
                                .checked_mul(fde.cie.data_align_factor)
                                .ok_or(UnwindError::BadFrame)?
                        };
                        state.cfa = match state.cfa {
                            CfaRule::Expression { addr, len }
                                if !is_cie
                                    && sve_stack_restored(
                                        mem, fde, *loc, addr, len, cfa_offset,
                                    )? =>
                            {
                                // AADWARF64 §4.1: SP is column 31.
                                CfaRule::RegisterOffset {
                                    reg: 31,
                                    offset: cfa_offset,
                                }
                            }
                            cfa => with_cfa_offset(cfa, cfa_offset),
                        };
                    }
                    DW_CFA_DEF_CFA_EXPRESSION => {
                        let len = read_uleb128(mem, &mut cur, Some(end))?;
                        let expr_end = cur.checked_add(len).ok_or(UnwindError::BadFrame)?;
                        if expr_end > end {
                            return Err(UnwindError::BadFrame);
                        }
                        state.cfa = CfaRule::Expression { addr: cur, len };
                        cur = expr_end;
                    }
                    DW_CFA_EXPRESSION => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let len = read_uleb128(mem, &mut cur, Some(end))?;
                        let expr_end = cur.checked_add(len).ok_or(UnwindError::BadFrame)?;
                        if expr_end > end {
                            return Err(UnwindError::BadFrame);
                        }
                        state.set_reg_rule(reg, RegRule::Expression { addr: cur, len })?;
                        cur = expr_end;
                    }
                    DW_CFA_OFFSET_EXTENDED_SF => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let fact = read_sleb128(mem, &mut cur, Some(end))?;
                        let off = fact
                            .checked_mul(fde.cie.data_align_factor)
                            .ok_or(UnwindError::BadFrame)?;
                        state.set_reg_rule(reg, RegRule::Offset(off))?;
                    }
                    DW_CFA_DEF_CFA_SF => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let fact = read_sleb128(mem, &mut cur, Some(end))?;
                        let off = fact
                            .checked_mul(fde.cie.data_align_factor)
                            .ok_or(UnwindError::BadFrame)?;
                        cfa_offset = off;
                        state.cfa = CfaRule::RegisterOffset { reg, offset: off };
                    }
                    // DEVIATION(dw-cfa-val-offset, DWARF 5 §6.4.2.3): Both value-offset
                    // instructions restore a register to CFA plus the factored offset.
                    // The pinned libunwind has no cases for these opcodes, leaving the old
                    // rule in place and interpreting the operands as further instructions.
                    // Why: libunwind added DW_CFA_val_expression in commit 4eb880e1 without
                    // adding either value-offset instruction to its CFI dispatcher.
                    DW_CFA_VAL_OFFSET => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let fact = read_uleb128(mem, &mut cur, Some(end))?;
                        let off = scale_unsigned_offset(fact, fde.cie.data_align_factor)?;
                        state.set_reg_rule(reg, RegRule::ValOffset(off))?;
                    }
                    DW_CFA_VAL_OFFSET_SF => {
                        // DEVIATION(dw-cfa-val-offset, DWARF 5 §6.4.2.3): Read the factored
                        // offset as a signed operand for DW_CFA_val_offset_sf.
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let fact = read_sleb128(mem, &mut cur, Some(end))?;
                        let off = fact
                            .checked_mul(fde.cie.data_align_factor)
                            .ok_or(UnwindError::BadFrame)?;
                        state.set_reg_rule(reg, RegRule::ValOffset(off))?;
                    }
                    DW_CFA_VAL_EXPRESSION => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let len = read_uleb128(mem, &mut cur, Some(end))?;
                        let expr_end = cur.checked_add(len).ok_or(UnwindError::BadFrame)?;
                        if expr_end > end {
                            return Err(UnwindError::BadFrame);
                        }
                        state.set_reg_rule(reg, RegRule::ValExpression { addr: cur, len })?;
                        cur = expr_end;
                    }
                    DW_CFA_AARCH64_NEGATE_RA_STATE => {
                        state.ra_sign_state = state.ra_sign_state.toggle(RaSignState::SignedSp);
                    }
                    // DEVIATION(aarch64-pac-ret-pc, AADWARF64 §4.4): Accept the opcodes that
                    // describe signing with SP and PC. Interop impact: frames compiled with
                    // `-mbranch-protection=pac-ret+pc` unwind, where pinned libunwind rejects
                    // the FDE.
                    // Why: libunwind added the SP-only toggle (commit f67ef286) before
                    // AADWARF64 defined these opcodes in 2024Q3 and 2025Q4.
                    DW_CFA_AARCH64_NEGATE_RA_STATE_WITH_PC => {
                        state.ra_sign_state = state.ra_sign_state.toggle(RaSignState::SignedSpPc);
                    }
                    DW_CFA_AARCH64_SET_RA_STATE => {
                        let value = read_uleb128(mem, &mut cur, Some(end))?;
                        // The factored offset locates the signing instruction, which
                        // only authentication needs.
                        read_sleb128(mem, &mut cur, Some(end))?;
                        state.ra_sign_state = RaSignState::from_operand(value)?;
                    }
                    DW_CFA_GNU_ARGS_SIZE => {
                        state.gnu_args_size = read_uleb128(mem, &mut cur, Some(end))?;
                    }
                    DW_CFA_GNU_NEGATIVE_OFFSET_EXTENDED => {
                        let reg = read_uleb128(mem, &mut cur, Some(end))?;
                        let fact = read_uleb128(mem, &mut cur, Some(end))?;
                        let off = scale_unsigned_offset(fact, fde.cie.data_align_factor)?
                            .checked_neg()
                            .ok_or(UnwindError::BadFrame)?;
                        state.set_reg_rule(reg, RegRule::Offset(off))?;
                    }
                    _ => return Err(UnwindError::BadVersion),
                },
            }
            // DWARF 5 §§6.4.1–2. The exclusive end closes the final row.
            // Validate the transition before either evaluator exposes it.
            if !is_cie {
                if *loc > fde.end_ip {
                    return Err(UnwindError::BadFrame);
                }
                if *loc > prev_loc {
                    let rc = on_advance(prev_loc, *loc, state);
                    if rc != 0 {
                        return Ok(rc);
                    }
                }
            }
        }
        if is_cie {
            // Snapshot initial register rules for `DW_CFA_restore` / `DW_CFA_restore_extended`
            // and reset location to `fde.start_ip` for the FDE instructions.
            *initial_regs = state.regs;
            *loc = fde.start_ip;
            is_cie = false;
            cur = fde.insns_start;
            end = fde.insns_end;
        } else {
            break;
        }
    }

    Ok(0)
}

// DEVIATION(unsigned-cfa-offset, DWARF 5 §6.4.2.2): Reject a
// DW_CFA_def_cfa or DW_CFA_def_cfa_offset operand that cannot fit
// the signed CFA offset. Iteration stops at the offending instruction
// after delivering any earlier rows.
// Why: libunwind (commit 80cf9885) accepts these operands. Treating
// a large unsigned value as negative can move the caller SP below
// the current SP, as in some x86-64 CoreCLR epilogues.
fn unsigned_cfa_offset(offset: u64) -> Result<i64, UnwindError> {
    i64::try_from(offset).map_err(|_| UnwindError::BadFrame)
}

// DEVIATION(aarch64-sve-epilogue, DWARF 5 §6.4.2.2): Some AArch64
// producers use an offset-only update to switch from a scalable CFA
// expression back to SP + fixed. Accept it only between matching ADDVL
// and ADD instructions. Otherwise retain the expression as usual.
// Why: libunwind (commit 80cf9885) retains the full expression even
// after SP has been advanced, double counting the variable allocation
// in the caller's SP (observed in Gurobi 14). No VG value is needed
// once the scalable allocation has been released.
#[inline(never)]
fn sve_stack_restored<M: MemoryAccess + ?Sized>(
    mem: &M,
    fde: &FdeInfo,
    loc: u64,
    addr: u64,
    len: u64,
    offset: i64,
) -> Result<bool, UnwindError> {
    // AADWARF64 §4.1 (LR = 30). Arm ARM DDI 0487, A64 instructions
    // are four bytes. Both instructions must belong to this function.
    if fde.cie.return_addr_reg != 30
        || fde.cie.addr_size != 8
        || !(10..=12).contains(&len)
        || !(1..=0xfff).contains(&offset)
        || loc % 4 != 0
        || loc.saturating_sub(fde.start_ip) < 4
        || fde.end_ip.saturating_sub(loc) < 4
    {
        return Ok(false);
    }
    let mut expr = [0; 12];
    let expr = &mut expr[..len as usize];
    let mut code = [0; 8];
    let mut probe = || -> Result<bool, UnwindError> {
        mem.read_bytes(addr, expr)?;
        let Some(n) = crate::expr::sve_cfa_vector_lengths(expr, offset as u32) else {
            return Ok(false);
        };
        // Arm ARM DDI 0487, "ADDVL" (positive imm6 in bits 10:5)
        // and "ADD (immediate)" (unshifted imm12 in bits 21:10).
        // Both use SP for both operands. A64 instructions are little endian.
        let addvl = 0x043f_501fu32 | (n << 5);
        let add = 0x9100_03ffu32 | ((offset as u32) << 10);
        mem.read_bytes(loc - 4, &mut code)?;
        Ok(code[..4] == addvl.to_le_bytes() && code[4..] == add.to_le_bytes())
    };
    // Metadata-only accessors need not supply code. Honor an explicit
    // request to end the walk even on these optional reads.
    match probe() {
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        result => Ok(result.unwrap_or(false)),
    }
}

/// Apply `DW_CFA_def_cfa_offset` / `DW_CFA_def_cfa_offset_sf` to the CFA rule `cfa`.
///
/// DWARF 5 §6.4.2.2 makes these operations valid only while the CFA rule is register plus
/// offset. GNU as nevertheless emits one for `.cfi_adjust_cfa_offset` and
/// `.cfi_def_cfa_offset` after a `.cfi_escape`d `DW_CFA_def_cfa_expression` (the OCaml 5
/// runtime's `caml_c_call_stack_args` does this), since it tracks the offset on its own.
/// The offset has nothing to apply to, so an expression rule (or the lack of any rule)
/// stays in force, and the caller only records the offset for a later
/// `DW_CFA_def_cfa_register`. This is what libunwind (it stores the offset in the CFA
/// column beside the expression rule), libgcc, and readelf do; failing the whole FDE would
/// lose every later row.
#[inline]
fn with_cfa_offset(cfa: CfaRule, offset: i64) -> CfaRule {
    match cfa {
        CfaRule::RegisterOffset { reg, .. } => CfaRule::RegisterOffset { reg, offset },
        CfaRule::Expression { .. } | CfaRule::Undefined => cfa,
    }
}

/// Apply `DW_CFA_def_cfa_register` given the offset `last_offset` most recently given to
/// the CFA (zero when none was).
///
/// DWARF 5 §6.4.2.2 keeps the old offset and makes the operation valid only while the CFA
/// rule is register plus offset, but two real producers use it otherwise:
/// - GCC 9 for RISC-V opens every CIE with `DW_CFA_def_cfa_register sp` and no
///   `DW_CFA_def_cfa` (Ubuntu 20.04 riscv64), meaning CFA = sp + 0 on entry
///   (RISC-V ELF psABI, DWARF register numbers).
/// - libgcrypt's x86-64 assembly switches from a `DW_CFA_def_cfa_expression` back to
///   `DW_CFA_def_cfa_register rsp` and expects the offset from before the expression.
///
/// libunwind, libgcc, and readelf all read it as "register plus the last offset", with the
/// offset starting at zero, so reunwind does the same instead of failing the FDE.
#[inline]
fn with_cfa_register(reg: u64, last_offset: i64) -> CfaRule {
    CfaRule::RegisterOffset {
        reg,
        offset: last_offset,
    }
}

#[inline]
fn scale_unsigned_offset(fact: u64, data_align_factor: i64) -> Result<i64, UnwindError> {
    let fact_i128 = i128::from(fact);
    let align_i128 = i128::from(data_align_factor);
    let prod = fact_i128
        .checked_mul(align_i128)
        .ok_or(UnwindError::BadFrame)?;
    i64::try_from(prod).map_err(|_| UnwindError::BadFrame)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::eh_frame::CieInfo;
    use crate::pe::{
        DW_EH_PE_FUNCREL, DW_EH_PE_OMIT, DW_EH_PE_PCREL, DW_EH_PE_SDATA4, DW_EH_PE_UDATA4,
        DW_EH_PE_UDATA8,
    };
    use reunwind_core::SliceMemory;

    #[test]
    fn prologue_remember_restore_and_boundary() {
        // CIE initial instructions: def_cfa(rsp=7, 8), offset(rip=16, 1*-8 = -8)
        let cie_insns = [DW_CFA_DEF_CFA, 7, 8, DW_CFA_OFFSET | 16, 1];
        // FDE instructions for function at 0x1000..0x1020:
        //   +1 (0x1001): def_cfa_offset 16, offset(rbp=6, 2*-8 = -16)
        //   +3 (0x1004): def_cfa_register rbp(6)
        //   +6 (0x100a): remember_state, def_cfa(rsp=7, 8), restore(rbp=6)
        //   +1 (0x100b): restore_state
        let fde_insns = [
            DW_CFA_ADVANCE_LOC | 1,
            DW_CFA_DEF_CFA_OFFSET,
            16,
            DW_CFA_OFFSET | 6,
            2,
            DW_CFA_ADVANCE_LOC | 3,
            DW_CFA_DEF_CFA_REGISTER,
            6,
            DW_CFA_ADVANCE_LOC | 6,
            DW_CFA_REMEMBER_STATE,
            DW_CFA_DEF_CFA,
            7,
            8,
            DW_CFA_RESTORE | 6,
            DW_CFA_ADVANCE_LOC | 1,
            DW_CFA_RESTORE_STATE,
        ];

        let mut buf = [0u8; 32];
        buf[0..cie_insns.len()].copy_from_slice(&cie_insns);
        let fde_off = cie_insns.len();
        buf[fde_off..fde_off + fde_insns.len()].copy_from_slice(&fde_insns);

        let mem = SliceMemory::new(0x5000, &buf);
        let fde = FdeInfo {
            fde_addr: 0x5000,
            start_ip: 0x1000,
            end_ip: 0x1020,
            initial_location: 0x1000,
            expression_bias: 0,
            lsda: 0,
            cie: CieInfo {
                version: 1,
                addr_size: 8,
                segment_size: 0,
                code_align_factor: 1,
                data_align_factor: -8,
                return_addr_reg: 16,
                has_z_augmentation: true,
                is_signal_frame: false,
                is_b_key_frame: false,
                fde_encoding: DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                lsda_encoding: DW_EH_PE_OMIT,
                handler: 0,
                initial_insns_start: 0x5000,
                initial_insns_end: 0x5000 + cie_insns.len() as u64,
            },
            insns_start: 0x5000 + fde_off as u64,
            insns_end: 0x5000 + (fde_off + fde_insns.len()) as u64,
        };
        let bases = PointerBases::new_64(None);

        // At 0x1000 (before push %rbp): CFA = rsp + 8, rbp = Default, rip = [CFA - 8]
        let s0 = evaluate_cfi(&mem, &fde, 0x1000, &bases).unwrap();
        assert_eq!(s0.cfa, CfaRule::RegisterOffset { reg: 7, offset: 8 });
        assert_eq!(s0.reg_rule(6), RegRule::Default);
        assert_eq!(s0.reg_rule(16), RegRule::Offset(-8));

        // At 0x1001 (after push %rbp): CFA = rsp + 16, rbp = [CFA - 16]
        let s1 = evaluate_cfi(&mem, &fde, 0x1001, &bases).unwrap();
        assert_eq!(s1.cfa, CfaRule::RegisterOffset { reg: 7, offset: 16 });
        assert_eq!(s1.reg_rule(6), RegRule::Offset(-16));

        // At 0x1004 (after mov %rsp, %rbp): CFA = rbp + 16
        let s2 = evaluate_cfi(&mem, &fde, 0x1004, &bases).unwrap();
        assert_eq!(s2.cfa, CfaRule::RegisterOffset { reg: 6, offset: 16 });
        assert_eq!(s2.reg_rule(6), RegRule::Offset(-16));

        // At 0x100a (epilogue): CFA = rsp + 8, rbp restored to Default
        let s3 = evaluate_cfi(&mem, &fde, 0x100a, &bases).unwrap();
        assert_eq!(s3.cfa, CfaRule::RegisterOffset { reg: 7, offset: 8 });
        assert_eq!(s3.reg_rule(6), RegRule::Default);

        // At 0x100b (after restore_state): back to CFA = rbp + 16, rbp = [CFA - 16]
        let s4 = evaluate_cfi(&mem, &fde, 0x100b, &bases).unwrap();
        assert_eq!(s4.cfa, CfaRule::RegisterOffset { reg: 6, offset: 16 });
        assert_eq!(s4.reg_rule(6), RegRule::Offset(-16));
    }

    #[test]
    fn aarch64_signing_opcodes_set_and_restore_the_state() {
        use RaSignState::{NotSigned, SignedSp, SignedSpPc};
        // AADWARF64 §4.4. One-byte steps separate the rows of each program.
        const STEP: u8 = DW_CFA_ADVANCE_LOC | 1;
        let run = |program: &[u8], ip: u64| {
            let fde = FdeInfo {
                fde_addr: 0x5000,
                start_ip: 0x1000,
                end_ip: 0x1020,
                initial_location: 0x1000,
                expression_bias: 0,
                lsda: 0,
                cie: CieInfo {
                    version: 1,
                    addr_size: 8,
                    segment_size: 0,
                    code_align_factor: 1,
                    data_align_factor: -8,
                    return_addr_reg: 30,
                    has_z_augmentation: true,
                    is_signal_frame: false,
                    is_b_key_frame: false,
                    fde_encoding: DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                    lsda_encoding: DW_EH_PE_OMIT,
                    handler: 0,
                    initial_insns_start: 0x5000,
                    initial_insns_end: 0x5000,
                },
                insns_start: 0x5000,
                insns_end: 0x5000 + program.len() as u64,
            };
            let mem = SliceMemory::new(0x5000, program);
            evaluate_cfi(&mem, &fde, ip, &PointerBases::new_64(None)).map(|row| row.ra_sign_state)
        };
        for (sign, unsign, state) in [
            (&[0x2d][..], &[0x2d][..], SignedSp),
            (&[0x2c], &[0x2c], SignedSpPc),
            (&[0x2b, 1, 0], &[0x2b, 0, 0], SignedSp),
            // A two-byte SLEB128 offset must be skipped as a whole.
            (&[0x2b, 2, 0x80, 0x7f], &[0x2b, 0, 0], SignedSpPc),
        ] {
            let program = [
                &[STEP],
                sign,
                &[STEP, DW_CFA_REMEMBER_STATE, STEP],
                unsign,
                &[STEP, DW_CFA_RESTORE_STATE],
            ]
            .concat();
            let expected = [NotSigned, state, state, NotSigned, state];
            for (ip, expected) in (0x1000..).zip(expected) {
                assert_eq!(run(&program, ip), Ok(expected), "{sign:x?} at {ip:#x}");
            }
        }
        for truncated in [&[0x2b][..], &[0x2b, 2], &[0x2b, 2, 0x80], &[0x2b, 0x80]] {
            assert_eq!(run(truncated, 0x1000), Err(UnwindError::BadFrame));
        }
        assert_eq!(run(&[0x2b, 3, 0], 0x1000), Err(UnwindError::BadVersion));
    }

    #[test]
    fn out_of_range_source_register_is_preserved_safely() {
        // Exact sequence from x64-test-dwarf-expressions.S:
        // DW_CFA_register(0x09), r12(0x0c), r(1 << 58)
        let fde_insns = [
            DW_CFA_REGISTER,
            0x0c,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x04,
        ];
        let mem = SliceMemory::new(0x6000, &fde_insns);
        let fde = FdeInfo {
            fde_addr: 0x6000,
            start_ip: 0x2000,
            end_ip: 0x2010,
            initial_location: 0x2000,
            expression_bias: 0,
            lsda: 0,
            cie: CieInfo {
                version: 1,
                addr_size: 8,
                segment_size: 0,
                code_align_factor: 1,
                data_align_factor: -8,
                return_addr_reg: 16,
                has_z_augmentation: false,
                is_signal_frame: false,
                is_b_key_frame: false,
                fde_encoding: DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                lsda_encoding: DW_EH_PE_OMIT,
                handler: 0,
                initial_insns_start: 0x6000,
                initial_insns_end: 0x6000,
            },
            insns_start: 0x6000,
            insns_end: 0x6000 + fde_insns.len() as u64,
        };
        let bases = PointerBases::new_64(None);
        let state = evaluate_cfi(&mem, &fde, 0x2000, &bases).unwrap();
        assert_eq!(state.reg_rule(12), RegRule::Register(1u64 << 58));
    }

    /// Deviation `set-loc-relocation`: a `DW_CFA_set_loc` location moves with the FDE when a
    /// `.debug_frame` FDE is relocated by the load offset of its object.
    #[test]
    fn set_loc_follows_the_load_offset() {
        // DWARF 4 .debug_frame: a CIE with CFA = rsp + 8 and the return address at CFA - 8,
        // and an FDE for link-time [0x1000, 0x1040) with
        //   DW_CFA_set_loc 0x1010; DW_CFA_def_cfa_offset 16; DW_CFA_nop
        let mut buf = [0u8; 56];
        buf[0..4].copy_from_slice(&16u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        buf[8..20].copy_from_slice(&[
            4,    // version
            0,    // augmentation ""
            8,    // address_size
            0,    // segment_selector_size
            1,    // code_alignment_factor
            0x78, // data_alignment_factor -8
            16,   // return_address_register
            DW_CFA_DEF_CFA,
            7,
            8,
            DW_CFA_OFFSET | 16,
            1,
        ]);
        buf[20..24].copy_from_slice(&32u32.to_le_bytes());
        buf[24..28].copy_from_slice(&0u32.to_le_bytes());
        buf[28..36].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[36..44].copy_from_slice(&0x40u64.to_le_bytes());
        buf[44] = DW_CFA_SET_LOC;
        buf[45..53].copy_from_slice(&0x1010u64.to_le_bytes());
        buf[53..56].copy_from_slice(&[DW_CFA_DEF_CFA_OFFSET, 16, DW_CFA_NOP]);
        let mem = SliceMemory::new(0x40000, &buf);
        let bases = PointerBases::new_64(None);

        for load_offset in [0, 0x7f00_0000_0000u64] {
            let start = 0x1000 + load_offset;
            let fde = crate::eh_frame::scan_section_for_fde(
                &mem,
                0x40000,
                buf.len() as u64,
                true,
                load_offset,
                &bases,
                start,
            )
            .unwrap();
            assert_eq!((fde.start_ip, fde.end_ip), (start, start + 0x40));

            let cfa_offset = |ip| match evaluate_cfi(&mem, &fde, ip, &bases).unwrap().cfa {
                CfaRule::RegisterOffset { reg: 7, offset } => offset,
                cfa => panic!("unexpected CFA rule {cfa:?} at {ip:#x}"),
            };
            assert_eq!(cfa_offset(start + 0xf), 8, "load offset {load_offset:#x}");
            assert_eq!(cfa_offset(start + 0x10), 16, "load offset {load_offset:#x}");

            let mut ranges = [(0, 0, 0); 2];
            let mut n = 0;
            let rc = evaluate_cfi_ranges(&mem, &fde, &bases, |lo, hi, st| {
                let CfaRule::RegisterOffset { offset, .. } = st.cfa else {
                    return 1;
                };
                if n == ranges.len() {
                    return 1;
                }
                ranges[n] = (lo, hi, offset);
                n += 1;
                0
            })
            .unwrap();
            assert_eq!(rc, 0, "load offset {load_offset:#x}");
            assert_eq!(
                ranges[..n],
                [(start, start + 0x10, 8), (start + 0x10, start + 0x40, 16)],
                "load offset {load_offset:#x}"
            );
        }
    }

    /// Deviation `set-loc-relocation`: absolute and function-relative `DW_CFA_set_loc`
    /// operands both land at the same offset into an FDE moved to an `UNW_DYN_ALIAS` copy.
    #[test]
    fn set_loc_follows_a_moved_fde() {
        // FDE for a template at [0x1000, 0x1040) moved to a copy at [0x9000, 0x9040), with
        //   DW_CFA_set_loc <template + 0x10>; DW_CFA_def_cfa_offset 16
        let cie_insns = [DW_CFA_DEF_CFA, 7, 8];
        let absolute = [&[DW_CFA_SET_LOC][..], &0x1010u64.to_le_bytes()].concat();
        let funcrel = [&[DW_CFA_SET_LOC][..], &0x10u32.to_le_bytes()].concat();
        for (encoding, set_loc) in [
            (DW_EH_PE_UDATA8, &absolute),
            (DW_EH_PE_FUNCREL | DW_EH_PE_UDATA4, &funcrel),
        ] {
            let insns = [&cie_insns[..], set_loc, &[DW_CFA_DEF_CFA_OFFSET, 16]].concat();
            let mem = SliceMemory::new(0x5000, &insns);
            let fde = FdeInfo {
                fde_addr: 0x5000,
                start_ip: 0x9000,
                end_ip: 0x9040,
                initial_location: 0x1000,
                expression_bias: 0,
                lsda: 0,
                cie: CieInfo {
                    version: 1,
                    addr_size: 8,
                    segment_size: 0,
                    code_align_factor: 1,
                    data_align_factor: -8,
                    return_addr_reg: 16,
                    has_z_augmentation: true,
                    is_signal_frame: false,
                    is_b_key_frame: false,
                    fde_encoding: encoding,
                    lsda_encoding: DW_EH_PE_OMIT,
                    handler: 0,
                    initial_insns_start: 0x5000,
                    initial_insns_end: 0x5000 + cie_insns.len() as u64,
                },
                insns_start: 0x5000 + cie_insns.len() as u64,
                insns_end: 0x5000 + insns.len() as u64,
            };
            let bases = PointerBases::new_64(None);
            for (ip, offset) in [(0x900f, 8), (0x9010, 16)] {
                assert_eq!(
                    evaluate_cfi(&mem, &fde, ip, &bases).unwrap().cfa,
                    CfaRule::RegisterOffset { reg: 7, offset },
                    "encoding {encoding:#x} at {ip:#x}"
                );
            }
        }
    }

    /// FDE of `caml_c_call_stack_args` in an OCaml 5 runtime (`amd64.S`), whose
    /// `.cfi_adjust_cfa_offset` makes GNU as emit `DW_CFA_def_cfa_offset` while a
    /// `DW_CFA_def_cfa_expression` rule is in force. The offset does not apply to an
    /// expression, so the expression stays the CFA rule instead of failing the whole FDE.
    #[test]
    fn def_cfa_offset_keeps_a_cfa_expression() {
        // CIE: def_cfa rsp+8, offset rip at cfa-8.
        let cie_insns = [DW_CFA_DEF_CFA, 7, 8, DW_CFA_OFFSET | 16, 1];
        // advance 21; remember; def_cfa_expression(breg7 8, deref, plus_uconst 8);
        // advance 3; def_cfa_expression(breg3 8, deref, plus_uconst 8); advance 17;
        // def_cfa_offset 16; advance 17; def_cfa_offset_sf -2 (x -8 = 16); restore_state.
        let fde_insns = [
            0x55, 0x0a, 0x0f, 0x05, 0x77, 0x08, 0x06, 0x23, 0x08, 0x43, 0x0f, 0x05, 0x73, 0x08,
            0x06, 0x23, 0x08, 0x51, 0x0e, 0x10, 0x51, 0x13, 0x7e, 0x0b, 0x00,
        ];
        let mut buf = [0u8; 32];
        buf[..cie_insns.len()].copy_from_slice(&cie_insns);
        buf[cie_insns.len()..cie_insns.len() + fde_insns.len()].copy_from_slice(&fde_insns);
        let mem = SliceMemory::new(0x6000, &buf);
        let insns = 0x6000 + cie_insns.len() as u64;
        let fde = FdeInfo {
            fde_addr: 0x6000,
            start_ip: 0xa9bf8,
            end_ip: 0xa9c42,
            initial_location: 0xa9bf8,
            expression_bias: 0,
            lsda: 0,
            cie: CieInfo {
                version: 1,
                addr_size: 8,
                segment_size: 0,
                code_align_factor: 1,
                data_align_factor: -8,
                return_addr_reg: 16,
                has_z_augmentation: true,
                is_signal_frame: false,
                is_b_key_frame: false,
                fde_encoding: DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                lsda_encoding: DW_EH_PE_OMIT,
                handler: 0,
                initial_insns_start: 0x6000,
                initial_insns_end: insns,
            },
            insns_start: insns,
            insns_end: insns + fde_insns.len() as u64,
        };
        let bases = PointerBases::new_64(None);
        let second_expr = CfaRule::Expression {
            addr: insns + 12,
            len: 5,
        };
        let s = evaluate_cfi(&mem, &fde, 0xa9c21, &bases).unwrap();
        assert_eq!(s.cfa, second_expr);
        let s = evaluate_cfi(&mem, &fde, 0xa9c32, &bases).unwrap();
        assert_eq!(s.cfa, CfaRule::RegisterOffset { reg: 7, offset: 8 });
        let mut rows = 0;
        let rc = evaluate_cfi_ranges(&mem, &fde, &bases, |s, _, st| {
            if s == 0xa9c21 {
                assert_eq!(st.cfa, second_expr);
            }
            rows += 1;
            0
        });
        assert_eq!(rc, Ok(0));
        assert_eq!(rows, 5);
    }

    /// An FDE over `[0x1000, 0x1040)` whose CIE and FDE instructions sit at 0x7000 in `buf`.
    fn fde_in(
        buf: &mut [u8; 64],
        cie_insns: &[u8],
        fde_insns: &[u8],
        data_align_factor: i64,
        return_addr_reg: u64,
    ) -> FdeInfo {
        let split = cie_insns.len();
        buf[..split].copy_from_slice(cie_insns);
        buf[split..split + fde_insns.len()].copy_from_slice(fde_insns);
        let insns = 0x7000 + split as u64;
        FdeInfo {
            fde_addr: 0x7000,
            start_ip: 0x1000,
            end_ip: 0x1040,
            initial_location: 0x1000,
            expression_bias: 0,
            lsda: 0,
            cie: CieInfo {
                version: 3,
                addr_size: 8,
                segment_size: 0,
                code_align_factor: 1,
                data_align_factor,
                return_addr_reg,
                has_z_augmentation: true,
                is_signal_frame: false,
                is_b_key_frame: false,
                fde_encoding: DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                lsda_encoding: DW_EH_PE_OMIT,
                handler: 0,
                initial_insns_start: 0x7000,
                initial_insns_end: insns,
            },
            insns_start: insns,
            insns_end: insns + fde_insns.len() as u64,
        }
    }

    #[test]
    fn sve_epilogue_requires_matching_instructions_and_expression() {
        // aarch64-sve-epilogue. DWARF 5 §§2.5.1, 6.4.2 and AADWARF64 §4.1.
        // SP + VG * 8 + 160, then two offset-only updates after ADDVL and ADD.
        let program = [
            0x0f, 11, 0x8f, 0, 0x92, 46, 0, 0x38, 0x1e, 0x23, 0xa0, 1, 0x22, 0x44, 0x0e, 0xa0, 1,
            0x44, 0x0e, 0,
        ];
        let mut buf = [0; 64];
        let mut fde = fde_in(&mut buf, &[], &program, -8, 30);
        fde.start_ip = 0x7020;
        fde.initial_location = fde.start_ip;
        fde.end_ip = fde.start_ip + 12;
        // Arm ARM DDI 0487, ADDVL SP, SP, #1 and ADD SP, SP, #160.
        buf[32..36].copy_from_slice(&0x043f503fu32.to_le_bytes());
        buf[36..40].copy_from_slice(&0x910283ffu32.to_le_bytes());
        let bases = PointerBases::new_64(None);
        let expr = CfaRule::Expression {
            addr: 0x7002,
            len: 11,
        };
        let mem = SliceMemory::new(0x7000, &buf);
        let expected = [
            expr,
            CfaRule::RegisterOffset {
                reg: 31,
                offset: 160,
            },
            CfaRule::RegisterOffset { reg: 31, offset: 0 },
        ];
        let mut n = 0;
        evaluate_cfi_ranges(&mem, &fde, &bases, |start, _, state| {
            assert_eq!(state.cfa, expected[n]);
            assert_eq!(
                evaluate_cfi(&mem, &fde, start, &bases).unwrap().cfa,
                state.cfa
            );
            n += 1;
            0
        })
        .unwrap();
        assert_eq!(n, expected.len());

        // DWARF 5 §6.4.2.2: def_cfa_offset_sf -20 times -8 is also 160.
        // Use a nop to keep the subsequent instruction at the same offset.
        let mut factored = buf;
        factored[14..17].copy_from_slice(&[DW_CFA_DEF_CFA_OFFSET_SF, 0x6c, DW_CFA_NOP]);
        for (factor, rule) in [(0x6c, expected[1]), (0x14, expr), (0, expr), (0x6b, expr)] {
            factored[15] = factor;
            let mem = SliceMemory::new(0x7000, &factored);
            assert_eq!(evaluate_cfi(&mem, &fde, 0x7024, &bases).unwrap().cfa, rule);
        }

        // A different VG factor, offset, register or instruction cannot
        // justify replacing an expression. A metadata-only reader also
        // keeps the expression when it cannot supply the instructions.
        for at in [5, 7, 10, 15, 32, 36] {
            let mut changed = buf;
            changed[at] ^= 1;
            let mem = SliceMemory::new(0x7000, &changed);
            assert_eq!(evaluate_cfi(&mem, &fde, 0x7028, &bases).unwrap().cfa, expr);
        }
        let short = SliceMemory::new(0x7000, &buf[..39]);
        assert_eq!(
            evaluate_cfi(&short, &fde, 0x7024, &bases).unwrap().cfa,
            expr
        );

        // An accessor can explicitly end the walk on the optional
        // instruction read, even when all CFI bytes were available.
        struct StopAtCode<'a>(SliceMemory<'a>);
        impl MemoryAccess for StopAtCode<'_> {
            fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
                if addr >= 0x7020 {
                    return Err(UnwindError::StopUnwind);
                }
                self.0.read_u8(addr)
            }
            fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
                self.0.read_u16(addr)
            }
            fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
                self.0.read_u32(addr)
            }
            fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
                self.0.read_u64(addr)
            }
        }
        factored[15] = 0x6c;
        for bytes in [&buf, &factored] {
            let stop = StopAtCode(SliceMemory::new(0x7000, bytes));
            assert_eq!(
                evaluate_cfi(&stop, &fde, 0x7024, &bases),
                Err(UnwindError::StopUnwind)
            );
        }
    }

    #[test]
    fn row_boundaries_are_checked_before_delivery() {
        let bases = PointerBases::new_64(None);
        for insns in [
            &[DW_CFA_ADVANCE_LOC | 16][..],
            &[DW_CFA_ADVANCE_LOC1, 16],
            &[DW_CFA_ADVANCE_LOC2, 16, 0],
            &[DW_CFA_ADVANCE_LOC4, 16, 0, 0, 0],
            &[DW_CFA_SET_LOC, 0xff, 0x0f, 0, 0, 0, 0, 0, 0],
            &[DW_CFA_SET_LOC, 0, 0x10, 0, 0, 0, 0, 0, 0],
            &[DW_CFA_SET_LOC, 9, 0x10, 0, 0, 0, 0, 0, 0],
        ] {
            let mut buf = [0; 64];
            let mut fde = fde_in(&mut buf, &[], insns, -8, 16);
            fde.cie.fde_encoding = crate::pe::DW_EH_PE_ABSPTR;
            fde.end_ip = 0x1008;
            let mem = SliceMemory::new(0x7000, &buf);
            assert_eq!(
                evaluate_cfi(&mem, &fde, 0x1004, &bases),
                Err(UnwindError::BadFrame)
            );
            assert_eq!(
                evaluate_cfi_ranges(&mem, &fde, &bases, |_, _, _| panic!("out of range")),
                Err(UnwindError::BadFrame)
            );
        }
        let mut buf = [0; 64];
        let mut fde = fde_in(&mut buf, &[], &[DW_CFA_ADVANCE_LOC | 8], -8, 16);
        fde.end_ip = 0x1008;
        let mem = SliceMemory::new(0x7000, &buf);
        let mut calls = 0;
        assert_eq!(
            evaluate_cfi_ranges(&mem, &fde, &bases, |start, end, row| {
                assert_eq!((start, end), (0x1000, 0x1008));
                assert_eq!(evaluate_cfi(&mem, &fde, end - 1, &bases), Ok(*row));
                calls += 1;
                0
            }),
            Ok(0)
        );
        assert_eq!(calls, 1);
    }

    #[test]
    fn alternate_return_column_survives_both_kinds_of_restore() {
        // RISC-V psABI, DWARF Register Numbers assigns the alternate return column 64.
        // DWARF 5 §6.4.2 defines the state stack and register restore instructions.
        let mut buf = [0; 64];
        let fde = fde_in(
            &mut buf,
            &[DW_CFA_DEF_CFA, 2, 8, DW_CFA_OFFSET_EXTENDED, 64, 1],
            &[
                DW_CFA_REMEMBER_STATE,
                DW_CFA_UNDEFINED,
                64,
                DW_CFA_ADVANCE_LOC | 1,
                DW_CFA_RESTORE_STATE,
                DW_CFA_ADVANCE_LOC | 1,
                DW_CFA_SAME_VALUE,
                64,
                DW_CFA_RESTORE_EXTENDED,
                64,
            ],
            -8,
            64,
        );
        let mem = SliceMemory::new(0x7000, &buf);
        let bases = PointerBases::new_64(None);
        for (ip, rule) in [
            (0x1000, RegRule::Undefined),
            (0x1001, RegRule::Offset(-8)),
            (0x1002, RegRule::Offset(-8)),
        ] {
            let row = evaluate_cfi(&mem, &fde, ip, &bases).unwrap();
            assert_eq!(row.reg_rule(row.return_addr_reg), rule);
        }
    }

    #[test]
    fn nested_remembers_preserve_rules_offsets_and_range_callbacks() {
        // DWARF 5 §6.4.2. Start the second half with an expression CFA
        // and a remembered offset, then pop all the way into the first.
        let mut buf = [0; 64];
        let mut insns = [DW_CFA_NOP; 64];
        let mut n = 0;
        for reg in 0..MAX_STATE_STACK as u8 {
            if reg == STACK_HALF as u8 - 1 {
                insns[n..n + 3].copy_from_slice(&[DW_CFA_DEF_CFA_EXPRESSION, 1, 0x30]); // DW_OP_lit0, §7.7.1
                n += 3;
            }
            insns[n..n + 3].copy_from_slice(&[DW_CFA_REMEMBER_STATE, DW_CFA_UNDEFINED, reg]);
            n += 3;
        }
        insns[n..n + 2].copy_from_slice(&[DW_CFA_DEF_CFA_REGISTER, 9]);
        n += 2;
        for _ in 0..MAX_STATE_STACK {
            insns[n..n + 2].copy_from_slice(&[DW_CFA_ADVANCE_LOC | 1, DW_CFA_RESTORE_STATE]);
            n += 2;
        }
        let fde = fde_in(&mut buf, &[DW_CFA_DEF_CFA, 7, 24], &insns[..n], -8, 16);
        let mem = SliceMemory::new(0x7000, &buf);
        let bases = PointerBases::new_64(None);
        let mut calls = 0;
        let rc = evaluate_cfi_ranges(&mem, &fde, &bases, |start, _, row| {
            assert_eq!(start, fde.start_ip + calls as u64);
            assert_eq!(row.reg_rules().count(), MAX_STATE_STACK - calls);
            if calls == 0 {
                assert_eq!(row.cfa, CfaRule::RegisterOffset { reg: 9, offset: 24 });
            }
            assert_eq!(*row, evaluate_cfi(&mem, &fde, start, &bases).unwrap());
            calls += 1;
            0
        });
        assert_eq!(rc, Ok(0));
        assert_eq!(calls, MAX_STATE_STACK + 1);
        let mut overflow = [0; 64];
        let fde = fde_in(
            &mut overflow,
            &[],
            &[DW_CFA_REMEMBER_STATE; MAX_STATE_STACK + 1],
            -8,
            16,
        );
        let mem = SliceMemory::new(0x7000, &overflow);
        assert_eq!(
            evaluate_cfi(&mem, &fde, fde.start_ip, &bases),
            Err(UnwindError::NoMem)
        );
    }

    /// AMD64 psABI §3.6.2: RIP, every GPR but RSP, 32 vector registers, eight opmasks and
    /// the 16 APX registers.
    #[test]
    fn a_row_holds_every_register_that_an_apx_frame_can_save() {
        let columns = || {
            (0..=32)
                .filter(|&column| column != 7)
                .chain(67..=82)
                .chain(118..=125)
                .chain(130..=145)
        };
        let mut row = CfiRegState::new(16, 8, false);
        for column in columns() {
            row.set_reg_rule(column, RegRule::Offset(-8 * column as i64))
                .unwrap();
        }
        assert!(row.reg_rules().map(|(column, _)| column).eq(columns()));
        assert_eq!(row.reg_rule(145), RegRule::Offset(-1160));
    }

    #[test]
    fn rules_keep_their_operands() {
        let mut row = CfiRegState::new(16, 8, false);
        for rule in [
            RegRule::Offset(i64::MIN),
            RegRule::ValOffset(-1),
            RegRule::Register(u64::MAX),
            RegRule::Expression {
                addr: u64::MAX,
                len: 0xff_ffff,
            },
            RegRule::ValExpression { addr: 1, len: 2 },
        ] {
            row.set_reg_rule(3, rule).unwrap();
            assert_eq!(row.reg_rule(3), rule);
        }
        for len in [0x100_0000, u64::MAX] {
            let rule = RegRule::Expression { addr: 1, len };
            assert_eq!(row.set_reg_rule(3, rule), Err(UnwindError::BadFrame));
        }
    }

    #[test]
    fn sparse_rule_capacity_is_reusable() {
        let mut row = CfiRegState::new(64, 8, false);
        for column in (100..100 + MAX_CFI_RULES as u64).rev() {
            row.set_reg_rule(column, RegRule::SameValue).unwrap();
        }
        assert_eq!(
            row.set_reg_rule(64, RegRule::Undefined),
            Err(UnwindError::BadFrame)
        );
        row.set_reg_rule(100, RegRule::Default).unwrap();
        row.set_reg_rule(64, RegRule::Undefined).unwrap();
        assert_eq!(row.reg_rules().next(), Some((64, RegRule::Undefined)));
        assert_eq!(row.reg_rule(100), RegRule::Default);
    }

    /// Asserts deviation `dw-cfa-val-offset` for both factored offset encodings.
    #[test]
    fn value_offset_rules_keep_the_value_relative_to_the_cfa() {
        let mut buf = [0u8; 64];
        let fde = fde_in(
            &mut buf,
            &[DW_CFA_DEF_CFA, 7, 8],
            &[DW_CFA_VAL_OFFSET, 3, 2, DW_CFA_VAL_OFFSET_SF, 6, 0x7d],
            -8,
            16,
        );
        let mem = SliceMemory::new(0x7000, &buf);
        let row = evaluate_cfi(&mem, &fde, 0x1000, &PointerBases::new_64(None)).unwrap();
        let registers = [0, 0, 0, 0, 0, 0, 0, 0x8000];
        let rules = crate::FrameRules::new(&row, &mem, &mem, &registers, &[]).unwrap();
        assert_eq!(
            rules.register(3, crate::RegisterLocation::Null),
            Ok(crate::RegisterLocation::Val(0x7ff8))
        );
        assert_eq!(
            rules.register(6, crate::RegisterLocation::Null),
            Ok(crate::RegisterLocation::Val(0x8020))
        );
    }

    #[test]
    fn def_cfa_register_without_a_cfa_rule_starts_from_offset_zero() {
        // GCC 9 for RISC-V (Ubuntu 20.04 riscv64) opens every CIE with only
        // def_cfa_register sp, and its FDEs then adjust the offset: advance 2;
        // def_cfa_offset 16; advance 2; offset ra at cfa-8.
        let mut buf = [0u8; 64];
        let fde = fde_in(
            &mut buf,
            &[DW_CFA_DEF_CFA_REGISTER, 2],
            &[0x42, 0x0e, 0x10, 0x42, 0x81, 0x02],
            -4,
            1,
        );
        let mem = SliceMemory::new(0x7000, &buf);
        let bases = PointerBases::new_64(None);
        let s = evaluate_cfi(&mem, &fde, 0x1000, &bases).unwrap();
        assert_eq!(s.cfa, CfaRule::RegisterOffset { reg: 2, offset: 0 });
        let s = evaluate_cfi(&mem, &fde, 0x1004, &bases).unwrap();
        assert_eq!(s.cfa, CfaRule::RegisterOffset { reg: 2, offset: 16 });
        assert_eq!(s.reg_rule(1), RegRule::Offset(-8));
    }

    #[test]
    fn def_cfa_register_after_an_expression_reuses_the_last_offset() {
        // libgcrypt's x86-64 assembly (Ubuntu 22.04 libgcrypt.so.20.3.4): advance 1;
        // def_cfa_offset 56; advance 1; def_cfa_register rax; advance 1;
        // def_cfa_expression(breg7 536, deref, plus_uconst 56); advance 1;
        // def_cfa_register rsp; advance 1; def_cfa_offset 48; advance 1;
        // def_cfa_expression(breg7 0); advance 1; def_cfa_offset 24; advance 1;
        // def_cfa_register rbp.
        let mut buf = [0u8; 64];
        let fde = fde_in(
            &mut buf,
            &[DW_CFA_DEF_CFA, 7, 8, DW_CFA_OFFSET | 16, 1],
            &[
                0x41, 0x0e, 0x38, 0x41, 0x0d, 0x00, 0x41, 0x0f, 0x06, 0x77, 0x98, 0x04, 0x06, 0x23,
                0x38, 0x41, 0x0d, 0x07, 0x41, 0x0e, 0x30, 0x41, 0x0f, 0x02, 0x77, 0x00, 0x41, 0x0e,
                0x18, 0x41, 0x0d, 0x06,
            ],
            -8,
            16,
        );
        let mem = SliceMemory::new(0x7000, &buf);
        let bases = PointerBases::new_64(None);
        let cfa = |ip| evaluate_cfi(&mem, &fde, ip, &bases).map(|s| s.cfa);
        assert_eq!(
            cfa(0x1002),
            Ok(CfaRule::RegisterOffset { reg: 0, offset: 56 })
        );
        assert!(matches!(
            cfa(0x1003),
            Ok(CfaRule::Expression { len: 6, .. })
        ));
        assert_eq!(
            cfa(0x1004),
            Ok(CfaRule::RegisterOffset { reg: 7, offset: 56 })
        );
        assert_eq!(
            cfa(0x1005),
            Ok(CfaRule::RegisterOffset { reg: 7, offset: 48 })
        );
        assert!(matches!(
            cfa(0x1007),
            Ok(CfaRule::Expression { len: 2, .. })
        ));
        assert_eq!(
            cfa(0x1008),
            Ok(CfaRule::RegisterOffset { reg: 6, offset: 24 })
        );
        let mut rows = 0;
        let rc = evaluate_cfi_ranges(&mem, &fde, &bases, |_, _, _| {
            rows += 1;
            0
        });
        assert_eq!(rc, Ok(0));
        assert_eq!(rows, 9);
    }

    #[test]
    fn set_loc_skips_segment_selector_when_segment_size_is_nonzero() {
        // DWARF 4/5 §6.4.2.1: DW_CFA_set_loc operand is preceded by `segment_size` bytes.
        let mut fde_insns = [0u8; 1 + 2 + 8 + 2];
        fde_insns[0] = DW_CFA_SET_LOC;
        fde_insns[1..3].copy_from_slice(&0x0010u16.to_le_bytes()); // 2-byte segment selector
        fde_insns[3..11].copy_from_slice(&0x1008u64.to_le_bytes()); // target address
        fde_insns[11..13].copy_from_slice(&[DW_CFA_DEF_CFA_OFFSET, 24]);

        let mut buf = [0u8; 64];
        let mut fde = fde_in(&mut buf, &[DW_CFA_DEF_CFA, 7, 8], &fde_insns, -8, 16);
        fde.cie.fde_encoding = crate::pe::DW_EH_PE_ABSPTR;
        fde.cie.segment_size = 2;
        let mem = SliceMemory::new(0x7000, &buf);
        let bases = PointerBases::new_64(None);

        let before = evaluate_cfi(&mem, &fde, 0x1007, &bases).unwrap();
        assert_eq!(before.cfa, CfaRule::RegisterOffset { reg: 7, offset: 8 });
        let after = evaluate_cfi(&mem, &fde, 0x1008, &bases).unwrap();
        assert_eq!(after.cfa, CfaRule::RegisterOffset { reg: 7, offset: 24 });

        // Truncated segment selector fails with BadFrame.
        let mut trunc = fde;
        trunc.insns_end = trunc.insns_start + 2;
        assert_eq!(
            evaluate_cfi(&mem, &trunc, 0x1008, &bases),
            Err(UnwindError::BadFrame)
        );
    }

    #[test]
    fn cie_to_fde_preserves_saved_state_stack_and_cfa_offset() {
        // CIE: def_cfa_expression(breg7 0); def_cfa_offset 56; offset r16, 1;
        //      remember_state; advance_loc 63 (past FDE end, ignored because CIE resets loc).
        // FDE: def_cfa_register rsp; advance_loc 1; restore_state.
        let cie_insns = [
            DW_CFA_DEF_CFA_EXPRESSION,
            2,
            0x77,
            0x00,
            DW_CFA_DEF_CFA_OFFSET,
            56,
            DW_CFA_OFFSET | 16,
            1,
            DW_CFA_REMEMBER_STATE,
            DW_CFA_ADVANCE_LOC | 63,
        ];
        let fde_insns = [
            DW_CFA_DEF_CFA_REGISTER,
            7,
            DW_CFA_ADVANCE_LOC | 1,
            DW_CFA_RESTORE_STATE,
        ];
        let mut buf = [0u8; 64];
        let mut fde = fde_in(&mut buf, &cie_insns, &fde_insns, -8, 16);
        fde.end_ip = 0x1010;
        let mem = SliceMemory::new(0x7000, &buf);
        let bases = PointerBases::new_64(None);

        let at_start = evaluate_cfi(&mem, &fde, 0x1000, &bases).unwrap();
        assert_eq!(at_start.cfa, CfaRule::RegisterOffset { reg: 7, offset: 56 });
        assert_eq!(at_start.reg_rule(16), RegRule::Offset(-8));

        let restored = evaluate_cfi(&mem, &fde, 0x1001, &bases).unwrap();
        assert!(matches!(restored.cfa, CfaRule::Expression { len: 2, .. }));
        assert_eq!(restored.reg_rule(16), RegRule::Offset(-8));

        let mut ranges = [(0u64, 0u64); 4];
        let mut count = 0;
        let rc = evaluate_cfi_ranges(&mem, &fde, &bases, |s, e, _| {
            ranges[count] = (s, e);
            count += 1;
            0
        });
        assert_eq!(rc, Ok(0));
        assert_eq!(&ranges[..count], &[(0x1000, 0x1001), (0x1001, 0x1010)]);
    }

    #[test]
    fn raw_field_validation_rejects_invalid_cfa_and_rule_kind_discriminants() {
        use core::mem::{MaybeUninit, offset_of, size_of};

        let entries_base = offset_of!(CfiRegState, regs) + offset_of!(RegisterRules, entries);
        let first_kind = entries_base + offset_of!(RuleEntry, kind);
        let last_kind = entries_base
            + (MAX_CFI_RULES - 1) * size_of::<RuleEntry>()
            + offset_of!(RuleEntry, kind);

        let valid = MaybeUninit::new(CfiRegState::new(16, 8, false));
        // SAFETY: `valid` holds a complete initialized `CfiRegState`.
        let valid_ok = unsafe { CfiRegState::has_valid_raw_fields(valid.as_ptr().cast()) };
        assert!(valid_ok);

        for (offset, bad) in [
            (offset_of!(CfiRegState, cfa), CfaRule::MAX_TAG + 1),
            (first_kind, RuleKind::MAX_TAG + 1),
            (last_kind, RuleKind::MAX_TAG + 1),
            (offset_of!(CfiRegState, is_signal_frame), 2),
            (offset_of!(CfiRegState, ra_sign_state), RaSignState::MAX + 1),
            (offset_of!(CfiRegState, addr_size), 0),
        ] {
            let mut slot = MaybeUninit::new(CfiRegState::new(16, 8, false));
            let ptr = slot.as_mut_ptr().cast::<u8>();
            // SAFETY: `slot` holds a complete `CfiRegState`; mutating one discriminant byte
            // inside `MaybeUninit` does not read it as a typed enum.
            let ok = unsafe {
                ptr.add(offset).write(bad);
                CfiRegState::has_valid_raw_fields(ptr)
            };
            assert!(!ok, "offset={offset} bad={bad}");
        }
    }

    #[test]
    fn write_raw_initialized_round_trips_all_cfa_variants_without_uninit_bytes() {
        for cfa in [
            CfaRule::Undefined,
            CfaRule::RegisterOffset {
                reg: 7,
                offset: -16,
            },
            CfaRule::Expression {
                addr: 0x1234_5678,
                len: 9,
            },
        ] {
            let mut row = CfiRegState::new(16, 8, true);
            row.cfa = cfa;
            row.ra_sign_state = RaSignState::SignedSpPc;
            row.gnu_args_size = 32;
            row.expression_bias = 0x4000;
            row.set_reg_rule(6, RegRule::Offset(-8)).unwrap();
            row.set_reg_rule(16, RegRule::ValExpression { addr: 0x20, len: 3 })
                .unwrap();

            let mut raw = [0xaau8; size_of::<CfiRegState>()];
            row.write_raw_initialized(&mut raw);
            let mut raw2 = [0x55u8; size_of::<CfiRegState>()];
            row.write_raw_initialized(&mut raw2);
            // Reading every byte detects uninitialized padding under Miri/Memcheck.
            assert_eq!(raw, raw2);
            // SAFETY: `raw` holds `size_of::<CfiRegState>()` fully initialized bytes.
            unsafe {
                assert!(CfiRegState::has_valid_raw_fields(raw.as_ptr()));
                let decoded = raw.as_ptr().cast::<CfiRegState>().read_unaligned();
                assert_eq!(decoded, row);
            }
        }
    }

    #[test]
    fn raw_field_validation_enforces_sorted_non_vacant_prefix() {
        use core::mem::{offset_of, size_of};

        let entries_base = offset_of!(CfiRegState, regs) + offset_of!(RegisterRules, entries);
        let stride = size_of::<RuleEntry>();
        let col_off = offset_of!(RuleEntry, column);

        let check_unaligned = |bytes: &[u8; size_of::<CfiRegState>()]| {
            let mut unaligned = [0u8; size_of::<CfiRegState>() + 1];
            unaligned[1..].copy_from_slice(bytes);
            // SAFETY: `unaligned[1..]` holds `size_of::<CfiRegState>()` initialized bytes.
            unsafe { CfiRegState::has_valid_raw_fields(unaligned[1..].as_ptr()) }
        };

        // Valid: 0 rules.
        let mut raw = [0u8; size_of::<CfiRegState>()];
        CfiRegState::new(16, 8, false).write_raw_initialized(&mut raw);
        assert!(check_unaligned(&raw));

        // Valid: multiple sorted rules.
        let mut sorted = CfiRegState::new(16, 8, false);
        sorted.set_reg_rule(5, RegRule::Offset(-8)).unwrap();
        sorted.set_reg_rule(10, RegRule::Offset(-16)).unwrap();
        sorted.write_raw_initialized(&mut raw);
        assert!(check_unaligned(&raw));

        // Valid: full MAX_CFI_RULES sorted entries.
        let mut full = CfiRegState::new(16, 8, false);
        for col in 0..MAX_CFI_RULES as u64 {
            full.set_reg_rule(col, RegRule::Offset(-8)).unwrap();
        }
        full.write_raw_initialized(&mut raw);
        assert!(check_unaligned(&raw));

        // Invalid: Vacant entry before an active entry.
        let mut vacant_prefix = [0u8; size_of::<CfiRegState>()];
        let mut one = CfiRegState::new(16, 8, false);
        one.set_reg_rule(5, RegRule::Offset(-8)).unwrap();
        one.write_raw_initialized(&mut vacant_prefix);
        let entry0 = entries_base..entries_base + stride;
        let entry1 = entries_base + stride..entries_base + 2 * stride;
        vacant_prefix.copy_within(entry0.clone(), entry1.start);
        vacant_prefix[entry0.clone()].fill(0);
        assert!(!check_unaligned(&vacant_prefix));

        // Invalid: unsorted columns (10 before 5).
        let mut unsorted = [0u8; size_of::<CfiRegState>()];
        sorted.write_raw_initialized(&mut unsorted);
        for i in 0..stride {
            unsorted.swap(entry0.start + i, entry1.start + i);
        }
        assert!(!check_unaligned(&unsorted));

        // Invalid: duplicate columns (5 then 5).
        let mut duplicate = [0u8; size_of::<CfiRegState>()];
        sorted.write_raw_initialized(&mut duplicate);
        let col0 = duplicate[entry0.start + col_off..entry0.start + col_off + 4]
            .try_into()
            .unwrap();
        let col0 = u32::from_ne_bytes(col0);
        duplicate[entry1.start + col_off..entry1.start + col_off + 4]
            .copy_from_slice(&col0.to_ne_bytes());
        assert!(!check_unaligned(&duplicate));

        // Invalid: `len` disagrees with the active prefix count.
        let mut bad_len = [0u8; size_of::<CfiRegState>()];
        sorted.write_raw_initialized(&mut bad_len);
        let len_off = offset_of!(CfiRegState, regs) + offset_of!(RegisterRules, len);
        bad_len[len_off] = 1;
        assert!(!check_unaligned(&bad_len));
        bad_len[len_off] = (MAX_CFI_RULES + 1) as u8;
        assert!(!check_unaligned(&bad_len));
    }

    #[test]
    fn register_rules_linear_and_binary_search_boundaries() {
        let mut rules = RegisterRules::EMPTY;
        // Insert out-of-order up to 12 (linear scan), then cross to 13 (binary search).
        let cols_12 = [20u64, 4, 15, 0, 12, 8, 22, 2, 18, 6, 10, 14];
        for (idx, &col) in cols_12.iter().enumerate() {
            rules
                .set(col, RegRule::Offset(-(idx as i64 * 8)))
                .expect("within capacity");
        }
        assert_eq!(rules.len, 12);
        assert_eq!(rules.get(0), RegRule::Offset(-24));
        assert_eq!(rules.get(22), RegRule::Offset(-48));
        assert_eq!(rules.get(1), RegRule::Default);

        // Update existing entry below the threshold.
        rules.set(10, RegRule::SameValue).unwrap();
        assert_eq!(rules.len, 12);
        assert_eq!(rules.get(10), RegRule::SameValue);

        // Cross from 12 to 13 (binary search path).
        rules.set(1, RegRule::Undefined).unwrap();
        assert_eq!(rules.len, 13);
        assert_eq!(rules.get(1), RegRule::Undefined);
        assert_eq!(rules.get(0), RegRule::Offset(-24));
        assert_eq!(rules.get(22), RegRule::Offset(-48));
        assert_eq!(rules.get(13), RegRule::Default);

        // Update existing entry above the threshold.
        rules.set(18, RegRule::Register(3)).unwrap();
        assert_eq!(rules.len, 13);
        assert_eq!(rules.get(18), RegRule::Register(3));

        // Remove an entry crossing back from 13 to 12.
        rules.set(1, RegRule::Default).unwrap();
        assert_eq!(rules.len, 12);
        assert_eq!(rules.get(1), RegRule::Default);
        assert_eq!(rules.get(18), RegRule::Register(3));

        // Fill to MAX_CFI_RULES and verify the next distinct column fails.
        let mut next = 100u64;
        while usize::from(rules.len) < MAX_CFI_RULES {
            rules.set(next, RegRule::Offset(-8)).unwrap();
            next += 1;
        }
        assert_eq!(
            rules.set(999, RegRule::Undefined),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(rules.get(999), RegRule::Default);
        // Updating an existing entry still succeeds when full.
        rules.set(100, RegRule::SameValue).unwrap();
        assert_eq!(rules.get(100), RegRule::SameValue);
    }
}
