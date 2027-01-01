// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF expression stack-machine evaluator (DWARF 5 §2.5, §7.7.1).

use reunwind_core::{MemoryAccess, UnwindError};

use crate::leb128::{read_sleb128, read_uleb128};
use crate::pe::{
    DW_EH_PE_ABSPTR, DW_EH_PE_ALIGNED, DW_EH_PE_APPL_MASK, DW_EH_PE_INDIRECT, DW_EH_PE_OMIT,
    DW_EH_PE_PCREL, PointerBases, read_encoded_pointer,
};

// DWARF expression opcodes (DWARF 5 §7.7.1, Table 7.9).
const DW_OP_ADDR: u8 = 0x03;
const DW_OP_DEREF: u8 = 0x06;
const DW_OP_CONST1U: u8 = 0x08;
const DW_OP_CONST1S: u8 = 0x09;
const DW_OP_CONST2U: u8 = 0x0a;
const DW_OP_CONST2S: u8 = 0x0b;
const DW_OP_CONST4U: u8 = 0x0c;
const DW_OP_CONST4S: u8 = 0x0d;
const DW_OP_CONST8U: u8 = 0x0e;
const DW_OP_CONST8S: u8 = 0x0f;
const DW_OP_CONSTU: u8 = 0x10;
const DW_OP_CONSTS: u8 = 0x11;
const DW_OP_DUP: u8 = 0x12;
const DW_OP_DROP: u8 = 0x13;
const DW_OP_OVER: u8 = 0x14;
const DW_OP_PICK: u8 = 0x15;
const DW_OP_SWAP: u8 = 0x16;
const DW_OP_ROT: u8 = 0x17;
const DW_OP_ABS: u8 = 0x19;
const DW_OP_AND: u8 = 0x1a;
const DW_OP_DIV: u8 = 0x1b;
const DW_OP_MINUS: u8 = 0x1c;
const DW_OP_MOD: u8 = 0x1d;
const DW_OP_MUL: u8 = 0x1e;
const DW_OP_NEG: u8 = 0x1f;
const DW_OP_NOT: u8 = 0x20;
const DW_OP_OR: u8 = 0x21;
const DW_OP_PLUS: u8 = 0x22;
const DW_OP_PLUS_UCONST: u8 = 0x23;
const DW_OP_SHL: u8 = 0x24;
const DW_OP_SHR: u8 = 0x25;
const DW_OP_SHRA: u8 = 0x26;
const DW_OP_XOR: u8 = 0x27;
const DW_OP_BRA: u8 = 0x28;
const DW_OP_EQ: u8 = 0x29;
const DW_OP_GE: u8 = 0x2a;
const DW_OP_GT: u8 = 0x2b;
const DW_OP_LE: u8 = 0x2c;
const DW_OP_LT: u8 = 0x2d;
const DW_OP_NE: u8 = 0x2e;
const DW_OP_SKIP: u8 = 0x2f;
const DW_OP_LIT0: u8 = 0x30;
const DW_OP_LIT31: u8 = 0x4f;
const DW_OP_REG0: u8 = 0x50;
const DW_OP_REG31: u8 = 0x6f;
const DW_OP_BREG0: u8 = 0x70;
const DW_OP_BREG31: u8 = 0x8f;
const DW_OP_REGX: u8 = 0x90;
const DW_OP_BREGX: u8 = 0x92;
const DW_OP_DEREF_SIZE: u8 = 0x94;
const DW_OP_NOP: u8 = 0x96;
const DW_OP_STACK_VALUE: u8 = 0x9f;
// A GNU extension in the vendor range. GNU as emits it for `.cfi_val_encoded_addr`
// (GNU as manual, "CFI directives"): one LSB Core 5.0 §10.5.1 encoding byte and a pointer.
const DW_OP_GNU_ENCODED_ADDR: u8 = 0xf1;
// AArch64 vendor expression opcode and pointer-signing sub-operation (AADWARF64 §4.5, 2025Q4/2026Q3).
const DW_OP_AARCH64_OPERATION: u8 = 0xea;
const DW_SUB_OP_AARCH64_SIGN: u64 = 0x00;

/// Recognize SP + VG * scale + fixed, returning the number of whole
/// vector lengths. DWARF 5 §2.5.1 and AADWARF64 §4.1 (SP = 31, VG = 46,
/// one granule = 8 bytes). Accept only the exact, side-effect-free form.
pub(crate) fn sve_cfa_vector_lengths(expr: &[u8], fixed: u32) -> Option<u32> {
    let [DW_OP_BREG31, 0, DW_OP_BREGX, 46, 0, rest @ ..] = expr else {
        return None;
    };
    let (scale, tail) = match rest {
        [op @ DW_OP_LIT0..=DW_OP_LIT31, tail @ ..] => (*op - DW_OP_LIT0, tail),
        [DW_OP_CONST1U, n, tail @ ..] => (*n, tail),
        _ => return None,
    };
    let [DW_OP_MUL, DW_OP_PLUS_UCONST, offset @ .., DW_OP_PLUS] = tail else {
        return None;
    };
    // DWARF 5 §7.6. An unshifted ADD immediate fits in two ULEB128 bytes.
    let encoded = match offset {
        [lo] if *lo < 128 => u32::from(*lo),
        [lo, hi] if *lo >= 128 && (1..128).contains(hi) => {
            u32::from(*lo & 127) | (u32::from(*hi) << 7)
        }
        _ => return None,
    };
    (encoded == fixed && scale != 0 && scale % 8 == 0).then_some(u32::from(scale / 8))
}

/// Pointer key signing operation for `DW_OP_AARCH64_operation` (`0xea`) sub-operation
/// `DW_SUB_OP_AARCH64_sign` (`0x00`, AADWARF64 §4.5).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AArch64SignKey {
    /// Sign instruction address with Key A (`0x00`, `pacia`).
    InstructionA = 0x00,
    /// Sign instruction address with Key B (`0x01`, `pacib`).
    InstructionB = 0x01,
    /// Sign data address with Key A (`0x02`, `pacda`).
    DataA = 0x02,
    /// Sign data address with Key B (`0x03`, `pacdb`).
    DataB = 0x03,
    /// Sign address with the generic key (`0x04`, `pacga`).
    Generic = 0x04,
}

impl AArch64SignKey {
    /// Map the unsigned LEB128 operand of `DW_SUB_OP_AARCH64_sign` to a signing key.
    pub const fn from_operand(code: u64) -> Option<Self> {
        match code {
            0x00 => Some(Self::InstructionA),
            0x01 => Some(Self::InstructionB),
            0x02 => Some(Self::DataA),
            0x03 => Some(Self::DataB),
            0x04 => Some(Self::Generic),
            _ => None,
        }
    }
}

// DEVIATION(dwarf-expression-stack, DWARF 5 §2.5.1): Allow 128 slots
// on the expression stack. The pinned 64-slot stack rejects the 70-slot
// CFA in `stack_mid` and perf loses the chain.
// Why: DWARF specifies a stack machine without a depth limit. The fixed
// stack (upstream commit 5710c98f) bounds memory use. Doubling it here
// keeps evaluation allocation-free with a 1 KiB value array.
const MAX_STACK_DEPTH: usize = 128;

// DEVIATION(dwarf-expression-steps, DWARF 5 §2.5.1.5): Allow 8192
// executed instructions per expression. The previous 1024-instruction
// budget rejects the `steps_over` fixture.
// Why: DWARF 5 §2.5.1.5 permits backward branches, and libunwind
// evaluates without an instruction budget. reunwind keeps a
// fixed bound to terminate cyclic expressions.
const MAX_EXPR_STEPS: usize = 8192;

/// Read-only register lookup callback for DWARF expression evaluation.
pub trait RegisterReader {
    /// Read the current value of DWARF register number `dwarf_reg`.
    fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError>;

    /// Execute `DW_OP_AARCH64_operation` (`0xea`) sub-operation
    /// `DW_SUB_OP_AARCH64_sign` (`0x00`, AADWARF64 §4.5).
    ///
    /// Returns `Err(UnwindError::BadVersion)` by default so non-AArch64 targets
    /// and remote hosts without access to the target's privileged PAC keys reject
    /// pointer signing without guessing.
    fn aarch64_sign(
        &self,
        _key: AArch64SignKey,
        _addr: u64,
        _salt: u64,
    ) -> Result<u64, UnwindError> {
        Err(UnwindError::BadVersion)
    }
}

/// A dense register capture indexed by register number. Each slot contains a
/// captured value. Use a custom reader for sparse or partially available captures.
impl<const N: usize> RegisterReader for [u64; N] {
    fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError> {
        let index = usize::try_from(dwarf_reg).map_err(|_| UnwindError::BadReg)?;
        self.get(index).copied().ok_or(UnwindError::BadReg)
    }
}

/// Result of evaluating a DWARF expression (DWARF 5 §2.6).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExprResult {
    /// Expression produced a memory address (or CFA value) on top of the stack.
    Address(u64),
    /// Expression selected a register location (`DW_OP_reg*` / `DW_OP_regx`).
    Register(u64),
    /// Expression produced an implicit value (`DW_OP_stack_value`).
    Value(u64),
}

/// The values a target address of `addr_size` (4 or 8) bytes can take; address arithmetic
/// wraps modulo that width.
pub const fn address_mask(addr_size: u8) -> u64 {
    if addr_size == 4 {
        u32::MAX as u64
    } else {
        u64::MAX
    }
}

/// Evaluate a DWARF expression stored in `expr_mem` over `[expr_addr, expr_addr + expr_len)`.
///
/// `target_mem` is used for `DW_OP_deref` / `DW_OP_deref_size` reads into the target process.
/// When `initial_value` is `Some(v)` (e.g. CFA for `DW_CFA_expression` / `DW_CFA_val_expression`),
/// `v` is pushed onto the stack before execution starts (DWARF 5 §6.4.2.3).
pub fn eval_expression<EM, TM, R>(
    expr_mem: &EM,
    target_mem: &TM,
    regs: &R,
    addr_size: u8,
    expr_addr: u64,
    expr_len: u64,
    initial_value: Option<u64>,
) -> Result<ExprResult, UnwindError>
where
    EM: MemoryAccess + ?Sized,
    TM: MemoryAccess + ?Sized,
    R: RegisterReader + ?Sized,
{
    eval_relocated(
        expr_mem,
        target_mem,
        regs,
        addr_size,
        expr_addr,
        expr_len,
        initial_value,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_relocated<EM, TM, R>(
    expr_mem: &EM,
    target_mem: &TM,
    regs: &R,
    addr_size: u8,
    expr_addr: u64,
    expr_len: u64,
    initial_value: Option<u64>,
    bias: u64,
) -> Result<ExprResult, UnwindError>
where
    EM: MemoryAccess + ?Sized,
    TM: MemoryAccess + ?Sized,
    R: RegisterReader + ?Sized,
{
    if !matches!(addr_size, 4 | 8) {
        return Err(UnwindError::Invalid);
    }

    let end = expr_addr
        .checked_add(expr_len)
        .ok_or(UnwindError::BadFrame)?;
    let mut cur = expr_addr;

    // DWARF 5 §2.5.1: stack entries have the generic type, an integer the size of a target
    // address. Every pushed value wraps to that width, and the signed operations
    // (`DW_OP_abs`, `DW_OP_div`, `DW_OP_neg`, `DW_OP_shra`, and the comparisons) read it as
    // a two's-complement number of that width.
    let mask = address_mask(addr_size);
    let signed = |v: u64| -> i64 {
        if addr_size == 8 {
            v as i64
        } else {
            i64::from(v as u32 as i32)
        }
    };

    let mut stack = [0u64; MAX_STACK_DEPTH];
    let mut sp: usize = 0;

    if let Some(v) = initial_value {
        stack[sp] = v & mask;
        sp += 1;
    }

    let push =
        |stack: &mut [u64; MAX_STACK_DEPTH], sp: &mut usize, v: u64| -> Result<(), UnwindError> {
            if *sp >= MAX_STACK_DEPTH {
                return Err(UnwindError::BadFrame);
            }
            stack[*sp] = v & mask;
            *sp += 1;
            Ok(())
        };

    let pop = |stack: &[u64; MAX_STACK_DEPTH], sp: &mut usize| -> Result<u64, UnwindError> {
        if *sp == 0 {
            return Err(UnwindError::BadFrame);
        }
        *sp -= 1;
        Ok(stack[*sp])
    };

    let read_target_word = |addr: u64| -> Result<u64, UnwindError> {
        if addr_size == 8 {
            target_mem.read_u64(addr)
        } else {
            Ok(u64::from(target_mem.read_u32(addr)?))
        }
    };

    let mut steps = 0usize;

    while cur < end {
        if steps >= MAX_EXPR_STEPS {
            return Err(UnwindError::BadFrame);
        }
        steps += 1;

        let op = expr_mem.read_u8(cur)?;
        cur += 1;

        let check_avail = |cur: u64, n: u64| -> Result<(), UnwindError> {
            let next = cur.checked_add(n).ok_or(UnwindError::BadFrame)?;
            if next > end {
                return Err(UnwindError::BadFrame);
            }
            Ok(())
        };

        match op {
            DW_OP_ADDR => {
                let sz = u64::from(addr_size);
                check_avail(cur, sz)?;
                let v = if addr_size == 8 {
                    expr_mem.read_u64(cur)?
                } else {
                    u64::from(expr_mem.read_u32(cur)?)
                };
                cur += sz;
                // DWARF 5 §§2.5.1.1 and 7.3.1: relocate addresses before
                // arithmetic and dereferences. The stack masks to target width.
                push(&mut stack, &mut sp, v.wrapping_add(bias))?;
            }
            DW_OP_DEREF => {
                let addr = pop(&stack, &mut sp)?;
                let v = read_target_word(addr)?;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_DEREF_SIZE => {
                // DEVIATION(dw-op-deref-size-width, DWARF 5 §2.5.1.3): Read the operand's
                // exact byte count and zero-extend it to the target address width. Reject
                // zero and sizes above that width. The pinned libunwind reads wider values
                // for sizes 3 and 5–7, and its little-endian mask for 5–7 keeps the high
                // bytes. This can change the recovered register or address.
                // Why: libunwind added the width switch in commit 3842dac7.
                check_avail(cur, 1)?;
                let size = expr_mem.read_u8(cur)?;
                cur += 1;
                if size == 0 || size > addr_size {
                    return Err(UnwindError::BadFrame);
                }
                let addr = pop(&stack, &mut sp)?;
                let mut bytes = [0u8; 8];
                let value = &mut bytes[..usize::from(size)];
                target_mem.read_bytes(addr, value)?;
                let word = target_mem
                    .byte_order()
                    .unsigned(value)
                    .ok_or(UnwindError::BadFrame)?;
                push(&mut stack, &mut sp, word)?;
            }
            DW_OP_CONST1U => {
                check_avail(cur, 1)?;
                let v = u64::from(expr_mem.read_u8(cur)?);
                cur += 1;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST1S => {
                check_avail(cur, 1)?;
                let v = i64::from(expr_mem.read_u8(cur)? as i8) as u64;
                cur += 1;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST2U => {
                check_avail(cur, 2)?;
                let v = u64::from(expr_mem.read_u16(cur)?);
                cur += 2;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST2S => {
                check_avail(cur, 2)?;
                let v = i64::from(expr_mem.read_i16(cur)?) as u64;
                cur += 2;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST4U => {
                check_avail(cur, 4)?;
                let v = u64::from(expr_mem.read_u32(cur)?);
                cur += 4;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST4S => {
                check_avail(cur, 4)?;
                let v = i64::from(expr_mem.read_i32(cur)?) as u64;
                cur += 4;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST8U => {
                check_avail(cur, 8)?;
                let v = expr_mem.read_u64(cur)?;
                cur += 8;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONST8S => {
                check_avail(cur, 8)?;
                let v = expr_mem.read_i64(cur)? as u64;
                cur += 8;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONSTU => {
                let v = read_uleb128(expr_mem, &mut cur, Some(end))?;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_CONSTS => {
                let v = read_sleb128(expr_mem, &mut cur, Some(end))? as u64;
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_DUP => {
                if sp == 0 {
                    return Err(UnwindError::BadFrame);
                }
                let v = stack[sp - 1];
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_DROP => {
                let _ = pop(&stack, &mut sp)?;
            }
            DW_OP_OVER => {
                if sp < 2 {
                    return Err(UnwindError::BadFrame);
                }
                let v = stack[sp - 2];
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_PICK => {
                check_avail(cur, 1)?;
                let idx = usize::from(expr_mem.read_u8(cur)?);
                cur += 1;
                if idx >= sp {
                    return Err(UnwindError::BadFrame);
                }
                let v = stack[sp - 1 - idx];
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_SWAP => {
                if sp < 2 {
                    return Err(UnwindError::BadFrame);
                }
                stack.swap(sp - 1, sp - 2);
            }
            DW_OP_ROT => {
                if sp < 3 {
                    return Err(UnwindError::BadFrame);
                }
                let top = stack[sp - 1];
                stack[sp - 1] = stack[sp - 2];
                stack[sp - 2] = stack[sp - 3];
                stack[sp - 3] = top;
            }
            DW_OP_ABS => {
                let v = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, v.wrapping_abs() as u64)?;
            }
            DW_OP_AND => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs & rhs)?;
            }
            DW_OP_DIV => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                if rhs == 0 {
                    return Err(UnwindError::BadFrame);
                }
                push(&mut stack, &mut sp, lhs.wrapping_div(rhs) as u64)?;
            }
            DW_OP_MINUS => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs.wrapping_sub(rhs))?;
            }
            DW_OP_MOD => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                if rhs == 0 {
                    return Err(UnwindError::BadFrame);
                }
                push(&mut stack, &mut sp, lhs % rhs)?;
            }
            DW_OP_MUL => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs.wrapping_mul(rhs))?;
            }
            DW_OP_NEG => {
                let v = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, v.wrapping_neg() as u64)?;
            }
            DW_OP_NOT => {
                let v = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, !v)?;
            }
            DW_OP_OR => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs | rhs)?;
            }
            DW_OP_PLUS => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs.wrapping_add(rhs))?;
            }
            DW_OP_PLUS_UCONST => {
                let rhs = read_uleb128(expr_mem, &mut cur, Some(end))?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs.wrapping_add(rhs))?;
            }
            DW_OP_SHL => {
                let shift = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                let v = if shift >= 64 { 0 } else { lhs << shift };
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_SHR => {
                let shift = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                let v = if shift >= 64 { 0 } else { lhs >> shift };
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_SHRA => {
                let shift = pop(&stack, &mut sp)?;
                let lhs = signed(pop(&stack, &mut sp)?);
                let v = if shift >= 64 {
                    if lhs < 0 { !0u64 } else { 0 }
                } else {
                    (lhs >> shift) as u64
                };
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_XOR => {
                let rhs = pop(&stack, &mut sp)?;
                let lhs = pop(&stack, &mut sp)?;
                push(&mut stack, &mut sp, lhs ^ rhs)?;
            }
            DW_OP_BRA | DW_OP_SKIP => {
                check_avail(cur, 2)?;
                let rel = i64::from(expr_mem.read_i16(cur)?);
                cur += 2;
                let take = if op == DW_OP_BRA {
                    pop(&stack, &mut sp)? != 0
                } else {
                    true
                };
                if take {
                    let target = if rel >= 0 {
                        cur.checked_add(rel as u64)
                    } else {
                        cur.checked_sub(rel.unsigned_abs())
                    }
                    .ok_or(UnwindError::BadFrame)?;
                    if target < expr_addr || target > end {
                        return Err(UnwindError::BadFrame);
                    }
                    cur = target;
                }
            }
            DW_OP_EQ => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, u64::from(lhs == rhs))?;
            }
            DW_OP_GE => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, u64::from(lhs >= rhs))?;
            }
            DW_OP_GT => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, u64::from(lhs > rhs))?;
            }
            DW_OP_LE => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, u64::from(lhs <= rhs))?;
            }
            DW_OP_LT => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, u64::from(lhs < rhs))?;
            }
            DW_OP_NE => {
                let rhs = signed(pop(&stack, &mut sp)?);
                let lhs = signed(pop(&stack, &mut sp)?);
                push(&mut stack, &mut sp, u64::from(lhs != rhs))?;
            }
            DW_OP_LIT0..=DW_OP_LIT31 => {
                push(&mut stack, &mut sp, u64::from(op - DW_OP_LIT0))?;
            }
            DW_OP_REG0..=DW_OP_REG31 | DW_OP_REGX | DW_OP_STACK_VALUE => {
                // DWARF 5 §§2.6.1.1.2–3, 2.6.1.2. A register or implicit
                // value ends a simple location. Never return only the first
                // piece of a composite location as the entire register.
                let result = match op {
                    DW_OP_REGX => {
                        ExprResult::Register(read_uleb128(expr_mem, &mut cur, Some(end))?)
                    }
                    DW_OP_STACK_VALUE => ExprResult::Value(pop(&stack, &mut sp)?),
                    _ => ExprResult::Register(u64::from(op - DW_OP_REG0)),
                };
                if cur != end {
                    return Err(UnwindError::BadFrame);
                }
                return Ok(result);
            }
            DW_OP_BREG0..=DW_OP_BREG31 | DW_OP_BREGX => {
                let reg = if op == DW_OP_BREGX {
                    read_uleb128(expr_mem, &mut cur, Some(end))?
                } else {
                    u64::from(op - DW_OP_BREG0)
                };
                let off = read_sleb128(expr_mem, &mut cur, Some(end))? as u64;
                // DEVIATION(expression-unknown-register, DWARF 5 §2.5.1.2): Fail when
                // DW_OP_breg0..31 or DW_OP_bregx reads a register that the target does not
                // track. For decoded operands outside its DWARF register map, libunwind
                // reads register 0 instead and can compute a wrong CFA.
                // Why: libunwind's dwarf_to_unw_regnum maps out-of-range operands to 0, since
                // commit 80cf9885 also those with bit 31 set. 32-bit targets fail ULEB128
                // decoding above u32::MAX, and AArch64 forwards columns up to 95 to its
                // register accessor. The object being unwound supplies the number, so pass on
                // all 64 bits.
                let base = regs.read_dwarf_reg(reg)?;
                push(&mut stack, &mut sp, base.wrapping_add(off))?;
            }
            DW_OP_GNU_ENCODED_ADDR => {
                check_avail(cur, 1)?;
                let encoding = expr_mem.read_u8(cur)?;
                cur += 1;
                if encoding == DW_EH_PE_OMIT {
                    return Err(UnwindError::BadFrame);
                }
                let appl = encoding & DW_EH_PE_APPL_MASK;
                // A relocated expression is from .debug_frame, which is not loaded, so
                // the operand has no run-time address.
                if bias != 0 && appl == DW_EH_PE_PCREL {
                    return Err(UnwindError::BadFrame);
                }
                let bases = PointerBases {
                    addr_size,
                    ..PointerBases::default()
                };
                let direct = encoding & !DW_EH_PE_INDIRECT;
                let v = read_encoded_pointer(expr_mem, &mut cur, Some(end), direct, &bases)?
                    .ok_or(UnwindError::BadFrame)?;
                let is_abs = matches!(appl, DW_EH_PE_ABSPTR | DW_EH_PE_ALIGNED);
                let v = if is_abs {
                    v.wrapping_add(bias) & mask
                } else {
                    v
                };
                let v = if encoding & DW_EH_PE_INDIRECT != 0 && (is_abs || v != 0) {
                    read_target_word(v)?
                } else {
                    v
                };
                push(&mut stack, &mut sp, v)?;
            }
            DW_OP_AARCH64_OPERATION => {
                // DEVIATION(aarch64-dw-op-operation, AADWARF64 §4.5): Decode
                // `DW_OP_AARCH64_operation` (`0xea`) for 8-byte DWARF address sizes and
                // delegate sub-operation `DW_SUB_OP_AARCH64_sign` (`0x00`, bits `[6:0]`)
                // to `RegisterReader::aarch64_sign`. Local AArch64 executes the matching
                // PAC instruction when the CPU advertises `HWCAP_PACA` or `HWCAP_PACG`;
                // 4-byte expressions, unknown sub-operations or keys, missing HWCAPs,
                // remote cursors and non-AArch64 targets return `-UNW_EBADVERSION`,
                // whereas libunwind rejects opcode `0xea` with `-UNW_EINVAL`.
                // Why: libunwind (commit 80cf9885) does not implement `DW_OP_AARCH64_operation`.
                if addr_size != 8 {
                    return Err(UnwindError::BadVersion);
                }
                let sub_op = read_uleb128(expr_mem, &mut cur, Some(end))?;
                if sub_op & 0x7f != DW_SUB_OP_AARCH64_SIGN {
                    return Err(UnwindError::BadVersion);
                }
                let key_code = read_uleb128(expr_mem, &mut cur, Some(end))?;
                let key = AArch64SignKey::from_operand(key_code).ok_or(UnwindError::BadVersion)?;
                let addr = pop(&stack, &mut sp)?;
                let salt = pop(&stack, &mut sp)?;
                let signed = regs.aarch64_sign(key, addr, salt)?;
                push(&mut stack, &mut sp, signed)?;
            }
            DW_OP_NOP => {}
            _ => return Err(UnwindError::BadVersion),
        }
    }

    Ok(ExprResult::Address(pop(&stack, &mut sp)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    struct DummyRegs([u64; 17]);

    impl RegisterReader for DummyRegs {
        fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError> {
            self.0
                .get(usize::try_from(dwarf_reg).map_err(|_| UnwindError::BadReg)?)
                .copied()
                .ok_or(UnwindError::BadReg)
        }
    }

    #[test]
    fn sve_cfa_requires_whole_vector_lengths_and_an_exact_offset() {
        // DWARF 5 §2.5.1 and AADWARF64 §4.1. SP + VG * 120 + 496.
        let mut expr = [0x8f, 0, 0x92, 46, 0, 0x08, 120, 0x1e, 0x23, 0xf0, 3, 0x22];
        assert_eq!(sve_cfa_vector_lengths(&expr, 496), Some(15));
        for n in 0..expr.len() {
            assert_eq!(sve_cfa_vector_lengths(&expr[..n], 496), None);
        }
        assert_eq!(sve_cfa_vector_lengths(&expr, 497), None);
        expr[6] = 119;
        assert_eq!(sve_cfa_vector_lengths(&expr, 496), None);
    }

    #[test]
    fn simple_locations_must_be_terminal() {
        // DWARF 5 §7.7.1, Table 7.9.
        const DW_OP_PIECE: u8 = 0x93;
        let eval = |bytes: &[u8]| {
            let mem = SliceMemory::new(0, bytes);
            eval_expression(
                &mem,
                &mem,
                &DummyRegs([0; 17]),
                8,
                0,
                bytes.len() as u64,
                None,
            )
        };
        assert_eq!(eval(&[DW_OP_REGX, 0x80, 1]), Ok(ExprResult::Register(128)));
        // expression-unknown-register: keep bit 32, and reject a register that DummyRegs lacks.
        assert_eq!(
            eval(&[DW_OP_REGX, 0x87, 0x80, 0x80, 0x80, 0x10]),
            Ok(ExprResult::Register(0x1_0000_0007))
        );
        assert_eq!(eval(&[DW_OP_BREG0 + 17, 0]), Err(UnwindError::BadReg));
        for bytes in [
            &[DW_OP_REG0, DW_OP_PIECE, 4, DW_OP_REG0 + 1, DW_OP_PIECE, 4][..],
            &[DW_OP_REG0, DW_OP_NOP],
            &[DW_OP_REGX, 0x80, 1, DW_OP_PIECE],
            &[DW_OP_LIT0, DW_OP_STACK_VALUE, DW_OP_NOP],
        ] {
            assert_eq!(eval(bytes), Err(UnwindError::BadFrame));
        }
    }

    #[test]
    fn bregx_passes_the_whole_register_number() {
        // expression-unknown-register: truncation must not turn these into RSP (7).
        let mut values = [0; 17];
        values[7] = 0x8000;
        for (reg, expected) in [
            (&[7][..], Ok(ExprResult::Address(0x8010))),
            // 0x107, 0x8000_0007, 0xffff_ffff and 0x1_0000_0007 (DWARF 5 §7.6).
            (&[0x87, 0x02], Err(UnwindError::BadReg)),
            (&[0x87, 0x80, 0x80, 0x80, 0x08], Err(UnwindError::BadReg)),
            (&[0xff, 0xff, 0xff, 0xff, 0x0f], Err(UnwindError::BadReg)),
            (&[0x87, 0x80, 0x80, 0x80, 0x10], Err(UnwindError::BadReg)),
        ] {
            let mut expr = [DW_OP_BREGX, 0, 0, 0, 0, 0, 0];
            expr[1..=reg.len()].copy_from_slice(reg);
            expr[1 + reg.len()] = 16;
            let expr = &expr[..reg.len() + 2];
            let mem = SliceMemory::new(0x2000, expr);
            assert_eq!(
                eval_expression(
                    &mem,
                    &mem,
                    &DummyRegs(values),
                    8,
                    0x2000,
                    expr.len() as u64,
                    None
                ),
                expected
            );
        }
    }

    #[test]
    fn cfa_minus_16_expression() {
        // Exact expression from x64-test-dwarf-expressions.S: DW_OP_lit16, DW_OP_minus
        let expr = [DW_OP_LIT0 + 16, DW_OP_MINUS];
        let mem = SliceMemory::new(0x1000, &expr);
        let regs = DummyRegs([0; 17]);

        let res = eval_expression(&mem, &mem, &regs, 8, 0x1000, 2, Some(0x7fff_0100)).unwrap();
        assert_eq!(res, ExprResult::Address(0x7fff_00f0));
    }

    #[test]
    fn breg_deref_and_branch() {
        // breg7(rsp) + 8, deref, lit5, plus, stack_value
        let mut target = [0u8; 16];
        target[8..16].copy_from_slice(&100u64.to_le_bytes());
        let target_mem = SliceMemory::new(0x8000, &target);

        let expr = [
            DW_OP_BREG0 + 7,
            0x08, // +8
            DW_OP_DEREF,
            DW_OP_LIT0 + 5,
            DW_OP_PLUS,
            DW_OP_STACK_VALUE,
        ];
        let expr_mem = SliceMemory::new(0x2000, &expr);
        let mut reg_vals = [0u64; 17];
        reg_vals[7] = 0x8000;
        let regs = DummyRegs(reg_vals);

        let res = eval_expression(
            &expr_mem,
            &target_mem,
            &regs,
            8,
            0x2000,
            expr.len() as u64,
            None,
        )
        .unwrap();
        assert_eq!(res, ExprResult::Value(105));
    }

    /// Evaluate `lit8, deref_size(size)` against target bytes `01 02 .. 08` mapped at address 8.
    fn deref_size(addr_size: u8, size: u8) -> Result<ExprResult, UnwindError> {
        let target = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let target_mem = SliceMemory::new(8, &target);
        let expr = [DW_OP_LIT0 + 8, DW_OP_DEREF_SIZE, size];
        let expr_mem = SliceMemory::new(0x4000, &expr);
        let regs = DummyRegs([0; 17]);
        eval_expression(&expr_mem, &target_mem, &regs, addr_size, 0x4000, 3, None)
    }

    /// Asserts deviation `dw-op-deref-size-width` for little-endian reads of sizes 5–7.
    #[test]
    fn deref_size_zero_extends_any_size_up_to_the_address_size() {
        assert_eq!(deref_size(8, 1), Ok(ExprResult::Address(0x01)));
        assert_eq!(deref_size(8, 2), Ok(ExprResult::Address(0x0201)));
        assert_eq!(deref_size(8, 3), Ok(ExprResult::Address(0x03_0201)));
        assert_eq!(deref_size(8, 4), Ok(ExprResult::Address(0x0403_0201)));
        assert_eq!(deref_size(8, 5), Ok(ExprResult::Address(0x05_0403_0201)));
        assert_eq!(deref_size(8, 6), Ok(ExprResult::Address(0x0605_0403_0201)));
        assert_eq!(
            deref_size(8, 7),
            Ok(ExprResult::Address(0x07_0605_0403_0201))
        );
        assert_eq!(
            deref_size(8, 8),
            Ok(ExprResult::Address(0x0807_0605_0403_0201))
        );
        assert_eq!(deref_size(4, 3), Ok(ExprResult::Address(0x03_0201)));
    }

    #[test]
    fn deref_size_uses_the_targets_byte_order() {
        let target_mem =
            SliceMemory::with_byte_order(8, &[0x81, 2, 3], reunwind_core::ByteOrder::Big);
        let expr = [DW_OP_LIT0 + 8, DW_OP_DEREF_SIZE, 3];
        let expr_mem = SliceMemory::new(0, &expr);
        assert_eq!(
            eval_expression(&expr_mem, &target_mem, &DummyRegs([0; 17]), 8, 0, 3, None),
            Ok(ExprResult::Address(0x81_0203))
        );
    }

    #[test]
    fn encoded_addresses_use_the_operand_address() {
        let regs = DummyRegs([0; 17]);
        let target = 0x1122u64.to_le_bytes();
        let target_mem = SliceMemory::new(0x4ff2, &target);
        let eval = |expr: &[u8], bias| {
            let expr_mem = SliceMemory::new(0x5000, expr);
            let len = expr.len() as u64;
            eval_relocated(&expr_mem, &target_mem, &regs, 8, 0x5000, len, None, bias)
        };
        // LSB Core 5.0 §10.5.1: pcrel | sdata4, relative to the operand at 0x5002.
        let mut expr = [DW_OP_GNU_ENCODED_ADDR, 0x1b, 0xf0, 0xff, 0xff, 0xff];
        assert_eq!(eval(&expr, 0), Ok(ExprResult::Address(0x4ff2)));
        assert_eq!(eval(&expr, 0x1000), Err(UnwindError::BadFrame));
        // indirect | pcrel | sdata4
        expr[1] = 0x9b;
        assert_eq!(eval(&expr, 0), Ok(ExprResult::Address(0x1122)));
        // udata4
        assert_eq!(
            eval(&[DW_OP_GNU_ENCODED_ADDR, 3, 0, 2, 0, 0], 0x1000),
            Ok(ExprResult::Address(0x1200))
        );
        // datarel has no base here, and 0xff omits the value.
        assert!(eval(&[DW_OP_GNU_ENCODED_ADDR, 0x3b, 0, 2, 0, 0], 0).is_err());
        assert!(eval(&[DW_OP_GNU_ENCODED_ADDR, 0xff], 0).is_err());
        assert!(eval(&[DW_OP_GNU_ENCODED_ADDR, 0x1b, 0, 2], 0).is_err());
    }

    /// Asserts deviation `dw-op-deref-size-width` for operands wider than a target address.
    #[test]
    fn deref_size_rejects_zero_and_sizes_beyond_the_address_size() {
        assert_eq!(deref_size(8, 0), Err(UnwindError::BadFrame));
        assert_eq!(deref_size(8, 9), Err(UnwindError::BadFrame));
        assert_eq!(deref_size(4, 5), Err(UnwindError::BadFrame));
        assert_eq!(deref_size(4, 8), Err(UnwindError::BadFrame));
    }

    fn eval_with_addr_size(addr_size: u8, expr: &[u8], regs: &DummyRegs) -> ExprResult {
        let mem = SliceMemory::new(0x5000, expr);
        eval_expression(&mem, &mem, regs, addr_size, 0x5000, expr.len() as u64, None).unwrap()
    }

    #[test]
    fn four_byte_addresses_use_a_32_bit_generic_type() {
        let regs = DummyRegs([2; 17]);
        let eval32 = |expr: &[u8]| eval_with_addr_size(4, expr, &regs);
        // DWARF 5 §2.5.1: the generic type has the size of an address on the target.
        assert_eq!(
            eval32(&[DW_OP_LIT0, DW_OP_LIT0 + 1, DW_OP_MINUS]),
            ExprResult::Address(0xffff_ffff)
        );
        assert_eq!(
            eval32(&[DW_OP_BREG0 + 5, 0x7c]),
            ExprResult::Address(0xffff_fffe)
        );
        assert_eq!(
            eval32(&[DW_OP_CONST1S, 0xff]),
            ExprResult::Address(0xffff_ffff)
        );
        assert_eq!(
            eval32(&[DW_OP_CONST4U, 0, 0, 0, 0x80, DW_OP_LIT0 + 1, DW_OP_SHRA]),
            ExprResult::Address(0xc000_0000)
        );
        assert_eq!(
            eval32(&[DW_OP_CONST1S, 0xff, DW_OP_LIT0, DW_OP_LT]),
            ExprResult::Address(1)
        );
        assert_eq!(
            eval32(&[DW_OP_CONST4U, 0xf8, 0xff, 0xff, 0xff, DW_OP_ABS]),
            ExprResult::Address(8)
        );
        assert_eq!(
            eval32(&[DW_OP_CONST1S, 0xf8, DW_OP_LIT0 + 2, DW_OP_DIV]),
            ExprResult::Address(0xffff_fffc)
        );
        assert_eq!(
            eval32(&[
                DW_OP_LIT0 + 1,
                DW_OP_LIT0 + 31,
                DW_OP_SHL,
                DW_OP_LIT0 + 1,
                DW_OP_SHL
            ]),
            ExprResult::Address(0)
        );
        assert_eq!(
            eval_with_addr_size(8, &[DW_OP_LIT0, DW_OP_LIT0 + 1, DW_OP_MINUS], &regs),
            ExprResult::Address(u64::MAX)
        );
    }

    #[test]
    fn expressions_deeper_than_sixty_four_evaluate() {
        // dwarf-expression-stack: stack_mid pushes 70 values. DWARF 5
        // does not impose a 64-slot expression-stack ceiling.
        let mut expr = [DW_OP_PLUS; 139];
        expr[..70].fill(DW_OP_LIT0 + 1);
        assert_eq!(eval_err(&expr), Ok(ExprResult::Address(70)));

        let mut exact = [DW_OP_PLUS; 255];
        exact[..128].fill(DW_OP_LIT0 + 1);
        assert_eq!(eval_err(&exact), Ok(ExprResult::Address(128)));

        let over = [DW_OP_LIT0; 129];
        assert_eq!(eval_err(&over), Err(UnwindError::BadFrame));
    }

    #[test]
    fn expressions_longer_than_one_thousand_steps_evaluate() {
        // The steps_over CFI fixture needs roughly 6,000 executed steps.
        let mut expr = [DW_OP_NOP; 6001];
        expr[6000] = DW_OP_LIT0 + 7;
        assert_eq!(eval_err(&expr), Ok(ExprResult::Address(7)));

        let mut exact = [DW_OP_NOP; 8192];
        exact[8191] = DW_OP_LIT0 + 7;
        assert_eq!(eval_err(&exact), Ok(ExprResult::Address(7)));

        let mut over = [DW_OP_NOP; 8193];
        over[8192] = DW_OP_LIT0 + 7;
        assert_eq!(eval_err(&over), Err(UnwindError::BadFrame));
    }

    #[test]
    fn infinite_loop_is_rejected() {
        // DW_OP_skip -3 (loops back to itself)
        let expr = [DW_OP_SKIP, 0xfd, 0xff];
        let mem = SliceMemory::new(0x3000, &expr);
        let regs = DummyRegs([0; 17]);

        assert_eq!(
            eval_expression(&mem, &mem, &regs, 8, 0x3000, 3, None),
            Err(UnwindError::BadFrame)
        );
    }

    fn eval_err(expr: &[u8]) -> Result<ExprResult, UnwindError> {
        let mem = SliceMemory::new(0x6000, expr);
        eval_expression(
            &mem,
            &mem,
            &DummyRegs([0; 17]),
            8,
            0x6000,
            expr.len() as u64,
            None,
        )
    }

    #[test]
    fn arithmetic_by_zero_and_underflow_are_rejected() {
        // lit10 lit0 div / mod: operand order leaves the divisor on top.
        assert_eq!(
            eval_err(&[DW_OP_LIT0 + 10, DW_OP_LIT0, DW_OP_DIV]),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(
            eval_err(&[DW_OP_LIT0 + 10, DW_OP_LIT0, DW_OP_MOD]),
            Err(UnwindError::BadFrame)
        );
        // Stack underflow on a binary op and on drop.
        assert_eq!(
            eval_err(&[DW_OP_LIT0, DW_OP_PLUS]),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(eval_err(&[DW_OP_DROP]), Err(UnwindError::BadFrame));
        assert_eq!(eval_err(&[DW_OP_DUP]), Err(UnwindError::BadFrame));
    }

    #[test]
    fn stack_manipulation_ops_compute() {
        // lit1 lit2 swap drop -> 2 ; lit5 dup plus -> 10 ; lit3 lit4 over plus plus -> 10.
        assert_eq!(
            eval_err(&[DW_OP_LIT0 + 1, DW_OP_LIT0 + 2, DW_OP_SWAP, DW_OP_DROP]),
            Ok(ExprResult::Address(2))
        );
        assert_eq!(
            eval_err(&[DW_OP_LIT0 + 5, DW_OP_DUP, DW_OP_PLUS]),
            Ok(ExprResult::Address(10))
        );
        assert_eq!(
            eval_err(&[
                DW_OP_LIT0 + 3,
                DW_OP_LIT0 + 4,
                DW_OP_OVER,
                DW_OP_PLUS,
                DW_OP_PLUS
            ]),
            Ok(ExprResult::Address(10))
        );
        // pick with an index past the current depth is rejected.
        assert_eq!(
            eval_err(&[DW_OP_LIT0, DW_OP_PICK, 5]),
            Err(UnwindError::BadFrame)
        );
    }

    #[test]
    fn truncated_and_unknown_ops_are_rejected() {
        // const2u needs two operand bytes, one present.
        assert_eq!(eval_err(&[DW_OP_CONST2U, 1]), Err(UnwindError::BadFrame));
        // DW_OP_nop is fine anywhere; 0xff is not a defined opcode.
        assert_eq!(eval_err(&[0xff]), Err(UnwindError::BadVersion));
        // A shift by 64 or more saturates to zero instead of wrapping.
        assert_eq!(
            eval_err(&[DW_OP_LIT0 + 1, DW_OP_CONST1U, 64, DW_OP_SHL]),
            Ok(ExprResult::Address(0))
        );
    }

    #[test]
    fn gnu_encoded_addr_handles_omit_indirect_relative_null_and_aligned_relocation() {
        use crate::pe::{DW_EH_PE_SDATA4, DW_EH_PE_UDATA4};

        // DW_EH_PE_OMIT is rejected explicitly.
        assert_eq!(
            eval_err(&[DW_OP_GNU_ENCODED_ADDR, DW_EH_PE_OMIT]),
            Err(UnwindError::BadFrame)
        );

        // Indirect PC-relative zero displacement resolves to null without dereferencing address 0.
        let indirect_null = [
            DW_OP_GNU_ENCODED_ADDR,
            DW_EH_PE_PCREL | DW_EH_PE_SDATA4 | DW_EH_PE_INDIRECT,
            0,
            0,
            0,
            0,
        ];
        assert_eq!(eval_err(&indirect_null), Ok(ExprResult::Address(0)));

        // DW_EH_PE_ALIGNED | DW_EH_PE_UDATA4 at 0x6000: opcode(1) + enc(1) + pad(6) + udata4(4).
        let mut aligned = [0u8; 12];
        aligned[0] = DW_OP_GNU_ENCODED_ADDR;
        aligned[1] = DW_EH_PE_ALIGNED | DW_EH_PE_UDATA4;
        aligned[8..12].copy_from_slice(&0x0200u32.to_le_bytes());
        let mem = SliceMemory::new(0x6000, &aligned);
        let got = eval_relocated(
            &mem,
            &mem,
            &DummyRegs([0; 17]),
            8,
            0x6000,
            aligned.len() as u64,
            None,
            0x1000,
        );
        assert_eq!(got, Ok(ExprResult::Address(0x1200)));
    }

    #[test]
    fn aarch64_sign_operation_checks_operands_stack_and_delegates() {
        struct MockSigner;

        impl RegisterReader for MockSigner {
            fn read_dwarf_reg(&self, _dwarf_reg: u64) -> Result<u64, UnwindError> {
                Err(UnwindError::BadReg)
            }

            fn aarch64_sign(
                &self,
                key: AArch64SignKey,
                addr: u64,
                salt: u64,
            ) -> Result<u64, UnwindError> {
                Ok(((key as u64) << 56) ^ addr.rotate_left(1) ^ salt)
            }
        }

        let eval_with = |regs: &dyn RegisterReader, addr_size: u8, bytes: &[u8]| {
            let mem = SliceMemory::new(0, bytes);
            eval_expression(&mem, &mem, regs, addr_size, 0, bytes.len() as u64, None)
        };

        let signer = MockSigner;
        let default_regs = DummyRegs([0; 17]);
        // Push salt (0x12) first, then addr (0x34), matching AADWARF64 §4.5:
        // top of stack is addr (popped first), second entry is salt (popped second).
        for (code, key) in [
            (0x00, AArch64SignKey::InstructionA),
            (0x01, AArch64SignKey::InstructionB),
            (0x02, AArch64SignKey::DataA),
            (0x03, AArch64SignKey::DataB),
            (0x04, AArch64SignKey::Generic),
        ] {
            let expr = [
                DW_OP_CONST1U,
                0x12,
                DW_OP_CONST1U,
                0x34,
                DW_OP_AARCH64_OPERATION,
                DW_SUB_OP_AARCH64_SIGN as u8,
                code,
            ];
            let expected = ((key as u64) << 56) ^ 0x34u64.rotate_left(1) ^ 0x12;
            assert_eq!(
                eval_with(&signer, 8, &expr),
                Ok(ExprResult::Address(expected))
            );
            assert_eq!(
                eval_with(&default_regs, 8, &expr),
                Err(UnwindError::BadVersion)
            );
            assert_eq!(eval_with(&signer, 4, &expr), Err(UnwindError::BadVersion));
        }

        // Truncated sub-op and key operands.
        assert_eq!(
            eval_with(&signer, 8, &[DW_OP_AARCH64_OPERATION]),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(
            eval_with(&signer, 8, &[DW_OP_AARCH64_OPERATION, 0x00]),
            Err(UnwindError::BadFrame)
        );
        // Bits [6:0] select the sub-op: 128 (`0x80, 0x01`) still selects sign (0).
        let expected_ia =
            ((AArch64SignKey::InstructionA as u64) << 56) ^ 0x34u64.rotate_left(1) ^ 0x12;
        assert_eq!(
            eval_with(
                &signer,
                8,
                &[
                    DW_OP_CONST1U,
                    0x12,
                    DW_OP_CONST1U,
                    0x34,
                    DW_OP_AARCH64_OPERATION,
                    0x80,
                    0x01,
                    0x00
                ]
            ),
            Ok(ExprResult::Address(expected_ia))
        );
        // Unknown low-7-bit sub-ops (0x01 and 0x81, 0x01 = 129) and unknown key (0x05).
        assert_eq!(
            eval_with(
                &signer,
                8,
                &[
                    DW_OP_CONST1U,
                    1,
                    DW_OP_CONST1U,
                    2,
                    DW_OP_AARCH64_OPERATION,
                    0x01,
                    0x00
                ]
            ),
            Err(UnwindError::BadVersion)
        );
        assert_eq!(
            eval_with(
                &signer,
                8,
                &[
                    DW_OP_CONST1U,
                    1,
                    DW_OP_CONST1U,
                    2,
                    DW_OP_AARCH64_OPERATION,
                    0x81,
                    0x01,
                    0x00
                ]
            ),
            Err(UnwindError::BadVersion)
        );
        assert_eq!(
            eval_with(
                &signer,
                8,
                &[
                    DW_OP_CONST1U,
                    1,
                    DW_OP_CONST1U,
                    2,
                    DW_OP_AARCH64_OPERATION,
                    0x00,
                    0x05
                ]
            ),
            Err(UnwindError::BadVersion)
        );
        // Stack underflow with 0 or 1 items.
        assert_eq!(
            eval_with(&signer, 8, &[DW_OP_AARCH64_OPERATION, 0x00, 0x00]),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(
            eval_with(
                &signer,
                8,
                &[DW_OP_CONST1U, 1, DW_OP_AARCH64_OPERATION, 0x00, 0x00]
            ),
            Err(UnwindError::BadFrame)
        );
    }
}
