// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use reunwind_arch_aarch64::{Cursor, FP, LR, PC, SP, VG};
use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::{
    CfaRule, CfiRegState, RaSignState, RegRule, RegisterLocation, RegisterReader,
};

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64, lr: u64) -> Registers {
    let mut regs = Registers([0; PC as usize + 1]);
    regs.0[PC as usize] = pc;
    regs.0[SP as usize] = sp;
    regs.0[LR as usize] = lr;
    regs
}

fn row(cfa_reg: u64, offset: i64) -> CfiRegState {
    let mut row = CfiRegState::new(LR, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: cfa_reg,
        offset,
    };
    row
}

#[test]
fn leaf_unwinds_from_live_lr_then_from_caller_stack() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut stack = [0; 16];
    stack[..8].copy_from_slice(&0x9000_u64.to_le_bytes());
    stack[8..].copy_from_slice(&0x3008_u64.to_le_bytes());
    let memory = SliceMemory::new(0x8000, &stack);

    let leaf = row(SP, 0);
    assert_eq!(cursor.lookup_ip(), 0x1000);
    assert!(
        cursor
            .step_dwarf(&leaf, &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.lookup_ip(), 0x2003);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8000);

    let mut caller = row(SP, 16);
    caller.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
    caller.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();
    assert!(
        cursor
            .step_dwarf(&caller, &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.location(LR), RegisterLocation::Null);
    assert_eq!(cursor.read_reg(FP, &memory, &registers).unwrap(), 0x9000);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8010);
    assert_eq!(
        cursor.read_reg(0, &memory, &registers),
        Err(UnwindError::BadReg)
    );

    caller.set_reg_rule(LR, RegRule::Undefined).unwrap();
    assert!(
        !cursor
            .step_dwarf(&caller, &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn remote_frame_retains_volatile_registers_without_cfi_rules() {
    let mut registers = captured(0x1000, 0x8000, 0x2004);
    registers.0[0] = 42;
    registers.0[1] = 43;
    let stack = 0x3008_u64.to_le_bytes();
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new_remote(&registers).unwrap();
    let mut leaf = row(SP, 0);
    leaf.set_reg_rule(1, RegRule::Undefined).unwrap();

    assert!(cursor.is_activation());
    assert!(
        cursor
            .step_dwarf(&leaf, &memory, &memory, &registers, None)
            .unwrap()
    );
    assert!(!cursor.is_activation());

    let mut caller = row(SP, 8);
    caller.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();
    assert!(
        cursor
            .step_dwarf(&caller, &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.read_reg(0, &memory, &registers), Ok(42));
    assert_eq!(
        cursor.read_reg(1, &memory, &registers),
        Err(UnwindError::BadReg)
    );
}

#[test]
fn remote_frame_reports_saved_lr_location_after_return() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let stack = 0x3008_u64.to_le_bytes();
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new_remote(&registers).unwrap();
    let mut cfi = row(SP, 8);
    cfi.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();

    assert!(
        cursor
            .step_dwarf(&cfi, &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.location(LR), RegisterLocation::Mem(0x8000));

    // The pinned libunwind uses the saved LR again if the next FDE omits its rule.
    assert!(
        cursor
            .step_dwarf(&row(SP, 8), &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.location(LR), RegisterLocation::Mem(0x8000));
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8010));
}

#[test]
fn no_cfi_leaf_without_a_frame_record_uses_lr_once() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let memory = SliceMemory::new(0, &[]);
    for mut cursor in [
        Cursor::new(&registers).unwrap(),
        Cursor::new_remote(&registers).unwrap(),
    ] {
        assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(true));
        assert_eq!(cursor.pc(), 0x2004);
        assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8000));
        assert!(!cursor.is_activation());
        assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(false));
        assert_eq!(cursor.pc(), 0);
    }
}

#[test]
fn no_cfi_uses_initial_lr_then_an_advancing_frame_record() {
    let mut registers = captured(0x1000, 0x8000, 0x2004);
    registers.0[FP as usize] = 0x8000;
    let mut stack = [0; 80];
    stack[..8].copy_from_slice(&0x8040_u64.to_le_bytes());
    stack[8..16].copy_from_slice(&0x3004_u64.to_le_bytes());
    // The final record has a zero link and a return address.
    stack[72..80].copy_from_slice(&0x4004_u64.to_le_bytes());
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new_remote(&registers).unwrap();

    assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(true));
    assert_eq!(cursor.pc(), 0x2004);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8000));
    assert!(!cursor.is_activation());

    assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(true));
    assert_eq!(cursor.pc(), 0x3004);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8040));
    assert_eq!(cursor.read_reg(FP, &memory, &registers), Ok(0x8040));
    assert_eq!(cursor.location(LR), RegisterLocation::Mem(0x8008));

    assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(true));
    assert_eq!(cursor.pc(), 0x4004);
    assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(false));
}

#[test]
fn no_cfi_rejects_an_invalid_frame_record_without_advancing() {
    // aarch64-frame-record-validity: libunwind accepts these links in the symbol-free fallback.
    let mut registers = captured(0x1000, 0x8000, 0x2004);
    for (fp, next_fp) in [
        (0x8000, 0x8000_u64),
        (0x8000, 0x7ff0),
        (0x8000, 0x8008),
        (0x8000, 0x8023),
        (0x8004, 0x8010),
    ] {
        registers.0[FP as usize] = fp;
        let mut stack = [0; 16];
        stack[..8].copy_from_slice(&next_fp.to_le_bytes());
        stack[8..].copy_from_slice(&0x3004_u64.to_le_bytes());
        let memory = SliceMemory::new(fp, &stack);
        let mut cursor = Cursor::new_remote(&registers).unwrap();

        assert_eq!(cursor.step_frame_pointer(&memory, &registers), Ok(true));
        assert_eq!(
            cursor.step_frame_pointer(&memory, &registers),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(cursor.pc(), 0x2004);
        assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8000));
    }
}

#[test]
fn misaligned_returns_fail_before_committing_but_fault_pcs_are_exact() {
    // aarch64-return-pc: exercise DWARF, leaf and frame-record recovery.
    let mut regs = captured(0x1000, 0x8000, 0x1235);
    regs.0[FP as usize] = 0x8000;
    let mut bytes = [0; 16];
    bytes[8..].copy_from_slice(&0x1235_u64.to_le_bytes());
    let stack = SliceMemory::new(0x8000, &bytes);
    let mut c = Cursor::new_remote(&regs).unwrap();
    let mut rule = row(SP, 16);
    rule.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();
    assert_eq!(
        c.step_dwarf(&rule, &stack, &stack, &regs, None),
        Err(UnwindError::InvalidIp)
    );
    assert_eq!(
        c.step_frame_pointer(&stack, &regs),
        Err(UnwindError::InvalidIp)
    );
    assert_eq!(c.lookup_ip(), 0x1000);
    assert_eq!(c.location(LR), RegisterLocation::Reg(LR as i32));
    assert_eq!(c.read_reg(SP, &stack, &regs), Ok(0x8000));
    c.set_reg(LR, 0x2004).unwrap();
    assert_eq!(c.step_frame_pointer(&stack, &regs), Ok(true));
    assert_eq!(
        c.step_frame_pointer(&stack, &regs),
        Err(UnwindError::InvalidIp)
    );
    assert_eq!(c.lookup_ip(), 0x2003);
    assert_eq!(c.location(FP), RegisterLocation::Reg(FP as i32));
    rule.is_signal_frame = true;
    assert_eq!(c.step_dwarf(&rule, &stack, &stack, &regs, None), Ok(true));
    assert_eq!(c.lookup_ip(), 0x1235);
}

#[test]
fn register_overrides_feed_pc_lookup_and_the_next_cfa() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new_remote(&registers).unwrap();

    cursor.set_reg(PC, 0x1004).unwrap();
    cursor.set_reg(SP, 0x9000).unwrap();
    cursor.set_reg(LR, 0x3008).unwrap();
    assert_eq!(cursor.set_reg(u64::MAX, 1), Err(UnwindError::BadReg));
    assert_eq!(cursor.lookup_ip(), 0x1004);
    assert_eq!(cursor.read_reg(PC, &memory, &registers), Ok(0x1004));

    assert!(
        cursor
            .step_dwarf(&row(SP, 16), &memory, &memory, &registers, None)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x9010));
}

#[test]
fn undefined_sign_state_is_an_incomplete_frame_only_for_a_live_return() {
    // aarch64-pac-ret-pc. DWARF 5 §6.4.2.3 and AADWARF64 §4.1 Note 8.
    let mut row = row(SP, 16);
    row.set_reg_rule(34, RegRule::Undefined).unwrap();
    let mem = SliceMemory::new(0, &[]);
    for lr in [0x2004, 0x007f_0000_0000_2004, 0] {
        let regs = captured(0x1000, 0x8000, lr);
        let mut cursor = Cursor::new(&regs).unwrap();
        let result = cursor.step_dwarf_with(&row, &mem, &mem, &regs, |_| panic!());
        if lr == 0 {
            assert_eq!(result, Ok(false));
        } else {
            assert_eq!(result, Err(UnwindError::BadFrame));
            assert_eq!(cursor.pc(), 0x1000);
            assert_eq!(cursor.read_reg(SP, &mem, &regs), Ok(0x8000));
        }
    }
}

#[test]
fn pac_ordinary_rule_uses_low_four_bits() {
    // aarch64-pac-ret-pc, AADWARF64 §4.1 Note 8 and §4.4.
    let mask = 0x007f_0000_0000_0000;
    let registers = captured(0x1000, 0x8000, mask | 0x2004);
    let mut row = row(SP, 0);
    row.set_reg_rule(34, RegRule::ValExpression { addr: 0, len: 1 })
        .unwrap();
    for state in [0, 1, 2, 3, 15, 17] {
        let expr = [0x30 + state]; // DW_OP_litN, DWARF 5 §2.5.1.1
        let mem = SliceMemory::new(0, &expr);
        let mut cursor = Cursor::new(&registers).unwrap();
        let result = cursor.step_dwarf(&row, &mem, &mem, &registers, Some(mask));
        if matches!(state, 3 | 15) {
            assert_eq!(result, Err(UnwindError::BadVersion));
            assert_eq!(cursor.pc(), 0x1000);
        } else {
            assert_eq!(result, Ok(true));
            assert_eq!(cursor.pc(), if state == 0 { mask | 0x2004 } else { 0x2004 });
        }
    }
}

#[test]
fn pac_uses_target_mask_only_for_signed_return_addresses() {
    let pc = 0x2004;
    let mask = 0x007f_0000_0000_0000;
    let registers = captured(0x1000, 0x8000, pc | mask);
    let mut cursor = Cursor::new(&registers).unwrap();
    let memory = SliceMemory::new(0, &[]);
    let mut row = row(SP, 0);
    row.ra_sign_state = RaSignState::SignedSp;

    assert_eq!(
        cursor.step_dwarf(&row, &memory, &memory, &registers, None),
        Err(UnwindError::NoInfo)
    );
    assert_eq!(cursor.pc(), 0x1000);
    assert!(
        cursor
            .step_dwarf(&row, &memory, &memory, &registers, Some(mask))
            .unwrap()
    );
    assert_eq!(cursor.pc(), pc);

    let mut cursor = Cursor::new(&registers).unwrap();
    row.ra_sign_state = RaSignState::NotSigned;
    assert!(
        cursor
            .step_dwarf(&row, &memory, &memory, &registers, Some(mask))
            .unwrap()
    );
    assert_eq!(cursor.pc(), pc | mask);
}

/// On FreeBSD the cursor matches the layout of FreeBSD instead.
#[cfg(not(target_os = "freebsd"))]
mod linux_signal {
    use super::*;

    #[test]
    fn linux_sigreturn_restores_exact_pc_and_distinct_lr() {
        // Linux arm64 vdso/sigreturn.S, followed by rt_sigframe at SP.
        let mut bytes = [0u8; 608];
        bytes[..8].copy_from_slice(&[0x68, 0x11, 0x80, 0xd2, 0x01, 0, 0, 0xd4]);
        let sp = 0x1010;
        let gprs = 16 + 312;
        bytes[gprs..][..8].copy_from_slice(&42_u64.to_le_bytes());
        bytes[gprs + LR as usize * 8..][..8].copy_from_slice(&0x4004_u64.to_le_bytes());
        bytes[gprs + SP as usize * 8..][..8].copy_from_slice(&0x9000_u64.to_le_bytes());
        bytes[gprs + PC as usize * 8..][..8].copy_from_slice(&0x3000_u64.to_le_bytes());
        let memory = SliceMemory::new(0x1000, &bytes);

        // aarch64-sigreturn-svc: only the standalone cursor accepts the second instruction.
        for pc in [0x1000, 0x1004] {
            let compatible = Cursor::new_remote(&captured(pc, sp, 0)).unwrap();
            assert_eq!(compatible.is_signal_trampoline(&memory), pc == 0x1000);
            let registers = captured(pc, sp, 0);
            let mut cursor = Cursor::new(&registers).unwrap();
            assert!(cursor.is_signal_trampoline(&memory));
            assert!(cursor.step_signal(&memory).unwrap());
            // The reserved area is past the end of this snapshot. aarch64-signal-vg:
            // the missing record does not keep the handler VG or reject the step.
            assert_eq!(cursor.location(VG), RegisterLocation::Null);
            assert!(cursor.is_activation());
            assert_eq!(cursor.lookup_ip(), 0x3000);
            assert_eq!(cursor.read_reg(0, &memory, &registers).unwrap(), 42);
            assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x9000);
            assert_eq!(cursor.read_reg(LR, &memory, &registers).unwrap(), 0x4004);
            assert!(!cursor.is_signal_trampoline(&memory));
            assert!(
                cursor
                    .step_dwarf(&row(SP, 0), &memory, &memory, &registers, None)
                    .unwrap()
            );
            assert_eq!(cursor.pc(), 0x4004);
        }
    }

    #[test]
    fn truncated_signal_frame_does_not_change_cursor() {
        let code = [0x68, 0x11, 0x80, 0xd2, 0x01, 0, 0, 0xd4];
        let memory = SliceMemory::new(0x1000, &code);
        let registers = captured(0x1000, 0x8000, 0x9000);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert_eq!(cursor.step_signal(&memory), Err(UnwindError::Invalid));
        assert_eq!(cursor.pc(), 0x1000);
        assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8000);
    }

    const IMAGE: u64 = 0x1000;
    const FRAME: u64 = 0x2000;

    fn sve_header(vl: u16, flags: u16) -> [u8; 24] {
        let mut rec = [0u8; 24];
        rec[..4].copy_from_slice(&0x5356_4501u32.to_le_bytes());
        rec[4..8].copy_from_slice(&16u32.to_le_bytes());
        rec[8..10].copy_from_slice(&vl.to_le_bytes());
        rec[10..12].copy_from_slice(&flags.to_le_bytes());
        rec
    }

    fn signal_image(records: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; (FRAME - IMAGE) as usize + 592 + records.len()];
        bytes[..8].copy_from_slice(&[0x68, 0x11, 0x80, 0xd2, 0x01, 0, 0, 0xd4]);
        // DWARF 5 §2.5.1.2 DW_OP_bregx VG, 0. The unavailable-VG row uses it as its CFA.
        bytes[8..11].copy_from_slice(&[0x92, 0x2e, 0x00]);
        let gpr = (FRAME - IMAGE) as usize + 312;
        bytes[gpr..gpr + 8].copy_from_slice(&42u64.to_le_bytes());
        bytes[gpr + 30 * 8..][..8].copy_from_slice(&0x4004u64.to_le_bytes());
        bytes[gpr + 31 * 8..][..8].copy_from_slice(&0x9000u64.to_le_bytes());
        bytes[gpr + 32 * 8..][..8].copy_from_slice(&0x3000u64.to_le_bytes());
        let reserved = (FRAME - IMAGE) as usize + 592;
        bytes[reserved..reserved + records.len()].copy_from_slice(records);
        let slot = (FRAME - 16 - IMAGE) as usize;
        bytes[slot..slot + 8].copy_from_slice(&2u64.to_le_bytes());
        bytes
    }

    fn cross_signal(bytes: &[u8]) -> Cursor {
        let memory = SliceMemory::new(IMAGE, bytes);
        let registers = captured(0x5000, FRAME, IMAGE);
        let mut cursor = Cursor::new(&registers).unwrap();
        let mut row = row(SP, 0);
        row.set_reg_rule(VG, RegRule::Offset(-16)).unwrap();
        assert!(
            cursor
                .step_dwarf(&row, &memory, &memory, &registers, None)
                .unwrap()
        );
        assert_eq!(cursor.location(VG), RegisterLocation::Mem(FRAME - 16));
        assert!(cursor.step_signal(&memory).unwrap());
        cursor
    }

    #[test]
    fn signal_vg_uses_the_interrupted_length_not_the_handler_save() {
        // AADWARF64 §4.1 and Linux arm64 sigcontext.h. SME documentation §4: the
        // handler runs with streaming mode off, so its saved VG is not the
        // interrupted length. vl 64 with SVE_SIG_FLAG_SM is VG 8; vl 32 without
        // the flag is VG 4. The handler slot holds 2.
        for (vl, flags, vg) in [(64u16, 1u16, 8u64), (32, 0, 4)] {
            let bytes = signal_image(&sve_header(vl, flags));
            let memory = SliceMemory::new(IMAGE, &bytes);
            let registers = captured(0, 0, 0);
            let mut cursor = cross_signal(&bytes);
            assert_eq!(cursor.location(VG), RegisterLocation::Val(vg));
            assert_eq!(cursor.read_reg(VG, &memory, &registers).unwrap(), vg);
            assert_eq!(cursor.pc(), 0x3000);
            assert_eq!(cursor.read_reg(0, &memory, &registers).unwrap(), 42);
            assert!(
                cursor
                    .step_dwarf(&row(SP, 0), &memory, &memory, &registers, None)
                    .unwrap()
            );
            assert_eq!(cursor.pc(), 0x4004);
            assert_eq!(cursor.read_reg(VG, &memory, &registers).unwrap(), vg);
        }
    }

    #[test]
    fn signal_vg_in_an_extended_context() {
        for pad in [8u64, 16] {
            let payload = 32 + pad;
            let reserved = FRAME + 592;
            let data = reserved + payload;
            let mut records = vec![0u8; payload as usize + 32];
            records[..4].copy_from_slice(&0x4558_5401u32.to_le_bytes());
            records[4..8].copy_from_slice(&32u32.to_le_bytes());
            records[8..16].copy_from_slice(&data.to_le_bytes());
            records[16..20].copy_from_slice(&32u32.to_le_bytes());
            let sve = payload as usize;
            records[sve..sve + 4].copy_from_slice(&0x5356_4501u32.to_le_bytes());
            records[sve + 4..sve + 8].copy_from_slice(&16u32.to_le_bytes());
            records[sve + 8..sve + 10].copy_from_slice(&128u16.to_le_bytes());
            records[sve + 10..sve + 12].copy_from_slice(&1u16.to_le_bytes());
            let bytes = signal_image(&records);
            let memory = SliceMemory::new(IMAGE, &bytes);
            let cursor = cross_signal(&bytes);
            assert_eq!(
                cursor.read_reg(VG, &memory, &captured(0, 0, 0)).unwrap(),
                16
            );
        }
    }

    #[test]
    fn unavailable_signal_vg_does_not_block_a_row_that_ignores_it() {
        let missing = [0u8; 8];
        let unknown_flag = sve_header(64, 2);
        let bad_vl = sve_header(24, 0);
        let header = sve_header(64, 1);
        let truncated = &header[..8];
        for records in [
            &[][..],
            &missing[..],
            &unknown_flag[..],
            &bad_vl[..],
            truncated,
        ] {
            let bytes = signal_image(records);
            let memory = SliceMemory::new(IMAGE, &bytes);
            let registers = captured(0, 0, 0);
            let mut cursor = cross_signal(&bytes);
            assert_eq!(cursor.location(VG), RegisterLocation::Null);
            assert_eq!(cursor.pc(), 0x3000);
            let mut uses_vg = row(SP, 0);
            uses_vg.cfa = CfaRule::Expression {
                addr: IMAGE + 8,
                len: 3,
            };
            assert_eq!(
                cursor.step_dwarf(&uses_vg, &memory, &memory, &registers, None),
                Err(UnwindError::BadReg)
            );
            assert_eq!(cursor.pc(), 0x3000);
            assert!(
                cursor
                    .step_dwarf(&row(SP, 0), &memory, &memory, &registers, None)
                    .unwrap()
            );
            assert_eq!(cursor.pc(), 0x4004);
        }
    }
}

#[test]
fn unsupported_return_column_is_a_bad_frame() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut row = row(SP, 0);
    // AADWARF64 §4.1 assigns 34 to RA_SIGN_STATE, not to an integer register.
    row.return_addr_reg = 34;
    let memory = SliceMemory::new(0, &[]);

    assert_eq!(
        cursor.step_dwarf(&row, &memory, &memory, &registers, None),
        Err(UnwindError::BadFrame)
    );
    assert_eq!(cursor.pc(), 0x1000);
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "freebsd")
))]
// AAPCS64 §6.4.6 frame record with AADWARF64 §4.4 signing state.
// HINT encodings for PACIASP/AUTIASP also run on pre-PAuth cores.
core::arch::global_asm!(
    ".text",
    ".globl aarch64_pac_fixture",
    ".hidden aarch64_pac_fixture",
    ".type aarch64_pac_fixture, %function",
    "aarch64_pac_fixture:",
    ".cfi_startproc",
    "mov x11, x30",
    "hint #25",
    ".cfi_negate_ra_state",
    "stp x29, x30, [sp, #-16]!",
    ".cfi_def_cfa_offset 16",
    ".cfi_offset x29, -16",
    ".cfi_offset x30, -8",
    ".Lcapture:",
    "adr x9, .Lcapture",
    "mov x10, sp",
    "stp x9, x10, [x0]",
    "ldp x9, x10, [sp]",
    "stp x9, x10, [x0, #16]",
    "str x11, [x0, #32]",
    "ldp x29, x30, [sp], #16",
    ".cfi_def_cfa_offset 0",
    ".cfi_restore x29",
    ".cfi_restore x30",
    "hint #29",
    ".cfi_negate_ra_state",
    "ret",
    ".cfi_endproc",
    ".size aarch64_pac_fixture, .-aarch64_pac_fixture",
);

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "freebsd")
))]
#[test]
fn assembles_and_unwinds_a_pac_frame() {
    use reunwind_dwarf::{PointerBases, TableFormat, evaluate_cfi, parse_fde, search_unwind_table};
    use reunwind_elf::Elf64File;
    use reunwind_os::phdr::find_eh_frame_hdr_for_ip;

    unsafe extern "C" {
        fn aarch64_pac_fixture(output: *mut u64);
    }

    let mut capture = [0; 5];
    // SAFETY: The assembly fixture writes five u64s to the given buffer and preserves the ABI.
    unsafe { aarch64_pac_fixture(capture.as_mut_ptr()) };
    let [pc, sp, saved_fp, signed_lr, unsigned_lr] = capture;
    let registers = captured(pc, sp, signed_lr);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut stack = [0; 16];
    stack[..8].copy_from_slice(&saved_fp.to_le_bytes());
    stack[8..].copy_from_slice(&signed_lr.to_le_bytes());
    let stack = SliceMemory::new(sp, &stack);

    let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let elf = Elf64File::parse(&image).unwrap();
    let header = find_eh_frame_hdr_for_ip(pc).unwrap();
    let file_header = elf.find_section_by_name(b".eh_frame_hdr").unwrap();
    let file_frames = elf.find_section_by_name(b".eh_frame").unwrap();
    let load_bias = header.segbase - file_header.sh_addr;
    let table = SliceMemory::new(header.segbase, elf.section_bytes(&file_header).unwrap());
    let frames = SliceMemory::new(
        load_bias + file_frames.sh_addr,
        elf.section_bytes(&file_frames).unwrap(),
    );
    let format = if header.is_64bit_table {
        TableFormat::Sdata8Segbase
    } else {
        TableFormat::Sdata4Segbase
    };
    let fde = search_unwind_table(
        &table,
        header.table_data,
        header.fde_count,
        header.segbase,
        format,
        cursor.lookup_ip(),
    )
    .unwrap();
    let bases = PointerBases::new_64(Some(header.segbase));
    let fde = parse_fde(&frames, fde, None, &bases).unwrap();
    let row = evaluate_cfi(&frames, &fde, cursor.lookup_ip(), &bases).unwrap();
    assert!(row.ra_sign_state.is_signed());
    // The XOR gives the bits changed by signing this particular address, independent of VA size.
    let mask = Some(signed_lr ^ unsigned_lr);
    assert!(
        cursor
            .step_dwarf(&row, &frames, &stack, &registers, mask)
            .unwrap()
    );
    assert_eq!(cursor.pc(), unsigned_lr);
    assert_eq!(cursor.read_reg(FP, &stack, &registers).unwrap(), saved_fp);
    assert_eq!(cursor.read_reg(SP, &stack, &registers).unwrap(), sp + 16);
}

#[test]
fn plt_entry_recognized_at_each_instruction_and_zero_pc_rejected() {
    // ADRP x16 / LDR x17,[x16] / ADD x16,x16 / BR x17 (Arm A64 PLT).
    let plt = [0x9000_0010u32, 0xf940_0211, 0x9100_0210, 0xd61f_0220];
    let mut bytes = [0u8; 16];
    for (i, insn) in plt.iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&insn.to_le_bytes());
    }
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let memory = SliceMemory::with_byte_order(0x4000, &bytes, order);
        for offset in [0u64, 4, 8, 12] {
            let registers = captured(0x4000 + offset, 0x8000, 0x2000);
            let cursor = Cursor::new(&registers).unwrap();
            assert!(cursor.is_plt_entry(&memory), "offset {offset}");
        }
        // pc == 0 never probes memory at address 0.
        let registers = captured(0, 0x8000, 0x2000);
        let cursor = Cursor::new(&registers).unwrap();
        assert!(!cursor.is_plt_entry(&memory));
        // Unaligned PC is not a PLT entry.
        let registers = captured(0x4002, 0x8000, 0x2000);
        let cursor = Cursor::new(&registers).unwrap();
        assert!(!cursor.is_plt_entry(&memory));
    }
}

#[test]
fn cfa_expression_reads_vg_at_each_vector_length() {
    // DWARF 5 §2.5.1.2 DW_OP_bregx: CFA = VG + 0. AAPCS64 defines VG as the
    // SVE vector length in bytes divided by eight. 16, 32, 64 and 256-byte
    // vectors are the lengths a stopped thread or a core's SVE header reports.
    let expr = [0x92, 0x2e, 0x00];
    let unwind = SliceMemory::new(0x400, &expr);
    let stack = SliceMemory::new(0, &[]);
    for vg in [2u64, 4, 8, 32] {
        struct WithVg {
            base: Registers,
            vg: u64,
        }
        impl RegisterReader for WithVg {
            fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
                if reg == VG {
                    return Ok(self.vg);
                }
                self.base.read_dwarf_reg(reg)
            }
        }
        let registers = WithVg {
            base: captured(0x1000, 0x8000, 0x2004),
            vg,
        };
        let mut cursor = Cursor::new_remote(&registers).unwrap();
        let mut row = CfiRegState::new(LR, 8, false);
        row.cfa = CfaRule::Expression {
            addr: 0x400,
            len: expr.len() as u64,
        };
        assert!(
            cursor
                .step_dwarf(&row, &unwind, &stack, &registers, None)
                .unwrap(),
            "vg {vg}"
        );
        assert_eq!(
            cursor.read_reg(SP, &stack, &registers).unwrap(),
            vg,
            "vg {vg}"
        );
        assert_eq!(cursor.pc(), 0x2004);
    }
}

#[test]
fn streaming_caller_uses_saved_vg_for_its_cfa() {
    // aarch64-saved-vg: model sme_vg's sme_switch and sme_sve_frame FDEs. AADWARF64
    // “Changes in vector length” requires saving VG before SMSTOP.
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut switch = row(SP, 16);
    switch.set_reg_rule(VG, RegRule::Offset(-16)).unwrap();
    // DWARF 5 §2.5.1: breg31 0, bregx VG 0, lit8, mul, plus.
    let expr = [0x8f, 0, 0x92, VG as u8, 0, 0x38, 0x1e, 0x22];
    let unwind = SliceMemory::new(0x400, &expr);
    let mut caller = row(SP, 0);
    caller.cfa = CfaRule::Expression {
        addr: 0x400,
        len: expr.len() as u64,
    };
    caller.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();
    let mut stack = [0; 80];
    stack[..8].copy_from_slice(&8u64.to_le_bytes());
    stack[72..].copy_from_slice(&0x3008u64.to_le_bytes());
    let memory = SliceMemory::new(0x8000, &stack);
    for mut cursor in [
        Cursor::new(&registers).unwrap(),
        Cursor::new_remote(&registers).unwrap(),
    ] {
        assert_eq!(
            cursor.step_dwarf(&switch, &unwind, &memory, &registers, None),
            Ok(true)
        );
        assert_eq!(cursor.location(VG), RegisterLocation::Mem(0x8000));
        let truncated = SliceMemory::new(0x8000, &stack[..7]);
        assert_eq!(
            cursor.step_dwarf(&caller, &unwind, &truncated, &registers, None),
            Err(UnwindError::Invalid)
        );
        assert_eq!(cursor.pc(), 0x2004);
        assert_eq!(
            cursor.step_dwarf(&caller, &unwind, &memory, &registers, None),
            Ok(true)
        );
        assert_eq!(cursor.pc(), 0x3008);
        assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8050));
        assert_eq!(cursor.read_reg(VG, &memory, &registers), Ok(8));

        // DWARF 5 §6.4.1: a register source uses the current frame even
        // when the same row makes the caller's VG unavailable.
        let mut last = row(SP, 0);
        last.set_reg_rule(FP, RegRule::Register(VG)).unwrap();
        last.set_reg_rule(VG, RegRule::Undefined).unwrap();
        last.set_reg_rule(LR, RegRule::Undefined).unwrap();
        assert_eq!(
            cursor.step_dwarf(&last, &unwind, &memory, &registers, None),
            Ok(false)
        );
        assert_eq!(cursor.location(FP), RegisterLocation::Mem(0x8000));
        assert_eq!(cursor.location(VG), RegisterLocation::Null);
    }
}

#[test]
fn integer_rules_follow_an_earlier_simd_spill() {
    // AADWARF64 §4.1: V8 is column 72. Its caller value comes from
    // the previous row even when this row marks V8 undefined.
    const V8: u64 = 72;
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new_remote(&registers).unwrap();
    let bytes = 0x3008_u64.to_le_bytes();
    let stack = SliceMemory::new(0x8000, &bytes);
    let mut spill = row(SP, 16);
    spill.set_reg_rule(V8, RegRule::Offset(-16)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&spill, &stack, &stack, &registers, None),
        Ok(true)
    );

    let mut caller = row(SP, 16);
    caller.set_reg_rule(LR, RegRule::Register(V8)).unwrap();
    caller.set_reg_rule(V8, RegRule::Undefined).unwrap();
    assert_eq!(
        cursor.step_dwarf(&caller, &stack, &stack, &registers, None),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x3008);
}

#[test]
fn unsaved_vectors_keep_only_what_a_call_preserves() {
    // AAPCS64 §6.1.2: the low 64 bits of V8-V15. libunwind cursors keep every register.
    let registers = captured(0x1000, 0x8000, 0x2004);
    let stack = SliceMemory::new(0x8000, &[]);
    let mut leaf = row(SP, 16);
    leaf.set_reg_rule(64 + 17, RegRule::Offset(-16)).unwrap();
    let step = |mut cursor: Cursor, row: &CfiRegState| {
        assert_eq!(
            cursor.step_dwarf(row, &stack, &stack, &registers, None),
            Ok(true)
        );
        [0, 8, 15, 16, 17].map(|v| cursor.fpreg_location(64 + v).unwrap())
    };
    let captured_at = |v, width| (RegisterLocation::Reg(64 + v), width);
    let unknown = (RegisterLocation::Null, 8);
    let saved = (RegisterLocation::Mem(0x8000), 8);
    assert_eq!(
        step(Cursor::new(&registers).unwrap(), &leaf),
        [
            unknown,
            captured_at(8, 8),
            captured_at(15, 8),
            unknown,
            saved
        ]
    );
    assert_eq!(
        step(Cursor::new_remote(&registers).unwrap(), &leaf),
        [
            captured_at(0, 16),
            captured_at(8, 16),
            captured_at(15, 16),
            captured_at(16, 16),
            saved
        ]
    );
    leaf.is_signal_frame = true;
    assert_eq!(
        step(Cursor::new(&registers).unwrap(), &leaf),
        [unknown, unknown, unknown, unknown, saved]
    );
}

#[test]
fn z_spills_cover_the_overlapping_v_registers() {
    // aarch64-z-alias, AADWARF64 §4.1 Note 7. A V alias follows a
    // redirected Z save across a second row.
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new_remote(&registers).unwrap();
    let stack = SliceMemory::new(0x8000, &[]);
    let mut spill = row(SP, 128);
    for i in 8..=15 {
        spill
            .set_reg_rule(96 + i, RegRule::Offset((i as i64 - 16) * 16))
            .unwrap();
    }
    assert_eq!(
        cursor.step_dwarf(&spill, &stack, &stack, &registers, None),
        Ok(true)
    );
    for i in 8..=15 {
        assert_eq!(
            cursor.fpreg_location(64 + i),
            Ok((RegisterLocation::Mem(0x8000 + (i - 8) * 16), 16))
        );
    }
    let mut redirect = row(SP, 16);
    redirect.set_reg_rule(72, RegRule::Register(111)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&redirect, &stack, &stack, &registers, None),
        Ok(true)
    );
    assert_eq!(
        cursor.fpreg_location(72),
        Ok((RegisterLocation::Mem(0x8070), 16))
    );
}

#[test]
fn terminal_undefined_ra_row_commits_fp_locations_and_widths() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new(&registers).unwrap();
    let stack = SliceMemory::new(0x8000, &[]);
    let mut last = row(SP, 16);
    last.set_reg_rule(LR, RegRule::Undefined).unwrap();
    last.set_reg_rule(72, RegRule::Offset(-16)).unwrap(); // V8 saved on stack
    last.set_reg_rule(73, RegRule::Undefined).unwrap(); // V9 undefined
    assert_eq!(
        cursor.step_dwarf(&last, &stack, &stack, &registers, None),
        Ok(false)
    );
    assert_eq!(
        cursor.fpreg_location(72),
        Ok((RegisterLocation::Mem(0x8000), 8))
    );
    assert_eq!(cursor.fpreg_location(73), Ok((RegisterLocation::Null, 8)));
}

#[test]
fn signal_trampoline_wraps_cleanly_at_address_boundaries() {
    // At PC = u64::MAX - 3, the first Linux trampoline word matches mov x8, #139,
    // and checking the second word overflows u64 -> Ok(false), not Err(NoInfo).
    const MOV_X8_RT_SIGRETURN: u32 = 0xd280_1168;
    const SVC_0: u32 = 0xd400_0001;
    let bytes = MOV_X8_RT_SIGRETURN.to_le_bytes();
    let top_mem = SliceMemory::new(u64::MAX - 3, &bytes);
    let regs_top = captured(u64::MAX - 3, 0x8000, 0);
    let cursor_top = Cursor::new(&regs_top).unwrap();
    assert_eq!(cursor_top.try_is_signal_trampoline(&top_mem), Ok(false));

    // At PC = 0, PC is rejected as null -> Ok(false).
    // At PC = 0x1000 with svc #0 and unreadable 0x0ffc: once a trampoline
    // instruction matches, an unreadable adjacent slot returns NoInfo in both
    // explicit queries and stepping so stepping does not fall back to CFI or LR.
    let svc_bytes = SVC_0.to_le_bytes();
    let svc_mem = SliceMemory::new(0x1000, &svc_bytes);
    let regs_svc = captured(0x1000, 0x8000, 0);
    let mut cursor_svc = Cursor::new(&regs_svc).unwrap();
    assert_eq!(
        cursor_svc.try_is_signal_trampoline(&svc_mem),
        Err(UnwindError::NoInfo)
    );
    assert_eq!(
        cursor_svc.try_step_signal(&svc_mem),
        Err(UnwindError::NoInfo)
    );

    // StopUnwind on the adjacent instruction still propagates in both modes.
    struct StopAdjacent;
    impl reunwind_core::MemoryAccess for StopAdjacent {
        fn read_u8(&self, _: u64) -> Result<u8, UnwindError> {
            Err(UnwindError::NoInfo)
        }
        fn read_u16(&self, _: u64) -> Result<u16, UnwindError> {
            Err(UnwindError::NoInfo)
        }
        fn read_u32(&self, _: u64) -> Result<u32, UnwindError> {
            Err(UnwindError::NoInfo)
        }
        fn read_u64(&self, _: u64) -> Result<u64, UnwindError> {
            Err(UnwindError::NoInfo)
        }
        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
            if addr == 0x1000 && buf.len() == 4 {
                buf.copy_from_slice(&SVC_0.to_le_bytes());
                Ok(())
            } else {
                Err(UnwindError::StopUnwind)
            }
        }
    }
    assert_eq!(
        cursor_svc.try_is_signal_trampoline(&StopAdjacent),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!(
        cursor_svc.try_step_signal(&StopAdjacent),
        Err(UnwindError::StopUnwind)
    );
}

#[test]
fn dw_op_aarch64_sign_delegates_through_frame_registers_or_fails_cleanly() {
    use reunwind_arch_aarch64::AArch64SignKey;

    struct MockSigner(Registers);
    impl RegisterReader for MockSigner {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            self.0.read_dwarf_reg(reg)
        }

        fn aarch64_sign(
            &self,
            key: AArch64SignKey,
            addr: u64,
            salt: u64,
        ) -> Result<u64, UnwindError> {
            if (key, addr, salt) == (AArch64SignKey::InstructionA, 0x1122_3344, 0x8000) {
                Ok(0xaa55_0000_1122_3344)
            } else {
                Err(UnwindError::Invalid)
            }
        }
    }

    // DWARF 5 §7.7.1 + AADWARF64 §4.5: push salt (x20), push addr (x21),
    // DW_OP_AARCH64_operation (0xea), DW_SUB_OP_AARCH64_sign (0x00), Key IA (0x00).
    let expr = [0x84, 0x00, 0x85, 0x00, 0xea, 0x00, 0x00];
    let unwind = SliceMemory::new(0x400, &expr);
    let stack = SliceMemory::new(0x8000, &[]);
    let mut regs = captured(0x1000, 0x8000, 0x2004);
    regs.0[20] = 0x8000;
    regs.0[21] = 0x1122_3344;
    let mut frame = row(SP, 16);
    frame
        .set_reg_rule(
            19,
            RegRule::ValExpression {
                addr: 0x400,
                len: expr.len() as u64,
            },
        )
        .unwrap();

    // Default RegisterReader returns BadVersion without mutating cursor state.
    let mut unsigned_cursor = Cursor::new(&regs).unwrap();
    assert_eq!(
        unsigned_cursor.step_dwarf(&frame, &unwind, &stack, &regs, None),
        Err(UnwindError::BadVersion)
    );
    assert_eq!(unsigned_cursor.pc(), 0x1000);
    assert_eq!(unsigned_cursor.read_reg(SP, &stack, &regs), Ok(0x8000));

    // Custom RegisterReader implementing aarch64_sign supplies the signed value.
    let signer = MockSigner(regs);
    let mut signed_cursor = Cursor::new(&signer).unwrap();
    assert_eq!(
        signed_cursor.step_dwarf(&frame, &unwind, &stack, &signer, None),
        Ok(true)
    );
    assert_eq!(signed_cursor.pc(), 0x2004);
    assert_eq!(
        signed_cursor.read_reg(19, &stack, &signer),
        Ok(0xaa55_0000_1122_3344)
    );
}
