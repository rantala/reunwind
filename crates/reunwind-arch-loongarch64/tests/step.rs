// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_loongarch64::{Cursor, RA, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule};

fn row(offset: i64) -> CfiRegState {
    // LoongArch DWARF ABI, "CIE" and "CFA": r1 is RA, r3 is SP.
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset };
    row
}

#[test]
fn walk_leaf_then_framed_caller() {
    let mut regs = [0; 32];
    regs[1] = 0x2100;
    regs[22] = 0x8100;
    let mut cursor = Cursor::new(0x1100, 0x8000);
    let stack_bytes = 0x3100_u64.to_le_bytes();
    let stack = SliceMemory::new(0x8008, &stack_bytes);
    assert_eq!(cursor.lookup_ip(), 0x1100);
    assert!(cursor.step_dwarf(&row(0), &stack, &stack, &regs).unwrap());
    assert_eq!((cursor.pc(), cursor.lookup_ip()), (0x2100, 0x20ff));
    assert_eq!(cursor.read_reg(22, &stack, &regs), Ok(0x8100));
    assert_eq!(cursor.read_reg(4, &stack, &regs), Err(UnwindError::BadReg));
    let mut saved = row(16);
    saved.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    assert!(cursor.step_dwarf(&saved, &stack, &stack, &regs).unwrap());
    assert_eq!((cursor.pc(), cursor.sp()), (0x3100, 0x8010));
    assert!(!cursor.step_dwarf(&row(0), &stack, &stack, &regs).unwrap());
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn a_failed_step_can_be_retried_with_the_missing_stack_word() {
    let regs = [0; 32];
    let mut cursor = Cursor::new(0x1100, 0x8000);
    let mut saved = row(16);
    saved.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    let empty = SliceMemory::new(0, &[]);
    assert_eq!(
        cursor.step_dwarf(&saved, &empty, &empty, &regs),
        Err(UnwindError::Invalid)
    );
    assert_eq!((cursor.lookup_ip(), cursor.sp()), (0x1100, 0x8000));
    let bytes = 0x2200_u64.to_le_bytes();
    let stack = SliceMemory::new(0x8008, &bytes);
    assert!(cursor.step_dwarf(&saved, &empty, &stack, &regs).unwrap());
    assert_eq!(cursor.pc(), 0x2200);
}

#[test]
fn cfi_uses_dwarf_numbers_and_current_frame_registers() {
    let mut regs = [0; 32];
    regs[0] = 0xdead;
    regs[22] = 0x8100;
    let mut cursor = Cursor::new(0x1100, 0x8000);
    let memory = SliceMemory::new(0, &[]);
    assert_eq!(cursor.read_reg(0, &memory, &regs), Ok(0));
    let mut frame = row(16);
    // libunwind-loongarch64.h numbers PC 33, which is f1 in DWARF.
    frame.cfa = CfaRule::RegisterOffset { reg: 33, offset: 0 };
    assert_eq!(
        cursor.step_dwarf(&frame, &memory, &memory, &regs),
        Err(UnwindError::BadReg)
    );
    frame.cfa = CfaRule::RegisterOffset { reg: 22, offset: 0 };
    // dw-cfa-register-current-frame (DWARF 5 §6.4.1).
    frame.set_reg_rule(RA, RegRule::Register(22)).unwrap();
    frame.set_reg_rule(22, RegRule::ValOffset(32)).unwrap();
    assert!(cursor.step_dwarf(&frame, &memory, &memory, &regs).unwrap());
    assert_eq!((cursor.pc(), cursor.sp()), (0x8100, 0x8100));
    assert_eq!(cursor.read_reg(22, &memory, &regs), Ok(0x8120));
}

#[test]
fn reject_invalid_rows_and_nonadvancing_frames() {
    let mut regs = [0; 32];
    regs[1] = 0x1100;
    let mut cursor = Cursor::new(0x1100, 0x8000);
    let mem = SliceMemory::new(0, &[]);
    let mut wrong_width = row(16);
    wrong_width.addr_size = 4;
    let mut wrong_ra = row(16);
    wrong_ra.return_addr_reg = 33;
    for invalid in [wrong_width, wrong_ra, row(0)] {
        assert_eq!(
            cursor.step_dwarf(&invalid, &mem, &mem, &regs),
            Err(UnwindError::BadFrame)
        );
        assert_eq!((cursor.lookup_ip(), cursor.sp()), (0x1100, 0x8000));
    }
}
