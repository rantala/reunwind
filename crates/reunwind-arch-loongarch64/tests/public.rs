// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_loongarch64::{CFA, Cursor, PC, RA, SP, dwarf_step_result};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation};

#[test]
fn public_ip_alias_and_pc_slot_survive_a_return_independently() {
    let capture = core::array::from_fn::<_, 34, _>(|r| 0x1000 + r as u64);
    let mut cursor = Cursor::new(capture[PC as usize], capture[SP as usize]);
    let stack_bytes = 0x2200u64.to_le_bytes();
    let stack = SliceMemory::new(cursor.sp() + 8, &stack_bytes);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 16,
    };
    row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    // Public R3/CFA read the computed CFA, even when R3 itself has a spill.
    row.set_reg_rule(SP, RegRule::Offset(-16)).unwrap();
    assert!(cursor.set_eh_reg(4, 0xabab));
    assert!(!cursor.set_eh_reg(3, 0xff));
    assert_eq!(cursor.save_location(SP), RegisterLocation::Reg(3));
    assert_eq!(
        cursor.step_dwarf_remote(&row, &stack, &stack, &capture),
        Ok(true)
    );

    let read = |reg| cursor.read_public_reg(reg, &stack, &capture);
    assert_eq!(read(RA), Ok(0x2200));
    assert_eq!(
        cursor.read_reg(RA, &stack, &capture),
        Err(UnwindError::BadReg)
    );
    assert_eq!(read(PC), Ok(capture[PC as usize]));
    assert_eq!(read(SP), Ok(capture[SP as usize] + 16));
    assert_eq!(read(CFA), read(SP));
    assert_eq!(read(32), Err(UnwindError::BadReg));
    assert_eq!(
        cursor.save_location(SP),
        RegisterLocation::Mem(capture[SP as usize])
    );
    assert_eq!(cursor.save_location(CFA), RegisterLocation::Null);
    assert_eq!(
        cursor.save_location(RA),
        RegisterLocation::Mem(capture[SP as usize] + 8)
    );
    assert_eq!(cursor.save_location(PC), RegisterLocation::Reg(PC as i32));
    assert_eq!(read(4), Ok(0xabab));
    assert_eq!(cursor.save_location(4), RegisterLocation::Reg(4));
    for r in [0, 21, 22, 31] {
        assert_eq!(read(r), Ok(capture[r as usize]));
        assert_eq!(cursor.save_location(r), RegisterLocation::Reg(r as i32));
    }
}

#[test]
fn register_sources_use_the_architectural_zero_and_current_sp() {
    // A perf sample need not contain r0, and a public SP slot can describe
    // a spill rather than the CFA that register rules must use.
    let mut cursor = Cursor::new(0x1100, 0x8000);
    let regs = [0u64; 0];
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&0xdeadu64.to_le_bytes());
    bytes[8..16].copy_from_slice(&0x2200u64.to_le_bytes());
    bytes[24..].copy_from_slice(&0x3300u64.to_le_bytes());
    let stack = SliceMemory::new(0x8000, &bytes);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 16,
    };
    row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    row.set_reg_rule(SP, RegRule::Offset(-16)).unwrap();
    assert_eq!(
        cursor.step_dwarf_remote(&row, &stack, &stack, &regs),
        Ok(true)
    );
    assert_eq!(cursor.save_location(SP), RegisterLocation::Mem(0x8000));
    assert_eq!(cursor.save_location(0), RegisterLocation::Reg(0));
    row.set_reg_rule(22, RegRule::Register(0)).unwrap();
    row.set_reg_rule(23, RegRule::Register(SP)).unwrap();
    assert_eq!(
        cursor.step_dwarf_remote(&row, &stack, &stack, &regs),
        Ok(true)
    );
    assert_eq!(cursor.read_public_reg(22, &stack, &regs), Ok(0));
    assert_eq!(cursor.read_public_reg(23, &stack, &regs), Ok(0x8010));
    assert_eq!(cursor.sp(), 0x8020);
}

#[test]
fn misaligned_ordinary_callers_are_rejected() {
    // misaligned-ip
    let empty = SliceMemory::new(0, &[]);
    let regs = [0u64; 34];
    for (pc, signal, expected) in [
        (0x2200, false, Ok(true)),
        (0x2201, false, Err(UnwindError::InvalidIp)),
        (0x2202, false, Err(UnwindError::InvalidIp)),
        (0x2202, true, Ok(true)),
    ] {
        let mut cursor = Cursor::new(0x1100, 0x8000);
        let mut row = CfiRegState::new(RA, 8, signal);
        row.cfa = CfaRule::RegisterOffset {
            reg: SP,
            offset: 0x2200,
        };
        row.set_reg_rule(RA, RegRule::ValOffset(pc - 0xa200))
            .unwrap();
        let result = cursor.step_dwarf_remote(&row, &empty, &empty, &regs);
        assert_eq!(result, expected, "{pc:#x}");
        assert_eq!(dwarf_step_result(result), expected);
        if expected.is_err() {
            assert_eq!((cursor.pc(), cursor.sp()), (0x1100, 0x8000));
        }
    }
}

#[test]
fn a_return_address_in_an_fp_register_ends_a_remote_walk() {
    // LoongArch DWARF ABI, "DWARF Register Numbers": f24 is column 56. The first row spills it
    // and the second returns through it.
    let stack = 0x3300u64.to_le_bytes();
    let memory = SliceMemory::new(0x8000, &stack);
    let mut regs = [0u64; 34];
    regs[RA as usize] = 0x2200;
    let mut cursor = Cursor::new(0x1100, 0x8000);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 8 };
    row.set_reg_rule(56, RegRule::Offset(-8)).unwrap();
    assert_eq!(
        cursor.step_dwarf_remote(&row, &memory, &memory, &regs),
        Ok(true)
    );
    row.set_reg_rule(RA, RegRule::Register(56)).unwrap();
    assert_eq!(
        cursor.step_dwarf_remote(&row, &memory, &memory, &regs),
        Ok(false)
    );
}

#[test]
fn public_leaf_ip_is_writable_but_cannot_be_consumed_twice() {
    let mut regs = [0; 34];
    regs[RA as usize] = 0x2200;
    let mut cursor = Cursor::new(0x1100, 0x8100);
    let empty = SliceMemory::new(0, &[]);
    assert_eq!(
        cursor.step_without_info_public(Some(0x1100), &empty, &regs),
        Ok(true)
    );
    assert_eq!(cursor.save_location(RA), RegisterLocation::Reg(1));
    assert_eq!(cursor.read_public_reg(RA, &empty, &regs), Ok(0x2200));
    assert_eq!(cursor.read_reg(RA, &empty, &regs), Err(UnwindError::BadReg));
    assert_eq!(
        cursor.step_without_info_public(Some(0x2200), &empty, &regs),
        Ok(false)
    );
    assert_eq!(cursor.save_location(RA), RegisterLocation::Reg(1));
}

#[test]
fn missing_cfi_keeps_the_last_frame_and_capture_lookup_respects_init_flags() {
    let mut cursor = Cursor::new(0x1100, 0x8100);
    assert_eq!(cursor.lookup_ip(), 0x1100);
    cursor.set_activation(false);
    assert_eq!(cursor.step_lookup_ip(), 0x10ff);
    cursor.set_activation(true);
    assert_eq!(cursor.step_lookup_ip(), 0x1100);
    let empty = SliceMemory::new(0, &[]);
    assert_eq!(cursor.step_without_info_remote(&empty, &[0; 0]), Ok(false));
    assert_eq!((cursor.pc(), cursor.sp()), (0x1100, 0x8100));
    assert_eq!(cursor.save_location(RA), RegisterLocation::Reg(1));
}

#[test]
fn signal_cfi_with_return_column_zero_restores_pc_sp_and_ra() {
    // Shape of Linux arch/loongarch/vdso/sigreturn.S (__vdso_rt_sigreturn):
    // .cfi_signal_frame, .cfi_return_column 0, CFA = sp + 304 (sigcontext),
    // sc_pc at CFA + 0, sc_regs[1] ($ra) at CFA + 16, sc_regs[3] ($sp) at CFA + 32.
    let mut sc = vec![0u8; 32 + 32 * 8];
    sc[0..8].copy_from_slice(&0x3100_u64.to_le_bytes()); // sc_pc
    sc[16..24].copy_from_slice(&0x4200_u64.to_le_bytes()); // sc_regs[1] ($ra)
    sc[32..40].copy_from_slice(&0x9000_u64.to_le_bytes()); // sc_regs[3] ($sp)
    let mem = SliceMemory::new(0x8000 + 304, &sc);
    let regs = [0u64; 34];

    let mut sig_row = CfiRegState::new(0, 8, true);
    sig_row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 304,
    };
    sig_row.set_reg_rule(0, RegRule::Offset(0)).unwrap();
    sig_row.set_reg_rule(RA, RegRule::Offset(16)).unwrap();
    sig_row.set_reg_rule(SP, RegRule::Offset(32)).unwrap();

    // Both step_dwarf_remote (public ABI) and step_dwarf (standalone) must restore
    // interrupted PC, SP and $ra without clobbering $r0, allowing an interrupted
    // leaf frame to step to its caller via the restored $ra.
    for public_abi in [true, false] {
        let mut cursor = Cursor::new(0x2000, 0x8000);
        let stepped = if public_abi {
            cursor.step_dwarf_remote(&sig_row, &mem, &mem, &regs)
        } else {
            cursor.step_dwarf(&sig_row, &mem, &mem, &regs)
        };
        assert_eq!(stepped, Ok(true));
        assert_eq!(cursor.pc(), 0x3100);
        assert_eq!(cursor.lookup_ip(), 0x3100);
        assert_eq!(cursor.sp(), 0x9000);
        assert_eq!(cursor.read_reg(0, &mem, &regs), Ok(0));
        assert_eq!(cursor.read_reg(RA, &mem, &regs), Ok(0x4200));
        assert_eq!(
            cursor.save_location(PC),
            RegisterLocation::Mem(0x8000 + 304)
        );
        if public_abi {
            assert_eq!(
                cursor.save_location(RA),
                RegisterLocation::Mem(0x8000 + 304)
            );
            assert_eq!(cursor.save_location(0), RegisterLocation::Reg(0));
        }
        assert_eq!(
            cursor.link_location(),
            RegisterLocation::Mem(0x8000 + 304 + 16)
        );

        let mut leaf = CfiRegState::new(RA, 8, false);
        leaf.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
        let stepped = if public_abi {
            cursor.step_dwarf_remote(&leaf, &mem, &mem, &regs)
        } else {
            cursor.step_dwarf(&leaf, &mem, &mem, &regs)
        };
        assert_eq!(stepped, Ok(true));
        assert_eq!((cursor.pc(), cursor.sp()), (0x4200, 0x9000));
    }
}

#[test]
fn non_fp_prologue_scan_does_not_leak_fp_spill_into_later_dwarf_steps() {
    // ADDI.D sp,sp,-16; ST.D ra,sp,0; FST.D fs0,sp,8
    let mut code_and_stack = vec![0u8; 0x100];
    for (slot, insn) in [0x02ff_c063u32, 0x29c0_0061, 0x2bc0_2078]
        .into_iter()
        .enumerate()
    {
        code_and_stack[slot * 4..slot * 4 + 4].copy_from_slice(&insn.to_le_bytes());
    }
    // Frame 0 at SP = 0x1080: saved RA = 0x2200 at [0x1080], saved fs0 = 0x4400 at [0x1088].
    code_and_stack[0x80..0x88].copy_from_slice(&0x2200_u64.to_le_bytes());
    code_and_stack[0x88..0x90].copy_from_slice(&0x4400_u64.to_le_bytes());
    let mem = SliceMemory::new(0x1000, &code_and_stack);
    let regs = [0u64; 34];

    let mut cursor = Cursor::new(0x100c, 0x1080);
    assert_eq!(
        cursor.step_without_info_public(Some(0x1000), &mem, &regs),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x2200, 0x1090));

    // A later DWARF row referencing f24 (column 56) as RA must end the walk cleanly
    // instead of reading frame 0's stale fs0 stack slot, even on native loongarch64 hosts.
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    row.set_reg_rule(RA, RegRule::Register(56)).unwrap();
    assert_eq!(cursor.step_dwarf_remote(&row, &mem, &mem, &regs), Ok(false));
}
