// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_arm::{Cursor, FP, LR, PC, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{
    CfaRule, CfiRegState, PointerBases, RegRule, RegisterLocation, RegisterReader, evaluate_cfi,
    parse_fde,
};

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64, lr: u64) -> Registers {
    let mut regs = Registers([0; PC as usize + 1]);
    for (index, value) in regs.0.iter_mut().enumerate() {
        *value = 0x100 + index as u64;
    }
    regs.0[PC as usize] = pc;
    regs.0[SP as usize] = sp;
    regs.0[LR as usize] = lr;
    regs
}

fn row(cfa_reg: u64, offset: i64) -> CfiRegState {
    // AADWARF32 §4.5: CIEs name r14 as the return address column; addresses are 4 bytes.
    let mut row = CfiRegState::new(LR, 4, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: cfa_reg,
        offset,
    };
    row
}

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

#[test]
fn leaf_unwinds_from_live_lr_then_from_caller_stack() {
    let registers = captured(0x1000, 0x8000, 0x2005);
    let mut cursor = Cursor::new(&registers).unwrap();
    // The 32-bit slots end the readable memory, so a 64-bit read of the last one would fail.
    let stack = words(&[0x9000, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);

    let leaf = row(SP, 0);
    assert_eq!(cursor.lookup_ip(), 0x1000);
    assert!(
        cursor
            .step_dwarf(&leaf, &memory, &memory, &registers)
            .unwrap()
    );
    // A Thumb return address keeps its interworking bit, and the lookup lands inside the BL.
    assert_eq!(cursor.pc(), 0x2005);
    assert_eq!(cursor.lookup_ip(), 0x2003);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8000);
    assert_eq!(cursor.read_reg(PC, &memory, &registers).unwrap(), 0x2005);
    assert_eq!(cursor.location(LR), RegisterLocation::Null);

    let mut caller = row(SP, 8);
    caller.set_reg_rule(FP, RegRule::Offset(-8)).unwrap();
    caller.set_reg_rule(LR, RegRule::Offset(-4)).unwrap();
    assert!(
        cursor
            .step_dwarf(&caller, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.lookup_ip(), 0x3007);
    assert_eq!(cursor.read_reg(FP, &memory, &registers).unwrap(), 0x9000);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8008);

    caller.set_reg_rule(LR, RegRule::Undefined).unwrap();
    assert!(
        !cursor
            .step_dwarf(&caller, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
    assert!(
        !cursor
            .step_dwarf(&caller, &memory, &memory, &registers)
            .unwrap()
    );
}

#[test]
fn aapcs_callee_saved_registers_default_to_same_value() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new(&registers).unwrap();
    let memory = SliceMemory::new(0, &[]);
    assert!(
        cursor
            .step_dwarf(&row(SP, 0), &memory, &memory, &registers)
            .unwrap()
    );
    // AAPCS32 §6.1.1 and AADWARF32 §4.5: r4-r11 are preserved, r0-r3 and r12 are not.
    for reg in 4..=11 {
        assert_eq!(cursor.location(reg), RegisterLocation::Reg(reg as i32));
        assert_eq!(cursor.read_reg(reg, &memory, &registers), Ok(0x100 + reg));
    }
    for reg in [0, 1, 2, 3, 12, LR] {
        assert_eq!(cursor.location(reg), RegisterLocation::Null);
        assert_eq!(
            cursor.read_reg(reg, &memory, &registers),
            Err(UnwindError::BadReg)
        );
    }
    assert_eq!(cursor.location(16), RegisterLocation::Null);
    assert_eq!(cursor.location(u64::MAX), RegisterLocation::Null);
}

#[test]
fn thumb_activation_is_looked_up_at_the_exact_instruction() {
    let registers = captured(0x1001, 0x8000, 0x2004);
    let cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.pc(), 0x1001);
    assert_eq!(cursor.lookup_ip(), 0x1000);
}

#[test]
fn register_values_are_32_bits_wide() {
    let mut registers = captured(0x1_0000_1000, 0x1_0000_8000, 0xffff_ffff_0000_2004);
    registers.0[4] = 0xabcd_0000_0444;
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.lookup_ip(), 0x1000);
    let memory = SliceMemory::new(0, &[]);
    assert_eq!(cursor.read_reg(4, &memory, &registers), Ok(0x444));
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8000));
    assert!(
        cursor
            .step_dwarf(&row(SP, -8), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x2004);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x7ff8));
}

#[test]
fn signal_row_restores_pc_from_its_column_and_keeps_lr() {
    // glibc's Arm `__default_rt_sa_restorer` CFI: CFA = sp, r0-r15 at CFA + 160 + 4n.
    let mut frame = vec![0; 160];
    let mut gprs = [0u32; 16];
    for (index, value) in gprs.iter_mut().enumerate() {
        *value = 0x5000 + index as u32;
    }
    gprs[SP as usize] = 0x9000;
    gprs[LR as usize] = 0x4005;
    gprs[PC as usize] = 0x3002;
    frame.extend(words(&gprs));
    let memory = SliceMemory::new(0x8000, &frame);

    let registers = captured(0x7000, 0x8000, 0x6000);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut row = row(SP, 0);
    row.is_signal_frame = true;
    for reg in 0..=PC {
        row.set_reg_rule(reg, RegRule::Offset(160 + 4 * reg as i64))
            .unwrap();
    }
    assert!(
        cursor
            .step_dwarf(&row, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3002);
    // The interrupted instruction is an activation address.
    assert_eq!(cursor.lookup_ip(), 0x3002);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x9000));
    assert_eq!(cursor.read_reg(LR, &memory, &registers), Ok(0x4005));
    assert_eq!(cursor.read_reg(0, &memory, &registers), Ok(0x5000));
    assert_eq!(cursor.read_reg(12, &memory, &registers), Ok(0x500c));
}

#[test]
fn saved_lr_must_fit_the_arm_address_space() {
    let bytes = 0x3001u32.to_le_bytes();
    for (sp, expected) in [
        (0xffff_fffc, Ok(true)),
        (0xffff_fffe, Err(UnwindError::BadFrame)),
    ] {
        let regs = captured(0x1000, sp, 0x2000);
        let mut cursor = Cursor::new(&regs).unwrap();
        let memory = SliceMemory::new(sp, &bytes);
        let mut frame = row(SP, 0);
        frame.set_reg_rule(LR, RegRule::Offset(0)).unwrap();
        assert_eq!(cursor.step_dwarf(&frame, &memory, &memory, &regs), expected);
        assert_eq!(cursor.pc(), if expected.is_ok() { 0x3001 } else { 0x1000 });
    }
}

#[test]
fn unsupported_rows_are_bad_frames_and_keep_the_cursor() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new(&registers).unwrap();
    let memory = SliceMemory::new(0, &[]);

    // AADWARF32 §4.1 numbers only r0-r15 as integer registers.
    let mut bad_column = row(SP, 0);
    bad_column.return_addr_reg = 16;
    // Arm is ILP32, so a row decoded for 8-byte addresses is not an Arm row.
    let mut bad_size = row(SP, 0);
    bad_size.addr_size = 8;
    for bad in [bad_column, bad_size] {
        assert_eq!(
            cursor.step_dwarf(&bad, &memory, &memory, &registers),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(cursor.pc(), 0x1000);
        assert_eq!(cursor.lookup_ip(), 0x1000);
    }

    // A read error leaves the cursor unchanged as well.
    let mut unreadable = row(SP, 8);
    unreadable.set_reg_rule(LR, RegRule::Offset(-4)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&unreadable, &memory, &memory, &registers),
        Err(UnwindError::Invalid)
    );
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.read_reg(LR, &memory, &registers), Ok(0x2004));

    // A step that moves neither PC nor SP would loop forever.
    for lr in [0x2004, 0x2005] {
        let registers = captured(0x2004, 0x8000, lr);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert_eq!(
            cursor.step_dwarf(&row(SP, 0), &memory, &memory, &registers),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(cursor.pc(), 0x2004);
    }
}

/// A 32-bit `.eh_frame` with one CIE and one FDE (DWARF 5 §6.4.1, LSB Core 5.0 §10.6.1) for a
/// Thumb function at 0x2000 whose first instruction is `push.w {r11, lr}` (4 bytes).
fn eh_frame(base: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    // CIE: length, CIE_id 0, version 1, "zR", code align 2, data align -4, return column r14,
    // augmentation data (FDE encoding DW_EH_PE_pcrel | DW_EH_PE_sdata4), DW_CFA_def_cfa r13, 0.
    bytes.extend(16u32.to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.extend([1, b'z', b'R', 0, 2, 0x7c, 14, 1, 0x1b, 0x0c, 13, 0]);
    // FDE: length, CIE_pointer, pc_begin (pcrel), pc_range, no augmentation data.
    bytes.extend(20u32.to_le_bytes());
    bytes.extend(24u32.to_le_bytes());
    let pc_begin = 0x2000_i64 - (base as i64 + 28);
    bytes.extend((pc_begin as i32).to_le_bytes());
    bytes.extend(0x20u32.to_le_bytes());
    // DW_CFA_advance_loc 2 (x2), DW_CFA_def_cfa_offset 8, DW_CFA_offset r14 1 (x-4),
    // DW_CFA_offset r11 2 (x-4).
    bytes.extend([0, 0x42, 0x0e, 8, 0x8e, 1, 0x8b, 2]);
    bytes.extend(0u32.to_le_bytes());
    bytes
}

#[test]
fn signal_row_can_restore_thumb_state_at_the_same_address() {
    let registers = captured(0x2004, 0x8000, 0x2005);
    let mut cursor = Cursor::new(&registers).unwrap();
    let memory = SliceMemory::new(0, &[]);
    let mut signal = row(SP, 0);
    signal.is_signal_frame = true;
    signal.set_reg_rule(PC, RegRule::Register(LR)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&signal, &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x2005, 0x8000));
    assert!(cursor.is_activation());
}

#[test]
fn steps_with_rows_from_32_bit_cie_and_fde() {
    let base = 0x1_0000;
    let section = eh_frame(base);
    let frames = SliceMemory::new(base, &section);
    let bases = PointerBases {
        addr_size: 4,
        ..PointerBases::default()
    };
    let fde = parse_fde(&frames, base + 20, None, &bases).unwrap();
    assert_eq!((fde.start_ip, fde.end_ip), (0x2000, 0x2020));
    let stack = words(&[0x7777, 0x3001]);
    let memory = SliceMemory::new(0x8000, &stack);

    // At the function entry nothing is saved yet: the live LR is the return address.
    let registers = captured(0x2001, 0x8008, 0x3001);
    let mut cursor = Cursor::new(&registers).unwrap();
    let entry = evaluate_cfi(&frames, &fde, cursor.lookup_ip(), &bases).unwrap();
    assert_eq!(entry.addr_size, 4);
    assert!(
        cursor
            .step_dwarf(&entry, &frames, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3001);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8008));

    let middle = evaluate_cfi(&frames, &fde, 0x2002, &bases).unwrap();
    assert_eq!(middle.cfa, entry.cfa);
    // After the push, r11 and the return address come from the stack.
    let registers = captured(0x2005, 0x8000, 0xdead);
    let mut cursor = Cursor::new(&registers).unwrap();
    let body = evaluate_cfi(&frames, &fde, cursor.lookup_ip(), &bases).unwrap();
    assert!(
        cursor
            .step_dwarf(&body, &frames, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3001);
    assert_eq!(cursor.lookup_ip(), 0x2fff);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8008));
    assert_eq!(cursor.read_reg(FP, &memory, &registers), Ok(0x7777));
    assert_eq!(cursor.location(FP), RegisterLocation::Mem(0x8000));
}

#[test]
fn set_pc_updates_r15_location_for_dwarf_register_rules() {
    let registers = captured(0x1000, 0x8000, 0xdead);
    let mut ctx_words = [0u32; 16];
    ctx_words[SP as usize] = 0x8000;
    ctx_words[LR as usize] = 0xdead;
    ctx_words[PC as usize] = 0x1000;
    let ctx_bytes = words(&ctx_words);
    let memory = SliceMemory::new(0x4000, &ctx_bytes);
    let mut cfi = row(SP, 8);
    cfi.set_reg_rule(LR, RegRule::Register(PC)).unwrap();

    let cases = [
        (
            Cursor::new(&registers).unwrap(),
            RegisterLocation::Val(0x1000),
        ),
        (
            Cursor::new_remote(&registers).unwrap(),
            RegisterLocation::Reg(PC as i32),
        ),
        (
            Cursor::from_context(&memory, 0x4000, None).unwrap(),
            RegisterLocation::Mem(0x4000 + PC * 4),
        ),
    ];
    for (mut cursor, expected_save_loc) in cases {
        assert_eq!(cursor.pc_location(), expected_save_loc);
        cursor.set_pc(0x2220);
        assert_eq!(cursor.location(PC), RegisterLocation::Val(0x2220));
        assert_eq!(cursor.pc_location(), expected_save_loc);
        assert_eq!(
            cursor.step_dwarf(&cfi, &memory, &memory, &registers),
            Ok(true)
        );
        assert_eq!(cursor.pc(), 0x2220);
        assert_eq!(cursor.sp(), 0x8008);
    }

    // Setting PC to zero makes DWARF stepping report terminal end of stack.
    let mut zero = Cursor::new(&registers).unwrap();
    zero.set_pc(0);
    assert_eq!(
        zero.step_dwarf(&cfi, &memory, &memory, &registers),
        Ok(false)
    );
}

#[test]
fn set_pc_feeds_ehabi_lookup() {
    use reunwind_arch_arm::ehabi::IndexTable;

    // Two-entry .ARM.exidx table at 0x6000:
    //   0x1000 -> EXIDX_CANTUNWIND (1)
    //   0x2220 -> inline Su16: vsp += 8 (0x01), finish (0xb0), finish (0xb0) -> 0x8001_b0b0
    let table_addr: u64 = 0x6000;
    let prel31 = |place: u64, target: u64| (target.wrapping_sub(place) as u32) & 0x7fff_ffff;
    let exidx = words(&[
        prel31(table_addr, 0x1000),
        1,
        prel31(table_addr + 8, 0x2220),
        0x8001_b0b0,
    ]);
    let exidx_mem = SliceMemory::new(table_addr, &exidx);
    let table = IndexTable {
        addr: table_addr,
        len: exidx.len() as u64,
    };
    let registers = captured(0x1000, 0x8000, 0x3005);
    let mut cursor = Cursor::new(&registers).unwrap();
    cursor.set_pc(0x2220);
    assert_eq!(
        cursor.step_ehabi(&table, &exidx_mem, &exidx_mem, &registers),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x3005, 0x8008));
}

#[cfg(not(target_os = "freebsd"))]
#[test]
fn set_pc_selects_a_signal_trampoline() {
    // Overriding PC to an Arm EABI rt_sigreturn trampoline lets step_signal
    // recover the interrupted context from SP.
    // Linux arch/arm/kernel/signal.c: `mov r7, #173; swi #0`.
    let mut image = vec![0u8; 0x300];
    let tramp_off = 0x0;
    image[tramp_off..tramp_off + 4].copy_from_slice(&0xe3a0_70ad_u32.to_le_bytes());
    image[tramp_off + 4..tramp_off + 8].copy_from_slice(&0xef00_0000_u32.to_le_bytes());
    // rt_sigframe: siginfo (128 bytes) + ucontext header (32 bytes) + sigcontext core regs at +160.
    let frame_base: u64 = 0x5100;
    let sig_core = (frame_base - 0x5000) as usize + 160;
    image[sig_core + (SP as usize) * 4..sig_core + (SP as usize) * 4 + 4]
        .copy_from_slice(&0x7770_u32.to_le_bytes());
    image[sig_core + (PC as usize) * 4..sig_core + (PC as usize) * 4 + 4]
        .copy_from_slice(&0x4444_u32.to_le_bytes());
    let sig_mem = SliceMemory::new(0x5000, &image);
    let sig_regs = captured(0x1000, frame_base, 0xdead);
    let mut sig_cursor = Cursor::new(&sig_regs).unwrap();
    sig_cursor.set_pc(0x5000);
    assert_eq!(sig_cursor.step_signal(&sig_mem), Ok(true));
    assert_eq!((sig_cursor.pc(), sig_cursor.sp()), (0x4444, 0x7770));
}

#[test]
fn remote_lr_needs_a_fresh_source_even_when_sp_advances() {
    // arm-consumed-lr: recursion may return to the same PC from different slots.
    let regs = captured(0x1000, 0x8000, 0x2005);
    let bytes = words(&[0x2005; 6]);
    let stack = SliceMemory::new(0x8000, &bytes);
    let mut c = Cursor::new_remote(&regs).unwrap();
    let mut r = row(SP, 8);
    assert_eq!(c.step_dwarf(&r, &stack, &stack, &regs), Ok(true));
    assert_eq!(c.step_dwarf(&r, &stack, &stack, &regs), Ok(false));
    assert_eq!((c.pc(), c.sp()), (0x2005, 0x8008));
    r.set_reg_rule(LR, RegRule::Offset(-4)).unwrap();
    for sp in [0x8010, 0x8018] {
        assert_eq!(c.step_dwarf(&r, &stack, &stack, &regs), Ok(true));
        assert_eq!((c.pc(), c.sp()), (0x2005, sp));
        assert_eq!(c.location(LR), RegisterLocation::Mem(sp - 4));
    }
}

#[test]
fn return_addresses_in_no_instruction_set_are_rejected() {
    // misaligned-ip: 0x2002 has neither the Thumb tag nor word alignment.
    let empty = SliceMemory::new(0, &[]);
    for (lr, signal, expected) in [
        (0x2000, false, Ok(true)),
        (0x2003, false, Ok(true)),
        (0x2002, false, Err(UnwindError::InvalidIp)),
        (0x2002, true, Ok(true)),
    ] {
        let registers = captured(0x1000, 0x8000, lr);
        let mut row = row(SP, 8);
        row.is_signal_frame = signal;
        let mut cursor = Cursor::new(&registers).unwrap();
        assert_eq!(
            cursor.step_dwarf(&row, &empty, &empty, &registers),
            expected
        );
        if expected.is_err() {
            assert_eq!((cursor.pc(), cursor.sp()), (0x1000, 0x8000));
        }
        if !signal {
            let mut cursor = Cursor::new(&registers).unwrap();
            assert_eq!(cursor.step_link_register(&empty, &registers), expected);
        }
    }
}

#[test]
fn thumb_tagged_null_return_from_null_activation_ends_walk_cleanly() {
    // An activation at Thumb PC = 1 (fault at 0 with CPSR.T = 1) stepping with SP unchanged
    // and LR = 1 (Thumb-tagged null return) must end the walk (Ok(false)), not BadFrame.
    let registers = captured(1, 0x8000, 1);
    let empty = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    let row = row(SP, 0);
    assert_eq!(
        cursor.step_dwarf(&row, &empty, &empty, &registers),
        Ok(false)
    );
    assert_eq!(cursor.pc(), 1);
    // A second step sees activation == false and pc & !1 == 0, ending immediately.
    assert_eq!(cursor.step_link_register(&empty, &registers), Ok(false));
}
