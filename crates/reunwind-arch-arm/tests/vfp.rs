// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_arm::{Cursor, LR, PC, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterReader};

// AADWARF32 §4.1: D8 aliases legacy words S16 and S17. D16 has no S-register aliases.
const S16: u64 = 80;
const S17: u64 = 81;
const D8: u64 = 264;
const D16: u64 = 272;

struct Sample;

impl RegisterReader for Sample {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        match reg {
            PC => Ok(0x1000),
            SP => Ok(0x8000),
            LR => Ok(0x2001),
            D16 => Ok(0x1122_3344_5566_7788),
            _ => Err(UnwindError::BadReg),
        }
    }
}

fn row(offset: i64) -> CfiRegState {
    // AADWARF32 §4.4 and §4.5: SP defines the CFA and LR is the return column.
    let mut row = CfiRegState::new(LR, 4, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset };
    row
}

#[test]
fn core_registers_use_the_current_frame_vfp_words() {
    let stack = [0x1234_5678u32, 0x3001].map(u32::to_le_bytes);
    let memory = SliceMemory::new(0x8000, stack.as_flattened());
    let mut cursor = Cursor::new(&Sample).unwrap();
    let mut leaf = row(8);
    leaf.set_reg_rule(D8, RegRule::Offset(-8)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&leaf, &memory, &memory, &Sample),
        Ok(true)
    );

    let mut caller = row(0);
    caller.set_reg_rule(LR, RegRule::Register(S17)).unwrap();
    caller.set_reg_rule(4, RegRule::Register(S16)).unwrap();
    caller.set_reg_rule(D8, RegRule::Undefined).unwrap();
    assert_eq!(
        cursor.step_dwarf(&caller, &memory, &memory, &Sample),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x3001);
    assert_eq!(cursor.read_reg(4, &memory, &Sample), Ok(0x1234_5678));
    assert_eq!(
        cursor.location(4),
        reunwind_dwarf::RegisterLocation::Mem(0x8000)
    );
}

#[test]
fn unavailable_vfp_word_only_blocks_required_core_registers() {
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new_remote(&Sample).unwrap();
    let mut caller = row(8);
    // arm-vfp-register-source: the sample lacks D8, but LR and SP are available.
    caller.set_reg_rule(0, RegRule::Register(S16)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&caller, &memory, &memory, &Sample),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x2001, 0x8008));
    assert_eq!(cursor.location(0), reunwind_dwarf::RegisterLocation::Null);

    for (reg, signal) in [(SP, false), (PC, true)] {
        let mut cursor = Cursor::new_remote(&Sample).unwrap();
        let mut caller = row(8);
        caller.is_signal_frame = signal;
        caller.set_reg_rule(reg, RegRule::Register(S16)).unwrap();
        assert_eq!(
            cursor.step_dwarf(&caller, &memory, &memory, &Sample),
            Err(UnwindError::BadReg)
        );
        assert_eq!((cursor.pc(), cursor.sp()), (0x1000, 0x8000));
    }
}

#[test]
fn missing_vfp_return_address_does_not_consume_the_frame() {
    let mut cursor = Cursor::new_remote(&Sample).unwrap();
    let memory = SliceMemory::new(0, &[]);
    let mut caller = row(0);
    caller.set_reg_rule(LR, RegRule::Register(S16)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&caller, &memory, &memory, &Sample),
        Err(UnwindError::BadReg)
    );
    assert_eq!(cursor.pc(), 0x1000);
}

#[test]
fn required_s0_must_be_present_after_a_signal_or_undefined_d0() {
    // Linux asm/sigcontext.h, just the integer registers and CPSR.
    let mut core = [0u32; 17];
    core[PC as usize] = 0x3000;
    core[SP as usize] = 0x9000;
    let bytes = core.map(u32::to_le_bytes);
    let signal = reunwind_arch_arm::signal::SignalContext {
        ucontext: 0x8000,
        realtime: true,
    };
    let memory = SliceMemory::new(signal.core_registers().unwrap(), bytes.as_flattened());
    for via_signal in [false, true] {
        let mut cursor = Cursor::new_remote(&Sample).unwrap();
        if via_signal {
            assert_eq!(cursor.step_signal_context(&memory, signal), Ok(true));
        } else {
            let mut first = row(8);
            first.set_reg_rule(256, RegRule::Undefined).unwrap(); // AADWARF32 §4.1 D0
            assert_eq!(
                cursor.step_dwarf(&first, &memory, &memory, &Sample),
                Ok(true)
            );
        }
        let before = (cursor.pc(), cursor.sp(), cursor.pc_location());
        let mut caller = row(8);
        caller.set_reg_rule(LR, RegRule::Register(64)).unwrap(); // AADWARF32 §4.1 S0
        assert_eq!(
            cursor.step_dwarf(&caller, &memory, &memory, &Sample),
            Err(UnwindError::BadReg)
        );
        assert_eq!((cursor.pc(), cursor.sp(), cursor.pc_location()), before);
    }
}

#[test]
fn legacy_d8_uses_both_32_bit_save_locations() {
    let mut cursor = Cursor::new(&Sample).unwrap();
    let stack = [0xaabb_ccddu32, 0xdead_beef, 0x1122_3344].map(u32::to_le_bytes);
    let memory = SliceMemory::new(0x8000, stack.as_flattened());
    let mut row = row(12);
    row.set_reg_rule(S16, RegRule::Offset(-12)).unwrap();
    row.set_reg_rule(S17, RegRule::Offset(-4)).unwrap();

    assert_eq!(cursor.step_dwarf(&row, &memory, &memory, &Sample), Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (0x2001, 0x800c));
    assert_eq!(
        cursor.read_reg(D8, &memory, &Sample),
        Ok(0x1122_3344_aabb_ccdd)
    );
    assert_eq!(cursor.read_reg(S16, &memory, &Sample), Ok(0xaabb_ccdd));
    assert_eq!(cursor.read_reg(S17, &memory, &Sample), Ok(0x1122_3344));
}

#[test]
fn modern_d_registers_use_their_full_64_bit_save_locations() {
    let mut cursor = Cursor::new(&Sample).unwrap();
    let stack = [0x1122_3344_aabb_ccddu64, 0xfedc_ba98_7654_3210].map(u64::to_le_bytes);
    let memory = SliceMemory::new(0x8000, stack.as_flattened());
    let mut row = row(16);
    row.set_reg_rule(S16, RegRule::Offset(-8)).unwrap();
    row.set_reg_rule(D8, RegRule::Offset(-16)).unwrap();
    row.set_reg_rule(D16, RegRule::Offset(-8)).unwrap();

    assert_eq!(cursor.step_dwarf(&row, &memory, &memory, &Sample), Ok(true));
    assert_eq!(
        cursor.read_reg(D8, &memory, &Sample),
        Ok(0x1122_3344_aabb_ccdd)
    );
    assert_eq!(
        cursor.read_reg(D16, &memory, &Sample),
        Ok(0xfedc_ba98_7654_3210)
    );
    assert_eq!(cursor.read_reg(S17, &memory, &Sample), Ok(0x1122_3344));
}

#[test]
fn legacy_rule_updates_one_half_of_a_previously_recovered_d_register() {
    let mut cursor = Cursor::new(&Sample).unwrap();
    let stack = [0xaabb_ccddu32, 0x3001].map(u32::to_le_bytes);
    let memory = SliceMemory::new(0x8000, stack.as_flattened());
    let mut leaf = row(0);
    leaf.set_reg_rule(D8, RegRule::Register(D16)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&leaf, &memory, &memory, &Sample),
        Ok(true)
    );
    assert_eq!(
        cursor.read_reg(D8, &memory, &Sample),
        Ok(0x1122_3344_5566_7788)
    );

    let mut caller = row(8);
    caller.set_reg_rule(S16, RegRule::Offset(-8)).unwrap();
    caller.set_reg_rule(LR, RegRule::Offset(-4)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&caller, &memory, &memory, &Sample),
        Ok(true)
    );
    assert_eq!(
        cursor.read_reg(D8, &memory, &Sample),
        Ok(0x1122_3344_aabb_ccdd)
    );
}

#[test]
fn undefined_legacy_word_makes_the_whole_d_register_unavailable() {
    let mut cursor = Cursor::new(&Sample).unwrap();
    let stack = 0xaabb_ccddu32.to_le_bytes();
    let memory = SliceMemory::new(0x8000, &stack);
    let mut row = row(4);
    row.set_reg_rule(S16, RegRule::Offset(-4)).unwrap();
    row.set_reg_rule(S17, RegRule::Undefined).unwrap();

    assert_eq!(cursor.step_dwarf(&row, &memory, &memory, &Sample), Ok(true));
    assert_eq!(cursor.read_reg(S16, &memory, &Sample), Ok(0xaabb_ccdd));
    assert_eq!(
        cursor.read_reg(D8, &memory, &Sample),
        Err(UnwindError::BadReg)
    );
}

#[test]
fn vfp_expression_stop_unwind_propagates_without_mutating_cursor() {
    struct StopMemory;
    impl reunwind_core::MemoryAccess for StopMemory {
        fn read_u8(&self, _: u64) -> Result<u8, UnwindError> {
            Err(UnwindError::StopUnwind)
        }
        fn read_u16(&self, _: u64) -> Result<u16, UnwindError> {
            Err(UnwindError::StopUnwind)
        }
        fn read_u32(&self, _: u64) -> Result<u32, UnwindError> {
            Err(UnwindError::StopUnwind)
        }
        fn read_u64(&self, _: u64) -> Result<u64, UnwindError> {
            Err(UnwindError::StopUnwind)
        }
    }

    // DW_OP_breg13 0; DW_OP_deref (reads memory through StopMemory).
    let expr = [0x7du8, 0, 0x06];
    let unwind = SliceMemory::new(0x5000, &expr);
    for col in [D8, S16] {
        let mut cursor = Cursor::new(&Sample).unwrap();
        let mut r = row(0);
        r.set_reg_rule(
            col,
            RegRule::ValExpression {
                addr: 0x5000,
                len: expr.len() as u64,
            },
        )
        .unwrap();
        assert_eq!(
            cursor.step_dwarf(&r, &unwind, &StopMemory, &Sample),
            Err(UnwindError::StopUnwind)
        );
        assert_eq!(cursor.pc(), 0x1000);
    }
}

#[test]
fn high_word_vfp_slot_at_32bit_boundary_only_fails_required_registers() {
    // Save D8 at 0xFFFF_FFFC (the top 4 bytes of the 32-bit address space): S17 is at
    // 0xFFFF_FFFC + 4 = 0x1_0000_0000, which overflows 32-bit memory_address.
    let stack = 0x3000u32.to_le_bytes();
    let mem = SliceMemory::new(0x8000, &stack);
    let mut save = row(0);
    // CFA = SP + 0 = 0x8000; place D8 at 0xFFFF_FFFC via offset from CFA.
    save.set_reg_rule(D8, RegRule::Offset(0xffff_fffc_i64 - 0x8000))
        .unwrap();

    // Non-required destination (r0 <- S17): step succeeds with r0 undefined.
    let mut cursor = Cursor::new(&Sample).unwrap();
    assert_eq!(cursor.step_dwarf(&save, &mem, &mem, &Sample), Ok(true));
    let mut read_r0 = row(4);
    read_r0.set_reg_rule(0, RegRule::Register(S17)).unwrap();
    read_r0.set_reg_rule(LR, RegRule::Offset(-4)).unwrap();
    assert_eq!(cursor.step_dwarf(&read_r0, &mem, &mem, &Sample), Ok(true));
    assert_eq!(cursor.location(0), reunwind_dwarf::RegisterLocation::Null);

    // Required destination (LR <- S17): fails with BadFrame.
    let mut cursor = Cursor::new(&Sample).unwrap();
    assert_eq!(cursor.step_dwarf(&save, &mem, &mem, &Sample), Ok(true));
    let mut read_lr = row(4);
    read_lr.set_reg_rule(LR, RegRule::Register(S17)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&read_lr, &mem, &mem, &Sample),
        Err(UnwindError::BadFrame)
    );
}
