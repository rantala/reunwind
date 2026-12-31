// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_s390x::{Cursor, PC, RA, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

struct Registers;
impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        // DWARF numbering (DWARF 5 §6.4.1): PSW address is column 65, not public PC 32.
        Ok(match reg {
            65 => 0x1234,
            SP => 0x2000,
            RA => 0x3456,
            _ => reg,
        })
    }
}

#[test]
fn keeps_unspilled_stack_pointer_and_maps_dwarf_fp_columns() {
    let mut frame = Cursor::new(&Registers).unwrap();
    let mem = SliceMemory::new(0, &[]);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 320,
    };
    // DWARF 20 is f1. DWARF 17 is f2 (s390x ELF ABI Table 1.18).
    row.set_reg_rule(20, RegRule::Register(17)).unwrap();
    assert!(
        frame
            .step_dwarf_remote(&row, &mem, &mem, &Registers)
            .unwrap()
    );
    assert_eq!(frame.pc(), 0x3456);
    // The CFA is not the SP: ELF ABI §1.6.4 specifies same_value for r15.
    assert_eq!(frame.sp(), 0x2000);
    assert_eq!(
        frame.read_reg(reunwind_arch_s390x::CFA, &mem, &Registers),
        Ok(0x2140)
    );
    assert_eq!(frame.location(17), RegisterLocation::Reg(18));
    assert_eq!(frame.lookup_ip(), 0x3455);
}

#[test]
fn public_fp_registers_translate_to_dwarf_columns() {
    // Public f1 (17) is DWARF column 20 and public f2 (18) is column 17
    // (ELF ABI Table 1.18 interleaving); the fake reader returns its column.
    let frame = Cursor::new(&Registers).unwrap();
    let mem = SliceMemory::new(0, &[]);
    assert_eq!(frame.read_reg(17, &mem, &Registers), Ok(20));
    assert_eq!(frame.read_reg(18, &mem, &Registers), Ok(17));
    assert_eq!(frame.read_reg(PC, &mem, &Registers), Ok(0x1234));
}

#[test]
fn invalid_return_column_preserves_cursor() {
    let mut frame = Cursor::new(&Registers).unwrap();
    let mem = SliceMemory::new(0, &[]);
    let row = ordinary_row(128);
    assert_eq!(
        frame.step_dwarf_remote(&row, &mem, &mem, &Registers),
        Err(UnwindError::BadFrame)
    );
    assert_eq!(frame.pc(), 0x1234);
    assert_eq!(
        frame.step_dwarf_remote(&ordinary_row(RA), &mem, &mem, &Registers),
        Ok(true)
    );
    assert_eq!(frame.pc(), 0x3456);
}

#[test]
fn no_cfi_ends_walk_even_if_stack_starts_with_an_address() {
    let mut frame = Cursor::new(&Registers).unwrap();
    let mut data = [0; 320];
    data[..8].copy_from_slice(&0x20a0u64.to_le_bytes());
    data[272..280].copy_from_slice(&0x4568u64.to_le_bytes());
    let mem = SliceMemory::new(0x2000, &data);
    assert_eq!(frame.step_without_info_remote(&mem, &Registers), Ok(false));
    assert_eq!(frame.pc(), 0);
    assert!(!frame.is_interrupted());
    assert_eq!(frame.step_null_activation(&mem, &Registers), Ok(false));
    assert_eq!(frame.pc(), 0);
}

#[test]
fn no_cfi_ends_walk_at_a_packed_stack_frame() {
    // GCC -mpacked-stack -mbackchain ("S/390 and zSeries Options"). GCC 13 stores the back
    // chain at 152 off the new SP and r14 two words below that slot in the caller's save area.
    let mut stack = [0; 0x200];
    let mut put = |at: usize, word: u64| stack[at..at + 8].copy_from_slice(&word.to_be_bytes());
    put(152, 0x2030);
    put(0x30 + 136, 0x5678);
    let mem = SliceMemory::new(0x2000, &stack);
    let mut frame = Cursor::new(&Registers).unwrap();
    assert_eq!(frame.step_without_info_remote(&mem, &Registers), Ok(false));
    assert_eq!(frame.pc(), 0);
}

#[test]
fn ordinary_capture_metadata_ip_backs_up_to_call_site() {
    let mut frame = Cursor::new(&Registers).unwrap();
    frame.set_activation(false);
    assert_eq!(
        (frame.lookup_ip(), frame.step_lookup_ip()),
        (0x1233, 0x1233)
    );
}

#[test]
fn null_activation_recovers_and_consumes_ra() {
    struct NullPc;
    impl RegisterReader for NullPc {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            Ok(match reg {
                65 => 0,
                SP => 0x2000,
                RA => 0x3456,
                _ => reg,
            })
        }
    }
    let mem = SliceMemory::new(0, &[]);
    let mut frame = Cursor::new(&NullPc).unwrap();
    assert_eq!(frame.step_null_activation(&mem, &NullPc), Ok(true));
    assert_eq!(frame.pc(), 0x3456);
    assert!(!frame.is_interrupted());
    assert_eq!(frame.location(RA), RegisterLocation::Null);
}

#[test]
fn legacy_and_realtime_signal_frames_restore_exact_psw_and_all_register_banks() {
    use reunwind_arch_s390x::linux::{FPRS, GPRS, MCONTEXT, PSW_ADDR, RT_UCONTEXT};
    use reunwind_core::ByteOrder;
    // Keep instruction bytes, save area and interrupted register image in one target mapping.
    for svc in [119, 173] {
        let regs = Registers;
        let mut frame = Cursor::new(&regs).unwrap();
        let base = frame.pc();
        let stack = (frame.sp() - base) as usize;
        let mut bytes = vec![0; stack + 1024];
        bytes[..2].copy_from_slice(&[0x0a, svc]);
        let mctx = if svc == 173 {
            stack + (RT_UCONTEXT + MCONTEXT) as usize
        } else {
            // Linux legacy sigcontext after its 160-byte save area has an
            // old mask and pointer to _sigregs. The pointer can be followed
            // independently of the position of the optional extension area.
            let mctx = stack + 400;
            bytes[stack + 168..stack + 176].copy_from_slice(&(base + mctx as u64).to_be_bytes());
            mctx
        };
        for (off, value) in [
            (PSW_ADDR, 0x7654u64),
            (GPRS + SP * 8, 0x8000),
            (GPRS, 0xabcdef),
            (FPRS + 8, 0x0123456789abcdef),
        ] {
            let at = mctx + off as usize;
            bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
        }
        let mem = SliceMemory::with_byte_order(base, &bytes, ByteOrder::Big);
        assert!(frame.step_linux_signal(&mem).unwrap());
        assert_eq!(
            (frame.pc(), frame.lookup_ip(), frame.step_lookup_ip()),
            (0x7654, 0x7654, 0x7654)
        );
        assert_eq!(frame.sp(), 0x8000);
        assert_eq!(frame.read_reg(0, &mem, &regs), Ok(0xabcdef));
        assert_eq!(frame.read_reg(17, &mem, &regs), Ok(0x0123456789abcdef));
    }
}

#[test]
fn psw_source_tracks_the_current_frame() {
    let mut frame = Cursor::new(&Registers).unwrap();
    let mem = SliceMemory::new(0, &[]);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 160,
    };
    assert!(
        frame
            .step_dwarf_remote(&row, &mem, &mem, &Registers)
            .unwrap()
    );
    row.set_reg_rule(6, RegRule::Register(65)).unwrap();
    row.set_reg_rule(RA, RegRule::Register(65)).unwrap();
    row.set_reg_rule(SP, RegRule::ValOffset(0)).unwrap();
    assert!(
        frame
            .step_dwarf_remote(&row, &mem, &mem, &Registers)
            .unwrap()
    );
    assert_eq!(frame.read_reg(6, &mem, &Registers), Ok(0x3456));
    assert_eq!(frame.pc(), 0x3456);
}

fn ordinary_row(return_column: u64) -> CfiRegState {
    let mut row = CfiRegState::new(return_column, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 160,
    };
    row
}

#[test]
fn volatile_defaults_and_explicit_same_value() {
    // s390x-register-defaults: ELF ABI §1.6.4 and Table 1.18.
    let mem = SliceMemory::new(0, &[]);
    for (column, same, pc) in [(2, false, 0), (2, true, 2), (6, false, 6)] {
        let mut frame = Cursor::new(&Registers).unwrap();
        let mut row = ordinary_row(column);
        if same {
            row.set_reg_rule(column, RegRule::SameValue).unwrap();
            row.set_reg_rule(20, RegRule::SameValue).unwrap();
        }
        assert_eq!(
            frame.step_dwarf_remote(&row, &mem, &mem, &Registers),
            Ok(pc != 0)
        );
        assert_eq!(frame.pc(), pc);
        assert_eq!(frame.location(5), RegisterLocation::Null);
        assert_eq!(frame.location(6), RegisterLocation::Reg(6));
        assert_eq!(frame.location(17) == RegisterLocation::Reg(17), same);
        assert_eq!(frame.location(23), RegisterLocation::Null);
        assert_eq!(frame.location(24), RegisterLocation::Reg(24));
    }
}

#[test]
fn rejects_misaligned_callers_before_installing_locations() {
    // s390x-frame-alignment
    let mut frame = Cursor::new(&Registers).unwrap();
    let mem = SliceMemory::new(0, &[]);
    for (column, error) in [(RA, UnwindError::InvalidIp), (SP, UnwindError::BadFrame)] {
        let mut row = ordinary_row(RA);
        row.set_reg_rule(column, RegRule::ValOffset(1)).unwrap();
        assert_eq!(
            frame.step_dwarf_remote(&row, &mem, &mem, &Registers),
            Err(error)
        );
        assert_eq!((frame.pc(), frame.sp()), (0x1234, 0x2000));
        assert_eq!(frame.location(column), RegisterLocation::Reg(column as i32));
    }

    // A nonzero return PC with a null SP is also an impossible ordinary caller.
    let mut null_sp = ordinary_row(RA);
    null_sp.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    null_sp
        .set_reg_rule(SP, RegRule::ValOffset(-0x2000))
        .unwrap();
    assert_eq!(
        frame.step_dwarf_remote(&null_sp, &mem, &mem, &Registers),
        Err(UnwindError::BadFrame)
    );
    assert_eq!((frame.pc(), frame.sp()), (0x1234, 0x2000));
}

#[test]
fn psw_return_column_requires_a_rule() {
    let mut frame = Cursor::new(&Registers).unwrap();
    let mem = SliceMemory::new(0, &[]);
    // Step 1: advance from capture PC 0x1234 to 0x3456 via r14.
    let mut first = ordinary_row(RA);
    first.set_reg_rule(SP, RegRule::ValOffset(0)).unwrap();
    assert_eq!(
        frame.step_dwarf_remote(&first, &mem, &mem, &Registers),
        Ok(true)
    );
    assert_eq!((frame.pc(), frame.sp()), (0x3456, 0x20a0));

    // s390x-register-defaults: even an advancing SP cannot supply a missing PSW.
    // DWARF 5 §6.4.4 ends the walk for an undefined return address.
    let mut second = ordinary_row(65);
    second.set_reg_rule(SP, RegRule::ValOffset(0)).unwrap();
    let mut missing = frame.clone();
    assert_eq!(
        missing.step_dwarf_remote(&second, &mem, &mem, &Registers),
        Ok(false)
    );
    second.set_reg_rule(65, RegRule::SameValue).unwrap();
    assert_eq!(
        frame.step_dwarf_remote(&second, &mem, &mem, &Registers),
        Ok(true)
    );
    assert_eq!((frame.pc(), frame.sp()), (0x3456, 0x2140));
}
