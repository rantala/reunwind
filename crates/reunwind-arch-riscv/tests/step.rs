// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF stepping over synthetic register sets and stacks.

use reunwind_arch_riscv::{ALTERNATE_RETURN_COLUMN, Cursor, FP, GP, PC, RA, SP, TP, regnum};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{
    CfaRule, CfiRegState, PointerBases, RegRule, RegisterLocation, RegisterReader, evaluate_cfi,
    scan_section_for_fde,
};
use reunwind_elf::Elf64File;

/// A captured register set in libunwind's numbering: x0–x31, then the PC at 64.
struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        usize::try_from(reg)
            .ok()
            .and_then(|index| self.0.get(index).copied())
            .ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64, ra: u64) -> Registers {
    let mut regs = Registers([0; PC as usize + 1]);
    regs.0[PC as usize] = pc;
    regs.0[SP as usize] = sp;
    regs.0[RA as usize] = ra;
    regs
}

fn row(cfa_reg: u64, offset: i64) -> CfiRegState {
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: cfa_reg,
        offset,
    };
    row
}

#[test]
fn captured_fp_sources_follow_lp64d_preservation() {
    // riscv-fp-register-source, RISC-V psABI, Floating-Point Register Convention.
    for (source, rule, preserved) in [
        (40, RegRule::Default, true),
        (59, RegRule::Default, true),
        (40, RegRule::Undefined, false),
        (32, RegRule::Default, false),
    ] {
        let mut regs = captured(0x1000, 0x8000, 0x2004);
        regs.0[source as usize] = 0x3008;
        let mut cursor = Cursor::new(&regs).unwrap();
        let mem = SliceMemory::new(0, &[]);
        let mut first = row(SP, 16);
        first.set_reg_rule(source, rule).unwrap();
        assert_eq!(
            cursor.step_dwarf_remote(&first, &mem, &mem, &regs),
            Ok(true)
        );
        let mut next = row(SP, 16);
        next.set_reg_rule(RA, RegRule::Register(source)).unwrap();
        assert_eq!(
            cursor.step_dwarf_remote(&next, &mem, &mem, &regs),
            Ok(preserved)
        );
        if preserved {
            assert_eq!(cursor.pc(), 0x3008);
        }
    }
}

fn words(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

#[test]
fn explicit_cfi_uses_captured_ft0_and_vector_length() {
    use reunwind_arch_riscv::VLENB;
    struct Capture(Registers, Option<u64>);
    impl RegisterReader for Capture {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            if reg == VLENB {
                self.1.ok_or(UnwindError::BadReg)
            } else {
                self.0.read_dwarf_reg(reg)
            }
        }
    }
    // Clang RV64GCV, DWARF 5 §2.5: breg2 0, consts 32, plus,
    // consts 1, bregx 7202 0, mul, plus.
    let expr = [
        0x72, 0, 0x11, 32, 0x22, 0x11, 1, 0x92, 0xa2, 0x38, 0, 0x1e, 0x22,
    ];
    let memory = SliceMemory::new(0x100, &expr);
    let mut frame = row(SP, 0);
    frame.cfa = CfaRule::Expression {
        addr: 0x100,
        len: 13,
    };
    // riscv-fp-register-source: ft0 (column 32) holds the caller address.
    frame.set_reg_rule(RA, RegRule::Register(32)).unwrap();
    for size in [None, Some(16), Some(32)] {
        let mut regs = Capture(captured(0x1000, 0x8000, 0), size);
        regs.0.0[32] = 0x3008;
        let mut cursor = Cursor::new(&regs).unwrap();
        assert_eq!(cursor.location(32), RegisterLocation::Null);
        let result = cursor.step_dwarf(&frame, &memory, &memory, &regs);
        if let Some(size) = size {
            assert_eq!(result, Ok(true));
            assert_eq!((cursor.pc(), cursor.sp()), (0x3008, 0x8020 + size));
            assert_eq!(cursor.location(32), RegisterLocation::Null);
        } else {
            assert_eq!(result, Err(UnwindError::BadReg));
            assert_eq!((cursor.pc(), cursor.sp()), (0x1000, 0x8000));
        }
    }
}

/// RISC-V psABI, DWARF Register Numbers numbers v0–v31 as columns 96–127 and a CSR as 4096 plus its address. A
/// function with the vector calling convention saves v1–v7 and v24–v31 (§3.4).
#[test]
fn vector_and_csr_rules_do_not_affect_the_step() {
    const SSP: u64 = 4096 + 0x011;
    let registers = captured(0x1000, 0x8000, 0);
    let stack = words(&[0x9000, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut frame = row(SP, 16);
    frame.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
    frame.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    // The location depends on vlenb, which this capture does not have.
    let save = RegRule::Expression {
        addr: 0x100,
        len: 4,
    };
    for column in (97..=103).chain(120..=127).chain([SSP]) {
        frame.set_reg_rule(column, save).unwrap();
    }
    let mut cursor = Cursor::new(&registers).unwrap();
    assert!(
        cursor
            .step_dwarf(&frame, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x3008, 0x8010));
    assert_eq!(cursor.read_reg(FP, &memory, &registers), Ok(0x9000));
    for column in (96..=127).chain([SSP]) {
        assert_eq!(
            cursor.read_reg(column, &memory, &registers),
            Err(UnwindError::BadReg)
        );
    }
}

#[test]
fn leaf_unwinds_from_live_ra_then_from_caller_stack() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let mut cursor = Cursor::new(&registers).unwrap();
    let stack = words(&[0x9000, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);

    let leaf = row(SP, 0);
    assert_eq!(cursor.lookup_ip(), 0x1000);
    assert!(
        cursor
            .step_dwarf(&leaf, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x2004);
    // The caller's frame is looked up inside the call (2 or 4 bytes long) that returns here.
    assert_eq!(cursor.lookup_ip(), 0x2003);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8000);

    let mut caller = row(SP, 16);
    caller.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
    caller.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    assert!(
        cursor
            .step_dwarf(&caller, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.read_reg(PC, &memory, &registers).unwrap(), 0x3008);
    assert_eq!(cursor.read_reg(FP, &memory, &registers).unwrap(), 0x9000);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8010);
    // a0 is an argument register, which calls do not preserve.
    assert_eq!(
        cursor.read_reg(10, &memory, &registers),
        Err(UnwindError::BadReg)
    );

    caller.set_reg_rule(RA, RegRule::Undefined).unwrap();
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
fn psabi_defaults_keep_callee_saved_registers_and_zero() {
    let mut registers = captured(0x1000, 0x8000, 0x2004);
    for (reg, value) in (0..).zip(&mut registers.0[..32]).skip(3) {
        *value = 0x100 + reg;
    }
    // A bogus capture of x0 must not leak: x0 is hardwired to zero.
    registers.0[0] = 0xdead;
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.read_reg(0, &memory, &registers).unwrap(), 0);
    assert_eq!(cursor.location(PC), RegisterLocation::Val(0x1000));

    assert!(
        cursor
            .step_dwarf(&row(SP, 32), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.read_reg(0, &memory, &registers).unwrap(), 0);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8020);
    assert_eq!(cursor.read_reg(PC, &memory, &registers).unwrap(), 0x2004);
    // gp, tp, s0–s1 and s2–s11 keep their values; the rest are not preserved across a call.
    for reg in [GP, TP, FP, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27] {
        assert_eq!(cursor.location(reg), RegisterLocation::Reg(reg as i32));
        assert_eq!(
            cursor.read_reg(reg, &memory, &registers).unwrap(),
            0x100 + reg
        );
    }
    for reg in [RA, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31] {
        assert_eq!(cursor.location(reg), RegisterLocation::Null, "x{reg}");
    }
    // Only integer registers are tracked: f8 (DWARF 40) and numbers past the PC are unknown.
    for reg in [32, 40, 63, 65, u64::MAX] {
        assert_eq!(
            cursor.read_reg(reg, &memory, &registers),
            Err(UnwindError::BadReg)
        );
    }
}

#[test]
fn cfa_from_the_frame_pointer_and_rules_for_x0_are_ignored() {
    let mut registers = captured(0x1000, 0x7ff0, 0x2004);
    registers.0[FP as usize] = 0x8010;
    let stack = words(&[0x9000, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut frame = row(FP, 0);
    frame.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
    frame.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    frame.set_reg_rule(0, RegRule::Offset(-16)).unwrap();

    assert!(
        cursor
            .step_dwarf(&frame, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3008);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8010);
    assert_eq!(cursor.read_reg(FP, &memory, &registers).unwrap(), 0x9000);
    assert_eq!(cursor.read_reg(0, &memory, &registers).unwrap(), 0);
}

#[test]
fn caller_frame_without_a_return_address_rule_ends_the_stack() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert!(
        cursor
            .step_dwarf(&row(SP, 0), &memory, &memory, &registers)
            .unwrap()
    );
    // The live ra only belongs to the captured frame; in a caller it has been overwritten.
    assert!(
        !cursor
            .step_dwarf(&row(SP, 16), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn signal_frame_row_keeps_ra_and_the_exact_pc() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let stack = words(&[0x3000, 0x4004]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut signal = CfiRegState::new(RA, 8, true);
    signal.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    signal.set_reg_rule(RA, RegRule::Offset(0)).unwrap();
    signal.set_reg_rule(5, RegRule::Offset(8)).unwrap();

    assert!(
        cursor
            .step_dwarf(&signal, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3000);
    assert_eq!(cursor.lookup_ip(), 0x3000);
    assert_eq!(cursor.read_reg(RA, &memory, &registers).unwrap(), 0x3000);
    assert_eq!(cursor.read_reg(5, &memory, &registers).unwrap(), 0x4004);
}

#[test]
fn save_helper_uses_live_t0_at_entry() {
    // At entry to GCC's RV64 __riscv_save_0, the CIE names t0 (x5) as the return column.
    let mut registers = captured(0x1000, 0x8000, 0x3008);
    registers.0[5] = 0x2004;
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut helper = row(SP, 0);
    helper.return_addr_reg = 5;

    assert_eq!(
        cursor.step_dwarf(&helper, &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x2004);
    assert_eq!(cursor.read_reg(RA, &memory, &registers), Ok(0x3008));
}

#[test]
fn save_helper_uses_live_t0_and_restores_the_callers_ra() {
    // By the helper's final instruction, the FDE saves s0 and x1 below sp+16.
    let mut registers = captured(0x1006, 0x8000, 0x4004);
    registers.0[5] = 0x2004;
    let stack = words(&[0x9000, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut helper = row(SP, 16);
    helper.return_addr_reg = 5;
    helper.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
    helper.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();

    assert_eq!(
        cursor.step_dwarf(&helper, &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x2004);
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(5));
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8010));
    assert_eq!(cursor.read_reg(FP, &memory, &registers), Ok(0x9000));
    assert_eq!(cursor.read_reg(RA, &memory, &registers), Ok(0x3008));
    assert_eq!(
        cursor.read_reg(5, &memory, &registers),
        Err(UnwindError::BadReg)
    );

    // At the call to the save helper, its caller's prologue has yet to spill x1.
    assert_eq!(cursor.lookup_ip(), 0x2003);
    assert_eq!(
        cursor.step_dwarf(&row(SP, 0), &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x3008);
}

#[test]
#[ignore = "scripts/verify-riscv.sh links the RV64 libgcc fixture"]
fn unwinds_gcc_save_and_restore_helpers() {
    let path = std::env::var_os("REUNWIND_RISCV_LIBGCC_IMAGE").unwrap();
    let ip = |name| std::env::var(name).unwrap().parse::<u64>().unwrap();
    let save_entry = ip("REUNWIND_RISCV_LIBGCC_SAVE_ENTRY");
    let save_end = ip("REUNWIND_RISCV_LIBGCC_SAVE_END");
    let restore_entry = ip("REUNWIND_RISCV_LIBGCC_RESTORE_ENTRY");
    let image = std::fs::read(path).unwrap();
    let elf = Elf64File::parse(&image).unwrap();
    let section = elf.find_section_by_name(b".eh_frame").unwrap();
    let data = SliceMemory::new(section.sh_addr, elf.section_bytes(&section).unwrap());
    let bases = PointerBases::new_64(None);
    let stack = words(&[0x9000, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);
    // At __riscv_save_0 entry x1 is still live. At its final instruction it is
    // spilled, and at __riscv_restore_0 entry it supplies the caller PC.
    for (pc, return_column, caller_pc, sp, fp, ra) in [
        (save_entry, 5, 0x2004, 0x8000, 0x5000, Some(0x4004)),
        (save_end - 1, 5, 0x2004, 0x8010, 0x9000, Some(0x3008)),
        (restore_entry, 1, 0x3008, 0x8010, 0x9000, None),
    ] {
        let fde = scan_section_for_fde(
            &data,
            section.sh_addr,
            section.sh_size,
            false,
            0,
            &bases,
            pc,
        )
        .unwrap();
        let row = evaluate_cfi(&data, &fde, pc, &bases).unwrap();
        assert_eq!(row.return_addr_reg, return_column, "pc={pc:#x}");
        let mut registers = captured(pc, 0x8000, 0x4004);
        registers.0[5] = 0x2004;
        registers.0[FP as usize] = 0x5000;
        let mut cursor = Cursor::new(&registers).unwrap();
        assert_eq!(
            cursor.step_dwarf(&row, &data, &memory, &registers),
            Ok(true)
        );
        assert_eq!(cursor.pc(), caller_pc);
        assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(sp));
        assert_eq!(cursor.read_reg(FP, &memory, &registers), Ok(fp));
        assert_eq!(
            cursor.read_reg(RA, &memory, &registers),
            ra.ok_or(UnwindError::BadReg)
        );
        if let Some(link) = ra {
            // riscv-prologue-save-routine: the caller has no CFI.
            // JAL t0,+8 then a helper equivalent to __riscv_save_0
            // (C.ADDI sp,-16, C.SDSP s0,0(sp), C.SDSP ra,8(sp), C.JR t0).
            let mut image = vec![0; 0x8020];
            let code =
                [0x02efu16, 0x0080, 1, 1, 0x1141, 0xe022, 0xe406, 0x8282].map(u16::to_le_bytes);
            image[0x2000..0x2010].copy_from_slice(code.as_flattened());
            image[0x8000..0x8010].copy_from_slice(&stack);
            image[0x8018..].copy_from_slice(&0xdead08u64.to_le_bytes());
            let image = SliceMemory::new(0, &image);
            assert_eq!(
                cursor.step_without_info(Some(0x2000), &image, &registers),
                Ok(true)
            );
            assert_eq!((cursor.pc(), cursor.sp()), (link, sp));
        }
    }
}

#[test]
fn unsupported_return_column_is_a_bad_frame() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    // psABI, DWARF Register Numbers: 32–63 are f0–f31 and 65 is reserved; neither can hold a return address.
    for column in [32, 63, 65, 4096] {
        let mut row = row(SP, 0);
        row.return_addr_reg = column;
        assert_eq!(
            cursor.step_dwarf(&row, &memory, &memory, &registers),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(cursor.pc(), 0x1000);
        assert_eq!(cursor.lookup_ip(), 0x1000);
    }
}

#[test]
fn alternate_return_column_needs_a_tracked_rule() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let stack = words(&[0x3000]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut signal = CfiRegState::new(ALTERNATE_RETURN_COLUMN, 8, true);
    signal.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    assert_eq!(
        cursor.step_dwarf(&signal, &memory, &memory, &registers),
        Err(UnwindError::NoInfo)
    );
    assert_eq!(cursor.pc(), 0x1000);

    signal
        .set_reg_rule(ALTERNATE_RETURN_COLUMN, RegRule::Offset(0))
        .unwrap();
    assert!(
        cursor
            .step_dwarf(&signal, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3000);
    assert_eq!(cursor.pc_location(), RegisterLocation::Mem(0x8000));
}

#[test]
fn remote_step_without_cfi_uses_the_link_register_once() {
    let registers = captured(0x1000, 0x8000, 0x1000);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert!(
        cursor
            .step_without_info_remote(&memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.lookup_ip(), 0xfff);
    assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(0x8000));
    assert_eq!(cursor.location(RA), RegisterLocation::Null);
    assert!(
        !cursor
            .step_without_info_remote(&memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn remote_step_without_a_readable_link_register_does_not_retry_it() {
    struct MissingRa(Registers);
    impl RegisterReader for MissingRa {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            if reg == RA {
                Err(UnwindError::BadReg)
            } else {
                self.0.read_dwarf_reg(reg)
            }
        }
    }

    let registers = MissingRa(captured(0x1000, 0x8000, 0x2000));
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        cursor.step_without_info_remote(&memory, &registers),
        Err(UnwindError::BadReg)
    );
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(RA as i32));
    assert!(
        !cursor
            .step_without_info_remote(&memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn misaligned_ordinary_callers_are_rejected() {
    // misaligned-ip: instructions may start at any halfword (Unprivileged ISA 20260120 §1.5).
    let memory = SliceMemory::new(0, &[]);
    for (pc, signal, expected) in [
        (0x2202, false, Ok(true)),
        (0x2201, false, Err(UnwindError::InvalidIp)),
        (0x2201, true, Ok(true)),
    ] {
        let regs = captured(0x1100, 0x8000, pc);
        let mut frame = Cursor::new(&regs).unwrap();
        let mut rules = CfiRegState::new(RA, 8, signal);
        rules.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
        let result = frame.step_dwarf(&rules, &memory, &memory, &regs);
        assert_eq!(result, expected, "{pc:#x}");
        if expected.is_err() {
            assert_eq!((frame.pc(), frame.sp()), (0x1100, 0x8000));
        }
        // Without CFI the link register holds the caller.
        let mut frame = Cursor::new(&regs).unwrap();
        let result = frame.step_without_info_remote(&memory, &regs);
        assert_eq!(result.is_ok(), pc % 2 == 0);
    }
}

#[test]
fn same_pc_and_sp_is_a_bad_frame() {
    let registers = captured(0x1000, 0x8000, 0x1000);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        cursor.step_dwarf(&row(SP, 0), &memory, &memory, &registers),
        Err(UnwindError::BadFrame)
    );
    assert_eq!(cursor.read_reg(RA, &memory, &registers).unwrap(), 0x1000);
}

#[test]
fn unreadable_return_address_keeps_the_frame() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut frame = row(SP, 16);
    frame.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&frame, &memory, &memory, &registers),
        Err(UnwindError::Invalid)
    );
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.read_reg(RA, &memory, &registers).unwrap(), 0x2004);
}

#[test]
fn rejects_four_byte_cfi_addresses() {
    let registers = captured(0x1000, 0x8000, 0x2004);
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut narrow = row(SP, 0);
    narrow.addr_size = 4;
    assert_eq!(
        cursor.step_dwarf(&narrow, &memory, &memory, &registers),
        Err(UnwindError::BadFrame)
    );
    assert_eq!(cursor.pc(), 0x1000);
}

#[test]
fn libunwind_register_numbers_map_to_dwarf() {
    assert_eq!(regnum::UNW_RISCV_PC, PC as i32);
    assert_eq!(regnum::to_dwarf(regnum::UNW_RISCV_X0), Some(0));
    assert_eq!(regnum::to_dwarf(5), Some(5));
    assert_eq!(regnum::to_dwarf(regnum::UNW_RISCV_F0), Some(32));
    assert_eq!(regnum::to_dwarf(63), Some(63));
    // The PC has no DWARF column, and DWARF 64 is the alternate frame return column.
    assert_eq!(regnum::to_dwarf(regnum::UNW_RISCV_PC), None);
    assert_eq!(regnum::to_dwarf(-1), None);
    assert_eq!(regnum::to_dwarf(65), None);
    assert_eq!(regnum::from_dwarf(31), Some(31));
    assert_eq!(regnum::from_dwarf(63), Some(63));
    assert_eq!(regnum::from_dwarf(ALTERNATE_RETURN_COLUMN), None);
    assert_eq!(regnum::from_dwarf(96), None);
}

struct FailingReader;
impl RegisterReader for FailingReader {
    fn read_dwarf_reg(&self, _reg: u64) -> Result<u64, UnwindError> {
        Err(UnwindError::BadReg)
    }
}

#[test]
fn new_propagates_reader_errors() {
    assert!(matches!(
        Cursor::new(&FailingReader),
        Err(UnwindError::BadReg)
    ));
}

#[test]
fn remote_row_keeps_caller_saved_locations_local_row_drops_them() {
    // A0 (x10) has no rule in the row: remote stepping keeps the captured
    // location, local stepping leaves it undefined in the caller frame.
    const A0: u64 = 10;
    let registers = captured(0x1000, 0x8000, 0x2004);
    let stack = words(&[0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut frame_row = row(SP, 8);
    frame_row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();

    let mut remote = Cursor::new(&registers).unwrap();
    assert!(
        remote
            .step_dwarf_remote(&frame_row, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(remote.location(A0), RegisterLocation::Reg(A0 as i32));

    let mut local = Cursor::new(&registers).unwrap();
    assert!(
        local
            .step_dwarf(&frame_row, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(local.location(A0), RegisterLocation::Null);
}

#[test]
fn zicfiss_missing_ssp_stops_cleanly_without_falling_back_to_ra() {
    // Mirrors perf-backtrace-test-progs src/riscv64/zicfiss.S:
    // DW_CFA_expression ra: DW_OP_bregx 4113 (ssp, CSR 0x011 + 4096), 0.
    const SSP_EXPR: [u8; 4] = [0x92, 0x91, 0x20, 0x00];
    let registers = captured(0x1000, 0x8000, 0x2004);
    let expr_mem = SliceMemory::new(0x400, &SSP_EXPR);
    let stack = words(&[0, 0x9998]);
    let stack_mem = SliceMemory::new(0x8000, &stack);

    let mut frame_row = row(SP, 16);
    frame_row.set_reg_rule(FP, RegRule::Offset(-16)).unwrap();
    frame_row
        .set_reg_rule(
            RA,
            RegRule::Expression {
                addr: 0x400,
                len: SSP_EXPR.len() as u64,
            },
        )
        .unwrap();

    for is_remote in [false, true] {
        let mut cursor = Cursor::new(&registers).unwrap();
        let res = if is_remote {
            cursor.step_dwarf_remote(&frame_row, &expr_mem, &stack_mem, &registers)
        } else {
            cursor.step_dwarf(&frame_row, &expr_mem, &stack_mem, &registers)
        };
        assert_eq!(res, Err(UnwindError::BadReg));
        assert_eq!((cursor.pc(), cursor.sp()), (0x1000, 0x8000));
    }
}

#[test]
fn zicfiss_ssp_expression_recovers_ra_from_shadow_stack() {
    use reunwind_arch_riscv::SSP;

    // DW_CFA_expression ra: DW_OP_bregx 4113 (ssp, CSR 0x011 + 4096), 0.
    const SSP_EXPR: [u8; 4] = [0x92, 0x91, 0x20, 0x00];
    struct SspRegs {
        inner: Registers,
        ssp: u64,
    }
    impl RegisterReader for SspRegs {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            if reg == SSP {
                Ok(self.ssp)
            } else {
                self.inner.read_dwarf_reg(reg)
            }
        }
    }

    let registers = SspRegs {
        inner: captured(0x1000, 0x8000, 0x2004),
        ssp: 0x9000,
    };
    let expr_mem = SliceMemory::new(0x400, &SSP_EXPR);
    let shadow_stack = words(&[0x3334]);
    let stack_mem = SliceMemory::new(0x9000, &shadow_stack);

    let mut frame_row = row(SP, 16);
    frame_row
        .set_reg_rule(
            RA,
            RegRule::Expression {
                addr: 0x400,
                len: SSP_EXPR.len() as u64,
            },
        )
        .unwrap();

    for is_remote in [false, true] {
        let mut cursor = Cursor::new(&registers).unwrap();
        let res = if is_remote {
            cursor.step_dwarf_remote(&frame_row, &expr_mem, &stack_mem, &registers)
        } else {
            cursor.step_dwarf(&frame_row, &expr_mem, &stack_mem, &registers)
        };
        assert_eq!(res, Ok(true));
        assert_eq!((cursor.pc(), cursor.sp()), (0x3334, 0x8010));

        // Without an ssp update rule, the next frame must not reuse the captured ssp.
        let repeat = if is_remote {
            cursor.step_dwarf_remote(&frame_row, &expr_mem, &stack_mem, &registers)
        } else {
            cursor.step_dwarf(&frame_row, &expr_mem, &stack_mem, &registers)
        };
        assert_eq!(repeat, Err(UnwindError::BadReg));
        assert_eq!((cursor.pc(), cursor.sp()), (0x3334, 0x8010));
    }
}

#[test]
fn zicfiss_tracks_ssp_across_frames_with_explicit_rules_and_stops_when_omitted() {
    use reunwind_arch_riscv::SSP;

    // DW_OP_bregx 4113 (ssp, CSR 0x011 + 4096), 0 / +8.
    const EXPR_MEM: [u8; 8] = [0x92, 0x91, 0x20, 0x00, 0x92, 0x91, 0x20, 0x08];
    struct SspRegs {
        inner: Registers,
        ssp: Result<u64, UnwindError>,
    }
    impl RegisterReader for SspRegs {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            if reg == SSP {
                self.ssp
            } else {
                self.inner.read_dwarf_reg(reg)
            }
        }
    }

    let expr_mem = SliceMemory::new(0x400, &EXPR_MEM);
    let shadow_stack = words(&[0x3334, 0x4444]);
    let stack_mem = SliceMemory::new(0x9000, &shadow_stack);
    let registers = SspRegs {
        inner: captured(0x1000, 0x8000, 0x2004),
        ssp: Ok(0x9000),
    };

    let mut frame0 = row(SP, 16);
    frame0
        .set_reg_rule(
            RA,
            RegRule::Expression {
                addr: 0x400,
                len: 4,
            },
        )
        .unwrap();
    frame0
        .set_reg_rule(
            SSP,
            RegRule::ValExpression {
                addr: 0x404,
                len: 4,
            },
        )
        .unwrap();

    let mut same_ssp_row = row(SP, 16);
    same_ssp_row
        .set_reg_rule(
            RA,
            RegRule::Expression {
                addr: 0x400,
                len: 4,
            },
        )
        .unwrap();
    same_ssp_row.set_reg_rule(SSP, RegRule::SameValue).unwrap();

    let mut no_ssp_row = row(SP, 16);
    no_ssp_row
        .set_reg_rule(
            RA,
            RegRule::Expression {
                addr: 0x400,
                len: 4,
            },
        )
        .unwrap();

    // Explicit val_expression advances ssp to 0x9008, then omitted ssp stops step 3.
    for is_remote in [false, true] {
        let mut cursor = Cursor::new(&registers).unwrap();
        let step = |cursor: &mut Cursor, r: &CfiRegState| {
            if is_remote {
                cursor.step_dwarf_remote(r, &expr_mem, &stack_mem, &registers)
            } else {
                cursor.step_dwarf(r, &expr_mem, &stack_mem, &registers)
            }
        };
        assert_eq!(step(&mut cursor, &frame0), Ok(true));
        assert_eq!((cursor.pc(), cursor.sp()), (0x3334, 0x8010));
        assert_eq!(step(&mut cursor, &no_ssp_row), Ok(true));
        assert_eq!((cursor.pc(), cursor.sp()), (0x4444, 0x8020));
        assert_eq!(step(&mut cursor, &no_ssp_row), Err(UnwindError::BadReg));
        assert_eq!((cursor.pc(), cursor.sp()), (0x4444, 0x8020));
    }

    // DW_CFA_same_value 4113 preserves ssp across a frame that did not push a return address.
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        cursor.step_dwarf(&same_ssp_row, &expr_mem, &stack_mem, &registers),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x3334, 0x8010));
    assert_eq!(
        cursor.step_dwarf(&frame0, &expr_mem, &stack_mem, &registers),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x3334, 0x8020));

    // On an ordinary stack-saved ra row, a BadReg when evaluating ssp's val_expression is
    // non-fatal, while StopUnwind propagates.
    let ordinary_stack = words(&[0, 0x5554]);
    let ordinary_mem = SliceMemory::new(0x8000, &ordinary_stack);
    let mut ordinary_row = row(SP, 16);
    ordinary_row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    ordinary_row
        .set_reg_rule(
            SSP,
            RegRule::ValExpression {
                addr: 0x404,
                len: 4,
            },
        )
        .unwrap();

    let missing_ssp = SspRegs {
        inner: captured(0x1000, 0x8000, 0x2004),
        ssp: Err(UnwindError::BadReg),
    };
    let mut cursor = Cursor::new(&missing_ssp).unwrap();
    assert_eq!(
        cursor.step_dwarf(&ordinary_row, &expr_mem, &ordinary_mem, &missing_ssp),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x5554, 0x8010));

    let stop_ssp = SspRegs {
        inner: captured(0x1000, 0x8000, 0x2004),
        ssp: Err(UnwindError::StopUnwind),
    };
    let mut cursor = Cursor::new(&stop_ssp).unwrap();
    assert_eq!(
        cursor.step_dwarf(&ordinary_row, &expr_mem, &ordinary_mem, &stop_ssp),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x1000, 0x8000));
}
