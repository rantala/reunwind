// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF and frame-pointer stepping over synthetic i386 stacks.

#![cfg(test)]

use reunwind_arch_x86::{
    Cursor, EAX, EBP, EBX, ECX, EDI, EDX, EIP, ESI, ESP, NUM_REGS, UNW_X86_EAX, UNW_X86_EBP,
    UNW_X86_EBX, UNW_X86_ECX, UNW_X86_EDI, UNW_X86_EDX, UNW_X86_EIP, UNW_X86_ESI, UNW_X86_ESP,
    dwarf_to_unw, unw_to_dwarf,
};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

struct Registers([u64; NUM_REGS]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

/// A register capture where every general-purpose register holds a distinct value.
fn captured(pc: u64, sp: u64, ebp: u64) -> Registers {
    let mut regs = Registers(core::array::from_fn(|reg| 0x1000_0000 + reg as u64 * 0x111));
    regs.0[EIP as usize] = pc;
    regs.0[ESP as usize] = sp;
    regs.0[EBP as usize] = ebp;
    regs
}

/// A row with the i386 CIE conventions of GCC and LLVM: return address column 8 (i386 psABI
/// v1.2 §2.4.2), saved at CFA-4, with 4-byte addresses.
fn row(cfa_reg: u64, offset: i64) -> CfiRegState {
    let mut row = CfiRegState::new(EIP, 4, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: cfa_reg,
        offset,
    };
    row.set_reg_rule(EIP, RegRule::Offset(-4)).unwrap();
    row
}

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

#[test]
fn register_numbers_map_between_dwarf_and_libunwind() {
    let pairs = [
        (EAX, UNW_X86_EAX),
        (ECX, UNW_X86_ECX),
        (EDX, UNW_X86_EDX),
        (EBX, UNW_X86_EBX),
        (ESP, UNW_X86_ESP),
        (EBP, UNW_X86_EBP),
        (ESI, UNW_X86_ESI),
        (EDI, UNW_X86_EDI),
        (EIP, UNW_X86_EIP),
    ];
    // i386 psABI v1.2 Table 2.14 and libunwind-x86.h x86_regnum_t.
    assert_eq!(
        pairs,
        [
            (0, 0),
            (1, 2),
            (2, 1),
            (3, 3),
            (4, 7),
            (5, 6),
            (6, 4),
            (7, 5),
            (8, 8)
        ]
    );
    for (dwarf, unw) in pairs {
        assert_eq!(dwarf_to_unw(dwarf), Some(unw));
        assert_eq!(unw_to_dwarf(unw), Some(dwarf));
    }
    // %EFLAGS (DWARF 9, UNW_X86_EFLAGS 9) and beyond are not integer registers of the cursor.
    assert_eq!(dwarf_to_unw(9), None);
    assert_eq!(unw_to_dwarf(9), None);
    assert_eq!(unw_to_dwarf(-1), None);
}

#[test]
fn leaf_frame_returns_through_the_return_address_slot() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.lookup_ip(), 0x1000);

    // The return address, then a word that a 64-bit read of the slot would pick up.
    let stack = words(&[0x2005, 0xdead_beef]);
    let memory = SliceMemory::new(0x8000, &stack);
    assert!(
        cursor
            .step_dwarf(&row(ESP, 4), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x2005);
    assert_eq!(cursor.lookup_ip(), 0x2004);
    assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), 0x8004);
    assert_eq!(cursor.read_reg(EBP, &memory, &registers).unwrap(), 0x9000);
}

#[test]
fn computed_sp_is_a_value_when_the_next_row_uses_it() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let mut cursor = Cursor::new(&registers).unwrap();
    let stack = words(&[0x2005, 0x3008]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut frame = row(ESP, 4);
    assert_eq!(
        cursor.step_dwarf(&frame, &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!(cursor.sp_location(), RegisterLocation::Mem(0x8004));
    frame.set_reg_rule(EBX, RegRule::Register(ESP)).unwrap();
    frame.set_reg_rule(EDI, RegRule::Register(EIP)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&frame, &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!(cursor.location(EBX), RegisterLocation::Val(0x8004));
    assert_eq!(cursor.location(EDI), RegisterLocation::Mem(0x8000));
    assert_eq!(cursor.pc(), 0x3008);
}

#[test]
fn psabi_register_defaults_apply_without_rules() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let mut cursor = Cursor::new(&registers).unwrap();
    let stack = words(&[0x2005]);
    let memory = SliceMemory::new(0x8000, &stack);
    assert!(
        cursor
            .step_dwarf(&row(ESP, 4), &memory, &memory, &registers)
            .unwrap()
    );

    // i386 psABI v1.2 §2.2.1 Table 2.3: %ebx, %ebp, %esi and %edi are preserved, the caller's
    // %esp is the CFA, and the scratch registers are lost.
    for reg in [EBX, EBP, ESI, EDI] {
        assert_eq!(cursor.location(reg), RegisterLocation::Reg(reg as i32));
        assert_eq!(
            cursor.read_reg(reg, &memory, &registers).unwrap(),
            registers.0[reg as usize]
        );
    }
    assert_eq!(cursor.location(ESP), RegisterLocation::Val(0x8004));
    for reg in [EAX, ECX, EDX] {
        assert_eq!(cursor.location(reg), RegisterLocation::Null);
        assert_eq!(
            cursor.read_reg(reg, &memory, &registers),
            Err(UnwindError::BadReg)
        );
    }
    assert_eq!(cursor.location(EIP), RegisterLocation::Val(0x2005));
    assert_eq!(cursor.location(9), RegisterLocation::Null);
}

#[test]
fn frame_with_ebp_restores_saved_registers_then_ends() {
    // push %ebp; mov %esp,%ebp; push %ebx: CFA = %ebp + 8, %ebp at CFA-8, %ebx at CFA-12.
    let ebp = 0x8010;
    let registers = captured(0x1010, 0x800c, ebp);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut stack = vec![0; 0x20];
    stack[0xc..0x18].copy_from_slice(&words(&[0x5555, 0x9040, 0x3007]));
    let memory = SliceMemory::new(0x8000, &stack);

    let mut frame = row(EBP, 8);
    frame.set_reg_rule(EBP, RegRule::Offset(-8)).unwrap();
    frame.set_reg_rule(EBX, RegRule::Offset(-12)).unwrap();
    assert!(
        cursor
            .step_dwarf(&frame, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x3007);
    assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), 0x8018);
    assert_eq!(cursor.read_reg(EBP, &memory, &registers).unwrap(), 0x9040);
    assert_eq!(cursor.read_reg(EBX, &memory, &registers).unwrap(), 0x5555);
    assert_eq!(cursor.location(EBX), RegisterLocation::Mem(0x800c));
    assert_eq!(
        cursor.read_reg(ESI, &memory, &registers).unwrap(),
        registers.0[ESI as usize]
    );

    // The outermost frame marks its return address undefined (DWARF 5 §6.4.4).
    let mut outermost = row(ESP, 4);
    outermost.set_reg_rule(EIP, RegRule::Undefined).unwrap();
    assert!(
        !cursor
            .step_dwarf(&outermost, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
    assert!(
        !cursor
            .step_dwarf(&outermost, &memory, &memory, &registers)
            .unwrap()
    );
}

#[test]
fn zero_return_address_ends_the_stack() {
    let registers = captured(0x1000, 0x8000, 0);
    let mut cursor = Cursor::new(&registers).unwrap();
    let stack = words(&[0]);
    let memory = SliceMemory::new(0x8000, &stack);
    assert!(
        !cursor
            .step_dwarf(&row(ESP, 4), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0);
}

#[test]
fn signal_frame_row_keeps_the_interrupted_pc_for_lookup() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let mut cursor = Cursor::new(&registers).unwrap();
    let stack = words(&[0x2005]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut signal = row(ESP, 4);
    signal.is_signal_frame = true;
    assert!(
        cursor
            .step_dwarf(&signal, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.lookup_ip(), 0x2005);
}

#[test]
fn unsupported_rows_are_bad_frames() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let stack = words(&[0x2005]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut cursor = Cursor::new(&registers).unwrap();

    // i386 psABI v1.2 Table 2.14 assigns 9 to %EFLAGS, which cannot hold a return address
    // for this cursor.
    let mut bad_column = row(ESP, 4);
    bad_column.return_addr_reg = 9;
    assert_eq!(
        cursor.step_dwarf(&bad_column, &memory, &memory, &registers),
        Err(UnwindError::BadFrame)
    );

    // An i386 CIE has 4-byte addresses.
    let mut wide = row(ESP, 4);
    wide.addr_size = 8;
    assert_eq!(
        cursor.step_dwarf(&wide, &memory, &memory, &registers),
        Err(UnwindError::BadFrame)
    );

    // A row that leaves both the PC and the SP unchanged would repeat forever.
    let mut same = row(ESP, 0);
    same.set_reg_rule(EIP, RegRule::ValOffset(0x1000 - 0x8000))
        .unwrap();
    assert_eq!(
        cursor.step_dwarf(&same, &memory, &memory, &registers),
        Err(UnwindError::BadFrame)
    );

    // An unreadable return address slot fails the step.
    assert_eq!(
        cursor.step_dwarf(&row(ESP, 0x100), &memory, &memory, &registers),
        Err(UnwindError::Invalid)
    );

    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), 0x8000);
}

#[test]
fn values_wrap_at_32_bits() {
    // A register reader may supply zero- or sign-extended 64-bit values.
    let mut registers = captured(0xffff_ffff_0000_1000, 0x1_ffff_fffc, 0x9000);
    registers.0[EBX as usize] = 0xffff_ffff_8000_0001;
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.pc(), 0x1000);
    let stack = words(&[0x2005]);
    let memory = SliceMemory::new(0xffff_fffc, &stack);
    assert_eq!(
        cursor.read_reg(ESP, &memory, &registers).unwrap(),
        0xffff_fffc
    );
    assert_eq!(
        cursor.read_reg(EBX, &memory, &registers).unwrap(),
        0x8000_0001
    );

    // The CFA wraps at the address width.
    assert!(
        cursor
            .step_dwarf(&row(ESP, 4), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), 0);
}

/// Frame records of `push %ebp; mov %esp,%ebp` (i386 psABI v1.2 §2.2.2, Table 2.2).
#[test]
fn frame_pointer_walk_follows_the_ebp_chain() {
    let registers = captured(0x1000, 0x8000, 0x8010);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut stack = vec![0; 0x50];
    stack[0x10..0x18].copy_from_slice(&words(&[0x8040, 0x3005]));
    stack[0x40..0x48].copy_from_slice(&words(&[0, 0x4005]));
    let memory = SliceMemory::new(0x8000, &stack);

    assert!(cursor.step_frame_pointer(&memory, &registers).unwrap());
    assert_eq!(cursor.pc(), 0x3005);
    assert_eq!(cursor.lookup_ip(), 0x3004);
    assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), 0x8018);
    assert_eq!(cursor.read_reg(EBP, &memory, &registers).unwrap(), 0x8040);
    assert_eq!(cursor.location(EBP), RegisterLocation::Mem(0x8010));
    // Scratch registers have no frame-pointer record; callee-saved EBX, ESI and EDI
    // keep their incoming locations (deviation x86-ebp-resume).
    for reg in [EAX, ECX, EDX] {
        assert_eq!(cursor.location(reg), RegisterLocation::Null);
    }
    for reg in [EBX, ESI, EDI] {
        assert_eq!(cursor.location(reg), RegisterLocation::Reg(reg as i32));
    }

    assert!(cursor.step_frame_pointer(&memory, &registers).unwrap());
    assert_eq!(cursor.pc(), 0x4005);
    assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), 0x8048);
    assert_eq!(cursor.read_reg(EBP, &memory, &registers).unwrap(), 0);

    // i386 psABI v1.2 §2.3.1: a zero %ebp marks the deepest frame.
    assert!(!cursor.step_frame_pointer(&memory, &registers).unwrap());
    assert_eq!(cursor.pc(), 0x4005);
}

#[test]
fn frame_pointer_walk_ends_at_a_zero_return_address() {
    let registers = captured(0x1000, 0x8000, 0x8010);
    let mut cursor = Cursor::new(&registers).unwrap();
    let mut stack = vec![0; 0x20];
    stack[0x10..0x18].copy_from_slice(&words(&[0x8040, 0]));
    let memory = SliceMemory::new(0x8000, &stack);
    assert!(!cursor.step_frame_pointer(&memory, &registers).unwrap());
    assert_eq!(cursor.pc(), 0);
}

/// Asserts deviation `x86-frame-pointer-below-sp`: a frame pointer below the stack pointer
/// does not address a frame record, so the walk ends instead of reading it.
#[test]
fn frame_pointer_walk_rejects_implausible_records() {
    let mut stack = vec![0; 0x20];
    stack[0x00..0x08].copy_from_slice(&words(&[0x8040, 0x3005]));
    stack[0x10..0x18].copy_from_slice(&words(&[0x8040, 0x3005]));
    let memory = SliceMemory::new(0x8000, &stack);

    for (sp, ebp) in [
        // Below the stack pointer.
        (0x8004, 0x8000),
        // Unreadable.
        (0x8000, 0x9000),
        // The record would wrap around the 32-bit address space.
        (0x8000, 0xffff_fffc),
    ] {
        let registers = captured(0x1000, sp, ebp);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(!cursor.step_frame_pointer(&memory, &registers).unwrap());
        assert_eq!(cursor.pc(), 0x1000);
        assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), sp);
    }

    // At the stack pointer is fine: `push %ebp; mov %esp,%ebp` with nothing else pushed.
    let registers = captured(0x1000, 0x8010, 0x8010);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert!(cursor.step_frame_pointer(&memory, &registers).unwrap());
    assert_eq!(cursor.pc(), 0x3005);
}

/// Asserts deviation `null-call-recovery` for every length of an indirect call and for a direct
/// call to a function that jumped to zero (Intel SDM Vol. 2A, CALL).
#[test]
fn null_call_takes_the_caller_from_the_top_of_the_stack() {
    let calls: [&[u8]; 9] = [
        &[0xff, 0xd0],                               // call *%eax
        &[0xff, 0x13],                               // call *(%ebx)
        &[0xff, 0x53, 0x0c],                         // call *12(%ebx)
        &[0xff, 0x14, 0x24],                         // call *(%esp)
        &[0xff, 0x54, 0x24, 0x08],                   // call *8(%esp)
        &[0xe8, 0x00, 0x01, 0x00, 0x00],             // call rel32
        &[0xff, 0x93, 0x00, 0x01, 0x00, 0x00],       // call *256(%ebx)
        &[0xff, 0x15, 0x00, 0x01, 0x00, 0x00],       // call *256
        &[0xff, 0x14, 0x85, 0x00, 0x01, 0x00, 0x00], // call *256(,%eax,4)
    ];
    for call in calls {
        let mut image = vec![0; 0x40];
        image[0x10 - call.len()..0x10].copy_from_slice(call);
        // The top of the stack, and the frame record of the function that made the call.
        image[0x20..0x24].copy_from_slice(&words(&[0x8010]));
        image[0x30..0x38].copy_from_slice(&words(&[0, 0x4005]));
        let memory = SliceMemory::new(0x8000, &image);
        let registers = captured(0, 0x8020, 0x8030);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(cursor.step_null_call(&memory, &registers).unwrap());
        assert_eq!(cursor.pc(), 0x8010, "{call:x?}");
        assert_eq!(cursor.lookup_ip(), 0x800f);
        assert_eq!(cursor.sp(), 0x8024);
        assert_eq!(cursor.pc_location(), RegisterLocation::Mem(0x8020));
        // No callee ran, so scratch registers survive too.
        for reg in [EAX, ECX, EDX, EBX, EBP, ESI, EDI] {
            assert_eq!(cursor.location(reg), RegisterLocation::Reg(reg as i32));
        }
    }
}

/// Without a call instruction before the address at the top of the stack, `%ebp` leads on.
#[test]
fn zero_pc_without_a_call_follows_the_ebp_chain() {
    let others: [&[u8]; 4] = [
        &[],
        &[0xff, 0xe0],             // jmp *%eax
        &[0xff, 0xd0, 0x90],       // call *%eax; nop
        &[0xff, 0x14, 0x24, 0x90], // call *(%esp); nop
    ];
    for code in others {
        let mut image = vec![0; 0x40];
        image[0x10 - code.len()..0x10].copy_from_slice(code);
        image[0x20..0x24].copy_from_slice(&words(&[0x8010]));
        image[0x30..0x38].copy_from_slice(&words(&[0, 0x4005]));
        let memory = SliceMemory::new(0x8000, &image);
        let registers = captured(0, 0x8020, 0x8030);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(cursor.step_null_call(&memory, &registers).unwrap());
        assert_eq!(cursor.pc(), 0x4005, "{code:x?}");
        assert_eq!(cursor.sp(), 0x8038);
    }

    // An unreadable stack top and no frame pointer end the walk.
    let memory = SliceMemory::new(0x8000, &[]);
    let registers = captured(0, 0x8020, 0);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert!(!cursor.step_null_call(&memory, &registers).unwrap());
    assert!(!cursor.step_null_call(&memory, &registers).unwrap());
}

/// Asserts deviation `x86-ebp-resume`: an EBP-only step keeps callee-saved
/// spill locations from a preceding CFI frame while dropping caller-saved regs.
#[test]
fn frame_pointer_step_preserves_spilled_callee_saved_locations() {
    let registers = captured(0x1000, 0x8000, 0x8010);
    let mut stack = vec![0; 0x20];
    // CFI frame at 0x8000..0x8010: EDI, ESI, EBX spills + saved EIP.
    // EBP frame record at 0x8010..0x8018: saved EBP = 0, caller EIP = 0x4005.
    stack[0x00..0x18].copy_from_slice(&words(&[
        0x5555_6666,
        0x3333_4444,
        0x1111_2222,
        0x2005,
        0,
        0x4005,
    ]));
    let memory = SliceMemory::new(0x8000, &stack);

    let mut cfi = row(ESP, 16);
    cfi.set_reg_rule(EBX, RegRule::Offset(-8)).unwrap();
    cfi.set_reg_rule(ESI, RegRule::Offset(-12)).unwrap();
    cfi.set_reg_rule(EDI, RegRule::Offset(-16)).unwrap();
    cfi.set_reg_rule(ECX, RegRule::Offset(-4)).unwrap();

    let mut cursor = Cursor::new(&registers).unwrap();
    assert!(
        cursor
            .step_dwarf_remote(&cfi, &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x2005);
    assert_eq!(cursor.location(EBX), RegisterLocation::Mem(0x8008));
    assert_eq!(cursor.location(ESI), RegisterLocation::Mem(0x8004));
    assert_eq!(cursor.location(EDI), RegisterLocation::Mem(0x8000));

    assert!(cursor.step_frame_pointer(&memory, &registers).unwrap());
    assert_eq!(cursor.pc(), 0x4005);
    assert_eq!(cursor.location(EBX), RegisterLocation::Mem(0x8008));
    assert_eq!(cursor.location(ESI), RegisterLocation::Mem(0x8004));
    assert_eq!(cursor.location(EDI), RegisterLocation::Mem(0x8000));
    assert_eq!(cursor.read_reg(EBX, &memory, &registers), Ok(0x1111_2222));
    assert_eq!(cursor.read_reg(ESI, &memory, &registers), Ok(0x3333_4444));
    assert_eq!(cursor.read_reg(EDI, &memory, &registers), Ok(0x5555_6666));
    assert_eq!(cursor.location(EAX), RegisterLocation::Null);
    assert_eq!(cursor.location(ECX), RegisterLocation::Null);
    assert_eq!(cursor.location(EDX), RegisterLocation::Null);
}

#[test]
fn remote_step_keeps_caller_registers_but_local_step_drops_them() {
    // Remote defaults (i386 psABI): caller-saved regs keep their locations;
    // locally the same row leaves %eax undefined in the caller frame.
    let registers = captured(0x1000, 0x8000, 0x9000);
    let stack = words(&[0x2005]);
    let memory = SliceMemory::new(0x8000, &stack);

    let mut remote = Cursor::new(&registers).unwrap();
    assert!(
        remote
            .step_dwarf_remote(&row(ESP, 4), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(remote.pc(), 0x2005);
    assert_eq!(remote.location(EAX), RegisterLocation::Reg(EAX as i32));
    assert_eq!(remote.location(ECX), RegisterLocation::Reg(ECX as i32));
    assert_eq!(remote.location(EDX), RegisterLocation::Reg(EDX as i32));

    let mut local = Cursor::new(&registers).unwrap();
    assert!(
        local
            .step_dwarf(&row(ESP, 4), &memory, &memory, &registers)
            .unwrap()
    );
    assert_eq!(local.location(EAX), RegisterLocation::Null);
    assert_eq!(
        local.read_reg(EAX, &memory, &registers),
        Err(UnwindError::BadReg)
    );
}

#[test]
fn set_pc_updates_value_location_and_lookup_reporting() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(EIP as i32));
    cursor.set_pc(0x2345);
    assert_eq!(cursor.pc(), 0x2345);
    assert_eq!(cursor.pc_location(), RegisterLocation::Val(0x2345));
    assert_eq!(cursor.location(EIP), RegisterLocation::Val(0x2345));
}

#[test]
fn set_pc_preserving_location_keeps_writable_save_slot() {
    let registers = captured(0x1000, 0x8000, 0x9000);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(EIP as i32));
    cursor.set_pc_preserving_location(0x2345);
    assert_eq!(cursor.pc(), 0x2345);
    assert_eq!(cursor.location(EIP), RegisterLocation::Val(0x2345));
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(EIP as i32));
    cursor.set_pc_preserving_location(0x3456);
    assert_eq!(cursor.pc(), 0x3456);
    assert_eq!(cursor.location(EIP), RegisterLocation::Val(0x3456));
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(EIP as i32));

    // Also preserve a DW_CFA_register return-address save slot across repeated updates.
    let memory = SliceMemory::new(0, &[]);
    let mut cfi = row(ESP, 4);
    cfi.set_reg_rule(EIP, RegRule::Register(EBP)).unwrap();
    let mut reg_cursor = Cursor::new(&registers).unwrap();
    assert_eq!(
        reg_cursor.step_dwarf(&cfi, &memory, &memory, &registers),
        Ok(true)
    );
    assert_eq!(reg_cursor.pc(), 0x9000);
    assert_eq!(reg_cursor.pc_location(), RegisterLocation::Reg(EBP as i32));
    reg_cursor.set_pc_preserving_location(0x9100);
    reg_cursor.set_pc_preserving_location(0x9200);
    assert_eq!(reg_cursor.pc(), 0x9200);
    assert_eq!(reg_cursor.pc_location(), RegisterLocation::Reg(EBP as i32));
}

struct MissingEip;
impl RegisterReader for MissingEip {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        if reg == EIP {
            Err(UnwindError::BadReg)
        } else {
            Ok(0x8000)
        }
    }
}

#[test]
fn new_rejects_reader_missing_eip() {
    assert!(matches!(Cursor::new(&MissingEip), Err(UnwindError::BadReg)));
}

#[test]
fn greg_offsets_pin_sigcontext_layout() {
    use reunwind_arch_x86::linux::greg_offset;
    // General registers via the DWARF table (Linux sigcontext_32).
    assert_eq!(greg_offset(UNW_X86_EAX), Some(44));
    assert_eq!(greg_offset(UNW_X86_ESP), Some(28));
    assert_eq!(greg_offset(UNW_X86_EIP), Some(56));
    // Public-only registers.
    assert_eq!(greg_offset(9), Some(64)); // EFLAGS
    assert_eq!(greg_offset(10), Some(48)); // TRAPNO
    assert_eq!(greg_offset(44), Some(0)); // GS
    assert_eq!(greg_offset(45), Some(4)); // FS
    assert_eq!(greg_offset(46), Some(8)); // ES
    assert_eq!(greg_offset(47), Some(12)); // DS
    assert_eq!(greg_offset(48), Some(72)); // SS
    assert_eq!(greg_offset(49), Some(60)); // CS
    assert_eq!(greg_offset(50), None);
    assert_eq!(greg_offset(-1), None);
    assert_eq!(greg_offset(999), None);
}

// Intel386 psABI §2.4.2 Table 2.14 and DWARF 5 §6.4.2.3: EFLAGS is column 9, ST1 12
// and GS 45. GDB's i386_svr4_reg_to_regnum assigns FCW to 37.
#[test]
fn flags_x87_and_selectors_follow_their_rules() {
    let regs = captured(0x1000, 0x8000, 0x800c);
    let mut cursor = Cursor::new(&regs).unwrap();
    let stack = words(&[0x203, 0x2000, 0x3000, 0, 0x4000]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut first = row(ESP, 8);
    first.set_reg_rule(9, RegRule::Offset(-8)).unwrap();
    first.set_reg_rule(12, RegRule::Register(13)).unwrap();
    first.set_reg_rule(37, RegRule::Register(9)).unwrap();
    first.set_reg_rule(39, RegRule::Register(EDX)).unwrap();
    first.set_reg_rule(45, RegRule::Undefined).unwrap();
    assert!(cursor.step_dwarf(&first, &memory, &memory, &regs).unwrap());
    let mut second = row(ESP, 4);
    second.set_reg_rule(13, RegRule::Register(9)).unwrap();
    assert!(cursor.step_dwarf(&second, &memory, &memory, &regs).unwrap());
    // No register save of an x87 value fits in EFLAGS, and columns without rules stay put.
    for (column, expected) in [
        (9, RegisterLocation::Mem(0x8000)),
        (11, RegisterLocation::Reg(11)),
        (12, RegisterLocation::Reg(13)),
        (13, RegisterLocation::Null),
        (37, RegisterLocation::Reg(9)),
        (44, RegisterLocation::Reg(44)),
        (45, RegisterLocation::Null),
        (46, RegisterLocation::Null),
    ] {
        assert_eq!(cursor.other_location(column), expected, "column {column}");
    }
    assert_eq!(cursor.simd_location(39), RegisterLocation::Reg(EDX as i32));
}

// Intel386 psABI §2.4.2 Table 2.14 and DWARF 5 §6.4.2.3.
// Register rules use the old locations even when two columns swap.
#[test]
fn simd_register_rules_compose_before_volatile_defaults() {
    let regs = captured(0x1000, 0x8000, 0x800c);
    let mut cursor = Cursor::new(&regs).unwrap();
    let stack = words(&[0x1f80, 0x2000, 0x3000, 0, 0x4000]);
    let memory = SliceMemory::new(0x8000, &stack);
    let mut first = row(ESP, 8);
    first.set_reg_rule(21, RegRule::Register(22)).unwrap();
    first.set_reg_rule(22, RegRule::Register(21)).unwrap();
    first.set_reg_rule(39, RegRule::Offset(-8)).unwrap();
    assert!(cursor.step_dwarf(&first, &memory, &memory, &regs).unwrap());
    assert_eq!(cursor.simd_location(21), RegisterLocation::Reg(22));
    assert_eq!(cursor.simd_location(22), RegisterLocation::Reg(21));
    assert_eq!(cursor.simd_location(23), RegisterLocation::Null);
    assert_eq!(cursor.simd_location(39), RegisterLocation::Mem(0x8000));

    let mut second = row(ESP, 4);
    second.set_reg_rule(21, RegRule::SameValue).unwrap();
    second.set_reg_rule(23, RegRule::Register(22)).unwrap();
    assert!(cursor.step_dwarf(&second, &memory, &memory, &regs).unwrap());
    assert_eq!(cursor.simd_location(21), RegisterLocation::Reg(22));
    assert_eq!(cursor.simd_location(22), RegisterLocation::Null);
    assert_eq!(cursor.simd_location(23), RegisterLocation::Reg(21));
    assert!(cursor.step_frame_pointer(&memory, &regs).unwrap());
    for col in 21..=28 {
        assert_eq!(cursor.simd_location(col), RegisterLocation::Null);
    }
    assert_eq!(cursor.simd_location(39), RegisterLocation::Mem(0x8000));
}

#[test]
fn undefined_return_column_keeps_sp_and_pc_locations_consistent() {
    let regs = captured(0x1000, 0x8000, 0x9000);
    let stack = words(&[0x2005, 0x3005]);
    let memory = SliceMemory::new(0x8000, &stack);

    // Outermost frame: EIP undefined, CFA advances SP by 16.
    let mut cursor = Cursor::new(&regs).unwrap();
    let mut outermost = row(ESP, 16);
    outermost.set_reg_rule(EIP, RegRule::Undefined).unwrap();
    assert_eq!(
        cursor.step_dwarf(&outermost, &memory, &memory, &regs),
        Ok(false)
    );
    assert_eq!(cursor.pc(), 0);
    assert_eq!(cursor.pc_location(), RegisterLocation::Null);
    assert_eq!(cursor.sp(), 0x8000);
    assert_eq!(cursor.sp_location(), RegisterLocation::Reg(ESP as i32));
    assert!(cursor.is_exhausted());

    // Custom return_addr_reg != EIP that is undefined while EIP has an explicit rule.
    let mut cursor = Cursor::new(&regs).unwrap();
    let mut custom = CfiRegState::new(ECX, 4, false);
    custom.cfa = CfaRule::RegisterOffset {
        reg: ESP,
        offset: 8,
    };
    custom.set_reg_rule(ECX, RegRule::Undefined).unwrap();
    custom.set_reg_rule(EIP, RegRule::Offset(-4)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&custom, &memory, &memory, &regs),
        Ok(false)
    );
    assert_eq!(cursor.pc(), 0);
    assert_eq!(cursor.pc_location(), RegisterLocation::Null);
    assert_eq!(cursor.sp(), 0x8000);
    assert_eq!(cursor.sp_location(), RegisterLocation::Reg(ESP as i32));
}

#[test]
fn auxiliary_expression_errors_degrade_except_stop_unwind_and_read_tracked_words() {
    use reunwind_core::MemoryAccess;

    struct StopAt {
        base: u64,
        bytes: Vec<u8>,
        stop_addr: u64,
    }
    impl StopAt {
        fn hits(&self, addr: u64, len: u64) -> bool {
            addr <= self.stop_addr && self.stop_addr < addr.saturating_add(len)
        }
    }
    impl MemoryAccess for StopAt {
        fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
            if self.hits(addr, 1) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u8(addr)
        }
        fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
            if self.hits(addr, 2) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u16(addr)
        }
        fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
            if self.hits(addr, 4) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u32(addr)
        }
        fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
            if self.hits(addr, 8) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u64(addr)
        }
    }

    // DWARF expressions:
    // - DW_OP_deref (0x06): dereferences CFA; fails when CFA points outside memory or at stop_addr.
    // - DW_OP_breg9 0 (0x79, 0x00): reads EFLAGS (column 9).
    // - DW_OP_bregx 39 0 (0x92, 39, 0): reads MXCSR (column 39).
    // - DW_OP_bregx 37 0 (0x92, 37, 0): reads FCW (column 37, 2 bytes in memory).
    // - DW_OP_breg0 0 (0x70, 0x00): reads EAX (unavailable after first local step).
    let mut exprs = Vec::new();
    let deref_off = exprs.len() as u64;
    exprs.extend_from_slice(&[0x06]); // DW_OP_deref
    let deref_len = 1;
    let breg0_off = exprs.len() as u64;
    exprs.extend_from_slice(&[0x70, 0x00]); // DW_OP_breg0 0
    let breg0_len = 2;
    let breg9_off = exprs.len() as u64;
    exprs.extend_from_slice(&[0x79, 0x00]); // DW_OP_breg9 0
    let breg9_len = 2;
    let breg39_off = exprs.len() as u64;
    exprs.extend_from_slice(&[0x92, 39, 0]); // DW_OP_bregx 39 0
    let breg39_len = 3;
    let breg37_off = exprs.len() as u64;
    exprs.extend_from_slice(&[0x92, 37, 0]); // DW_OP_bregx 37 0
    let breg37_len = 3;
    let unwind_mem = SliceMemory::new(0x1_0000, &exprs);

    // Stack layout at 0x8000:
    //   0x8000: EFLAGS = 0x0246
    //   0x8004: MXCSR  = 0x1f80
    //   0x8008: FCW    = 0x037f (low 16 bits, upper 16 bits = 0xdead)
    //   0x800c: RA1    = 0x2005
    //   0x8010: RA2    = 0x3005
    let stack = words(&[0x0246, 0x1f80, 0xdead_037f, 0x2005, 0x3005]);
    let regs = captured(0x1000, 0x8000, 0x9000);
    let mem = SliceMemory::new(0x8000, &stack);

    // Step 1: spill EFLAGS, MXCSR, FCW and drop EAX (volatile).
    let mut cursor = Cursor::new(&regs).unwrap();
    let mut first = row(ESP, 16);
    first.set_reg_rule(9, RegRule::Offset(-16)).unwrap();
    first.set_reg_rule(39, RegRule::Offset(-12)).unwrap();
    first.set_reg_rule(37, RegRule::Offset(-8)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&first, &unwind_mem, &mem, &regs),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x2005);

    // Step 2: XMM0 expression reads unavailable EAX (degrades to Null),
    // while EFLAGS/MXCSR/FCW val_expressions read the previously spilled word columns.
    let mut second = row(ESP, 4);
    second
        .set_reg_rule(
            21,
            RegRule::Expression {
                addr: 0x1_0000 + breg0_off,
                len: breg0_len,
            },
        )
        .unwrap();
    second
        .set_reg_rule(
            9,
            RegRule::ValExpression {
                addr: 0x1_0000 + breg9_off,
                len: breg9_len,
            },
        )
        .unwrap();
    second
        .set_reg_rule(
            39,
            RegRule::ValExpression {
                addr: 0x1_0000 + breg39_off,
                len: breg39_len,
            },
        )
        .unwrap();
    second
        .set_reg_rule(
            37,
            RegRule::ValExpression {
                addr: 0x1_0000 + breg37_off,
                len: breg37_len,
            },
        )
        .unwrap();
    assert_eq!(
        cursor.step_dwarf(&second, &unwind_mem, &mem, &regs),
        Ok(true)
    );
    assert_eq!(cursor.pc(), 0x3005);
    assert_eq!(cursor.simd_location(21), RegisterLocation::Null);
    assert_eq!(cursor.other_location(9), RegisterLocation::Val(0x0246));
    assert_eq!(cursor.simd_location(39), RegisterLocation::Val(0x1f80));
    assert_eq!(cursor.other_location(37), RegisterLocation::Val(0x037f));

    // Explicit StopUnwind during an auxiliary XMM0 expression must propagate.
    let stop_mem = StopAt {
        base: 0x8000,
        bytes: words(&[0x2005, 0x9999]),
        stop_addr: 0x8004,
    };
    let mut stop_cursor = Cursor::new(&regs).unwrap();
    let mut stop_row = row(ESP, 4);
    stop_row
        .set_reg_rule(
            21,
            RegRule::Expression {
                addr: 0x1_0000 + deref_off,
                len: deref_len,
            },
        )
        .unwrap();
    assert_eq!(
        stop_cursor.step_dwarf(&stop_row, &unwind_mem, &stop_mem, &regs),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!(stop_cursor.pc(), 0x1000);
}

#[test]
fn set_pc_zero_keeps_activation_unexhausted_and_marks_non_activation_exhausted() {
    let regs = captured(0x1000, 0x8000, 0x9000);
    let mut active = Cursor::new(&regs).unwrap();
    active.set_pc(0);
    assert!(!active.is_exhausted());
    active.set_pc_preserving_location(0);
    assert!(!active.is_exhausted());

    let mut non_active = Cursor::from_capture(&regs, false).unwrap();
    non_active.set_pc(0);
    assert!(non_active.is_exhausted());
    non_active.set_pc(0x2000);
    assert!(!non_active.is_exhausted());
    non_active.set_pc_preserving_location(0);
    assert!(non_active.is_exhausted());
}

#[test]
fn follows_call_rejects_two_byte_sib_without_reading_return_pc() {
    use reunwind_core::MemoryAccess;

    struct StopAtReturn {
        base: u64,
        bytes: Vec<u8>,
        stop_addr: u64,
    }
    impl StopAtReturn {
        fn hits(&self, addr: u64, len: u64) -> bool {
            addr <= self.stop_addr && self.stop_addr < addr.saturating_add(len)
        }
    }
    impl MemoryAccess for StopAtReturn {
        fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
            if self.hits(addr, 1) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u8(addr)
        }
        fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
            if self.hits(addr, 2) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u16(addr)
        }
        fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
            if self.hits(addr, 4) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u32(addr)
        }
        fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
            if self.hits(addr, 8) {
                return Err(UnwindError::StopUnwind);
            }
            SliceMemory::new(self.base, &self.bytes).read_u64(addr)
        }
    }

    // 7-byte indirect call `call *0x14ff0000(,%eax,4)`: last two bytes are `ff 14`
    // (modrm = 0x14 -> mode 0, reg 2, rm 4 -> requires SIB), ending right at 0x8010.
    let mut image = vec![0u8; 0x30];
    image[0x09..0x10].copy_from_slice(&[0xff, 0x14, 0x85, 0x00, 0x00, 0xff, 0x14]);
    image[0x20..0x24].copy_from_slice(&words(&[0x8010]));
    let mem = StopAtReturn {
        base: 0x8000,
        bytes: image,
        stop_addr: 0x8010,
    };
    let regs = captured(0, 0x8020, 0);
    let mut cursor = Cursor::new(&regs).unwrap();
    assert_eq!(cursor.step_null_call(&mem, &regs), Ok(true));
    assert_eq!(cursor.pc(), 0x8010);
    assert_eq!(cursor.sp(), 0x8024);
}

#[test]
fn memory_reads_enforce_32_bit_bounds_on_64_bit_hosts() {
    // 64-bit backing slice spanning across the 4 GiB boundary.
    let bytes = [0x11u8; 16];
    let mem = SliceMemory::new(0xffff_fff8, &bytes);

    // step_null_call must not read across 4 GiB when sp = 0xffff_fffe (caller_sp overflows 32 bits).
    let regs = captured(0, 0xffff_fffe, 0);
    let mut cursor = Cursor::new(&regs).unwrap();
    assert_eq!(cursor.step_null_call(&mem, &regs), Ok(false));

    // DWARF read_location must reject a 4-byte slot straddling 4 GiB.
    let regs = captured(0x1000, 0xffff_fffe, 0x9000);
    let mut cursor = Cursor::new(&regs).unwrap();
    let mut wrapping = CfiRegState::new(EIP, 4, false);
    wrapping.cfa = CfaRule::RegisterOffset {
        reg: ESP,
        offset: 0,
    };
    wrapping.set_reg_rule(EIP, RegRule::Offset(0)).unwrap();
    assert_eq!(
        cursor.step_dwarf(&wrapping, &mem, &mem, &regs),
        Err(UnwindError::Invalid)
    );
}

#[test]
fn read_location_half_masks_register_and_value_upper_bits() {
    let mut regs = captured(0x1000, 0x8000, 0x9000);
    regs.0[0] = 0xdead_037f; // EAX with nonzero upper 16 bits

    let stack_bytes = words(&[0x2005, 0x3005]);
    let mem = SliceMemory::new(0x8000, &stack_bytes);
    // Expressions:
    // - DW_OP_bregx 45 0 (GS, register-backed in EAX after step 1)
    // - DW_OP_const4u 0xbeef0123 (value-backed FCW after step 1)
    // - DW_OP_bregx 37 0 (FCW, value-backed after step 1)
    let exprs: &[u8] = &[
        0x92, 45, 0, // [0..3] DW_OP_bregx 45, 0
        0x0c, 0x23, 0x01, 0xef, 0xbe, // [3..8] DW_OP_const4u 0xbeef0123
        0x92, 37, 0, // [8..11] DW_OP_bregx 37, 0
    ];
    let expr_mem = SliceMemory::new(0x1_0000, exprs);

    // Frame 1: move GS (col 45) to EAX (col 0) and set FCW (col 37) to Val(0xbeef0123).
    let mut first = row(ESP, 4);
    first.set_reg_rule(45, RegRule::Register(0)).unwrap();
    first
        .set_reg_rule(
            37,
            RegRule::ValExpression {
                addr: 0x1_0000 + 3,
                len: 5,
            },
        )
        .unwrap();

    let mut cursor = Cursor::new(&regs).unwrap();
    assert_eq!(cursor.step_dwarf(&first, &expr_mem, &mem, &regs), Ok(true));

    // Frame 2: read GS (col 45) into EBX (col 3) and FCW (col 37) into ECX (col 1).
    let mut second = row(ESP, 4);
    second
        .set_reg_rule(
            3,
            RegRule::ValExpression {
                addr: 0x1_0000,
                len: 3,
            },
        )
        .unwrap();
    second
        .set_reg_rule(
            1,
            RegRule::ValExpression {
                addr: 0x1_0000 + 8,
                len: 3,
            },
        )
        .unwrap();
    assert_eq!(cursor.step_dwarf(&second, &expr_mem, &mem, &regs), Ok(true));
    assert_eq!(cursor.read_reg(3, &mem, &regs), Ok(0x037f));
    assert_eq!(cursor.read_reg(1, &mem, &regs), Ok(0x0123));
}
