// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! RV64GC instruction parcels (RISC-V Unprivileged ISA 20260120 §§1.5, 28.8 and ch. 36).
//! Register numbers follow RISC-V psABI, Integer Register Convention.

use reunwind_arch_riscv::{Cursor, FP, PC, RA, RegisterLocation, SP, SliceMemory, UnwindError};

const START: u64 = 0x1002;
const STACK: u64 = 0x200;
const LINK: u64 = 0x3008;

fn step(code: &[u16], pc: u64, sp: u64) -> Result<Cursor, UnwindError> {
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = pc;
    regs[SP as usize] = sp;
    regs[RA as usize] = LINK;
    let mut image = vec![0; START as usize];
    image[STACK as usize + 2040..][..8].copy_from_slice(&0x6060u64.to_le_bytes());
    image[STACK as usize..][..8].copy_from_slice(&0x4040u64.to_le_bytes());
    image[STACK as usize + 8..][..8].copy_from_slice(&0x5050u64.to_le_bytes());
    image.extend(code.iter().flat_map(|p| p.to_le_bytes()));
    let mut cursor = Cursor::new(&regs)?;
    cursor.step_without_info(Some(START), &SliceMemory::new(0, &image), &regs)?;
    Ok(cursor)
}

fn scan(code: &[u16]) -> Result<Cursor, UnwindError> {
    step(code, START + 2 * code.len() as u64, STACK)
}

#[test]
fn misaligned_entry_sp_discards_the_scan() {
    // ADDI sp,sp,-8 would leave the caller misaligned (psABI, Stack).
    let frame = scan(&[0x0113, 0xff81]).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
}

#[test]
fn saves_remain_relative_to_entry_sp_across_split_allocations() {
    // C.ADDI16SP -512; C.SDSP s11,504(sp); ADDI sp,sp,-2048;
    // SD ra,2040(sp); ECALL; C.JALR a0 (§§2.4, 2.8, 4.3, 28.3–28.5).
    let code = [
        0x7101, 0xffee, 0x0113, 0x8001, 0x3c23, 0x7e11, 0x0073, 0, 0x9502,
    ];
    let frame = scan(&code).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (0x6060, STACK + 2560));
    assert_eq!(frame.pc_location(), RegisterLocation::Mem(STACK + 2040));
    assert_eq!(frame.location(27), RegisterLocation::Mem(STACK + 2552));
    assert_eq!(frame.location(RA), RegisterLocation::Null);
    // LD ra,2040(sp), ADDI sp,sp,1024 twice, C.LDSP s11,504(sp),
    // C.ADDI16SP +496, C.ADDI sp,16.
    let mut epilogue = code.to_vec();
    epilogue.extend([
        0x3083, 0x7f81, 0x0113, 0x4001, 0x0113, 0x4001, 0x7dfe, 0x617d, 0x0141,
    ]);
    let frame = scan(&epilogue).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
    assert_eq!(frame.location(27), RegisterLocation::Reg(27));
}

#[test]
fn dwarf_rules_after_a_scan_use_the_recovered_stack_pointer() {
    use reunwind_arch_riscv::{CfaRule, CfiRegState, RegRule};
    let mut cursor = scan(&[0x1141, 0xe406, 0x9502]).unwrap();
    let mut regs = [0; PC as usize + 1];
    regs[SP as usize] = STACK;
    let memory = SliceMemory::new(0, &[]);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    row.set_reg_rule(SP, RegRule::SameValue).unwrap();
    row.set_reg_rule(FP, RegRule::Register(SP)).unwrap();
    row.set_reg_rule(RA, RegRule::ValOffset(0)).unwrap();
    assert_eq!(cursor.step_dwarf(&row, &memory, &memory, &regs), Ok(true));
    assert_eq!(cursor.sp(), STACK + 16);
    assert_eq!(cursor.read_reg(FP, &memory, &regs), Ok(STACK + 16));
}

#[test]
fn shadow_stack_push_preserves_ra_for_the_ordinary_spill() {
    // Clang -fcf-protection=return: C.SSPUSH ra, C.ADDI sp,-16,
    // C.SDSP ra,8(sp), C.JALR a0 (§§34.2.4, 28.3–28.5).
    let frame = scan(&[0x6081, 0x1141, 0xe406, 0x9502]).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (0x5050, STACK + 16));
    assert_eq!(frame.pc_location(), RegisterLocation::Mem(STACK + 8));
}

#[test]
fn compressed_saves_and_reloads_take_effect_after_execution() {
    // C.ADDI sp,-16; C.SDSP ra,8(sp); C.SDSP s2,0(sp); C.LDSP s2,0(sp);
    // C.LDSP ra,8(sp); C.ADDI sp,16 (§§28.3.1, 28.5.2).
    let code = [0x1141, 0xe406, 0xe04a, 0x6902, 0x60a2, 0x0141];
    for n in 0..=code.len() {
        let frame = scan(&code[..n]).unwrap();
        let pc = if (2..5).contains(&n) { 0x5050 } else { LINK };
        assert_eq!(frame.pc(), pc);
        assert_eq!(frame.lookup_ip(), pc - 1);
        assert_eq!(frame.sp(), STACK + if (1..6).contains(&n) { 16 } else { 0 });
        let s2 = if n == 3 {
            RegisterLocation::Mem(STACK)
        } else {
            RegisterLocation::Reg(18)
        };
        assert_eq!(frame.location(18), s2);
    }
}

#[test]
fn floating_register_two_and_store_immediates_do_not_write_sp() {
    // C.ADDI sp,-32; C.SDSP a0,0(sp); FSD ft2,8(sp); FLD ft2,8(sp);
    // SB zero,2(sp); C.FSDSP fs0,8(sp); C.FLDSP fs0,8(sp).
    // §§2.6, 22.3 and 28.3.1. In RV64GC the C.FSDSP encoding is a
    // floating-point store, not a Zcmp stack operation (§29.13).
    let frame = scan(&[
        0x1101, 0xe02a, 0x3427, 0x0021, 0x3107, 0x0081, 0x0123, 0x0001, 0xa422, 0x2422,
    ])
    .unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK + 32));
    assert_eq!(frame.location(10), RegisterLocation::Reg(10));
}

#[test]
fn vector_instructions_write_sp_only_through_scalar_destinations() {
    // C.ADDI sp,-32; VADD.VV v2,v4,v6; VMV.S.X v2,a0; VFMV.F.S ft0,v2;
    // VSETIVLI a0,4,e8,m1,ta,ma (§§31.6, 31.11.1, 31.16.1 and 31.16.2).
    let frame = scan(&[
        0x1101, 0x0157, 0x0243, 0x6157, 0x4205, 0x1057, 0x4220, 0x7557, 0xcc02,
    ])
    .unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK + 32));
}

#[test]
fn ambiguous_paths_discard_the_entire_scan() {
    // §§2.4–2.6, 4.3, 28.3–28.5. Branches, jumps, dynamic stack
    // adjustments, invalid saves, truncated and reserved instructions.
    for suffix in [
        &[0x0063, 0][..],
        &[0x006f, 0],
        &[0x8067, 0],
        &[0xc001],
        &[0xe001],
        &[0xa001],
        &[0x8082],
        &[0x02ef, 0],      // JAL t0 to a routine that is the JAL itself
        &[0x02e7, 0x0005], // JALR t0,a0
        &[0x8122],
        &[0x911a],
        &[0x4142],
        &[0x6142],
        &[0x4101],
        &[0x0133, 0x4051],
        &[0x0113, 0xff04],
        &[0x3103, 0x0001],
        &[0x3c23, 0xfe11],
        &[0x6105],    // SP released before reloading the saved registers
        &[0x2001],    // reserved C.ADDIW x0,0
        &[0x6201],    // reserved zero C.LUI, not C.MOP.n
        &[0x4023, 0], // reserved integer store widths
        &[0x5023, 0],
        &[0x6023, 0],
        &[0x7023, 0],
        &[0x6002],                            // reserved C.LDSP with rd = x0
        &[0x000b, 0], // custom instruction with unknown effects (riscv-prologue-unknown-insn)
        &[0xf157, 0x0c05], // VSETVLI sp,a1,e8,m1,ta,ma (§31.6)
        &[0x2157, 0x4230], // VMV.X.S sp,v3 (§31.16.1)
        &[0x0297, 0, 0x1141, 0x82e7, 0x00e2], // AUIPC t0 not followed by JALR t0
        &[0x0113],
        &[0x001f],
        &[0],
        &[0x6101],
    ] {
        // C.ADDI sp,-32; C.SDSP ra,24(sp); C.SDSP s0,16(sp).
        let frame = scan(&[&[0x1101, 0xec06, 0xe822][..], suffix].concat()).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{suffix:x?}");
        assert_eq!(frame.location(FP), RegisterLocation::Reg(FP as i32));
    }
}

#[test]
fn bounds_unreadable_code_and_overflow_do_not_publish_partial_results() {
    let code = [0x1141, 0xe406];
    for pc in [START - 2, START + 3, START + 6, u64::MAX - 1] {
        let frame = step(&code, pc, STACK).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
    }
    let frame = step(&code, START + 4, u64::MAX - 15).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, u64::MAX - 15));
    // Unreadable saved RA is a memory error, not a reason to use the live RA.
    assert_eq!(
        step(&code, START + 4, 0x8000).unwrap_err(),
        UnwindError::Invalid
    );
}

#[test]
fn scan_limit_and_split_instruction() {
    // C.NOP padding and a 32-bit ADDI spanning a read boundary (§§2.4, 28.5.5).
    let mut code = vec![0x0001; 63];
    code.extend([0x0113, 0xfe01]);
    code.resize(4096 / 2, 0x0001);
    assert_eq!(scan(&code).unwrap().sp(), STACK + 32);
    code.push(0x0001);
    assert_eq!(scan(&code).unwrap().sp(), STACK);
}

#[test]
fn step_without_info_with_uses_custom_saved_pc_reader() {
    // C.ADDI sp,-16; C.SDSP ra,8(sp) (§§28.3.1, 28.5.2).
    let code = [0x1141u16, 0xe406];
    let mut image = vec![0; START as usize];
    image.extend(code.iter().flat_map(|p| p.to_le_bytes()));
    let memory = SliceMemory::new(0, &image);

    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = START + 4;
    regs[SP as usize] = STACK;
    regs[RA as usize] = LINK;

    // A short read returning a cleared word ends the walk cleanly.
    let mut cursor = Cursor::new(&regs).unwrap();
    let mut read_addr = None;
    let stepped = cursor
        .step_without_info_with(Some(START), &memory, &regs, |addr| {
            read_addr = Some(addr);
            Ok(0)
        })
        .unwrap();
    assert!(!stepped);
    assert_eq!(read_addr, Some(STACK + 8));
    assert_eq!((cursor.pc(), cursor.sp()), (0, STACK + 16));
    assert_eq!(cursor.pc_location(), RegisterLocation::Mem(STACK + 8));
    assert_eq!(cursor.location(RA), RegisterLocation::Null);

    // An error from the saved-PC reader propagates without mutating the cursor,
    // so retrying after a transient accessor failure recovers cleanly.
    let mut cursor = Cursor::new(&regs).unwrap();
    let err = cursor
        .step_without_info_with(Some(START), &memory, &regs, |_| {
            Err(UnwindError::Unspecified)
        })
        .unwrap_err();
    assert_eq!(err, UnwindError::Unspecified);
    assert_eq!((cursor.pc(), cursor.sp()), (START + 4, STACK));
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(PC as i32));
    assert_eq!(cursor.location(RA), RegisterLocation::Reg(RA as i32));
    // Retry succeeds without double-advancing SP.
    assert_eq!(
        cursor.step_without_info_with(Some(START), &memory, &regs, |addr| {
            assert_eq!(addr, STACK + 8);
            Ok(0x4004)
        }),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x4004, STACK + 16));

    // An explicit stop leaves RA and pc_location intact so retrying succeeds.
    let mut cursor = Cursor::new(&regs).unwrap();
    let err = cursor
        .step_without_info_with(Some(START), &memory, &regs, |_| {
            Err(UnwindError::StopUnwind)
        })
        .unwrap_err();
    assert_eq!(err, UnwindError::StopUnwind);
    assert_eq!((cursor.pc(), cursor.sp()), (START + 4, STACK));
    assert_eq!(cursor.location(RA), RegisterLocation::Reg(RA as i32));
    assert_eq!(cursor.pc_location(), RegisterLocation::Reg(PC as i32));
    let stepped = cursor
        .step_without_info_with(Some(START), &memory, &regs, |addr| {
            assert_eq!(addr, STACK + 8);
            Ok(0x4444)
        })
        .unwrap();
    assert!(stepped);
    assert_eq!((cursor.pc(), cursor.sp()), (0x4444, STACK + 16));

    // Before RA is spilled, the live register is used without calling the memory PC reader.
    regs[PC as usize] = START + 2;
    let mut cursor = Cursor::new(&regs).unwrap();
    let stepped = cursor
        .step_without_info_with(Some(START), &memory, &regs, |_| {
            panic!("saved-PC memory reader must not run for a register RA")
        })
        .unwrap();
    assert!(stepped);
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK + 16));

    // An initial zero PC is an activation (null-call-recovery): it recovers the
    // live RA immediately without scanning or calling the saved-PC reader.
    regs[PC as usize] = 0;
    let mut cursor = Cursor::new(&regs).unwrap();
    let stepped = cursor
        .step_without_info_with(Some(0), &memory, &regs, |_| {
            panic!("saved-PC memory reader must not run for a register RA at pc == 0")
        })
        .unwrap();
    assert!(stepped);
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK));

    // A non-activation zero PC (after an undefined return address) ends the walk
    // immediately without scanning or calling the saved-PC reader.
    use reunwind_arch_riscv::{CfaRule, CfiRegState, RegRule};
    regs[PC as usize] = START;
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    row.set_reg_rule(RA, RegRule::Undefined).unwrap();
    let mut cursor = Cursor::new(&regs).unwrap();
    assert_eq!(cursor.step_dwarf(&row, &memory, &memory, &regs), Ok(false));
    assert_eq!((cursor.pc(), cursor.is_activation()), (0, false));
    let stepped = cursor
        .step_without_info_with(Some(0), &memory, &regs, |_| {
            panic!("saved-PC memory reader must not run when terminal pc == 0")
        })
        .unwrap();
    assert!(!stepped);
    assert_eq!((cursor.pc(), cursor.sp()), (0, STACK));
}

#[test]
fn step_without_info_with_uses_saved_pc_reader_without_procedure_start() {
    use reunwind_arch_riscv::{CfaRule, CfiRegState, RegRule};

    // Frame 1 steps via remote DWARF where RA is saved at STACK + 8; remote DWARF
    // keeps `locations[RA] = Mem(STACK + 8)`. Frame 2 has no CFI and no procedure
    // start (`start == None`), so `step_without_info_with` consumes that memory RA
    // slot through `read_saved_pc`.
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = START;
    regs[SP as usize] = STACK;
    regs[RA as usize] = LINK;

    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 16,
    };
    row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();

    let mut stack = vec![0u8; (STACK + 32) as usize];
    stack[STACK as usize + 8..][..8].copy_from_slice(&0x4444u64.to_le_bytes());
    let memory = SliceMemory::new(0, &stack);

    let mut cursor = Cursor::new(&regs).unwrap();
    assert!(
        cursor
            .step_dwarf_remote(&row, &memory, &memory, &regs)
            .unwrap()
    );
    assert_eq!(cursor.pc(), 0x4444);
    assert_eq!(cursor.location(RA), RegisterLocation::Mem(STACK + 8));

    let mut read_addr = None;
    let stepped = cursor
        .step_without_info_with(None, &memory, &regs, |addr| {
            read_addr = Some(addr);
            Ok(0)
        })
        .unwrap();
    assert!(!stepped);
    assert_eq!(read_addr, Some(STACK + 8));
    assert_eq!(cursor.pc(), 0);
    assert_eq!(cursor.pc_location(), RegisterLocation::Mem(STACK + 8));
    assert_eq!(cursor.location(RA), RegisterLocation::Null);
}

#[expect(clippy::unwrap_used, reason = "test setup")]
/// A frame that a CFI row returned to, with RA spilled at `STACK + 8` and SP at `STACK + 16`.
fn after_cfi_step(memory: &SliceMemory<'_>, regs: &[u64; PC as usize + 1]) -> Cursor {
    use reunwind_arch_riscv::{CfaRule, CfiRegState, RegRule};

    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 16,
    };
    row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
    let mut cursor = Cursor::new(regs).unwrap();
    assert_eq!(
        cursor.step_dwarf_remote(&row, memory, memory, regs),
        Ok(true)
    );
    cursor
}

#[test]
fn consumed_return_address_ends_the_walk() {
    // riscv-consumed-ra
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = START;
    regs[SP as usize] = STACK;
    let mut image = vec![0u8; (STACK + 64) as usize];
    image[STACK as usize + 8..][..8].copy_from_slice(&0x4444u64.to_le_bytes());
    let memory = SliceMemory::new(0, &image);
    let mut cursor = after_cfi_step(&memory, &regs);
    assert_eq!((cursor.pc(), cursor.sp()), (0x4444, STACK + 16));
    assert_eq!(cursor.step_without_info(None, &memory, &regs), Ok(false));
    assert_eq!((cursor.pc(), cursor.sp()), (0, STACK + 16));
    assert_eq!(cursor.location(RA), RegisterLocation::Null);
}

#[test]
fn own_return_address_save_allows_recursion() {
    // 0x4440: addi sp, sp, -16; 0x4444: sd ra, 8(sp); 0x4448: jal; the frame returns to 0x444c.
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = START;
    regs[SP as usize] = STACK;
    let mut image = vec![0u8; 0x4450];
    for (address, insn) in [
        (0x4440, 0xff01_0113u32),
        (0x4444, 0x0011_3423),
        (0x4448, 0x0000_00ef),
    ] {
        image[address..][..4].copy_from_slice(&insn.to_le_bytes());
    }
    for slot in [8, 24] {
        image[STACK as usize + slot..][..8].copy_from_slice(&0x444cu64.to_le_bytes());
    }
    let memory = SliceMemory::new(0, &image);
    let mut cursor = after_cfi_step(&memory, &regs);
    assert_eq!(
        cursor.step_without_info(Some(0x4440), &memory, &regs),
        Ok(true)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x444c, STACK + 32));
}

// Saves through t0-linked millicode (riscv-prologue-save-routine, RISC-V
// Unprivileged ISA 20260120 §§2.5.1 and 29.13.2). The caller's return address and
// saved registers lie in the frame the routine allocates.
const RETURN: u64 = 0x7776;

fn walk(code: &[u16], start: u64, pc: u64) -> Result<Cursor, UnwindError> {
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = pc;
    regs[SP as usize] = STACK;
    regs[RA as usize] = LINK;
    // Every stack doubleword holds the caller's return address.
    let mut image = vec![0; START as usize];
    for slot in image[STACK as usize..][..256].as_chunks_mut::<8>().0 {
        *slot = RETURN.to_le_bytes();
    }
    image.extend(code.iter().flat_map(|p| p.to_le_bytes()));
    let mut cursor = Cursor::new(&regs)?;
    cursor.step_without_info(Some(start), &SliceMemory::new(0, &image), &regs)?;
    Ok(cursor)
}

fn assert_saved(frame: &Cursor, cfa: u64, saved: &[(u64, u64)]) {
    assert_eq!((frame.pc(), frame.sp()), (RETURN, cfa));
    assert_eq!(frame.pc_location(), RegisterLocation::Mem(cfa - 8));
    for &(reg, distance) in saved {
        assert_eq!(
            frame.location(reg),
            RegisterLocation::Mem(cfa - distance),
            "x{reg}"
        );
    }
}

// JAL t0,save; C.ADDI sp,-32; AUIPC ra,0; JALR ra,28(ra); C.NOP. The routine
// allocates 112 bytes, saves s2, s1, s0 and ra at its top, then releases all
// but 32 bytes: C.ADDI16SP -112; C.LI t1,5; C.SDSP s2,80(sp); C.SDSP s1,88(sp);
// C.SDSP s0,96(sp); C.SDSP ra,104(sp); C.SLLI t1,4; C.ADD sp,t1; C.JR t0.
const COMPRESSED: [u16; 18] = [
    0x02ef, 0x0100, 0x1101, 0x0097, 0x0000, 0x80e7, 0x01c0, 0x0001, //
    0x7159, 0x4315, 0xe8ca, 0xeca6, 0xf0a2, 0xf486, 0x0312, 0x911a, 0x8282, 0x8082,
];

#[test]
fn follows_compressed_save_routine_linked_through_t0() {
    // The sample is at the return site of the later call, where ra no longer
    // holds the caller's return address.
    let frame = walk(&COMPRESSED, START, START + 14).unwrap();
    assert_saved(&frame, STACK + 64, &[(FP, 16), (9, 24), (18, 32)]);
    // Right after the routine returns, before the caller's own allocation.
    let frame = walk(&COMPRESSED, START, START + 4).unwrap();
    assert_eq!(frame.sp(), STACK + 32);
}

#[test]
fn follows_uncompressed_save_routine_and_far_call() {
    // JAL t0,save; ADDI sp,sp,-32. The routine: ADDI sp,sp,-112; ADDI t1,zero,5;
    // JAL zero,+4; SD s2,80(sp); SD s1,88(sp); SD s0,96(sp); SD ra,104(sp);
    // SLLI t1,t1,4; ADD sp,t1,sp; JALR zero,0(t0) (§§2.4–2.6, 4.2, 4.3).
    let code = [
        0x02ef, 0x0080, 0x0113, 0xfe01, //
        0x0113, 0xf901, 0x0313, 0x0050, 0x006f, 0x0040, 0x3823, 0x0521, 0x3c23, 0x0491, 0x3023,
        0x0681, 0x3423, 0x0611, 0x1313, 0x0043, 0x0133, 0x0023, 0x8067, 0x0002,
    ];
    let frame = walk(&code, START, START + 8).unwrap();
    assert_saved(&frame, STACK + 64, &[(FP, 16), (9, 24), (18, 32)]);

    // AUIPC t0,0; JALR t0,14(t0); C.ADDI sp,-16; VSETVLI a0,a1,e8,m1,ta,ma.
    // The routine enters at its 12-register entry and jumps through shared
    // store sequences: C.ADDI16SP -112; C.LI t1,0; C.SDSP s11,8(sp); C.J +6;
    // (another entry: C.ADDI16SP -112; C.LI t1,16); C.SDSP s10,16(sp);
    // C.SDSP s9,24(sp); C.J +2; LPAD 0; C.SDSP s2,80(sp); C.SDSP s1,88(sp);
    // C.SDSP s0,96(sp); C.SDSP ra,104(sp); C.ADD sp,t1; C.JR t0 (§§28.4, 34.1.2).
    let code = [
        0x0297, 0x0000, 0x82e7, 0x00e2, 0x1141, 0xf557, 0x0c05, //
        0x7159, 0x4301, 0xe46e, 0xa019, 0x7159, 0x4341, 0xe86a, 0xec66, 0xa009, 0x0017, 0x0000,
        0xe8ca, 0xeca6, 0xf0a2, 0xf486, 0x911a, 0x8282,
    ];
    let frame = walk(&code, START, START + 14).unwrap();
    let saved = [(FP, 16), (9, 24), (18, 32), (25, 88), (26, 96), (27, 104)];
    assert_saved(&frame, STACK + 128, &saved);

    // AUIPC t0,1; JALR t0,-2048(t0); C.ADDI sp,-32, with the compressed
    // routine 2 KiB past the caller.
    let mut code = vec![0x1297, 0x0000, 0x82e7, 0x8002, 0x1101];
    code.resize(0x400, 0x0001);
    code.extend(&COMPRESSED[8..17]);
    let frame = walk(&code, START, START + 10).unwrap();
    assert_saved(&frame, STACK + 64, &[(FP, 16), (9, 24), (18, 32)]);
}

#[test]
fn far_call_link_lasts_one_instruction() {
    // AUIPC t0,0; JALR t0,16(t0) reaches the routine at START + 16. With a
    // C.NOP or ADDI a0,a0,1 between them, t0 is not known to the scan.
    let cases = [
        (&[][..], START + 8),
        (&[0x0001], START + 10),
        (&[0x0513, 0x0015], START + 12),
    ];
    for (between, pc) in cases {
        let mut code = vec![0x0297, 0x0000];
        code.extend(between);
        code.extend([0x82e7, 0x0102]);
        code.resize(8, 0x0001);
        code.extend(&COMPRESSED[8..17]);
        let frame = walk(&code, START, pc).unwrap();
        if between.is_empty() {
            assert_saved(&frame, STACK + 32, &[(FP, 16)]);
        } else {
            assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{between:x?}");
        }
    }
}

#[test]
fn backward_jump_to_save_routine() {
    // The routine precedes the caller: C.ADDI sp,-16; C.SDSP s0,0(sp);
    // C.SDSP ra,8(sp); C.JR t0; then JAL t0,-8 and C.ADDI sp,-48.
    let code = [0x1141, 0xe022, 0xe406, 0x8282, 0xf2ef, 0xff9f, 0x7179];
    let frame = walk(&code, START + 8, START + 14).unwrap();
    assert_saved(&frame, STACK + 64, &[(FP, 16)]);
}

#[test]
fn unknown_save_routine_effects_discard_the_entire_scan() {
    // Insert one instruction before C.LI t1,5 in the compressed routine.
    // C.NOP, C.LI a0,3, C.ADDI a0,1, C.LUI a0,1, LPAD 0 and the `lui t2, 0`
    // of a Zicfilp libgcc leave the frame alone (§§2.4.1, 28.5.2 and 34.1.2).
    let harmless = [
        &[0x0001][..],
        &[0x450d],
        &[0x0505],
        &[0x6505],
        &[0x0017, 0],
        &[0x03b7, 0],
    ];
    for case in harmless {
        let mut code = COMPRESSED[..9].to_vec();
        code.extend(case);
        code.extend(&COMPRESSED[9..]);
        assert_saved(
            &walk(&code, START, START + 14).unwrap(),
            STACK + 64,
            &[(FP, 16)],
        );
    }
    let cases: [&[u16]; 16] = [
        &[0x4081],         // C.LI ra,0 replaces the caller's return address
        &[0x4401],         // C.LI s0,0 replaces the caller's s0
        &[0xf4ce],         // C.SDSP s3,104(sp) under the later save of ra
        &[0xe42a],         // C.SDSP a0,8(sp) stores an untracked register
        &[0x0291],         // C.ADDI t0,4 clobbers the link
        &[0x82aa],         // C.MV t0,a0
        &[0x912a],         // C.ADD sp,a0 with an unknown value
        &[0x6502],         // C.LDSP a0,0(sp)
        &[0x8082],         // C.JR ra
        &[0xa001],         // C.J to itself never returns
        &[0x0de3, 0xfe03], // BEQZ t1
        &[0x0293, 0x0010], // ADDI t0,zero,1
        &[0x0133, 0x00a1], // ADD sp,sp,a0
        &[0x8067, 0x0000], // JALR zero,0(ra)
        &[0x0113, 0x0005], // ADDI sp,a0,0
        &[0x001f],         // longer than 32 bits
    ];
    for case in cases {
        let mut code = COMPRESSED[..9].to_vec();
        code.extend(case);
        code.extend(&COMPRESSED[9..]);
        let frame = walk(&code, START, START + 14).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{case:x?}");
        assert_eq!(frame.location(FP), RegisterLocation::Reg(FP as i32));
    }
    // JAL t0,+12; JAL t0,+8; C.NOP; C.NOP; then the routine. One call
    // follows the routine; a procedure does not call a second one.
    let mut twice = vec![0x02ef, 0x00c0, 0x02ef, 0x0080, 0x0001, 0x0001];
    twice.extend(&COMPRESSED[8..17]);
    assert_eq!(walk(&twice, START, START + 4).unwrap().sp(), STACK + 32);
    let frame = walk(&twice, START, START + 8).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
    // JAL t0,+4096 past the end of readable memory.
    let frame = walk(&[0x12ef, 0x0000, 0x7179], START, START + 6).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
}

#[test]
fn save_routine_stores_entry_values() {
    // LPAD 0, NOP, C.NOP, and the shadow call stack push C.ADDI gp,8;
    // SD ra,-8(gp) leave ra and s0–s11 alone (§§2.4.1, 2.6 and 34.1.2).
    let prefixes = [
        &[0x0017, 0][..],
        &[0x0013, 0],
        &[0x0001, 0x0001],
        &[0x01a1, 0xbc23, 0xfe11],
    ];
    for prefix in prefixes {
        // JAL t0,+12, then C.NOP padding up to the routine.
        let mut code = prefix.to_vec();
        code.extend([0x02ef, 0x00c0]);
        code.resize(prefix.len() + 6, 0x0001);
        code.extend(&COMPRESSED[8..17]);
        let pc = START + 2 * prefix.len() as u64 + 4;
        assert_saved(&walk(&code, START, pc).unwrap(), STACK + 32, &[(FP, 16)]);
    }
    // C.LI ra,0, C.MV s0,a0, C.ANDI s0,0 or C.ADDI4SPN s0,sp,16 before the
    // call: the routine would save a value that is not the caller's.
    for clobber in [0x4081, 0x842a, 0x8801, 0x0800] {
        let mut code = vec![clobber, 0x02ef, 0x00c0];
        code.resize(7, 0x0001);
        code.extend(&COMPRESSED[8..17]);
        let frame = walk(&code, START, START + 6).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{clobber:x}");
    }
}

#[test]
fn stores_may_not_overwrite_another_registers_save() {
    // JAL t0,+16; C.ADDI sp,-32; then one store, C.NOP padding and the
    // compressed routine. ra is saved at 56(sp), s0 at 48(sp), s1 at 40(sp)
    // and s2 at 32(sp).
    let cases: [(&[u16], bool); 10] = [
        (&[0xfc06], true),          // C.SDSP ra,56(sp) stores the same value
        (&[0xe02a], true),          // C.SDSP a0,0(sp) is disjoint
        (&[0xec2a], true),          // C.SDSP a0,24(sp) is adjacent
        (&[0xfc2a], false),         // C.SDSP a0,56(sp)
        (&[0xde2a], false),         // C.SWSP a0,60(sp) tears the save
        (&[0xde06], false),         // C.SWSP ra,60(sp) tears it too
        (&[0xb82a], false),         // C.FSDSP fa0,48(sp)
        (&[0x0fa3, 0x02a1], false), // SB a0,63(sp)
        (&[0x3c23, 0x02a1], false), // SD a0,56(sp)
        (&[0x302f, 0x0001], true),  // AMOADD.D zero,zero,(sp) writes 0(sp)
    ];
    for (store, kept) in cases {
        let mut code = vec![0x02ef, 0x0100, 0x1101];
        code.extend(store);
        code.resize(8, 0x0001);
        code.extend(&COMPRESSED[8..17]);
        let frame = walk(&code, START, START + 6 + 2 * store.len() as u64).unwrap();
        if kept {
            assert_saved(&frame, STACK + 64, &[(FP, 16), (9, 24), (18, 32)]);
        } else {
            assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{store:x?}");
        }
    }
}

#[test]
fn saves_hold_entry_values() {
    // C.ADDI sp,-32; C.SDSP s0,16(sp); C.SDSP ra,24(sp); C.MV s0,a0; then
    // C.SDSP s0,0(sp) and C.SDSP ra,8(sp) spill copies to locals. The
    // first saves stay (deviation riscv-prologue-store-tracking).
    let code = [0x1101, 0xe822, 0xec06, 0x842a, 0xe022, 0xe406];
    assert_saved(
        &walk(&code, START, START + 12).unwrap(),
        STACK + 32,
        &[(FP, 16)],
    );
    // C.ADDI sp,-16; C.SDSP s0,0(sp); C.SDSP ra,8(sp); then one instruction.
    // Storing the modified s0 over its save, or a byte or word AMO on the
    // save, discards the scan. LR.D only reads (§§13.2 and 16.1). A vector
    // store through sp has no fixed extent (§31.7).
    let cases: [(&[u16], bool); 6] = [
        (&[0x842a, 0xe022], false), // C.MV s0,a0; C.SDSP s0,0(sp)
        (&[0x002f, 0x00a1], false), // AMOADD.B zero,a0,(sp)
        (&[0x202f, 0x00a1], false), // AMOADD.W zero,a0,(sp)
        (&[0x0027, 0x0201], false), // VSE8.V v0,(sp)
        (&[0x332f, 0x1001], true),  // LR.D t1,(sp)
        (&[0x0001], true),          // C.NOP
    ];
    for (insn, kept) in cases {
        let mut code = vec![0x1141, 0xe022, 0xe406];
        code.extend(insn);
        let frame = walk(&code, START, START + 6 + 2 * insn.len() as u64).unwrap();
        if kept {
            assert_saved(&frame, STACK + 16, &[(FP, 16)]);
        } else {
            assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{insn:x?}");
        }
    }
}

#[test]
fn save_routine_constants_and_hints() {
    // C.LI t1,-16; C.ADD sp,t1; C.SDSP ra,8(sp); C.JR t0, and LUI t1,0xfffff;
    // ADDI t1,t1,2047; ADDI t1,t1,2033; C.ADD sp,t1; C.SDSP ra,8(sp); C.JR t0
    // (§§2.4.1, 28.5.1 and 28.5.3). Both allocate 16 bytes.
    let routines: [&[u16]; 3] = [
        &[0x5341, 0x911a, 0xe406, 0x8282],
        &[
            0xf337, 0xffff, 0x0313, 0x7ff3, 0x0313, 0x7f13, 0x911a, 0xe406, 0x8282,
        ],
        // C.LUI t1,-1 (-4096); ADDI t1,t1,2047 twice; ADDI t1,t1,-14; then
        // C.ADDI ra,0, C.ADD x0,a0 and C.SLLI ra,0 HINTs (§28.7).
        &[
            0x737d, 0x0313, 0x7ff3, 0x0313, 0x7ff3, 0x0313, 0xff23, 0x0081, 0x902a, 0x0082, 0x911a,
            0xe406, 0x8282,
        ],
    ];
    for routine in routines {
        let mut code = vec![0x02ef, 0x0040];
        code.extend(routine);
        assert_saved(&walk(&code, START, START + 4).unwrap(), STACK + 16, &[]);
    }
}

#[test]
fn far_call_target_overflow_cancels_the_scan() {
    // AUIPC t0,0x7ffff; JALR t0,0(t0) near the top of the address space.
    let base = u64::MAX - 15;
    let code: [u16; 4] = [0xf297, 0x7fff, 0x82e7, 0x0002];
    let bytes: Vec<u8> = code.iter().flat_map(|p| p.to_le_bytes()).collect();
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = base + 8;
    regs[SP as usize] = STACK;
    regs[RA as usize] = LINK;
    let mut cursor = Cursor::new(&regs).unwrap();
    cursor
        .step_without_info(Some(base), &SliceMemory::new(base, &bytes), &regs)
        .unwrap();
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK));
}

#[test]
fn accessor_stop_during_the_scan_is_reported() {
    use reunwind_arch_riscv::MemoryAccess;

    // unw_create_addr_space(3): -UNW_ESTOPUNWIND from access_mem ends the
    // walk instead of counting as unreadable code.
    struct Stop;
    impl MemoryAccess for Stop {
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
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = START + 4;
    regs[SP as usize] = STACK;
    regs[RA as usize] = LINK;
    let mut cursor = Cursor::new(&regs).unwrap();
    assert_eq!(
        cursor.step_without_info(Some(START), &Stop, &regs),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (START + 4, STACK));
}

#[test]
fn loads_hints_and_atomics_keep_entry_values() {
    // C.ADDI sp,-16; C.SDSP ra,8(sp); C.SDSP s0,0(sp); C.LDSP s0,16(sp)
    // loads a stack argument, then JAL ra,0 calls. The save of s0 stays.
    let code = [0x1141, 0xe406, 0xe022, 0x6442, 0x00ef, 0x0000];
    assert_saved(
        &walk(&code, START, START + 12).unwrap(),
        STACK + 16,
        &[(FP, 16)],
    );
    // C.ADDI ra,0, C.SRLI s0,0 and C.SRAI s0,0 are HINTs (§28.7), and
    // AMOCAS.Q with rd = x0 writes no register (§15.1), so the saves that
    // follow count.
    for prefix in [&[0x0081][..], &[0x8001], &[0x8401], &[0x402f, 0x28c5]] {
        let mut code = prefix.to_vec();
        code.extend([0x1141, 0xe406, 0xe022]);
        let pc = START + 2 * code.len() as u64;
        assert_saved(&walk(&code, START, pc).unwrap(), STACK + 16, &[(FP, 16)]);
    }
    // AMOCAS.Q a1,a2,(a0) has a reserved odd rd.
    let frame = walk(&[0x45af, 0x28c5, 0x1141, 0xe406], START, START + 8).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
}

#[test]
fn stores_through_frame_addresses_are_checked() {
    // C.ADDI sp,-32; C.SDSP ra,24(sp); C.SDSP s0,16(sp), then a store that
    // reaches the save of ra through another register (§§2.4.1, 2.6, 28.3.2).
    let save = [0x1101, 0xec06, 0xe822];
    let cases: [&[u16]; 6] = [
        // ADDI t1,sp,24; SD a0,0(t1)
        &[0x0313, 0x0181, 0x3023, 0x00a3],
        // C.ADDI4SPN s0,sp,32; SD a0,-8(s0)
        &[0x1000, 0x3c23, 0xfea4],
        // C.ADDI4SPN s0,sp,16; C.SD a0,8(s0) or C.SW a0,12(s0)
        &[0x0800, 0xe408],
        &[0x0800, 0xc448],
        // C.ADDI4SPN a0,sp,8; JAL ra,0; C.SD a1,0(a0): the callee may
        // return the frame address it was given.
        &[0x0028, 0x00ef, 0x0000, 0xe10c],
        // CBO.ZERO (sp) zeroes a whole cache block (§20.7.4).
        &[0x200f, 0x0041],
    ];
    for case in cases {
        let mut code = save.to_vec();
        code.extend(case);
        let frame = walk(&code, START, START + 2 * code.len() as u64).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{case:x?}");
    }
    // C.ADDI4SPN s0,sp,16; C.LD a1,8(s0) only reads.
    let mut code = save.to_vec();
    code.extend([0x0800, 0x640c]);
    let pc = START + 2 * code.len() as u64;
    assert_saved(&walk(&code, START, pc).unwrap(), STACK + 32, &[(FP, 16)]);
    // AMOCAS.Q a0,a1,(a0) reserves its odd rs2 (§15.1).
    let frame = walk(&[0x452f, 0x28b5, 0x1141, 0xe406], START, START + 8).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));
}

#[test]
fn clang_o0_frame() {
    // clang -O0 for `long f(long x) { long a[4]; a[1] = x; return g(a) + a[2]; }`:
    // C.ADDI16SP -64; C.SDSP ra,56(sp); C.SDSP s0,48(sp); C.ADDI4SPN s0,sp,64;
    // C.SDSP a0,40(sp); C.LDSP a0,40(sp); C.SDSP a0,16(sp); C.ADDI4SPN a0,sp,8;
    // AUIPC ra,0; JALR ra,0(ra); C.LDSP a1,24(sp); C.ADD a0,a1; C.LDSP ra,56(sp);
    // C.LDSP s0,48(sp); C.ADDI16SP 64.
    let code = [
        0x7139, 0xfc06, 0xf822, 0x0080, 0xf42a, 0x7522, 0xe82a, 0x0028, 0x0097, 0x0000, 0x80e7,
        0x0000, 0x65e2, 0x952e, 0x70e2, 0x7442, 0x6121,
    ];
    for pc in [6, 8, 14, 16, 24, 26, 28] {
        let frame = walk(&code, START, START + pc).unwrap();
        assert_saved(&frame, STACK + 64, &[(FP, 16)]);
    }
    // After ra is reloaded from its save, and after the frame is released.
    for (pc, sp) in [(30, STACK + 64), (34, STACK)] {
        let frame = walk(&code, START, START + pc).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, sp));
    }
}

#[test]
fn call_results_may_hold_passed_frame_addresses() {
    // C.ADDI sp,-32; C.SDSP ra,24(sp); C.SDSP s0,16(sp), then JAL ra,0 and
    // C.SD a2,0(a0). a0 returns the result (RISC-V psABI, Integer Calling Convention).
    let save = [0x1101, 0xec06, 0xe822];
    let call = [0x00ef, 0x0000, 0xe110];
    let cases: [&[u16]; 6] = [
        // clang -O2 for `*h(x, &local) = y`: C.ADDI4SPN a1,sp,8 passes a
        // frame address, which h may return.
        &[0x002c],
        // C.ADDI4SPN a1,sp,8; SD a1,0(gp); C.LI a1,0 stores it first, or
        // passes it on the stack with C.SDSP a1,0(sp) instead.
        &[0x002c, 0xb023, 0x00b1, 0x4581],
        &[0x002c, 0xe02e, 0x4581],
        // C.MV t2,sp passes a static chain, as LLVM does for `nest`, and
        // ADDI t5,sp,24 an LLVM fastcc argument.
        &[0x838a],
        &[0x0f13, 0x0181],
        // ADDI t4,sp,24; AMOCAS.Q a2,t3,(a0); C.LI t4,0 stores the pair t3
        // and t4 (§15.1).
        &[0x0e93, 0x0181, 0x462f, 0x29c5, 0x4e81],
    ];
    for case in cases {
        let mut code = save.to_vec();
        code.extend(case);
        code.extend(call);
        let frame = walk(&code, START, START + 2 * code.len() as u64).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (LINK, STACK), "{case:x?}");
    }
    // Without a frame address passed or stored, a0 does not point into it.
    // Clang -O2 may leave one in t0 or t1 (ADDI t1,sp,8), which no
    // convention passes.
    for prefix in [&[][..], &[0x0313, 0x0081]] {
        let mut code = save.to_vec();
        code.extend(prefix);
        code.extend(call);
        let pc = START + 2 * code.len() as u64;
        assert_saved(&walk(&code, START, pc).unwrap(), STACK + 32, &[(FP, 16)]);
    }
}

#[test]
fn t0_and_save_routine_temporaries_lose_frame_addresses() {
    // C.ADDI sp,-32; C.SDSP ra,24(sp); C.SDSP s0,16(sp); ADDI t0,sp,24;
    // AUIPC t0,0; SD a0,0(t0) stores outside the frame (§2.4.1).
    let code = [
        0x1101, 0xec06, 0xe822, 0x0293, 0x0181, 0x0297, 0x0000, 0xb023, 0x00a2,
    ];
    let pc = START + 2 * code.len() as u64;
    assert_saved(&walk(&code, START, pc).unwrap(), STACK + 32, &[(FP, 16)]);
    // ADDI t1,sp,-16; JAL t0,+8; SD a0,0(t1), with the routine of
    // COMPRESSED, whose C.LI t1,5 replaces the frame address in t1.
    let mut code = vec![0x0313, 0xff01, 0x02ef, 0x0080, 0x3023, 0x00a3];
    code.extend(&COMPRESSED[8..]);
    let frame = walk(&code, START, START + 12).unwrap();
    assert_saved(&frame, STACK + 32, &[(FP, 16), (9, 24), (18, 32)]);
}

/// Steps a frame at `pc` in `code`, placed at `base`, with sp = 0x100 and
/// every stack doubleword up to `base` holding [`RETURN`].
fn walk_large(code: &[u16], base: u64, pc: u64) -> Result<Cursor, UnwindError> {
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = base + pc;
    regs[SP as usize] = 0x100;
    regs[RA as usize] = LINK;
    let mut image = vec![0; base as usize];
    for slot in image[0x100..].as_chunks_mut::<8>().0 {
        *slot = RETURN.to_le_bytes();
    }
    image.extend(code.iter().flat_map(|p| p.to_le_bytes()));
    let mut cursor = Cursor::new(&regs)?;
    cursor.step_without_info(Some(base), &SliceMemory::new(0, &image), &regs)?;
    Ok(cursor)
}

#[test]
fn large_frames_allocate_through_a_register_constant() {
    // Deviation riscv-prologue-register-adjust: pinned libunwind cancels here.
    // clang -O0 for `long f(void) { long a[1000]; g(a); return a[3]; }`:
    // C.ADDI16SP -496; C.SDSP ra,488(sp); C.SDSP s0,480(sp); C.ADDI4SPN
    // s0,sp,496; C.LUI a0,2; ADDI a0,a0,-656; SUB sp,sp,a0; C.ADDI4SPN
    // a0,sp,8; AUIPC ra,0; JALR ra,0(ra); C.LDSP a0,32(sp); C.LUI a1,2;
    // ADDI a1,a1,-656; C.ADD sp,a1; C.LDSP ra,488(sp); C.LDSP s0,480(sp);
    // C.ADDI16SP 496 (§§2.4.1, 2.4.2, 28.5).
    let code = [
        0x7141, 0xf786, 0xf3a2, 0x1b80, 0x6509, 0x0513, 0xd705, 0x0133, 0x40a1, 0x0028, 0x0097,
        0x0000, 0x80e7, 0x0000, 0x7502, 0x6589, 0x8593, 0xd705, 0x912e, 0x70be, 0x741e, 0x617d,
    ];
    let base = 0x2400;
    // After the allocation, after the call and after the release.
    for (pc, depth) in [(0x12, 0x1f60), (0x1c, 0x1f60), (0x26, 0x1f0)] {
        let frame = walk_large(&code, base, pc).unwrap();
        assert_saved(&frame, 0x100 + depth, &[(FP, 16)]);
    }
    // clang -O2 for `long a[100000]` builds the size with a full LUI:
    // C.ADDI16SP -496; C.SDSP ra,488(sp); LUI a0,195; ADDI a0,a0,800;
    // SUB sp,sp,a0.
    let code = [
        0x7141, 0xf786, 0x3537, 0x000c, 0x0513, 0x3205, 0x0133, 0x40a1,
    ];
    let frame = walk_large(&code, 0xc3800, 16).unwrap();
    assert_saved(&frame, 0x100 + 0x1f0 + 0xc3320, &[]);
    // LI t0,-8192 as LUI t0,0xffffe; ADDIW t0,t0,0; ADD sp,sp,t0, and as
    // C.LUI, C.ADDIW and C.ADD. LI a0,1; SLLI a0,a0,13; SUB sp,sp,a0, and
    // as C.LI and C.SLLI. A call between the constant and the allocation
    // may change a0, as does LD a0,0(a2), and an unknown register cancels
    // the scan. LUI a0,0x80000; ADDIW a0,a0,-16 wraps to 0x7ffffff0.
    for (case, depth) in [
        (
            &[0xe2b7, 0xffff, 0x829b, 0x0002, 0x0133, 0x0051][..],
            Some(0x2000),
        ),
        (&[0x72f9, 0x2281, 0x9116][..], Some(0x2000)),
        (
            &[0x0513, 0x0010, 0x1513, 0x00d5, 0x0133, 0x40a1][..],
            Some(0x2000),
        ),
        (&[0x4505, 0x0536, 0x0133, 0x40a1][..], Some(0x2000)),
        (&[0x6509, 0x00ef, 0x0000, 0x0133, 0x40a1][..], None),
        (&[0x0133, 0x40b1][..], None),
        (&[0x6509, 0x3503, 0x0006, 0x0133, 0x40a1][..], None),
        (
            &[0x0537, 0x8000, 0x051b, 0xff05, 0x0133, 0x40a1][..],
            Some(0x7fff_fff0),
        ),
    ] {
        let frame = walk_large(case, 0x2400, 2 * case.len() as u64).unwrap();
        match depth {
            Some(depth) => assert_eq!(frame.sp(), 0x100 + depth, "{case:x?}"),
            None => assert_eq!((frame.pc(), frame.sp()), (LINK, 0x100), "{case:x?}"),
        }
    }
}

#[test]
fn save_routines_share_constants_with_the_caller() {
    // Deviations riscv-prologue-save-routine and riscv-prologue-register-adjust:
    // pinned libunwind cancels at the JAL t0.
    // C.LI t1,-16; JAL t0,4, where the routine runs C.ADD sp,t1;
    // C.SDSP ra,8(sp); C.JR t0 with the caller's t1.
    let code = [0x5341, 0x02ef, 0x0040, 0x911a, 0xe406, 0x8282];
    assert_saved(&walk(&code, START, START + 6).unwrap(), STACK + 16, &[]);
    // JAL t0,8; C.ADD sp,t1; C.SDSP ra,8(sp), where the routine sets
    // t1 with C.LI t1,-16 before C.JR t0.
    let code = [0x02ef, 0x0080, 0x911a, 0xe406, 0x5341, 0x8282];
    assert_saved(&walk(&code, START, START + 8).unwrap(), STACK + 16, &[]);
}

#[test]
fn clobbered_unsaved_registers_are_discarded_and_huge_depth_cancels() {
    // C.ADDI16SP sp, -16 (0x1141); C.SDSP ra, 8(sp) (0xe406); C.ADDI s0, 4 (0x0411)
    // s0 is modified without being saved, so its caller location must become Null.
    let code = [0x1141, 0xe406, 0x0411];
    let frame = walk(&code, START, START + 6).unwrap();
    assert_eq!(frame.sp(), STACK + 16);
    assert_eq!(frame.location(FP), RegisterLocation::Null);

    // C.ADDI16SP sp, -16 (0x1141); JAL ra, +8 (0x0080_00ef); C.NOP (0x0001)
    // RA is clobbered without being saved -> step ends cleanly (pc = 0) instead of reading
    // the overwritten link register.
    let clobber_ra = [0x1141, 0x00ef, 0x0080, 0x0001];
    let frame = scan(&clobber_ra).unwrap();
    assert_eq!(frame.pc(), 0);
    assert_eq!(frame.location(RA), RegisterLocation::Null);

    // Unrepresentable frame depth (>= 2^63): c.li a0, 1 (0x4505); c.slli a0, 62 (0x157a);
    // sub sp, sp, a0 (0x40a1_0133); sub sp, sp, a0 (0x40a1_0133) -> scan cancels cleanly.
    let huge = [0x4505, 0x157a, 0x0133, 0x40a1, 0x0133, 0x40a1];
    let frame = walk_large(&huge, 0x2400, 2 * huge.len() as u64).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, 0x100));
}

#[test]
fn reserved_load_cancels_and_zcb_alu_preserves_frame() {
    // LOAD with funct3 = 7 (opcode 0x03, bits 14:12 = 111): 0x0000_7503.
    let reserved_load = [0x1141, 0xe406, 0x7503, 0x0000];
    let frame = scan(&reserved_load).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (LINK, STACK));

    // Ratified Zcb ALU instructions (§29.5.4) keep the scanned frame intact:
    // c.mul a0, a1; c.zext.b a0; c.sext.b a0; c.zext.h a0; c.sext.h a0;
    // c.zext.w a0; c.not a0.
    for insn in [0x9d4d, 0x9d61, 0x9d65, 0x9d69, 0x9d6d, 0x9d71, 0x9d75] {
        let code = [0x1141, 0xe406, insn];
        let frame = scan(&code).unwrap();
        assert_eq!((frame.pc(), frame.sp()), (0x5050, STACK + 16), "{insn:#x}");
    }

    // c.mul s0, s0 (0x9c41) preserves the frame and clobbers unsaved s0.
    let frame = scan(&[0x1141, 0xe406, 0x9c41]).unwrap();
    assert_eq!((frame.pc(), frame.sp()), (0x5050, STACK + 16));
    assert_eq!(frame.location(FP), RegisterLocation::Null);

    // Unary Zcb c.not a0 (0x9d75) shares low bits with a3 (0b101), so a frame
    // address held in a3 must not taint a0 and cancel the scan on c.sd a2, 0(a0).
    let unary = [0x1101, 0xec06, 0xe822, 0x0034, 0x9d75, 0xe110];
    assert_saved(
        &walk(&unary, START, START + 2 * unary.len() as u64).unwrap(),
        STACK + 32,
        &[(FP, 16)],
    );
}

#[test]
fn sp_overflow_after_scan_still_consumes_live_ra_on_error() {
    struct FailRa;
    impl reunwind_arch_riscv::RegisterReader for FailRa {
        fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
            if reg == RA {
                Err(UnwindError::NoInfo)
            } else {
                Ok(0)
            }
        }
    }
    // C.ADDI sp, -16 (0x1141) with sp = u64::MAX - 8 overflows sp.checked_add(16).
    let code = [0x1141u16];
    let mut image = vec![0; START as usize];
    image.extend(code.iter().flat_map(|p| p.to_le_bytes()));
    let mut regs = [0; PC as usize + 1];
    regs[PC as usize] = START + 2;
    regs[SP as usize] = u64::MAX - 8;
    regs[RA as usize] = LINK;
    let mut cursor = Cursor::new(&regs).unwrap();
    let err = cursor
        .step_without_info(Some(START), &SliceMemory::new(0, &image), &FailRa)
        .unwrap_err();
    assert_eq!(err, UnwindError::NoInfo);
    // Live RA must have been consumed because the scanned frame could not be applied.
    assert_eq!(cursor.location(RA), RegisterLocation::Null);
}
