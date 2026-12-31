// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! LA64 frames without CFI (deviation `loongarch64-prologue-scan`). Encodings
//! follow LoongArch Reference Manual Volume 1 v1.10, Appendix B, Table 93.
//! Register numbers follow the LoongArch Procedure Call Standard.

use reunwind_arch_loongarch64::{Cursor, PC, RA, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::RegisterLocation;

const START: u64 = 0x8000;
const STACK: u64 = 0x200;
const LINK: u64 = 0x3008;
const FP: u64 = 22;
const S0: u64 = 23;
const S1: u64 = 24;

fn registers() -> [u64; 34] {
    let mut regs = core::array::from_fn(|r| 0x1000 + r as u64);
    regs[RA as usize] = LINK;
    regs[SP as usize] = STACK;
    regs
}

/// The value of the stack doubleword at `addr`. Each one is distinct.
const fn slot(addr: u64) -> u64 {
    0x7000_0000 + addr
}

fn image(code: &[u32]) -> Vec<u8> {
    static BASE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let base = BASE.get_or_init(|| {
        let mut image = vec![0; START as usize];
        for (index, word) in image[STACK as usize..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .enumerate()
        {
            *word = slot(STACK + 8 * index as u64).to_le_bytes();
        }
        image
    });
    let mut image = Vec::with_capacity(base.len() + 4 * code.len());
    image.extend_from_slice(base);
    for insn in code {
        image.extend_from_slice(&insn.to_le_bytes());
    }
    image
}

fn step_at(code: &[u32], start: Option<u64>, pc: u64) -> (Cursor, Result<bool, UnwindError>) {
    let regs = registers();
    let image = image(code);
    let mut cursor = Cursor::new(pc, STACK);
    let stepped = cursor.step_without_info(start, &SliceMemory::new(0, &image), &regs);
    (cursor, stepped)
}

fn step(code: &[u32], insns: u64) -> (Cursor, Result<bool, UnwindError>) {
    step_at(code, Some(START), START + 4 * insns)
}

fn assert_kept(code: &[u32], insns: u64) {
    let (cursor, stepped) = step(code, insns);
    assert_eq!(stepped, Ok(false), "{code:x?}");
    assert_eq!((cursor.pc(), cursor.sp()), (START + 4 * insns, STACK));
    assert_eq!(cursor.location(RA), RegisterLocation::Reg(RA as i32));
}

// clang -O2 -fno-omit-frame-pointer for `int f(int x) { int y = g(x); return
// g(y) + x; }`: ADDI.D sp,sp,-32; ST.D ra,sp,24; ST.D fp,sp,16; ST.D s0,sp,8;
// ADDI.D fp,sp,32; MOVE s0,a0; two PCADDU18I ra / JIRL ra,ra calls; ADD.W;
// LD.D s0, fp and ra; ADDI.D sp,sp,32; RET.
const CALLS: [u32; 16] = [
    0x02ff8063, 0x29c06061, 0x29c04076, 0x29c02077, 0x02c08076, 0x00150097, 0x1e000001, 0x4c000021,
    0x1e000001, 0x4c000021, 0x00105c84, 0x28c02077, 0x28c04076, 0x28c06061, 0x02c08063, 0x4c000020,
];

#[test]
fn scan_discards_volatile_sources_for_later_cfi() {
    use reunwind_dwarf::{CfaRule, CfiRegState, RegRule};

    let (mut cursor, stepped) = step(&[0x02d0_0004], 1); // ADDI.D a0,zero,1024
    assert_eq!(stepped, Ok(true));
    assert_eq!(cursor.location(2), RegisterLocation::Reg(2)); // tp
    assert_eq!(cursor.location(4), RegisterLocation::Null);
    let mut regs = registers();
    regs[4] = 1024;
    let empty = SliceMemory::new(0, &[]);
    let mut row = CfiRegState::new(RA, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 16,
    };
    row.set_reg_rule(RA, RegRule::Register(4)).unwrap();
    assert_eq!(cursor.step_dwarf(&row, &empty, &empty, &regs), Ok(false));
}

#[test]
fn follows_saves_calls_and_reloads() {
    // At entry and after the epilogue, ra is live and sp is the entry SP.
    for insns in [0, 15] {
        let (cursor, stepped) = step(&CALLS, insns);
        assert_eq!(stepped, Ok(true));
        assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK));
        assert_eq!(cursor.location(RA), RegisterLocation::Null);
    }
    // In the body, before and after each call, and while s0 and fp are
    // reloaded: ra stays in its save slot and s0 keeps its save until reloaded.
    for insns in 5..=13 {
        let (cursor, stepped) = step(&CALLS, insns);
        assert_eq!(stepped, Ok(true), "{insns}");
        let cfa = STACK + 32;
        assert_eq!((cursor.pc(), cursor.sp()), (slot(cfa - 8), cfa));
        assert_eq!(cursor.location(PC), RegisterLocation::Mem(cfa - 8));
        assert_eq!(cursor.location(RA), RegisterLocation::Null);
        let s0 = if insns < 12 {
            RegisterLocation::Mem(cfa - 24)
        } else {
            RegisterLocation::Reg(S0 as i32)
        };
        assert_eq!(cursor.location(S0), s0, "{insns}");
        let fp = if insns < 13 {
            RegisterLocation::Mem(cfa - 16)
        } else {
            RegisterLocation::Reg(FP as i32)
        };
        assert_eq!(cursor.location(FP), fp, "{insns}");
    }
}

#[test]
fn frames_larger_than_one_immediate() {
    // clang -O2 for a function with a 5000-byte buffer: ADDI.D sp,sp,-2032;
    // ST.D ra, fp, s0, s1; ADDI.D fp,sp,2032; ADDI.D sp,sp,-2048;
    // ADDI.D sp,sp,-960.
    let code = [
        0x02e04063, 0x29dfa061, 0x29df8076, 0x29df6077, 0x29df4078, 0x02dfc076, 0x02e00063,
        0x02f10063,
    ];
    let (cursor, stepped) = step(&code, 8);
    let cfa = STACK + 5040;
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (slot(cfa - 8), cfa));
    assert_eq!(cursor.location(S1), RegisterLocation::Mem(cfa - 32));
    // ADDU16I.D sp,sp,-1 allocates 64 KiB (§2.2.1.2); STPTR.D s0,sp,8 encodes
    // its byte offset divided by four (§2.2.5.3).
    let (cursor, stepped) = step(&[0x13fffc63, 0x27000877], 2);
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK + 0x10000));
    assert_eq!(cursor.location(S0), RegisterLocation::Mem(STACK + 8));
}

#[test]
fn unknown_effects_keep_the_end_of_the_walk() {
    // ADDI.D sp,sp,-16; ST.D ra,sp,8; then one instruction.
    for insn in [
        0x700a0820, // VADD.B (LSX, outside Volume 1)
        0x04000004, // CSRRD a0,0 (privileged)
        0x40000880, // BEQZ a0,8
        0x4c000020, // JIRL zero,ra,0
        0x381c1464, // STX.D a0,sp,a1 at an unknown offset
        0x38571464, // SC.Q a0,a1,sp writes 16 bytes over the save
        0x00150083, // OR sp,a0,zero
        0x00006864, // RDTIME.D a0,sp writes sp
        0x02c08063, // ADDI.D sp,sp,32 releases the save
        0x29803064, // ST.W a0,sp,12 tears the save of ra
        0x29803061, // ST.W ra,sp,12 tears it too
        0x2bc02060, // FST.D fa0,sp,8 overwrites it
        0x29ffe064, // ST.D a0,sp,-8 writes below sp
    ] {
        assert_kept(&[0x02ffc063, 0x29c02061, insn], 3);
    }
    // ADDI.D sp,sp,-16; MOVE ra,a0: the return address is gone.
    assert_kept(&[0x02ffc063, 0x00150081], 2);
    // MOVE ra,a0; ADDI.D sp,sp,-16; ST.D ra,sp,8 does not save the caller's ra.
    assert_kept(&[0x00150081, 0x02ffc063, 0x29c02061], 3);
    // ADDI.D sp,sp,-24 leaves an entry SP that is not 16-byte aligned.
    assert_kept(&[0x02ffa063], 1);
}

#[test]
fn unknown_start_bounds_and_loops() {
    let code = [0x02ffc063, 0x29c02061];
    for (start, pc) in [
        (None, START + 8),
        (Some(START + 2), START + 8),
        (Some(START), START + 6),
        (Some(START - 4100), START + 8),
        (Some(START), START + 0x100), // unreadable code
    ] {
        let (cursor, stepped) = step_at(&code, start, pc);
        assert_eq!(stepped, Ok(false), "{start:x?} {pc:x}");
        assert_eq!((cursor.pc(), cursor.sp()), (pc, STACK));
    }
    // A live ra equal to the PC at the entry SP would repeat the frame.
    let regs = registers();
    let image = image(&[]);
    let mut cursor = Cursor::new(LINK, STACK);
    let start = Some(LINK);
    assert_eq!(
        cursor.step_without_info(start, &SliceMemory::new(0, &image), &regs),
        Err(UnwindError::BadFrame)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK));
}

#[test]
fn first_save_holds_the_entry_value() {
    // clang -O2 for `void *f(void) { void *a = __builtin_return_address(0);
    // h(&a); return a; }`: ADDI.D sp,sp,-16; ST.D ra,sp,8; ST.D ra,sp,0;
    // ADDI.D a0,sp,0; PCADDU18I ra,0; JIRL ra,ra,0. The local copy at 0(sp)
    // may change in h, so the save at 8(sp) supplies the caller's PC.
    let code = [
        0x02ffc063, 0x29c02061, 0x29c00061, 0x02c00064, 0x1e000001, 0x4c000021,
    ];
    let (cursor, stepped) = step(&code, 6);
    let cfa = STACK + 16;
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (slot(cfa - 8), cfa));
    assert_eq!(cursor.location(PC), RegisterLocation::Mem(cfa - 8));
}

#[test]
fn loads_from_other_slots_keep_the_save() {
    // ADDI.D sp,sp,-32; ST.D s0,sp,8; ST.D ra,sp,24; LD.D s0,sp,0;
    // LD.D ra,sp,16: both registers change, but their saves stay.
    let (cursor, stepped) = step(
        &[0x02ff8063, 0x29c02077, 0x29c06061, 0x28c00077, 0x28c04061],
        5,
    );
    let cfa = STACK + 32;
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (slot(cfa - 8), cfa));
    assert_eq!(cursor.location(S0), RegisterLocation::Mem(cfa - 24));
}

#[test]
fn frame_addresses_and_large_frames() {
    // clang -O2 for a 20,000-byte buffer: ADDI.D sp,sp,-2032; ST.D ra, fp,
    // s0, s1; ADDI.D fp,sp,2032; LU12I.W a1,4; ORI a1,a1,1632; SUB.D sp,sp,a1
    // (§§2.2.1.1, 2.2.1.4 and 2.2.1.9).
    let code = [
        0x02e04063, 0x29dfa061, 0x29df8076, 0x29df6077, 0x29df4078, 0x02dfc076, 0x14000085,
        0x039980a5, 0x00119463,
    ];
    let (cursor, stepped) = step(&code, 9);
    let cfa = STACK + 2032 + 4 * 4096 + 1632;
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (slot(cfa - 8), cfa));
    assert_eq!(cursor.location(S1), RegisterLocation::Mem(cfa - 32));
    // ADDI.D sp,sp,-32; ST.D ra,sp,24; ADDI.D fp,sp,32; then a store through
    // fp or a copy of sp over the save of ra: ST.D a0,fp,-8, or MOVE t0,sp;
    // ST.D a0,t0,24.
    let save = [0x02ff8063, 0x29c06061, 0x02c08076];
    for tail in [&[0x29ffe2c4][..], &[0x0015006c, 0x29c06184]] {
        let mut code = save.to_vec();
        code.extend(tail);
        assert_kept(&code, code.len() as u64);
    }
    // ADDI.D sp,sp,-16; ST.D ra,sp,8; MOVE a0,sp; BL 0; ST.D a1,a0,8: a0
    // may still point at the save after the call, or SYSCALL may leave t0
    // alone: MOVE t0,sp; ADDI.D a7,zero,174; SYSCALL 0; ST.D a1,t0,8.
    assert_kept(
        &[0x02ffc063, 0x29c02061, 0x00150064, 0x54000000, 0x29c02085],
        5,
    );
    assert_kept(
        &[
            0x02ffc063, 0x29c02061, 0x0015006c, 0x02c2b80b, 0x002b0000, 0x29c02185,
        ],
        6,
    );
    // XORI t0,sp,0 or ORI t0,sp,8 derives an address the scan does not
    // follow exactly, so ST.D a0,t0,0 or 8 may hit the save (§2.2.1.9).
    for derive in [&[0x03c0006c, 0x29c02184][..], &[0x0380206c, 0x29c00184]] {
        let mut code = vec![0x02ffc063, 0x29c02061];
        code.extend(derive);
        assert_kept(&code, 4);
    }
    // FSTX.D fa0,sp,a0 with a constant a0 is an ordinary store into the
    // frame (§3.2.6.2): at 16(sp) it misses the save, at 8(sp) it hits it.
    let (_, stepped) = step(&[0x02ff8063, 0x29c02061, 0x02c04004, 0x383c1060], 4);
    assert_eq!(stepped, Ok(true));
    assert_kept(&[0x02ff8063, 0x29c02061, 0x02c02004, 0x383c1060], 4);
    // ORI t0,sp,0 and OR t0,sp,sp copy sp too, so ST.D a0,t0,8 overwrites
    // the save of ra made by ADDI.D sp,sp,-16; ST.D ra,sp,8.
    for copy in [0x0380006c, 0x00150c6c] {
        assert_kept(&[0x02ffc063, 0x29c02061, copy, 0x29c02184], 4);
    }
    // SYSCALL may change a0 (§2.2.10.1), so SUB.D sp,sp,a0 after ADDI.D
    // a0,zero,16 and ADDI.D a7,zero,174 is an unknown adjustment.
    assert_kept(&[0x02c04004, 0x02c2b80b, 0x002b0000, 0x00119063], 4);
    // clang -O2 for `__atomic_exchange_n(p, &x, ...)`: ADDI.D a1,sp,0;
    // AMSWAP_DB.D a2,a1,a0 stores a frame address through p, not into the
    // frame (§2.2.7.1).
    let (_, stepped) = step(&[0x02ffc063, 0x29c02061, 0x02c00065, 0x38699486], 4);
    assert_eq!(stepped, Ok(true));
    // LD.D ra,fp,-8 reloads ra from its save through fp, and ADDI.D sp,sp,32
    // then releases the frame.
    let mut code = save.to_vec();
    code.extend([0x28ffe2c1, 0x02c08063]);
    let (cursor, stepped) = step(&code, 5);
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK));
}

#[test]
fn indexed_and_floating_point_stores_are_checked() {
    // ADDI.D sp,sp,-16; ST.D ra,sp,8; then ADDI.D a1,zero,8; STX.D a0,a1,sp
    // stores at an unknown offset from sp through the index (§2.2.5.2).
    assert_kept(&[0x02ffc063, 0x29c02061, 0x02c02005, 0x381c0ca4], 4);
    // ADDI.D sp,sp,-16; ST.D ra,sp,0; FST.D fs0,sp,8 saves fs0, so FST.S
    // fa0,sp,8 or FST.S fs0,sp,12 tears that save (§3.2.6.1). After FMOV.D
    // fs0,fa0 the save stays.
    let save = [0x02ffc063, 0x29c00061, 0x2bc02078];
    for insn in [0x2b402060, 0x2b403078] {
        let mut code = save.to_vec();
        code.push(insn);
        assert_kept(&code, 4);
    }
    let mut code = save.to_vec();
    code.push(0x01149818);
    let (cursor, stepped) = step(&code, 4);
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (slot(STACK), STACK + 16));
}

#[test]
fn accessor_stop_during_the_scan_is_reported() {
    use reunwind_core::MemoryAccess;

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
    let regs = registers();
    let mut cursor = Cursor::new(START + 8, STACK);
    assert_eq!(
        cursor.signal_trampoline(&Stop),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!(
        cursor.step_linux_signal(&Stop),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!(
        cursor.step_without_info(Some(START), &Stop, &regs),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (START + 8, STACK));
}

#[test]
fn misaligned_return_address_ends_the_walk() {
    // Vol. 1 §1.2: instructions are word aligned, so a live ra of 0x3002
    // cannot be a return address.
    let mut regs = registers();
    regs[RA as usize] = 0x3002;
    let image = image(&[]);
    let mut cursor = Cursor::new(START, STACK);
    let stepped = cursor.step_without_info(Some(START), &SliceMemory::new(0, &image), &regs);
    assert_eq!(stepped, Ok(false));
    assert_eq!((cursor.pc(), cursor.sp()), (START, STACK));
}

#[test]
fn break_and_pointer_reloads() {
    // ADDI.D sp,sp,-16; ST.D ra,sp,8; FST.D fs0,sp,0; BREAK 0; then
    // LDPTR.D ra,sp,8 and FLD.D fs0,sp,0 restore both registers from their
    // saves (§§2.2.5.3, 2.2.10.2 and 3.2.6.1). ra is live again.
    let code = [
        0x02ffc063, 0x29c02061, 0x2bc00078, 0x002a0000, 0x26000861, 0x2b800078,
    ];
    let (cursor, stepped) = step(&code, 4);
    assert_eq!(stepped, Ok(true));
    assert_eq!(cursor.pc(), slot(STACK + 8));
    let (cursor, stepped) = step(&code, 6);
    assert_eq!(stepped, Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (LINK, STACK + 16));
}

#[test]
fn clang_o0_frame() {
    // clang -O0 for `long f(long x) { long a[4]; a[1] = x; return g(a) + a[2]; }`:
    // ADDI.D sp,sp,-64; ST.D ra,sp,56; ST.D fp,sp,48; ADDI.D fp,sp,64;
    // ST.D a0,fp,-32; LD.D a0,fp,-32; ST.D a0,fp,-56; ADDI.D a0,fp,-64;
    // PCADDU18I ra,0; JIRL ra,ra,0; LD.D a1,fp,-48; ADD.D a0,a0,a1;
    // LD.D fp,sp,48; LD.D ra,sp,56; ADDI.D sp,sp,64; RET.
    let code = [
        0x02ff0063, 0x29c0e061, 0x29c0c076, 0x02c10076, 0x29ff82c4, 0x28ff82c4, 0x29ff22c4,
        0x02ff02c4, 0x1e000001, 0x4c000021, 0x28ff42c5, 0x00109484, 0x28c0c076, 0x28c0e061,
        0x02c10063, 0x4c000020,
    ];
    let cfa = STACK + 64;
    for insns in 2..=13 {
        let (cursor, stepped) = step(&code, insns);
        assert_eq!(stepped, Ok(true), "{insns}");
        assert_eq!((cursor.pc(), cursor.sp()), (slot(cfa - 8), cfa), "{insns}");
    }
    for (insns, sp) in [(14, cfa), (15, STACK)] {
        let (cursor, stepped) = step(&code, insns);
        assert_eq!(stepped, Ok(true));
        assert_eq!((cursor.pc(), cursor.sp()), (LINK, sp));
    }
}

#[test]
fn derived_frame_addresses_and_atomics_on_locals() {
    // After ADDI.D sp,sp,-16; ST.D ra,sp,8, a copy of sp through SLLI.D,
    // AND, ADDI.W, ADDU16I.D, BSTRPICK.D or ORI with an offset may point at
    // the save, so a store through it ends the walk.
    for derive in [
        &[0x0041006c, 0x29c02184][..],
        &[0x00148c6c, 0x29c02184],
        &[0x0280006c, 0x29c02184],
        &[0x1000006c, 0x29c02184],
        &[0x00ff006c, 0x29c02184],
        &[0x0380206c, 0x29c00184],
    ] {
        let mut code = vec![0x02ffc063, 0x29c02061];
        code.extend(derive);
        assert_kept(&code, 4);
    }
    // clang -O2 for `__atomic_exchange_n(&x, ...)` on a local: ADDI.D
    // sp,sp,-48; ST.D ra,sp,40; ADDI.D a1,sp,N; AMSWAP_DB.D a3,a2,a1 writes
    // the doubleword local at N(sp) (§2.2.7.1). At 0(sp) and 32(sp) it
    // misses the save; at 40(sp) it overwrites it.
    for addi in [0x02c00065, 0x02c08065] {
        let (cursor, stepped) = step(&[0x02ff4063, 0x29c0a061, addi, 0x386998a7], 4);
        assert_eq!(stepped, Ok(true));
        assert_eq!(cursor.pc(), slot(STACK + 40));
    }
    assert_kept(&[0x02ff4063, 0x29c0a061, 0x02c0a065, 0x386998a7], 4);
    // SC.Q a3,a2,a1 writes the 16 bytes at 32(sp) (§2.2.7.4).
    assert_kept(&[0x02ff4063, 0x29c0a061, 0x02c08065, 0x385718a7], 4);
    // LU32I.D t0,0 keeps bits 31:0 of a copy of sp (§2.2.1.4), so ST.D
    // a0,t0,8 may hit the save of ra made by ADDI.D sp,sp,-16; ST.D ra,sp,8.
    assert_kept(
        &[0x02ffc063, 0x29c02061, 0x0015006c, 0x1600000c, 0x29c02184],
        5,
    );
}

#[test]
fn frame_addresses_through_calls_and_floating_point_registers() {
    // ADDI.D sp,sp,-16; ST.D ra,sp,8, then a frame address passed in a1
    // (MOVE a1,sp), stored to memory (ADDI.D a1,sp,0; ST.D a1,a2,0; ADDI.D
    // a1,zero,0), passed on the stack (ST.D a1,sp,0 instead) or passed as the
    // GCC static chain (MOVE t8,sp), then BL 0; ST.D a3,a0,8. PCS "Parameter
    // passing": the callee may return that address in a0.
    let save = [0x02ffc063, 0x29c02061];
    for escape in [
        &[0x00150065][..],
        &[0x02c00065, 0x29c000c5, 0x02c00005],
        &[0x02c00065, 0x29c00065, 0x02c00005],
        &[0x00150074],
    ] {
        let mut code = save.to_vec();
        code.extend(escape);
        code.extend([0x54000000, 0x29c02087]);
        assert_kept(&code, code.len() as u64);
    }
    // Without one, BL 0; ST.D a3,a0,8 stores elsewhere. ST.B a1,a0,3 before
    // it stores a1, although its immediate decodes as rk = sp, and a frame
    // address left in t5 (MOVE t5,sp) is not an argument.
    for prefix in [&[][..], &[0x29000c85], &[0x00150071]] {
        let mut code = save.to_vec();
        code.extend(prefix);
        code.extend([0x54000000, 0x29c02087]);
        let (_, stepped) = step(&code, code.len() as u64);
        assert_eq!(stepped, Ok(true), "{prefix:x?}");
    }
    // ADDI.D a0,sp,0; BL 0; MOVFR2GR.D a0,fa0; ST.D a1,a0,8: the callee may
    // return the address in fa0 too.
    assert_kept(
        &[
            0x02ffc063, 0x29c02061, 0x02c00064, 0x54000000, 0x0114b804, 0x29c02085,
        ],
        6,
    );
    // ADDI.D a0,sp,0; BL 0; LD.D a1,a0,0 only reads through the result.
    let (cursor, stepped) = step(
        &[0x02ffc063, 0x29c02061, 0x02c00064, 0x54000000, 0x28c00085],
        5,
    );
    assert_eq!(stepped, Ok(true));
    assert_eq!(cursor.pc(), slot(STACK + 8));
    // MOVGR2FR.D fa0,sp, optionally FMOV.D fa1,fa0, FSEL fa1,fa2,fa0,fcc0,
    // MOVGR2FRH.W fa0,zero (which keeps the low half), MOVCF2FR fa0,fcc0
    // (which writes only bit 0), or FLD.S fa0,a2,0, FADD.S fa0,fa1,fa2 or
    // FTINT.W.D fa0,fa1 (whose single or word result leaves bits 63:32 of
    // fa0 undefined, §3.1.3.1), then MOVFR2GR.D t0 or MOVFRH2GR.S t0 and
    // ST.D a0,t0,8 (§3.2.4).
    for copy in [
        &[0x0114a860, 0x0114b80c][..],
        &[0x0114a860, 0x0114d400, 0x0114b80c],
        &[0x0114a860, 0x01149801, 0x0114b82c],
        &[0x0114a860, 0x0d000041, 0x0114b82c],
        &[0x0114a860, 0x0114ac00, 0x0114b80c],
        &[0x0114a860, 0x2b0000c0, 0x0114b80c],
        &[0x0114a860, 0x01008820, 0x0114b80c],
        &[0x0114a860, 0x011b0820, 0x0114b80c],
        &[0x0114a860, 0x0114bc0c],
    ] {
        let mut code = save.to_vec();
        code.extend(copy);
        code.push(0x29c02184);
        assert_kept(&code, code.len() as u64);
    }
    // FLD.D fa0,a2,0 replaces the copy before MOVFR2GR.D t0,fa0.
    let code = [
        0x02ffc063, 0x29c02061, 0x0114a860, 0x2b8000c0, 0x0114b80c, 0x29c02184,
    ];
    let (_, stepped) = step(&code, 6);
    assert_eq!(stepped, Ok(true));
}

#[test]
fn indexed_epilogues_release_only_matching_saves() {
    // ADDI.D sp,sp,-16; ADDI.D a1,zero,8; STX.D/ FSTX.D; reload; release.
    for (store, load, immediate) in [
        (0x381c1461, 0x380c1461, 0x28c02061), // ra
        (0x383c1478, 0x38341478, 0x2b802078), // fs0
    ] {
        for reload in [load, immediate, (load & !0x7fe0) | (3 << 10) | (5 << 5)] {
            let (c, result) = step(&[0x02ffc063, 0x02c02005, store, reload, 0x02c04063], 5);
            assert_eq!(result, Ok(true));
            assert_eq!((c.pc(), c.sp()), (LINK, STACK));
        }
        assert_kept(
            &[0x02ffc063, 0x02c02005, store, load & !0x7c00, 0x02c04063],
            5,
        );
    }
}

#[test]
fn temporary_depth_must_fit_the_signed_frame_offset() {
    // LU12I.W t0,1 and 50 doublings yield 2^62. Two SUB.Ds exceed
    // i64::MAX before an otherwise matching pair of ADD.Ds.
    let mut code = vec![0x02ffc063, 0x29c02061, 0x1400002c];
    code.extend([0x0010b18c; 50]);
    code.extend([0x0011b063, 0x0011b063, 0x0010b063, 0x0010b063]);
    assert_kept(&code, code.len() as u64);
}
