// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux i386 signal trampolines and frames, laid out by hand.

use reunwind_arch_x86::{Cursor, EAX, EBP, EBX, ECX, EDI, EDX, EIP, ESI, ESP, NUM_REGS};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterLocation, RegisterReader};

struct Registers([u64; NUM_REGS]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64) -> Registers {
    let mut regs = Registers([0xcccc_cccc; NUM_REGS]);
    regs.0[EIP as usize] = pc;
    regs.0[ESP as usize] = sp;
    regs
}

/// `__kernel_sigreturn` in the vDSO (Linux arch/x86/entry/vdso/vdso32/sigreturn.S), musl's
/// `__restore` (src/signal/i386/restore.s), and glibc's `__restore`
/// (sysdeps/unix/sysv/linux/i386/libc_sigaction.c): `pop %eax; mov $119,%eax; int $0x80`.
const SIGRETURN: [u8; 8] = [0x58, 0xb8, 0x77, 0, 0, 0, 0xcd, 0x80];
/// `__kernel_rt_sigreturn`, musl's and glibc's `__restore_rt`: `mov $173,%eax; int $0x80`.
const RT_SIGRETURN: [u8; 7] = [0xb8, 0xad, 0, 0, 0, 0xcd, 0x80];

const CODE: u64 = 0x1000;
const RT_CODE: u64 = 0x1010;
/// Where the kernel placed `struct sigframe_ia32` and `struct rt_sigframe_ia32`.
const FRAME: u64 = 0x1100;
const RT_FRAME: u64 = 0x1200;
const MEMORY_SIZE: usize = 0x400;

/// Linux `struct sigcontext_32` (arch/x86/include/uapi/asm/sigcontext.h) byte offsets.
const SC_OFFSETS: [(u64, usize); NUM_REGS] = [
    (EDI, 16),
    (ESI, 20),
    (EBP, 24),
    (ESP, 28),
    (EBX, 32),
    (EDX, 36),
    (ECX, 40),
    (EAX, 44),
    (EIP, 56),
];

/// The interrupted register values: %eip 0x3000, %esp 0x9000, the others 0x4400 + reg.
fn interrupted(reg: u64) -> u64 {
    match reg {
        EIP => 0x3000,
        ESP => 0x9000,
        _ => 0x4400 + reg,
    }
}

fn put(bytes: &mut [u8], addr: u64, data: &[u8]) {
    let offset = (addr - CODE) as usize;
    bytes[offset..offset + data.len()].copy_from_slice(data);
}

fn put_sigcontext(bytes: &mut [u8], sc: u64) {
    for (reg, offset) in SC_OFFSETS {
        put(
            bytes,
            sc + offset as u64,
            &(interrupted(reg) as u32).to_le_bytes(),
        );
    }
}

/// Both trampolines, a `sigframe_ia32` at `FRAME`, and an `rt_sigframe_ia32` at `RT_FRAME`
/// (Linux arch/x86/include/asm/sigframe.h).
fn signal_memory() -> Vec<u8> {
    let mut bytes = vec![0; MEMORY_SIZE];
    put(&mut bytes, CODE, &SIGRETURN);
    put(&mut bytes, RT_CODE, &RT_SIGRETURN);
    // pretcode, sig, then the sigcontext.
    put(&mut bytes, FRAME + 4, &10_u32.to_le_bytes());
    put_sigcontext(&mut bytes, FRAME + 8);
    // pretcode, sig, pinfo, puc, 128-byte siginfo, then the ucontext with uc_flags, uc_link,
    // and the 12-byte uc_stack before uc_mcontext.
    put(&mut bytes, RT_FRAME + 4, &10_u32.to_le_bytes());
    put(
        &mut bytes,
        RT_FRAME + 8,
        &((RT_FRAME + 16) as u32).to_le_bytes(),
    );
    put(
        &mut bytes,
        RT_FRAME + 12,
        &((RT_FRAME + 144) as u32).to_le_bytes(),
    );
    put_sigcontext(&mut bytes, RT_FRAME + 164);
    bytes
}

/// Instruction boundaries and the saved IP after each syscall, with the stack pointer: the
/// handler's `ret` popped `pretcode`, and `pop %eax` removes the signal number.
fn positions() -> [(u64, u64, u64); 7] {
    [
        (CODE, FRAME + 4, FRAME + 8),
        (CODE + 1, FRAME + 8, FRAME + 8),
        (CODE + 6, FRAME + 8, FRAME + 8),
        (CODE + 8, FRAME + 8, FRAME + 8),
        (RT_CODE, RT_FRAME + 4, RT_FRAME + 164),
        (RT_CODE + 5, RT_FRAME + 4, RT_FRAME + 164),
        (RT_CODE + 7, RT_FRAME + 4, RT_FRAME + 164),
    ]
}

/// Asserts deviation `x86-sigreturn-any-instruction`: libunwind recognizes the first
/// position of each restorer only.
#[test]
fn recognizes_trampolines_only_at_instruction_boundaries() {
    let bytes = signal_memory();
    let memory = SliceMemory::new(CODE, &bytes);
    for (pc, sp, _) in positions() {
        let cursor = Cursor::new(&captured(pc, sp)).unwrap();
        assert!(cursor.is_linux_signal_trampoline(&memory), "{pc:#x}");
    }
    for pc in [
        CODE + 2,
        CODE + 5,
        CODE + 7,
        CODE + 9,
        RT_CODE + 1,
        RT_CODE + 6,
        RT_CODE + 8,
        CODE - 1,
        0,
    ] {
        let cursor = Cursor::new(&captured(pc, FRAME + 8)).unwrap();
        assert!(!cursor.is_linux_signal_trampoline(&memory), "{pc:#x}");
    }
}

#[test]
fn adjacent_musl_restorers_prefer_the_realtime_entry() {
    // musl src/signal/i386/restore.s places __restore_rt immediately
    // after __restore. Its entry also matches the legacy syscall landing
    // pad recognized by deviation x86-sigreturn-any-instruction.
    let mut bytes = signal_memory();
    let entry = CODE + SIGRETURN.len() as u64;
    put(&mut bytes, entry, &RT_SIGRETURN);
    let memory = SliceMemory::new(CODE, &bytes);
    let mut cursor = Cursor::new(&captured(entry, RT_FRAME + 4)).unwrap();
    let signal = cursor.signal_frame(&memory).unwrap();
    assert!(signal.realtime);
    assert_eq!(signal.sigcontext, RT_FRAME + 164);
    assert!(cursor.step_signal_frame(&memory, signal).unwrap());
    assert_eq!(
        (cursor.pc(), cursor.sp()),
        (interrupted(EIP), interrupted(ESP))
    );

    // If only the legacy sequence is readable, retain its landing pad.
    let memory = SliceMemory::new(CODE, &SIGRETURN);
    let cursor = Cursor::new(&captured(entry, FRAME + 8)).unwrap();
    let signal = cursor.signal_frame(&memory).unwrap();
    assert!(!signal.realtime);
    assert_eq!(signal.sigcontext, FRAME + 8);

    // Readable bytes after the legacy sequence that are not the realtime
    // restorer also retain its landing pad. `signal_memory` leaves zeros
    // at `entry`, so the realtime read succeeds and then mismatches.
    let bytes = signal_memory();
    let memory = SliceMemory::new(CODE, &bytes);
    let cursor = Cursor::new(&captured(entry, FRAME + 8)).unwrap();
    let signal = cursor.signal_frame(&memory).unwrap();
    assert!(!signal.realtime);
    assert_eq!(signal.sigcontext, FRAME + 8);
}

#[test]
fn rejects_other_system_calls() {
    for code in [
        // mov $119,%eax for rt_sigreturn: sigreturn needs the signal number popped first.
        [0xb8, 0x77, 0, 0, 0, 0xcd, 0x80, 0],
        // int $0x81.
        [0xb8, 0xad, 0, 0, 0, 0xcd, 0x81, 0],
        // pop %ecx.
        [0x59, 0xb8, 0x77, 0, 0, 0, 0xcd, 0x80],
    ] {
        let memory = SliceMemory::new(CODE, &code);
        for pc in CODE..=CODE + 8 {
            let cursor = Cursor::new(&captured(pc, FRAME + 8)).unwrap();
            assert!(
                !cursor.is_linux_signal_trampoline(&memory),
                "{code:x?} {pc:#x}"
            );
        }
    }

    // mov $173,%eax after the pop of the sigreturn entry: its first instruction is no
    // restorer, though the rest is the rt_sigreturn one.
    let code = [0x58, 0xb8, 0xad, 0, 0, 0, 0xcd, 0x80];
    let memory = SliceMemory::new(CODE, &code);
    let cursor = Cursor::new(&captured(CODE, FRAME + 8)).unwrap();
    assert!(!cursor.is_linux_signal_trampoline(&memory));
    let cursor = Cursor::new(&captured(CODE + 1, FRAME + 8)).unwrap();
    assert!(cursor.is_linux_signal_trampoline(&memory));
}

/// Asserts deviation `x86-sigreturn-any-instruction` at the later positions.
#[test]
fn steps_both_frame_layouts_at_every_instruction() {
    let bytes = signal_memory();
    let memory = SliceMemory::new(CODE, &bytes);
    for (pc, sp, sc) in positions() {
        let registers = captured(pc, sp);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(cursor.step_linux_signal(&memory).unwrap(), "{pc:#x}");
        assert_eq!(cursor.pc(), 0x3000);
        // The interrupted instruction did not execute: look up its own CFI.
        assert_eq!(cursor.lookup_ip(), 0x3000);
        for (reg, offset) in SC_OFFSETS {
            let value = cursor.read_reg(reg, &memory, &registers).unwrap();
            assert_eq!(value, interrupted(reg), "{pc:#x} reg {reg}");
            if reg == ESP {
                // Linux sigcontext_32 saves ESP at offset 28. With the
                // legacy frame at 0x1108 that slot is 0x1124 and holds 0x9000.
                assert_eq!(cursor.sp(), 0x9000);
                assert_eq!(
                    cursor.sp_location(),
                    RegisterLocation::Mem(sc + offset as u64)
                );
            } else if reg != EIP {
                assert_eq!(
                    cursor.location(reg),
                    RegisterLocation::Mem(sc + offset as u64)
                );
            }
        }
        if sc == FRAME + 8 {
            assert_eq!(cursor.sp_location(), RegisterLocation::Mem(0x1124));
        }
        assert!(!cursor.is_linux_signal_trampoline(&memory));
    }
}

#[test]
fn interrupted_frame_unwinds_with_dwarf_afterwards() {
    let mut bytes = signal_memory();
    // The interrupted leaf's return address on its stack, below the signal frames.
    let stack = 0x1300;
    put(&mut bytes, stack, &0x6005_u32.to_le_bytes());
    for sc in [FRAME + 8, RT_FRAME + 164] {
        put(&mut bytes, sc + 28, &(stack as u32).to_le_bytes());
    }
    let memory = SliceMemory::new(CODE, &bytes);
    let mut row = CfiRegState::new(EIP, 4, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: ESP,
        offset: 4,
    };
    row.set_reg_rule(EIP, RegRule::Offset(-4)).unwrap();

    for (pc, sp, _) in positions() {
        let registers = captured(pc, sp);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(cursor.step_linux_signal(&memory).unwrap());
        assert!(
            cursor
                .step_dwarf(&row, &memory, &memory, &registers)
                .unwrap()
        );
        assert_eq!(cursor.pc(), 0x6005);
        assert_eq!(cursor.lookup_ip(), 0x6004);
        assert_eq!(
            cursor.read_reg(ESP, &memory, &registers).unwrap(),
            stack + 4
        );
        // The interrupted frame's callee-saved registers came from the sigcontext.
        assert_eq!(
            cursor.read_reg(EBX, &memory, &registers).unwrap(),
            interrupted(EBX)
        );
        assert_eq!(
            cursor.read_reg(EAX, &memory, &registers),
            Err(UnwindError::BadReg)
        );
    }
}

#[test]
fn truncated_signal_frame_does_not_change_cursor() {
    let bytes = signal_memory();
    for (pc, sp, sc) in positions() {
        // Code only, then everything up to the saved %eip.
        for end in [RT_CODE + 7, sc + 56] {
            let memory = SliceMemory::new(CODE, &bytes[..(end - CODE) as usize]);
            let registers = captured(pc, sp);
            let mut cursor = Cursor::new(&registers).unwrap();
            assert!(cursor.is_linux_signal_trampoline(&memory));
            assert_eq!(
                cursor.step_linux_signal(&memory),
                Err(UnwindError::Invalid),
                "{pc:#x} {end:#x}"
            );
            assert_eq!(cursor.pc(), pc);
            assert_eq!(cursor.read_reg(ESP, &memory, &registers).unwrap(), sp);
            assert_eq!(cursor.location(EAX), RegisterLocation::Reg(EAX as i32));
        }
    }
}

#[test]
fn signal_frame_at_the_top_of_the_address_space_is_a_bad_frame() {
    let registers = captured(CODE, 0xffff_fffc);
    let mut cursor = Cursor::new(&registers).unwrap();
    let memory = SliceMemory::new(CODE, &SIGRETURN);
    assert_eq!(
        cursor.step_linux_signal(&memory),
        Err(UnwindError::BadFrame)
    );
    assert_eq!(cursor.pc(), CODE);
}

#[test]
fn not_a_trampoline_has_no_info() {
    let code = [0x90; 8];
    let memory = SliceMemory::new(CODE, &code);
    let registers = captured(CODE, 0x8000);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.step_linux_signal(&memory), Err(UnwindError::NoInfo));
    assert_eq!(cursor.pc(), CODE);
}

#[test]
fn interrupted_frame_reestablishes_the_simd_bank() {
    let regs = captured(0x9000, RT_FRAME);
    let mut cursor = Cursor::new(&regs).unwrap();
    let mut row = CfiRegState::new(EIP, 4, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: ESP,
        offset: 4,
    };
    row.set_reg_rule(EIP, RegRule::Offset(-4)).unwrap();
    // Intel386 psABI §2.4.2: explicitly discard MXCSR as well as XMM.
    row.set_reg_rule(39, RegRule::Undefined).unwrap();
    let stack = (RT_CODE as u32).to_le_bytes();
    let memory = SliceMemory::new(RT_FRAME, &stack);
    assert!(cursor.step_dwarf(&row, &memory, &memory, &regs).unwrap());
    assert_eq!(cursor.simd_location(21), RegisterLocation::Null);
    assert_eq!(cursor.simd_location(39), RegisterLocation::Null);
    let bytes = signal_memory();
    let memory = SliceMemory::new(CODE, &bytes);
    let signal = cursor.signal_frame(&memory).unwrap();
    assert!(cursor.step_signal_frame(&memory, signal).unwrap());
    for col in (21..=28).chain([39]) {
        assert_eq!(cursor.simd_location(col), RegisterLocation::Reg(col as i32));
    }
}

#[test]
fn signal_restoring_null_call_stays_unexhausted_and_exhausted_cursor_stops() {
    let mut bytes = signal_memory();
    // Place a valid `call *%eax` (ff d0) ending at 0x1320 and push 0x1320 at interrupted SP 0x1380.
    put(&mut bytes, 0x131e, &[0xff, 0xd0]);
    put(&mut bytes, 0x1380, &0x1320_u32.to_le_bytes());
    // Interrupted frame faulted at EIP = 0, ESP = 0x1380.
    put(&mut bytes, RT_FRAME + 164 + 56, &0_u32.to_le_bytes());
    put(&mut bytes, RT_FRAME + 164 + 28, &0x1380_u32.to_le_bytes());
    let memory = SliceMemory::new(CODE, &bytes);
    let regs = captured(RT_CODE, RT_FRAME + 4);
    let mut cursor = Cursor::new(&regs).unwrap();

    assert_eq!(cursor.step_linux_signal(&memory), Ok(true));
    assert_eq!(cursor.pc(), 0);
    assert!(cursor.is_activation());
    assert!(!cursor.is_exhausted());
    assert_eq!(cursor.step_null_call(&memory, &regs), Ok(true));
    assert_eq!(cursor.pc(), 0x1320);
    assert_eq!(cursor.sp(), 0x1384);

    // An already-exhausted cursor stops immediately on signal step helpers.
    let mut exhausted = Cursor::from_capture(&regs, false).unwrap();
    exhausted.set_pc(0);
    assert!(exhausted.is_exhausted());
    assert_eq!(exhausted.step_linux_signal(&memory), Ok(false));
    let signal = Cursor::new(&regs).unwrap().signal_frame(&memory).unwrap();
    assert_eq!(exhausted.step_signal_frame(&memory, signal), Ok(false));
}

#[test]
fn signal_frame_rejects_trampoline_straddling_32_bit_boundary() {
    // Place RT_SIGRETURN starting at 0xffff_fffc (ends at 0x1_0000_0003 on a 64-bit host).
    let memory = SliceMemory::new(0xffff_fffc, &RT_SIGRETURN);
    let regs = captured(0xffff_fffc, 0x8000);
    let cursor = Cursor::new(&regs).unwrap();
    assert!(cursor.signal_frame(&memory).is_none());
}
