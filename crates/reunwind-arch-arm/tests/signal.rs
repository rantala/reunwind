// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Synthetic Linux Arm signal trampolines and frames.

#![cfg(not(target_os = "freebsd"))]

use reunwind_arch_arm::{Cursor, LR, PC, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegisterReader};

const CODE: u64 = 0x1000;
const FRAME: u64 = 0x1100;
/// Linux arch/arm/kernel/signal.h: `sigframe` starts with the ucontext, whose
/// `uc_mcontext.arm_r0` follows `uc_flags`, `uc_link`, `uc_stack`, `trap_no`, `error_code`, and
/// `oldmask`; `rt_sigframe` puts a 128-byte siginfo before it.
const SIGFRAME_R0: u64 = 32;
const RT_SIGFRAME_R0: u64 = 128 + 32;
/// CPSR T bit (AAPCS32 §6.1.1).
const CPSR_T: u32 = 1 << 5;

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64) -> Registers {
    let mut regs = Registers([0; PC as usize + 1]);
    regs.0[PC as usize] = pc;
    regs.0[SP as usize] = sp;
    regs.0[LR as usize] = 0xdead;
    regs
}

fn arm(insns: &[u32]) -> Vec<u8> {
    insns.iter().flat_map(|insn| insn.to_le_bytes()).collect()
}

fn thumb(insns: &[u16]) -> Vec<u8> {
    insns.iter().flat_map(|insn| insn.to_le_bytes()).collect()
}

/// Interrupted registers as saved in a sigcontext: r0-r15, then CPSR.
fn sigcontext(tag: u32, cpsr: u32) -> [u32; 17] {
    let mut regs = [0; 17];
    for (index, value) in regs.iter_mut().enumerate() {
        *value = tag + index as u32;
    }
    regs[SP as usize] = 0x9000 + tag / 0x1000_0000 * 0x100;
    regs[LR as usize] = 0x4000 + tag / 0x1000_0000 * 0x100 + (cpsr & CPSR_T) / CPSR_T;
    regs[PC as usize] = 0x3000 + tag / 0x1000_0000 * 0x100;
    regs[16] = cpsr;
    regs
}

/// Code at `CODE` and, at `FRAME`, both frame layouts holding different register values: an Arm
/// state interruption in the `sigframe` and a Thumb state one in the `rt_sigframe`.
fn image(code: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; (FRAME - CODE + RT_SIGFRAME_R0) as usize + 17 * 4];
    bytes[..code.len()].copy_from_slice(code);
    for (offset, regs) in [
        (SIGFRAME_R0, sigcontext(0x1000_0000, 0x10)),
        (RT_SIGFRAME_R0, sigcontext(0x2000_0000, 0x10 | CPSR_T)),
    ] {
        let at = (FRAME - CODE + offset) as usize;
        for (index, value) in regs.iter().enumerate() {
            bytes[at + index * 4..][..4].copy_from_slice(&value.to_le_bytes());
        }
    }
    bytes
}

/// Each sigreturn sequence with the PCs of its instructions. `rt` selects `rt_sigreturn` (173)
/// over `sigreturn` (119).
fn trampolines() -> Vec<(&'static str, Vec<u8>, Vec<u64>, bool)> {
    let arm_pcs = vec![CODE, CODE + 4];
    // A Thumb PC usually carries the interworking bit, but a sampled PC need not.
    let thumb_pcs = vec![CODE | 1, (CODE + 2) | 1, CODE, CODE + 2];
    let thumb2_pcs = vec![CODE | 1, (CODE + 4) | 1, CODE, CODE + 4];
    vec![
        // Linux arch/arm64/kernel/sigreturn32.S duplicates r7 in SVC.
        (
            "compat arm sigreturn",
            arm(&[0xe3a0_7077, 0xef00_0077]),
            arm_pcs.clone(),
            false,
        ),
        (
            "compat arm rt_sigreturn",
            arm(&[0xe3a0_70ad, 0xef00_00ad]),
            arm_pcs.clone(),
            true,
        ),
        (
            "compat thumb sigreturn",
            thumb(&[0x2777, 0xdf77]),
            thumb_pcs.clone(),
            false,
        ),
        (
            "compat thumb rt_sigreturn",
            thumb(&[0x27ad, 0xdfad]),
            thumb_pcs.clone(),
            true,
        ),
        // Linux arch/arm/kernel/sigreturn_codes.S: `mov r7, #NR; swi #(NR | 0x900000)`.
        (
            "kernel arm sigreturn",
            arm(&[0xe3a0_7077, 0xef90_0077]),
            arm_pcs.clone(),
            false,
        ),
        (
            "kernel arm rt_sigreturn",
            arm(&[0xe3a0_70ad, 0xef90_00ad]),
            arm_pcs.clone(),
            true,
        ),
        // musl src/signal/arm/restore.s in Arm state: `mov r7, #NR; swi 0`.
        (
            "libc arm sigreturn",
            arm(&[0xe3a0_7077, 0xef00_0000]),
            arm_pcs.clone(),
            false,
        ),
        (
            "libc arm rt_sigreturn",
            arm(&[0xe3a0_70ad, 0xef00_0000]),
            arm_pcs,
            true,
        ),
        // Kernel Thumb snippets: `movs r7, #NR; svc #0`.
        (
            "kernel thumb sigreturn",
            thumb(&[0x2777, 0xdf00]),
            thumb_pcs.clone(),
            false,
        ),
        (
            "kernel thumb rt_sigreturn",
            thumb(&[0x27ad, 0xdf00]),
            thumb_pcs,
            true,
        ),
        // glibc sigrestorer.S and musl assembled as Thumb-2: `mov.w r7, #NR; svc #0`.
        (
            "libc thumb-2 sigreturn",
            thumb(&[0xf04f, 0x0777, 0xdf00]),
            thumb2_pcs.clone(),
            false,
        ),
        (
            "libc thumb-2 rt_sigreturn",
            thumb(&[0xf04f, 0x07ad, 0xdf00]),
            thumb2_pcs,
            true,
        ),
    ]
}

/// Asserts deviation `arm-sigreturn-recognition` at an EABI restorer's SVC instruction.
#[test]
fn recognizes_every_sigreturn_encoding_at_every_instruction() {
    for (name, code, pcs, rt) in trampolines() {
        let bytes = image(&code);
        let memory = SliceMemory::new(CODE, &bytes);
        for pc in pcs {
            let registers = captured(pc, FRAME);
            let mut cursor = Cursor::new(&registers).unwrap();
            assert!(cursor.is_signal_trampoline(&memory), "{name} at {pc:#x}");
            assert_eq!(cursor.step_signal(&memory), Ok(true), "{name}");
            let (tag, offset, interrupted_pc) = if rt {
                // The CPSR T bit marks the interrupted PC as Thumb code.
                (0x2000_0000, RT_SIGFRAME_R0, 0x3201)
            } else {
                (0x1000_0000, SIGFRAME_R0, 0x3100)
            };
            assert_eq!(cursor.pc(), interrupted_pc, "{name} at {pc:#x}");
            // The interrupted instruction is an activation, looked up exactly.
            assert_eq!(cursor.lookup_ip(), interrupted_pc & !1);
            let read = |reg| cursor.read_reg(reg, &memory, &registers);
            for reg in 0..=12 {
                assert_eq!(read(reg), Ok(tag + reg), "{name} r{reg}");
            }
            assert_eq!(read(SP), Ok(0x9000 + tag / 0x1000_0000 * 0x100));
            assert_eq!(
                read(LR),
                Ok(0x4000 + tag / 0x1000_0000 * 0x100 + u64::from(rt))
            );
            assert_eq!(read(PC), Ok(interrupted_pc));
            assert_eq!(
                cursor.location(4),
                reunwind_dwarf::RegisterLocation::Mem(FRAME + offset + 16)
            );
            assert!(!cursor.is_signal_trampoline(&memory));

            // A leaf interrupted by the signal returns through its own r14.
            let mut leaf = CfiRegState::new(LR, 4, false);
            leaf.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
            assert_eq!(
                cursor.step_dwarf(&leaf, &memory, &memory, &registers),
                Ok(true)
            );
            assert_eq!(
                cursor.pc(),
                0x4000 + tag / 0x1000_0000 * 0x100 + u64::from(rt)
            );
        }
    }
}

#[test]
fn rejects_near_misses() {
    let cases: Vec<(&str, Vec<u8>, Vec<u64>)> = vec![
        (
            "mismatched compat arm",
            arm(&[0xe3a0_70ad, 0xef00_0077]),
            vec![CODE, CODE + 4],
        ),
        (
            "mismatched compat thumb",
            thumb(&[0x2777, 0xdfad]),
            vec![CODE | 1, (CODE + 2) | 1],
        ),
        // Arm instructions cannot execute in Thumb state.
        (
            "arm code at a thumb pc",
            arm(&[0xe3a0_70ad, 0xef00_0000]),
            vec![CODE | 1, (CODE + 4) | 1],
        ),
        // Arm instructions are word aligned.
        (
            "unaligned arm code",
            [&[0, 0][..], &arm(&[0xe3a0_70ad, 0xef00_0000])].concat(),
            vec![CODE + 2, CODE + 6],
        ),
        (
            "other syscall",
            arm(&[0xe3a0_7078, 0xef00_0000]),
            vec![CODE, CODE + 4],
        ),
        (
            "mismatched syscall numbers",
            arm(&[0xe3a0_7077, 0xef90_00ad]),
            vec![CODE, CODE + 4],
        ),
        (
            "mov without swi",
            arm(&[0xe3a0_70ad, 0xe1a0_0000]),
            vec![CODE, CODE + 4],
        ),
        (
            "swi without mov",
            arm(&[0xe1a0_0000, 0xef00_0000]),
            vec![CODE + 4],
        ),
        (
            "other thumb syscall",
            thumb(&[0x2778, 0xdf00]),
            vec![CODE | 1, (CODE + 2) | 1],
        ),
        (
            "thumb svc with an immediate",
            thumb(&[0x27ad, 0xdf01]),
            vec![CODE | 1, (CODE + 2) | 1],
        ),
        // The second halfword of mov.w is not an instruction boundary.
        (
            "inside thumb-2 mov.w",
            thumb(&[0xf04f, 0x07ad, 0xdf00]),
            vec![(CODE + 2) | 1],
        ),
        (
            "thumb-2 movs.w",
            thumb(&[0xf05f, 0x07ad, 0xdf00]),
            vec![CODE | 1, (CODE + 4) | 1],
        ),
        (
            "end of the stack",
            arm(&[0xe3a0_70ad, 0xef00_0000]),
            vec![0],
        ),
    ];
    for (name, code, pcs) in cases {
        let bytes = image(&code);
        let memory = SliceMemory::new(CODE, &bytes);
        for pc in pcs {
            let registers = captured(pc, FRAME);
            let mut cursor = Cursor::new(&registers).unwrap();
            assert!(!cursor.is_signal_trampoline(&memory), "{name} at {pc:#x}");
            assert_eq!(cursor.step_signal(&memory), Err(UnwindError::NoInfo));
            assert_eq!(cursor.pc(), pc);
        }
    }
    // Unreadable code is not a trampoline.
    let memory = SliceMemory::new(CODE, &[0x77, 0x70, 0xa0, 0xe3]);
    let cursor = Cursor::new(&captured(CODE, FRAME)).unwrap();
    assert!(!cursor.is_signal_trampoline(&memory));
    let cursor = Cursor::new(&captured(CODE + 0x1000, FRAME)).unwrap();
    assert!(!cursor.is_signal_trampoline(&memory));
}

#[test]
fn truncated_signal_frame_does_not_change_cursor() {
    for (name, code, pcs, rt) in trampolines() {
        // The frame ends before the saved CPSR, the last word the step reads.
        let end = FRAME - CODE + if rt { RT_SIGFRAME_R0 } else { SIGFRAME_R0 } + 16 * 4;
        let bytes = image(&code);
        let memory = SliceMemory::new(CODE, &bytes[..end as usize]);
        let registers = captured(pcs[0], FRAME);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(cursor.is_signal_trampoline(&memory), "{name}");
        assert_eq!(
            cursor.step_signal(&memory),
            Err(UnwindError::Invalid),
            "{name}"
        );
        assert_eq!(cursor.pc(), pcs[0]);
        assert_eq!(cursor.read_reg(SP, &memory, &registers), Ok(FRAME));
        assert_eq!(cursor.lookup_ip(), pcs[0] & !1);
    }
}

#[test]
fn signal_frame_must_fit_the_32_bit_address_space() {
    let bytes = image(&arm(&[0xe3a0_70ad, 0xef00_0000]));
    let memory = SliceMemory::new(CODE, &bytes);
    let registers = captured(CODE, u64::from(u32::MAX) - 0x80);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.step_signal(&memory), Err(UnwindError::BadFrame));
    assert_eq!(cursor.pc(), CODE);
}

#[test]
fn ordinary_instructions_do_not_probe_neighbours_and_thumb_null_does_not_probe_zero() {
    struct StrictPage {
        base: u64,
        bytes: Vec<u8>,
    }
    impl StrictPage {
        fn slice(&self, addr: u64, len: usize) -> Result<&[u8], UnwindError> {
            let Some(off) = addr.checked_sub(self.base) else {
                return Err(UnwindError::StopUnwind);
            };
            let end = off.checked_add(len as u64).ok_or(UnwindError::StopUnwind)?;
            self.bytes
                .get(off as usize..end as usize)
                .ok_or(UnwindError::StopUnwind)
        }
    }
    impl reunwind_core::MemoryAccess for StrictPage {
        fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
            Ok(self.slice(addr, 1)?[0])
        }
        fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
            Ok(u16::from_le_bytes(self.slice(addr, 2)?.try_into().unwrap()))
        }
        fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
            Ok(u32::from_le_bytes(self.slice(addr, 4)?.try_into().unwrap()))
        }
        fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
            Ok(u64::from_le_bytes(self.slice(addr, 8)?.try_into().unwrap()))
        }
    }

    // Ordinary Arm instructions at page start must not read addr - 4 or addr + 4:
    // push {r4, lr} (0xe92d4010), mov r7, #4 (0xe3a07004), svc #1 (0xef000001).
    for (pc, bytes) in [
        (0x2000u64, arm(&[0xe92d_4010])),
        (0x2000, arm(&[0xe3a0_7004])),
        (0x2000, arm(&[0xef00_0001])),
        // Ordinary Thumb instructions at page start: movs r7, #4 (0x2704), svc #1 (0xdf01), nop (0xbf00).
        (0x2001, thumb(&[0x2704])),
        (0x2001, thumb(&[0xdf01])),
        (0x2001, thumb(&[0xbf00])),
    ] {
        let mem = StrictPage {
            base: 0x2000,
            bytes,
        };
        let cursor = Cursor::new(&captured(pc, FRAME)).unwrap();
        assert!(matches!(cursor.try_signal_context(&mem), Ok(None)));
    }

    // Thumb-tagged null PC (0x1) must return Ok(None) without reading address 0.
    let mem = StrictPage {
        base: 0x2000,
        bytes: vec![],
    };
    let cursor = Cursor::new(&captured(1, FRAME)).unwrap();
    assert!(matches!(cursor.try_signal_context(&mem), Ok(None)));
}
