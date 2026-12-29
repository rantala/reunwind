// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux signal trampoline recognition and `rt_sigframe` recovery over synthetic memory.

#![cfg(test)]
// A build for FreeBSD expects the frame of FreeBSD instead.
#![cfg(not(target_os = "freebsd"))]

use reunwind_arch_riscv::{Cursor, PC, RA, SP, regnum::UNW_RISCV_F0};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegisterLocation, RegisterReader};

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        usize::try_from(reg)
            .ok()
            .and_then(|index| self.0.get(index).copied())
            .ok_or(UnwindError::BadReg)
    }
}

fn captured(pc: u64, sp: u64) -> Registers {
    let mut regs = Registers([0; PC as usize + 1]);
    regs.0[PC as usize] = pc;
    regs.0[SP as usize] = sp;
    regs
}

// `li a7, 139` (`addi x17, x0, __NR_rt_sigreturn`) and `ecall`: the Linux vDSO's
// `__vdso_rt_sigreturn`, musl's `__restore_rt`, and the trampolines QEMU's linux-user mode
// installs all assemble to these two little-endian words.
const LI_A7_RT_SIGRETURN: [u8; 4] = 0x08b0_0893_u32.to_le_bytes();
const ECALL: [u8; 4] = 0x0000_0073_u32.to_le_bytes();
// `c.nop`, so that the trampoline below starts on a 2-byte (not 4-byte) boundary.
const C_NOP: [u8; 2] = 0x0001_u16.to_le_bytes();

fn code(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

#[test]
fn try_probe_propagates_unreadable_instructions() {
    let memory = SliceMemory::new(0x1000, &LI_A7_RT_SIGRETURN);
    let cursor = Cursor::new(&captured(0x1000, 0x8000)).unwrap();
    assert_eq!(
        cursor.try_is_signal_trampoline(&memory),
        Err(UnwindError::Invalid)
    );
}

/// Asserts deviation `riscv-sigreturn-ecall`: the frame is a signal frame at either instruction.
#[test]
fn recognizes_the_trampoline_at_each_instruction() {
    let bytes = code(&[&C_NOP, &LI_A7_RT_SIGRETURN, &ECALL, &C_NOP]);
    let memory = SliceMemory::new(0x1000, &bytes);
    let is_trampoline = |pc| {
        Cursor::new(&captured(pc, 0x8000))
            .unwrap()
            .is_signal_trampoline(&memory)
    };
    assert!(is_trampoline(0x1002));
    assert!(is_trampoline(0x1006));
    // Not an instruction of the trampoline, inside one, misaligned, or outside readable memory.
    for pc in [0, 0x1000, 0x1003, 0x1004, 0x1008, 0x100a, 0x0ffe] {
        assert!(!is_trampoline(pc), "{pc:#x}");
    }

    let aligned = code(&[&LI_A7_RT_SIGRETURN, &ECALL]);
    let memory = SliceMemory::new(0x2000, &aligned);
    for pc in [0x2000, 0x2004] {
        assert!(
            Cursor::new(&captured(pc, 0x8000))
                .unwrap()
                .is_signal_trampoline(&memory)
        );
    }
}

#[test]
fn rejects_other_system_calls_and_partial_sequences() {
    // `li a7, 129` (kill), `li a6, 139`, and `ebreak` in place of `ecall`.
    let li_a7_kill = 0x0810_0893_u32.to_le_bytes();
    let li_a6_rt_sigreturn = 0x08b0_0813_u32.to_le_bytes();
    let ebreak = 0x0010_0073_u32.to_le_bytes();
    for bytes in [
        code(&[&li_a7_kill, &ECALL]),
        code(&[&li_a6_rt_sigreturn, &ECALL]),
        code(&[&LI_A7_RT_SIGRETURN, &ebreak]),
        code(&[&ECALL, &ECALL]),
        code(&[&LI_A7_RT_SIGRETURN, &LI_A7_RT_SIGRETURN]),
        code(&[&LI_A7_RT_SIGRETURN]),
        code(&[&ECALL]),
    ] {
        let memory = SliceMemory::new(0x1000, &bytes);
        for pc in [0x1000, 0x1004] {
            let mut cursor = Cursor::new(&captured(pc, 0x8000)).unwrap();
            assert!(!cursor.is_signal_trampoline(&memory), "{bytes:x?}");
            assert_eq!(cursor.step_signal(&memory), Err(UnwindError::NoInfo));
            assert_eq!(cursor.pc(), pc);
        }
    }
}

/// The trampoline at 0x1000, followed by an `rt_sigframe` at `sp`.
fn signal_stack(sp: u64, regs_offset: usize, pc: u64, x: impl Fn(u64) -> u64) -> Vec<u8> {
    let word = size_of::<u64>();
    let base = usize::try_from(sp - 0x1000).unwrap() + regs_offset;
    let mut bytes = vec![0u8; base + 32 * word];
    bytes[..8].copy_from_slice(&code(&[&LI_A7_RT_SIGRETURN, &ECALL]));
    // user_regs_struct: pc, then x1–x31.
    for (slot, value) in core::iter::once(pc).chain((1..32).map(x)).enumerate() {
        let at = base + slot * word;
        bytes[at..at + word].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn interrupted_register(reg: u64) -> u64 {
    match reg {
        RA => 0x4004,
        SP => 0x9000,
        _ => 0x1_0000 + reg,
    }
}

#[test]
fn rt_sigframe_restores_integer_registers_and_finds_lp64d_spills() {
    // Linux riscv64: siginfo (128 bytes) + ucontext up to uc_mcontext (176 bytes).
    let sp = 0x1010;
    let mut bytes = signal_stack(sp, 128 + 176, 0x3000, interrupted_register);
    // Linux uapi/asm/{ptrace,sigcontext}.h place the LP64D FP state after the integer
    // registers, with one u64 per f0–f31. Use different bits from the integer spills.
    let fp_base = bytes.len();
    bytes.resize(fp_base + 32 * 8, 0);
    let f8_start = fp_base + 8 * 8;
    let f8_bits = 3.125_f64.to_bits();
    bytes[f8_start..f8_start + 8].copy_from_slice(&f8_bits.to_le_bytes());
    let memory = SliceMemory::new(0x1000, &bytes);

    for pc in [0x1000, 0x1004] {
        let registers = captured(pc, sp);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert!(cursor.step_signal(&memory).unwrap());
        assert_eq!(cursor.pc(), 0x3000);
        // The interrupted PC is where execution resumes, so it is looked up as-is.
        assert_eq!(cursor.lookup_ip(), 0x3000);
        assert_eq!(cursor.read_reg(0, &memory, &registers).unwrap(), 0);
        for reg in 1..32 {
            assert_eq!(
                cursor.read_reg(reg, &memory, &registers).unwrap(),
                interrupted_register(reg),
                "x{reg}"
            );
        }
        assert_eq!(
            cursor.location(10),
            RegisterLocation::Mem(sp + 128 + 176 + 10 * 8)
        );
        assert_eq!(
            cursor.read_reg(UNW_RISCV_F0 as u64 + 8, &memory, &registers),
            Ok(f8_bits)
        );
        assert!(!cursor.is_signal_trampoline(&memory));

        // The interrupted frame is an activation: a leaf takes its return address from ra.
        let mut leaf = CfiRegState::new(RA, 8, false);
        leaf.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
        assert!(
            cursor
                .step_dwarf(&leaf, &memory, &memory, &registers)
                .unwrap()
        );
        assert_eq!(cursor.pc(), 0x4004);
        assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x9000);
    }
}

#[test]
fn truncated_signal_frame_does_not_change_cursor() {
    let bytes = code(&[&LI_A7_RT_SIGRETURN, &ECALL]);
    let memory = SliceMemory::new(0x1000, &bytes);
    let registers = captured(0x1000, 0x8000);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.step_signal(&memory), Err(UnwindError::Invalid));
    assert_eq!(cursor.pc(), 0x1000);
    assert_eq!(cursor.lookup_ip(), 0x1000);
    assert_eq!(cursor.read_reg(SP, &memory, &registers).unwrap(), 0x8000);

    // A frame whose saved registers would extend past the end of the address space.
    let registers = captured(0x1000, u64::MAX - 0x100);
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.step_signal(&memory), Err(UnwindError::BadFrame));
    assert_eq!(cursor.pc(), 0x1000);
}

#[test]
fn signal_probe_handles_compressed_page_end_and_address_boundaries() {
    // A 16-bit compressed instruction (c.ret = 0x8082) at the end of mapped memory must not
    // fault trying to read a second parcel.
    let c_ret = 0x8082u16.to_le_bytes();
    let page_end = SliceMemory::new(0x1ffe, &c_ret);
    let cursor = Cursor::new(&captured(0x1ffe, 0x8000)).unwrap();
    assert_eq!(cursor.try_is_signal_trampoline(&page_end), Ok(false));

    // `ecall` at PC = 2 cannot have a 4-byte predecessor at PC - 4 -> Ok(false), not BadFrame.
    let low_ecall = SliceMemory::new(2, &ECALL);
    let cursor = Cursor::new(&captured(2, 0x8000)).unwrap();
    assert_eq!(cursor.try_is_signal_trampoline(&low_ecall), Ok(false));

    // A complete trampoline ending at u64::MAX must recognize cleanly without overflow.
    let tramp = code(&[&LI_A7_RT_SIGRETURN, &ECALL]);
    let top_start = u64::MAX - 7;
    let top_mem = SliceMemory::new(top_start, &tramp);
    for pc in [top_start, top_start + 4] {
        let cursor = Cursor::new(&captured(pc, 0x8000)).unwrap();
        assert_eq!(cursor.try_is_signal_trampoline(&top_mem), Ok(true));
    }
}
