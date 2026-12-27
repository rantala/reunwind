// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD signal trampoline recognition and `struct sigframe` recovery over synthetic memory.

#![cfg(test)]
#![cfg(target_os = "freebsd")]

use reunwind_arch_arm::{Cursor, PC, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::RegisterReader;

struct Registers {
    pc: u64,
    sp: u64,
}

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        match reg {
            PC => Ok(self.pc),
            SP => Ok(self.sp),
            _ => Ok(0),
        }
    }
}

/// `sigcode` in `sys/arm/arm/locore.S`: `mov r0, sp`, `add r0, r0, #64`, `ldr r7, [pc, #12]`,
/// `swi 417`, `ldr r7, [pc, #8]`, `swi 1`, `b`, and the two system call numbers.
const SIGCODE: [u32; 9] = [
    0xe1a0_000d,
    0xe280_0040,
    0xe59f_700c,
    0xef00_01a1,
    0xe59f_7008,
    0xef00_0001,
    0xeaff_fffa,
    417,
    1,
];

fn code() -> Vec<u8> {
    SIGCODE.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn recognizes_the_trampoline_until_sigreturn() {
    let bytes = code();
    let memory = SliceMemory::new(0x1000, &bytes);
    for pc in 0x1000..0x1024 {
        let cursor = Cursor::new(&Registers { pc, sp: 0x8000 }).unwrap();
        let expected = matches!(pc, 0x1000 | 0x1004 | 0x1008 | 0x100c);
        assert_eq!(cursor.is_signal_trampoline(&memory), expected, "{pc:#x}");
    }
}

#[test]
fn sigframe_restores_all_registers() {
    let mut bytes = code();
    let frame = 0x28;
    bytes.resize(frame + 64 + 264 + 264, 0);
    // `__gregs` follows the siginfo_t and the signal mask.
    let gregs = frame + 64 + 16;
    for reg in 0..16 {
        put(&mut bytes, gregs + reg * 4, 0x5000 + reg as u32);
    }
    put(&mut bytes, gregs + 15 * 4, 0x3000);
    // The interrupted code ran in Thumb state.
    put(&mut bytes, gregs + 16 * 4, 0x10 | 1 << 5);
    let vfp = frame + 64 + 264;
    put(&mut bytes, gregs + 17 * 4, 264);
    put(&mut bytes, gregs + 18 * 4, 0x1000 + vfp as u32);
    for reg in 0..32 {
        put(&mut bytes, vfp + reg * 8, 0x7000 + reg as u32);
    }

    let registers = Registers {
        pc: 0x1000,
        sp: 0x1000 + frame as u64,
    };
    let step = |bytes: &[u8]| {
        let memory = SliceMemory::new(0x1000, bytes);
        let mut cursor = Cursor::new(&registers).unwrap();
        assert_eq!(cursor.step_signal(&memory), Ok(true));
        assert_eq!((cursor.pc(), cursor.lookup_ip()), (0x3001, 0x3000));
        let read = |reg| cursor.read_reg(reg, &memory, &registers);
        for reg in 0..15 {
            assert_eq!(read(reg), Ok(0x5000 + reg), "r{reg}");
        }
        // AADWARF32 §4.1 numbers d0-d31 from 256.
        [read(256), read(256 + 31)]
    };
    assert_eq!(step(&bytes), [Ok(0x7000), Ok(0x701f)]);
    // Without a VFP context, the caller's registers are unknown.
    put(&mut bytes, gregs + 17 * 4, 0);
    assert_eq!(step(&bytes), [Err(UnwindError::BadReg); 2]);
}
