// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD signal trampoline recognition and `struct sigframe` recovery over synthetic memory.

#![cfg(test)]
#![cfg(target_os = "freebsd")]

use reunwind_arch_riscv::{Cursor, PC, SP, regnum::UNW_RISCV_F0};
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

/// `sigcode` in `sys/riscv/riscv/sigtramp.S`, assembled with the C extension: `mv a0, sp`,
/// `addi a0, a0, 80`, `li t0, 417`, `ecall`, `li t0, 1`, `ecall`, `j`, `nop`.
const SIGCODE: [u16; 12] = [
    0x850a, 0x0513, 0x0505, 0x0293, 0x1a10, 0x0073, 0, 0x4285, 0x0073, 0, 0xbfcd, 1,
];

fn code() -> Vec<u8> {
    SIGCODE.iter().flat_map(|half| half.to_le_bytes()).collect()
}

#[test]
fn recognizes_the_trampoline_until_sigreturn() {
    let bytes = code();
    let memory = SliceMemory::new(0x1000, &bytes);
    for pc in (0x1000..0x1018).step_by(2) {
        let cursor = Cursor::new(&Registers { pc, sp: 0x8000 }).unwrap();
        let expected = matches!(pc, 0x1000 | 0x1002 | 0x1006 | 0x100a);
        assert_eq!(cursor.is_signal_trampoline(&memory), expected, "{pc:#x}");
    }
}

#[test]
fn sigframe_restores_all_registers() {
    let mut bytes = code();
    bytes.resize(0x20 + 80 + 936, 0);
    // `struct gpregs` follows the siginfo_t and the signal mask.
    let gprs = 0x20 + 80 + 16;
    for index in 0..31_u64 {
        let at = gprs + index as usize * 8;
        bytes[at..at + 8].copy_from_slice(&(0x5000 + index).to_le_bytes());
    }
    let pc = gprs + 31 * 8;
    bytes[pc..pc + 8].copy_from_slice(&0x3000_u64.to_le_bytes());
    // `struct fpregs` has 16 bytes for each register.
    let f31 = gprs + 33 * 8 + 31 * 16;
    bytes[f31..f31 + 8].copy_from_slice(&0x7777_u64.to_le_bytes());

    let memory = SliceMemory::new(0x1000, &bytes);
    let registers = Registers {
        pc: 0x1000,
        sp: 0x1020,
    };
    let mut cursor = Cursor::new(&registers).unwrap();
    assert_eq!(cursor.step_signal(&memory), Ok(true));
    assert_eq!(cursor.lookup_ip(), 0x3000);
    // ra, sp, gp, tp, t0–t6, s0–s11 and a0–a7.
    let order = [
        1, 2, 3, 4, 5, 6, 7, 28, 29, 30, 31, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 10, 11,
        12, 13, 14, 15, 16, 17,
    ];
    for (reg, value) in order.into_iter().zip(0x5000..) {
        assert_eq!(
            cursor.read_reg(reg, &memory, &registers),
            Ok(value),
            "x{reg}"
        );
    }
    let f31 = UNW_RISCV_F0 as u64 + 31;
    assert_eq!(cursor.read_reg(f31, &memory, &registers), Ok(0x7777));
}
