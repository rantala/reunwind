// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Cursor size and register numbering from the target libunwind public header.
// Pinned s390x ptrace data export indexes the Linux user area, including
// the historical alias for F15. Accessors below address the kernel regsets.
pub const OFFSETS: [i32; 33] = {
    let mut offsets = [0; 33];
    let mut i = 0;
    while i < 16 {
        offsets[i] = 16 + (i * 8) as i32;
        offsets[i + 16] = 224 + (i * 8) as i32;
        i += 1;
    }
    offsets[31] = 336;
    offsets[32] = 8;
    offsets
};
// Linux s390 UAPI asm/ptrace.h: psw_t precedes gprs; s390_fp_regs
// has a 32-bit control word and padding before the 16 64-bit FPRs.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let slot = match (fp, reg) {
        (false, 0..=15 | 32) => Slot::general(OFFSETS[reg as usize] as usize),
        (true, 16..=31) => Slot::fp(8 + (reg as usize - 16) * 8, 8),
        _ => return None,
    };
    Some(Register::Slot(slot))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 216;

/// Accessor number of the PC (`UNW_S390X_IP`).
pub const PC: i32 = 32;
/// Writes to the PC since the tracee last resumed.
pub type PcWrite = crate::PcWrite<u64>;
