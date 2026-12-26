// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Cursor size and register numbering from the target libunwind public header.
// Data export from the target libunwind-ptrace ABI.
pub const OFFSETS: [i32; 65] = {
    let mut offsets = [0; 65];
    let mut i = 0;
    while i < 32 {
        offsets[i] = (i * 8) as i32;
        i += 1;
    }

    offsets
};
// RISC-V Linux UAPI asm/ptrace.h: user_regs_struct begins with pc,
// and __riscv_d_ext_state contains the 32 double-precision registers.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let slot = match (fp, reg) {
        (false, 0) => return Some(Register::Zero),
        (false, 1..=31) => Slot::general(reg as usize * 8),
        (false, 64) => Slot::general(0),
        (true, 32..=63) => Slot::fp((reg as usize - 32) * 8, 8),
        _ => return None,
    };
    Some(Register::Slot(slot))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 256;
