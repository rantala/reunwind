// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Intended: libunwind's _UPT_reg_offset leaves all entries after PSTATE
// (libunwind-aarch64.h) zero. See docs/intended-behaviour.md.
pub const OFFSETS: [i32; 98] = {
    let mut offsets = [0; 98];
    let mut i = 0;
    while i < 34 {
        offsets[i] = (i * 8) as i32;
        i += 1;
    }
    offsets
};
// Linux UAPI asm/ptrace.h: user_pt_regs and user_fpsimd_state.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let slot = match (fp, reg) {
        (false, 0..=33) => Slot::general(reg as usize * 8),
        // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Route vector and
        // status writes through the floating-point regset.
        (true, 64..=95) => Slot::fp((reg as usize - 64) * 16, 16),
        (false, 96..=97) => Slot::fp(512 + (reg as usize - 96) * 4, 4),
        _ => return None,
    };
    Some(Register::Slot(slot))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 272;
