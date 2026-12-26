// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Intended: libunwind's _UPT_reg_offset leaves all entries after R15
// (libunwind-arm.h) zero. See docs/intended-behaviour.md.
pub const OFFSETS: [i32; 288] = {
    let mut offsets = [0; 288];
    let mut i = 0;
    while i < 16 {
        offsets[i] = (i * 4) as i32;
        i += 1;
    }

    offsets
};
// ARM Linux UAPI asm/ptrace.h and linux/elf.h: NT_ARM_VFP supplies D0-D31.
// libunwind-arm.h also uses S0..S15 as accessor numbers for D0..D15.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let index = match (fp, reg) {
        (false, 0..=15) => return Some(Register::Slot(Slot::general(reg as usize * 4))),
        (true, 64..=79) => reg - 64,
        (true, 256..=287) => reg - 256,
        _ => return None,
    };
    Some(Register::Slot(Slot {
        note: 0x400,
        offset: index as usize * 8,
        size: 8,
    }))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 72;
