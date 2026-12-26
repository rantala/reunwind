// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Public register numbers and cursor length from libunwind-x86_64.h.
pub const OFFSETS: [i32; 17] = crate::X86_64_REG_OFFSETS;
// Linux UAPI asm/ptrace-abi.h byte offsets.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    if fp {
        return None;
    }
    Some(Register::Slot(Slot::general(
        *OFFSETS.get(reg as usize)? as usize
    )))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 216;
