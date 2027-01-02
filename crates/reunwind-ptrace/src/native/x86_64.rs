// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Public register numbers and cursor length from libunwind-x86_64.h.
#[cfg(not(target_os = "freebsd"))]
pub const OFFSETS: [i32; 17] = crate::X86_64_REG_OFFSETS;
/// Byte offsets in FreeBSD's `struct reg` (`<x86/reg.h>`).
#[cfg(target_os = "freebsd")]
pub const OFFSETS: [i32; 17] = [
    112, 96, 104, 88, 72, 64, 80, 160, 56, 48, 40, 32, 24, 16, 8, 0, 136,
];
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    if fp {
        return None;
    }
    Some(Register::Slot(Slot::general(
        *OFFSETS.get(reg as usize)? as usize
    )))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
#[cfg(not(target_os = "freebsd"))]
pub const GREG_SIZE: usize = 216;
/// Size of FreeBSD's `struct reg`.
#[cfg(target_os = "freebsd")]
pub const GREG_SIZE: usize = 176;

/// Accessor number of the PC (`UNW_X86_64_RIP`).
pub const PC: i32 = 16;
/// Writes to the PC since the tracee last resumed.
pub type PcWrite = crate::PcWrite<u64>;
