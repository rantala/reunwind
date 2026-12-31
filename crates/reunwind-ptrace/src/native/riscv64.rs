// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Cursor size and register numbering from the target libunwind public header.
// Data export from the target libunwind-ptrace ABI.
#[cfg(not(target_os = "freebsd"))]
pub const OFFSETS: [i32; 65] = {
    let mut offsets = [0; 65];
    let mut i = 0;
    while i < 32 {
        offsets[i] = (i * 8) as i32;
        i += 1;
    }

    offsets
};
/// Byte offsets in FreeBSD's `struct reg` (`<machine/reg.h>`).
#[cfg(target_os = "freebsd")]
pub const OFFSETS: [i32; 65] = {
    let mut offsets = [0; 65];
    let mut reg = 0;
    while reg < offsets.len() {
        if let Some(offset) = general(reg as i32) {
            offsets[reg] = offset as i32;
        }
        reg += 1;
    }
    offsets
};

/// Byte offset of x1–x31 or the PC in the general register set.
#[cfg(target_os = "freebsd")]
const fn general(reg: i32) -> Option<usize> {
    // ra, sp, gp, tp, t0–t6, s0–s11, a0–a7 and sepc. See RISC-V psABI,
    // Integer Register Convention for the names of x1–x31.
    let index = match reg {
        1..=7 => reg - 1,
        8..=9 => reg - 8 + 11,
        10..=17 => reg - 10 + 23,
        18..=27 => reg - 18 + 13,
        28..=31 => reg - 28 + 7,
        64 => 31,
        _ => return None,
    };
    Some(index as usize * 8)
}

/// Byte offset of x1–x31 or the PC in the general register set.
#[cfg(not(target_os = "freebsd"))]
fn general(reg: i32) -> Option<usize> {
    match reg {
        1..=31 => Some(reg as usize * 8),
        64 => Some(0),
        _ => None,
    }
}

/// Bytes from one floating-point register to the next. FreeBSD's `struct fpreg` has 16 for each.
const FP_STRIDE: usize = if cfg!(target_os = "freebsd") { 16 } else { 8 };

// RISC-V Linux UAPI asm/ptrace.h: user_regs_struct begins with pc,
// and __riscv_d_ext_state contains the 32 double-precision registers.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let slot = match (fp, reg) {
        (false, 0) => return Some(Register::Zero),
        (false, _) => Slot::general(general(reg)?),
        (true, 32..=63) => Slot::fp((reg as usize - 32) * FP_STRIDE, 8),
        _ => return None,
    };
    Some(Register::Slot(slot))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
#[cfg(not(target_os = "freebsd"))]
pub const GREG_SIZE: usize = 256;
/// Size of FreeBSD's `struct reg`.
#[cfg(target_os = "freebsd")]
pub const GREG_SIZE: usize = 264;
