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
// Linux UAPI asm/ptrace.h: user_pt_regs and user_fpsimd_state. FreeBSD's `struct reg` and
// `struct fpreg` (`<machine/reg.h>`) have the same fields.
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

/// Note type and size of the masks of non-address bits: Linux `NT_ARM_PAC_MASK` with
/// `user_pac_mask` (asm/ptrace.h) and FreeBSD `NT_ARM_ADDR_MASK` with `struct arm64_addr_mask`.
pub const NT_ARM_ADDR_MASK: u32 = 0x406;
pub const ADDR_MASK_SIZE: usize = 16;

/// The mask for instruction addresses. Linux stores it after the one for data addresses, and
/// FreeBSD before it. Require the complete two-word structure on both operating systems.
pub fn code_mask(order: reunwind_core::ByteOrder, masks: &[u8]) -> Option<u64> {
    let masks = masks.get(..ADDR_MASK_SIZE)?;
    order.u64(masks, if cfg!(target_os = "freebsd") { 0 } else { 8 })
}
