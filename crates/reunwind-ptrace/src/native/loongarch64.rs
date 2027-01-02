// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Intended: libunwind's _UPT_reg_offset uses Linux UAPI asm/reg.h indices
// (LOONGARCH_EF_R0..R31 and LOONGARCH_EF_CSR_ERA). libunwind-loongarch64.h
// skips 32. Only register() needs byte offsets. See docs/intended-behaviour.md.
pub const OFFSETS: [i32; 34] = {
    let mut offsets = [0; 34];
    let mut i = 0;
    while i < 32 {
        offsets[i] = i as i32;
        i += 1;
    }
    offsets[33] = 33;
    offsets
};
// Linux UAPI asm/ptrace.h, user_pt_regs: slot 33 is csr_era.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    if fp {
        return None;
    }
    if reg == 0 {
        return Some(Register::Zero);
    }
    let field = crate::GeneralRegset::LoongArch64.slot(reg).ok()?;
    Some(Register::Slot(Slot::general(field.start)))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 360;

/// Accessor number of the PC (`UNW_LOONGARCH64_PC`).
pub const PC: i32 = 33;
/// Writes to the PC since the tracee last resumed.
pub type PcWrite = crate::PcWrite<u64>;
