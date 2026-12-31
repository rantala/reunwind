// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD riscv64 signal frame and `ucontext_t`: `struct sigframe` in `<machine/frame.h>` and
//! `mcontext_t` in `<machine/ucontext.h>`.

use crate::{PC, WORD_SIZE};

/// The trampoline that the handler returns to (`sys/riscv/riscv/sigtramp.S`):
/// `mv a0, sp; addi a0, a0, SF_UC; li t0, SYS_sigreturn; ecall`. The kernel is built with the
/// C extension, which compresses the first instruction. The stack pointer is the same at all
/// four.
pub(crate) const TRAMPOLINE: [u32; 4] = [0x850a, 0x0505_0513, 0x1a10_0293, 0x0000_0073];

/// Offset of `sf_uc`, after the `siginfo_t`.
pub(crate) const SIGINFO_SIZE: u64 = 80;

const WORD: u64 = WORD_SIZE as u64;
/// Offset of `uc_mcontext`, after `uc_sigmask` (`<sys/_ucontext.h>`). It starts with
/// `struct gpregs`: ra, sp, gp, tp, t0–t6, s0–s11, a0–a7, sepc and sstatus.
const GPRS: u64 = 16;
/// Offset of `mc_fpregs`, which starts with 16 bytes for each of f0–f31. LP64D uses the lower
/// eight.
pub(crate) const FPRS: u64 = GPRS + 33 * WORD;
/// Bytes from one floating-point register to the next.
pub(crate) const FPR_STRIDE: u64 = 16;
/// Offset of the 64-bit `fp_fcsr`.
pub(crate) const FCSR: u64 = FPRS + 32 * FPR_STRIDE;
/// Offset of `fp_flags`.
#[cfg(target_arch = "riscv64")]
pub(crate) const FP_FLAGS: u64 = FCSR + WORD;
/// Offset of `mc_flags`.
#[cfg(target_arch = "riscv64")]
pub(crate) const FLAGS: u64 = FP_FLAGS + WORD;

#[cfg(target_arch = "riscv64")]
const _: () = {
    use core::mem::offset_of;
    use libc::{fpregs, gpregs, mcontext_t, siginfo_t, ucontext_t};
    assert!(size_of::<siginfo_t>() as u64 == SIGINFO_SIZE);
    assert!(offset_of!(ucontext_t, uc_mcontext) as u64 == GPRS);
    assert!(offset_of!(gpregs, gp_t) as u64 == 4 * WORD);
    assert!(offset_of!(gpregs, gp_s) as u64 == 11 * WORD);
    assert!(offset_of!(gpregs, gp_a) as u64 == 23 * WORD);
    assert!(offset_of!(gpregs, gp_sepc) as u64 == 31 * WORD);
    assert!(offset_of!(mcontext_t, mc_fpregs) as u64 == FPRS - GPRS);
    assert!(offset_of!(fpregs, fp_fcsr) as u64 == FCSR - FPRS);
    assert!(offset_of!(fpregs, fp_flags) as u64 == FP_FLAGS - FPRS);
    assert!(offset_of!(mcontext_t, mc_flags) as u64 == FLAGS - GPRS);
};

/// Offset of x1–x31 or the PC. x0 has no slot.
pub(crate) const fn gpr_offset(reg: u64) -> Option<u64> {
    // RISC-V psABI, Integer Register Convention. t0–t2 are x5–x7, s0–s1 are x8–x9,
    // a0–a7 are x10–x17, s2–s11 are x18–x27, and t3–t6 are x28–x31.
    let index = match reg {
        1..=7 => reg - 1,
        8..=9 => reg - 8 + 11,
        10..=17 => reg - 10 + 23,
        18..=27 => reg - 18 + 13,
        28..=31 => reg - 28 + 7,
        PC => 31,
        _ => return None,
    };
    Some(GPRS + index * WORD)
}
