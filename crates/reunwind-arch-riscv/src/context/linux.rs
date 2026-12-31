// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux RV64 signal frame and `ucontext_t`.
//!
//! Linux enters every signal handler with `ra` pointing at `__vdso_rt_sigreturn` in the vDSO
//! (arch/riscv/kernel/signal.c and vdso/rt_sigreturn.S), or, without an MMU, at a copy of its
//! two instructions in the signal frame. RISC-V never adopted `SA_RESTORER`
//! (include/uapi/asm-generic/signal-defs.h), so a C library cannot supply its own restorer:
//! glibc has none, and musl's unused `__restore_rt` (src/signal/riscv64/restore.s) holds the
//! same two instructions. QEMU's linux-user mode returns through its own vDSO or trampoline
//! page, which hold them too.

use crate::{PC, WORD_SIZE};

/// `li a7, 139`: `addi x17, x0, __NR_rt_sigreturn` (RISC-V Unprivileged ISA 20260120 §2.4 ADDI, an
/// I-type OP-IMM instruction; __NR_rt_sigreturn is 139 in include/uapi/asm-generic/unistd.h).
/// 139 does not fit the 6-bit signed immediate of `c.li` (§28.5.1), so there is no compressed
/// form. Then `ecall` (§2.8), which has no compressed form either.
pub(crate) const TRAMPOLINE: [u32; 2] = [0x08b0_0893, 0x0000_0073];

/// rt_sigframe { struct siginfo info; struct ucontext uc; } (arch/riscv/kernel/signal.c), with
/// the frame at the trampoline's stack pointer. siginfo is SI_MAX_SIZE = 128 bytes
/// (include/uapi/asm-generic/siginfo.h).
pub(crate) const SIGINFO_SIZE: u64 = 128;

/// Offset of `uc_mcontext` in the kernel's `struct ucontext` (arch/riscv/include/uapi/asm/
/// ucontext.h): `uc_flags`, `uc_link`, `stack_t uc_stack`, an 8-byte `sigset_t uc_sigmask`
/// padded to 128 bytes, then `struct sigcontext`, whose Q-extension FP state makes it 16-byte
/// aligned (uapi/asm/sigcontext.h, uapi/asm/ptrace.h). `sc_regs`, a `user_regs_struct` of pc and
/// then x1–x31, starts it. On RV64 the preceding fields take 8 + 8 + 24 + 8 + 120 = 168 bytes,
/// rounded up to 176 for alignment.
const SIGCONTEXT: u64 = 176;

/// Offset of f0. `__riscv_d_ext_state` follows `user_regs_struct` and starts with f0–f31.
pub(crate) const FPRS: u64 = SIGCONTEXT + 32 * WORD_SIZE as u64;
/// Bytes from one floating-point register to the next.
pub(crate) const FPR_STRIDE: u64 = WORD_SIZE as u64;
/// Offset of the 32-bit `fcsr` after f31.
pub(crate) const FCSR: u64 = FPRS + 32 * FPR_STRIDE;

/// Offset of x1–x31 or the PC. x0 has no slot: Linux stores the PC in its place.
pub(crate) const fn gpr_offset(reg: u64) -> Option<u64> {
    match reg {
        PC => Some(SIGCONTEXT),
        1..=31 => Some(SIGCONTEXT + reg * WORD_SIZE as u64),
        _ => None,
    }
}
