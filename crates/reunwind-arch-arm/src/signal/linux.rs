// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux Arm signal trampolines and `sigreturn` frames.
//!
//! SP points at a `struct sigframe` (handlers without `SA_SIGINFO`) or `struct rt_sigframe`,
//! and r14 at a restorer that issues `sigreturn(2)` or `rt_sigreturn(2)` on that same SP (Linux
//! arch/arm/kernel/signal.c and signal.h).

use reunwind_core::MemoryAccess;

use super::SignalContext;
use crate::{Cursor, THUMB_BIT};

// Linux arch/arm/include/uapi/asm/unistd.h (EABI): syscall numbers, passed in r7.
const NR_SIGRETURN: u32 = 119;
const NR_RT_SIGRETURN: u32 = 173;
// Arm ARM A1 encodings, little-endian words.
/// `mov r7, #imm8` (MOV immediate, A1, cond = AL, rotation 0).
const ARM_MOV_R7: u32 = 0xe3a0_7000;
/// `svc #imm24` (SVC, A1, cond = AL).
const ARM_SVC: u32 = 0xef00_0000;
/// Linux arch/arm/kernel/sigreturn_codes.S also encodes the OABI syscall number
/// (`__NR_OABI_SYSCALL_BASE` 0x900000) in the immediate for older unwinders.
const OABI_SYSCALL_BASE: u32 = 0x90_0000;
// Arm ARM T1/T2 encodings, little-endian halfwords.
/// `movs r7, #imm8` (MOV immediate, T1).
const THUMB_MOVS_R7: u16 = 0x2700;
/// First halfword of `mov.w r7, #imm` (MOV immediate, T2, S = 0, i = 0).
const THUMB2_MOV_W: u16 = 0xf04f;
/// Second halfword of `mov.w r7, #imm8` (imm3 = 0, Rd = r7).
const THUMB2_MOV_W_R7: u16 = 0x0700;
/// `svc #0` (SVC, T1).
const THUMB_SVC_ZERO: u16 = 0xdf00;

// Linux arch/arm/kernel/signal.h and arch/arm/include/uapi/asm/{sigcontext,ucontext}.h:
// `sigframe` starts with `struct ucontext`, whose `uc_mcontext` (`struct sigcontext`) follows
// `uc_flags`, `uc_link`, and the 12-byte `uc_stack`, and stores `trap_no`, `error_code`, and
// `oldmask` before `arm_r0`-`arm_pc` and `arm_cpsr`. `rt_sigframe` puts a siginfo first, 128
// bytes (`SI_MAX_SIZE`, include/uapi/asm-generic/siginfo.h).
/// Offset of `arm_r0` in `struct ucontext`.
pub(super) const CORE_REGISTERS: u64 = 4 + 4 + 12 + 3 * 4;
const SIGINFO_SIZE: u64 = 128;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Sigreturn {
    Sigreturn,
    RtSigreturn,
}

/// The kernel's eight-byte-aligned `uc_regspace[128]` follows the 128-byte signal mask. Each
/// coprocessor record starts with a magic and its size.
pub(super) fn vfp_registers(ucontext: u64, memory: &dyn MemoryAccess) -> Option<u64> {
    // Linux arch/arm/include/asm/ucontext.h, VFP_MAGIC, struct vfp_sigframe.
    const VFP_MAGIC: u32 = 0x5646_5001;
    const REGSPACE: u64 = 232;
    let mut record = ucontext.checked_add(REGSPACE)?;
    let end = record.checked_add(512)?;
    while record.checked_add(8)? <= end {
        let magic = memory.read_u32(record).ok()?;
        if magic == 0 {
            break;
        }
        let size = u64::from(memory.read_u32(record + 4).ok()?);
        if size < 8 || !size.is_multiple_of(8) || size > end - record {
            break;
        }
        if magic == VFP_MAGIC {
            return (size >= 8 + 32 * 8).then_some(record + 8);
        }
        record += size;
    }
    None
}

/// The context that the restorer at the PC passes to the kernel.
pub(super) fn find_context(cursor: &Cursor, memory: &dyn MemoryAccess) -> Option<SignalContext> {
    let realtime = sigreturn(cursor.pc, memory)? == Sigreturn::RtSigreturn;
    Some(SignalContext {
        ucontext: cursor
            .sp
            .checked_add(if realtime { SIGINFO_SIZE } else { 0 })?,
        realtime,
    })
}

fn sigreturn(pc: u64, memory: &dyn MemoryAccess) -> Option<Sigreturn> {
    let address = pc & !THUMB_BIT;
    if address == 0 {
        return None;
    }
    let arm = if pc & THUMB_BIT == 0 {
        arm_sigreturn(memory, address)
    } else {
        None
    };
    // A sampled PC may lack the interworking bit, so Thumb code is matched either way.
    arm.or_else(|| thumb_sigreturn(memory, address))
}

fn number(nr: u32) -> Option<Sigreturn> {
    match nr {
        NR_SIGRETURN => Some(Sigreturn::Sigreturn),
        NR_RT_SIGRETURN => Some(Sigreturn::RtSigreturn),
        _ => None,
    }
}

/// Linux arch/arm64/kernel/sigreturn32.S passes NR in both r7 and SVC.
/// Native Arm uses SVC immediate zero or the OABI syscall number.
// DEVIATION(arm-sigreturn-recognition, unw_is_signal_frame man page): Match a complete
// Arm or Thumb restorer at its syscall instruction as well as at its entry. The pinned
// libunwind matches one word starting at the sampled PC, so samples at an EABI svc #0
// can miss the signal frame and lose the interrupted caller. Also accept the matching
// nonzero SVC immediate in Linux arm64 AArch32 compatibility restorers. The Rust C wrapper uses
// 1 for both signal frame kinds, while the pinned Arm wrapper returns 2 for realtime
// and 1 for legacy. Both satisfy the documented positive-result contract.
// Why: libunwind introduced the single-word check and the two positive return values
// in commit fd02fd59. The Rust cursor keeps the frame kind internally for stepping.
fn arm_sigreturn(memory: &dyn MemoryAccess, address: u64) -> Option<Sigreturn> {
    // Arm instructions are word aligned (Arm ARM A1).
    if !address.is_multiple_of(4) {
        return None;
    }
    let word = |at: u64| memory.read_u32(at).ok();
    let current = word(address)?;
    let is_sigreturn_svc = |w: u32| {
        w == ARM_SVC
            || w == ARM_SVC | NR_SIGRETURN
            || w == ARM_SVC | NR_RT_SIGRETURN
            || w == ARM_SVC | OABI_SYSCALL_BASE | NR_SIGRETURN
            || w == ARM_SVC | OABI_SYSCALL_BASE | NR_RT_SIGRETURN
    };
    // Only read a neighbouring instruction when `current` is itself a plausible
    // half of a sigreturn sequence so ordinary instructions at page boundaries
    // do not probe unmapped adjacent words.
    let (mov, svc) = if current & !0xff == ARM_MOV_R7 {
        number(current & 0xff)?;
        (current, word(address.checked_add(4)?)?)
    } else if is_sigreturn_svc(current) {
        (word(address.checked_sub(4)?)?, current)
    } else {
        return None;
    };
    if mov & !0xff != ARM_MOV_R7 {
        return None;
    }
    let nr = mov & 0xff;
    (svc == ARM_SVC || svc == ARM_SVC | nr || svc == ARM_SVC | OABI_SYSCALL_BASE | nr)
        .then(|| number(nr))
        .flatten()
}

/// Thumb MOVS/SVC (including Linux arm64 sigreturn32.S) or libc MOV.W/SVC.
// DEVIATION(arm-sigreturn-recognition, unw_is_signal_frame man page): For a Thumb SVC
// sample, consult the preceding halfword or halfwords to find the syscall number.
fn thumb_sigreturn(memory: &dyn MemoryAccess, address: u64) -> Option<Sigreturn> {
    // Thumb instructions are halfword aligned (Arm ARM T1/T2).
    if !address.is_multiple_of(2) {
        return None;
    }
    let half = |at: Option<u64>| at.and_then(|at| memory.read_u16(at).ok());
    let at = |delta: i64| address.checked_add_signed(delta);
    let thumb_nr = |movs: u16| (movs & !0xff == THUMB_MOVS_R7).then_some(u32::from(movs & 0xff));
    let thumb2_nr = |first: u16, second: u16| {
        (first == THUMB2_MOV_W && second & !0xff == THUMB2_MOV_W_R7)
            .then_some(u32::from(second & 0xff))
    };
    let current = half(at(0))?;
    let (nr, svc) = match current {
        THUMB2_MOV_W => {
            let nr = thumb2_nr(current, half(at(2))?)?;
            number(nr)?;
            (nr, half(at(4))?)
        }
        svc if svc & !0xff == THUMB_SVC_ZERO => {
            let imm = u32::from(svc & 0xff);
            if imm != 0 && number(imm).is_none() {
                return None;
            }
            let prev = half(at(-2))?;
            let nr = thumb_nr(prev).or_else(|| {
                (prev & !0xff == THUMB2_MOV_W_R7)
                    .then(|| thumb2_nr(half(at(-4))?, prev))
                    .flatten()
            })?;
            (nr, svc)
        }
        mov => {
            let nr = thumb_nr(mov)?;
            number(nr)?;
            (nr, half(at(2))?)
        }
    };
    (svc == THUMB_SVC_ZERO || svc == THUMB_SVC_ZERO | nr as u16)
        .then(|| number(nr))
        .flatten()
}
