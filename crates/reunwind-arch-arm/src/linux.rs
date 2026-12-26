// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux Arm signal trampoline recognition and integer context recovery.
//!
//! The kernel delivers a signal with SP pointing at a `struct sigframe` (handlers without
//! `SA_SIGINFO`) or `struct rt_sigframe`, and r14 pointing at a restorer that issues
//! `sigreturn(2)` or `rt_sigreturn(2)` on that same SP (Linux arch/arm/kernel/signal.c and
//! signal.h).

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::{Cursor, PC, SP, THUMB_BIT, WORD_MASK};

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
const SIGFRAME_R0: u64 = 4 + 4 + 12 + 3 * 4;
const SIGINFO_SIZE: u64 = 128;
const REG_SIZE: u64 = 4;
/// `arm_cpsr` follows `arm_pc`.
const CPSR_INDEX: u64 = PC + 1;
/// CPSR T bit: the interrupted code ran in Thumb state (AAPCS32 §6.1.1).
const CPSR_T: u64 = 1 << 5;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Sigreturn {
    Sigreturn,
    RtSigreturn,
}

/// Location of a Linux signal handler's context and type of kernel return frame.
#[derive(Clone, Copy, Debug)]
pub struct SignalContext {
    pub ucontext: u64,
    pub realtime: bool,
}

impl SignalContext {
    /// Linux arch/arm/include/asm/ucontext.h and uapi/asm/sigcontext.h.
    pub fn core_registers(self) -> Result<u64, UnwindError> {
        self.ucontext
            .checked_add(SIGFRAME_R0)
            .filter(|base| *base <= WORD_MASK - (CPSR_INDEX * REG_SIZE + REG_SIZE - 1))
            .ok_or(UnwindError::BadFrame)
    }

    /// The kernel's eight-byte-aligned `uc_regspace[128]` follows the 128-byte
    /// signal mask. Each coprocessor record starts with a magic and its size.
    pub fn vfp_registers(self, memory: &dyn MemoryAccess) -> Option<u64> {
        // Linux arch/arm/include/asm/ucontext.h, VFP_MAGIC, struct vfp_sigframe.
        const VFP_MAGIC: u32 = 0x5646_5001;
        const REGSPACE: u64 = 232;
        let mut record = self.ucontext.checked_add(REGSPACE)?;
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

    /// Like [`Self::vfp_registers`], propagating an explicit accessor stop.
    pub fn try_vfp_registers(self, memory: &dyn MemoryAccess) -> Result<Option<u64>, UnwindError> {
        // DEVIATION(arm-estopunwind-lr-fallback, unw_step man page): Propagate
        // `-UNW_ESTOPUNWIND` from procedure, memory, register, signal-probe,
        // VFP-record, and dynamic-list callbacks even with METHOD_LR, keeping them
        // distinct from EHABI `EXIDX_CANTUNWIND` and "Refuse to unwind" bytecode.
        // Pinned libunwind conflates both through `has_stopunwind` and can step
        // through LR instead of returning `-UNW_ESTOPUNWIND`.
        // Why: Upstream propagated `find_proc_info` errors in commit 112c9273, while
        // Arm's `has_stopunwind` LR fallback (updated in commit ed07f2b7) handles
        // `-UNW_ESTOPUNWIND` uniformly across EXIDX refusal and callback errors.
        let watch = reunwind_core::StopWatch::new(memory);
        let base = self.vfp_registers(&watch);
        watch.result()?;
        Ok(base)
    }
}

impl Cursor {
    /// Recognize a Linux sigreturn restorer at any of its instructions: the kernel's Arm and
    /// Thumb sequences (arch/arm/kernel/sigreturn_codes.S) and the `SA_RESTORER` sequences of
    /// musl and glibc in Arm or Thumb-2 state. A PC with bit 0 set is only matched as Thumb.
    pub fn is_linux_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.linux_sigreturn(memory).is_some()
    }

    /// Identify the signal context represented by a restorer at PC.
    pub fn signal_context(&self, memory: &dyn MemoryAccess) -> Option<SignalContext> {
        let realtime = self.linux_sigreturn(memory)? == Sigreturn::RtSigreturn;
        Some(SignalContext {
            ucontext: self
                .sp
                .checked_add(if realtime { SIGINFO_SIZE } else { 0 })?,
            realtime,
        })
    }

    /// Like [`Self::signal_context`], propagating an explicit accessor stop.
    pub fn try_signal_context(
        &self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<SignalContext>, UnwindError> {
        // DEVIATION(arm-estopunwind-lr-fallback, unw_step man page): Propagate
        // -UNW_ESTOPUNWIND from signal restorer instruction probes.
        let watch = reunwind_core::StopWatch::new(memory);
        let context = self.signal_context(&watch);
        watch.result()?;
        Ok(context)
    }

    /// Step through a Linux restorer using the `sigframe` or `rt_sigframe` at SP. The
    /// interrupted PC is an activation address and is used as-is for the next lookup; it gets
    /// bit 0 set if the saved CPSR says the code ran in Thumb state.
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        // A recognized restorer whose context address overflows is a bad frame,
        // matching `core_registers`; anything else simply has no signal info.
        let Some(signal) = self.try_signal_context(memory)? else {
            return Err(if self.is_linux_signal_trampoline(memory) {
                UnwindError::BadFrame
            } else {
                UnwindError::NoInfo
            });
        };
        self.step_signal_context(memory, signal)
    }

    /// Recover the register slots after identifying the kernel restorer.
    pub fn step_signal_context(
        &mut self,
        memory: &dyn MemoryAccess,
        signal: SignalContext,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::Signal.note();
        let base = signal.core_registers()?;
        let slot = |reg: u64| base + reg * REG_SIZE;
        let pc = u64::from(memory.read_u32(slot(PC))?);
        let sp = u64::from(memory.read_u32(slot(SP))?);
        let cpsr = u64::from(memory.read_u32(slot(CPSR_INDEX))?);
        let pc = if cpsr & CPSR_T != 0 {
            pc | THUMB_BIT
        } else {
            pc
        };
        // The sigcontext stores r0-r15 consecutively in DWARF order.
        let locations = core::array::from_fn(|index| RegisterLocation::Mem(slot(index as u64)));
        let vfp = signal
            .try_vfp_registers(memory)?
            .map_or(crate::VfpRegisters::EMPTY, crate::VfpRegisters::signal);
        let stepped = self.finish_step(locations, pc, sp, true)?;
        self.vfp = vfp;
        if self.remote {
            self.locations[SP as usize] = locations[SP as usize];
        }
        Ok(stepped)
    }

    fn linux_sigreturn(&self, memory: &dyn MemoryAccess) -> Option<Sigreturn> {
        if self.pc == 0 {
            return None;
        }
        let address = self.pc & !THUMB_BIT;
        let arm = if self.pc & THUMB_BIT == 0 {
            arm_sigreturn(memory, address)
        } else {
            None
        };
        // A sampled PC may lack the interworking bit, so Thumb code is matched either way.
        arm.or_else(|| thumb_sigreturn(memory, address))
    }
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
    let (mov, svc) = if current & !0xff == ARM_MOV_R7 {
        (current, word(address.checked_add(4)?)?)
    } else {
        (word(address.checked_sub(4)?)?, current)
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
        THUMB2_MOV_W => (thumb2_nr(current, half(at(2))?)?, half(at(4))?),
        svc if svc & !0xff == THUMB_SVC_ZERO => {
            let prev = half(at(-2))?;
            let nr = thumb_nr(prev).or_else(|| thumb2_nr(half(at(-4))?, prev))?;
            (nr, svc)
        }
        mov => (thumb_nr(mov)?, half(at(2))?),
    };
    (svc == THUMB_SVC_ZERO || svc == THUMB_SVC_ZERO | nr as u16)
        .then(|| number(nr))
        .flatten()
}
