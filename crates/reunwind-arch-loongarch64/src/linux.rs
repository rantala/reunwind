// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux LoongArch64 signal trampoline and integer rt_sigframe layout.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::{Cursor, GPRS, PC, SP};

// Linux arch/loongarch/vdso/sigreturn.S loads __NR_rt_sigreturn (139 in
// asm-generic/unistd.h) into a7 (r11), then executes syscall 0. Encodings:
// LoongArch Reference Manual vol. 1, ORI and SYSCALL instruction formats.
const LOAD_RT_SIGRETURN: u32 = 0x0382_2c0b;
const SYSCALL: u32 = 0x002b_0000;
const INSN_SIZE: u64 = size_of::<u32>() as u64;

// Linux arch/loongarch/include/asm/sigframe.h: rt_sigframe starts with siginfo
// (SI_MAX_SIZE in asm-generic/siginfo.h), followed by the ucontext. In the
// LoongArch UAPI asm/ucontext.h its two pointers/words, stack_t and padded
// sigmask occupy 168 bytes, rounded up to 176 for sigcontext alignment.
pub const SIGINFO_BYTES: u64 = 128;
pub const MCONTEXT: u64 = 176;
// LoongArch UAPI asm/sigcontext.h: __u64 sc_pc, then __u64 sc_regs[32].
const WORD: u64 = size_of::<u64>() as u64;

pub(crate) fn register_slot(mcontext: u64, reg: u64) -> Result<u64, UnwindError> {
    let index = match reg {
        PC => 0,
        0..=31 => 1 + reg,
        _ => return Err(UnwindError::BadReg),
    };
    mcontext
        .checked_add(index * WORD)
        .ok_or(UnwindError::BadFrame)
}

impl Cursor {
    /// Recognize the Linux vDSO signal restorer at either of its instructions.
    pub fn is_linux_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.signal_trampoline(memory).unwrap_or(false)
    }

    /// The public unw_is_signal_frame(3) API propagates memory-access failures.
    pub fn signal_trampoline(&self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        if self.pc == 0 || !self.pc.is_multiple_of(INSN_SIZE) {
            return Ok(false);
        }
        // DEVIATION(loongarch64-sigreturn-syscall, unw_is_signal_frame man page): Recognize
        // the Linux vDSO rt_sigreturn restorer at both `ori a7,zero,139` and `syscall 0`.
        // libunwind compares the instruction pair starting at the PC only, so a profiling
        // sample, ptrace stop or nested signal at `syscall 0` is not recognized as a signal
        // frame there. Interop impact: such a frame unwinds through its rt_sigframe here
        // instead of falling back to vDSO CFI or stopping.
        // Why: The LoongArch port (commit c5f1d12c) checks only the instruction pair
        // starting at PC, matching the RISC-V check documented in riscv-sigreturn-ecall.
        let current = memory.read_u32(self.pc)?;
        if current == LOAD_RT_SIGRETURN {
            let Some(next) = self.pc.checked_add(INSN_SIZE) else {
                return Ok(false);
            };
            return Ok(memory.read_u32(next)? == SYSCALL);
        }
        if current == SYSCALL {
            let Some(prev) = self.pc.checked_sub(INSN_SIZE) else {
                return Ok(false);
            };
            return Ok(memory.read_u32(prev)? == LOAD_RT_SIGRETURN);
        }
        Ok(false)
    }

    /// Recover the interrupted integer context from the signal restorer's stack.
    /// `NoInfo` also reports a frame that is not a signal restorer.
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        self.try_step_linux_signal(memory)?
            .ok_or(UnwindError::NoInfo)
    }

    /// Like [`Self::step_linux_signal`], but return `None` for any other frame. An
    /// error then belongs to a recognized restorer, whose caller no CFI can supply.
    /// Keep save locations for subsequent CFI rules and use the exact interrupted PC.
    pub fn try_step_linux_signal(
        &mut self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<bool>, UnwindError> {
        // An unreadable code sample may still have usable CFI. An explicit
        // accessor stop must reach the caller (unw_create_addr_space(3)).
        match self.signal_trampoline(memory) {
            Ok(true) => {}
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => return Ok(None),
        }
        reunwind_core::FrameSource::Signal.note();
        let context = self
            .sp
            .checked_add(SIGINFO_BYTES + MCONTEXT)
            .ok_or(UnwindError::BadFrame)?;
        // Validate the last byte of sc_regs before computing individual slot addresses.
        context
            .checked_add((1 + GPRS as u64) * WORD - 1)
            .ok_or(UnwindError::BadFrame)?;
        let gprs = register_slot(context, 0)?;
        let pc = memory.read_u64(context)?;
        let sp = memory.read_u64(register_slot(context, SP)?)?;
        if (pc, sp) == (self.pc, self.sp) {
            return Err(UnwindError::BadFrame);
        }
        let locations = core::array::from_fn(|r| {
            if r < GPRS {
                RegisterLocation::Mem(gprs + r as u64 * WORD)
            } else {
                RegisterLocation::Null
            }
        });
        *self = Self {
            locations,
            pc,
            pc_location: RegisterLocation::Mem(context),
            // DEVIATION(loongarch64-signal-ip, unw_set_reg man page): After a signal
            // step UNW_REG_IP names the saved PC, so a write to it does not replace
            // the interrupted `$ra`, which unw_resume restores separately.
            // Why: libunwind (commit 80cf9885) reports and writes the saved r1.
            ip_save: Some(RegisterLocation::Mem(context)),
            sp,
            activation: true,
            eh_args: self.eh_args,
        };
        Ok(Some(true))
    }
}
