// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Copy of a Linux signal frame for `rt_sigreturn(2)` or `sigreturn(2)`.

use reunwind_arch_arm::signal::SignalContext;
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_os::mem_validate;

use super::{CoreBytes, DoubleBytes};

// Linux arch/arm/include/asm/ucontext.h, kernel/signal.h: rt_sigframe starts with
// a 128-byte siginfo followed by the ucontext and a four-word return-code area.
const SIGINFO_SIZE: usize = 128;
const UCONTEXT_SIZE: usize = 232 + 512;

#[repr(C, align(8))]
pub(super) struct ReturnFrame {
    siginfo: [u8; SIGINFO_SIZE],
    ucontext: [u8; UCONTEXT_SIZE],
    retcode: [u32; 4],
    realtime: bool,
    /// Offset of the VFP registers in the ucontext.
    doubles: Option<usize>,
}

impl ReturnFrame {
    pub(super) const ZERO: Self = Self {
        siginfo: [0; SIGINFO_SIZE],
        ucontext: [0; UCONTEXT_SIZE],
        retcode: [0; 4],
        realtime: false,
        doubles: None,
    };

    /// Copy the context of a signal frame and return its core registers.
    pub(super) fn load(
        &mut self,
        signal: SignalContext,
        memory: &dyn MemoryAccess,
    ) -> Result<&mut CoreBytes, UnwindError> {
        if !mem_validate::read(signal.ucontext, &mut self.ucontext) {
            return Err(UnwindError::BadFrame);
        }
        self.realtime = signal.realtime;
        self.doubles = signal
            .vfp_registers(memory)
            .map(|address| (address - signal.ucontext) as usize);
        let core = (signal.core_registers()? - signal.ucontext) as usize;
        let (words, _) = self.ucontext.split_at_mut(core).1.as_chunks_mut();
        words.first_chunk_mut().ok_or(UnwindError::BadFrame)
    }

    /// The saved VFP registers, if the frame has them.
    pub(super) fn doubles(&mut self) -> Option<&mut DoubleBytes> {
        let (doubles, _) = self.ucontext.get_mut(self.doubles?..)?.as_chunks_mut();
        doubles.first_chunk_mut()
    }

    /// Continue in the saved context.
    ///
    /// # Safety
    /// The frame holds a valid context, and its code can continue there.
    pub(super) unsafe fn sigreturn(&mut self) -> ! {
        // Linux arch/arm/tools/syscall.tbl: sigreturn 119, rt_sigreturn 173.
        let (frame, syscall) = if self.realtime {
            ((&raw const *self).cast(), 173)
        } else {
            ((&raw const self.ucontext).cast(), 119)
        };
        // SAFETY: The aligned kernel frame lives until control is transferred by sigreturn(2).
        unsafe { sigreturn(frame, syscall) }
    }
}

// SAFETY: ptr identifies an aligned kernel return frame for the supplied ARM EABI syscall.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_: *const u8, _: u32) -> ! {
    core::arch::naked_asm!("mov sp, r0", "mov r7, r1", "svc #0", "udf #0");
}
