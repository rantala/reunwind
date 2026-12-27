// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Copy of a FreeBSD signal context for `sigreturn(2)`.

use core::mem::offset_of;
use libc::{mcontext_t, ucontext_t};
use reunwind_arch_arm::signal::SignalContext;
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_os::mem_validate;

use super::{CoreBytes, DoubleBytes};

/// Offset of `mc_vfp_ptr` in the ucontext.
const VFP_POINTER: usize = offset_of!(ucontext_t, uc_mcontext) + offset_of!(mcontext_t, mc_vfp_ptr);

/// The system call takes a `ucontext_t` anywhere in memory, and that points to the VFP
/// registers (`sys_sigreturn` in `sys/arm/arm/exec_machdep.c`).
#[repr(C, align(8))]
pub(super) struct ReturnFrame {
    ucontext: [u8; size_of::<ucontext_t>()],
    /// `mcontext_vfp_t` (`<machine/ucontext.h>`): d0-d31, the FPSCR and padding.
    vfp: [u8; 264],
    has_vfp: bool,
}

impl ReturnFrame {
    pub(super) const ZERO: Self = Self {
        ucontext: [0; size_of::<ucontext_t>()],
        vfp: [0; 264],
        has_vfp: false,
    };

    /// Copy the context of a signal frame and return its core registers.
    pub(super) fn load(
        &mut self,
        signal: SignalContext,
        memory: &dyn MemoryAccess,
    ) -> Result<&mut CoreBytes, UnwindError> {
        let vfp = signal.vfp_registers(memory);
        if !mem_validate::read(signal.ucontext, &mut self.ucontext)
            || vfp.is_some_and(|vfp| !mem_validate::read(vfp, &mut self.vfp))
        {
            return Err(UnwindError::BadFrame);
        }
        self.has_vfp = vfp.is_some();
        let core = (signal.core_registers()? - signal.ucontext) as usize;
        let (words, _) = self.ucontext.split_at_mut(core).1.as_chunks_mut();
        words.first_chunk_mut().ok_or(UnwindError::BadFrame)
    }

    /// The saved VFP registers, if the frame has them.
    pub(super) fn doubles(&mut self) -> Option<&mut DoubleBytes> {
        let (doubles, _) = self.vfp.as_chunks_mut();
        doubles.first_chunk_mut().filter(|_| self.has_vfp)
    }

    /// Continue in the saved context.
    ///
    /// # Safety
    /// The frame holds a valid context, and its code can continue there.
    pub(super) unsafe fn sigreturn(&mut self) -> ! {
        if self.has_vfp {
            let vfp = &raw const self.vfp as usize;
            self.ucontext[VFP_POINTER..][..size_of::<usize>()].copy_from_slice(&vfp.to_ne_bytes());
        }
        // SAFETY: The kernel copies the context, which lives until the transfer.
        unsafe { sigreturn((&raw const self.ucontext).cast()) }
    }
}

// SAFETY: The argument points to a valid ucontext_t.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_: *const ucontext_t) -> ! {
    // FreeBSD <sys/syscall.h>: sigreturn 417, passed in r7.
    core::arch::naked_asm!("movw r7, #417", "svc #0", "udf #0");
}
