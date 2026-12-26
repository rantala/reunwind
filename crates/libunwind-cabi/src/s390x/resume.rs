// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::context::{Registers, restore};
use core::ffi::c_int;
use reunwind_arch_s390x::linux::SignalReturn;
use reunwind_arch_s390x::local::{LocalCursor, LocalMemory};
use reunwind_arch_s390x::{F0, SP};
use reunwind_core::{MemoryAccess, UnwindError};

// SAFETY: The cursor's target remains live on this thread. The caller permits control transfer.
pub(super) unsafe fn resume(cursor: &LocalCursor) -> Result<c_int, UnwindError> {
    let pc = cursor.pc();
    if pc == 0 || !pc.is_multiple_of(2) {
        return Err(UnwindError::InvalidIp);
    }
    let sp = cursor.read_register(SP)?;
    // s390x ELF ABI §1.2.2 stack alignment.
    if sp == 0 || !sp.is_multiple_of(8) {
        return Err(UnwindError::BadFrame);
    }
    if let Some((frame, kind)) = cursor.signal_frame() {
        // SAFETY: All modified registers already reside in the live kernel frame.
        // Linux arch/s390/kernel/signal.c obtains the frame from r15.
        unsafe {
            match kind {
                SignalReturn::Legacy => sigreturn(frame),
                SignalReturn::Realtime => rt_sigreturn(frame),
            }
        }
    }
    let mut regs = Registers {
        ip: pc,
        ..Default::default()
    };
    for (r, slot) in regs.gprs.iter_mut().enumerate() {
        *slot = match cursor.read_register(r as u64) {
            Ok(bits) => bits,
            Err(UnwindError::BadReg) if r < 6 => 0,
            Err(error) => return Err(error),
        };
    }
    for (f, slot) in regs.fprs.iter_mut().enumerate() {
        *slot = match cursor.read_register(F0 + f as u64) {
            Ok(bits) => bits,
            Err(UnwindError::BadReg) if f < 8 => 0,
            Err(error) => return Err(error),
        };
    }
    // Linux UAPI _s390_fp_regs places FPC and a padding word before f0.
    regs.fpc = LocalMemory.read_u32(
        cursor
            .context_fpreg_address(F0)?
            .checked_sub(8)
            .ok_or(UnwindError::BadFrame)?,
    )?;
    // SAFETY: All available register values have been collected and validated.
    unsafe { restore(&regs) }
}

// SAFETY: The live frame is the legacy sigframe of the calling thread.
// Linux arch/s390/kernel/syscalls/syscall.tbl: __NR_sigreturn.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_frame: u64) -> ! {
    core::arch::naked_asm!("lgr %r15,%r2", "svc 119", ".short 0");
}
// SAFETY: The live frame is the rt_sigframe of the calling thread.
// Linux arch/s390/kernel/syscalls/syscall.tbl: __NR_rt_sigreturn.
#[unsafe(naked)]
unsafe extern "C" fn rt_sigreturn(_frame: u64) -> ! {
    core::arch::naked_asm!("lgr %r15,%r2", "svc 173", ".short 0");
}
