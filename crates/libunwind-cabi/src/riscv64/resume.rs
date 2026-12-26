// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::c_int;

use reunwind_arch_riscv::linux::{SIGCONTEXT_OFFSET, SIGINFO_SIZE};
use reunwind_arch_riscv::local::{LocalCursor, LocalMemory};
use reunwind_arch_riscv::regnum::{UNW_RISCV_F0, UNW_RISCV_F31};
use reunwind_arch_riscv::{FP, RA, SP};
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_os_linux::mem_validate;

use super::context::{Registers, restore_registers};

// SAFETY: The cursor's frame and context are live on this thread. The caller
// permits unw_resume to abandon intervening frames.
pub(super) unsafe fn resume(cursor: &LocalCursor) -> Result<c_int, UnwindError> {
    let pc = cursor.pc();
    // Unprivileged ISA §1.5: RV64GC instructions may start on a halfword boundary.
    if pc == 0 || !pc.is_multiple_of(2) {
        return Err(UnwindError::InvalidIp);
    }
    let sp = cursor.read_register(SP)?;
    // RISC-V psABI v1.0 §2.1 requires 128-bit stack alignment.
    if sp == 0 || !sp.is_multiple_of(16) {
        return Err(UnwindError::BadFrame);
    }

    if let Some(frame) = cursor.signal_frame_address() {
        // Every register except the cursor's PC is already backed by its
        // signal-context slot. rt_sigreturn also restores the mask, alternate
        // stack and any variable-length extension records (Linux signal.c).
        let address = frame
            .checked_add(SIGINFO_SIZE + SIGCONTEXT_OFFSET)
            .ok_or(UnwindError::BadFrame)?;
        // SAFETY: The resuming thread owns the live frame and may replace its PC.
        if !frame.is_multiple_of(16) || !unsafe { mem_validate::write(address, &pc.to_ne_bytes()) }
        {
            return Err(UnwindError::BadFrame);
        }
        // SAFETY: The live kernel frame belongs to the calling thread.
        unsafe { sigreturn(frame) }
    }

    let mut regs = Registers {
        gprs: [0; 32],
        fprs: [0; 32],
        fcsr: 0,
    };
    regs.gprs[0] = pc;
    for (index, slot) in regs.gprs.iter_mut().enumerate().skip(1) {
        let reg = index as u64;
        *slot = match cursor.read_register(reg) {
            Ok(bits) => bits,
            Err(UnwindError::BadReg) if reg == RA => pc,
            // psABI §1.1: s0–s1 and s2–s11 must be available to the caller.
            Err(UnwindError::BadReg) if !matches!(reg, FP | 9 | 18..=27) => 0,
            Err(error) => return Err(error),
        };
    }

    // psABI v1.0 §§1.3 and 2.2: fs0–fs11 keep their double-width values
    // when there is no intervening DWARF save. The original captured FP
    // image also supplies FCSR, with thread storage duration under the ABI.
    for (index, slot) in regs.fprs.iter_mut().enumerate() {
        let reg = UNW_RISCV_F0 as u64 + index as u64;
        *slot = match cursor.read_register(reg) {
            Ok(bits) => bits,
            Err(UnwindError::BadReg) if matches!(index, 8 | 9 | 18..=27) => {
                LocalMemory.read_u64(cursor.context_fpreg_address(reg)?)?
            }
            Err(UnwindError::BadReg) => 0,
            Err(error) => return Err(error),
        };
    }
    let fcsr = cursor
        .context_fpreg_address(UNW_RISCV_F31 as u64)?
        .checked_add(size_of::<u64>() as u64)
        .ok_or(UnwindError::BadFrame)?;
    regs.fcsr = LocalMemory.read_u32(fcsr)?;
    // SAFETY: The register image is fully initialized, and its target is live.
    unsafe { restore_registers(&regs) }
}

// SAFETY: frame must be a live rt_sigframe on this thread. Linux riscv
// kernel/signal.c obtains the frame from SP, then atomically restores it.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_frame: u64) -> ! {
    core::arch::naked_asm!(
        "mv sp, a0",
        // Linux UAPI asm-generic/unistd.h: __NR_rt_sigreturn.
        "li a7, 139",
        "ecall",
        "unimp",
    );
}
