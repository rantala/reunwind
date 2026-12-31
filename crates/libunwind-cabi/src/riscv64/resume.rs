// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::c_int;

use reunwind_arch_riscv::local::{LocalCursor, LocalMemory};
use reunwind_arch_riscv::regnum::UNW_RISCV_F0;
use reunwind_arch_riscv::{CONTEXT_FCSR, FP, PC, RA, SIGNAL_CONTEXT, SP, context_offset};
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_os::mem_validate;

#[cfg(target_os = "freebsd")]
use super::context::FPR_STRIDE;
use super::context::{CONTEXT_BYTES, restore_registers, slot};

const WORD_BYTES: usize = size_of::<u64>();
const F0: u64 = UNW_RISCV_F0 as u64;

/// The registers of the target in the layout of the platform's `ucontext_t`.
#[repr(C, align(16))]
struct Context([u64; CONTEXT_BYTES / WORD_BYTES]);

impl Context {
    fn set(&mut self, offset: usize, value: u64) -> Result<(), UnwindError> {
        let slot = self.0.get_mut(offset / WORD_BYTES);
        *slot.ok_or(UnwindError::BadReg)? = value;
        Ok(())
    }

    fn set_register(&mut self, reg: u64, value: u64) -> Result<(), UnwindError> {
        let offset = context_offset(reg).ok_or(UnwindError::BadReg)?;
        self.set(offset as usize, value)
    }
}

// SAFETY: The cursor's frame and context are live on this thread. The caller
// permits unw_resume to abandon intervening frames.
pub(super) unsafe fn resume(cursor: &LocalCursor) -> Result<c_int, UnwindError> {
    let pc = cursor.pc();
    // Unprivileged ISA 20260120 §1.5: RV64GC instructions may start on a halfword boundary.
    if pc == 0 || !pc.is_multiple_of(2) {
        return Err(UnwindError::InvalidIp);
    }
    let sp = cursor.read_register(SP)?;
    // RISC-V psABI, Integer Calling Convention, requires 128-bit stack alignment.
    if sp == 0 || !sp.is_multiple_of(16) {
        return Err(UnwindError::BadFrame);
    }

    if let Some(frame) = cursor.signal_frame_address() {
        // Every register except the cursor's PC is already backed by its
        // signal-context slot. The system call also restores the mask and, on
        // Linux, the alternate stack and any variable-length extension records
        // (arch/riscv/kernel/signal.c).
        if !frame.is_multiple_of(16) {
            return Err(UnwindError::BadFrame);
        }
        let context = frame
            .checked_add(SIGNAL_CONTEXT)
            .ok_or(UnwindError::BadFrame)?;
        let address = context
            .checked_add(const { slot(PC) as u64 })
            .ok_or(UnwindError::BadFrame)?;
        #[cfg(target_os = "freebsd")]
        // SAFETY: The resuming thread owns the live frame and may update PC and FP flags,
        // rolling back on any partial write failure.
        unsafe {
            stage_freebsd_sigreturn(context, address, pc)?;
        }
        #[cfg(not(target_os = "freebsd"))]
        // SAFETY: The resuming thread owns the live frame and may replace its PC.
        if !unsafe { mem_validate::write(address, &pc.to_ne_bytes()) } {
            return Err(UnwindError::BadFrame);
        }
        // SAFETY: The live kernel frame belongs to the calling thread.
        unsafe { sigreturn(frame) }
    }

    let mut context = Context([0; CONTEXT_BYTES / WORD_BYTES]);
    context.set_register(PC, pc)?;
    for reg in 1..32 {
        let value = match cursor.read_register(reg) {
            Ok(bits) => bits,
            Err(UnwindError::BadReg) if reg == RA => pc,
            // Preserve s0–s11 for the caller (psABI, Integer Register Convention).
            Err(UnwindError::BadReg) if !matches!(reg, FP | 9 | 18..=27) => 0,
            Err(error) => return Err(error),
        };
        context.set_register(reg, value)?;
    }

    // Under the psABI Floating-Point Register Convention, fs0–fs11 keep their LP64D values
    // when there is no intervening DWARF save. The original captured FP
    // image also supplies FCSR, with thread storage duration under the ABI.
    for index in 0..32 {
        let reg = F0 + index;
        let value = match cursor.read_register(reg) {
            Ok(bits) => bits,
            Err(UnwindError::BadReg) if matches!(index, 8 | 9 | 18..=27) => {
                LocalMemory.read_u64(cursor.context_fpreg_address(reg)?)?
            }
            Err(UnwindError::BadReg) => 0,
            Err(error) => return Err(error),
        };
        context.set_register(reg, value)?;
    }
    // The FCSR has 32 bits. RV64 is little-endian here, so they are the lower ones.
    let fcsr = LocalMemory.read_u32(cursor.context_fcsr()?)?;
    context.set(CONTEXT_FCSR, fcsr.into())?;
    // SAFETY: The register image is fully initialized, and its target is live.
    unsafe { restore_registers((&raw const context).cast()) }
}

/// Update the signal context's PC and mark its floating-point registers as saved.
///
/// The kernel leaves them zero, their initial value, if the thread had not used them. By now it
/// has, and they can have been changed through the cursor. Read all slots before writing any
/// byte, and roll back earlier writes if a later write fails.
///
/// # Safety
/// The resuming thread must exclusively own the live signal context at `context`.
#[cfg(target_os = "freebsd")]
unsafe fn stage_freebsd_sigreturn(
    context: u64,
    pc_address: u64,
    pc: u64,
) -> Result<(), UnwindError> {
    /// `_MC_FP_VALID` in `<machine/ucontext.h>` and `PCB_FP_STARTED` in `<machine/pcb.h>`.
    const FLAG: u32 = 1;
    let old_pc = mem_validate::read_u64(pc_address).ok_or(UnwindError::BadFrame)?;
    let mut flag_slots = [(0u64, 0u32); reunwind_arch_riscv::CONTEXT_FP_FLAGS.len()];
    for (dst, offset) in flag_slots
        .iter_mut()
        .zip(reunwind_arch_riscv::CONTEXT_FP_FLAGS)
    {
        let address = context.checked_add(offset).ok_or(UnwindError::BadFrame)?;
        let old = LocalMemory.read_u32(address)?;
        *dst = (address, old);
    }
    // SAFETY: Caller owns the live context.
    if !unsafe { mem_validate::write(pc_address, &pc.to_ne_bytes()) } {
        return Err(UnwindError::BadFrame);
    }
    for (written, &(address, old)) in flag_slots.iter().enumerate() {
        let updated = old | FLAG;
        // SAFETY: Caller owns the live context.
        if !unsafe { mem_validate::write(address, &updated.to_ne_bytes()) } {
            for &(prev_addr, prev_val) in flag_slots[..written].iter().rev() {
                // SAFETY: Roll back previously updated flag word.
                let _ = unsafe { mem_validate::write(prev_addr, &prev_val.to_ne_bytes()) };
            }
            // SAFETY: Roll back previously updated PC word.
            let _ = unsafe { mem_validate::write(pc_address, &old_pc.to_ne_bytes()) };
            return Err(UnwindError::BadFrame);
        }
    }
    Ok(())
}

// SAFETY: frame must be a live rt_sigframe on this thread. Linux riscv
// kernel/signal.c obtains the frame from SP, then atomically restores it.
#[cfg(target_os = "linux")]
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

// SAFETY: frame must be a live signal frame on this thread. sigreturn(2) takes the address of
// its ucontext_t.
#[cfg(target_os = "freebsd")]
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_frame: u64) -> ! {
    core::arch::naked_asm!(
        "addi a0, a0, {context}",
        // Load the saved floating-point registers.
        "lw t0, {fcsr}(a0)",
        "fscsr t0",
        ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"fld f\reg, {f0} + {stride} * \reg (a0)",
        ".endr",
        // SYS_sigreturn in <sys/syscall.h>.
        "li t0, 417",
        "ecall",
        "unimp",
        context = const SIGNAL_CONTEXT,
        fcsr = const CONTEXT_FCSR,
        f0 = const slot(F0),
        stride = const FPR_STRIDE,
    );
}
