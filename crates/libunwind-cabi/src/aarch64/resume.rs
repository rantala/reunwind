// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::c_int;

use reunwind_arch_aarch64::local::LocalCursor;
use reunwind_arch_aarch64::{CONTEXT_GPRS, FP, LR, PC, SIGNAL_CONTEXT, SIGNAL_FRAME_BYTES, SP};
use reunwind_core::UnwindError;
use reunwind_os::mem_validate;

// Arm Architecture Reference Manual, A64 instructions, and AAPCS64 §6.4.5.
const INSTRUCTION_ALIGNMENT: u64 = 4;
const STACK_ALIGNMENT: u64 = 16;

// AAPCS64 §6.1.1: x19–x29 are callee-saved, and x30 is the last GPR.
const FIRST_PRESERVED_GPR: u64 = 19;
const GPR_COUNT: usize = LR as usize + 1;
// AAPCS64 §6.1.2 and AADWARF64 §4.1: registers 72–79 are v8–v15, whose
// low 64 bits are callee-saved.
const FIRST_PRESERVED_FPR: u64 = 72;
const PRESERVED_FPR_COUNT: usize = 8;
const WORD_BYTES: usize = size_of::<u64>();

const SIGNAL_GPRS: u64 = SIGNAL_CONTEXT + CONTEXT_GPRS as u64;
const SIGNAL_RESUME_WORDS: usize = PC as usize + 1;
// Linux uapi/asm-generic/unistd.h, __NR_rt_sigreturn.
#[cfg(target_os = "linux")]
const SYS_RT_SIGRETURN: u32 = 139;
// FreeBSD <sys/syscall.h>.
#[cfg(target_os = "freebsd")]
const SYS_SIGRETURN: u32 = 417;

#[repr(C)]
struct ReturnRegisters {
    gprs: [u64; GPR_COUNT],
    sp: u64,
    pc: u64,
    fprs_saved: u64,
    fprs: [[u64; 2]; PRESERVED_FPR_COUNT],
}

// SAFETY: The caller must pass a cursor for a live frame of the current
// thread and allow unw_resume to abandon the intervening stack frames.
pub(super) unsafe fn resume(cursor: &LocalCursor) -> c_int {
    let pc = cursor.pc();
    if pc == 0 || !pc.is_multiple_of(INSTRUCTION_ALIGNMENT) {
        return UnwindError::InvalidIp.to_c_return();
    }

    let sp = match cursor.read_reg(SP) {
        Ok(sp) if sp != 0 && sp.is_multiple_of(STACK_ALIGNMENT) => sp,
        Ok(_) => return UnwindError::BadFrame.to_c_return(),
        Err(error) => return error.to_c_return(),
    };

    let gprs = match read_gprs(cursor) {
        Ok(gprs) => gprs,
        Err(error) => return error.to_c_return(),
    };
    if let Some(frame) = cursor.signal_frame_address() {
        // SAFETY: The caller resumes its own live frame and permits register updates.
        if !unsafe { prepare_sigreturn(cursor, frame, gprs, sp, pc) } {
            return UnwindError::BadFrame.to_c_return();
        }
        // SAFETY: The live kernel signal frame is still on the stack and now
        // contains the target context. rt_sigreturn abandons this frame.
        unsafe { sigreturn(frame) }
    }

    // At an ordinary call's continuation, a scratch LR without a saved
    // value can hold the address where the call returned.
    let lr = gprs[LR as usize].unwrap_or(pc);
    let mut gprs = gprs.map(|value| value.unwrap_or(0));
    gprs[LR as usize] = lr;
    let mut registers = ReturnRegisters {
        gprs,
        sp,
        pc,
        fprs: [[0; 2]; PRESERVED_FPR_COUNT],
        fprs_saved: 0,
    };
    for (index, value) in registers.fprs.iter_mut().enumerate() {
        match cursor.resume_vector(FIRST_PRESERVED_FPR + index as u64) {
            Ok((low, high)) => {
                *value = [low, high.unwrap_or(0)];
                registers.fprs_saved |= 1 << index;
            }
            Err(UnwindError::BadReg) => {}
            Err(error) => return error.to_c_return(),
        }
    }

    // SAFETY: The caller guarantees that the target frame is live. Assembly
    // loads the stack buffer before replacing SP and transferring control.
    unsafe { return_to_frame(&registers) }
}

fn read_gprs(cursor: &LocalCursor) -> Result<[Option<u64>; GPR_COUNT], UnwindError> {
    let mut gprs = [None; GPR_COUNT];
    for (index, value) in gprs.iter_mut().enumerate() {
        let reg = index as u64;
        match cursor.read_reg(reg) {
            Ok(bits) => *value = Some(bits),
            Err(UnwindError::BadReg) if !(FIRST_PRESERVED_GPR..=FP).contains(&reg) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(gprs)
}

// SAFETY: The caller must exclusively own the live signal frame and its extension records.
unsafe fn prepare_sigreturn(
    cursor: &LocalCursor,
    frame: u64,
    gprs: [Option<u64>; GPR_COUNT],
    sp: u64,
    pc: u64,
) -> bool {
    // FreeBSD `sigreturn(2)` takes `ucontext_t *` (`frame + SIGNAL_CONTEXT`) and never reads
    // the preceding `siginfo_t`; a copied `ucontext_t` may sit at the start of a page.
    #[cfg(target_os = "freebsd")]
    let restorable = frame.checked_add(SIGNAL_CONTEXT).is_some_and(|uc| {
        mem_validate::is_readable(uc, SIGNAL_FRAME_BYTES - SIGNAL_CONTEXT as usize)
    });
    #[cfg(not(target_os = "freebsd"))]
    let restorable = mem_validate::is_readable(frame, SIGNAL_FRAME_BYTES);
    if !frame.is_multiple_of(STACK_ALIGNMENT) || !restorable {
        return false;
    }

    let Some(address) = frame.checked_add(SIGNAL_GPRS) else {
        return false;
    };
    let mut edits =
        crate::signal_edits::SignalEdits::<{ SIGNAL_RESUME_WORDS + 4 * VECTOR_COUNT }>::default();
    for (index, value) in gprs.into_iter().chain([Some(sp), Some(pc)]).enumerate() {
        if let Some(value) = value {
            let Some(slot) = address.checked_add((index * WORD_BYTES) as u64) else {
                return false;
            };
            if !edits.record(slot, value) {
                return false;
            }
        }
    }

    // Linux arm64 UAPI asm/sigcontext.h and Documentation/arch/arm64/sve.rst
    // §5: bits [127:0] of each Zn are restored from the FPSIMD Vn slot.
    if let Some(base) = cursor.signal_fpreg_base() {
        let Ok(sve) = cursor.signal_sve_registers() else {
            return false;
        };
        for index in 0..VECTOR_COUNT {
            let reg = FIRST_VECTOR + index as u64;
            let Some(slot) = base.checked_add((index * 16) as u64) else {
                return false;
            };
            let (value, high) = match cursor.resume_vector(reg) {
                Ok(value) => value,
                Err(UnwindError::BadReg) => {
                    let Some(old) = mem_validate::read_u64(slot) else {
                        return false;
                    };
                    (old, None)
                }
                Err(_) => return false,
            };
            if !edits.record(slot, value) {
                return false;
            }
            let Some(slot_hi) = slot.checked_add(8) else {
                return false;
            };
            // DEVIATION(aarch64-z-alias, AADWARF64 §4.1): A Z spill
            // also provides the upper half of the restored V register.
            // Keep the interrupted high lane for an ordinary D spill.
            // Why: libunwind (commit 7980a47f) ignores Z8–Z15
            // spills and can resume with the callee's vector contents.
            if let Some(bits) = high
                && !edits.record(slot_hi, bits)
            {
                return false;
            }
            if let Some((z0, vl)) = sve {
                // Some linux-user versions restore all of Zn from the SVE
                // record. Keep the overlapping Vn bytes consistent, including
                // changes made through unw_set_fpreg in a signal context.
                let Some(z) = z0.checked_add(index as u64 * vl) else {
                    return false;
                };
                let Some(high) = high.or_else(|| mem_validate::read_u64(slot_hi)) else {
                    return false;
                };
                let Some(z_hi) = z.checked_add(8) else {
                    return false;
                };
                if !edits.record(z, value) || !edits.record(z_hi, high) {
                    return false;
                }
            }
        }
    }
    // SAFETY: All recorded slots are in the supplied context or its vector records.
    unsafe { edits.apply() }
}

// AADWARF64 §4.1 and Linux arm64 UAPI fpsimd_context.vregs.
const FIRST_VECTOR: u64 = 64;
const VECTOR_COUNT: usize = 32;

// SAFETY: The input describes a live AAPCS64 continuation in the current
// thread. The buffer must remain valid until all its registers are loaded.
#[unsafe(naked)]
unsafe extern "C" fn return_to_frame(_registers: &ReturnRegisters) -> ! {
    // AAPCS64 §6.1.1: IP0 and IP1 (x16 and x17) are scratch. Leave the
    // platform register x18 live. Restore the remaining integer registers
    // in the x0..x30 order of ReturnRegisters.
    //
    // Arm Architecture Reference Manual, RET: a return branch clears BTYPE,
    // allowing a continuation inside a BTI-guarded function.
    core::arch::naked_asm!(
        "mov x16, x0",
        // AAPCS64 §6.1.2 and AADWARF64 §4.1 Note 7: restore both lanes
        // when available. Ordinary D saves have a zeroed upper lane.
        "add x15, x16, #{fprs}",
        "ldr x17, [x16, #{fprs_saved}]",
        "tbz x17, #0, 2f",
        "ldr q8, [x15, #0]",
        "2:",
        "tbz x17, #1, 3f",
        "ldr q9, [x15, #16]",
        "3:",
        "tbz x17, #2, 4f",
        "ldr q10, [x15, #32]",
        "4:",
        "tbz x17, #3, 5f",
        "ldr q11, [x15, #48]",
        "5:",
        "tbz x17, #4, 6f",
        "ldr q12, [x15, #64]",
        "6:",
        "tbz x17, #5, 7f",
        "ldr q13, [x15, #80]",
        "7:",
        "tbz x17, #6, 8f",
        "ldr q14, [x15, #96]",
        "8:",
        "tbz x17, #7, 9f",
        "ldr q15, [x15, #112]",
        "9:",
        "ldp x0, x1, [x16]",
        "ldp x2, x3, [x16, #16]",
        "ldp x4, x5, [x16, #32]",
        "ldp x6, x7, [x16, #48]",
        "ldp x8, x9, [x16, #64]",
        "ldp x10, x11, [x16, #80]",
        "ldp x12, x13, [x16, #96]",
        "ldp x14, x15, [x16, #112]",
        "ldp x19, x20, [x16, #152]",
        "ldp x21, x22, [x16, #168]",
        "ldp x23, x24, [x16, #184]",
        "ldp x25, x26, [x16, #200]",
        "ldp x27, x28, [x16, #216]",
        "ldp x29, x30, [x16, #232]",
        "ldp x17, x16, [x16, #{sp}]",
        "mov sp, x17",
        "ret x16",
        sp = const core::mem::offset_of!(ReturnRegisters, sp),
        fprs = const core::mem::offset_of!(ReturnRegisters, fprs),
        fprs_saved = const core::mem::offset_of!(ReturnRegisters, fprs_saved),
    );
}

// SAFETY: frame must point to a live kernel signal frame on this thread.
// The syscall replaces SP, restores the signal mask with the saved state, and
// resumes the target without returning to this call.
#[cfg(target_os = "linux")]
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_frame: u64) -> ! {
    core::arch::naked_asm!(
        "mov sp, x0",
        "mov x8, #{syscall}",
        "svc #0",
        "brk #0",
        syscall = const SYS_RT_SIGRETURN,
    );
}

// SAFETY: As on Linux. sigreturn(2) takes the address of the ucontext_t.
#[cfg(target_os = "freebsd")]
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_frame: u64) -> ! {
    core::arch::naked_asm!(
        "add x0, x0, #{context}",
        "mov x8, #{syscall}",
        "svc #0",
        "brk #0",
        context = const SIGNAL_CONTEXT,
        syscall = const SYS_SIGRETURN,
    );
}
