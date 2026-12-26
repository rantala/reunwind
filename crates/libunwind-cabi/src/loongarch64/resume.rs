// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use crate::signal_edits::SignalEdits;
use core::arch::naked_asm;
use core::ffi::c_int;
use reunwind_arch_loongarch64::{
    RA, SP,
    local::{LocalCursor, MCONTEXT, SIGINFO_BYTES},
};
use reunwind_core::UnwindError;

// SAFETY: The target frame remains live on this thread. The caller permits control transfer.
pub(super) unsafe fn resume(cursor: &LocalCursor) -> Result<c_int, UnwindError> {
    let pc = cursor.pc();
    // LoongArch Reference Manual vol. 1, "Instruction Overview": 32-bit aligned instructions.
    if pc == 0 || !pc.is_multiple_of(4) {
        return Err(UnwindError::InvalidIp);
    }
    let sp = cursor.read_register(SP)?;
    // LoongArch PCS, "Stack": 16-byte stack alignment.
    if sp == 0 || !sp.is_multiple_of(16) {
        return Err(UnwindError::BadFrame);
    }
    if let Some(frame) = cursor.signal_frame() {
        let address = frame
            .checked_add(SIGINFO_BYTES + MCONTEXT)
            .ok_or(UnwindError::BadFrame)?;
        // A cursor immediately above the trampoline still refers to the
        // live kernel save slots. Only the logical PC and the four staged
        // EH arguments can differ from the contents already in those slots.
        let mut edits = SignalEdits::<5>::default();
        if !frame.is_multiple_of(16) || !edits.record(address, pc) {
            return Err(UnwindError::BadFrame);
        }
        for reg in 4..8 {
            if let Some(value) = cursor.eh_argument(reg) {
                let slot = address
                    .checked_add(8 * (1 + reg))
                    .ok_or(UnwindError::BadFrame)?;
                if !edits.record(slot, value) {
                    return Err(UnwindError::BadFrame);
                }
            }
        }
        // SAFETY: These PC and argument slots belong to the caller's live signal frame.
        if !unsafe { edits.apply() } {
            return Err(UnwindError::BadFrame);
        }
        // SAFETY: The recovered state is installed in this thread's live kernel frame.
        unsafe { sigreturn(frame) }
    }
    // LoongArch DWARF ABI register map and LP64D PCS: f24–f31 (fs0–fs7)
    // are callee-saved. The C API has no public register numbers for them.
    // DEVIATION(loongarch64-resume-fp, DWARF 5 §6.4.2): Restore floating-point
    // values described by the target frame's CFI when resuming an LP64D caller.
    // libunwind leaves a skipped callee's fs0–fs7 values live.
    // Why: The original port (commit c5f1d12c) exposes only integer registers.
    // The later resume fixes in commit ff0b9c12 restore the EH arguments.

    let mut regs = [0; 32];
    let mut fp = [0; 8];
    let mut fp_mask = 0u64;
    for (r, slot) in regs.iter_mut().enumerate().skip(1) {
        match cursor.resume_register(r as u64) {
            Ok(value) => {
                *slot = value;
            }
            Err(UnwindError::BadReg) if r == RA as usize => *slot = pc,
            Err(UnwindError::BadReg) if r < 22 => {}
            Err(error) => return Err(error),
        }
    }
    for (index, slot) in fp.iter_mut().enumerate() {
        match cursor.resume_register(56 + index as u64) {
            Ok(value) => {
                *slot = value;
                fp_mask |= 1 << index;
            }
            Err(UnwindError::BadReg) => {}
            Err(error) => return Err(error),
        }
    }
    // SAFETY: The array is live throughout restoration and its target is live.
    unsafe { restore(&regs, pc, &fp, fp_mask) }
}

// SAFETY: The caller supplies 32 GPR words and a live continuation in this thread.
#[unsafe(naked)]
unsafe extern "C" fn restore(_regs: &[u64; 32], _pc: u64, _fp: &[u64; 8], _mask: u64) -> ! {
    // All loads finish before releasing the source stack. Keep the target PC
    // in the caller-saved t0 and the image address in t1.
    naked_asm!(
        "move $t1, $a0",
        "move $t0, $a1",
        ".irp n,0,1,2,3,4,5,6,7",
        r"andi $t2, $a3, (1 << \n)",
        "beqz $t2, 2f",
        r"fld.d $fs\n, $a2, (8 * \n)",
        "2:",
        ".endr",
        ".irp reg,1,4,5,6,7,8,9,10,11,14,15,16,17,18,19,20,22,23,24,25,26,27,28,29,30,31",
        r"ld.d $r\reg, $t1, 8 * \reg",
        ".endr",
        "ld.d $sp, $t1, 8 * 3",
        "jr $t0",
    )
}

// SAFETY: Linux arch/loongarch/kernel/signal.c obtains this thread's live rt_sigframe from SP.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_frame: u64) -> ! {
    naked_asm!(
        "move $sp, $a0",
        // Linux UAPI asm-generic/unistd.h: __NR_rt_sigreturn.
        "li.w $a7, 139",
        "syscall 0",
        "break 0",
    )
}
