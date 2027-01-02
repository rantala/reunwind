// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native accessors for the public Arm context and control transfer to a recovered frame.

use crate::{D0, UnwAddrSpacePtr, UnwCursor};
use core::ffi::{c_int, c_void};
use reunwind_arch_arm::{LR, PC, SP, signal::SignalContext};
use reunwind_core::UnwindError;
use reunwind_dwarf::RegisterLocation;
use reunwind_os::mem_validate;

use super::RemoteCursor;

#[cfg_attr(target_os = "freebsd", path = "context/freebsd.rs")]
#[cfg_attr(not(target_os = "freebsd"), path = "context/linux.rs")]
mod system;
use system::ReturnFrame;

/// Bytes of the saved r0-r15 and CPSR.
type CoreBytes = [[u8; 4]; PC as usize + 2];
/// Bytes of the saved d0-d31.
type DoubleBytes = [[u8; 8]; 32];

/// libunwind-arm.h unw_tdep_context_t: sixteen words followed by sixteen VFP doubles.
#[repr(C)]
#[derive(Debug, Default)]
pub struct Registers {
    core: [u32; 16],
    doubles: [u64; 16],
}

/// Read or write one integer register in a native captured context.
///
/// # Safety
/// The callback argument must identify a live native context. The value pointer must be
/// writable for a read and readable for a write. In write mode the caller must
/// also permit exclusive modification of the selected context slot.
pub unsafe extern "C" fn access_reg(
    _: UnwAddrSpacePtr,
    reg: c_int,
    value: *mut u32,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if !(0..=PC as c_int).contains(&reg) || arg.is_null() || value.is_null() {
        return UnwindError::BadReg.to_c_return();
    }
    let slot = arg as usize as u64 + reg as u64 * 4;
    if write == 0 {
        if let Some(word) = mem_validate::read_u32(slot) {
            // SAFETY: The caller provides one writable word.
            unsafe { value.write(word) };
            return 0;
        }
    // SAFETY: The caller supplies initialized input and exclusive access to the context slot.
    } else if unsafe { mem_validate::write(slot, &value.read().to_ne_bytes()) } {
        return 0;
    }
    UnwindError::BadReg.to_c_return()
}

/// Address of a D register in a captured [`Registers`].
pub(super) fn double_slot(context: u64, reg: c_int) -> Option<u64> {
    (D0..D0 + 16)
        .contains(&reg)
        .then(|| context + core::mem::offset_of!(Registers, doubles) as u64 + (reg - D0) as u64 * 8)
}

/// Access a floating-point register in the native context.
///
/// # Safety
/// The callback argument must identify a live native context. The value pointer must be
/// writable for a read and readable for a write. In write mode the caller must
/// also permit exclusive modification of the selected context slot.
pub unsafe extern "C" fn access_fpreg(
    _: UnwAddrSpacePtr,
    reg: c_int,
    value: *mut f64,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(arm-local-vfp-alias, unw_create_addr_space man page): Accept
    // the same D-register aliases that the generic cursor reports as saves.
    // Why: libunwind (commit 80cf9885) reports slots S0..S15 for D0..D15.
    // These are accessor numbers, not AADWARF32 single-precision columns.
    let reg = if (crate::S0..crate::S0 + 16).contains(&reg) {
        D0 + (reg - crate::S0)
    } else {
        reg
    };
    if arg.is_null() || value.is_null() {
        return UnwindError::BadReg.to_c_return();
    }
    let Some(slot) = double_slot(arg as usize as u64, reg) else {
        return UnwindError::BadReg.to_c_return();
    };
    if write == 0 {
        if let Some(bits) = mem_validate::read_u64(slot) {
            // SAFETY: The output holds a C long double (AAPCS32 §5.1).
            unsafe { value.write(f64::from_bits(bits)) };
            return 0;
        }
    // SAFETY: The caller supplies initialized input and exclusive access to the context slot.
    } else if unsafe { mem_validate::write(slot, &value.read().to_bits().to_ne_bytes()) } {
        return 0;
    }
    UnwindError::BadReg.to_c_return()
}

impl RemoteCursor {
    fn saved_double(&self, reg: c_int) -> Option<u64> {
        match self.fpreg_location(reg) {
            Some(RegisterLocation::Reg(r)) => {
                let mut value = 0.0;
                // SAFETY: An ordinary native capture in arg contains these FP slots.
                let rc =
                    unsafe { access_fpreg(self.target.as_ptr, r, &mut value, 0, self.target.arg) };
                (rc == 0).then(|| value.to_bits())
            }
            _ => self
                .frame
                .read_reg(reg as u64, &self.target.memory().ok()?, &self.target)
                .ok(),
        }
    }
}

/// Transfer control to the frame identified by the cursor.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The frame must be a live continuation for which the address space supports resumption.
pub unsafe extern "C" fn resume(
    _: UnwAddrSpacePtr,
    cursor: *mut UnwCursor,
    _: *mut c_void,
) -> c_int {
    // SAFETY: The C caller supplies a live cursor from this backend.
    let mut state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    let Some(local) = state.local else {
        return UnwindError::Invalid.to_c_return();
    };
    let mut regs = Registers::default();
    for (i, slot) in regs.core.iter_mut().enumerate() {
        match state.get_reg(i as i32) {
            Ok(word) => *slot = word,
            Err(UnwindError::BadReg) if i < SP as usize => {}
            // AAPCS32 §6.3: LR fallback has already moved the return
            // address to PC. A caller need not have another live LR.
            Err(UnwindError::BadReg)
                if i == LR as usize
                    && !state.frame.is_activation()
                    && state.frame.location(LR) == RegisterLocation::Null => {}
            Err(e) => return e.to_c_return(),
        }
    }
    if regs.core[PC as usize] & !1 == 0 || regs.core[PC as usize] & 3 == 2 {
        return UnwindError::InvalidIp.to_c_return();
    }
    if regs.core[SP as usize] == 0 {
        return UnwindError::BadFrame.to_c_return();
    }
    for (i, slot) in regs.doubles.iter_mut().enumerate() {
        if let Some(bits) = state.saved_double(D0 + i as i32) {
            *slot = bits;
        }
    }
    // Everything below works on the loaded copy. Release the debug claim
    // before the transfers, which do not return through this frame.
    state.release_claim();
    // DEVIATION(arm-resume-mask, unw_resume man page): Restore the saved
    // signal mask even when resuming an older caller.
    // Why: The Arm expectation in Ltest-sig-first-insn (commit 80cf9885)
    // bypasses sigreturn above the interrupted frame, which can leave the
    // handler's temporary signal mask in effect in the resumed caller.
    if let Some(signal) = local.signal {
        return resume_signal(&state, signal, &regs);
    }
    // Arm ARM, LDM (A1) deprecates loading LR and PC together. Pass LR
    // separately and pack PC immediately after SP in this private copy.
    let lr = regs.core[LR as usize];
    regs.core[LR as usize] = regs.core[PC as usize];
    // SAFETY: All registers have been collected and packed for the transfer.
    unsafe { restore(&regs, lr) }
}

// SAFETY: The caller supplies r0-r13 followed by the continuation PC in
// core, all sixteen D registers, and the saved LR as the second argument.
#[unsafe(naked)]
unsafe extern "C" fn restore(_: *const Registers, _: u32) -> ! {
    // AAPCS32 §§6.1, 6.3 and Arm ARM, LDM (A1): restore LR from r1
    // before changing SP. Loading PC interworks using address bit 0.
    core::arch::naked_asm!(
        ".arm",
        "mov lr, r1",
        "add r1, r0, #{doubles}",
        "vldmia r1, {{d0-d15}}",
        "ldmia r0, {{r0-r12, sp, pc}}",
        doubles = const core::mem::offset_of!(Registers, doubles),
    );
}

fn resume_signal(state: &RemoteCursor, signal: SignalContext, regs: &Registers) -> c_int {
    let mut frame = ReturnFrame::ZERO;
    let Ok(core) = state
        .target
        .memory()
        .and_then(|memory| frame.load(signal, &memory))
    else {
        return UnwindError::BadFrame.to_c_return();
    };
    let [words @ .., cpsr] = core;
    for (slot, word) in words.iter_mut().zip(regs.core) {
        *slot = word.to_ne_bytes();
    }
    // The context stores the code address without the Thumb bit and retains
    // the instruction set in CPSR.T (Arm ARM §A2.5).
    let pc = regs.core[PC as usize];
    words[PC as usize] = (pc & !1).to_ne_bytes();
    let mut flags = (u32::from_ne_bytes(*cpsr) & !(1 << 5)) | (pc & 1) << 5;
    if !state.frame.is_activation() {
        // Arm ARM §A2.5.2, ITSTATE. A caller must not continue an
        // interrupted Thumb IT block.
        const IT_MASK: u32 = 0x0600_fc00;
        flags &= !IT_MASK;
    }
    *cpsr = flags.to_ne_bytes();
    if let Some(doubles) = frame.doubles() {
        for (reg, slot) in (D0..).zip(doubles) {
            if let Some(bits) = state.saved_double(reg) {
                *slot = bits.to_ne_bytes();
            }
        }
    }
    // SAFETY: load read the frame from a kernel signal frame, and only registers changed.
    unsafe { frame.sigreturn() }
}
