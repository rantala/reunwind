// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native accessors for the public Arm context and control transfer to a recovered frame.

use crate::{D0, UnwAddrSpacePtr, UnwCursor};
use core::ffi::{c_int, c_void};
use reunwind_arch_arm::{LR, PC, SP, linux::SignalContext};
use reunwind_core::UnwindError;
use reunwind_dwarf::RegisterLocation;
use reunwind_os_linux::mem_validate;

use super::RemoteCursor;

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
    // Why: The pin (commit 9bec6eea) reports slots S0..S15 for D0..D15.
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
    if regs.core[PC as usize] == 0 {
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
    // Why: The Arm expectation in Ltest-sig-first-insn (commit 9bec6eea)
    // bypasses sigreturn above the interrupted frame, which can leave the
    // handler's temporary signal mask in effect in the resumed caller.
    if let Some(signal) = local.signal {
        return resume_signal(&state, signal, &regs);
    }
    // SAFETY: All registers have been collected before abandoning the current stack.
    unsafe { restore(&regs) }
}

// SAFETY: The caller supplies sixteen GPRs and sixteen D registers with a live continuation.
#[unsafe(naked)]
unsafe extern "C" fn restore(_: *const Registers) -> ! {
    // AAPCS32 §6.3 and Arm ARM, LDM (A1): loading PC interworks using address bit 0.
    core::arch::naked_asm!(
        ".arm",
        "add r1, r0, #{doubles}",
        "vldmia r1, {{d0-d15}}",
        "ldmia r0, {{r0-r15}}",
        doubles = const core::mem::offset_of!(Registers, doubles),
    );
}

// Linux arch/arm/include/asm/ucontext.h, kernel/signal.h: rt_sigframe starts with
// a 128-byte siginfo followed by the ucontext and a four-word return-code area.
const SIGINFO_SIZE: usize = 128;
const UCONTEXT_SIZE: usize = 232 + 512;

#[repr(align(8))]
struct ReturnFrame([u8; SIGINFO_SIZE + UCONTEXT_SIZE + 4 * size_of::<u32>()]);

fn resume_signal(state: &RemoteCursor, signal: SignalContext, regs: &Registers) -> c_int {
    let mut frame = ReturnFrame([0; size_of::<ReturnFrame>()]);
    let uc = &mut frame.0[SIGINFO_SIZE..SIGINFO_SIZE + UCONTEXT_SIZE];
    if !mem_validate::read(signal.ucontext, uc) {
        return UnwindError::BadFrame.to_c_return();
    }
    let Ok(core) = signal.core_registers() else {
        return UnwindError::BadFrame.to_c_return();
    };
    let Some(r0) = core
        .checked_sub(signal.ucontext)
        .and_then(|off| usize::try_from(off).ok())
        .filter(|off| off + (PC as usize + 2) * 4 <= uc.len())
    else {
        return UnwindError::BadFrame.to_c_return();
    };
    for (i, &word) in regs.core.iter().enumerate() {
        let start = r0 + i * 4;
        let word = if i == PC as usize { word & !1 } else { word };
        uc[start..start + 4].copy_from_slice(&word.to_ne_bytes());
    }
    // Linux sigcontext stores the code address without the Thumb bit and retains
    // the instruction set in CPSR.T (Arm ARM §A2.5).
    let cpsr = r0 + (PC as usize + 1) * 4;
    let thumb = regs.core[PC as usize] & 1;
    uc[cpsr] = (uc[cpsr] & !(1 << 5)) | (thumb as u8) << 5;
    if !state.frame.is_activation() {
        // Linux arch/arm/include/uapi/asm/ptrace.h, PSR_IT_MASK. A
        // caller must not continue an interrupted Thumb IT block.
        const IT_MASK: u32 = 0x0600_fc00;
        let mut flags = [0; 4];
        flags.copy_from_slice(&uc[cpsr..cpsr + 4]);
        uc[cpsr..cpsr + 4].copy_from_slice(&(u32::from_ne_bytes(flags) & !IT_MASK).to_ne_bytes());
    }
    if let Ok(memory) = state.target.memory()
        && let Some(base) = signal.vfp_registers(&memory)
    {
        let start = (base - signal.ucontext) as usize;
        for i in 0..32 {
            if let Some(bits) = state.saved_double(D0 + i as i32) {
                let slot = start + i * 8;
                uc[slot..slot + 8].copy_from_slice(&bits.to_ne_bytes());
            }
        }
    }
    let (ptr, syscall) = if signal.realtime {
        (frame.0.as_ptr(), 173)
    } else {
        (frame.0[SIGINFO_SIZE..].as_ptr(), 119)
    };
    // SAFETY: The aligned kernel frame lives until control is transferred by sigreturn(2).
    unsafe { sigreturn(ptr, syscall) }
}

// SAFETY: ptr identifies an aligned kernel return frame for the supplied ARM EABI syscall.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_: *const u8, _: u32) -> ! {
    // Linux arch/arm/tools/syscall.tbl: sigreturn 119, rt_sigreturn 173.
    core::arch::naked_asm!("mov sp, r0", "mov r7, r1", "svc #0", "udf #0");
}
