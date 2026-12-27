// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD Arm signal trampoline and `struct sigframe` (`<machine/frame.h>`): a `siginfo_t`, a
//! `ucontext_t`, and the VFP registers that `mc_vfp_ptr` points to.

use reunwind_core::MemoryAccess;

use super::SignalContext;
use crate::Cursor;

/// The trampoline that the handler returns to (`sys/arm/arm/locore.S`):
/// `mov r0, sp; add r0, r0, #SIGF_UC; ldr r7, [pc, #12]; swi #SYS_sigreturn`. The stack pointer
/// is the same at all four instructions.
const TRAMPOLINE: [u32; 4] = [0xe1a0_000d, 0xe280_0040, 0xe59f_700c, 0xef00_01a1];

/// Offset of `sf_uc`, after the `siginfo_t`.
const SIGINFO_SIZE: u64 = 64;
/// Offset of `uc_mcontext`, after `uc_sigmask` (`<sys/_ucontext.h>`). It starts with r0-r15 and
/// the CPSR (`<machine/ucontext.h>`).
pub(super) const CORE_REGISTERS: u64 = 16;
/// Offset of `mc_vfp_size`. `mc_vfp_ptr` follows it.
const VFP_SIZE: u64 = CORE_REGISTERS + 17 * 4;
/// Size of `mcontext_vfp_t`: d0-d31 and the FPSCR.
const VFP_CONTEXT_SIZE: u32 = 264;

#[cfg(target_arch = "arm")]
const _: () = {
    use core::mem::offset_of;
    use libc::{mcontext_t, siginfo_t, ucontext_t};
    assert!(size_of::<siginfo_t>() as u64 == SIGINFO_SIZE);
    assert!(offset_of!(ucontext_t, uc_mcontext) as u64 == CORE_REGISTERS);
    assert!(offset_of!(mcontext_t, mc_vfp_size) as u64 == VFP_SIZE - CORE_REGISTERS);
    assert!(offset_of!(mcontext_t, mc_vfp_ptr) as u64 == VFP_SIZE + 4 - CORE_REGISTERS);
};

/// `mcontext_vfp_t` starts with d0-d31.
pub(super) fn vfp_registers(ucontext: u64, memory: &dyn MemoryAccess) -> Option<u64> {
    let size = memory.read_u32(ucontext.checked_add(VFP_SIZE)?).ok()?;
    let context = memory.read_u32(ucontext.checked_add(VFP_SIZE + 4)?).ok()?;
    // The kernel ignores any other size too.
    (size == VFP_CONTEXT_SIZE && context != 0).then_some(context.into())
}

/// The context that the trampoline at the PC passes to the kernel.
pub(super) fn find_context(cursor: &Cursor, memory: &dyn MemoryAccess) -> Option<SignalContext> {
    // Arm instructions are word aligned (Arm ARM A1), and a Thumb PC has bit 0 set.
    if cursor.pc == 0 || !cursor.pc.is_multiple_of(4) {
        return None;
    }
    let current = memory.read_u32(cursor.pc).ok()?;
    let index = TRAMPOLINE.iter().position(|insn| *insn == current)?;
    let start = cursor.pc.checked_sub(index as u64 * 4)?;
    for (insn, address) in TRAMPOLINE.iter().zip((start..).step_by(4)) {
        if memory.read_u32(address).ok()? != *insn {
            return None;
        }
    }
    Some(SignalContext {
        ucontext: cursor.sp.checked_add(SIGINFO_SIZE)?,
        realtime: true,
    })
}
