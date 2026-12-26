// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! AArch64 native ABI extensions for binary128 registers and indexed debug-frame descriptors.

use core::ffi::{c_char, c_int};
use reunwind_common_aarch64::{UnwCursor, UnwDynInfo};

unsafe extern "C" {
    fn _ULaarch64_set_fpreg();
    fn _ULaarch64_dwarf_find_debug_frame(
        found: c_int,
        di: *mut UnwDynInfo,
        ip: u64,
        segbase: u64,
        name: *const c_char,
        start: u64,
        end: u64,
    ) -> c_int;
}

// SAFETY: An initialized local cursor and the two words of the caller's
// binary128 argument are supplied by the native set_fpreg trampoline.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn set_local_fpreg(
    _cursor: *mut UnwCursor,
    _reg: c_int,
    _low: u64,
    _high: u64,
) -> c_int {
    // SAFETY: Restore q0 per AAPCS64 §6.8.2 and preserve x0, w1 and LR for the tail call.
    core::arch::naked_asm!("mov v0.d[0], x2", "mov v0.d[1], x3", "b {set}", set = sym _ULaarch64_set_fpreg);
}

// SAFETY: The caller supplies the path and writable descriptor under the DWARF helper ABI.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_dwarf_find_debug_frame(
    found: c_int,
    di: *mut UnwDynInfo,
    ip: u64,
    segbase: u64,
    name: *const c_char,
    start: u64,
    end: u64,
) -> c_int {
    // SAFETY: The base library retains the descriptor for subsequent native table searches.
    unsafe { _ULaarch64_dwarf_find_debug_frame(found, di, ip, segbase, name, start, end) }
}
