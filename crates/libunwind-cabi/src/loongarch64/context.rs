// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_loongarch64::local::MCONTEXT;

/// Capture the LP64D caller's PC, stack and preserved integer registers.
///
/// # Safety
/// SAFETY: The argument must point to a writable, aligned Linux ucontext_t.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uloongarch64_getcontext(_context: *mut c_void) -> c_int {
    // LoongArch PCS, "General-purpose registers": r1 contains the return
    // PC, r3 is the SP, r22-r31 are callee-saved. The pinned capture also
    // writes the architecturally zero and reserved GPR slots.
    // Intended: r2 and r4-r20 stay unwritten. The PCS does not preserve
    // r4-r20 across this call and r2 (tp) is non-allocatable. The
    // unw_getcontext(3) man page promises the preserved and frame-related
    // registers, and libunwind captures the same set. FP registers are not
    // captured either (see loongarch64-resume-fp).
    // See docs/intended-behaviour.md.
    naked_asm!(
        "beqz $a0, 2f",
        "st.d $ra, $a0, {base}",
        ".irp reg,0,1,3,21,22,23,24,25,26,27,28,29,30,31",
        r"st.d $r\reg, $a0, {base} + 8 * (1 + \reg)",
        ".endr",
        "move $a0, $zero",
        "ret",
        "2: li.w $a0, -1",
        "ret",
        base = const MCONTEXT,
    )
}
