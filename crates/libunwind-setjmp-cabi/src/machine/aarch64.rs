// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The local unwinder and the entry of the jump functions on FreeBSD arm64.

use core::ffi::{c_int, c_void};

/// `UNW_TDEP_CURSOR_LEN` in `<libunwind-aarch64.h>`.
pub const CURSOR_WORDS: usize = 250;
/// `UNW_AARCH64_SP` in `<libunwind-aarch64.h>`.
pub const STACK_POINTER: c_int = 31;

unsafe extern "C" {
    #[link_name = "_ULaarch64_init_local"]
    pub fn init_local(cursor: *mut c_void, context: *mut c_void) -> c_int;
    #[link_name = "_ULaarch64_step"]
    pub fn step(cursor: *mut c_void) -> c_int;
    #[link_name = "_ULaarch64_get_reg"]
    pub fn get_reg(cursor: *mut c_void, reg: c_int, value: *mut usize) -> c_int;
}

/// Capture the caller's registers. libunwind has only a C macro for this on AArch64.
///
/// # Safety
/// `context` must be a writable, zeroed `ucontext_t`.
#[unsafe(naked)]
pub unsafe extern "C" fn getcontext(context: *mut c_void) -> c_int {
    // `struct gpregs` in `<machine/ucontext.h>` follows the 16-byte `uc_sigmask`: x0-x29, the
    // link register, the stack pointer and the PC. A call preserves only x19-x29 and the stack
    // pointer (AAPCS64 §6.1.1).
    core::arch::naked_asm!(
        "stp x19, x20, [x0, #16 + 19 * 8]",
        "stp x21, x22, [x0, #16 + 21 * 8]",
        "stp x23, x24, [x0, #16 + 23 * 8]",
        "stp x25, x26, [x0, #16 + 25 * 8]",
        "stp x27, x28, [x0, #16 + 27 * 8]",
        "stp x29, x30, [x0, #16 + 29 * 8]",
        "mov x9, sp",
        "stp x9, x30, [x0, #16 + 31 * 8]",
        "mov w0, #0",
        "ret",
    )
}

/// Define a function that adds its caller's stack pointer (x2) and the function after `=>`
/// (x3) as arguments and continues in [`jump`](crate::jump::jump). The tail jump leaves no
/// frame, so it needs no unwind information.
macro_rules! jump_function {
    ($(#[$doc:meta])* $name:ident => $finish:ident) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *const JumpBuffer, value: c_int) -> ! {
            core::arch::naked_asm!(
                "mov x2, sp",
                "adrp x3, {finish}",
                "add x3, x3, :lo12:{finish}",
                "b {jump}",
                finish = sym $finish,
                jump = sym crate::jump::jump,
            )
        }
    };
}
pub(crate) use jump_function;
