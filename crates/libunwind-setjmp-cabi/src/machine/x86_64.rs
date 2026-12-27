// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The local unwinder and the entry of the jump functions on x86-64.

use core::ffi::{c_int, c_void};

/// `UNW_TDEP_CURSOR_LEN` in `<libunwind-x86_64.h>`.
pub const CURSOR_WORDS: usize = 127;
/// `UNW_X86_64_RSP` in `<libunwind-x86_64.h>`.
pub const STACK_POINTER: c_int = 7;

unsafe extern "C" {
    #[link_name = "_Ux86_64_getcontext"]
    pub fn getcontext(context: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_init_local"]
    pub fn init_local(cursor: *mut c_void, context: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_step"]
    pub fn step(cursor: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_get_reg"]
    pub fn get_reg(cursor: *mut c_void, reg: c_int, value: *mut usize) -> c_int;
}

/// Define a function that adds its caller's stack pointer (RDX) and the function after `=>`
/// (RCX) as arguments and continues in [`jump`](crate::jump::jump). The tail jump leaves no
/// frame, so it needs no unwind information.
macro_rules! jump_function {
    ($(#[$doc:meta])* $name:ident => $finish:ident) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *const JumpBuffer, value: c_int) -> ! {
            core::arch::naked_asm!(
                "lea rdx, [rsp + 8]",
                "lea rcx, [rip + {finish}]",
                "jmp {jump}",
                finish = sym $finish,
                jump = sym crate::jump::jump,
            )
        }
    };
}
pub(crate) use jump_function;
