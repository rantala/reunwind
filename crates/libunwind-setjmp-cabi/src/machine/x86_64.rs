// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The local unwinder and the entry of the jump functions on x86-64.

use core::ffi::{c_char, c_int, c_void};

/// `UNW_TDEP_CURSOR_LEN` in `<libunwind-x86_64.h>`.
pub const CURSOR_WORDS: usize = 127;
/// `UNW_X86_64_RSP` in `<libunwind-x86_64.h>`.
pub const STACK_POINTER: c_int = 7;
/// `UNW_X86_64_RIP` in `<libunwind-x86_64.h>`.
pub const INSTRUCTION_POINTER: c_int = 16;

unsafe extern "C" {
    #[link_name = "_Ux86_64_getcontext"]
    pub fn getcontext(context: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_init_local"]
    pub fn init_local(cursor: *mut c_void, context: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_step"]
    pub fn step(cursor: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_get_reg"]
    pub fn get_reg(cursor: *mut c_void, reg: c_int, value: *mut usize) -> c_int;
    #[link_name = "_ULx86_64_set_reg"]
    pub fn set_reg(cursor: *mut c_void, reg: c_int, value: usize) -> c_int;
    #[link_name = "_ULx86_64_is_signal_frame"]
    pub fn is_signal_frame(cursor: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_get_proc_info"]
    pub fn get_proc_info(cursor: *mut c_void, pi: *mut c_void) -> c_int;
    #[link_name = "_ULx86_64_local_addr_space"]
    pub static LOCAL_ADDR_SPACE: *mut c_void;
    #[link_name = "_ULx86_64_get_proc_info_by_ip"]
    pub fn get_proc_info_by_ip(
        space: *mut c_void,
        ip: usize,
        pi: *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    #[link_name = "_ULx86_64_get_proc_name_by_ip"]
    pub fn get_proc_name_by_ip(
        space: *mut c_void,
        ip: usize,
        name: *mut c_char,
        len: usize,
        offset: *mut usize,
        arg: *mut c_void,
    ) -> c_int;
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
