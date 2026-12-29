// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The local unwinder and the entry of the jump functions on FreeBSD armv7.

use core::ffi::{c_char, c_int, c_void};

/// `UNW_TDEP_CURSOR_LEN` in `<libunwind-arm.h>`.
pub const CURSOR_WORDS: usize = 4096;
/// `UNW_ARM_R13` in `<libunwind-arm.h>`.
pub const STACK_POINTER: c_int = 13;

unsafe extern "C" {
    #[link_name = "_ULarm_init_local"]
    pub fn init_local(cursor: *mut c_void, context: *mut c_void) -> c_int;
    #[link_name = "_ULarm_step"]
    pub fn step(cursor: *mut c_void) -> c_int;
    #[link_name = "_ULarm_get_reg"]
    pub fn get_reg(cursor: *mut c_void, reg: c_int, value: *mut usize) -> c_int;
    #[link_name = "_ULarm_is_signal_frame"]
    pub fn is_signal_frame(cursor: *mut c_void) -> c_int;
    #[link_name = "_ULarm_get_proc_info"]
    pub fn get_proc_info(cursor: *mut c_void, pi: *mut c_void) -> c_int;
    #[link_name = "_ULarm_local_addr_space"]
    pub static LOCAL_ADDR_SPACE: *mut c_void;
    #[link_name = "_ULarm_get_proc_info_by_ip"]
    pub fn get_proc_info_by_ip(
        space: *mut c_void,
        ip: usize,
        pi: *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    #[link_name = "_ULarm_get_proc_name_by_ip"]
    pub fn get_proc_name_by_ip(
        space: *mut c_void,
        ip: usize,
        name: *mut c_char,
        len: usize,
        offset: *mut usize,
        arg: *mut c_void,
    ) -> c_int;
}

/// Capture the caller's registers. libunwind has only a C macro for this on Arm.
///
/// # Safety
/// `context` must be a writable `unw_context_t`.
#[unsafe(naked)]
pub unsafe extern "C" fn getcontext(context: *mut c_void) -> c_int {
    // `unw_tdep_context_t` in `<libunwind-arm.h>` is not a `ucontext_t`. It starts with r0-r15.
    // A call preserves only r4-r11 and the stack pointer (AAPCS32 §6.1.1).
    core::arch::naked_asm!(
        "add r1, r0, #4 * 4",
        "stm r1, {{r4-r11}}",
        "str sp, [r0, #13 * 4]",
        "str lr, [r0, #14 * 4]",
        "str lr, [r0, #15 * 4]",
        "mov r0, #0",
        "bx lr",
    )
}

/// Define a function that adds its caller's stack pointer (r2) and the function after `=>`
/// (r3) as arguments and continues in [`jump`](crate::jump::jump). The tail jump leaves no
/// frame, so it needs no unwind information.
///
/// `pc + 8` (Armv7-A/R §A2.3) needs A32 code, the default of `armv7-unknown-freebsd`. rustc
/// rejects `#[instruction_set(arm::a32)]` for this target.
macro_rules! jump_function {
    ($(#[$doc:meta])* $name:ident => $finish:ident) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *const JumpBuffer, value: c_int) -> ! {
            core::arch::naked_asm!(
                "mov r2, sp",
                "movw r3, #:lower16:({finish} - (0f + 8))",
                "movt r3, #:upper16:({finish} - (0f + 8))",
                "0:",
                "add r3, pc, r3",
                "b {jump}",
                finish = sym $finish,
                jump = sym crate::jump::jump,
            )
        }
    };
}
pub(crate) use jump_function;
