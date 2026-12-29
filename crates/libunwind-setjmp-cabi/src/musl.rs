// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The jump buffer of x86-64 musl and the jump back into its `setjmp`.

use core::ffi::c_int;

use crate::machine::jump_function;

/// The part of musl's `jmp_buf` that `setjmp` writes: `__jmp_buf` in `<bits/setjmp.h>`.
///
/// musl stores RBX, RBP, R12 to R15, the caller's RSP after the return, and the return
/// address. These are the registers that a call preserves (x86-64 psABI §3.2.1).
#[repr(C)]
pub struct JumpBuffer {
    preserved: [u64; 6],
    sp: usize,
    pc: usize,
}

impl JumpBuffer {
    /// The stack pointer of the function that called `setjmp`.
    ///
    /// # Safety
    /// `env` must point to a buffer filled in by musl's `setjmp`/`sigsetjmp`.
    pub unsafe fn caller_sp(env: *const Self) -> usize {
        // SAFETY: Caller provides a valid readable buffer.
        unsafe { (&raw const (*env).sp).read() }
    }

    /// The return IP in the caller of `setjmp`/`_setjmp`.
    ///
    /// `sigsetjmp(env, 1)` on musl leaves `env.pc` inside `sigsetjmp`, so `siglongjmp`
    /// passes `restore_signal` and omits the procedure-bounds check.
    ///
    /// # Safety
    /// `env` must point to a buffer filled in by musl's `setjmp`/`sigsetjmp`.
    pub unsafe fn return_ip(
        env: *const Self,
        finish: unsafe extern "C" fn(*const Self, c_int) -> !,
    ) -> Option<usize> {
        if core::ptr::fn_addr_eq(
            finish,
            restore_signal as unsafe extern "C" fn(*const Self, c_int) -> !,
        ) {
            return None;
        }
        // SAFETY: Caller provides a valid readable buffer.
        Some(unsafe { (&raw const (*env).pc).read() })
    }
}

/// Stop the program because the frame of the `setjmp` call has returned.
pub fn stale_frame() -> ! {
    crate::jump::abort()
}

/// Load the registers saved by `setjmp` and return `value` from it, or 1 instead of 0
/// (longjmp(3)).
///
/// # Safety
/// `env` must be a buffer that musl's `setjmp` filled in, and its frame must be active.
#[unsafe(naked)]
unsafe extern "C" fn restore(env: *const JumpBuffer, value: c_int) -> ! {
    // The arguments are in RDI and ESI, and EAX holds the result (x86-64 psABI §3.2.3).
    core::arch::naked_asm!(
        "cmp esi, 1",
        "adc esi, 0",
        "mov eax, esi",
        "mov rbx, [rdi]",
        "mov rbp, [rdi + 8]",
        "mov r12, [rdi + 16]",
        "mov r13, [rdi + 24]",
        "mov r14, [rdi + 32]",
        "mov r15, [rdi + 40]",
        "mov rsp, [rdi + {sp}]",
        "jmp [rdi + {pc}]",
        sp = const core::mem::offset_of!(JumpBuffer, sp),
        pc = const core::mem::offset_of!(JumpBuffer, pc),
    )
}

jump_function! {
    /// Return `value`, or 1 instead of 0, from the `setjmp` call that filled in `env`.
    ///
    /// The signal mask stays as it is. Abort if unwinding does not find the frame of that call.
    ///
    /// # Safety
    /// `env` must be a buffer that musl's `setjmp` filled in on this thread.
    longjmp => restore
}

jump_function! {
    /// The same as [`longjmp`], which does not change the signal mask on musl either.
    ///
    /// # Safety
    /// As for [`longjmp`].
    _longjmp => restore
}

/// Separate entry for `siglongjmp` so `JumpBuffer::return_ip` knows `env.pc` may point
/// inside musl's `sigsetjmp` trampoline rather than its caller.
///
/// # Safety
/// Same as [`restore`].
#[unsafe(naked)]
unsafe extern "C" fn restore_signal(env: *const JumpBuffer, value: c_int) -> ! {
    core::arch::naked_asm!("jmp {restore}", restore = sym restore)
}

jump_function! {
    /// The same as [`longjmp`].
    ///
    /// musl's `sigsetjmp` saves the mask in the buffer and calls `setjmp` itself. The jump
    /// returns into `sigsetjmp`, which restores the mask if it saved one.
    ///
    /// # Safety
    /// `env` must be a buffer that musl's `sigsetjmp` filled in on this thread.
    siglongjmp => restore_signal
}
