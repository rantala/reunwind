// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The jump buffer of FreeBSD amd64 and the jump back into libc's `setjmp`.

use core::arch::asm;
use core::ffi::c_int;
use core::ptr;

use super::{SIG_SETMASK, sigprocmask};
use crate::machine::jump_function;

/// `struct _jmp_buf` in `<machine/setjmp.h>`, as `setjmp` in FreeBSD's
/// `lib/libc/amd64/gen` fills it in.
#[repr(C)]
pub struct JumpBuffer {
    pc: u64,
    rbx: u64,
    /// The stack pointer inside `setjmp`, where the return address is.
    sp: usize,
    rbp: u64,
    /// R12 to R15.
    preserved: [u64; 4],
    x87_control: u16,
    /// Not written by `sigsetjmp`.
    mxcsr: u32,
    /// `sigset_t`. Not written by `_setjmp`, nor by `sigsetjmp` without `has_mask`.
    mask: [u32; 4],
    /// The second argument of `sigsetjmp`. Not written by the other functions.
    has_mask: c_int,
}

// `_JBLEN` is 12.
const _: () = assert!(size_of::<JumpBuffer>() == 12 * 8);

impl JumpBuffer {
    /// The stack pointer of the function that called `setjmp`.
    ///
    /// # Safety
    /// `env` must point to a buffer filled in by FreeBSD libc's `setjmp`/`sigsetjmp`.
    pub unsafe fn caller_sp(env: *const Self) -> usize {
        // SAFETY: Caller provides a valid readable buffer.
        unsafe { (&raw const (*env).sp).read() }.wrapping_add(8)
    }

    /// The return IP in the caller of `setjmp`/`_setjmp`/`sigsetjmp`.
    ///
    /// # Safety
    /// `env` must point to a buffer filled in by FreeBSD libc's `setjmp`/`sigsetjmp`.
    pub unsafe fn return_ip(
        env: *const Self,
        _finish: unsafe extern "C" fn(*const Self, c_int) -> !,
    ) -> Option<usize> {
        // SAFETY: Caller provides a valid readable buffer.
        Some(unsafe { (&raw const (*env).pc).read() } as usize)
    }
}

/// The exception flags in MXCSR (Intel SDM Vol. 1 §10.2.3), which are not part of the saved
/// environment.
const MXCSR_FLAGS: u32 = 0x3f;

/// The SSE control and status register.
fn mxcsr() -> u32 {
    let mut value = 0_u32;
    // SAFETY: `value` is a writable 32-bit word.
    unsafe { asm!("stmxcsr [{}]", in(reg) &raw mut value, options(nostack, preserves_flags)) };
    value
}

/// Load the registers saved by `setjmp` and return `value` from it, or 1 instead of 0
/// (longjmp(3)).
///
/// # Safety
/// `env` must be a buffer that libc's `setjmp` filled in, and its frame must be active.
/// `mxcsr` must not have reserved bits set.
#[unsafe(naked)]
unsafe extern "C" fn restore(env: *const JumpBuffer, value: c_int, mxcsr: u32) -> ! {
    // The arguments are in RDI, ESI and EDX, and EAX holds the result. The word below the stack
    // pointer is in the red zone (x86-64 psABI §3.2.2 and §3.2.3).
    core::arch::naked_asm!(
        "mov [rsp - 4], edx",
        "ldmxcsr [rsp - 4]",
        "fldcw [rdi + {x87_control}]",
        "cmp esi, 1",
        "adc esi, 0",
        "mov eax, esi",
        "mov rcx, [rdi + {pc}]",
        "mov rbx, [rdi + {rbx}]",
        "mov rbp, [rdi + {rbp}]",
        "mov r12, [rdi + {preserved}]",
        "mov r13, [rdi + {preserved} + 8]",
        "mov r14, [rdi + {preserved} + 16]",
        "mov r15, [rdi + {preserved} + 24]",
        "mov rsp, [rdi + {sp}]",
        "add rsp, 8",
        "jmp rcx",
        pc = const core::mem::offset_of!(JumpBuffer, pc),
        rbx = const core::mem::offset_of!(JumpBuffer, rbx),
        sp = const core::mem::offset_of!(JumpBuffer, sp),
        rbp = const core::mem::offset_of!(JumpBuffer, rbp),
        preserved = const core::mem::offset_of!(JumpBuffer, preserved),
        x87_control = const core::mem::offset_of!(JumpBuffer, x87_control),
    )
}

/// Jump back to `_setjmp`.
///
/// # Safety
/// `env` must be a buffer that `setjmp` or `_setjmp` filled in, and its frame must be active.
unsafe extern "C" fn finish_underscore(env: *const JumpBuffer, value: c_int) -> ! {
    // SAFETY: Both functions store MXCSR, so its reserved bits are clear.
    unsafe {
        let control = (*env).mxcsr & !MXCSR_FLAGS;
        restore(env, value, control | (mxcsr() & MXCSR_FLAGS))
    }
}

/// Jump back to `setjmp`.
///
/// # Safety
/// `env` must be a buffer that `setjmp` filled in, and its frame must be active.
unsafe extern "C" fn finish_plain(env: *const JumpBuffer, value: c_int) -> ! {
    // SAFETY: `setjmp` stored the mask.
    unsafe {
        sigprocmask(
            SIG_SETMASK,
            (&raw const (*env).mask).cast(),
            ptr::null_mut(),
        );
        finish_underscore(env, value)
    }
}

/// Jump back to `sigsetjmp`.
///
/// # Safety
/// `env` must be a buffer that `sigsetjmp` filled in, and its frame must be active.
unsafe extern "C" fn finish_signal(env: *const JumpBuffer, value: c_int) -> ! {
    // SAFETY: `sigsetjmp` stored the mask if `has_mask` is set. The current MXCSR is valid.
    unsafe {
        if (*env).has_mask != 0 {
            sigprocmask(
                SIG_SETMASK,
                (&raw const (*env).mask).cast(),
                ptr::null_mut(),
            );
        }
        restore(env, value, mxcsr())
    }
}

jump_function! {
    /// Return `value`, or 1 instead of 0, from the `setjmp` call that filled in `env`, and
    /// restore its signal mask.
    ///
    /// Call `longjmperror` and abort if unwinding does not find the frame of that call.
    ///
    /// # Safety
    /// `env` must be a buffer that libc's `setjmp` filled in on this thread.
    longjmp => finish_plain
}

jump_function! {
    /// The same as [`longjmp`], but the signal mask stays as it is.
    ///
    /// # Safety
    /// `env` must be a buffer that libc's `_setjmp` filled in on this thread.
    _longjmp => finish_underscore
}

jump_function! {
    /// The same as [`longjmp`], but restore the signal mask only if `sigsetjmp` saved it.
    ///
    /// # Safety
    /// `env` must be a buffer that libc's `sigsetjmp` filled in on this thread.
    siglongjmp => finish_signal
}
