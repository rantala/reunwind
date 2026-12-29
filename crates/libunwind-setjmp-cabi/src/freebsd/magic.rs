// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Jumps on the architectures whose buffer starts with a number that names the function that
//! filled it in: `setjmp`, which saves the signal mask, or `_setjmp`, which does not.
//!
//! On these architectures, one object file of libc.a defines both `setjmp` and `longjmp`, and
//! `longjmp` is not a weak symbol everywhere. A static program that takes `setjmp` from there
//! and `longjmp` from this library would not link, so this library defines both. The buffers
//! are the same as those of libc.

use core::ffi::c_int;
use core::ptr;

use super::{SIG_SETMASK, sigprocmask, stale_frame};
use crate::machine::jump_function;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "arm")]
mod arm;
#[cfg(target_arch = "riscv64")]
mod riscv64;

#[cfg(target_arch = "aarch64")]
use aarch64::{MAGIC, MAGIC_UNDERSCORE, restore};
#[cfg(target_arch = "arm")]
use arm::{MAGIC, MAGIC_UNDERSCORE, restore};
#[cfg(target_arch = "riscv64")]
use riscv64::{MAGIC, MAGIC_UNDERSCORE, restore};

#[cfg(target_arch = "aarch64")]
pub use aarch64::JumpBuffer;
#[cfg(target_arch = "arm")]
pub use arm::JumpBuffer;
#[cfg(target_arch = "riscv64")]
pub use riscv64::JumpBuffer;

/// `SIG_BLOCK` in `<sys/signal.h>`.
const SIG_BLOCK: c_int = 1;

impl JumpBuffer {
    /// The stack pointer of the function that called `setjmp`.
    ///
    /// # Safety
    /// `env` must point to a filled jump buffer.
    pub unsafe fn caller_sp(env: *const Self) -> usize {
        // SAFETY: Caller provides a valid readable buffer.
        unsafe { (&raw const (*env).sp).read() }
    }

    /// The return IP in the caller of `setjmp`/`_setjmp`/`sigsetjmp`.
    ///
    /// # Safety
    /// `env` must point to a filled jump buffer.
    pub unsafe fn return_ip(
        env: *const Self,
        _finish: unsafe extern "C" fn(*const Self, c_int) -> !,
    ) -> Option<usize> {
        // SAFETY: Caller provides a valid readable buffer.
        Some(unsafe { Self::saved_return_ip(env) })
    }
}

fn matches_magic(magic: usize, expected: usize) -> bool {
    #[cfg(target_arch = "arm")]
    {
        // FreeBSD `<machine/setjmp.h>` bit 1 distinguishes `_JB_MAGIC_*_VFP` from non-VFP.
        (magic & !2) == (expected & !2)
    }
    #[cfg(not(target_arch = "arm"))]
    {
        magic == expected
    }
}

/// The end of `setjmp`: store the signal mask and return 0.
///
/// # Safety
/// `env` must be a writable jump buffer.
unsafe extern "C" fn save_mask(env: *mut JumpBuffer) -> c_int {
    // SAFETY: `mask` is a writable `sigset_t`.
    unsafe {
        sigprocmask(SIG_BLOCK, ptr::null(), (&raw mut (*env).mask).cast());
    }
    0
}

/// Jump back to `_setjmp`.
///
/// # Safety
/// `env` must be a readable jump buffer, whose frame must be active if `_setjmp` filled it in.
unsafe extern "C" fn finish_underscore(env: *const JumpBuffer, value: c_int) -> ! {
    // SAFETY: The magic number shows that `_setjmp` filled in the buffer.
    unsafe {
        if !matches_magic((&raw const (*env).magic).read(), MAGIC_UNDERSCORE) {
            stale_frame();
        }
        restore(env, value)
    }
}

/// Jump back to `setjmp`.
///
/// # Safety
/// `env` must be a readable jump buffer, whose frame must be active if `setjmp` filled it in.
unsafe extern "C" fn finish_plain(env: *const JumpBuffer, value: c_int) -> ! {
    // SAFETY: The magic number shows that `setjmp` filled in the buffer, including the mask.
    unsafe {
        if !matches_magic((&raw const (*env).magic).read(), MAGIC) {
            stale_frame();
        }
        sigprocmask(
            SIG_SETMASK,
            (&raw const (*env).mask).cast(),
            ptr::null_mut(),
        );
        restore(env, value)
    }
}

/// Jump back to `sigsetjmp`, which is one of the other two functions.
///
/// # Safety
/// `env` must be a readable jump buffer, whose frame must be active if it is filled in.
unsafe extern "C" fn finish_signal(env: *const JumpBuffer, value: c_int) -> ! {
    // SAFETY: As for the caller.
    unsafe {
        if matches_magic((&raw const (*env).magic).read(), MAGIC_UNDERSCORE) {
            finish_underscore(env, value)
        } else {
            finish_plain(env, value)
        }
    }
}

jump_function! {
    /// Return `value`, or 1 instead of 0, from the `setjmp` call that filled in `env`, and
    /// restore its signal mask.
    ///
    /// Call `longjmperror` and abort if unwinding does not find the frame of that call, or if
    /// another function filled in the buffer.
    ///
    /// # Safety
    /// `env` must be a buffer that `setjmp` filled in on this thread.
    longjmp => finish_plain
}

jump_function! {
    /// The same as [`longjmp`], but for `_setjmp`, and the signal mask stays as it is.
    ///
    /// # Safety
    /// `env` must be a buffer that `_setjmp` filled in on this thread.
    _longjmp => finish_underscore
}

jump_function! {
    /// The same as [`longjmp`], but restore the signal mask only if `sigsetjmp` saved it.
    ///
    /// # Safety
    /// `env` must be a buffer that `sigsetjmp` filled in on this thread.
    siglongjmp => finish_signal
}
