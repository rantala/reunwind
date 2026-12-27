// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The jump buffers of FreeBSD and the jumps back into `setjmp`.

use core::ffi::{c_int, c_void};

#[cfg(not(target_arch = "x86_64"))]
mod magic;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(not(target_arch = "x86_64"))]
pub use magic::JumpBuffer;
#[cfg(target_arch = "x86_64")]
pub use x86_64::JumpBuffer;

/// `SIG_SETMASK` in `<sys/signal.h>`.
const SIG_SETMASK: c_int = 3;

#[link(name = "c")]
unsafe extern "C" {
    fn sigprocmask(how: c_int, set: *const c_void, old: *mut c_void) -> c_int;
    safe fn longjmperror();
}

/// Stop the program because the frame of the `setjmp` call has returned.
///
/// longjmp(3): programs can define `longjmperror`. If it returns, the program is aborted.
pub fn stale_frame() -> ! {
    longjmperror();
    crate::jump::abort()
}
