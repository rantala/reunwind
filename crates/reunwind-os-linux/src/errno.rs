// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::c_int;

#[inline]
pub(crate) fn errno() -> c_int {
    // SAFETY: `__errno_location` returns the calling thread's valid `errno` slot.
    unsafe { *libc::__errno_location() }
}

/// Restores `errno` on drop so a failed probe never leaks into interrupted code.
pub(crate) struct ErrnoGuard(c_int);

impl ErrnoGuard {
    pub(crate) fn save() -> Self {
        Self(errno())
    }
}

impl Drop for ErrnoGuard {
    fn drop(&mut self) {
        // SAFETY: `__errno_location` returns the calling thread's valid `errno` slot.
        unsafe { *libc::__errno_location() = self.0 };
    }
}
