// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::c_int;

pub(crate) fn slot() -> *mut c_int {
    // SAFETY: Both functions return the calling thread's valid `errno` slot
    // (LSB Core 5.0 `__errno_location`, FreeBSD `<errno.h>`).
    unsafe {
        #[cfg(target_os = "linux")]
        return libc::__errno_location();
        #[cfg(target_os = "freebsd")]
        return libc::__error();
    }
}

#[inline]
pub(crate) fn errno() -> c_int {
    // SAFETY: `slot` is valid for the calling thread.
    unsafe { *slot() }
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
        // SAFETY: `slot` is valid for the calling thread.
        unsafe { *slot() = self.0 };
    }
}
