// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::c_int;

fn slot() -> *mut c_int {
    // SAFETY: Both functions return the calling thread's valid `errno` slot
    // (FreeBSD `<errno.h>`, LSB Core 5.0 `__errno_location`).
    unsafe {
        #[cfg(target_os = "freebsd")]
        return libc::__error();
        #[cfg(target_os = "linux")]
        return libc::__errno_location();
    }
}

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

#[cfg(test)]
pub(crate) fn set_errno(value: c_int) {
    // SAFETY: `slot` is valid for the calling thread.
    unsafe { *slot() = value };
}
