// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! File descriptors for ELF images and core backing files.

use core::ffi::{CStr, c_int};

use crate::errno::{ErrnoGuard, errno};
use crate::sys;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(super) use linux::TaskFiles;

// open(2), fifo(7): on older kernels do not block waiting for a writer
// or acquire a controlling terminal before fstat(2) checks the file type.
const FLAGS: c_int = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;

pub(super) struct Fd(c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: Each successful open transfers one descriptor to this owner.
        unsafe { sys::close(self.0) };
    }
}

impl Fd {
    pub(super) fn raw(&self) -> c_int {
        self.0
    }

    fn from_result(fd: c_int) -> Result<Self, c_int> {
        if fd < 0 { Err(errno()) } else { Ok(Self(fd)) }
    }

    pub(super) fn open(path: &CStr) -> Option<Self> {
        let _errno = ErrnoGuard::save();
        #[cfg(target_os = "linux")]
        return Self::regular(libc::AT_FDCWD, path, 0, path);
        #[cfg(target_os = "freebsd")]
        return Self::from_result(sys::open(path, FLAGS)).ok();
    }
}
