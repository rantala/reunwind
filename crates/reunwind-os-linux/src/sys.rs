// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! File system calls that are not cancellation points.
//!
//! POSIX.1-2017 §2.9.5.2 lists `open`, `read`, `write` and `close` as cancellation points. A
//! `pthread_cancel` that lands in one unwinds or abandons the Rust frames above it, without
//! running their destructors, so the descriptors and mappings they own would leak. `syscall(2)`
//! is not a cancellation point in glibc or musl. Like the wrappers, it sets `errno`.

use core::ffi::{CStr, c_int, c_void};

pub(crate) fn open(path: &CStr, flags: c_int) -> c_int {
    // open(2): 32-bit musl sets O_LARGEFILE in its wrapper. 64-bit kernels imply it.
    let flags = flags | libc::O_LARGEFILE;
    // SAFETY: The pathname is terminated. No caller creates a file, so the mode is unused.
    let fd = unsafe { libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path.as_ptr(), flags, 0) };
    fd as c_int
}

/// # Safety
/// SAFETY: The caller permits writes to any prefix of the `len` bytes at `buf`. The kernel
/// checks that they are mapped.
pub(crate) unsafe fn read(fd: c_int, buf: *mut c_void, len: usize) -> isize {
    // SAFETY: Forwards the caller's contract (read(2)).
    unsafe { libc::syscall(libc::SYS_read, fd, buf, len) as isize }
}

/// The kernel checks that the `len` bytes at `buf` are readable.
pub(crate) fn write(fd: c_int, buf: *const c_void, len: usize) -> isize {
    // SAFETY: write(2) only reads the buffer, and fails with EFAULT when it cannot.
    unsafe { libc::syscall(libc::SYS_write, fd, buf, len) as isize }
}

/// # Safety
/// SAFETY: The caller owns `fd` and does not use it again.
pub(crate) unsafe fn close(fd: c_int) {
    // SAFETY: Forwards the caller's ownership (close(2)).
    unsafe { libc::syscall(libc::SYS_close, fd) };
}
