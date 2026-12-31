// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! System calls that are not cancellation points.
//!
//! POSIX.1-2017 §2.9.5.2 lists `open`, `read`, `write` and `close` as cancellation points. A
//! `pthread_cancel` that lands in one unwinds or abandons the Rust frames above it, without
//! running their destructors, so the descriptors and mappings they own would leak. `syscall(2)`
//! is not a cancellation point in glibc, musl or FreeBSD's libc (pthread_testcancel(3)). Like
//! the wrappers, it sets `errno`.

use core::ffi::{CStr, c_int, c_void};

#[cfg(target_os = "linux")]
use libc::{SYS_close, SYS_munmap, SYS_openat, SYS_read, SYS_write};

#[cfg(target_os = "freebsd")]
use number::*;

/// FreeBSD `<sys/syscall.h>`. The numbers are the same on every architecture.
#[cfg(target_os = "freebsd")]
#[allow(non_upper_case_globals, reason = "the names of <sys/syscall.h>")]
mod number {
    use core::ffi::c_int;

    pub const SYS_read: c_int = 3;
    pub const SYS_write: c_int = 4;
    pub const SYS_close: c_int = 6;
    pub const SYS_munmap: c_int = 73;
    pub const SYS_openat: c_int = 499;
}

pub(crate) fn open(path: &CStr, flags: c_int) -> c_int {
    // open(2): 32-bit musl sets O_LARGEFILE in its wrapper. 64-bit kernels imply it.
    #[cfg(target_os = "linux")]
    let flags = flags | libc::O_LARGEFILE;
    // SAFETY: The pathname is terminated. No caller creates a file, so the mode is unused.
    let fd = unsafe { libc::syscall(SYS_openat, libc::AT_FDCWD, path.as_ptr(), flags, 0) };
    fd as c_int
}

/// # Safety
/// SAFETY: The caller permits writes to any prefix of the `len` bytes at `buf`. The kernel
/// checks that they are mapped.
///
/// FreeBSD's `syscall(2)` returns an `int`, so `len` must fit in one.
pub(crate) unsafe fn read(fd: c_int, buf: *mut c_void, len: usize) -> isize {
    // SAFETY: Forwards the caller's contract (read(2)).
    unsafe { libc::syscall(SYS_read, fd, buf, len) as isize }
}

/// The kernel checks that the `len` bytes at `buf` are readable.
pub(crate) fn write(fd: c_int, buf: *const c_void, len: usize) -> isize {
    // SAFETY: write(2) only reads the buffer, and fails with EFAULT when it cannot.
    unsafe { libc::syscall(SYS_write, fd, buf, len) as isize }
}

/// # Safety
/// SAFETY: The caller owns `fd` and does not use it again.
pub(crate) unsafe fn close(fd: c_int) {
    // SAFETY: Forwards the caller's ownership (close(2)).
    unsafe { libc::syscall(SYS_close, fd) };
}

/// # Safety
/// SAFETY: The caller owns the mapping, and nothing uses it afterwards.
pub(crate) unsafe fn munmap(ptr: *mut c_void, len: usize) {
    // SAFETY: Forwards the caller's ownership (munmap(2)).
    unsafe { libc::syscall(SYS_munmap, ptr, len) };
}

/// The `AT_HWCAP` entry of the auxiliary vector, or 0 if there is none.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) fn hwcap() -> core::ffi::c_ulong {
    let _errno = crate::errno::ErrnoGuard::save();
    // SAFETY: getauxval(3) reads the process's immutable auxiliary vector.
    #[cfg(target_os = "linux")]
    return unsafe { libc::getauxval(libc::AT_HWCAP) };
    #[cfg(target_os = "freebsd")]
    {
        let mut bits: core::ffi::c_ulong = 0;
        // SAFETY: elf_aux_info(3) stores an `unsigned long` for `AT_HWCAP`, or nothing.
        unsafe {
            libc::elf_aux_info(
                libc::AT_HWCAP,
                (&raw mut bits).cast(),
                size_of_val(&bits) as c_int,
            )
        };
        bits
    }
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "riscv64")))]
mod tests {
    use super::*;

    #[test]
    fn hwcap_preserves_errno() {
        // SAFETY: The function returns the calling thread's valid `errno` slot.
        unsafe { *crate::errno::slot() = 1234 };
        let _ = hwcap();
        assert_eq!(crate::errno::errno(), 1234);
    }
}
