// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Async-signal-safe, fault-free reads of the current process's memory.
//!
//! The kernel copies the bytes into a pipe and back: `write(2)` fails with
//! `EFAULT` if the source is unreadable, where a load would raise a signal.
//! Each read creates its own pipe and closes it before returning, so threads,
//! signal handlers and forked children never share one.

use core::ffi::{c_int, c_void};

use crate::errno::{ErrnoGuard, errno};
use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};

/// Fault-checked access to the calling process for unwind tables and stack data.
#[derive(Debug)]
pub struct LocalMemory;

impl LocalMemory {
    fn read_array<const N: usize>(addr: u64) -> Result<[u8; N], UnwindError> {
        let mut bytes = [0; N];
        read(addr, &mut bytes)
            .then_some(bytes)
            .ok_or(UnwindError::Invalid)
    }
}

impl MemoryAccess for LocalMemory {
    fn byte_order(&self) -> ByteOrder {
        ByteOrder::NATIVE
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        Self::read_array(addr).map(u8::from_ne_bytes)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        Self::read_array(addr).map(u16::from_ne_bytes)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        Self::read_array(addr).map(u32::from_ne_bytes)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        Self::read_array(addr).map(u64::from_ne_bytes)
    }

    fn read_bytes(&self, addr: u64, bytes: &mut [u8]) -> Result<(), UnwindError> {
        read(addr, bytes).then_some(()).ok_or(UnwindError::Invalid)
    }
}

/// Lowest plausible user-space address (skip null/first-page dereferences).
const MIN_USER_ADDR: u64 = 4096;

/// Largest single transfer. An empty pipe normally buffers a page, and the
/// copy loop accepts less when the kernel has shrunk the pipe (pipe(2)).
const PIPE_CHUNK: usize = 4096;

// `read`, `write` and `close` are cancellation points (pthread_testcancel(3)). A pending
// `pthread_cancel` would leak the pipe and end the thread inside an unwinder call, so make these
// calls with syscall(2), which is not one. `pipe2` is none either.
#[cfg(target_os = "freebsd")]
mod number {
    use core::ffi::c_int;

    // FreeBSD sys/syscall.h.
    pub const READ: c_int = 3;
    pub const WRITE: c_int = 4;
    pub const CLOSE: c_int = 6;
}
#[cfg(not(target_os = "freebsd"))]
use libc::{SYS_close as CLOSE, SYS_read as READ, SYS_write as WRITE};
#[cfg(target_os = "freebsd")]
use number::{CLOSE, READ, WRITE};

/// Both ends of a pipe, closed on drop.
struct Pipe([c_int; 2]);

impl Pipe {
    fn new() -> Option<Self> {
        let mut fds = [-1; 2];
        // SAFETY: `fds` has room for the two descriptors `pipe2` returns.
        let status = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        (status == 0).then_some(Self(fds))
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        for fd in self.0 {
            // SAFETY: This value owns both descriptors.
            unsafe { libc::syscall(CLOSE, fd) };
        }
    }
}

/// Repeat a transfer interrupted by a signal. `None` means an error or no progress.
fn transfer(mut call: impl FnMut() -> isize) -> Option<usize> {
    loop {
        let n = call();
        if n > 0 {
            return Some(n as usize);
        }
        if n == 0 || errno() != libc::EINTR {
            return None;
        }
    }
}

fn copy(src: usize, dst: &mut [u8]) -> Option<()> {
    let pipe = Pipe::new()?;
    let [rd, wr] = pipe.0;
    let mut done = 0;
    while done < dst.len() {
        let want = (dst.len() - done).min(PIPE_CHUNK);
        // SAFETY: The kernel validates the source range and fails with
        // `EFAULT` if it is unreadable. `read` checked the address range.
        // A chunk fits in the `int` that syscall(2) returns.
        let written = transfer(|| unsafe {
            libc::syscall(WRITE, wr, (src + done) as *const c_void, want) as isize
        })?;
        // Drain the pipe completely, so the next write starts with an empty one.
        let mut chunk = dst.get_mut(done..done + written)?;
        while !chunk.is_empty() {
            // SAFETY: `chunk` is writable for its whole length.
            let got = transfer(|| unsafe {
                libc::syscall(READ, rd, chunk.as_mut_ptr().cast::<c_void>(), chunk.len()) as isize
            })?;
            chunk = chunk.get_mut(got..)?;
        }
        done += written;
    }
    Some(())
}

/// Copy `dst.len()` bytes at `addr` of the current process into `dst`.
///
/// Returns `false`, without raising a signal, if any byte is unmapped or unreadable (for example
/// a `PROT_NONE` guard page). On failure `dst` may hold a partial copy.
pub fn read(addr: u64, dst: &mut [u8]) -> bool {
    if dst.is_empty() {
        return true;
    }
    let Ok(src) = usize::try_from(addr) else {
        return false;
    };
    if addr < MIN_USER_ADDR || src.checked_add(dst.len()).is_none() {
        return false;
    }
    let _errno = ErrnoGuard::save();
    copy(src, dst).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::set_errno;

    /// A readable page filled with 0xa5, followed by a `PROT_NONE` page.
    struct GuardedPage {
        base: u64,
        page: u64,
    }

    impl GuardedPage {
        fn new() -> Self {
            // SAFETY: `sysconf` has no preconditions.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            // SAFETY: A fresh anonymous mapping of two pages. Only the first
            // page is written, and only the second loses its access.
            unsafe {
                let p = libc::mmap(
                    core::ptr::null_mut(),
                    2 * page,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                assert_ne!(p, libc::MAP_FAILED);
                core::ptr::write_bytes(p.cast::<u8>(), 0xa5, page);
                assert_eq!(libc::mprotect(p.byte_add(page), page, libc::PROT_NONE), 0);
                Self {
                    base: p as u64,
                    page: page as u64,
                }
            }
        }
    }

    impl Drop for GuardedPage {
        fn drop(&mut self) {
            // SAFETY: Unmaps exactly the mapping created in `new`.
            unsafe { libc::munmap(self.base as *mut c_void, 2 * self.page as usize) };
        }
    }

    #[test]
    fn reads_values_and_rejects_bad_addresses() {
        let word = 0x0123_4567_89ab_cdef_u64;
        let addr = &raw const word as u64;
        assert_eq!(LocalMemory.read_u64(addr), Ok(word));
        assert_eq!(LocalMemory.read_u8(addr), Ok(word.to_ne_bytes()[0]));
        for bad in [0, 0x100, u64::MAX - 3] {
            assert_eq!(LocalMemory.read_u64(bad), Err(UnwindError::Invalid));
        }
    }

    #[test]
    fn stops_at_an_unreadable_page() {
        let g = GuardedPage::new();
        let end = g.base + g.page;
        assert_eq!(LocalMemory.read_u64(end - 8), Ok(0xa5a5_a5a5_a5a5_a5a5));
        for bad in [end - 7, end - 1, end] {
            assert_eq!(LocalMemory.read_u64(bad), Err(UnwindError::Invalid));
        }
        // The first chunk is readable and the second one is not.
        let mut buf = [0; 2 * PIPE_CHUNK];
        assert!(!read(end - PIPE_CHUNK as u64, &mut buf));
    }

    #[test]
    fn copies_more_than_one_chunk() {
        let src: [u8; 2 * PIPE_CHUNK + 3] = core::array::from_fn(|i| i as u8);
        let mut dst = [0; 2 * PIPE_CHUNK + 3];
        assert!(read(src.as_ptr() as u64, &mut dst));
        assert_eq!(src, dst);
    }

    /// A thread with a pending cancellation finishes its read and its cleanup.
    #[test]
    fn is_not_a_cancellation_point() {
        extern "C" fn thread(done: *mut c_void) -> *mut c_void {
            // SAFETY: The thread cancels itself, which stays pending until a cancellation point.
            let pending = unsafe { libc::pthread_cancel(libc::pthread_self()) } == 0;
            let word = 0x0123_4567_u32;
            let got = LocalMemory.read_u32(&raw const word as u64);
            // SAFETY: The creator keeps this flag alive until it has joined the thread.
            unsafe { done.cast::<bool>().write(pending && got == Ok(word)) };
            core::ptr::null_mut()
        }

        let mut done = false;
        // SAFETY: The thread gets a flag that outlives it.
        unsafe {
            let mut id = core::mem::zeroed();
            let flag = (&raw mut done).cast::<c_void>();
            assert_eq!(
                libc::pthread_create(&mut id, core::ptr::null(), thread, flag),
                0
            );
            assert_eq!(libc::pthread_join(id, core::ptr::null_mut()), 0);
        }
        assert!(done);
    }

    #[test]
    fn preserves_errno() {
        let g = GuardedPage::new();
        set_errno(1234);
        assert!(!read(g.base + g.page, &mut [0]));
        assert_eq!(errno(), 1234);
    }
}
