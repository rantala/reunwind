// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Async-signal-safe, fault-free access to the current process's memory.
//!
//! Local unwinding follows frame pointers and CFA rules that may point anywhere, including guard
//! pages and `PROT_NONE` gaps. `mincore(2)` only reports whether pages are mapped, so it accepts
//! such pages and the following load raises `SIGSEGV`. Instead, [`read`] lets the kernel do the
//! copy with `process_vm_readv(2)` on the calling process: the kernel checks the mapping's
//! protection and fails with `EFAULT` rather than raising a signal. The check and the copy are a
//! single operation, so another thread unmapping or `mprotect`ing the page cannot turn a
//! validated address into a fault. [`write()`] does the same with `process_vm_writev(2)`, which
//! also refuses read-only pages.
//!
//! When seccomp or the kernel rejects those calls (`ENOSYS`, `EPERM`), and always on FreeBSD,
//! which has no such calls, the bytes travel through a pipe instead: `write(2)` fails with `EFAULT` if its source is unreadable and `read(2)` fails
//! with `EFAULT` if its destination is unwritable (`pipe(7)`). Every transfer creates its own
//! `O_CLOEXEC` pipe and closes it before returning, so no descriptor outlives the call: a program
//! that closes descriptors it does not own cannot break validation, a reused descriptor number
//! can never receive these bytes, and threads, signal handlers, and forked children never share a
//! pipe.
//!
//! Everything here is a direct system call wrapper (no allocation, no locks) and preserves
//! `errno` for the code a signal handler interrupted.

use core::ffi::{c_int, c_void};

use crate::errno::{ErrnoGuard, errno};
use crate::sys;
use reunwind_core::{MemoryAccess, SliceMemory, UnwindError};

/// Fault-checked access to the calling process for native DWARF tables and stack data.
#[derive(Debug)]
pub struct LocalMemory;

impl MemoryAccess for LocalMemory {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        reunwind_core::ByteOrder::NATIVE
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        read_u8(addr).ok_or(UnwindError::Invalid)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        let mut bytes = [0; size_of::<u16>()];
        self.read_bytes(addr, &mut bytes)?;
        Ok(u16::from_ne_bytes(bytes))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        read_u32(addr).ok_or(UnwindError::Invalid)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        read_u64(addr).ok_or(UnwindError::Invalid)
    }

    fn read_bytes(&self, addr: u64, bytes: &mut [u8]) -> Result<(), UnwindError> {
        read(addr, bytes).then_some(()).ok_or(UnwindError::Invalid)
    }
}

/// A section's file bytes at its runtime address, with the calling process around it.
///
/// LSB Core 5.0 §10.5.1: an indirect pointer in a record, such as a personality slot, is outside
/// the section.
#[derive(Debug)]
pub struct LocalSection<'a>(pub SliceMemory<'a>);

impl MemoryAccess for LocalSection<'_> {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        self.0.byte_order()
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.0.read_u8(addr).or_else(|_| LocalMemory.read_u8(addr))
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.0
            .read_u16(addr)
            .or_else(|_| LocalMemory.read_u16(addr))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.0
            .read_u32(addr)
            .or_else(|_| LocalMemory.read_u32(addr))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.0
            .read_u64(addr)
            .or_else(|_| LocalMemory.read_u64(addr))
    }
}

/// Lowest plausible user-space address (skip null/first-page dereferences).
const MIN_USER_ADDR: u64 = 4096;

/// Smallest page size on the supported targets (4 KiB). Protection is per page, so a byte
/// read at every 4 KiB step covers all pages of a range whatever the real page size is.
pub const MIN_PAGE_SIZE: u64 = 4096;

/// Largest pipe transfer (`PIPE_BUF`, 4096 bytes on Linux; POSIX.1-2017 `write()`, `pipe(7)`):
/// a write up to this size into an empty pipe is atomic and fits even a one-page pipe. FreeBSD
/// can shrink a pipe further when it runs short of buffers (`pipe(2)`), so accept less.
const PIPE_CHUNK: usize = 4096;

// Errno values and open flags come from `libc` (Linux
// `include/uapi/asm-generic/errno-base.h`, `errno.h` and `fcntl.h`).

#[cfg(target_os = "linux")]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Transfer {
    Done,
    Fault,
    Unsupported,
}

#[cfg(target_os = "linux")]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Direction {
    FromAddr,
    ToAddr,
}

/// Start of `[addr, addr + len)` as a native address, if the range is plausible user memory.
fn user_range(addr: u64, len: usize) -> Option<usize> {
    let start = usize::try_from(addr)
        .ok()
        .filter(|_| addr >= MIN_USER_ADDR)?;
    start.checked_add(len)?;
    Some(start)
}

/// Copy `len` bytes between `addr` and `local` with `process_vm_readv(2)` /
/// `process_vm_writev(2)` aimed at the calling process.
#[cfg(target_os = "linux")]
// SAFETY: The local buffer must be valid for the transfer. Writes to addr must meet the requirements of write.
unsafe fn process_vm_transfer(addr: usize, local: *mut u8, len: usize, dir: Direction) -> Transfer {
    // `struct iovec` (POSIX.1-2017 `<sys/uio.h>`).
    let local_iov = libc::iovec {
        iov_base: local.cast::<c_void>(),
        iov_len: len,
    };
    let remote_iov = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: len,
    };
    // Query the PID on every call: a cached value would name the parent after `fork(2)`.
    // SAFETY: `getpid` has no preconditions.
    let pid = unsafe { libc::getpid() };
    // SAFETY: Both iovecs are valid for one element and `local` is valid for `len` bytes. The
    // kernel validates `addr` itself and reports inaccessible memory with `EFAULT`.
    let n = unsafe {
        match dir {
            Direction::FromAddr => libc::process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0),
            Direction::ToAddr => libc::process_vm_writev(pid, &local_iov, 1, &remote_iov, 1, 0),
        }
    };
    if n >= 0 {
        if n as usize == len {
            return Transfer::Done;
        }
        // A short positive count can mean the range ran into an inaccessible page, but a
        // signal can also interrupt the copy after some bytes. Fall through to the pipe
        // path, which retries the whole range and fails only if it is truly inaccessible.
        return Transfer::Unsupported;
    }
    // A refusal is not remembered. A seccomp(2) filter belongs to one thread and can deny one
    // direction only, and the extra system call is cheap next to the pipe's five.
    match errno() {
        libc::EFAULT => Transfer::Fault,
        _ => Transfer::Unsupported,
    }
}

/// Repeat a pipe system call interrupted by a signal handler. `None` means an error or no
/// progress.
fn retry_eintr(mut f: impl FnMut() -> isize) -> Option<usize> {
    loop {
        let n = f();
        if n > 0 {
            return Some(n as usize);
        }
        if n == 0 || errno() != libc::EINTR {
            return None;
        }
    }
}

/// Repeat a pipe write interrupted by a signal handler, halving `chunk` on `EAGAIN` /
/// `EWOULDBLOCK` when a pipe shrinks under buffer pressure (FreeBSD `pipe(2)`).
fn pipe_write_with(
    limit: usize,
    chunk: &mut usize,
    mut write_fn: impl FnMut(usize) -> Result<usize, c_int>,
) -> Option<usize> {
    loop {
        let n = limit.min(*chunk);
        match write_fn(n) {
            Ok(written) if written > 0 => return Some(written),
            Ok(_) => return None,
            Err(libc::EINTR) => continue,
            Err(e) if (e == libc::EAGAIN || e == libc::EWOULDBLOCK) && n > 1 => {
                *chunk = n / 2;
            }
            Err(_) => return None,
        }
    }
}

/// Both ends of a private pipe, closed on drop.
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
            // SAFETY: This value owns both descriptors and closes them once.
            unsafe { sys::close(fd) };
        }
    }
}

/// Copy `len` bytes from `src` to `dst` through a private pipe; the kernel reports an unreadable
/// `src` or unwritable `dst` with `EFAULT` instead of a signal.
// SAFETY: The caller must permit any prefix written to dst, as in write.
unsafe fn pipe_transfer(src: usize, dst: usize, len: usize) -> Option<()> {
    let pipe = Pipe::new()?;
    let [rd, wr] = pipe.0;
    let mut read = 0usize;
    let mut chunk = PIPE_CHUNK;
    while read < len {
        // The kernel validates the source range and fails with `EFAULT` if unreadable.
        let written = read
            + pipe_write_with(len - read, &mut chunk, |n| {
                let res = sys::write(wr, src.wrapping_add(read) as *const c_void, n);
                if res >= 0 {
                    Ok(res as usize)
                } else {
                    Err(errno())
                }
            })?;
        // Drain the pipe, so that the next write starts with an empty one.
        while read < written {
            // SAFETY: The kernel validates the destination range and fails with `EFAULT` if it
            // is not writable. The caller permits these writes.
            read += retry_eintr(|| unsafe {
                sys::read(rd, dst.wrapping_add(read) as *mut c_void, written - read)
            })?;
        }
    }
    Some(())
}

/// Copy `dst.len()` bytes at `addr` of the current process into `dst`.
///
/// Returns `false`, without raising a signal, if any byte is unmapped or unreadable (for example
/// a `PROT_NONE` guard page). On failure `dst` may hold a partial copy.
pub fn read(addr: u64, dst: &mut [u8]) -> bool {
    let len = dst.len();
    if len == 0 {
        return true;
    }
    let Some(src) = user_range(addr, len) else {
        return false;
    };
    let _errno = ErrnoGuard::save();
    // SAFETY: The destination slice permits writes to the whole range.
    #[cfg(target_os = "linux")]
    match unsafe { process_vm_transfer(src, dst.as_mut_ptr(), len, Direction::FromAddr) } {
        Transfer::Done => return true,
        Transfer::Fault => return false,
        Transfer::Unsupported => {}
    }
    // SAFETY: The destination slice permits writes to the whole range.
    unsafe { pipe_transfer(src, dst.as_mut_ptr() as usize, len) }.is_some()
}

/// Copy `src` to `addr` of the current process.
///
/// Returns `false`, without raising a signal, if any byte is unmapped or not writable (read-only
/// or `PROT_NONE`). A range that crosses from a writable into an unwritable page may be written
/// up to the page boundary before failing.
///
/// ```compile_fail,E0133
/// let mut byte = 0u8;
/// reunwind_os::mem_validate::write((&raw mut byte) as u64, &[1]);
/// ```
///
/// # Safety
///
/// The caller must have permission to modify every byte the kernel can
/// write, even if only a prefix is copied. The write must preserve Rust
/// aliasing and value validity, must not overlap `src`, and must not race
/// with other accesses. Kernel page permissions alone cannot ensure this.
pub unsafe fn write(addr: u64, src: &[u8]) -> bool {
    let len = src.len();
    if len == 0 {
        return true;
    }
    let Some(dst) = user_range(addr, len) else {
        return false;
    };
    let _errno = ErrnoGuard::save();
    // `process_vm_writev` only reads the local buffer.
    // SAFETY: The caller permits any prefix of this write.
    #[cfg(target_os = "linux")]
    match unsafe { process_vm_transfer(dst, src.as_ptr().cast_mut(), len, Direction::ToAddr) } {
        Transfer::Done => return true,
        Transfer::Fault => return false,
        Transfer::Unsupported => {}
    }
    // SAFETY: The caller permits any prefix of this write.
    unsafe { pipe_transfer(src.as_ptr() as usize, dst, len) }.is_some()
}

/// Read the byte at `addr`, or `None` if it is not readable.
pub fn read_u8(addr: u64) -> Option<u8> {
    let mut buf = [0u8; 1];
    read(addr, &mut buf).then_some(buf[0])
}

/// Read a native-endian `u32` at `addr`, or `None` if it is not readable.
pub fn read_u32(addr: u64) -> Option<u32> {
    let mut buf = [0u8; 4];
    read(addr, &mut buf).then(|| u32::from_ne_bytes(buf))
}

/// Read a native-endian `u64` at `addr`, or `None` if it is not readable.
pub fn read_u64(addr: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    read(addr, &mut buf).then(|| u64::from_ne_bytes(buf))
}

/// Check that every byte of `[addr, addr + len)` is readable by reading one byte per page.
///
/// Another thread may still change the mapping afterwards; use [`read`] to copy data safely.
pub fn is_readable(addr: u64, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len as u64) else {
        return false;
    };
    let mut probe = addr;
    while probe < end {
        let mut byte = [0u8; 1];
        if !read(probe, &mut byte) {
            return false;
        }
        probe = (probe & !(MIN_PAGE_SIZE - 1)).saturating_add(MIN_PAGE_SIZE);
    }
    true
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    // `PROT_*`, `MAP_*` (Linux `include/uapi/asm-generic/mman-common.h`, `mman.h`) and
    // `_SC_PAGESIZE` (glibc and musl `<unistd.h>`) come from `libc`.

    /// Two pages: the first `first_prot`, the second `PROT_NONE`.
    struct GuardedPages {
        base: u64,
        page: u64,
    }

    impl GuardedPages {
        fn new(first_prot: c_int) -> Self {
            // SAFETY: `sysconf` has no preconditions.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
            assert!(page >= MIN_PAGE_SIZE);
            // SAFETY: Anonymous private mapping of two fresh pages.
            let p = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    2 * page as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert!(!p.is_null() && p as isize != -1, "mmap failed");
            let base = p as u64;
            // SAFETY: Both pages belong to the mapping created above.
            unsafe {
                core::ptr::write_bytes(p.cast::<u8>(), 0xa5, page as usize);
                assert_eq!(
                    libc::mprotect((base + page) as *mut c_void, page as usize, libc::PROT_NONE),
                    0
                );
                assert_eq!(libc::mprotect(p, page as usize, first_prot), 0);
            }
            Self { base, page }
        }
    }

    impl Drop for GuardedPages {
        fn drop(&mut self) {
            // SAFETY: Unmaps exactly the mapping created in `new`.
            unsafe { libc::munmap(self.base as *mut c_void, 2 * self.page as usize) };
        }
    }

    fn pipe_read(addr: u64, dst: &mut [u8]) -> bool {
        // SAFETY: The destination slice permits writes to the whole range.
        unsafe { pipe_transfer(addr as usize, dst.as_mut_ptr() as usize, dst.len()) }.is_some()
    }

    // SAFETY: Same destination requirements as write.
    unsafe fn pipe_write(addr: u64, src: &[u8]) -> bool {
        // SAFETY: The caller permits any prefix of this write.
        unsafe { pipe_transfer(src.as_ptr() as usize, addr as usize, src.len()) }.is_some()
    }

    #[test]
    fn validates_stack_and_rejects_null() {
        let local_var: u64 = 42;
        let ptr = &local_var as *const u64 as u64;
        assert_eq!(read_u64(ptr), Some(42));
        assert!(is_readable(ptr, 8));
        assert_eq!(read_u64(0), None);
        assert_eq!(read_u64(0x100), None);
        assert_eq!(read_u64(u64::MAX - 3), None);
    }

    #[test]
    fn rejects_prot_none_reads() {
        let g = GuardedPages::new(libc::PROT_READ | libc::PROT_WRITE);
        let mut buf = [0u8; 8];
        assert!(read(g.base, &mut buf));
        assert_eq!(buf, [0xa5; 8]);
        assert!(read(g.base + g.page - 8, &mut buf));
        assert!(!read(g.base + g.page, &mut buf));
        assert!(!read(g.base + g.page - 4, &mut buf));
        assert_eq!(read_u64(g.base + 2 * g.page - 8), None);
        assert!(is_readable(g.base, g.page as usize));
        assert!(!is_readable(g.base, g.page as usize + 1));
        assert!(!is_readable(g.base + g.page + 100, 1));

        let mut buf = [0u8; 8];
        assert!(pipe_read(g.base, &mut buf));
        assert_eq!(buf, [0xa5; 8]);
        assert!(!pipe_read(g.base + g.page, &mut buf));
        assert!(!pipe_read(g.base + g.page - 4, &mut buf));
    }

    #[test]
    fn pipe_copies_ranges_larger_than_one_chunk() {
        let mut src = [0u8; 2 * PIPE_CHUNK + 3];
        for (i, b) in src.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut dst = [0u8; 2 * PIPE_CHUNK + 3];
        assert!(pipe_read(src.as_ptr() as u64, &mut dst));
        assert_eq!(src, dst);
    }

    #[test]
    fn rejects_writes_to_read_only_and_prot_none_pages() {
        let g = GuardedPages::new(libc::PROT_READ);
        let val = 0x0123_4567_89ab_cdefu64.to_ne_bytes();
        // SAFETY: The test owns both pages and permits any partial write.
        unsafe {
            assert!(!write(g.base, &val));
            assert!(!write(g.base + g.page, &val));
            assert!(!pipe_write(g.base, &val));
            assert!(!pipe_write(g.base + g.page, &val));
        }
        assert_eq!(read_u64(g.base), Some(u64::from_ne_bytes([0xa5; 8])));

        let g = GuardedPages::new(libc::PROT_READ | libc::PROT_WRITE);
        // SAFETY: The test owns both pages and permits any partial write.
        unsafe {
            assert!(write(g.base + 16, &val));
            assert_eq!(read_u64(g.base + 16), Some(0x0123_4567_89ab_cdef));
            assert!(pipe_write(g.base + 24, &val));
            assert_eq!(read_u64(g.base + 24), Some(0x0123_4567_89ab_cdef));
            assert!(!write(g.base + g.page - 4, &val));
        }
    }

    #[cfg(target_os = "linux")]
    /// Fail one system call with `EPERM` in this thread and its future children. False means that
    /// the kernel or an emulator has no seccomp filters.
    fn deny_syscall(number: libc::c_long) -> bool {
        // seccomp(2), Linux UAPI linux/filter.h: load `seccomp_data.nr` and compare it.
        let op = |code: u32, jt, jf, k| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        let mut filter = [
            op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
            op(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                0,
                1,
                number as u32,
            ),
            op(
                libc::BPF_RET | libc::BPF_K,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            ),
            op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: Both options affect only the calling thread, and the program outlives the call.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const program,
                ) == 0
        }
    }

    #[cfg(target_os = "linux")]
    /// Transfer eight bytes in each direction with the system call and with the fallback.
    fn transfers() -> [Transfer; 2] {
        let (mut word, value) = (0u64, 42u64);
        let addr = &raw mut word as u64;
        // SAFETY: `word` is owned by this function and no reference to it is live.
        assert!(unsafe { write(addr, &value.to_ne_bytes()) });
        assert_eq!(read_u64(addr), Some(value));
        let mut copy = [0u8; 8];
        let copy = copy.as_mut_ptr();
        // SAFETY: Both buffers are live, distinct and eight bytes long.
        unsafe {
            [
                process_vm_transfer(addr as usize, copy, 8, Direction::FromAddr),
                process_vm_transfer(addr as usize, copy, 8, Direction::ToAddr),
            ]
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_denied_call_affects_one_thread_and_direction() {
        let before = transfers();
        let denied = [
            (libc::SYS_process_vm_readv, 0),
            (libc::SYS_process_vm_writev, 1),
        ];
        for (number, index) in denied {
            let inside = std::thread::spawn(move || deny_syscall(number).then(transfers)).join();
            if let Some(inside) = inside.unwrap() {
                let mut expected = before;
                expected[index] = Transfer::Unsupported;
                assert_eq!(inside, expected);
            }
            assert_eq!(transfers(), before);
        }
    }

    #[test]
    fn preserves_errno() {
        // SAFETY: The function returns the calling thread's valid `errno` slot.
        unsafe { *crate::errno::slot() = 1234 };
        assert_eq!(read_u64(MIN_USER_ADDR), None);
        assert_eq!(errno(), 1234);
    }

    #[test]
    fn pipe_write_halves_chunk_on_eagain_and_retries_eintr() {
        for cap in [512usize, 700, 1] {
            let mut chunk = PIPE_CHUNK;
            let mut saw_eintr = false;
            let written = pipe_write_with(PIPE_CHUNK, &mut chunk, |n| {
                if !saw_eintr {
                    saw_eintr = true;
                    return Err(libc::EINTR);
                }
                if n > cap { Err(libc::EAGAIN) } else { Ok(n) }
            });
            assert_eq!(written, Some(chunk), "cap={cap}");
            assert!(chunk <= cap && chunk >= 1, "cap={cap} chunk={chunk}");
        }

        // EAGAIN even for a 1-byte write terminates without looping.
        let mut chunk = PIPE_CHUNK;
        assert_eq!(
            pipe_write_with(PIPE_CHUNK, &mut chunk, |_| Err(libc::EAGAIN)),
            None
        );
        assert_eq!(chunk, 1);

        // EFAULT stops immediately without shrinking chunk.
        let mut chunk = PIPE_CHUNK;
        assert_eq!(
            pipe_write_with(PIPE_CHUNK, &mut chunk, |_| Err(libc::EFAULT)),
            None
        );
        assert_eq!(chunk, PIPE_CHUNK);
    }
}
