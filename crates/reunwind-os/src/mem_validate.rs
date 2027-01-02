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

/// Query the calling process ID via `getpid(2)`.
///
/// Callers may reuse the returned PID for the duration of a single synchronous unwind walk,
/// but must never cache it globally because `fork(2)` changes the child's PID.
#[inline]
pub fn current_pid() -> i32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `getpid(2)` has no preconditions and never fails; invoking via `syscall(2)`
        // avoids libc PID caching and matches the raw-syscall memory-probe path.
        unsafe { libc::syscall(libc::SYS_getpid) as i32 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Copy `len` bytes between `addr` and `local` with `process_vm_readv(2)` /
/// `process_vm_writev(2)` aimed at the calling process `pid`.
#[cfg(target_os = "linux")]
// SAFETY: The local buffer must be valid for the transfer. Writes to addr must meet the requirements of write.
unsafe fn process_vm_transfer(
    pid: c_int,
    addr: usize,
    local: *mut u8,
    len: usize,
    dir: Direction,
) -> Transfer {
    // `struct iovec` (POSIX.1-2017 `<sys/uio.h>`).
    let local_iov = libc::iovec {
        iov_base: local.cast::<c_void>(),
        iov_len: len,
    };
    let remote_iov = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: len,
    };
    // musl does not export the GNU `process_vm_readv`/`process_vm_writev` wrappers; keep the libc
    // wrappers elsewhere so glibc fixtures can interpose `process_vm_readv` directly.
    #[cfg(target_env = "musl")]
    let n = {
        let nr = match dir {
            Direction::FromAddr => libc::SYS_process_vm_readv,
            Direction::ToAddr => libc::SYS_process_vm_writev,
        };
        // SAFETY: Both iovecs are valid for one element and `local` is valid for `len` bytes.
        // The kernel validates `addr` itself and reports inaccessible memory with `EFAULT`.
        // Passing integer arguments as `c_long`/`c_ulong` matches `syscall(2)`'s variadic ABI
        // across 32-bit and 64-bit (including big-endian) Linux targets.
        unsafe {
            libc::syscall(
                nr,
                pid as core::ffi::c_long,
                &raw const local_iov,
                1 as core::ffi::c_ulong,
                &raw const remote_iov,
                1 as core::ffi::c_ulong,
                0 as core::ffi::c_ulong,
            ) as isize
        }
    };
    #[cfg(not(target_env = "musl"))]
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

/// Copy `len` bytes at `addr` of the current process into raw destination `dst`.
///
/// # Safety
///
/// `dst` must be writable for `len` bytes (which may be uninitialized).
unsafe fn read_raw_with_pid(pid: i32, addr: u64, dst: *mut u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let Some(src) = user_range(addr, len) else {
        return false;
    };
    let _errno = ErrnoGuard::save();
    // SAFETY: The caller guarantees `dst` is writable for `len` bytes; both `process_vm_readv`
    // and `pipe_transfer` only write initialized bytes from `src` into `dst`.
    #[cfg(target_os = "linux")]
    match unsafe { process_vm_transfer(pid, src, dst, len, Direction::FromAddr) } {
        Transfer::Done => return true,
        Transfer::Fault => return false,
        Transfer::Unsupported => {}
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
    // SAFETY: The caller guarantees `dst` is writable for `len` bytes.
    unsafe { pipe_transfer(src, dst as usize, len) }.is_some()
}

/// Copy `dst.len()` bytes at `addr` of the current process into `dst`, using a caller-supplied
/// PID obtained from [`current_pid`] during the same unwind walk.
///
/// Returns `false`, without raising a signal, if any byte is unmapped or unreadable (for example
/// a `PROT_NONE` guard page). On failure `dst` may hold a partial copy.
pub fn read_with_pid(pid: i32, addr: u64, dst: &mut [u8]) -> bool {
    // SAFETY: `dst` is writable for `dst.len()` bytes.
    unsafe { read_raw_with_pid(pid, addr, dst.as_mut_ptr(), dst.len()) }
}

/// Copy `dst.len()` bytes at `addr` of the current process into potentially uninitialized `dst`.
#[cfg(not(miri))]
fn read_uninit_with_pid(pid: i32, addr: u64, dst: &mut [core::mem::MaybeUninit<u8>]) -> bool {
    // SAFETY: `MaybeUninit<u8>` has the same layout as `u8`, and `read_raw_with_pid` only writes
    // into `dst` without reading prior contents.
    unsafe { read_raw_with_pid(pid, addr, dst.as_mut_ptr().cast::<u8>(), dst.len()) }
}

/// Copy `dst.len()` bytes at `addr` of the current process into `dst`.
///
/// Returns `false`, without raising a signal, if any byte is unmapped or unreadable (for example
/// a `PROT_NONE` guard page). On failure `dst` may hold a partial copy.
pub fn read(addr: u64, dst: &mut [u8]) -> bool {
    read_with_pid(current_pid(), addr, dst)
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
    match unsafe {
        process_vm_transfer(
            current_pid(),
            dst,
            src.as_ptr().cast_mut(),
            len,
            Direction::ToAddr,
        )
    } {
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

/// Fault-free, page-clamped read-ahead buffer backed by [`read_with_pid`].
///
/// Refills stay strictly inside a single [`MIN_PAGE_SIZE`] page so reading adjacent stack or
/// metadata bytes never touches an adjacent `PROT_NONE` or unmapped page. When space permits,
/// refills include up to 32 bytes before the requested address (clamped to the page start) so
/// reading a return address followed by an adjacent saved frame pointer hits the same window.
/// Under Miri, reads pass straight through without read-ahead so exact Rust allocation bounds
/// are preserved.
///
/// The backing buffer is left uninitialized until filled by a kernel copy, avoiding a per-walk
/// `memset` on large stack windows.
#[derive(Copy, Clone)]
pub struct PageReadWindow<const N: usize> {
    base: u64,
    len: u16,
    pid: i32,
    buf: [core::mem::MaybeUninit<u8>; N],
}

impl<const N: usize> core::fmt::Debug for PageReadWindow<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PageReadWindow")
            .field("base", &self.base)
            .field("len", &self.len)
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> Default for PageReadWindow<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PageReadWindow<N> {
    /// Create an empty read-ahead window that lazily queries [`current_pid`] on first refill.
    pub const fn new() -> Self {
        Self::with_pid(0)
    }

    /// Create an empty read-ahead window reusing a `pid` queried in the current unwind walk.
    pub const fn with_pid(pid: i32) -> Self {
        const {
            assert!(N > 0 && N <= MIN_PAGE_SIZE as usize);
        }
        Self {
            base: 0,
            len: 0,
            pid,
            buf: [core::mem::MaybeUninit::uninit(); N],
        }
    }

    /// Return the cached PID for this walk, querying [`current_pid`] lazily on Linux if unset.
    #[inline]
    pub fn pid(&mut self) -> i32 {
        #[cfg(target_os = "linux")]
        if self.pid == 0 {
            self.pid = current_pid();
        }
        self.pid
    }

    /// Discard any buffered bytes.
    #[inline]
    pub fn invalidate(&mut self) {
        self.len = 0;
    }

    /// Copy `out.len()` bytes starting at `addr` if already buffered, returning `false` on a miss.
    #[inline(always)]
    pub fn read_cached(&self, addr: u64, out: &mut [u8]) -> bool {
        if self.len > 0 && addr >= self.base {
            let off = addr - self.base;
            let len = u64::from(self.len);
            if off <= len && (out.len() as u64) <= len - off {
                // SAFETY: `self.buf[..self.len]` was initialized by `refill_and_read`, and
                // `off + out.len() <= self.len <= N`. `out` is disjoint from `self.buf`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.buf.as_ptr().add(off as usize).cast::<u8>(),
                        out.as_mut_ptr(),
                        out.len(),
                    );
                }
                return true;
            }
        }
        false
    }

    /// Copy `out.len()` bytes starting at `addr` into `out`, refilling up to `N` bytes within
    /// the current [`MIN_PAGE_SIZE`] page on a miss.
    #[inline(always)]
    pub fn read_bytes(&mut self, addr: u64, out: &mut [u8]) -> bool {
        if out.is_empty() {
            return true;
        }
        if self.read_cached(addr, out) {
            return true;
        }
        self.refill_and_read(addr, out)
    }

    #[cold]
    #[inline(never)]
    fn refill_and_read(&mut self, addr: u64, out: &mut [u8]) -> bool {
        #[cfg(miri)]
        {
            read(addr, out)
        }
        #[cfg(not(miri))]
        {
            let pid = self.pid();
            if out.len() > N {
                return read_with_pid(pid, addr, out);
            }
            let page_start = addr & !(MIN_PAGE_SIZE - 1);
            let Some(page_end) = page_start.checked_add(MIN_PAGE_SIZE) else {
                return read_with_pid(pid, addr, out);
            };
            if out.len() > (page_end - addr) as usize {
                return read_with_pid(pid, addr, out);
            }
            let max_lead = (N - out.len()).min(64) as u64;
            let start = addr.saturating_sub(max_lead).max(page_start);
            let chunk = ((page_end - start) as usize).min(N);
            if !read_uninit_with_pid(pid, start, &mut self.buf[..chunk]) {
                self.len = 0;
                return false;
            }
            self.base = start;
            self.len = chunk as u16;
            let off = (addr - start) as usize;
            // SAFETY: `self.buf[..chunk]` was just fully initialized and `off + out.len() <= chunk`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.buf.as_ptr().add(off).cast::<u8>(),
                    out.as_mut_ptr(),
                    out.len(),
                );
            }
            true
        }
    }

    /// Read a byte at `addr`.
    #[inline]
    pub fn read_u8(&mut self, addr: u64) -> Option<u8> {
        let mut buf = [0u8; 1];
        self.read_bytes(addr, &mut buf).then_some(buf[0])
    }

    /// Read a native-endian `u16` at `addr`.
    #[inline]
    pub fn read_u16(&mut self, addr: u64) -> Option<u16> {
        let mut buf = [0u8; 2];
        self.read_bytes(addr, &mut buf)
            .then(|| u16::from_ne_bytes(buf))
    }

    /// Read a native-endian `u32` at `addr`.
    #[inline]
    pub fn read_u32(&mut self, addr: u64) -> Option<u32> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)
            .then(|| u32::from_ne_bytes(buf))
    }

    /// Read a native-endian `u64` at `addr` if already buffered, returning `None` on a miss
    /// without refilling the window.
    #[inline(always)]
    pub fn read_cached_u64(&self, addr: u64) -> Option<u64> {
        if self.len >= 8 && addr >= self.base {
            let off = addr - self.base;
            if off <= u64::from(self.len - 8) {
                // SAFETY: `self.buf[..self.len]` was initialized by `refill_and_read`, and
                // `off + 8 <= self.len <= N`. `read_unaligned` allows arbitrary alignment.
                let val = unsafe {
                    self.buf
                        .as_ptr()
                        .add(off as usize)
                        .cast::<u64>()
                        .read_unaligned()
                };
                return Some(val);
            }
        }
        None
    }

    /// Read a native-endian `u64` at `addr`.
    #[inline(always)]
    pub fn read_u64(&mut self, addr: u64) -> Option<u64> {
        match self.read_cached_u64(addr) {
            Some(val) => Some(val),
            None => self.read_u64_slow(addr),
        }
    }

    #[cold]
    #[inline(never)]
    fn read_u64_slow(&mut self, addr: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        self.refill_and_read(addr, &mut buf)
            .then(|| u64::from_ne_bytes(buf))
    }
}

/// Two-slot fault-free local reader (`2 × 128 B` on stack) to avoid thrashing when DWARF
/// evaluation alternates between two regions such as a CIE and an FDE.
#[derive(Debug)]
pub struct BufferedLocalMemory {
    slots: [core::cell::Cell<PageReadWindow<128>>; 2],
    next: core::cell::Cell<u8>,
}

impl Default for BufferedLocalMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl BufferedLocalMemory {
    /// Create an empty two-slot buffered local memory reader.
    pub const fn new() -> Self {
        Self::with_pid(0)
    }

    /// Create an empty two-slot reader reusing a `pid` queried in the current unwind walk.
    pub const fn with_pid(pid: i32) -> Self {
        Self {
            slots: [
                core::cell::Cell::new(PageReadWindow::with_pid(pid)),
                core::cell::Cell::new(PageReadWindow::with_pid(pid)),
            ],
            next: core::cell::Cell::new(0),
        }
    }
}

impl MemoryAccess for BufferedLocalMemory {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        reunwind_core::ByteOrder::NATIVE
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        let mut buf = [0u8; 1];
        self.read_bytes(addr, &mut buf)?;
        Ok(buf[0])
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        let mut buf = [0u8; 2];
        self.read_bytes(addr, &mut buf)?;
        Ok(u16::from_ne_bytes(buf))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)?;
        Ok(u64::from_ne_bytes(buf))
    }

    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), UnwindError> {
        if out.is_empty() {
            return Ok(());
        }
        for slot in &self.slots {
            if slot.get().read_cached(addr, out) {
                return Ok(());
            }
        }
        let idx = usize::from(self.next.get()) & 1;
        let mut w = self.slots[idx].get();
        let ok = w.read_bytes(addr, out);
        self.slots[idx].set(w);
        if ok {
            self.next.set((idx ^ 1) as u8);
            Ok(())
        } else {
            Err(UnwindError::Invalid)
        }
    }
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
            let pid = current_pid();
            [
                process_vm_transfer(pid, addr as usize, copy, 8, Direction::FromAddr),
                process_vm_transfer(pid, addr as usize, copy, 8, Direction::ToAddr),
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

    #[test]
    fn page_read_window_and_buffered_local_memory_respect_guard_page() {
        let g = GuardedPages::new(libc::PROT_READ | libc::PROT_WRITE);
        let mut w = PageReadWindow::<128>::new();
        // Reading right up to the PROT_NONE guard page succeeds and stays clamped.
        assert_eq!(w.read_u64(g.base + g.page - 8), Some(0xa5a5_a5a5_a5a5_a5a5));
        assert_eq!(w.read_u8(g.base + g.page - 1), Some(0xa5));
        // Reading across or on the guard page fails without faulting.
        assert_eq!(w.read_u8(g.base + g.page), None);
        let mut span = [0u8; 16];
        assert!(!w.read_bytes(g.base + g.page - 8, &mut span));
        // Invalidation clears buffered bytes.
        let mut word = 0x1122_3344_5566_7788u64;
        let addr = &raw mut word as u64;
        assert_eq!(w.read_u64(addr), Some(0x1122_3344_5566_7788));
        // SAFETY: exclusive local variable.
        unsafe { (&raw mut word).write(0x8877_6655_4433_2211) };
        w.invalidate();
        assert_eq!(w.read_u64(addr), Some(0x8877_6655_4433_2211));

        let mem = BufferedLocalMemory::new();
        assert_eq!(mem.read_u64(g.base), Ok(0xa5a5_a5a5_a5a5_a5a5));
        assert_eq!(mem.read_u64(g.base + g.page - 8), Ok(0xa5a5_a5a5_a5a5_a5a5));
        assert_eq!(mem.read_u8(g.base + g.page), Err(UnwindError::Invalid));
        // Larger than window slot falls through directly.
        let mut big = [0u8; 200];
        assert_eq!(mem.read_bytes(g.base, &mut big), Ok(()));
        assert!(big.iter().all(|&b| b == 0xa5));

        // Cross-page read spans two readable pages cleanly and caches both slots in BufferedLocalMemory.
        let two_pages = GuardedPages::new(libc::PROT_READ | libc::PROT_WRITE);
        let addr_a = two_pages.base;
        let addr_b = two_pages.base + 256;
        // SAFETY: `two_pages.base..two_pages.base + two_pages.page` is writable and mapped.
        unsafe {
            (addr_a as *mut u64).write(0x0102_0304_0506_0708);
            (addr_b as *mut u64).write(0x1112_1314_1516_1718);
        }
        let buf_mem = BufferedLocalMemory::new();
        assert_eq!(buf_mem.read_u64(addr_a), Ok(0x0102_0304_0506_0708));
        assert_eq!(buf_mem.read_u64(addr_b), Ok(0x1112_1314_1516_1718));
        // Overwrite memory; both slots are still hot until evicted by a third window.
        // SAFETY: Same live writable page.
        unsafe {
            (addr_a as *mut u64).write(0xaaaa_bbbb_cccc_dddd);
            (addr_b as *mut u64).write(0xeeee_ffff_0000_1111);
        }
        assert_eq!(buf_mem.read_u64(addr_a), Ok(0x0102_0304_0506_0708));
        assert_eq!(buf_mem.read_u64(addr_b), Ok(0x1112_1314_1516_1718));
        // Reading a third disjoint window evicts slot 0 (addr_a), refreshing it on next read.
        let _ = buf_mem.read_u64(two_pages.base + 512);
        assert_eq!(buf_mem.read_u64(addr_a), Ok(0xaaaa_bbbb_cccc_dddd));
        // Span starting before the unmapped guard page fails cleanly.
        assert!(!w.read_bytes(two_pages.base + two_pages.page - 4, &mut [0u8; 8]));
    }

    #[test]
    fn page_read_window_lookbehind_stays_within_page() {
        // Guard page immediately before a readable/writable page verifies lookbehind never
        // crosses below `page_start`.
        // SAFETY: `sysconf` has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        assert!(page >= MIN_PAGE_SIZE);
        // SAFETY: Anonymous private mapping of two pages: page 0 is PROT_NONE, page 1 is RW.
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
        let guard = p as u64;
        let data = guard + page;
        // SAFETY: Protect first page; fill second page with sentinel words.
        unsafe {
            assert_eq!(libc::mprotect(p, page as usize, libc::PROT_NONE), 0);
            (data as *mut u64).write(0x1111_2222_3333_4444);
            ((data + 8) as *mut u64).write(0x5555_6666_7777_8888);
            ((data + 56) as *mut u64).write(0xaaaa_bbbb_cccc_dddd);
            ((data + 64) as *mut u64).write(0x0102_0304_0506_0708);
        }

        let mut w = PageReadWindow::<128>::new();
        // Reading near start of page clamps lookbehind to `page_start` without faulting.
        assert_eq!(w.read_u64(data + 8), Some(0x5555_6666_7777_8888));
        assert_eq!(w.read_u64(data), Some(0x1111_2222_3333_4444));
        assert_eq!(w.read_u8(guard + page - 1), None);

        // Reading `data + 64` prefetches `data + 56`, so overwriting `data + 56` still yields
        // the cached word until `invalidate()` is called.
        w.invalidate();
        assert_eq!(w.read_u64(data + 64), Some(0x0102_0304_0506_0708));
        assert_eq!(w.read_cached_u64(data + 56), Some(0xaaaa_bbbb_cccc_dddd));
        assert_eq!(w.read_cached_u64(data + 200), None);
        // SAFETY: Exclusive access to our test mapping.
        unsafe { ((data + 56) as *mut u64).write(0xdead_beef_cafe_babe) };
        assert_eq!(w.read_cached_u64(data + 56), Some(0xaaaa_bbbb_cccc_dddd));
        assert_eq!(w.read_u64(data + 56), Some(0xaaaa_bbbb_cccc_dddd));
        w.invalidate();
        assert_eq!(w.read_u64(data + 56), Some(0xdead_beef_cafe_babe));

        // SAFETY: Unmaps exactly the mapping created above.
        unsafe { libc::munmap(p, 2 * page as usize) };
    }
}
