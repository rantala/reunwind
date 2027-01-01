// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Process-local dynamic registration list (libunwind-dynamic(3)).
use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering, fence};
use reunwind_core::{UnwDynInfoFormat, UnwindError};
use reunwind_os::mem_validate;

// libunwind-dynamic.h uses native unw_word_t fields in registered tables.
#[cfg(target_pointer_width = "64")]
type UnwWord = u64;
#[cfg(target_pointer_width = "32")]
type UnwWord = u32;
type UnwDynInfo = reunwind_core::UnwDynInfo<UnwWord>;
type UnwDynInfoList = reunwind_core::UnwDynInfoList<UnwWord>;

#[repr(transparent)]
struct SyncDynInfoList(UnsafeCell<UnwDynInfoList>);

// SAFETY: All mutations and traversals of `DYN_INFO_LIST` are synchronized via `DYN_INFO_LOCK`.
unsafe impl Sync for SyncDynInfoList {}

static NONEMPTY: AtomicBool = AtomicBool::new(false);

// Readers may unwind concurrently (nonblocking try-read). A writer needs exclusive access to
// unlink a descriptor before its caller can free the associated storage. Intentionally not reset
// across fork(); see docs/intended-behaviour.md.
const WRITER: usize = usize::MAX;
static DYN_INFO_LOCK: AtomicUsize = AtomicUsize::new(0);

static DYN_INFO_LIST: SyncDynInfoList = SyncDynInfoList(UnsafeCell::new(UnwDynInfoList {
    version: 1,
    generation: 0,
    first: core::ptr::null_mut(),
}));

#[inline]
fn dyn_lock_blocking() {
    while DYN_INFO_LOCK
        .compare_exchange_weak(0, WRITER, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline]
fn dyn_try_read() -> bool {
    let mut readers = DYN_INFO_LOCK.load(Ordering::Relaxed);
    while readers < WRITER - 1 {
        match DYN_INFO_LOCK.compare_exchange_weak(
            readers,
            readers + 1,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(current) => readers = current,
        }
    }
    false
}

/// Return the address of the list that this library's `_U_dyn_register` and `_U_dyn_cancel`
/// maintain (`_U_dyn_info_list_addr`, exported by `libunwind.so.11` only).
pub fn dyn_info_list_addr() -> UnwWord {
    DYN_INFO_LIST.0.get() as usize as UnwWord
}

/// The state of a registration list that cached rows depend on.
#[derive(Clone, Copy, Debug)]
pub struct DynListState {
    generation: u32,
    /// The list head, or zero for a version-1 list.
    first: u64,
}

impl DynListState {
    /// Our version-1 writer changes the generation on both sides of an update, so it alone
    /// identifies the list. libunwind's writer (version 0) advances it once, before it changes
    /// a link, and registers every entry at the head. Keep the head to notice when a
    /// registration completes after the generation was read.
    pub fn new(version: u32, generation: u32, first: u64) -> Self {
        Self {
            generation,
            first: if version == 1 { 0 } else { first },
        }
    }

    /// State of this library's own list.
    pub fn own() -> Self {
        Self::new(1, generation(), 0)
    }

    /// State of the list that the native local library owns.
    ///
    /// # Safety
    /// `list` must point to a process-lifetime `unw_dyn_info_list_t` of another library.
    pub unsafe fn shared(list: *const UnwDynInfoList) -> Self {
        // SAFETY: The caller keeps the aligned header live. Its version never changes, and a
        // version-1 writer publishes the generation atomically.
        unsafe {
            let version = (&raw const (*list).version).read();
            let generation = AtomicU32::from_ptr((&raw const (*list).generation).cast_mut());
            let generation = generation.load(Ordering::Acquire);
            let first = if version == 1 {
                core::ptr::null_mut()
            } else {
                AtomicPtr::from_ptr((&raw const (*list).first).cast_mut()).load(Ordering::Acquire)
            };
            Self::new(version, generation, first.addr() as u64)
        }
    }

    /// Whether a cancellation can complete without another change to the state.
    /// Rows of registered procedures must not be cached then.
    pub fn cancels_silently(self) -> bool {
        self.first != 0
    }

    /// Always differs when only the generation or only the head differs. When both do, the odd
    /// multiplier (2^64 divided by the golden ratio) spreads the generation over bits in which
    /// two pointers agree, so the changes do not cancel out in practice.
    pub(crate) fn key(self) -> u64 {
        u64::from(self.generation).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ self.first
    }
}

/// Current generation of this library's list.
pub fn generation() -> u32 {
    // SAFETY: The aligned field has static storage and every writer uses atomic accesses.
    unsafe { AtomicU32::from_ptr(&raw mut (*DYN_INFO_LIST.0.get()).generation) }
        .load(Ordering::Acquire)
}

/// Run `update` on this library's list under `DYN_INFO_LOCK`, with `generation` odd while the list
/// is being changed and advanced to the next even value afterwards.
///
/// The `generation` field of `unw_dyn_info_list_t` (`libunwind-dynamic.h`) changes with every
/// update so that readers outside the lock can tell the list changed under them. libunwind
/// advances it by one per update. Advancing it on both sides lets the lock-free readers
/// in `libunwind-x86_64.so.11` detect an update in progress.
fn update_dyn_list(update: impl FnOnce(&mut *mut UnwDynInfo)) {
    dyn_lock_blocking();
    let list = DYN_INFO_LIST.0.get();
    // SAFETY: `DYN_INFO_LOCK` is held, so this is the only writer of `DYN_INFO_LIST`; lock-free
    // readers only load from it. Atomic operations order the generation changes around
    // the update.
    unsafe {
        let generation = AtomicU32::from_ptr(&raw mut (*list).generation);
        generation.fetch_add(1, Ordering::AcqRel);
        fence(Ordering::Release);
        update(&mut (*list).first);
        NONEMPTY.store(!(*list).first.is_null(), Ordering::Release);
        fence(Ordering::Release);
        generation.fetch_add(1, Ordering::Release);
    }
    DYN_INFO_LOCK.store(0, Ordering::Release);
}

/// Register a dynamic unwind info descriptor (`_U_dyn_register(3)`).
///
/// Writers spin until active readers finish, including name copies. Never
/// call this from a signal handler (_U_dyn_register(3), _U_dyn_cancel(3)).
///
/// # Safety
///
/// `di` must be null or point to a valid `UnwDynInfo` that remains live until `_U_dyn_cancel`.
/// For a nonzero `name_ptr`, keep the NUL-terminated name readable and
/// unchanged until `_U_dyn_cancel` returns (libunwind-dynamic(3)).
pub unsafe fn dyn_register(di: *mut UnwDynInfo) {
    if di.is_null() {
        return;
    }
    update_dyn_list(|first| {
        let old_first = *first;
        // SAFETY: `di` is non-null and valid per the caller; `old_first` is a registered entry.
        unsafe {
            (*di).prev = core::ptr::null_mut();
            (*di).next = old_first;
            if !old_first.is_null() {
                (*old_first).prev = di;
            }
        }
        *first = di;
    });
}

/// Unregister a previously registered dynamic unwind info descriptor (`_U_dyn_cancel(3)`).
///
/// Writers spin until active readers finish, including name copies. Never
/// call this from a signal handler (_U_dyn_register(3), _U_dyn_cancel(3)).
///
/// # Safety
///
/// `di` must be null or point to an entry previously passed to [`dyn_register`].
pub unsafe fn dyn_cancel(di: *mut UnwDynInfo) {
    if di.is_null() {
        return;
    }
    update_dyn_list(|first| {
        // SAFETY: `di` is a registered entry per the caller, and its neighbours are registered
        // entries too.
        unsafe {
            let prev = (*di).prev;
            let next = (*di).next;
            if !prev.is_null() {
                (*prev).next = next;
            } else if *first == di {
                *first = next;
            }
            if !next.is_null() {
                (*next).prev = prev;
            }
            (*di).prev = core::ptr::null_mut();
            (*di).next = core::ptr::null_mut();
        }
    });
}

/// Detect cycles without a length limit, storage per entry or extra target reads.
/// Brent (1980), "An improved Monte Carlo factorization algorithm", §3,
/// Algorithm B. Compare each link with the checkpoint at the last power of two.
#[derive(Debug, Default)]
pub struct DynListWalk {
    checkpoint: u64,
    visited: u64,
}

impl DynListWalk {
    /// Stop at a null link or a repeated checkpoint.
    pub fn visit(&mut self, address: u64) -> bool {
        if address == 0 || address == self.checkpoint {
            return false;
        }
        let Some(count) = self.visited.checked_add(1) else {
            return false;
        };
        self.visited = count;
        if count.is_power_of_two() {
            self.checkpoint = address;
        }
        true
    }
}

/// Only a successful miss rules out a local registration. In particular,
/// a contended reader lock says nothing about coverage.
pub(crate) fn has_entry(ip: u64) -> Result<bool, UnwindError> {
    #[cfg(target_pointer_width = "32")]
    let Ok(ip) = UnwWord::try_from(ip) else {
        return Ok(false);
    };
    Ok(with_entry(ip, |_| ())?.is_some())
}

/// Inspect a matching live registration under the reader try-lock. Report contention
/// separately so a transient miss cannot populate the register-state cache.
/// The visitor must not call user code or reenter the registry.
pub fn with_entry<R>(
    ip: UnwWord,
    visit: impl FnOnce(&UnwDynInfo) -> R,
) -> Result<Option<R>, UnwindError> {
    if !NONEMPTY.load(Ordering::Acquire) {
        return Ok(None);
    }
    if !dyn_try_read() {
        return Err(UnwindError::Unspecified);
    }
    struct Unlock;
    impl Drop for Unlock {
        fn drop(&mut self) {
            DYN_INFO_LOCK.fetch_sub(1, Ordering::Release);
        }
    }
    let _guard = Unlock;
    // SAFETY: Writers cannot remove or change the list while this guard is held.
    let mut entry = unsafe { (*DYN_INFO_LIST.0.get()).first };
    let mut walk = DynListWalk::default();
    while walk.visit(entry.addr() as u64) {
        // SAFETY: The register/cancel contract keeps each linked descriptor alive.
        let di = unsafe { &*entry };
        if (di.start_ip..di.end_ip).contains(&ip) {
            return Ok(Some(visit(di)));
        }
        entry = di.next;
    }
    Ok(None)
}

/// Look up and copy a name before cancellation can free its storage.
///
/// # Safety
/// SAFETY: Supply writable outputs per unw_get_proc_name(3).
pub unsafe fn lookup_name(
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
) -> Result<Option<c_int>, UnwindError> {
    with_entry(ip, |entry| {
        // SAFETY: The guard prevents cancellation from returning, so the
        // registrant must keep the string live. Outputs are writable.
        unsafe { copy_name_impl(entry, ip, buf, buf_len, offp, true) }
    })
    .map(Option::flatten)
}

/// Copy from a snapshot of another library's list. The owner can cancel
/// the registration and unmap the string after the list walk.
///
/// # Safety
/// SAFETY: The caller supplies writable outputs per unw_get_proc_name(3).
pub unsafe fn copy_name(
    entry: &UnwDynInfo,
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
) -> Option<c_int> {
    // SAFETY: Probe every byte of the unpinned string through the kernel.
    unsafe { copy_name_impl(entry, ip, buf, buf_len, offp, false) }
}

// SAFETY: Outputs must be writable. For a pinned registration the name
// must remain readable and stable through its NUL (libunwind-dynamic(3)).
unsafe fn copy_name_impl(
    entry: &UnwDynInfo,
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
    pinned: bool,
) -> Option<c_int> {
    // SAFETY: `format` selects the active `unw_dyn_info_t` union member (`libunwind-dynamic.h`).
    let name_addr = unsafe {
        if entry.format == UnwDynInfoFormat::Dynamic as i32 {
            entry.u.pi.name_ptr
        } else if entry.format == UnwDynInfoFormat::Table as i32 {
            entry.u.ti.name_ptr
        } else {
            entry.u.rti.name_ptr
        }
    };
    if buf.is_null() || buf_len == 0 || buf_len > isize::MAX as usize || name_addr == 0 {
        return None;
    }

    #[allow(
        clippy::useless_conversion,
        reason = "native pointers are 32 or 64 bits"
    )]
    let name_addr = u64::from(name_addr);
    let cap = buf_len - 1;
    let mut len = 0usize;
    let mut readable = false;
    let complete = if !pinned && !cfg!(miri) {
        let mut chunk_buf = [0u8; 128];
        loop {
            let Some(addr) = name_addr.checked_add(len as u64) else {
                break false;
            };
            let space_left = cap - len;
            let remaining = space_left + 1;
            let Some(page_end) = (addr & !(mem_validate::MIN_PAGE_SIZE - 1))
                .checked_add(mem_validate::MIN_PAGE_SIZE)
            else {
                break false;
            };
            let page_avail = (page_end - addr) as usize;
            let chunk = remaining.min(chunk_buf.len()).min(page_avail);
            if !mem_validate::read(addr, &mut chunk_buf[..chunk]) {
                break false;
            }
            readable = true;
            let slice = &chunk_buf[..chunk];
            if let Some(pos) = slice.iter().position(|&b| b == 0) {
                let copy = pos.min(space_left);
                // SAFETY: `copy <= space_left`, `buf` holds `buf_len` writable bytes, and
                // `chunk_buf` is a disjoint stack buffer.
                unsafe {
                    core::ptr::copy_nonoverlapping(slice.as_ptr(), buf.cast::<u8>().add(len), copy);
                }
                len += copy;
                break pos <= space_left;
            }
            let copy = chunk.min(space_left);
            // SAFETY: `copy <= space_left`, `buf` holds `buf_len` writable bytes, and
            // `chunk_buf` is a disjoint stack buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(slice.as_ptr(), buf.cast::<u8>().add(len), copy);
            }
            len += copy;
            if chunk > space_left {
                break false;
            }
        }
    } else {
        loop {
            let Some(addr) = name_addr.checked_add(len as u64) else {
                break false;
            };
            // Probe the first byte on each page so even a missing terminator
            // before a guard page produces a truncated prefix. Direct reads
            // rely on the registrant keeping the name live until cancellation.
            let byte = if !pinned || len == 0 || addr.is_multiple_of(mem_validate::MIN_PAGE_SIZE) {
                let Some(byte) = mem_validate::read_u8(addr) else {
                    break false;
                };
                byte
            } else {
                // SAFETY: The pinned C string is live and no earlier byte was
                // NUL. A volatile byte load cannot widen past the terminator.
                unsafe { (addr as *const u8).read_volatile() }
            };
            readable = true;
            if byte == 0 || len == cap {
                break byte == 0;
            }
            // SAFETY: len < cap and the caller provides buf_len writable bytes.
            unsafe { buf.cast::<u8>().add(len).write(byte) };
            len += 1;
        }
    };
    // An empty or unreadable name lets the caller try ELF lookup, whatever
    // the buffer size. A one-byte output still reports a readable,
    // nonempty name as truncated.
    if !readable || (len == 0 && complete) {
        return None;
    }
    // SAFETY: The reserved terminator fits even in a one-byte buffer.
    unsafe { buf.add(len).write(0) };
    if !offp.is_null() {
        // SAFETY: `offp` validated non-null above.
        unsafe { *offp = ip.saturating_sub(entry.start_ip) };
    }
    Some(if complete {
        UnwindError::Success.to_c_return()
    } else {
        UnwindError::NoMem.to_c_return()
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn copy_name_initializes_only_the_c_string() {
        use core::mem::MaybeUninit;
        // A second string on the same page must not spill into unused output.
        static NAMES: &[u8] = b"jit\0next\0";
        // SAFETY: The zeroed descriptor has null links and a valid union representation.
        let mut entry: UnwDynInfo = unsafe { core::mem::zeroed() };
        entry.format = UnwDynInfoFormat::Dynamic as i32;
        entry.u.pi.name_ptr = NAMES.as_ptr() as UnwWord;
        let mut out = [MaybeUninit::<u8>::uninit(); 8];
        out[4..].fill(MaybeUninit::new(0xa5));
        // SAFETY: The name is live and out has eight writable bytes.
        let result = unsafe {
            copy_name(
                &entry,
                0,
                out.as_mut_ptr().cast(),
                out.len(),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(result, Some(0));
        // SAFETY: Success initialized the four-byte string, and the test initialized the tail.
        let bytes = out.map(|b| unsafe { b.assume_init() });
        assert_eq!(&bytes, b"jit\0\xa5\xa5\xa5\xa5");
    }

    #[test]
    fn simultaneous_readers_can_find_the_same_registration() {
        // SAFETY: All fields admit zero, including the null links and union storage.
        let mut entry: UnwDynInfo = unsafe { core::mem::zeroed() };
        entry.start_ip = 10;
        entry.end_ip = 20;
        // SAFETY: The record stays live and unmodified until cancellation below.
        unsafe { dyn_register(&raw mut entry) };
        let first = with_entry(12, |_| {
            std::thread::spawn(|| with_entry(12, |di| di.start_ip))
                .join()
                .unwrap()
        });
        // Model a signal interrupting a writer with the registration still linked.
        let mut contended = Ok(false);
        update_dyn_list(|_| contended = has_entry(12));
        // SAFETY: This test still owns the live registration.
        unsafe { dyn_cancel(&raw mut entry) };
        assert_eq!(contended, Err(UnwindError::Unspecified));
        assert_eq!(first, Ok(Some(Ok(Some(10)))));
        assert_eq!(with_entry(12, |_| ()), Ok(None));
    }

    #[test]
    fn copy_name_saturates_offset_below_start() {
        static NAME: &[u8] = b"dyn_name\0";
        // SAFETY: All fields admit zero, including the null links and union storage.
        let mut entry: UnwDynInfo = unsafe { core::mem::zeroed() };
        entry.format = UnwDynInfoFormat::Dynamic as i32;
        entry.start_ip = 20;
        entry.end_ip = 30;
        entry.u.pi.name_ptr = NAME.as_ptr() as UnwWord;
        let mut buf = [0u8; 32];
        let mut off: UnwWord = 999;
        // SAFETY: `buf`/`off` are writable and NAME is a readable C string.
        let rc = unsafe {
            copy_name(
                &entry,
                10,
                buf.as_mut_ptr().cast::<core::ffi::c_char>(),
                buf.len(),
                &raw mut off,
            )
        };
        assert_eq!(rc, Some(UnwindError::Success.to_c_return()));
        assert_eq!(&buf[..8], b"dyn_name");
        assert_eq!(off, 0, "ip below start_ip saturates instead of wrapping");
        // SAFETY: The same writable outputs and static C string remain live for this lookup.
        let rc = unsafe {
            copy_name(
                &entry,
                25,
                buf.as_mut_ptr().cast::<core::ffi::c_char>(),
                buf.len(),
                &raw mut off,
            )
        };
        assert_eq!(rc, Some(UnwindError::Success.to_c_return()));
        assert_eq!(off, 5);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls process_vm_readv")]
    fn copy_name_batched_handles_exact_truncation_empty_one_byte_and_pages() {
        // SAFETY: All fields admit zero, including null links and union storage.
        let mut entry: UnwDynInfo = unsafe { core::mem::zeroed() };
        entry.format = UnwDynInfoFormat::Dynamic as i32;

        static NAME: &[u8] = b"abcdef\0";
        entry.u.pi.name_ptr = NAME.as_ptr() as UnwWord;
        let mut buf = [0u8; 7];
        assert_eq!(
            // SAFETY: writable 7-byte buffer and live static string.
            unsafe {
                copy_name(
                    &entry,
                    0,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    core::ptr::null_mut(),
                )
            },
            Some(UnwindError::Success.to_c_return())
        );
        assert_eq!(&buf, b"abcdef\0");

        let mut trunc = [0u8; 4];
        assert_eq!(
            // SAFETY: writable 4-byte buffer and live static string.
            unsafe {
                copy_name(
                    &entry,
                    0,
                    trunc.as_mut_ptr().cast(),
                    trunc.len(),
                    core::ptr::null_mut(),
                )
            },
            Some(UnwindError::NoMem.to_c_return())
        );
        assert_eq!(&trunc, b"abc\0");

        let mut one = [0xffu8; 1];
        assert_eq!(
            // SAFETY: writable 1-byte buffer and live static string.
            unsafe {
                copy_name(
                    &entry,
                    0,
                    one.as_mut_ptr().cast(),
                    one.len(),
                    core::ptr::null_mut(),
                )
            },
            Some(UnwindError::NoMem.to_c_return())
        );
        assert_eq!(&one, b"\0");

        static EMPTY: &[u8] = b"\0";
        entry.u.pi.name_ptr = EMPTY.as_ptr() as UnwWord;
        assert_eq!(
            // SAFETY: writable 7-byte buffer and live empty string.
            unsafe {
                copy_name(
                    &entry,
                    0,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    core::ptr::null_mut(),
                )
            },
            None
        );

        #[cfg(not(miri))]
        {
            use core::ffi::{c_int, c_long, c_void};
            use reunwind_os::mmap_pool;

            // POSIX <unistd.h> / Linux sysconf(3) (30) and FreeBSD <unistd.h> (47);
            // PROT_NONE is 0 on both Linux and FreeBSD (<sys/mman.h>).
            const PROT_NONE: c_int = 0;
            const SC_PAGESIZE: c_int = if cfg!(target_os = "freebsd") { 47 } else { 30 };
            unsafe extern "C" {
                fn sysconf(name: c_int) -> c_long;
                fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
            }

            // SAFETY: sysconf accepts the page size selector.
            let page =
                usize::try_from(unsafe { sysconf(SC_PAGESIZE) }).expect("positive page size");
            let start = mmap_pool::alloc_bytes(3 * page).expect("three anonymous pages");
            // SAFETY: `start` is an initialized writable mapping of three pages. Both `copy_name`
            // calls pass a live `entry` whose `name_ptr` points at valid readable bytes (`cross`
            // spans two writable pages; `tail` stops at the `PROT_NONE` guard page) and writable
            // stack output buffers (`out`/`out2`) with accurate lengths and null `offp`.
            unsafe {
                let cross = start.add(page - 4);
                cross.copy_from_nonoverlapping(c"12345678".to_bytes_with_nul().as_ptr(), 9);
                entry.u.pi.name_ptr = cross as UnwWord;
                let mut out = [0u8; 16];
                assert_eq!(
                    copy_name(
                        &entry,
                        0,
                        out.as_mut_ptr().cast(),
                        out.len(),
                        core::ptr::null_mut(),
                    ),
                    Some(UnwindError::Success.to_c_return())
                );
                assert_eq!(&out[..9], b"12345678\0");

                let guard = start.add(2 * page);
                let tail = guard.sub(5);
                core::ptr::write_bytes(tail, b'x', 5);
                assert_eq!(mprotect(guard.cast(), page, PROT_NONE), 0);
                entry.u.pi.name_ptr = tail as UnwWord;
                let mut out2 = [0u8; 16];
                assert_eq!(
                    copy_name(
                        &entry,
                        0,
                        out2.as_mut_ptr().cast(),
                        out2.len(),
                        core::ptr::null_mut(),
                    ),
                    Some(UnwindError::NoMem.to_c_return())
                );
                assert_eq!(&out2[..6], b"xxxxx\0");
                mmap_pool::free_bytes(start, 3 * page);
            }
        }
    }
}
