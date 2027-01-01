// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Shared address-space management and callback-backed target memory.

use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void};
#[cfg(target_os = "linux")]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::Ordering;

use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};
use reunwind_os::mmap_pool::{alloc_zeroed, free_mapped};

use crate::abi::{
    CAbiWord, UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwFpreg, UnwIteratePhdrFunc,
    UnwProcInfo, UnwWord,
};

/// Standard little-endian marker (`__LITTLE_ENDIAN = 1234`, glibc `<endian.h>`).
const LITTLE_ENDIAN_BYTE_ORDER: c_int = 1234;
/// Standard big-endian marker (glibc `<endian.h>`).
const BIG_ENDIAN_BYTE_ORDER: c_int = 4321;

/// Allocate a remote address space.
///
/// # Safety
/// A non-null `acc` must point to a readable accessor table.
pub unsafe fn create_addr_space<const N: usize, W: CAbiWord, F: Copy>(
    acc: *mut UnwAccessors<N, W, F>,
    byteorder: c_int,
) -> UnwAddrSpacePtr<N, W, F> {
    // SAFETY: The caller guarantees that acc is null or a readable table.
    unsafe { create_addr_space_ordered(acc, byteorder, ByteOrder::Little) }
}

/// Mapped layout of a dynamically allocated remote address space and its trailing `.bss`-like
/// zero-initialized cache.
#[repr(C)]
struct RemoteSpace<const N: usize, W: CAbiWord, F: Copy> {
    space: UnwAddrSpace<N, W, F>,
    cache: crate::cache::RsCache,
}

/// Allocate an address space for a fixed-endian target. Zero selects the target default
/// (unw_create_addr_space(3)); explicit orders must match that architecture.
///
/// # Safety
/// A non-null `acc` must point to a readable accessor table.
pub unsafe fn create_addr_space_ordered<const N: usize, W: CAbiWord, F: Copy>(
    acc: *mut UnwAccessors<N, W, F>,
    byteorder: c_int,
    target_order: ByteOrder,
) -> UnwAddrSpacePtr<N, W, F> {
    let order = match target_order {
        ByteOrder::Little => LITTLE_ENDIAN_BYTE_ORDER,
        ByteOrder::Big => BIG_ENDIAN_BYTE_ORDER,
    };
    if acc.is_null() || (byteorder != 0 && byteorder != order) {
        return core::ptr::null_mut();
    }
    let Some(remote) = alloc_zeroed::<RemoteSpace<N, W, F>>() else {
        return core::ptr::null_mut();
    };
    // Initialize directly in the mapping. All-zero bytes are a valid `RsCache`, so the trailing
    // cache pages stay untouched until first use.
    // SAFETY: `acc` is readable and `remote` is fresh, aligned, zeroed storage for one `RemoteSpace`.
    unsafe {
        let space = &raw mut (*remote).space;
        let cache = &raw const (*remote).cache;
        UnwAddrSpace::init_remote_at(space, *acc, target_order, cache);
        space
    }
}

/// Release a remote address space.
///
/// # Safety
/// A non-null pointer must be a live address space with no remaining users.
pub unsafe fn destroy_addr_space<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
) {
    if as_ptr.is_null() {
        return;
    }
    // SAFETY: Caller passes a valid address space handle. Ownership is
    // established before reading `is_local`: a foreign space was allocated
    // by its owner, so leave its release to that owner (never unmap static
    // local storage either).
    unsafe {
        // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Leave a foreign
        // space to its owner.
        if UnwAddrSpace::is_own(as_ptr) && !(*as_ptr).is_local {
            free_mapped(as_ptr.cast::<RemoteSpace<N, W, F>>());
        }
    }
}

/// Flush the address space's register-state cache.
///
/// # Safety
/// A non-null pointer must be a live address space.
pub unsafe fn flush_cache<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    lo: W,
    hi: W,
) {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Skip a foreign
    // space's cache when no peer library routing context is supplied.
    //
    // SAFETY: The caller passes a valid address space. Flush only this
    // implementation's own cache.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return;
    }
    // SAFETY: Only the `rs_cache` field is borrowed,
    // shared; `RsCache::flush` just advances an atomic epoch, so it never blocks, even from a
    // signal handler that interrupted a cache lookup on this thread.
    let cache = unsafe { UnwAddrSpace::cache(as_ptr) };
    cache.flush(lo.into(), hi.into());
}

/// Forwarded flushes in progress, by thread ID. Lock-free, so signal handlers can use it.
///
/// It bounds the recursion of a peer library that sends the flush back to this one. Flushes on
/// other threads, and in handlers that interrupt a flush, are independent and must all reach
/// the peer. Intentionally not reset across `fork()`; see `docs/intended-behaviour.md`.
#[cfg(target_os = "linux")]
struct ActiveForwards([AtomicUsize; 32]);

#[cfg(target_os = "linux")]
impl ActiveForwards {
    /// Forwards that one thread can nest.
    const MAX_NESTED: usize = 4;

    const fn new() -> Self {
        Self([const { AtomicUsize::new(0) }; 32])
    }

    /// Register a forward on `thread`, a nonzero ID, or return `None` if it recurses too deeply.
    fn enter(&self, thread: usize) -> Option<ForwardGuard<'_>> {
        let nested = self
            .0
            .iter()
            .filter(|slot| slot.load(Ordering::Acquire) == thread)
            .count();
        if nested >= Self::MAX_NESTED {
            return None;
        }
        // Forward without a slot when all are busy: a lost flush leaves stale rows behind.
        Some(ForwardGuard(self.0.iter().find(|slot| {
            slot.compare_exchange(0, thread, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })))
    }
}

/// Releases the slot of a finished forward.
#[cfg(target_os = "linux")]
struct ForwardGuard<'a>(Option<&'a AtomicUsize>);

#[cfg(target_os = "linux")]
impl Drop for ForwardGuard<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.0 {
            slot.store(0, Ordering::Release);
        }
    }
}

/// Flush the address space's register-state cache, routing foreign address spaces
/// to the peer libunwind DSO (`libunwind-<arch>.so.11` or `libunwind.so.11`) when
/// mixed installs bind this library's `unw_flush_cache` first.
///
/// Async-signal-safe: resolves candidate peer DSOs live from `/proc/self/maps`
/// without locks or heap allocations, requires an executable mapping and a
/// readable non-null `*_local_addr_space` without [`crate::abi::ADDR_SPACE_MAGIC`],
/// declines forwarding when ownership is ambiguous across duplicate copies, and
/// bounds recursion through the peer.
///
/// # Safety
/// A non-null pointer must be a live address space whose owning library remains
/// loaded for the duration of the call.
#[allow(clippy::too_many_arguments)]
pub unsafe fn flush_cache_for_arch<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    lo: W,
    hi: W,
    self_fn: usize,
    generic_soname: &[u8],
    flush_sym: &[u8],
    generic_local_space_sym: &[u8],
    local_space_sym: &[u8],
) {
    if as_ptr.is_null() {
        return;
    }
    // SAFETY: The caller passes a valid address space.
    if unsafe { UnwAddrSpace::is_own(as_ptr) } {
        // SAFETY: Only `rs_cache` is borrowed shared; `flush` is atomic and lock-free.
        let cache = unsafe { UnwAddrSpace::cache(as_ptr) };
        cache.flush(lo.into(), hi.into());
        return;
    }
    #[cfg(target_os = "linux")]
    {
        static ACTIVE_FORWARDS: ActiveForwards = ActiveForwards::new();
        let Some(_guard) = ACTIVE_FORWARDS.enter(reunwind_os::thread_id()) else {
            return;
        };

        let key = as_ptr as usize;
        let magic_off = core::mem::offset_of!(UnwAddrSpace<N, W, F>, owner_magic) as u64;
        for (soname, space_sym) in [
            (generic_soname, generic_local_space_sym),
            (b"libunwind.so.11".as_slice(), local_space_sym),
        ] {
            let mut exact_match: Option<u64> = None;
            let mut unique_peer: Option<u64> = None;
            let mut peer_count = 0usize;

            reunwind_os::foreign_dso::for_each_dso_symbol_pair(
                self_fn,
                soname,
                flush_sym,
                space_sym,
                |flush_addr, space_var_addr| {
                    // Require a live, non-null, readable `*_local_addr_space` pointer that
                    // does NOT carry `ADDR_SPACE_MAGIC`. This rejects other reunwind copies
                    // (including cross-arch libraries with a null local space) and uninitialized
                    // mappings.
                    let mut ptr_bytes = [0u8; size_of::<usize>()];
                    if !reunwind_os::mem_validate::read(space_var_addr, &mut ptr_bytes) {
                        return;
                    }
                    let peer_space = usize::from_ne_bytes(ptr_bytes);
                    if peer_space == 0 {
                        return;
                    }
                    let Some(magic) = (peer_space as u64)
                        .checked_add(magic_off)
                        .and_then(reunwind_os::mem_validate::read_u64)
                    else {
                        return;
                    };
                    if magic == crate::abi::ADDR_SPACE_MAGIC {
                        return;
                    }
                    if peer_space == key {
                        exact_match = Some(flush_addr);
                    }
                    peer_count += 1;
                    if peer_count == 1 {
                        unique_peer = Some(flush_addr);
                    }
                },
            );

            let target_flush = exact_match.or(if peer_count == 1 { unique_peer } else { None });
            if let Some(flush_addr) = target_flush {
                let probe_addr = if cfg!(target_arch = "arm") {
                    flush_addr & !1
                } else {
                    flush_addr
                };
                // Re-probe the target code word immediately before calling.
                if reunwind_os::mem_validate::read_u32(probe_addr).is_none() {
                    return;
                }
                type FlushFn<const N: usize, W, F> =
                    unsafe extern "C" fn(UnwAddrSpacePtr<N, W, F>, W, W);
                // SAFETY: `flush_addr` was resolved from an executable mapping of the live
                // owning peer DSO's dynamic symbol table for `flush_sym` with the public
                // `unw_flush_cache` C ABI, and the caller keeps the owning library loaded
                // while `as_ptr` is live.
                let flush: FlushFn<N, W, F> =
                    unsafe { core::mem::transmute::<usize, FlushFn<N, W, F>>(flush_addr as usize) };
                // SAFETY: `as_ptr` is the caller's live foreign address space.
                unsafe { flush(as_ptr, lo, hi) };
                return;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (
        self_fn,
        generic_soname,
        flush_sym,
        generic_local_space_sym,
        local_space_sym,
    );
}

/// Return the address space's accessor table.
///
/// # Safety
/// A non-null pointer must be a live address space.
pub unsafe fn get_accessors<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
) -> *mut UnwAccessors<N, W, F> {
    if as_ptr.is_null() {
        return core::ptr::null_mut();
    }
    // No ownership check: the accessor table is the public prefix of every
    // implementation's space (`unw_get_accessors(3)`), and the generic
    // library's forwarding accessors deliberately read the base library's
    // table through here even when that base is a foreign implementation.
    // SAFETY: `as_ptr` was validated non-null above.
    unsafe { &raw mut (*as_ptr).accessors }
}

/// Configure register-state cache size (`unw_set_cache_size(3)`).
///
/// # Safety
///
/// `as_ptr` must be null or point to a valid `UnwAddrSpace`.
pub unsafe fn set_cache_size<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    size: usize,
    flag: c_int,
) -> c_int {
    if as_ptr.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // `unw_set_cache_size(3)`: "Flag is currently unused and must be 0." Reject other values
    // with `-UNW_EUNSPEC`, as libunwind does, so callers cannot come to rely on them.
    if flag != 0 {
        return UnwindError::Unspecified.to_c_return();
    }
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Return
    // -UNW_EINVAL for a foreign space.
    //
    // SAFETY: The caller passes a valid address space; a foreign owner's
    // cache size is set through its own `unw_set_cache_size`.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `as_ptr` is this implementation's own space. Only the `rs_cache` field is
    // borrowed, shared, and `RsCache` mutates solely through atomics and shard-locked cells.
    let cache = unsafe { UnwAddrSpace::cache(as_ptr) };
    match cache.set_size(size) {
        Ok(()) => UnwindError::Success.to_c_return(),
        Err(e) => e.to_c_return(),
    }
}

/// Register a custom `dl_iterate_phdr`-compatible iterator hook (`unw_set_iterate_phdr_function`).
///
/// # Safety
///
/// `as_ptr` must be null or point to a valid `UnwAddrSpace`.
pub unsafe fn set_iterate_phdr_function<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    func: UnwIteratePhdrFunc,
) {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Install no hook
    // in a foreign space.
    //
    // SAFETY: The caller passes a valid address space; a foreign owner's
    // iterator hook is installed through its own setter.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return;
    }
    let pointer = func.map_or(core::ptr::null_mut(), |f| f as *mut ());
    // SAFETY: Borrow only the synchronized fields of the caller's live address space.
    let (hook, cache) = unsafe { (&(*as_ptr).iterate_phdr_func, UnwAddrSpace::cache(as_ptr)) };
    if hook.swap(pointer, Ordering::AcqRel) != pointer {
        cache.flush(0, 0);
    }
}

/// Read the currently installed iterator without holding a lock across the callback.
///
/// # Safety
/// A non-null pointer must be a live address space. The caller that installed
/// the hook must keep its code live while it can be invoked.
pub unsafe fn iterate_phdr_function<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
) -> Option<reunwind_os::phdr::RawIteratePhdrFunc> {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Read no hook
    // from a foreign space.
    //
    // SAFETY: The caller guarantees a live address space; only this
    // implementation's own spaces carry a hook slot to read.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return None;
    }
    // SAFETY: The slot is atomic.
    let pointer = unsafe { (*as_ptr).iterate_phdr_func.load(Ordering::Acquire) };
    if pointer.is_null() {
        None
    } else {
        // SAFETY: Only a C unw_iterate_phdr_func_t is stored here. The OS layer
        // represents the callback's opaque dl_phdr_info pointer as void *.
        Some(unsafe {
            core::mem::transmute::<*mut (), reunwind_os::phdr::RawIteratePhdrFunc>(pointer)
        })
    }
}

/// Set caching policy on an address space (`unw_set_caching_policy(3)`).
///
/// Takes raw `c_int` at the C ABI boundary so unnamed enum values passed from C
/// cannot trigger Rust invalid-discriminant UB.
///
/// # Safety
///
/// `as_ptr` must be null or point to a valid `UnwAddrSpace`.
pub unsafe fn set_caching_policy<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    policy: c_int,
) -> c_int {
    if as_ptr.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Return
    // -UNW_EINVAL for a foreign space.
    //
    // SAFETY: The caller passes a valid address space; a foreign owner's
    // caching policy is set through its own `unw_set_caching_policy`.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `as_ptr` is this implementation's own space. Only the atomic
    // `caching_policy` and the internally synchronized `rs_cache` fields are borrowed, shared,
    // so threads unwinding through `as_ptr` concurrently never alias a `&mut`.
    let (cur_policy, cache) = unsafe { (&(*as_ptr).caching_policy, UnwAddrSpace::cache(as_ptr)) };
    // Store the policy before flushing: `fetch_frame_cfi` snapshots the epoch before reading
    // the policy, so a lookup that read the old policy started under the old epoch and its
    // insert is discarded.
    if cur_policy.swap(policy, Ordering::Relaxed) != policy {
        cache.flush(0, 0);
    }
    UnwindError::Success.to_c_return()
}

/// Fetch procedure info for an arbitrary `ip` (`unw_get_proc_info_by_ip`).
///
/// # Safety
///
/// `as_ptr` and `pip` must be valid pointers.
pub unsafe fn get_proc_info_by_ip<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    pip: *mut UnwProcInfo<W>,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forward the caller's live space, argument and writable output.
    unsafe {
        get_proc_info_by_ip_with(
            as_ptr,
            ip,
            pip,
            arg,
            crate::dwarf::dwarf_search_unwind_table,
        )
    }
}

/// Look up metadata with the backend's registration table search.
///
/// # Safety
/// SAFETY: The caller must supply a live address space, argument and
/// writable output. The search must obey remote_proc_info's contract.
pub unsafe fn get_proc_info_by_ip_with<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    pip: *mut UnwProcInfo<W>,
    arg: *mut c_void,
    search: crate::dwarf::TableSearch<N, W, F>,
) -> c_int {
    if as_ptr.is_null() || pip.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `as_ptr` validated non-null.
    let acc = unsafe { (*as_ptr).accessors };
    // SAFETY: The caller supplies a live address space and argument, and
    // the DWARF search reads the registration through target accessors.
    match unsafe { crate::dwarf::remote_proc_info(as_ptr, ip, 0, arg, search) } {
        Ok(Some(info)) => {
            // SAFETY: The caller supplies one writable procedure record.
            unsafe { pip.write(info) };
            return 0;
        }
        Ok(None) => {}
        Err(e) => return e.to_c_return(),
    }
    let find_pi = match acc.find_proc_info {
        Some(f) => f,
        None => return UnwindError::NoInfo.to_c_return(),
    };
    // SAFETY: Invokes caller callback with valid `pip`.
    // Pass the callback's return through verbatim, positive codes included.
    unsafe { find_pi(as_ptr, ip, pip, 0, arg) }
}

/// Common prologue of the name and filename lookups: reject an empty buffer, which cannot hold
/// even the NUL terminator, with the truncation error (`-UNW_ENOMEM`,
/// `unw_get_proc_name_by_ip(3)` ERRORS) before touching `buf`, `offp` or any accessor. Otherwise
/// store an empty string first, so a failed lookup still leaves `buf` a valid C string, as
/// libunwind's `unw_get_proc_name_by_ip()` and `unw_get_elf_filename_by_ip()` do.
///
/// # Safety
///
/// When `len > 0`, `buf` must be valid for writing `len` bytes.
unsafe fn start_name_lookup(buf: *mut c_char, len: usize) -> Option<c_int> {
    // DEVIATION(empty-name-buffer, unw_get_proc_name_by_ip man page): Guard both
    // by-IP lookups before initializing the output or dispatching to an accessor.
    if len == 0 {
        return Some(UnwindError::NoMem.to_c_return());
    }
    if buf.is_null() {
        return Some(UnwindError::Invalid.to_c_return());
    }
    // SAFETY: `buf` holds at least `len >= 1` writable bytes per the caller.
    unsafe { *buf = 0 };
    None
}

/// Resolve procedure name for an arbitrary `ip` (`unw_get_proc_name_by_ip(3)`).
///
/// # Safety
///
/// `as_ptr` and `buf` (when `len > 0`) must be valid pointers.
pub unsafe fn get_proc_name_by_ip<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    buf: *mut c_char,
    len: usize,
    offp: *mut W,
    arg: *mut c_void,
) -> c_int {
    if as_ptr.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: Caller supplies `(buf, len)`.
    if let Some(rc) = unsafe { start_name_lookup(buf, len) } {
        return rc;
    }
    // A remote JIT registration resolves before the optional static
    // callback, mirroring the local lookup order (registered name first,
    // then the address space's own name source).
    // DEVIATION(remote-dyn-names, unw_get_proc_name_by_ip man page): Name
    // remote registrations of every format, and fall back to the
    // get_proc_name accessor after an unreadable or cancelled registered
    // name. The pin names only remote DYNAMIC registrations, skipping
    // TABLE and REMOTE_TABLE ones to the accessor or -UNW_ENOINFO, and
    // returns -UNW_EINVAL with junk in the buffer for an unreadable
    // DYNAMIC name. Interop impact: a JIT that registers tables is named.
    // Why: libunwind-dynamic(3) gives every format a name_ptr, and a
    // registration whose name cannot be read names no procedure, so the
    // address space's own source still applies. Measured on x86-64
    // against libunwind (commit 7980a47f).
    //
    // SAFETY: The caller supplies a live address space, the `(buf, len)`
    // validated above, and an optional writable offset.
    match unsafe { crate::dwarf::remote_dyn_proc_name(as_ptr, ip, buf, len, offp, arg) } {
        Ok(Some(rc)) => return rc,
        Ok(None) => {}
        Err(error) => {
            // Partial bytes may have been copied before a stop; restore the
            // empty-string guarantee.
            // SAFETY: `buf` holds at least one writable byte (start_name_lookup).
            unsafe { *buf = 0 };
            return error.to_c_return();
        }
    }
    // A discarded attempt may have copied name bytes before its
    // generation check failed; keep the empty-string guarantee.
    // SAFETY: `buf` holds at least one writable byte (start_name_lookup).
    unsafe { *buf = 0 };
    // SAFETY: `as_ptr` validated non-null above; the accessor table is the
    // public prefix of every implementation's space.
    let acc = unsafe { (*as_ptr).accessors };
    let Some(f) = acc.get_proc_name else {
        return UnwindError::NoInfo.to_c_return();
    };
    // SAFETY: Invokes address-space `get_proc_name` callback.
    unsafe { f(as_ptr, ip, buf, len, offp, arg) }
}

/// Resolve ELF filename and offset for an arbitrary `ip` (`unw_get_elf_filename_by_ip(3)`).
///
/// # Safety
///
/// `as_ptr` and `buf` (when `len > 0`) must be valid pointers.
pub unsafe fn get_elf_filename_by_ip<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    buf: *mut c_char,
    len: usize,
    offp: *mut W,
    arg: *mut c_void,
) -> c_int {
    if as_ptr.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: Caller supplies `(buf, len)`.
    if let Some(rc) = unsafe { start_name_lookup(buf, len) } {
        return rc;
    }
    // SAFETY: `as_ptr` validated non-null above.
    let acc = unsafe { (*as_ptr).accessors };
    let Some(f) = acc.get_elf_filename else {
        return UnwindError::NoInfo.to_c_return();
    };
    // SAFETY: Invokes address-space `get_elf_filename` callback.
    unsafe { f(as_ptr, ip, buf, len, offp, arg) }
}

/// Convert the failing status of a memory read that left `word`.
///
/// unw_create_addr_space(3): only zero is success. Linux perf (`tools/perf/util/unwind-libunwind.c`)
/// clears the word and returns 1 for an address outside the recorded stack and files.
pub fn read_error(rc: c_int, word: u64, default: UnwindError) -> UnwindError {
    if rc == 1 && word == 0 {
        return UnwindError::OutsideSample;
    }
    UnwindError::from_c_code(rc).unwrap_or(default)
}

/// `errno(3)` value that Linux perf's callbacks return negated. It is no libunwind error code.
const EINVAL: c_int = 22;

/// Convert the failing status of an `access_reg` callback.
pub fn register_error(rc: c_int) -> UnwindError {
    // DEVIATION(step-without-sampled-register, unw_step man page): Return 0 from unw_step when
    // access_reg returns -EINVAL for a register that the walk needs. Linux perf does so for a
    // register that is not in the recording. perf record leaves out VG, for example, on an SVE
    // machine without a hardware cycle counter. perf drops every frame of a walk that ends with
    // an error.
    // Why: libunwind's AArch64 unw_step (commit 80cf9885) returns the callback's status.
    if rc == -EINVAL {
        return UnwindError::RegisterNotSampled;
    }
    UnwindError::from_c_code(rc).unwrap_or(UnwindError::BadReg)
}

/// Convert the failing status of a `find_proc_info` callback.
pub fn lookup_error(rc: c_int) -> UnwindError {
    // DEVIATION(step-into-unmapped-code, unw_step man page): Return 0 from unw_step when
    // find_proc_info returns -EINVAL. That is no libunwind error code. Linux perf uses it for
    // an address in no recorded mapping. libunwind returns it from unw_step, and perf then
    // drops the frames before it too. perf sees it for the caller of a function with a pending
    // uretprobe: the return address is the first byte of the `[uprobes]` mapping, and the
    // lookup of a return address is for the byte before.
    // Why: libunwind's dwarf_step (commit 80cf9885) returns every lookup error, and unw_step
    // only handles -UNW_ENOINFO.
    if rc == -EINVAL {
        return UnwindError::OutsideSample;
    }
    UnwindError::from_c_code(rc).unwrap_or(UnwindError::Unspecified)
}

/// Convert the error of a floating-point register read for a DWARF register rule.
pub fn fp_rule_error(error: UnwindError) -> UnwindError {
    // DEVIATION(step-without-fp-registers, unw_step man page): Return 0 from unw_step when
    // access_fpreg refuses a register that a rule names with -UNW_EINVAL. Linux perf's callback
    // always does. perf drops every frame of a walk that ends with an error.
    // Why: libunwind's AArch64 dwarf_step (commit 80cf9885) fails for a return address in a vector
    // register, and unw_step passes the error on. On Arm, unw_step goes on to its fallbacks and
    // returns 0 when they fail.
    match error {
        UnwindError::Invalid => UnwindError::NoFpRegisters,
        error => error,
    }
}

/// Convert an accessor's status. unw_create_addr_space(3): only zero is success.
pub fn accessor_result(rc: c_int) -> Result<(), UnwindError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::Unspecified))
    }
}

/// Safe `MemoryAccess` adapter backed by `unw_accessors_t::access_mem`,
/// with a 1-word aligned read cache to avoid redundant FFI callbacks during byte-wise DWARF parsing.
#[derive(Debug)]
pub struct AccessorMemory<const N: usize, W: CAbiWord = UnwWord, F: Copy = UnwFpreg> {
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    access_mem:
        unsafe extern "C" fn(UnwAddrSpacePtr<N, W, F>, W, *mut W, c_int, *mut c_void) -> c_int,
    arg: *mut c_void,
    cached_word: Cell<Option<(u64, u64)>>,
    byte_order: ByteOrder,
}

impl<const N: usize, W: CAbiWord, F: Copy> AccessorMemory<N, W, F> {
    const WORD_SIZE: u64 = size_of::<W>() as u64;
    const WORD_MASK: u64 = Self::WORD_SIZE - 1;

    /// Construct a memory reader from an `UnwAddrSpacePtr` and caller `arg`.
    ///
    /// # Safety
    ///
    /// `as_ptr` must point to a live address space whose memory accessor accepts `arg`.
    /// The handle, callback, and argument must remain valid while the reader is used.
    pub unsafe fn from_addr_space(
        as_ptr: UnwAddrSpacePtr<N, W, F>,
        arg: *mut c_void,
    ) -> Result<Self, UnwindError> {
        if as_ptr.is_null() {
            return Err(UnwindError::Invalid);
        }
        // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Read no
        // target memory through a foreign space.
        // The target byte order below is a private field: a foreign space
        // stores other data there, so its memory can only be read by its
        // owner's implementation.
        //
        // SAFETY: Caller guarantees `as_ptr` points to a valid address space.
        if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: `as_ptr` is this implementation's own space.
        let access_mem = unsafe { (*as_ptr).accessors.access_mem }.ok_or(UnwindError::Invalid)?;
        // SAFETY: Byte order is immutable for the life of the caller’s address space.
        let byte_order = unsafe { (*as_ptr).byte_order };
        Ok(Self {
            byte_order,
            as_ptr,
            access_mem,
            arg,
            cached_word: Cell::new(None),
        })
    }

    #[inline]
    fn read_raw_word(&self, addr: u64) -> Result<u64, UnwindError> {
        // A 32-bit callback cannot read a word that crosses the target's address limit.
        if W::MAX_ADDRESS < u64::MAX && addr > W::MAX_ADDRESS - Self::WORD_MASK {
            return Err(UnwindError::Invalid);
        }
        let mut word = W::from_u64(W::MAX_ADDRESS);
        // SAFETY: Invokes caller-supplied `access_mem` callback with a valid writable pointer.
        let rc =
            unsafe { (self.access_mem)(self.as_ptr, W::from_u64(addr), &mut word, 0, self.arg) };
        // Never cache the word of a short read.
        if rc != 0 {
            Err(read_error(rc, word.into(), UnwindError::Unspecified))
        } else {
            Ok(word.into())
        }
    }

    #[inline]
    fn read_aligned_word(&self, aligned_addr: u64) -> Result<u64, UnwindError> {
        if let Some((cached_addr, cached_val)) = self.cached_word.get()
            && cached_addr == aligned_addr
        {
            return Ok(cached_val);
        }
        let val = self.read_raw_word(aligned_addr)?;
        self.cached_word.set(Some((aligned_addr, val)));
        Ok(val)
    }

    fn write_raw_word(&self, addr: u64, value: u64) -> c_int {
        let mut word = W::from_u64(value);
        // SAFETY: Invokes caller-supplied `access_mem` callback with a valid pointer.
        unsafe { (self.access_mem)(self.as_ptr, W::from_u64(addr), &mut word, 1, self.arg) }
    }

    /// Store a target word and return the callback's status. unw_create_addr_space(3)
    /// passes aligned words, so an unaligned one updates its bytes in the two words that
    /// hold it. A failure to store the second puts the first back.
    pub fn write_word(&self, addr: u64, value: W) -> c_int {
        self.cached_word.set(None);
        if addr > W::MAX_ADDRESS - Self::WORD_MASK {
            return UnwindError::Invalid.to_c_return();
        }
        let value: u64 = value.into();
        let low = addr & !Self::WORD_MASK;
        if addr == low {
            return self.write_raw_word(addr, value);
        }
        let high = low + Self::WORD_SIZE;
        let (first, second) = match (self.read_raw_word(low), self.read_raw_word(high)) {
            (Ok(first), Ok(second)) => (first, second),
            (Err(error), _) | (_, Err(error)) => return error.to_c_return(),
        };
        // The callback exchanges integers. `shift` counts the bits of the first word
        // that keep their value, and `rest` those it takes from `value`.
        let shift = (addr - low) * 8;
        let rest = Self::WORD_SIZE * 8 - shift;
        let (new_first, new_second) = match self.byte_order {
            ByteOrder::Little => (
                (first & !(u64::MAX << shift)) | (value << shift),
                ((second >> shift) << shift) | (value >> rest),
            ),
            ByteOrder::Big => (
                ((first >> rest) << rest) | (value >> shift),
                (second & !(u64::MAX << rest)) | (value << rest),
            ),
        };
        let rc = self.write_raw_word(low, new_first);
        if rc != 0 {
            return rc;
        }
        let rc = self.write_raw_word(high, new_second);
        if rc != 0 {
            self.write_raw_word(low, first);
        }
        rc
    }
}

impl<const N: usize, W: CAbiWord, F: Copy> MemoryAccess for AccessorMemory<N, W, F> {
    fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        let aligned = addr & !Self::WORD_MASK;
        // unw_create_addr_space(3): the callback supplies an integer in host byte order.
        let byte = |word: u64, index: u64| {
            let position = match self.byte_order {
                ByteOrder::Little => index,
                ByteOrder::Big => Self::WORD_MASK - index,
            };
            (word >> (position * 8)) as u8
        };
        // A failed word is authoritative, including an explicit stop.
        // Retrying at addr would request different, possibly unmapped bytes.
        Ok(byte(self.read_aligned_word(aligned)?, addr - aligned))
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        let mut b = [0u8; 2];
        self.read_bytes(addr, &mut b)?;
        self.byte_order.u16(&b, 0).ok_or(UnwindError::Invalid)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        let mut b = [0u8; 4];
        self.read_bytes(addr, &mut b)?;
        self.byte_order.u32(&b, 0).ok_or(UnwindError::Invalid)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        if Self::WORD_SIZE == size_of::<u64>() as u64 && addr & Self::WORD_MASK == 0 {
            return self.read_aligned_word(addr);
        }
        let mut b = [0u8; 8];
        self.read_bytes(addr, &mut b)?;
        self.byte_order.u64(&b, 0).ok_or(UnwindError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn active_forwards_stop_only_deep_recursion() {
        let active = ActiveForwards::new();
        let nested: [_; ActiveForwards::MAX_NESTED] =
            core::array::from_fn(|_| active.enter(1).unwrap());
        assert!(active.enter(1).is_none());
        // Another thread is not affected, and a finished forward frees its slot.
        assert!(active.enter(2).is_some());
        drop(nested);
        assert!(active.enter(1).is_some());
        // With every slot busy, further threads still forward.
        let busy: [_; 32] = core::array::from_fn(|i| active.enter(i + 1).unwrap());
        assert!(active.enter(33).unwrap().0.is_none());
        drop(busy);
        assert!(
            active
                .0
                .iter()
                .all(|slot| slot.load(Ordering::Relaxed) == 0)
        );
    }

    #[test]
    fn a_short_perf_read_ends_the_walk() {
        assert_eq!(
            read_error(1, 0, UnwindError::Invalid),
            UnwindError::OutsideSample
        );
        // The callback left the word alone, or reports another error.
        assert_eq!(
            read_error(1, 5, UnwindError::Invalid),
            UnwindError::Unspecified
        );
        assert_eq!(
            read_error(-1, 0, UnwindError::Invalid),
            UnwindError::Unspecified
        );
        assert_eq!(
            read_error(99, 0, UnwindError::Invalid),
            UnwindError::Invalid
        );
        assert_eq!(UnwindError::OutsideSample.to_c_return(), -1);
        // perf's -EINVAL for an address in no mapping, and libunwind's own codes.
        assert_eq!(lookup_error(-22), UnwindError::OutsideSample);
        assert_eq!(lookup_error(-10), UnwindError::NoInfo);
        assert_eq!(lookup_error(-8), UnwindError::Invalid);
        assert_eq!(lookup_error(1), UnwindError::Unspecified);
        assert_eq!(register_error(-22), UnwindError::RegisterNotSampled);
        assert_eq!(register_error(-22).to_c_return(), -3);
        assert_eq!(register_error(-5), UnwindError::StopUnwind);
        assert_eq!(register_error(99), UnwindError::BadReg);

        let step = |error| crate::step_trace::traced("test", &mut (), |()| 0, |()| Err(error));
        assert_eq!(step(UnwindError::OutsideSample), Ok(false));
        assert_eq!(step(register_error(-22)), Ok(false));
        let refused = fp_rule_error(UnwindError::Invalid);
        assert_eq!(step(refused), Ok(false));
        assert_eq!(refused.to_c_return(), UnwindError::Invalid.to_c_return());
        assert_eq!(fp_rule_error(UnwindError::BadReg), UnwindError::BadReg);
        assert_eq!(
            step(UnwindError::Unspecified),
            Err(UnwindError::Unspecified)
        );
    }

    #[test]
    fn failed_word_reads_never_retry_at_byte_addresses() {
        struct Log {
            calls: [u64; 4],
            count: usize,
        }
        // SAFETY: The test passes a writable word and a live exclusive log.
        unsafe extern "C" fn record<W: CAbiWord>(
            _: UnwAddrSpacePtr<1, W>,
            addr: W,
            value: *mut W,
            _: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Each synchronous invocation gets exclusive outputs.
            let log = unsafe { &mut *arg.cast::<Log>() };
            let addr = addr.into();
            if let Some(slot) = log.calls.get_mut(log.count) {
                *slot = addr;
            }
            log.count += 1;
            if addr == 0x1000 {
                return UnwindError::StopUnwind.to_c_return();
            }
            // SAFETY: This is the caller's writable word.
            unsafe { *value = W::default() };
            0
        }

        fn check<W: CAbiWord>() {
            let mut accessors = UnwAccessors::empty();
            accessors.access_mem = Some(record::<W>);
            static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
            let mut space = UnwAddrSpace::new_remote(accessors, ByteOrder::Little, &CACHE);
            let mut log = Log {
                calls: [0; 4],
                count: 0,
            };
            // SAFETY: Both space and log remain live until the last read.
            let mem = unsafe {
                AccessorMemory::from_addr_space(&mut space, (&raw mut log).cast()).unwrap()
            };
            assert_eq!(mem.read_u8(0x1001), Err(UnwindError::StopUnwind));
            assert_eq!(mem.read_u32(0xfff), Err(UnwindError::StopUnwind));
            assert_eq!(log.count, 3);
            assert_eq!(
                log.calls,
                [0x1000, 0x1000 - size_of::<W>() as u64, 0x1000, 0]
            );
        }
        check::<u32>();
        check::<u64>();
    }

    #[test]
    fn unaligned_words_are_written_through_aligned_accesses() {
        const BASE: u64 = 0x1000;
        struct Target {
            bytes: [u8; 24],
            order: ByteOrder,
            reject: Option<u64>,
        }
        // SAFETY: The test passes a valid word and a live exclusive target.
        unsafe extern "C" fn access_mem<W: CAbiWord>(
            _: UnwAddrSpacePtr<1, W>,
            addr: W,
            value: *mut W,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Each synchronous invocation gets exclusive outputs.
            let target = unsafe { &mut *arg.cast::<Target>() };
            let size = size_of::<W>();
            let addr = addr.into();
            assert_eq!(addr % size as u64, 0);
            if write != 0 && target.reject == Some(addr) {
                return UnwindError::ReadOnlyReg.to_c_return();
            }
            let start = (addr - BASE) as usize;
            let Some(slot) = target.bytes.get_mut(start..start + size) else {
                return UnwindError::Invalid.to_c_return();
            };
            // The byte at position i of the word in target memory.
            let shift = |i: usize| match target.order {
                ByteOrder::Little => i * 8,
                ByteOrder::Big => (size - 1 - i) * 8,
            };
            if write != 0 {
                // SAFETY: The caller supplies an initialized word.
                let word: u64 = unsafe { *value }.into();
                for (i, byte) in slot.iter_mut().enumerate() {
                    *byte = (word >> shift(i)) as u8;
                }
            } else {
                let word = slot
                    .iter()
                    .enumerate()
                    .fold(0, |word, (i, byte)| word | u64::from(*byte) << shift(i));
                // SAFETY: This is the caller's writable word.
                unsafe { *value = W::from_u64(word) };
            }
            0
        }

        fn check<W: CAbiWord>(order: ByteOrder) {
            let size = size_of::<W>();
            let filler: [u8; 24] = core::array::from_fn(|i| i as u8);
            let value = W::from_u64(0xf1e2_d3c4_b5a6_9788);
            let word: u64 = value.into();
            let mut accessors = UnwAccessors::empty();
            accessors.access_mem = Some(access_mem::<W>);
            static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
            let mut space = UnwAddrSpace::new_remote(accessors, order, &CACHE);
            for offset in 0..=size {
                for reject in [None, Some(BASE), Some(BASE + size as u64)] {
                    let mut target = Target {
                        bytes: filler,
                        order,
                        reject,
                    };
                    // SAFETY: Both space and target remain live until the write returns.
                    let mem = unsafe {
                        AccessorMemory::from_addr_space(&mut space, (&raw mut target).cast())
                            .unwrap()
                    };
                    let rc = mem.write_word(BASE + offset as u64, value);
                    let touched = |addr: u64| {
                        let start = (addr - BASE) as usize;
                        offset < start + size && start < offset + size
                    };
                    let mut expected = filler;
                    if reject.is_some_and(touched) {
                        assert_eq!(rc, UnwindError::ReadOnlyReg.to_c_return());
                    } else {
                        assert_eq!(rc, 0);
                        for i in 0..size {
                            let shift = match order {
                                ByteOrder::Little => i,
                                ByteOrder::Big => size - 1 - i,
                            };
                            expected[offset + i] = (word >> (shift * 8)) as u8;
                        }
                    }
                    assert_eq!(target.bytes, expected, "{order:?} {offset} {reject:?}");
                }
            }
            let mut target = Target {
                bytes: filler,
                order,
                reject: None,
            };
            // SAFETY: Both space and target remain live until the write returns.
            let mem = unsafe {
                AccessorMemory::from_addr_space(&mut space, (&raw mut target).cast()).unwrap()
            };
            // Past the mapping or the address limit, before any byte changes.
            for addr in [BASE + 24 - size as u64 + 1, W::MAX_ADDRESS] {
                assert_eq!(
                    mem.write_word(addr, value),
                    UnwindError::Invalid.to_c_return()
                );
            }
            if W::MAX_ADDRESS < u64::MAX {
                let mut called = false;
                unsafe extern "C" fn panic_on_call<W: CAbiWord>(
                    _as_ptr: UnwAddrSpacePtr<1, W>,
                    _addr: W,
                    _word: *mut W,
                    _write: c_int,
                    arg: *mut c_void,
                ) -> c_int {
                    // SAFETY: Test passes `&mut called`.
                    unsafe { *arg.cast::<bool>() = true };
                    0
                }
                let mut acc = UnwAccessors::<1, W>::empty();
                acc.access_mem = Some(panic_on_call::<W>);
                static GUARD_CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
                let mut guard_space = UnwAddrSpace::new_local(acc, &GUARD_CACHE);
                guard_space.byte_order = order;
                // SAFETY: `guard_space` and `called` stay live through `write_word`.
                let guard_mem = unsafe {
                    AccessorMemory::from_addr_space(&mut guard_space, (&raw mut called).cast())
                        .unwrap()
                };
                assert_eq!(
                    guard_mem.write_word(W::MAX_ADDRESS + 1, value),
                    UnwindError::Invalid.to_c_return()
                );
                assert!(!called);
            }
            assert_eq!(target.bytes, filler);
        }
        for order in [ByteOrder::Little, ByteOrder::Big] {
            check::<u32>(order);
            check::<u64>(order);
        }
    }

    #[test]
    fn reads_32_bit_callback_words_without_wrapping_target_addresses() {
        unsafe extern "C" fn access_mem(
            _as_ptr: UnwAddrSpacePtr<1, u32>,
            addr: u32,
            value: *mut u32,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: The FFI caller supplies a writable word and the live call counter.
            unsafe {
                let calls = &*arg.cast::<Cell<u32>>();
                calls.set(calls.get() + 1);
                let word = match addr {
                    0xffff_fff8 => 0x0403_0201,
                    0xffff_fffc => 0x0807_0605,
                    _ => return UnwindError::Invalid.to_c_return(),
                };
                if write != 0 {
                    return UnwindError::Invalid.to_c_return();
                }
                *value = word;
            }
            0
        }

        let mut accessors = UnwAccessors::empty();
        accessors.access_mem = Some(access_mem);
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::new_remote(accessors, ByteOrder::Little, &CACHE);
        let mut calls = Cell::new(0);
        // SAFETY: The address space and callback counter remain live for all reads.
        let memory = unsafe {
            AccessorMemory::from_addr_space(&mut space, (&raw mut calls).cast::<c_void>()).unwrap()
        };
        assert_eq!(memory.read_u64(0xffff_fff8), Ok(0x0807_0605_0403_0201));
        assert_eq!(calls.get(), 2);
        assert_eq!(memory.read_u8(0xffff_ffff), Ok(8));
        assert_eq!(calls.get(), 2);
        assert_eq!(memory.read_u8(0x1_0000_0000), Err(UnwindError::Invalid));
        assert_eq!(memory.read_u16(0xffff_ffff), Err(UnwindError::Invalid));
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn name_lookup_rejects_null_buffer_with_positive_len() {
        let mut accessors = UnwAccessors::empty();
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::new_remote(accessors, ByteOrder::Little, &CACHE);
        let _ = &mut accessors;
        // SAFETY: `space` is live; the null buffer must be rejected before any callback.
        let rc = unsafe {
            get_proc_name_by_ip::<1, UnwWord, UnwFpreg>(
                &mut space,
                0x1000,
                core::ptr::null_mut(),
                16,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, UnwindError::Invalid.to_c_return());
    }

    #[test]
    fn proc_info_by_ip_passes_positive_callback_rc_through() {
        unsafe extern "C" fn find_pi(
            _as_ptr: UnwAddrSpacePtr<1>,
            _ip: UnwWord,
            _pip: *mut UnwProcInfo,
            _need: c_int,
            _arg: *mut c_void,
        ) -> c_int {
            7
        }
        let mut accessors = UnwAccessors::empty();
        accessors.find_proc_info = Some(find_pi);
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::new_remote(accessors, ByteOrder::Little, &CACHE);
        // SAFETY: All fields admit zero (integers, null pointer, POD extra).
        let mut pi: UnwProcInfo = unsafe { core::mem::zeroed() };
        // SAFETY: `space` and `pi` are live for the call.
        let rc = unsafe {
            get_proc_info_by_ip::<1, UnwWord, UnwFpreg>(
                &mut space,
                0x1000,
                &raw mut pi,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 7);
    }

    #[test]
    fn set_cache_size_rejects_requests_above_capacity_on_local_and_remote_spaces() {
        use crate::cache::RS_CACHE_ENTRIES;
        use reunwind_dwarf::CfiRegState;

        let mut acc = UnwAccessors::<1, UnwWord, UnwFpreg>::empty();
        for is_local in [true, false] {
            let mut local_space;
            let space = if is_local {
                static LOCAL_CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
                local_space = UnwAddrSpace::new_local(acc, &LOCAL_CACHE);
                &raw mut local_space
            } else {
                // SAFETY: `acc` is a readable accessor table.
                unsafe { create_addr_space_ordered(&mut acc, 0, ByteOrder::Little) }
            };
            assert!(!space.is_null());
            // SAFETY: `space` is a live address space for the duration of this loop.
            unsafe {
                assert_eq!(set_cache_size(space, 16, 0), 0);
                // SAFETY: All fields admit zero (integers, null pointer, POD extra).
                let pi: UnwProcInfo = core::mem::zeroed();
                let row = CfiRegState::new(16, 8, false);
                let cache = UnwAddrSpace::cache(space);
                let epoch = cache.epoch();
                cache.insert(epoch, 0x2000, &pi, &row);
                assert!(cache.get(0x2000).is_some());

                for oversized in [RS_CACHE_ENTRIES + 1, usize::MAX] {
                    // Null handle and invalid flag take precedence over size errors.
                    assert_eq!(
                        set_cache_size(
                            core::ptr::null_mut::<UnwAddrSpace<1, UnwWord, UnwFpreg>>(),
                            oversized,
                            0
                        ),
                        UnwindError::Invalid.to_c_return()
                    );
                    assert_eq!(
                        set_cache_size(space, oversized, 1),
                        UnwindError::Unspecified.to_c_return()
                    );
                    assert_eq!(
                        set_cache_size(space, oversized, 0),
                        UnwindError::NoMem.to_c_return()
                    );
                    assert_eq!(cache.epoch(), epoch);
                    assert!(cache.get(0x2000).is_some());
                }
                assert_eq!(set_cache_size(space, 0, 0), 0);
                assert!(cache.get(0x2000).is_none());
                assert_eq!(set_cache_size(space, RS_CACHE_ENTRIES, 0), 0);
                if !is_local {
                    destroy_addr_space(space);
                }
            }
        }
    }

    #[test]
    fn a_foreign_flush_invalidates_the_cache_and_reaches_no_live_field() {
        // Stand in for libunwind's unw_flush_cache(3) (foreign-addr-space): add
        // one to a word after the tag, and find a null list head at any later
        // offset up to FOREIGN_FLUSH_BYTES.
        use crate::abi::FOREIGN_FLUSH_BYTES;
        use core::sync::atomic::AtomicU32;
        use reunwind_dwarf::CfiRegState;
        type Space = UnwAddrSpace<1, UnwWord, UnwFpreg>;

        let start = core::mem::offset_of!(Space, owner_magic) + size_of::<u64>();
        let mut acc = UnwAccessors::<1, UnwWord, UnwFpreg>::empty();
        // SAFETY: `acc` is a readable accessor table.
        let as_ptr = unsafe { create_addr_space_ordered(&mut acc, 0, ByteOrder::Little) };
        assert!(!as_ptr.is_null());
        // SAFETY: All fields admit zero (integers, null pointer, POD extra).
        let pi: UnwProcInfo = unsafe { core::mem::zeroed() };
        let row = CfiRegState::new(16, 8, false);
        // SAFETY: `as_ptr` is live, and the foreign range belongs to it.
        unsafe {
            for word in 0..8 {
                for _ in 0..2 {
                    let cache = UnwAddrSpace::cache(as_ptr);
                    cache.insert(cache.epoch(), 0x2000, &pi, &row);
                    assert!(UnwAddrSpace::cache(as_ptr).get(0x2000).is_some());
                    let counter = as_ptr.byte_add(start + 4 * word).cast::<AtomicU32>();
                    (*counter).fetch_add(1, Ordering::SeqCst);
                    assert!(UnwAddrSpace::cache(as_ptr).get(0x2000).is_none());
                }
            }
            let list = as_ptr.byte_add(start + 32).cast::<u8>();
            let list = core::slice::from_raw_parts(list, FOREIGN_FLUSH_BYTES - start - 32);
            assert!(list.iter().all(|byte| *byte == 0));
            assert!(UnwAddrSpace::is_own(as_ptr));
            destroy_addr_space(as_ptr);
        }
    }

    #[test]
    fn claimed_space_keeps_the_rows_of_each_handle_apart() {
        // The companion-cache-per-handle deviation.
        use crate::abi::TargetHandle;
        use reunwind_dwarf::CfiRegState;
        type Space = UnwAddrSpace<1, UnwWord, UnwFpreg>;
        let mut none = UnwAccessors::<1, UnwWord, UnwFpreg>::empty();
        // SAFETY: `none` is a readable accessor table.
        let remote = unsafe { create_addr_space_ordered(&mut none, 0, ByteOrder::NATIVE) };
        assert!(!remote.is_null());
        let row = |column| {
            Ok((
                crate::abi::UnwProcInfo::default(),
                CfiRegState::new(column, 8, false),
                true,
            ))
        };
        let (a, b) = (0x1000 as *mut c_void, 0x2000 as *mut c_void);
        // SAFETY: The spaces outlive the calls. The arguments are never dereferenced.
        unsafe {
            let cached = |space: *mut Space, arg, fetched| {
                let cache = UnwAddrSpace::cache(space);
                let space = &*space;
                cache
                    .lookup_or_fetch(
                        &space.caching_policy,
                        space.cache_target(arg),
                        0x4010,
                        || row(fetched),
                        |_, row| row.return_addr_reg,
                    )
                    .unwrap()
            };
            // Without a claim, all arguments share the rows, as perf needs.
            assert_eq!(set_caching_policy(remote, 1), 0);
            let shared = cached(remote, a, 16);
            assert_eq!(cached(remote, b, 32), shared);

            for policy in [1, 2] {
                assert_eq!(set_caching_policy(remote, policy), 0);
                let (first, second) = (TargetHandle::default(), TargetHandle::default());
                first.claim(remote);
                second.claim(remote);
                let own = cached(remote, a, 16);
                assert_ne!(cached(remote, b, 32), own);
                // Later claims by the same handles keep the rows.
                first.claim(remote);
                second.claim(remote);
                assert_eq!(cached(remote, a, 48), own);
                // Another handle at the address of the first one starts empty.
                TargetHandle::default().claim(remote);
                assert_ne!(cached(remote, a, 48), own);
                // In keyed mode, a null callback argument bypasses the cache instead of
                // colliding with the global tag `0`.
                let null = core::ptr::null_mut();
                assert_eq!(cached(remote, null, 64), 64);
                assert_eq!(cached(remote, null, 80), 80);
                assert_eq!(
                    UnwAddrSpace::cache(remote)
                        .lookup_context(&(*remote).caching_policy, (*remote).cache_target(null)),
                    None
                );
            }
            destroy_addr_space(remote);

            static LOCAL_CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
            let mut local = Space::new_local(none, &LOCAL_CACHE);
            let local: *mut Space = &mut local;
            TargetHandle::default().claim(local);
            assert_eq!(
                UnwAddrSpace::cache(local)
                    .lookup_context(
                        &(*local).caching_policy,
                        (*local).cache_target(core::ptr::null_mut())
                    )
                    .map(|(_, tag)| tag),
                Some(0)
            );
        }
    }

    #[test]
    fn cache_entry_points_leave_a_foreign_address_space_untouched() {
        // A libunwind address space shares only the accessor table at
        // offset 0 (public unw_accessors_t); every later field is private to
        // its owner. Model one as an opaque, sentinel-filled buffer at least
        // as large as this library's space and require the cache entry
        // points to neither read it as an RsCache nor write through it
        // (foreign-addr-space). Another implementation need only align its
        // space for the accessor table, so also place it four bytes past an
        // eight-byte boundary.
        const SIZE: usize = size_of::<UnwAddrSpace<1, UnwWord, UnwFpreg>>();
        #[repr(C, align(16))]
        struct Foreign([u8; SIZE + 4]);
        for offset in [0, 4] {
            let mut foreign = Foreign([0xa5; SIZE + 4]);
            let before = foreign.0;
            let as_ptr = foreign.0[offset..]
                .as_mut_ptr()
                .cast::<UnwAddrSpace<1, UnwWord, UnwFpreg>>();
            // SAFETY: `foreign` outlives the calls and is writable storage
            // covering a whole space at `as_ptr`. Ownership must be
            // established, without assuming alignment, before any field
            // beyond the (never invoked) accessor table is interpreted.
            unsafe {
                assert!(!UnwAddrSpace::is_own(as_ptr));
                assert_eq!(UnwAddrSpace::locality(as_ptr), None);
                flush_cache(as_ptr, 0, 0);
                assert_eq!(
                    set_caching_policy(as_ptr, 1),
                    UnwindError::Invalid.to_c_return()
                );
                assert_eq!(
                    set_cache_size(as_ptr, 16, 0),
                    UnwindError::Invalid.to_c_return()
                );
                set_iterate_phdr_function(as_ptr, None);
                assert!(iterate_phdr_function(as_ptr).is_none());
                // Must neither read `is_local` nor unmap the owner's storage.
                destroy_addr_space(as_ptr);
                assert_eq!(
                    AccessorMemory::from_addr_space(as_ptr, core::ptr::null_mut())
                        .map(|_| ())
                        .unwrap_err(),
                    UnwindError::Invalid
                );
            }
            assert_eq!(foreign.0, before, "foreign space bytes must be untouched");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn active_forwards_remains_nonblocking_when_full_or_held_by_another_thread() {
        let forwards = ActiveForwards::new();
        for slot in &forwards.0 {
            slot.store(99, Ordering::Relaxed);
        }
        // Full table of another thread's IDs still allows forwarding without blocking.
        let guard = forwards.enter(42);
        assert!(guard.is_some());
        drop(guard);

        // Same thread is bounded at MAX_NESTED.
        let mut guards = [const { None }; ActiveForwards::MAX_NESTED];
        forwards.0[0].store(0, Ordering::Relaxed);
        for slot in &forwards.0[1..ActiveForwards::MAX_NESTED] {
            slot.store(0, Ordering::Relaxed);
        }
        for g in &mut guards {
            *g = forwards.enter(7);
            assert!(g.is_some());
        }
        assert!(forwards.enter(7).is_none());
        drop(guards);
    }

    #[test]
    fn rejects_previous_ruaspc02_layout_without_dereferencing_rs_cache() {
        const SIZE: usize = size_of::<UnwAddrSpace<1, UnwWord, UnwFpreg>>();
        #[repr(C, align(16))]
        struct OldSpace([u8; SIZE]);
        let mut old = OldSpace([0x5a; SIZE]);
        let magic_off = core::mem::offset_of!(UnwAddrSpace<1, UnwWord, UnwFpreg>, owner_magic);
        old.0[magic_off..magic_off + 8].copy_from_slice(b"RUASPC02");
        let as_ptr = old
            .0
            .as_mut_ptr()
            .cast::<UnwAddrSpace<1, UnwWord, UnwFpreg>>();
        // SAFETY: `old` is a live writable buffer sized to `UnwAddrSpace` with
        // an older magic and non-null garbage bytes where `rs_cache` now lives.
        unsafe {
            assert!(!UnwAddrSpace::is_own(as_ptr));
            flush_cache(as_ptr, 0, 0);
            assert_eq!(
                set_caching_policy(as_ptr, 1),
                UnwindError::Invalid.to_c_return()
            );
            assert_eq!(
                set_cache_size(as_ptr, 16, 0),
                UnwindError::Invalid.to_c_return()
            );
        }
    }
}
