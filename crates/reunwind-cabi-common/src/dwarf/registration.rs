// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Target-side registration lists (libunwind-dynamic.h, libunwind-dynamic(3)).

use core::ffi::{c_int, c_void};
use core::mem::{MaybeUninit, offset_of};

use reunwind_core::{
    MemoryAccess, UnwDynInfo, UnwDynInfoFormat, UnwDynInfoList, UnwDynInfoUnion, UnwDynProcInfo,
    UnwDynRemoteTableInfo, UnwindError,
};

use crate::abi::{CAbiWord, UnwAddrSpacePtr, UnwProcInfo};
use crate::addr_space::AccessorMemory;
use crate::registry::{self, DynListWalk};
use reunwind_os::mem_validate;

// libunwind-dynamic.h: target pointers have the width of unw_word_t, even
// when the C API used by the host has wider next, prev and table_data fields.
// Use this layout only for offsets. Read each scalar in target byte order.
#[repr(C)]
struct TargetEntry<W> {
    next: W,
    prev: W,
    start_ip: W,
    end_ip: W,
    gp: W,
    format: i32,
    pad: i32,
    table: UnwDynRemoteTableInfo<W>,
}

// Target layout of the DYNAMIC payload, unw_dyn_proc_info_t in
// libunwind-dynamic.h, with the regions pointer as a target word. It
// shares the union offset of TargetEntry::table. On ILP32 targets
// regions follows pad0 at +16, while table_data sits at +12.
#[repr(C)]
struct TargetProcInfo<W> {
    name_ptr: W,
    handler: W,
    flags: u32,
    pad0: i32,
    regions: W,
}

fn read_word<W>(memory: &dyn MemoryAccess, base: u64, offset: usize) -> Option<u64> {
    let addr = base.checked_add(offset as u64)?;
    if size_of::<W>() == size_of::<u32>() {
        memory.read_u32(addr).ok().map(u64::from)
    } else {
        memory.read_u64(addr).ok()
    }
}

/// A linked entry and the pointer that led to it: list.first or the
/// preceding entry's next field (libunwind-dynamic.h).
#[derive(Clone, Copy)]
struct ListLink {
    link: u64,
    node: u64,
    start_ip: u64,
    end_ip: u64,
}

/// Find the first entry covering `ip`. A cycle or an unreadable link ends
/// the walk with an error, because it cannot establish a definite miss.
fn find_link<W: CAbiWord>(
    memory: &dyn MemoryAccess,
    head: u64,
    ip: W,
) -> Result<Option<ListLink>, UnwindError> {
    let word = |base, offset| read_word::<W>(memory, base, offset).ok_or(UnwindError::Invalid);
    let next = |base: u64, offset: usize| {
        base.checked_add(offset as u64)
            .ok_or(UnwindError::Invalid)
            .and_then(|link| Ok((link, word(link, 0)?)))
    };
    // DEVIATION(remote-dyn-list-layout, unw_create_addr_space man page): Read
    // the first link after both 32-bit fields of unw_dyn_info_list_t. The
    // pinned i386 walker follows the generation as a pointer and misses JIT frames.
    // Why: The public layout has included version and generation since
    // commit 744b9104. In the i386 fixture the pin reads address 2 (the
    // generation) without ever reading the first link at offset 8.
    let (mut link, mut node) = next(head, offset_of!(UnwDynInfoList<W>, first))?;
    let mut walk = DynListWalk::default();
    let ip = ip.into();
    while walk.visit(node) {
        let start_ip = word(node, offset_of!(TargetEntry<W>, start_ip))?;
        if start_ip <= ip {
            let end_ip = word(node, offset_of!(TargetEntry<W>, end_ip))?;
            if ip < end_ip {
                return Ok(Some(ListLink {
                    link,
                    node,
                    start_ip,
                    end_ip,
                }));
            }
        }
        (link, node) = next(node, offset_of!(TargetEntry<W>, next))?;
    }
    if node == 0 {
        Ok(None)
    } else {
        Err(UnwindError::Invalid)
    }
}

fn read_entry<W: CAbiWord>(memory: &dyn MemoryAccess, entry: &ListLink) -> Option<UnwDynInfo<W>> {
    let node = entry.node;
    let field = |offset| read_word::<W>(memory, node, offset).map(W::from_u64);
    let format = memory
        .read_i32(node.checked_add(offset_of!(TargetEntry<W>, format) as u64)?)
        .ok()?;
    // Every union payload starts with name_ptr (libunwind-dynamic.h).
    let name_ptr = field(offset_of!(TargetEntry<W>, table.name_ptr))?;
    // Even a TABLE pointer in a remote registration belongs to the
    // target. Never pass it to the host slice or expression reader.
    let format = match UnwDynInfoFormat::from_c_int(format)? {
        UnwDynInfoFormat::Table => UnwDynInfoFormat::RemoteTable,
        other => other,
    };
    let u = if format == UnwDynInfoFormat::Dynamic {
        // Only metadata and name lookups consume a remote DYNAMIC entry,
        // and neither interprets its target region list, so regions
        // stays unread and null.
        let payload = offset_of!(TargetEntry<W>, table);
        UnwDynInfoUnion {
            pi: UnwDynProcInfo {
                name_ptr,
                handler: field(payload + offset_of!(TargetProcInfo<W>, handler))?,
                flags: node
                    .checked_add((payload + offset_of!(TargetProcInfo<W>, flags)) as u64)
                    .and_then(|addr| memory.read_u32(addr).ok())?,
                pad0: 0,
                regions: core::ptr::null_mut(),
            },
        }
    } else {
        UnwDynInfoUnion {
            rti: UnwDynRemoteTableInfo {
                name_ptr,
                segbase: field(offset_of!(TargetEntry<W>, table.segbase))?,
                table_len: field(offset_of!(TargetEntry<W>, table.table_len))?,
                table_data: field(offset_of!(TargetEntry<W>, table.table_data))?,
            },
        }
    };
    Some(UnwDynInfo {
        next: core::ptr::null_mut(),
        prev: core::ptr::null_mut(),
        start_ip: W::from_u64(entry.start_ip),
        end_ip: W::from_u64(entry.end_ip),
        gp: field(offset_of!(TargetEntry<W>, gp))?,
        format: format as c_int,
        pad: 0,
        u,
    })
}

/// Identifies a registration, to check that it was still linked after its
/// table or name was read.
#[derive(Clone, Copy)]
pub(crate) struct RegistrationGuard {
    entry: ListLink,
    generation_addr: u64,
    generation: u32,
}

impl RegistrationGuard {
    /// Pass a reader that holds no word cached before the lookup.
    ///
    /// libunwind's writer (version 0) advances the generation once, before
    /// it changes a link. A lookup between those two steps sees the new
    /// generation with the cancelled entry still linked, so check the link
    /// too. Read it first: if the entry was unlinked and then registered
    /// again, either the link or the generation differs. Unlinking the
    /// preceding entry also moves the link. The caller then retries.
    pub(crate) fn is_current<W: CAbiWord>(&self, memory: &dyn MemoryAccess) -> bool {
        read_word::<W>(memory, self.entry.link, 0) == Some(self.entry.node)
            && memory.read_u32(self.generation_addr) == Ok(self.generation)
    }
}

/// DWARF table lookup, or the Arm backend's combined DWARF and EXIDX lookup.
pub type TableSearch<const N: usize, W, F> = unsafe fn(
    UnwAddrSpacePtr<N, W, F>,
    W,
    *mut UnwDynInfo<W>,
    *mut UnwProcInfo<W>,
    c_int,
    *mut c_void,
) -> c_int;

/// Keep even a negative membership observation until find_proc_info finishes.
pub(crate) struct LocalDynGuard<W> {
    coverage: Coverage,
    ip: W,
    head: u64,
    generation_addr: u64,
    generation: u32,
}

enum Coverage {
    Miss,
    /// Without a link only the generation is checked: for this library's
    /// own list, on contention and after a partial walk.
    Covered(Option<ListLink>),
}

impl<W: CAbiWord> LocalDynGuard<W> {
    fn own_list_addr() -> u64 {
        #[allow(clippy::useless_conversion)]
        u64::from(registry::dyn_info_list_addr())
    }

    fn read_generation(head: u64, generation_addr: u64) -> Option<u32> {
        if head == Self::own_list_addr() {
            return Some(registry::generation());
        }
        mem_validate::read_u32(generation_addr)
    }

    /// Only a stable miss proves that the provider resolved ordinary ELF.
    pub(crate) fn stable_miss(&self) -> bool {
        // libunwind's writer advances the generation before it links an
        // entry, so the provider can find one that the first walk missed.
        // Our own list was walked under the lock that excludes its writer.
        matches!(self.coverage, Coverage::Miss)
            && (self.head == Self::own_list_addr()
                || matches!(
                    find_link(&mem_validate::LocalMemory, self.head, self.ip),
                    Ok(None)
                ))
            && self.is_current()
    }

    pub(crate) fn is_current(&self) -> bool {
        if let Coverage::Covered(Some(entry)) = self.coverage {
            return RegistrationGuard {
                entry,
                generation_addr: self.generation_addr,
                generation: self.generation,
            }
            .is_current::<W>(&mem_validate::LocalMemory);
        }
        Self::read_generation(self.head, self.generation_addr) == Some(self.generation)
    }
}

/// Snapshot the generation before checking membership. Return no guard only
/// for remote spaces or local providers without a registration list.
///
/// # Safety
/// `as_ptr` and `arg` must satisfy [`remote_proc_info`].
pub(crate) unsafe fn local_dyn_guard<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    ip: W,
) -> Result<Option<LocalDynGuard<W>>, UnwindError> {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Guard no
    // local list through a foreign space.
    // A foreign space's `is_local` byte is not at this layout's offset;
    // without ownership there is no local list to guard here.
    //
    // SAFETY: The caller keeps this address space live for the call.
    if !unsafe { crate::abi::UnwAddrSpace::is_own(as_ptr) } {
        return Ok(None);
    }
    // SAFETY: `as_ptr` is this implementation's own space.
    let space = unsafe { &*as_ptr };
    let Some(get) = space
        .accessors
        .get_dyn_info_list_addr
        .filter(|_| space.is_local)
    else {
        return Ok(None);
    };
    let mut addr = W::default();
    // SAFETY: The callback receives writable target-word storage and its original argument.
    let rc = unsafe { get(as_ptr, &mut addr, arg) };
    if rc == UnwindError::StopUnwind.to_c_return() {
        return Err(UnwindError::StopUnwind);
    }
    if rc == UnwindError::NoInfo.to_c_return() || (rc == 0 && addr.into() == 0) {
        return Ok(None);
    }
    if rc != 0 {
        return Err(UnwindError::NoInfo);
    }
    let head: u64 = addr.into();
    let generation_addr = head
        .checked_add(offset_of!(UnwDynInfoList<W>, generation) as u64)
        .ok_or(UnwindError::NoInfo)?;
    let generation =
        LocalDynGuard::<W>::read_generation(head, generation_addr).ok_or(UnwindError::NoInfo)?;
    let coverage = if head == LocalDynGuard::<W>::own_list_addr() {
        match registry::has_entry(ip.into()) {
            Ok(false) => Coverage::Miss,
            Ok(true) | Err(_) => Coverage::Covered(None),
        }
    } else {
        match find_link(&mem_validate::LocalMemory, head, ip) {
            Ok(None) => Coverage::Miss,
            Ok(entry) => Coverage::Covered(entry),
            Err(_) => Coverage::Covered(None),
        }
    };
    Ok(Some(LocalDynGuard {
        coverage,
        ip,
        head,
        generation_addr,
        generation,
    }))
}

/// Whether a registration in the local space's list covers `ip`. Report
/// coverage for a list that cannot be walked to its end, while propagating
/// an explicit [`UnwindError::StopUnwind`] from the dynamic-list accessor.
///
/// # Safety
/// `as_ptr` and `arg` must satisfy [`remote_proc_info`].
pub unsafe fn local_list_covers<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    ip: W,
) -> Result<bool, UnwindError> {
    // SAFETY: The caller keeps this address space live for the call.
    if !unsafe { crate::abi::UnwAddrSpace::is_own(as_ptr) } {
        return Ok(true);
    }
    // SAFETY: Forward the caller's live address space and argument.
    match unsafe { local_dyn_guard(as_ptr, arg, ip) } {
        Ok(None) => Ok(false),
        Ok(Some(guard)) => Ok(!matches!(guard.coverage, Coverage::Miss)),
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        Err(_) => Ok(true),
    }
}

/// Attempts at a lookup while the registrant keeps changing the list.
const LOOKUP_ATTEMPTS: usize = 3;

/// Consult the remote registration list before ordinary procedure lookup.
/// Cache only its address. A cancelled table must never leave a cached row,
/// and put_unwind_info belongs exclusively to successful provider lookups.
///
/// # Safety
/// SAFETY: The address space and callback argument must be live. The table
/// search must initialize its output on success and use target memory only.
pub unsafe fn remote_proc_info<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    need: c_int,
    arg: *mut c_void,
    search: TableSearch<N, W, F>,
) -> Result<Option<UnwProcInfo<W>>, UnwindError> {
    // SAFETY: Forward the caller's live address-space and callback contract.
    Ok(unsafe { remote_proc_info_with_guard(as_ptr, ip, need, arg, search) }?.map(|(pi, _)| pi))
}

/// Like [`remote_proc_info`], for the list of a local space whose provider does not consult it.
///
/// # Safety
/// Same as [`remote_proc_info`].
#[cfg(any(target_arch = "arm", target_arch = "x86"))]
pub(crate) unsafe fn local_list_proc_info<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    need: c_int,
    arg: *mut c_void,
    search: TableSearch<N, W, F>,
) -> Result<Option<UnwProcInfo<W>>, UnwindError> {
    // SAFETY: Forward the caller's live address-space and callback contract.
    Ok(unsafe { listed_proc_info(as_ptr, ip, need, arg, search, true) }?.map(|(pi, _)| pi))
}

/// Resolve the remote registration covering `ip`, with a guard to check
/// after consuming target memory: a cancellation in between frees the
/// descriptor. Skip a local space unless `local` is set.
///
/// # Safety
/// Same as [`remote_proc_info`], without the table search.
unsafe fn remote_dyn_entry<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    arg: *mut c_void,
    local: bool,
) -> Result<Option<(UnwDynInfo<W>, RegistrationGuard)>, UnwindError> {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Walk no
    // registration list through a foreign space.
    // The cached list address lives in this implementation's private
    // RsCache; a foreign space has no such field to consult.
    //
    // SAFETY: The caller keeps this address space live for the call.
    if !unsafe { crate::abi::UnwAddrSpace::is_own(as_ptr) } {
        return Ok(None);
    }
    // SAFETY: `as_ptr` is this implementation's own space. Copy the accessor
    // before invoking it so only the atomic policy and cache stay borrowed.
    let (get, policy, cache, target) = unsafe {
        let Some(space) = as_ptr.as_ref() else {
            return Ok(None);
        };
        if space.is_local && !local {
            return Ok(None);
        }
        let Some(get) = space.accessors.get_dyn_info_list_addr else {
            return Ok(None);
        };
        (
            get,
            &space.caching_policy,
            crate::abi::UnwAddrSpace::cache(as_ptr),
            space.cache_target(arg),
        )
    };
    // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
    // -UNW_ESTOPUNWIND from dynamic-list address, list/entry memory reads, and
    // table searches instead of treating the stop as an absent registration.
    let Some(head) = cache.dyn_list_address(policy, target, || {
        let mut addr = W::default();
        // SAFETY: The callback receives writable target-word storage and its original argument.
        let rc = unsafe { get(as_ptr, &mut addr, arg) };
        if rc == UnwindError::StopUnwind.to_c_return() {
            Err(UnwindError::StopUnwind)
        } else {
            Ok((rc == 0).then(|| addr.into()))
        }
    })?
    else {
        return Ok(None);
    };
    if head == 0 {
        return Ok(None);
    }
    // SAFETY: The same address space and argument remain live during all reads.
    let Ok(memory) = (unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }) else {
        return Ok(None);
    };
    let watch = reunwind_core::StopWatch::new(&memory);
    let read = || -> Option<(UnwDynInfo<W>, RegistrationGuard)> {
        // unw_dyn_info_list_t: pinned libunwind publishes version 0, and our
        // local registry publishes version 1 with the same public layout.
        if watch.read_u32(head).ok()? > 1 {
            return None;
        }
        // Accept an odd version-1 generation. Our registry holds it only while
        // it changes a link (registry::update_dyn_list), and the list can be
        // walked at every step. A target stopped there keeps it for the whole
        // stop. In a running target the guard detects the change.
        let generation_addr = head.checked_add(offset_of!(UnwDynInfoList<W>, generation) as u64)?;
        let generation = watch.read_u32(generation_addr).ok()?;
        let entry = find_link(&watch, head, ip).ok()??;
        let info = read_entry(&watch, &entry)?;
        Some((
            info,
            RegistrationGuard {
                entry,
                generation_addr,
                generation,
            },
        ))
    };
    let found = read();
    watch.result()?;
    Ok(found)
}

/// Like [`remote_proc_info`], also returning a guard for the registration.
///
/// # Safety
/// Same as [`remote_proc_info`].
pub(crate) unsafe fn remote_proc_info_with_guard<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    need: c_int,
    arg: *mut c_void,
    search: TableSearch<N, W, F>,
) -> Result<Option<(UnwProcInfo<W>, RegistrationGuard)>, UnwindError> {
    // SAFETY: Forward the caller's live address-space and callback contract.
    unsafe { listed_proc_info(as_ptr, ip, need, arg, search, false) }
}

// SAFETY: Same as `remote_proc_info`.
unsafe fn listed_proc_info<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    need: c_int,
    arg: *mut c_void,
    search: TableSearch<N, W, F>,
    local: bool,
) -> Result<Option<(UnwProcInfo<W>, RegistrationGuard)>, UnwindError> {
    for _ in 0..LOOKUP_ATTEMPTS {
        // SAFETY: Forward the caller's live address-space and callback contract.
        let Some((mut table, guard)) = (unsafe { remote_dyn_entry(as_ptr, ip, arg, local) })?
        else {
            return Ok(None);
        };
        let found = if table.format == UnwDynInfoFormat::Dynamic as c_int {
            // Serving unwind info for a remote DYNAMIC registration would mean
            // interpreting its region operations from target memory. Serve the
            // metadata-only form (unw_get_proc_info_by_ip passes
            // need_unwind_info == 0) from the registered range and GP, as the
            // local reader does, and leave full requests to find_proc_info.
            if need != 0 {
                return Ok(None);
            }
            // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Preserve
            // the handler and flags from the registration even on by-IP queries.
            //
            // SAFETY: DYNAMIC selects the `pi` payload filled in by read_entry.
            let proc = unsafe { table.u.pi };
            Some(UnwProcInfo {
                start_ip: table.start_ip,
                end_ip: table.end_ip,
                lsda: W::default(),
                handler: proc.handler,
                gp: table.gp,
                flags: W::from_u64(u64::from(proc.flags)),
                format: UnwDynInfoFormat::Dynamic as c_int,
                unwind_info_size: 0,
                unwind_info: core::ptr::null_mut(),
                extra: crate::abi::UnwTdepProcInfo::default(),
            })
        } else {
            let mut pi = MaybeUninit::uninit();
            // SAFETY: The descriptor contains only target addresses and pi is writable.
            let rc = unsafe { search(as_ptr, ip, &mut table, pi.as_mut_ptr(), need, arg) };
            if rc == UnwindError::StopUnwind.to_c_return() {
                return Err(UnwindError::StopUnwind);
            }
            // SAFETY: The table search initialized pi on success.
            (rc == 0).then(|| unsafe { pi.assume_init() })
        };
        // SAFETY: The address space and argument remain live. A fresh
        // reader avoids a word cached before a cancellation.
        let Ok(fresh) = (unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }) else {
            return Ok(None);
        };
        let watch = reunwind_core::StopWatch::new(&fresh);
        let current = guard.is_current::<W>(&watch);
        watch.result()?;
        if current {
            return Ok(found.map(|pi| (pi, guard)));
        }
    }
    Ok(None)
}

// DEVIATION(remote-dyn-names, unw_get_proc_name_by_ip man page): Copy the
// name of a registration of any format; return None to fall back to the
// get_proc_name accessor after an unreadable or cancelled name.
/// Resolve a remote registration's procedure name into `buf`
/// (`unw_get_proc_name_by_ip(3)`), retrying while a concurrent
/// cancellation keeps moving the list generation. `None` means no
/// registered name could be published and the caller falls back to the
/// static `get_proc_name` accessor.
///
/// # Safety
/// `as_ptr` and `arg` must satisfy [`remote_proc_info`]; `buf` must be
/// writable for `len` bytes with `len >= 1`, and `offp` must be null or
/// writable. The caller has already stored an empty string in `buf`.
pub unsafe fn remote_dyn_proc_name<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    buf: *mut core::ffi::c_char,
    len: usize,
    offp: *mut W,
    arg: *mut c_void,
) -> Result<Option<c_int>, UnwindError> {
    if buf.is_null() || len == 0 || len > isize::MAX as usize {
        return Ok(None);
    }
    // A list that will not settle means the registrant keeps cancelling
    // under us, and a name copied across such a change may come from
    // freed storage.
    for _ in 0..LOOKUP_ATTEMPTS {
        // SAFETY: Forward the caller's live address-space contract.
        let Some((entry, guard)) = (unsafe { remote_dyn_entry(as_ptr, ip, arg, false) })? else {
            return Ok(None);
        };
        // SAFETY: `format` selects the union payload read_entry filled in;
        // both keep the target address of the NUL-terminated name first.
        let name_addr: u64 = unsafe {
            if entry.format == UnwDynInfoFormat::Dynamic as c_int {
                entry.u.pi.name_ptr
            } else {
                entry.u.rti.name_ptr
            }
        }
        .into();
        if name_addr == 0 {
            return Ok(None);
        }
        // SAFETY: The same address space and argument remain live.
        let Ok(memory) = (unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }) else {
            return Ok(None);
        };
        let watch = reunwind_core::StopWatch::new(&memory);
        // Mirror the local name copy: copied bytes plus a one-byte probe
        // decide between a complete name and a truncated prefix.
        let cap = len - 1;
        let mut copied = 0usize;
        let mut readable = false;
        let complete = loop {
            let Some(addr) = name_addr.checked_add(copied as u64) else {
                break false;
            };
            let Ok(byte) = watch.read_u8(addr) else {
                break false;
            };
            readable = true;
            if byte == 0 || copied == cap {
                break byte == 0;
            }
            // SAFETY: `copied < cap` and the caller provides `len` bytes.
            unsafe { buf.cast::<u8>().add(copied).write(byte) };
            copied += 1;
        };
        watch.result()?;
        // An empty or unreadable name publishes nothing, whatever the
        // buffer size. A one-byte buffer still reports a readable,
        // nonempty name as truncated.
        if !readable || (copied == 0 && complete) {
            return Ok(None);
        }
        // SAFETY: A fresh reader avoids a word cached before cancellation.
        let Ok(fresh) = (unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }) else {
            return Ok(None);
        };
        let guard_watch = reunwind_core::StopWatch::new(&fresh);
        let current = guard.is_current::<W>(&guard_watch);
        guard_watch.result()?;
        if !current {
            continue;
        }
        // SAFETY: The reserved terminator fits even in a one-byte buffer,
        // and a non-null `offp` is writable per the caller.
        unsafe {
            buf.add(copied).write(0);
            if !offp.is_null() {
                *offp = W::from_u64(ip.into().saturating_sub(entry.start_ip.into()));
            }
        }
        return Ok(Some(if complete {
            UnwindError::Success.to_c_return()
        } else {
            UnwindError::NoMem.to_c_return()
        }));
    }
    Ok(None)
}
