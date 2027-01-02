// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Local x86-64 unwinding (`getcontext`, `setcontext`, `resume`, `init_local`,
//! `unw_backtrace`, dynamic JIT registry, and local accessors).

use core::ffi::{c_char, c_int, c_void};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{Ordering, fence};

use reunwind_cabi_common::addr_space::AccessorMemory;
use reunwind_core::{
    UnwDynInfoFormat, UnwDynOperation, UnwDynRegionInfo, UnwInitLocal2Flags, UnwRegnum, UnwindError,
};
use reunwind_dwarf::{
    PointerBases, TableFormat, eh_frame::search_remote_unwind_table_with_key, parse_fde,
};
use reunwind_os::local_dwarf::with_proc_name;
use reunwind_os::maps::write_cstr_buf;
use reunwind_os::{mem_validate, phdr};

use crate::abi::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwDynInfoList, UnwFpreg, UnwProcInfo,
    UnwTdepProcInfo, UnwWord,
};
#[cfg(target_arch = "x86_64")]
use crate::context::sigreturn_x86_64;
use crate::context::{self, REG_OFFSETS};
#[cfg(target_arch = "x86_64")]
pub use crate::context::{getcontext_x86_64, setcontext_x86_64};
use crate::regs::X86_64Regnum;
use crate::remote;

/// Size sufficient to hold x86-64 `ucontext_t` (`sizeof(ucontext_t)` is 968 in glibc and musl
/// and 880 on FreeBSD; rounded up to 1024 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct LocalUcontextBuf([u8; 1024]);

impl LocalUcontextBuf {
    /// Zero-initialized `ucontext_t`-compatible storage.
    pub const fn zeroed() -> Self {
        Self([0u8; 1024])
    }

    /// Mutable opaque pointer suitable for `getcontext_x86_64` / `init_local`.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast::<c_void>()
    }
}

/// Compact context through the FPU controls or the pointer to them, for local_resume.
#[repr(C, align(16))]
struct ResumeUcontextBuf([u8; context::RESUME_BYTES]);

use reunwind_cabi_common::registry::{self, DynListState};
pub use reunwind_cabi_common::registry::{dyn_cancel, dyn_info_list_addr, dyn_register};

/// Resolve `_U_dyn_info_list_addr` through a weak undefined reference, returning `None` when no
/// loaded object defines it.
///
/// `libunwind-x86_64.so.11` does not define the dynamic registration API: `_U_dyn_register(3)`
/// and `_U_dyn_cancel(3)` live in `libunwind.so.11`, so the generic library must read the list
/// that `libunwind.so.11` owns. The upstream ABI baseline
/// (`src/abi/x86_64/linux-gnu/libunwind-x86_64.abi`) records `_U_dyn_info_list_addr` as a weak
/// undefined symbol of the generic library for this purpose. A weak reference keeps both static
/// archives linkable on their own, because it never pulls an archive member in (System V gABI,
/// "Symbol Table", `STB_WEAK`).
///
/// `#[inline(never)]` keeps the `.weak` directive in this crate's object: in the object that
/// defines `_U_dyn_info_list_addr` it would turn the exported definition weak.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn weak_dyn_info_list_addr_fn() -> Option<unsafe extern "C" fn() -> UnwWord> {
    let addr: usize;
    // SAFETY: Loads the GOT slot of `_U_dyn_info_list_addr` (`name@GOTPCREL`, AMD64 psABI v1.0
    // §3.5.2), which holds zero when the weak symbol stays unresolved (System V gABI, "Symbol
    // Table": "Unresolved weak symbols have a zero value"). No other memory is touched.
    unsafe {
        core::arch::asm!(
            ".weak _U_dyn_info_list_addr",
            ".type _U_dyn_info_list_addr, @function",
            "mov {addr}, qword ptr [rip + _U_dyn_info_list_addr@GOTPCREL]",
            addr = out(reg) addr,
            options(nostack, preserves_flags, pure, readonly),
        );
    }
    if addr == 0 {
        return None;
    }
    // SAFETY: A non-zero slot holds the address of a function with the
    // `unw_word_t _U_dyn_info_list_addr (void)` signature from `libunwind-dynamic.h`.
    Some(unsafe { core::mem::transmute::<usize, unsafe extern "C" fn() -> UnwWord>(addr) })
}

#[cfg(not(target_arch = "x86_64"))]
fn weak_dyn_info_list_addr_fn() -> Option<unsafe extern "C" fn() -> UnwWord> {
    None
}

/// The process-wide dynamic unwind info list: the one `_U_dyn_info_list_addr` names, or this
/// library's own list when nothing defines that symbol.
///
/// The fallback matters for static linking: `libunwind-x86_64.a` and `libunwind.a` share this
/// crate's archive members, so their registration API and lookups use the same `DYN_INFO_LIST`
/// even when no member defining `_U_dyn_info_list_addr` was linked in.
fn process_dyn_info_list() -> *const UnwDynInfoList {
    let own = dyn_info_list_addr() as usize as *const UnwDynInfoList;
    let Some(list_addr_fn) = weak_dyn_info_list_addr_fn() else {
        return own;
    };
    // SAFETY: Calls the `_U_dyn_info_list_addr` that the dynamic linker bound, which takes no
    // arguments and returns the list address.
    let addr = unsafe { list_addr_fn() };
    if addr == 0 {
        own
    } else {
        addr as usize as *const UnwDynInfoList
    }
}

/// State of the process-wide dynamic unwind info list.
///
/// This library publishes its generation atomically. For a list supplied by a
/// different DSO, copy the header through the kernel as in the external list walk.
pub(crate) fn dyn_list_state() -> DynListState {
    let list = process_dyn_info_list();
    if list as usize as u64 == dyn_info_list_addr() {
        return DynListState::own();
    }
    let mut bytes = [0u8; size_of::<UnwDynInfoList>()];
    if !mem_validate::read(list as usize as u64, &mut bytes) {
        // No lookup can use a list that cannot be read.
        return DynListState::new(0, 0, 0);
    }
    // SAFETY: `bytes` holds an initialized copy of the `#[repr(C)]` header, whose integers and
    // raw pointer are valid for any bit pattern.
    let header = unsafe { bytes.as_ptr().cast::<UnwDynInfoList>().read_unaligned() };
    DynListState::new(
        header.version,
        header.generation,
        header.first.addr() as u64,
    )
}

/// Attempts at a lookup before giving up while other threads keep changing the list.
const DYN_LOOKUP_ATTEMPTS: usize = 3;

/// Copy the `unw_dyn_info_t` at `addr` with [`mem_validate::read`], which fails instead of
/// faulting when an entry was unregistered and its memory released.
fn read_dyn_entry(addr: u64) -> Option<UnwDynInfo> {
    let mut bytes = [0u8; size_of::<UnwDynInfo>()];
    if !mem_validate::read(addr, &mut bytes) {
        return None;
    }
    // SAFETY: `bytes` holds `size_of::<UnwDynInfo>()` initialized bytes, and every field of the
    // `#[repr(C)]` `unw_dyn_info_t` (integers, raw pointers, and a union of structs of those) is
    // valid for any bit pattern. `read_unaligned` does not require the array to be aligned.
    Some(unsafe { bytes.as_ptr().cast::<UnwDynInfo>().read_unaligned() })
}

/// Walk the list at `list`, returning a copy of the first entry covering `ip` and its address.
///
/// All reads go through the kernel because the owner may cancel an entry concurrently.
fn walk_dyn_list(
    list: *const UnwDynInfoList,
    ip: UnwWord,
) -> Option<(UnwDynInfo, *mut UnwDynInfo)> {
    let first_addr = (list as usize as u64).checked_add(offset_of!(UnwDynInfoList, first) as u64)?;
    let mut cur = mem_validate::read_u64(first_addr)? as usize as *mut UnwDynInfo;
    let mut walk = registry::DynListWalk::default();
    while walk.visit(cur.addr() as u64) {
        let entry = read_dyn_entry(cur as usize as u64)?;
        if ip >= entry.start_ip && ip < entry.end_ip {
            return Some((entry, cur));
        }
        cur = entry.next;
    }
    None
}

/// A copy of the registration covering `ip`, with the list state to check it against.
pub(crate) struct DynEntry {
    info: UnwDynInfo,
    node: *mut UnwDynInfo,
    ip: UnwWord,
    list: *const UnwDynInfoList,
    version: u32,
    generation: u32,
}

impl DynEntry {
    /// Whether the registration was still linked after every read made through it so far.
    ///
    /// Our version-1 writer changes the generation on both sides of an update, so an unchanged
    /// value suffices. libunwind's writer (version 0) advances it once, before it changes a
    /// link. A walk between those steps sees the new generation and the cancelled entry, so
    /// look for the entry again, then check for an intervening registration that reused it.
    pub(crate) fn is_current(&self) -> bool {
        fence(Ordering::Acquire);
        if self.list as usize as u64 == dyn_info_list_addr() {
            return registry::generation() == self.generation;
        }
        let linked = self.version == 1
            || walk_dyn_list(self.list, self.ip).is_some_and(|(_, node)| node == self.node);
        fence(Ordering::Acquire);
        linked
            && mem_validate::read_u32(external_generation_addr(self.list)) == Some(self.generation)
    }
}

/// Find the registered entry covering `ip` in the process-wide list (async-signal-safe).
///
/// This library's own list is walked under a non-blocking try-lock. A list owned by
/// `libunwind.so.11` is reached through `_U_dyn_info_list_addr`, whose lock is private to that
/// library, so it is walked without a lock: every read is validated, and the result is discarded
/// when the list's `generation` counter changed during the walk. Only this library's
/// version-1 writer protocol (see the registry writer) also marks an update in
/// progress with an odd generation.
fn find_dyn_entry(ip: UnwWord) -> Option<DynEntry> {
    let list = process_dyn_info_list();
    if list as usize as u64 == dyn_info_list_addr() {
        // The reader lock excludes the writer, so the generation belongs to this walk.
        return registry::with_entry(ip, |di| DynEntry {
            info: *di,
            node: core::ptr::from_ref(di).cast_mut(),
            ip,
            list,
            version: 1,
            generation: registry::generation(),
        })
        .ok()
        .flatten();
    }
    find_external_entry(list, ip)
}

/// Address of the `generation` field of the list at `list`.
fn external_generation_addr(list: *const UnwDynInfoList) -> u64 {
    (list as usize as u64).wrapping_add(offset_of!(UnwDynInfoList, generation) as u64)
}

/// Walk another library's list.
fn find_external_entry(list: *const UnwDynInfoList, ip: UnwWord) -> Option<DynEntry> {
    // `version` and `generation` are the first two `uint32_t` members of
    // `unw_dyn_info_list_t` (`libunwind-dynamic.h`). libunwind's writer
    // publishes version 0 (its list is zero-initialized) and advances
    // `generation` by one per completed register/cancel, so a stable
    // odd generation still names a complete list there. Only this
    // library's version-1 writer (crates/reunwind-cabi-common/src/registry.rs)
    // keeps `generation` odd while an update is in progress, so parity
    // can only reject a walk of a version-1 list; every list is still
    // rejected when its generation changes during the walk.
    let list_addr = list as usize as u64;
    let version_addr = list_addr.wrapping_add(offset_of!(UnwDynInfoList, version) as u64);
    let generation_addr = external_generation_addr(list);
    let read_generation = || mem_validate::read_u32(generation_addr);
    for _ in 0..DYN_LOOKUP_ATTEMPTS {
        let version = mem_validate::read_u32(version_addr)?;
        let before = read_generation()?;
        fence(Ordering::Acquire);
        if version == 1 && before & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let found = walk_dyn_list(list, ip);
        fence(Ordering::Acquire);
        if read_generation()? == before {
            return found.map(|(info, node)| DynEntry {
                info,
                node,
                ip,
                list,
                version,
                generation: before,
            });
        }
    }
    None
}

/// Search dynamically registered entries for `ip` (async-signal-safe).
///
/// A cancellation can free the registered table while it is searched, so publish the
/// result only if the registration is still linked afterwards.
// SAFETY: `as_ptr` and `arg` must satisfy the local accessors, and `pi` must be writable.
unsafe fn find_dyn_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> Option<(c_int, DynEntry)> {
    for _ in 0..DYN_LOOKUP_ATTEMPTS {
        let entry = find_dyn_entry(ip)?;
        let mut found = UnwProcInfo::default();
        // SAFETY: Forwards the caller's live address space and argument.
        let rc =
            unsafe { registered_proc_info(&entry, as_ptr, ip, &mut found, need_unwind_info, arg) }?;
        if entry.is_current() {
            if rc == 0 {
                // SAFETY: The caller supplies writable procedure info.
                unsafe { pi.write(found) };
            }
            return Some((rc, entry));
        }
    }
    None
}

/// Describe the procedure of one registration, or return `None` for a format without
/// procedure info.
// SAFETY: `as_ptr` and `arg` must satisfy the local accessors.
unsafe fn registered_proc_info(
    entry: &DynEntry,
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: &mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> Option<c_int> {
    let mut di_copy = entry.info;
    let fmt = di_copy.format;
    if fmt == UnwDynInfoFormat::Table as i32
        || fmt == UnwDynInfoFormat::RemoteTable as i32
        || fmt == UnwDynInfoFormat::RemoteTable64 as i32
        || fmt == UnwDynInfoFormat::IpOffset as i32
    {
        // SAFETY: Validated pointers passed to `dwarf_search_unwind_table`.
        return Some(unsafe {
            remote::dwarf_search_unwind_table(as_ptr, ip, &mut di_copy, pi, need_unwind_info, arg)
        });
    }
    if fmt == UnwDynInfoFormat::Dynamic as i32 {
        // SAFETY: `fmt == Dynamic` selects `u.pi`.
        let dpi = unsafe { di_copy.u.pi };

        // Support `UNW_DYN_ALIAS` (`libunwind-dynamic(3)`): delegate CFI lookup to the
        // aliased template function and relocate the resulting `[start_ip, end_ip)`.
        let mut region_bytes = [0u8; size_of::<UnwDynRegionInfo<UnwWord>>()];
        if !dpi.regions.is_null()
            && mem_validate::read(dpi.regions as usize as u64, &mut region_bytes)
        {
            // SAFETY: `region_bytes` holds a full copy of the `#[repr(C)]` plain-data region
            // header, for which every bit pattern is valid.
            let region = unsafe {
                core::ptr::read_unaligned(region_bytes.as_ptr().cast::<UnwDynRegionInfo<UnwWord>>())
            };
            if region.op_count > 0 && region.op[0].tag == UnwDynOperation::Alias as i8 {
                let alias_base = region.op[0].val;
                let ip_delta = di_copy.start_ip.wrapping_sub(alias_base);
                let alias_ip = ip.wrapping_sub(ip_delta);
                // SAFETY: Forwards validated pointers to ELF `.eh_frame_hdr` lookup.
                let rc =
                    unsafe { find_phdr_proc_info(as_ptr, alias_ip, pi, need_unwind_info, arg) };
                if rc == 0 {
                    pi.start_ip = pi.start_ip.wrapping_add(ip_delta);
                    pi.end_ip = pi.end_ip.wrapping_add(ip_delta);
                    return Some(UnwindError::Success.to_c_return());
                }
            }
        }

        *pi = UnwProcInfo {
            start_ip: di_copy.start_ip,
            end_ip: di_copy.end_ip,
            lsda: 0,
            handler: dpi.handler,
            gp: di_copy.gp,
            flags: u64::from(dpi.flags),
            format: fmt,
            unwind_info_size: 0,
            unwind_info: if need_unwind_info != 0 {
                entry.node.cast::<c_void>()
            } else {
                core::ptr::null_mut()
            },
            extra: UnwTdepProcInfo::default(),
        };
        return Some(UnwindError::Success.to_c_return());
    }
    None
}

/// Resolve procedure name from the dynamic registry if `ip` belongs to a registered entry.
///
/// # Safety
///
/// When `buf_len > 0`, `buf` must be null or valid for writing `buf_len` bytes.
/// A non-null `offp` must be writable for one word.
unsafe fn find_dyn_proc_name(
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
) -> Option<c_int> {
    let list = process_dyn_info_list();
    if list as usize as u64 == dyn_info_list_addr() {
        // SAFETY: The caller supplies writable name and offset buffers.
        return unsafe { registry::lookup_name(ip, buf, buf_len, offp) }
            .ok()
            .flatten();
    }
    for _ in 0..DYN_LOOKUP_ATTEMPTS {
        let entry = find_external_entry(list, ip)?;
        let mut offset = 0;
        // SAFETY: The caller supplies the buffer. Probe the unpinned name
        // through the kernel and keep the offset private until validation.
        let rc = unsafe { registry::copy_name(&entry.info, ip, buf, buf_len, &mut offset) }?;
        if entry.is_current() {
            if !offp.is_null() {
                // SAFETY: The caller supplies a writable offset.
                unsafe { offp.write(offset) };
            }
            return Some(rc);
        }
        // SAFETY: A successful copy required at least one writable byte.
        unsafe { buf.write(0) };
    }
    None
}

// SAFETY: The caller supplies live accessor arguments and writable output.
unsafe fn find_phdr_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: The accessor receives a live address space or null.
    let custom_iter = unsafe { reunwind_cabi_common::addr_space::iterate_phdr_function(as_ptr) };

    // SAFETY: unw_set_iterate_phdr_function(3) requires a dl_iterate_phdr replacement.
    let Some(hdr) = (unsafe { phdr::find_eh_frame_hdr_for_ip_with(ip, custom_iter) }) else {
        // SAFETY: As above.
        let found =
            unsafe { reunwind_os::local_dwarf::find_unindexed_fde_with_bases(ip, custom_iter) };
        let result = found.map(|(fde, _, bases)| (fde, bases.data_base.unwrap_or(0), 0));
        let format = UnwDynInfoFormat::RemoteTable as c_int;
        // SAFETY: The caller supplied writable output, and the FDE is in the live image.
        return unsafe {
            reunwind_cabi_common::dwarf::write_table_proc_info(pi, format, need_unwind_info, result)
        };
    };

    let (format, table) = if hdr.is_64bit_table {
        (UnwDynInfoFormat::RemoteTable64, TableFormat::Sdata8Segbase)
    } else {
        (UnwDynInfoFormat::RemoteTable, TableFormat::Sdata4Segbase)
    };
    // SAFETY: The accessor caller keeps the address space and argument live.
    let mem = match unsafe { AccessorMemory::from_addr_space(as_ptr, arg) } {
        Ok(mem) => mem,
        Err(error) => return error.to_c_return(),
    };
    // LSB Core 5.0 §10.5.1. Avoid opening the backing file on the usual
    // PC-relative path. Only the index is relative to hdr.segbase.
    let mut bases = PointerBases::new_64(None);
    let mut first_start = None;
    let mut stale = false;
    let indexed = search_remote_unwind_table_with_key(
        &mem,
        hdr.table_data,
        hdr.fde_count,
        hdr.segbase,
        table,
        ip,
        bases.addr_size,
        |key, addr| {
            let fde = match parse_fde(&mem, addr, None, &bases) {
                Err(UnwindError::Invalid) if bases.data_base.is_none() => {
                    // SAFETY: The same iterator and accessor remain live.
                    bases = unsafe {
                        reunwind_os::local_dwarf::local_pointer_bases(
                            ip,
                            custom_iter,
                            Some(hdr.segbase),
                        )
                    }
                    .map_err(|_| UnwindError::Invalid)?;
                    parse_fde(&mem, addr, None, &bases)?
                }
                result => result?,
            };
            stale |= key != fde.start_ip;
            first_start.get_or_insert(fde.start_ip);
            (fde.start_ip..fde.end_ip)
                .contains(&ip)
                .then_some(fde)
                .ok_or(UnwindError::NoInfo)
        },
    );
    // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): Retry
    // suspect misses and shifted hits that could hide a nested FDE
    // with the object's record bounds and pointer bases.
    // Why: A forward shift can leave libunwind (commit f020b240)
    // looking at an earlier function or below the first key.
    let retry = match &indexed {
        Err(UnwindError::NoInfo) => stale || (first_start.is_none() && hdr.fde_count != 0),
        Ok(fde) => stale && fde.start_ip < ip,
        Err(_) => false,
    };
    if retry {
        // SAFETY: The caller keeps the same iterator and object live.
        let found =
            match unsafe { reunwind_os::local_dwarf::find_proc_fde_with_bases(ip, custom_iter) } {
                Ok((fde, gp, _)) => Ok((fde, gp, 0)),
                Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
                // This retry is speculative. An unrelated malformed record
                // must not suppress the PLT and frame-pointer fallbacks.
                Err(_) => indexed.map(|fde| (fde, bases.data_base.unwrap_or(hdr.segbase), 0)),
            };
        // SAFETY: The caller supplied writable output, as for the indexed path.
        return unsafe {
            reunwind_cabi_common::dwarf::write_table_proc_info(
                pi,
                format as c_int,
                need_unwind_info,
                found,
            )
        };
    }
    // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): Select the greatest
    // covering start, breaking ties in section order. After the nearest
    // entry misses, check an enclosing match against the mapped .eh_frame
    // section. If the section is unavailable, report no unwind information.
    // Interop impact: a function keeps its rows after a nested FDE, and a
    // wider record omitted from the index can supply the correct rows.
    // Callers such as perf that supply only an index lack bounds for a scan.
    // Why: Clang CFI jump tables linked by LLD contain overlapping ranges
    // (Chrome and Edge 159). LLD can drop duplicate starts even when its
    // index fills the header. libunwind's search (commit f020b240) checks
    // only the closest preceding entry.
    let result = indexed.and_then(|fde| {
        if first_start.is_some_and(|start| fde.start_ip < start) {
            reunwind_os::local_dwarf::scan_mapped_eh_frame(ip, hdr.segbase, Some(&fde))
                .map_err(|_| UnwindError::NoInfo)
        } else {
            Ok(fde)
        }
    });
    // SAFETY: The caller supplied writable output. All FDE addresses,
    // including the result of a mapped scan, refer to the live image.
    unsafe {
        reunwind_cabi_common::dwarf::write_table_proc_info(
            pi,
            format as c_int,
            need_unwind_info,
            result.map(|fde| (fde, bases.data_base.unwrap_or(hdr.segbase), 0)),
        )
    }
}

unsafe extern "C" fn local_find_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: The accessor caller supplies a live address space and writable output.
    unsafe { find_proc_info_with_source(as_ptr, ip, pi, need_unwind_info, arg).0 }
}

/// The second result is the registration this very lookup used, if any.
/// A separate membership check could race with registration or cancellation.
// SAFETY: The caller supplies the same live pointers as local_find_proc_info.
pub(crate) unsafe fn find_proc_info_with_source(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> (c_int, Option<DynEntry>) {
    if pi.is_null() {
        return (UnwindError::Invalid.to_c_return(), None);
    }
    // SAFETY: Forwards the caller's validated accessor arguments.
    if let Some((rc, entry)) = unsafe { find_dyn_proc_info(as_ptr, ip, pi, need_unwind_info, arg) }
    {
        return (rc, Some(entry));
    }
    // SAFETY: The same arguments remain valid for the ELF fallback.
    let rc = unsafe { find_phdr_proc_info(as_ptr, ip, pi, need_unwind_info, arg) };
    (rc, None)
}

unsafe extern "C" fn local_put_unwind_info(
    _as_ptr: UnwAddrSpacePtr,
    _pi: *mut UnwProcInfo,
    _arg: *mut c_void,
) {
}

unsafe extern "C" fn local_get_dyn_info_list_addr(
    _as_ptr: UnwAddrSpacePtr,
    dilap: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    if dilap.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `dilap` validated non-null above.
    unsafe { *dilap = process_dyn_info_list() as usize as UnwWord };
    UnwindError::Success.to_c_return()
}

// SAFETY: The caller supplies a word for the transfer and, for writes,
// permits exclusive modification of the destination.
unsafe extern "C" fn local_access_mem(
    _as_ptr: UnwAddrSpacePtr,
    addr: UnwWord,
    valp: *mut UnwWord,
    write: c_int,
    _arg: *mut c_void,
) -> c_int {
    if valp.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // Addresses come from unwound frames and may point into unmapped, `PROT_NONE`, or
    // read-only pages; `mem_validate` copies through the kernel, which fails instead of
    // raising `SIGSEGV`.
    let ok = if write != 0 {
        // SAFETY: `valp` is non-null and the caller passes a readable word.
        let val = unsafe { *valp };
        // SAFETY: The caller permits replacing this word and val is a local copy.
        unsafe { mem_validate::write(addr, &val.to_ne_bytes()) }
    } else {
        let mut buf = [0u8; size_of::<UnwWord>()];
        let ok = mem_validate::read(addr, &mut buf);
        if ok {
            // SAFETY: `valp` is non-null and the caller passes a writable word.
            unsafe { *valp = UnwWord::from_ne_bytes(buf) };
        }
        ok
    };
    if ok {
        UnwindError::Success.to_c_return()
    } else {
        UnwindError::Invalid.to_c_return()
    }
}

unsafe extern "C" fn local_access_reg(
    _as_ptr: UnwAddrSpacePtr,
    regnum: UnwRegnum,
    valp: *mut UnwWord,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if regnum < 0 || (regnum as usize) >= REG_OFFSETS.len() {
        return UnwindError::BadReg.to_c_return();
    }
    if valp.is_null() || arg.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    let slot =
        (arg as usize as u64).wrapping_add(REG_OFFSETS[regnum as usize]) as usize as *mut UnwWord;
    if write != 0 {
        // SAFETY: `arg` points to a valid `ucontext_t`, which holds the register at this offset.
        unsafe { *slot = *valp };
    } else {
        // SAFETY: `arg` points to a valid `ucontext_t`, which holds the register at this offset.
        unsafe { *valp = *slot };
    }
    UnwindError::Success.to_c_return()
}

unsafe extern "C" fn local_access_fpreg(
    _as_ptr: UnwAddrSpacePtr,
    _regnum: UnwRegnum,
    _valp: *mut UnwFpreg,
    _write: c_int,
    _arg: *mut c_void,
) -> c_int {
    UnwindError::BadReg.to_c_return()
}

/// Range of the context that holds every register in [`REG_OFFSETS`].
const REG_RANGE: core::ops::Range<u64> = {
    let (mut start, mut end) = (u64::MAX, 0);
    let mut reg = 0;
    while reg < REG_OFFSETS.len() {
        let offset = REG_OFFSETS[reg];
        if offset < start {
            start = offset;
        }
        if offset + 8 > end {
            end = offset + 8;
        }
        reg += 1;
    }
    start..end
};

/// Store the target frame's registers into the signal frame's `ucontext_t` at `uc`, keeping
/// the saved values of registers the cursor could not recover.
///
/// Returns `false` unless the parts of the frame the kernel reads back are readable and the
/// saved registers are writable. Do not switch to ordinary restoration on failure, as it uses
/// the red zone.
// SAFETY: The caller must own the live signal context and permit register updates.
unsafe fn prepare_sigreturn_frame(uc: u64, regs: &[Option<UnwWord>; REG_OFFSETS.len()]) -> bool {
    let Some(start) = uc.checked_add(REG_RANGE.start) else {
        return false;
    };
    // The registers are not contiguous on every system. Write the rest back unchanged.
    let mut saved = [0u8; (REG_RANGE.end - REG_RANGE.start) as usize];
    if !context::is_restorable(uc) || !mem_validate::read(start, &mut saved) {
        return false;
    }
    for (val, offset) in regs.iter().zip(REG_OFFSETS) {
        if let Some(val) = val {
            let at = (offset - REG_RANGE.start) as usize;
            saved[at..at + 8].copy_from_slice(&val.to_ne_bytes());
        }
    }
    // SAFETY: The caller authorizes writes to this context's general registers.
    unsafe { mem_validate::write(start, &saved) }
}

// SAFETY: The caller permits control transfer and modification of the live signal frame.
#[inline(never)]
unsafe extern "C" fn local_resume(
    _as_ptr: UnwAddrSpacePtr,
    cursor: *mut UnwCursor,
    arg: *mut c_void,
) -> c_int {
    if cursor.is_null() {
        return UnwindError::Invalid.to_c_return();
    }

    // Recover every general-purpose register plus RSP and RIP from `cursor`.
    // DEVIATION(x86-resume-write-error, unw_resume man page): On x86-64 and
    // i386, return any failed register recovery or installation to the caller
    // without invoking resume or transferring control. Earlier remote writes
    // may already have reached the target.
    // Why: libunwind (commit 80cf9885) ignores non-IP/SP
    // read errors and invokes resume even after a rejected IP or SP write.
    // Continuing with a partially restored frame causes silent register
    // corruption.

    // SAFETY: `cursor` is validated non-null above.
    let snapshot = match unsafe { remote::snapshot_regs(cursor) } {
        Ok(snapshot) => snapshot,
        Err(e) => return e.to_c_return(),
    };

    if snapshot[X86_64Regnum::Rip as usize].unwrap_or(0) == 0 {
        return UnwindError::InvalidIp.to_c_return();
    }
    if snapshot[X86_64Regnum::Rsp as usize].unwrap_or(0) == 0 {
        return UnwindError::BadFrame.to_c_return();
    }

    // After stepping through a signal frame, resume through that frame like the signal
    // trampoline does (`sigreturn(2)`): the kernel restores the registers and the signal mask
    // the signal interrupted together. Restoring the mask first and then jumping would let a
    // signal the handler kept blocked run nested inside the abandoned handler. The FPU state
    // and the alternate signal stack also return to their interrupted values.
    // SAFETY: `cursor` was validated non-null above.
    let sigctx = unsafe { remote::cursor_sigcontext_addr(cursor) };
    if sigctx != 0 {
        // SAFETY: The caller resumes its own live frame, with exclusive access to its context.
        if !unsafe { prepare_sigreturn_frame(sigctx, &snapshot) } {
            return UnwindError::BadFrame.to_c_return();
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: The direct or walked signal frame now holds the target registers.
        unsafe {
            sigreturn_x86_64(sigctx)
        }
        #[cfg(not(target_arch = "x86_64"))]
        return UnwindError::Invalid.to_c_return();
    }

    let mut uc = ResumeUcontextBuf([0; context::RESUME_BYTES]);
    for (val, offset) in snapshot.iter().zip(REG_OFFSETS) {
        let off = offset as usize;
        uc.0[off..off + 8].copy_from_slice(&val.unwrap_or(0).to_ne_bytes());
    }
    // Copy only the initialized FXSAVE controls. The captured context can
    // be on the stack we're about to leave (Intel SDM Vol. 2, FXSAVE).
    let mut controls = [0u8; 28];
    let Some(fp) = context::fp_state(arg as u64) else {
        return UnwindError::BadFrame.to_c_return();
    };
    if fp != 0 {
        if !mem_validate::read(fp, &mut controls[..2])
            || !fp
                .checked_add(24)
                .is_some_and(|mx| mem_validate::read(mx, &mut controls[24..]))
        {
            return UnwindError::BadFrame.to_c_return();
        }
        context::set_fp_controls(&mut uc.0, &controls);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: The GPRs and optional control slots stay live until the transfer.
    unsafe {
        setcontext_x86_64(uc.0.as_ptr().cast::<c_void>())
    }
    #[cfg(not(target_arch = "x86_64"))]
    UnwindError::Invalid.to_c_return()
}

/// Resolve a name with the registry and ELF readers in this library.
///
/// # Safety
/// SAFETY: The caller must provide writable outputs per unw_get_proc_name(3).
pub unsafe extern "C" fn local_get_proc_name(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    // 1. Check dynamically registered JIT symbols first.
    // SAFETY: Caller supplies `(buf, buf_len, offp)`.
    if let Some(rc) = unsafe { find_dyn_proc_name(ip, buf, buf_len, offp) } {
        return rc;
    }

    // Keep the verified image or separate debuginfo mapped through the copy.
    with_proc_name(ip, |sym| {
        if !offp.is_null() {
            // SAFETY: The caller supplies writable offset storage when non-null.
            unsafe { *offp = sym.offset };
        }
        // SAFETY: Caller supplies writable `(buf, buf_len)`.
        if unsafe { write_cstr_buf(sym.name, buf, buf_len) } {
            UnwindError::Success.to_c_return()
        } else {
            UnwindError::NoMem.to_c_return()
        }
    })
    .unwrap_or_else(|err| match err {
        UnwindError::NoMem => err.to_c_return(),
        _ => UnwindError::NoInfo.to_c_return(),
    })
}

unsafe extern "C" fn local_get_elf_filename(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    // DEVIATION(empty-name-buffer, unw_get_proc_name_by_ip man page): Reject zero-length
    // procedure name and ELF filename buffers with `-UNW_ENOMEM` before invoking accessors
    // or writing the name or offset. The pinned x86-64 libraries can write outside
    // the buffer even when returning the same error.
    // Why: A zero-length buffer has no room for a terminator. Upstream fixed the
    // analogous coredump filename lookup in commit e5237be0. The same bound applies
    // to both by-IP lookups (see also `unw_get_elf_filename_by_ip(3)`).
    if buf.is_null() || buf_len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    // SAFETY: The caller supplies `buf_len` writable bytes at non-null `buf`. Streaming the
    // pathname straight into them avoids a second `PATH_MAX` buffer on the stack.
    let Some(m) = (unsafe { reunwind_os::maps::find_mapping_for_ip_raw(-1, ip, buf, buf_len) })
    else {
        return UnwindError::NoInfo.to_c_return();
    };
    if m.path_len == 0 && !m.path_truncated {
        return UnwindError::NoInfo.to_c_return();
    }
    // DEVIATION(x86-64-truncated-filename-offset, unw_get_elf_filename_by_ip man page): For a
    // nonempty buffer, return the file offset even when the local filename is truncated. The pinned
    // x86-64 lookup leaves `offp` unchanged on `-UNW_ENOMEM`.
    // Why: The filename contract (commit 536e9d51) specifies a truncated name but leaves
    // the offset on error unspecified. The mapping already determines the offset
    // independently of the space available for the name.
    if !offp.is_null() {
        let img_off = ip.wrapping_sub(m.segbase).wrapping_add(m.mapoff);
        // SAFETY: `offp` validated non-null above.
        unsafe { *offp = img_off };
    }
    // A pathname longer than `buf` leaves a NUL-terminated prefix and fails with
    // `-UNW_ENOMEM` (`unw_get_elf_filename(3)` ERRORS).
    if m.path_truncated {
        UnwindError::NoMem.to_c_return()
    } else {
        UnwindError::Success.to_c_return()
    }
}

/// Default local-process x86-64 `unw_accessors_t` table.
pub const fn local_accessors() -> UnwAccessors {
    UnwAccessors {
        find_proc_info: Some(local_find_proc_info),
        put_unwind_info: Some(local_put_unwind_info),
        get_dyn_info_list_addr: Some(local_get_dyn_info_list_addr),
        access_mem: Some(local_access_mem),
        access_reg: Some(local_access_reg),
        access_fpreg: Some(local_access_fpreg),
        resume: Some(local_resume),
        get_proc_name: Some(local_get_proc_name),
        get_elf_filename: Some(local_get_elf_filename),
        get_proc_ip_range: None,
        ptrauth_insn_mask: None,
    }
}

const STOCK_LOCAL_ACCESSORS: UnwAccessors = local_accessors();

/// Return `true` when `acc` still points to this library's default `access_mem` and
/// `access_reg` callbacks, so direct `PageReadWindow` reads cannot skip caller-replaced
/// accessors on `unw_local_addr_space`.
#[inline]
pub(crate) fn uses_stock_local_mem_and_reg(acc: &UnwAccessors) -> bool {
    matches!(
        (acc.access_mem, STOCK_LOCAL_ACCESSORS.access_mem),
        (Some(a), Some(b)) if core::ptr::fn_addr_eq(a, b)
    ) && matches!(
        (acc.access_reg, STOCK_LOCAL_ACCESSORS.access_reg),
        (Some(a), Some(b)) if core::ptr::fn_addr_eq(a, b)
    )
}

#[cfg(not(unwind_step_trace))]
#[inline]
fn uses_stock_local_backtrace_accessors(acc: &UnwAccessors) -> bool {
    uses_stock_local_mem_and_reg(acc)
        && matches!(
            (acc.find_proc_info, STOCK_LOCAL_ACCESSORS.find_proc_info),
            (Some(a), Some(b)) if core::ptr::fn_addr_eq(a, b)
        )
}

/// Initialize a local unwind cursor from `uc` (`unw_init_local` / `unw_init_local2`).
///
/// # Safety
///
/// The caller grants exclusive access to writable, aligned cursor storage.
/// The local address space and the context selected by `flags` must remain
/// live while the cursor or any copy is used.
pub unsafe fn init_local(
    cursor: *mut UnwCursor,
    local_as: UnwAddrSpacePtr,
    uc: *mut c_void,
    flags: c_int,
) -> c_int {
    if uc.is_null() || (flags != 0 && flags != UnwInitLocal2Flags::SignalFrame as c_int) {
        return UnwindError::Invalid.to_c_return();
    }
    // DEVIATION(direct-signal-resume, unw_resume man page): Restore the live signal context even without walking a trampoline.
    // Why: Direct resume crashes on x86-64 or loses registers and the mask on s390x at commit 80cf9885.
    let capture = if flags == UnwInitLocal2Flags::SignalFrame as c_int {
        remote::Capture::Signal {
            resume_context: if context::live_signal_context(uc as u64) {
                uc as u64
            } else {
                0
            },
        }
    } else {
        remote::Capture::Local
    };
    // SAFETY: The caller supplies exclusive storage and keeps the address
    // space and its ucontext_t callback argument live for the cursor.
    unsafe { remote::init_cursor(cursor, local_as, uc, capture) }
}

#[cfg(not(unwind_step_trace))]
#[derive(Copy, Clone)]
enum FastReg {
    Val(u64),
    Mem(u64),
    Null,
}

#[cfg(not(unwind_step_trace))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FastRa {
    End,
    Offset(i64),
}

#[cfg(not(unwind_step_trace))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FastBp {
    Keep,
    Undefined,
    Offset(i64),
}

#[cfg(not(unwind_step_trace))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct FastFrame {
    cfa_is_bp: bool,
    cfa_off: i64,
    ra: FastRa,
    bp: FastBp,
}

#[cfg(not(unwind_step_trace))]
impl FastFrame {
    // 64-bit layout:
    //   bit  0     : cfa_is_bp (0 = RSP, 1 = RBP)
    //   bit  1     : ra_kind   (0 = End, 1 = Offset)
    //   bits 2..4  : bp_kind   (0 = Keep, 1 = Undefined, 2 = Offset)
    //   bits 4..28 : cfa_off   (24-bit signed, ±8 MiB)
    //   bits 28..46: ra_off    (18-bit signed, ±128 KiB)
    //   bits 46..64: bp_off    (18-bit signed, ±128 KiB)
    const CFA_MIN: i64 = -(1 << 23);
    const CFA_MAX: i64 = (1 << 23) - 1;
    const OFF18_MIN: i64 = -(1 << 17);
    const OFF18_MAX: i64 = (1 << 17) - 1;

    fn pack(self) -> Option<u64> {
        if !(Self::CFA_MIN..=Self::CFA_MAX).contains(&self.cfa_off) {
            return None;
        }
        let (ra_kind, ra_off) = match self.ra {
            FastRa::End => (0u64, 0i64),
            FastRa::Offset(off) if (Self::OFF18_MIN..=Self::OFF18_MAX).contains(&off) => (1, off),
            FastRa::Offset(_) => return None,
        };
        let (bp_kind, bp_off) = match self.bp {
            FastBp::Keep => (0u64, 0i64),
            FastBp::Undefined => (1, 0),
            FastBp::Offset(off) if (Self::OFF18_MIN..=Self::OFF18_MAX).contains(&off) => (2, off),
            FastBp::Offset(_) => return None,
        };
        Some(
            u64::from(self.cfa_is_bp)
                | (ra_kind << 1)
                | (bp_kind << 2)
                | (((self.cfa_off as u64) & 0xff_ffff) << 4)
                | (((ra_off as u64) & 0x3_ffff) << 28)
                | (((bp_off as u64) & 0x3_ffff) << 46),
        )
    }

    #[inline(always)]
    fn unpack(packed: u64) -> Self {
        let cfa_is_bp = (packed & 1) != 0;
        let ra_kind = (packed >> 1) & 1;
        let bp_kind = (packed >> 2) & 3;
        let cfa_off = ((packed << 36) as i64) >> 40;
        let ra_off = ((packed << 18) as i64) >> 46;
        let bp_off = (packed as i64) >> 46;
        let ra = if ra_kind == 0 {
            FastRa::End
        } else {
            FastRa::Offset(ra_off)
        };
        let bp = match bp_kind {
            0 => FastBp::Keep,
            1 => FastBp::Undefined,
            _ => FastBp::Offset(bp_off),
        };
        Self {
            cfa_is_bp,
            cfa_off,
            ra,
            bp,
        }
    }
}

#[cfg(not(unwind_step_trace))]
fn extract_fast_x86_64(cfi: &reunwind_dwarf::CfiRegState) -> Option<FastFrame> {
    use reunwind_dwarf::{CfaRule, RegRule};
    if cfi.is_signal_frame
        || cfi.addr_size != 8
        || cfi.return_addr_reg != X86_64Regnum::Rip as u64
        || cfi.reg_rule(X86_64Regnum::Rsp as u64) != RegRule::Default
    {
        return None;
    }
    // Reject any rule that invokes DWARF expression evaluation on another column
    // (dense or extended), since full `unw_step` may fail with `-UNW_ESTOPUNWIND`.
    for (_reg, rule) in cfi.reg_rules() {
        if matches!(
            rule,
            RegRule::Expression { .. } | RegRule::ValExpression { .. }
        ) {
            return None;
        }
    }
    let (cfa_is_bp, cfa_off) = match cfi.cfa {
        CfaRule::RegisterOffset { reg, offset } if reg == X86_64Regnum::Rsp as u64 => {
            (false, offset)
        }
        CfaRule::RegisterOffset { reg, offset } if reg == X86_64Regnum::Rbp as u64 => {
            (true, offset)
        }
        _ => return None,
    };
    let ra = match cfi.reg_rule(X86_64Regnum::Rip as u64) {
        RegRule::Default | RegRule::Undefined => FastRa::End,
        RegRule::Offset(off) => FastRa::Offset(off),
        _ => return None,
    };
    let bp = match cfi.reg_rule(X86_64Regnum::Rbp as u64) {
        RegRule::Default | RegRule::SameValue => FastBp::Keep,
        RegRule::Undefined => FastBp::Undefined,
        RegRule::Offset(off) => FastBp::Offset(off),
        _ => return None,
    };
    Some(FastFrame {
        cfa_is_bp,
        cfa_off,
        ra,
        bp,
    })
}

/// Fault-free cached fast path for `unw_backtrace`: reads `ucontext_t` and stack frames only via
/// `PageReadWindow<1024>` (`process_vm_readv`) and extracts compact rules under the shard lock
/// without copying full `CfiRegState` rows. Returns `None` on any miss or edge case so the caller
/// falls back cleanly to the full cursor walk (which populates the cache and overwrites `buffer`).
#[cfg(not(unwind_step_trace))]
// SAFETY: `local_as` and `uc` must be valid, and `buffer` must hold `size` writable slots.
unsafe fn fast_backtrace_skip_first(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
) -> Option<c_int> {
    use reunwind_cabi_common::abi::{CacheTarget, UnwAddrSpace};

    // SAFETY: Caller guarantees live `local_as`.
    if !unsafe {
        UnwAddrSpace::is_own(local_as)
            && (*local_as).is_local
            && uses_stock_local_backtrace_accessors(&(*local_as).accessors)
    } {
        return None;
    }
    let state = dyn_list_state();
    // SAFETY: `local_as` is our own live local space.
    let (cache, policy, seen) = unsafe {
        (
            UnwAddrSpace::cache(local_as),
            &(*local_as).caching_policy,
            &(*local_as).dyn_list_key,
        )
    };
    cache.sync_dyn_list(seen, state);
    if state.cancels_silently() {
        return None;
    }
    let (_, thread_tag) = cache.lookup_context(policy, CacheTarget::UNKEYED)?;

    const RBP_OFF: u64 = REG_OFFSETS[X86_64Regnum::Rbp as usize];
    const RSP_OFF: u64 = REG_OFFSETS[X86_64Regnum::Rsp as usize];
    const RIP_OFF: u64 = REG_OFFSETS[X86_64Regnum::Rip as usize];
    const MIN_OFF: u64 = {
        let mut m = RBP_OFF;
        if RSP_OFF < m {
            m = RSP_OFF;
        }
        if RIP_OFF < m {
            m = RIP_OFF;
        }
        m
    };
    const MAX_END: u64 = {
        let mut m = RBP_OFF + 8;
        if RSP_OFF + 8 > m {
            m = RSP_OFF + 8;
        }
        if RIP_OFF + 8 > m {
            m = RIP_OFF + 8;
        }
        m
    };
    let mut reg_buf = [0u8; (MAX_END - MIN_OFF) as usize];
    let uc_base = (uc as usize as u64).checked_add(MIN_OFF)?;
    if !mem_validate::read(uc_base, &mut reg_buf) {
        return None;
    }
    let read_uc = |off: u64| {
        let i = (off - MIN_OFF) as usize;
        let mut b = [0u8; 8];
        b.copy_from_slice(&reg_buf[i..i + 8]);
        u64::from_ne_bytes(b)
    };

    let mut window = mem_validate::PageReadWindow::<1024>::new();
    let mut ip = read_uc(RIP_OFF);
    let mut cfa = read_uc(RSP_OFF);
    let mut rbp = FastReg::Val(read_uc(RBP_OFF));
    let mut count: c_int = 0;

    while count < size {
        if ip == 0 {
            return (count > 0).then_some(count);
        }
        let lookup_ip = ip.saturating_sub(1);
        let frame =
            cache.read_fast(lookup_ip, thread_tag, |_pi, cfi| extract_fast_x86_64(cfi))??;
        let base = if frame.cfa_is_bp {
            match rbp {
                FastReg::Val(v) => v,
                FastReg::Mem(addr) => window.read_u64(addr)?,
                FastReg::Null => return None,
            }
        } else {
            cfa
        };
        let new_cfa = base.checked_add_signed(frame.cfa_off)?;
        let new_ip = match frame.ra {
            FastRa::End => return Some(count),
            FastRa::Offset(off) => {
                let ra_addr = new_cfa.checked_add_signed(off)?;
                if ra_addr == 0 {
                    return Some(count);
                }
                let val = window.read_u64(ra_addr)?;
                if val == 0 {
                    return Some(count);
                }
                val
            }
        };
        if new_ip == ip && new_cfa == cfa {
            return None;
        }
        rbp = match frame.bp {
            FastBp::Keep => rbp,
            FastBp::Undefined => FastReg::Null,
            FastBp::Offset(off) => match new_cfa.checked_add_signed(off) {
                Some(addr) if addr != 0 => match window.read_cached_u64(addr) {
                    Some(val) => FastReg::Val(val),
                    None => FastReg::Mem(addr),
                },
                _ => FastReg::Null,
            },
        };
        ip = new_ip;
        cfa = new_cfa;
        // SAFETY: `count < size` and caller guarantees `buffer` holds `size` writable slots.
        unsafe {
            *buffer.add(count as usize) = ip as usize as *mut c_void;
        }
        count += 1;
    }
    Some(count)
}

/// Fault-free cached fast path for `unw_backtrace` starting directly from the caller's entry
/// registers captured by the naked entry stub (`RIP`, `RSP`, `RBP`), avoiding `memset(1024)`,
/// full `getcontext_x86_64`, and validating the library's own stack `ucontext_t`.
///
/// Looks up packed rules in `fast_trace` (lock-free seqlock validated against `RsCache`'s epoch),
/// falling back to `RsCache::read_fast_with_epoch` on L1 misses. Returns `None` on any cache miss
/// or edge case so the caller falls back cleanly to [`backtrace_skip_first_slow`].
///
/// # Safety
///
/// `local_as` must be valid, and when `size > 0`, `buffer` must point to `size` writable slots.
#[cfg(not(unwind_step_trace))]
#[inline(never)]
pub unsafe fn fast_backtrace_from_caller(
    local_as: UnwAddrSpacePtr,
    fast_trace: &reunwind_cabi_common::cache::FastTraceCache,
    buffer: *mut *mut c_void,
    size: c_int,
    caller_rip: u64,
    caller_rsp: u64,
    caller_rbp: u64,
) -> Option<c_int> {
    use reunwind_cabi_common::abi::{CacheTarget, UnwAddrSpace};
    use reunwind_cabi_common::cache::FastTraceCache;

    if caller_rip == 0 {
        return None;
    }
    // SAFETY: Caller guarantees live `local_as`.
    if !unsafe {
        UnwAddrSpace::is_own(local_as)
            && (*local_as).is_local
            && uses_stock_local_backtrace_accessors(&(*local_as).accessors)
    } {
        return None;
    }
    let state = dyn_list_state();
    // SAFETY: `local_as` is our own live local space.
    let (cache, policy, seen) = unsafe {
        (
            UnwAddrSpace::cache(local_as),
            &(*local_as).caching_policy,
            &(*local_as).dyn_list_key,
        )
    };
    cache.sync_dyn_list(seen, state);
    if state.cancels_silently() {
        return None;
    }
    let (_, thread_tag) = cache.lookup_context(policy, CacheTarget::UNKEYED)?;
    let (set_mask, ways) = FastTraceCache::geometry(cache.active_slots_raw());

    // SAFETY: Caller guarantees `size > 0` and `buffer` holds `size` writable slots.
    unsafe {
        *buffer = caller_rip as usize as *mut c_void;
    }
    let mut count: c_int = 1;
    if count == size {
        return Some(count);
    }

    let mut window = mem_validate::PageReadWindow::<4096>::new();
    let mut ip = caller_rip;
    let mut cfa = caller_rsp;
    let mut rbp = FastReg::Val(caller_rbp);

    while count < size {
        let lookup_ip = ip.saturating_sub(1);
        let cur_epoch = cache.epoch_value();
        let frame = if let Some(packed) =
            fast_trace.get(cur_epoch, thread_tag, lookup_ip, set_mask, ways)
        {
            FastFrame::unpack(packed)
        } else {
            let (row_epoch, frame) =
                cache.read_fast_with_epoch(lookup_ip, thread_tag, |_pi, cfi| {
                    extract_fast_x86_64(cfi)
                })?;
            let frame = frame?;
            if let Some(packed) = frame.pack() {
                fast_trace.insert(row_epoch, thread_tag, lookup_ip, set_mask, ways, packed);
            }
            frame
        };
        let base = if frame.cfa_is_bp {
            match rbp {
                FastReg::Val(v) => v,
                FastReg::Mem(addr) => window.read_u64(addr)?,
                FastReg::Null => return None,
            }
        } else {
            cfa
        };
        let new_cfa = base.checked_add_signed(frame.cfa_off)?;
        let new_ip = match frame.ra {
            FastRa::End => return Some(count),
            FastRa::Offset(off) => {
                let ra_addr = new_cfa.checked_add_signed(off)?;
                if ra_addr == 0 {
                    return Some(count);
                }
                let val = window.read_u64(ra_addr)?;
                if val == 0 {
                    return Some(count);
                }
                val
            }
        };
        if new_ip == ip && new_cfa == cfa {
            return None;
        }
        rbp = match frame.bp {
            FastBp::Keep => rbp,
            FastBp::Undefined => FastReg::Null,
            FastBp::Offset(off) => match new_cfa.checked_add_signed(off) {
                Some(addr) if addr != 0 => match window.read_cached_u64(addr) {
                    Some(val) => FastReg::Val(val),
                    None => FastReg::Mem(addr),
                },
                _ => FastReg::Null,
            },
        };
        ip = new_ip;
        cfa = new_cfa;
        // SAFETY: `count < size` and caller guarantees `buffer` holds `size` writable slots.
        unsafe {
            *buffer.add(count as usize) = ip as usize as *mut c_void;
        }
        count += 1;
    }
    Some(count)
}

/// Full cursor fallback loop for `unw_backtrace`, skipping frame 0 in `uc`.
///
/// # Safety
///
/// `local_as` and `uc` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
pub unsafe fn backtrace_skip_first_slow(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
) -> c_int {
    let mut cursor = UnwCursor::default();
    // SAFETY: `cursor`, `local_as`, and `uc` are valid.
    if unsafe { init_local(&mut cursor, local_as, uc, 0) } < 0 {
        return 0;
    }

    let mut count: c_int = 0;
    while count < size {
        // SAFETY: `cursor` is valid.
        if unsafe { remote::step(&mut cursor) } <= 0 {
            break;
        }
        let mut ip: UnwWord = 0;
        // SAFETY: `cursor` and `&mut ip` are valid.
        if unsafe { remote::get_reg(&mut cursor, X86_64Regnum::Rip as c_int, &mut ip) } < 0 {
            break;
        }
        // SAFETY: `count < size` and caller guarantees `buffer` holds `size` slots.
        unsafe {
            *buffer.add(count as usize) = ip as usize as *mut c_void;
        }
        count += 1;
    }
    count
}

/// Collect up to `size` return addresses starting from the caller of the context captured in `uc`
/// (skipping frame 0 in `uc`, which is `unw_backtrace` itself).
///
/// Capturing `uc` directly in `unw_backtrace` and calling this helper makes the frame count
/// completely independent of debug vs. release tail-call optimization.
///
/// # Safety
///
/// `local_as` and `uc` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
pub unsafe fn backtrace_skip_first(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
) -> c_int {
    if buffer.is_null() || size <= 0 || uc.is_null() {
        return 0;
    }
    #[cfg(not(unwind_step_trace))]
    // SAFETY: `local_as`, `buffer`, `size`, and `uc` satisfy the caller's contract.
    if let Some(count) = unsafe { fast_backtrace_skip_first(local_as, buffer, size, uc) } {
        return count;
    }
    // SAFETY: `local_as`, `buffer`, `size`, and `uc` satisfy the caller's contract.
    unsafe { backtrace_skip_first_slow(local_as, buffer, size, uc) }
}

/// Collect up to `size` return addresses starting from the caller of `backtrace_local`.
///
/// # Safety
///
/// `local_as` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
#[inline(never)]
pub unsafe fn backtrace_local(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
) -> c_int {
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (local_as, buffer, size);
        0
    }
    #[cfg(target_arch = "x86_64")]
    {
        if buffer.is_null() || size <= 0 {
            return 0;
        }
        let mut uc = LocalUcontextBuf::zeroed();
        // SAFETY: `uc` is 1024-byte aligned storage for `ucontext_t`.
        if unsafe { getcontext_x86_64(uc.as_mut_ptr()) } != 0 {
            return 0;
        }
        // SAFETY: `uc` captured `backtrace_local`'s own frame; skip it so slot 0 is our caller.
        unsafe { backtrace_skip_first(local_as, buffer, size, uc.as_mut_ptr()) }
    }
}

/// Collect up to `size` instruction pointers starting from an explicit `ucontext_t` (`unw_backtrace2`).
///
/// # Safety
///
/// `local_as` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
pub unsafe fn backtrace2_local(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
    flag: c_int,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    if uc.is_null() {
        // SAFETY: Caller guarantees `buffer` holds `size` writable slots.
        return unsafe { backtrace_local(local_as, buffer, size) };
    }
    let mut cursor = UnwCursor::default();
    // SAFETY: `cursor`, `local_as`, and `uc` are valid.
    if unsafe { init_local(&mut cursor, local_as, uc, flag) } < 0 {
        return 0;
    }

    let mut ip: UnwWord = 0;
    // SAFETY: `cursor` and `&mut ip` are valid.
    if unsafe { remote::get_reg(&mut cursor, X86_64Regnum::Rip as c_int, &mut ip) } < 0 {
        return 0;
    }
    // SAFETY: `size > 0` and `buffer` is non-null.
    unsafe {
        *buffer = ip as usize as *mut c_void;
    }
    let mut count: c_int = 1;
    while count < size {
        // SAFETY: `cursor` is valid.
        if unsafe { remote::step(&mut cursor) } <= 0 {
            break;
        }
        // SAFETY: `cursor` and `&mut ip` are valid.
        if unsafe { remote::get_reg(&mut cursor, X86_64Regnum::Rip as c_int, &mut ip) } < 0 {
            break;
        }
        // SAFETY: `count < size` and `buffer` holds `size` slots.
        unsafe {
            *buffer.add(count as usize) = ip as usize as *mut c_void;
        }
        count += 1;
    }
    count
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use crate::abi::UnwAddrSpace;

    #[test]
    #[cfg_attr(miri, ignore = "calls inline assembly getcontext")]
    fn local_resume_rejects_zero_rip_and_rsp_without_modifying_context() {
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = UnwAddrSpace::new_local(local_accessors(), &CACHE);
        let rip_off = REG_OFFSETS[X86_64Regnum::Rip as usize] as usize;
        let rsp_off = REG_OFFSETS[X86_64Regnum::Rsp as usize] as usize;
        let rbx_off = REG_OFFSETS[X86_64Regnum::Rbx as usize] as usize;

        for is_signal in [false, true] {
            for (zero_rip, expected) in [
                (true, UnwindError::InvalidIp),
                (false, UnwindError::BadFrame),
            ] {
                let mut uc = LocalUcontextBuf::zeroed();
                // SAFETY: `uc` is aligned storage for a Linux/FreeBSD x86-64 `ucontext_t`.
                assert_eq!(unsafe { getcontext_x86_64(uc.as_mut_ptr()) }, 0);
                if zero_rip {
                    uc.0[rip_off..rip_off + 8].copy_from_slice(&0u64.to_ne_bytes());
                } else {
                    uc.0[rsp_off..rsp_off + 8].copy_from_slice(&0u64.to_ne_bytes());
                }
                let sentinel = 0x1234_5678_9abc_def0u64;
                uc.0[rbx_off..rbx_off + 8].copy_from_slice(&sentinel.to_ne_bytes());
                let before = uc.0;

                let capture = if is_signal {
                    remote::Capture::Signal {
                        resume_context: uc.as_mut_ptr() as u64,
                    }
                } else {
                    remote::Capture::Local
                };
                let mut cursor = UnwCursor::default();
                let rc =
                    // SAFETY: `cursor`, `space`, and `uc` live through the calls.
                    unsafe { remote::init_cursor(&mut cursor, &mut space, uc.as_mut_ptr(), capture) };
                assert_eq!(rc, 0);
                // SAFETY: `cursor` is initialized and points to live `space` and `uc`.
                let rc = unsafe { remote::resume(&mut cursor) };
                assert_eq!(
                    rc,
                    expected.to_c_return(),
                    "signal={is_signal} zero_rip={zero_rip}"
                );
                assert_eq!(uc.0, before, "context mutated on rejected local_resume");
            }
        }
    }

    #[test]
    fn local_access_reg_error_precedence() {
        let mut uc = LocalUcontextBuf::zeroed();
        let mut word = 0u64;
        // Invalid register returns BadReg even when value or arg is null.
        for bad_reg in [-1, REG_OFFSETS.len() as UnwRegnum] {
            // SAFETY: Invalid register numbers return before either pointer is dereferenced.
            unsafe {
                assert_eq!(
                    local_access_reg(
                        core::ptr::null_mut(),
                        bad_reg,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                    ),
                    UnwindError::BadReg.to_c_return()
                );
            }
        }
        // Valid register with null value or arg returns Invalid.
        // SAFETY: Null checks return before either pointer is dereferenced.
        unsafe {
            assert_eq!(
                local_access_reg(
                    core::ptr::null_mut(),
                    X86_64Regnum::Rip as UnwRegnum,
                    core::ptr::null_mut(),
                    0,
                    uc.as_mut_ptr(),
                ),
                UnwindError::Invalid.to_c_return()
            );
            assert_eq!(
                local_access_reg(
                    core::ptr::null_mut(),
                    X86_64Regnum::Rip as UnwRegnum,
                    &mut word,
                    0,
                    core::ptr::null_mut(),
                ),
                UnwindError::Invalid.to_c_return()
            );
        }
    }

    #[cfg(not(unwind_step_trace))]
    #[test]
    fn extract_fast_x86_64_rejects_non_native_addr_size_and_expressions() {
        use reunwind_dwarf::{CfaRule, CfiRegState, RegRule};

        let base_row = |addr_size: u8, sig: bool| {
            let mut row = CfiRegState::new(X86_64Regnum::Rip as u64, addr_size, sig);
            row.cfa = CfaRule::RegisterOffset {
                reg: X86_64Regnum::Rsp as u64,
                offset: 8,
            };
            row.set_reg_rule(X86_64Regnum::Rip as u64, RegRule::Offset(-8))
                .unwrap();
            row
        };

        // Valid simple frame.
        let good = base_row(8, false);
        assert!(extract_fast_x86_64(&good).is_some());

        // Reject 32-bit address size and signal frames.
        assert!(extract_fast_x86_64(&base_row(4, false)).is_none());
        assert!(extract_fast_x86_64(&base_row(8, true)).is_none());

        // Reject non-default RSP rule.
        let mut rsp_rule = base_row(8, false);
        rsp_rule
            .set_reg_rule(X86_64Regnum::Rsp as u64, RegRule::SameValue)
            .unwrap();
        assert!(extract_fast_x86_64(&rsp_rule).is_none());

        // Reject Expression / ValExpression on unrelated dense or extended columns.
        for col in [X86_64Regnum::Rbx as u64, 128] {
            let mut expr = base_row(8, false);
            expr.set_reg_rule(
                col,
                RegRule::Expression {
                    addr: 0x100,
                    len: 1,
                },
            )
            .unwrap();
            assert!(extract_fast_x86_64(&expr).is_none());

            let mut val_expr = base_row(8, false);
            val_expr
                .set_reg_rule(
                    col,
                    RegRule::ValExpression {
                        addr: 0x100,
                        len: 1,
                    },
                )
                .unwrap();
            assert!(extract_fast_x86_64(&val_expr).is_none());
        }
    }

    #[cfg(not(unwind_step_trace))]
    #[test]
    fn fast_frame_pack_unpack_round_trip_and_bounds() {
        let cases = [
            FastFrame {
                cfa_is_bp: false,
                cfa_off: FastFrame::CFA_MIN,
                ra: FastRa::End,
                bp: FastBp::Keep,
            },
            FastFrame {
                cfa_is_bp: true,
                cfa_off: FastFrame::CFA_MAX,
                ra: FastRa::Offset(FastFrame::OFF18_MIN),
                bp: FastBp::Undefined,
            },
            FastFrame {
                cfa_is_bp: false,
                cfa_off: 16,
                ra: FastRa::Offset(-8),
                bp: FastBp::Offset(FastFrame::OFF18_MAX),
            },
            FastFrame {
                cfa_is_bp: true,
                cfa_off: -16,
                ra: FastRa::Offset(FastFrame::OFF18_MAX),
                bp: FastBp::Offset(FastFrame::OFF18_MIN),
            },
        ];
        for frame in cases {
            let packed = frame.pack().expect("in-bounds frame must pack");
            assert_eq!(FastFrame::unpack(packed), frame);
        }

        let base = FastFrame {
            cfa_is_bp: false,
            cfa_off: 8,
            ra: FastRa::Offset(-8),
            bp: FastBp::Offset(-16),
        };
        assert!(
            FastFrame {
                cfa_off: FastFrame::CFA_MIN - 1,
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                cfa_off: FastFrame::CFA_MAX + 1,
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                ra: FastRa::Offset(FastFrame::OFF18_MIN - 1),
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                ra: FastRa::Offset(FastFrame::OFF18_MAX + 1),
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                bp: FastBp::Offset(FastFrame::OFF18_MIN - 1),
                ..base
            }
            .pack()
            .is_none()
        );
        assert!(
            FastFrame {
                bp: FastBp::Offset(FastFrame::OFF18_MAX + 1),
                ..base
            }
            .pack()
            .is_none()
        );
    }
}
