// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use super::abi::{
    UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwProcInfo, UnwTdepProcInfo, UnwWord,
};
use reunwind_cabi_common::addr_space::{self, AccessorMemory};
use reunwind_cabi_common::dwarf::{self, UNW_PI_FLAG_SIGNAL_FRAME};
use reunwind_core::UNW_PI_FLAG_DEBUG_FRAME;
use reunwind_core::{MemoryAccess, UnwDynInfoFormat, UnwindError};
use reunwind_dwarf::{FdeInfo, PointerBases};
use reunwind_os::local_dwarf::{
    find_proc_fde_with_bases, proc_fde_in_eh_frame_header, with_proc_name,
};
use reunwind_os::maps::{find_mapping_for_ip_raw, write_cstr_buf};

use super::CCursor;

// SAFETY: The caller provides a writable buffer of at least len bytes and an optional offset.
pub(super) unsafe extern "C" fn local_get_proc_name(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    if len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    if buf.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller provides at least one writable byte at buf.
    unsafe { buf.write(0) };
    // Look in the ELF symbols when a registration or cancellation holds the list.
    // SAFETY: The output buffer and offset satisfy this accessor's contract.
    if let Ok(Some(rc)) = unsafe { reunwind_cabi_common::registry::lookup_name(ip, buf, len, offp) }
    {
        return rc;
    }
    match with_proc_name(ip, |symbol| {
        if !offp.is_null() {
            // SAFETY: A non-null offp is writable per the accessor contract.
            unsafe { offp.write(symbol.offset) };
        }
        // SAFETY: The caller provides an output buffer of len writable bytes.
        unsafe { write_cstr_buf(symbol.name, buf, len) }
    }) {
        Ok(true) => 0,
        Ok(false) => UnwindError::NoMem.to_c_return(),
        Err(error) => error.to_c_return(),
    }
}

// SAFETY: The caller provides a writable buffer of at least len bytes and an optional offset.
pub(super) unsafe extern "C" fn local_get_elf_filename(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    if len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    if buf.is_null() || len > isize::MAX as usize {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller provides len writable bytes at the non-null buf.
    let Some(mapping) = (unsafe {
        buf.write(0);
        find_mapping_for_ip_raw(-1, ip, buf, len)
    }) else {
        return UnwindError::Unspecified.to_c_return();
    };
    if mapping.path_truncated {
        return UnwindError::NoMem.to_c_return();
    }
    if mapping.path_len == 0 {
        return UnwindError::NoInfo.to_c_return();
    }
    if !offp.is_null() {
        let Some(offset) = ip
            .checked_sub(mapping.segbase)
            .and_then(|off| off.checked_add(mapping.mapoff))
        else {
            return UnwindError::NoInfo.to_c_return();
        };
        // SAFETY: A non-null offp is writable per the accessor contract.
        unsafe { offp.write(offset) };
    }
    0
}

fn fde_size(fde: &FdeInfo) -> Result<c_int, UnwindError> {
    let span = fde
        .insns_end
        .checked_sub(fde.fde_addr)
        .ok_or(UnwindError::NoMem)?;
    c_int::try_from(span).map_err(|_| UnwindError::NoMem)
}

pub(super) fn proc_info(
    fde: FdeInfo,
    gp: UnwWord,
    need_unwind_info: c_int,
) -> Result<UnwProcInfo, UnwindError> {
    // unw_create_addr_space(3): the callback reports the format and the size in
    // bytes of its opaque data when requested. A loaded local ELF owns the FDE.
    let (format, unwind_info, unwind_info_size) = if need_unwind_info == 0 {
        (0, ptr::null_mut(), 0)
    } else {
        (
            UnwDynInfoFormat::Table as c_int,
            fde.fde_addr as usize as *mut c_void,
            fde_size(&fde)?,
        )
    };
    Ok(UnwProcInfo {
        start_ip: fde.start_ip,
        end_ip: fde.end_ip,
        lsda: fde.lsda,
        handler: fde.cie.handler,
        gp,
        flags: if fde.cie.is_signal_frame {
            UNW_PI_FLAG_SIGNAL_FRAME
        } else {
            0
        },
        format,
        unwind_info_size,
        unwind_info,
        extra: UnwTdepProcInfo::default(),
    })
}

// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback contract.
pub(super) unsafe fn loaded_fde(
    ip: u64,
    hook: Option<reunwind_os::phdr::RawIteratePhdrFunc>,
    need: c_int,
) -> Result<(FdeInfo, PointerBases, UnwProcInfo), UnwindError> {
    // SAFETY: The caller maintains the installed iterator's lifetime.
    match unsafe { find_proc_fde_with_bases(ip, hook) } {
        Ok((fde, gp, bases)) => Ok((fde, bases, proc_info(fde, gp, need)?)),
        #[cfg(target_arch = "loongarch64")]
        Err(UnwindError::NoInfo) => {
            // SAFETY: Forwards the caller's iterator.
            let (fde, base, size, gp) =
                unsafe { reunwind_cabi_common::debug_frame::local_fde(ip, hook) }?;
            let mut info = proc_info(fde, gp, need)?;
            info.flags |= UNW_PI_FLAG_DEBUG_FRAME;
            if need != 0 {
                info.gp = base;
                info.unwind_info_size = size;
            }
            Ok((fde, PointerBases::new_64(None), info))
        }
        Err(error) => Err(error),
    }
}

// SAFETY: A non-null output pointer points to writable procedure info storage.
pub(super) unsafe extern "C" fn local_find_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    _arg: *mut c_void,
) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The callback receives the live address space used for the lookup.
    let hook = unsafe { super::address_space::local_hook(as_ptr) };
    match super::dynamic::lookup(ip, need_unwind_info, hook) {
        Ok(Some(entry)) => {
            // SAFETY: The caller provides writable procedure info storage.
            unsafe { pi.write(entry.info) };
            return 0;
        }
        Err(e) => return e.to_c_return(),
        Ok(None) => {}
    }
    // SAFETY: The installed iterator follows the public setter contract.
    match unsafe { loaded_fde(ip, hook, need_unwind_info) } {
        Ok((_, _, info)) => {
            // SAFETY: The caller provides writable procedure info storage.
            unsafe { pi.write(info) };
            0
        }
        Err(error) => error.to_c_return(),
    }
}

type NameLookup = unsafe extern "C" fn(
    UnwAddrSpacePtr,
    UnwWord,
    *mut c_char,
    usize,
    *mut UnwWord,
    *mut c_void,
) -> c_int;

// SAFETY: The caller supplies an initialized cursor and writable name and offset buffers.
unsafe fn cursor_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    lookup: NameLookup,
) -> c_int {
    // SAFETY: The caller provides an initialized, exclusively accessible cursor.
    let claimed = match unsafe { CCursor::from_raw(cursor) } {
        Ok(cursor) => cursor,
        Err(error) => return error.to_c_return(),
    };
    let frame = &claimed.frame;
    let ip = frame.metadata_lookup_ip();
    // SAFETY: The local accessor only uses ip and the caller's writable buffers.
    let rc = unsafe { lookup(ptr::null_mut(), ip, buf, len, offp, ptr::null_mut()) };
    if rc == 0 && !offp.is_null() {
        let adjust = frame.pc().saturating_sub(ip);
        // SAFETY: The successful accessor initialized this writable offset word.
        unsafe { offp.write(offp.read().wrapping_add(adjust)) };
    }
    rc
}

// SAFETY: The caller supplies an initialized cursor and writable name and offset buffers.
#[unsafe(export_name = local_symbol!("get_proc_name"))]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards the caller's cursor and output buffers.
    unsafe { cursor_name(cursor, buf, len, offp, local_get_proc_name) }
}

// SAFETY: The caller supplies an initialized address space and writable name and offset buffers.
#[unsafe(export_name = local_symbol!("get_proc_name_by_ip"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_proc_name_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards the caller's address space, argument, and output buffers.
    unsafe { addr_space::get_proc_name_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

// SAFETY: The caller supplies an initialized cursor and writable filename and offset buffers.
#[unsafe(export_name = local_symbol!("get_elf_filename"))]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards the caller's cursor and output buffers.
    unsafe { cursor_name(cursor, buf, len, offp, local_get_elf_filename) }
}

// SAFETY: The caller supplies an initialized address space and writable filename and offset buffers.
#[unsafe(export_name = local_symbol!("get_elf_filename_by_ip"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_elf_filename_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards the caller's address space, argument, and output buffers.
    unsafe { addr_space::get_elf_filename_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

// SAFETY: The caller supplies an initialized cursor and writable procedure info.
#[unsafe(export_name = local_symbol!("get_proc_info"))]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_proc_info(cursor: *mut UnwCursor, pi: *mut UnwProcInfo) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller provides an initialized, exclusively accessible cursor.
    let cursor = match unsafe { CCursor::from_raw(cursor) } {
        Ok(cursor) => cursor,
        Err(error) => return error.to_c_return(),
    };
    #[cfg(any(target_arch = "loongarch64", target_arch = "riscv64"))]
    let pc = cursor.frame.pc();
    let ip = cursor.frame.metadata_lookup_ip();
    let space = cursor.header.space;
    // SAFETY: `is_own` validates nullability, `ADDR_SPACE_MAGIC`, and the live
    // `rs_cache` layout before `UnwAddrSpace::cache(space)` dereferences it.
    if unsafe { super::abi::UnwAddrSpace::is_own(space) } {
        // SAFETY: `is_own(space)` succeeded above, so `space` is a live native
        // local address space with this library's layout and `rs_cache` pointer.
        let (cache, policy, seen) = unsafe {
            (
                super::abi::UnwAddrSpace::cache(space),
                &(*space).caching_policy,
                &(*space).dyn_list_key,
            )
        };
        cache.sync_dyn_list(seen, reunwind_cabi_common::registry::DynListState::own());
        if let Some((_, tag)) =
            cache.lookup_context(policy, reunwind_cabi_common::abi::CacheTarget::UNKEYED)
            && let Some(cached) = cache.read_proc_info(ip, tag)
        {
            // SAFETY: `pi` is validated non-null above and writable per contract.
            unsafe { pi.write(cached) };
            return 0;
        }
    }
    // SAFETY: The local accessor only uses the live space, IP and writable output.
    let rc = unsafe { local_find_proc_info(space, ip, pi, 0, ptr::null_mut()) };
    #[cfg(any(target_arch = "loongarch64", target_arch = "riscv64"))]
    if rc < 0 {
        // Intended: a cursor reports success for every lookup error, as in libunwind.
        // See docs/intended-behaviour.md.
        // SAFETY: The C caller supplies writable procedure info storage.
        unsafe { pi.write(super::abi::fallback_proc_info(pc)) };
        return 0;
    }
    // DEVIATION(s390x-proc-info, unw_get_proc_info man page): Propagate lookup failures.
    // Why: libunwind (commit 80cf9885) fabricates a one-byte range even for a rejected FDE.
    rc
}

// SAFETY: The caller supplies an initialized address space and writable procedure info.
#[unsafe(export_name = local_symbol!("get_proc_info_by_ip"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards the caller's address space, argument, and output pointer.
    unsafe { addr_space::get_proc_info_by_ip(as_ptr, ip, pi, arg) }
}

// SAFETY: The caller supplies a live address space with accessors that accept arg and writable pi.
#[unsafe(export_name = local_symbol!("get_proc_info_in_range"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn get_proc_info_in_range(
    start_ip: UnwWord,
    end_ip: UnwWord,
    eh_frame_table: UnwWord,
    eh_frame_table_len: UnwWord,
    _exidx_frame_table: UnwWord,
    _exidx_frame_table_len: UnwWord,
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    if as_ptr.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    if !(start_ip..end_ip).contains(&ip) || eh_frame_table == 0 || eh_frame_table_len == 0 {
        return UnwindError::NoInfo.to_c_return();
    }
    // SAFETY: The caller supplies a live address space and an accessor argument.
    let memory = match unsafe { AccessorMemory::from_addr_space(as_ptr, arg) } {
        Ok(memory) => memory,
        Err(error) => return error.to_c_return(),
    };
    match proc_fde_in_eh_frame_header(&memory, eh_frame_table, eh_frame_table_len, ip)
        .and_then(|fde| proc_info(fde, 0, need_unwind_info))
    {
        Ok(mut info) => {
            // SAFETY: The caller supplies a live address space. Remote FDEs must be
            // read through access_mem rather than dereferencing their target addresses.
            if need_unwind_info != 0 && !unsafe { (*as_ptr).is_local } {
                info.format = UnwDynInfoFormat::RemoteTable as c_int;
            }
            // SAFETY: The caller provides writable procedure info storage.
            unsafe { pi.write(info) };
            0
        }
        Err(error) => error.to_c_return(),
    }
}

// SAFETY: The caller supplies writable ELF descriptors and a mapped image or valid path.
#[unsafe(export_name = local_symbol!("dwarf_find_unwind_table"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    // SAFETY: Forward the ELF mapping and its runtime coordinates.
    unsafe { dwarf::dwarf_find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

// SAFETY: The caller keeps the active table storage valid for the duration of the search.
pub(super) unsafe fn lookup_table_fde<M: MemoryAccess>(
    ip: u64,
    di: &UnwDynInfo,
    memory: impl FnOnce() -> Result<M, UnwindError>,
) -> Result<(FdeInfo, u64, c_int), UnwindError> {
    // The pinned AArch64 ABI also exports a constructor for indexed debug-frame descriptors.
    #[cfg(target_arch = "aarch64")]
    if let Some(result) = super::debug_frame::lookup(di, ip) {
        return result;
    }
    // SAFETY: The registration holds every table referenced by this descriptor live.
    unsafe { dwarf::lookup_table_fde_with(ip, di, memory) }
}

// SAFETY: The caller supplies a live address space, table, and writable procedure info.
#[unsafe(export_name = local_symbol!("dwarf_search_unwind_table"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Search no
    // table through a foreign space.
    // SAFETY: The caller keeps a non-null address space live for the call.
    let Some(is_local) = (unsafe { super::abi::UnwAddrSpace::locality(as_ptr) }) else {
        return UnwindError::Invalid.to_c_return();
    };
    if di.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller keeps the table and any accessor argument live through the search.
    let di = unsafe { &*di };
    // SAFETY: The caller keeps the address space, table and accessor argument live.
    let result =
        unsafe { lookup_table_fde(ip, di, || AccessorMemory::from_addr_space(as_ptr, arg)) };
    let (fde, base, debug_len) = match result {
        Ok(found) => found,
        Err(e) => return e.to_c_return(),
    };
    // Opaque local unwind data points into the live image. For .debug_frame the
    // evaluator also needs the containing section to resolve the FDE's CIE.
    let size = if need_unwind_info == 0 || debug_len != 0 {
        debug_len
    } else {
        match fde_size(&fde) {
            Ok(size) => size,
            Err(e) => return e.to_c_return(),
        }
    };
    // SAFETY: Write only the fields supplied by this lookup. The native ABI
    // preserves caller-supplied gp for .eh_frame and the opaque fields on a range-only search.
    unsafe {
        (*pi).start_ip = fde.start_ip;
        (*pi).end_ip = fde.end_ip;
        (*pi).handler = fde.cie.handler;
        (*pi).lsda = fde.lsda;
        (*pi).flags = if fde.cie.is_signal_frame {
            UNW_PI_FLAG_SIGNAL_FRAME
        } else {
            0
        };
        if debug_len != 0 {
            (*pi).flags |= UNW_PI_FLAG_DEBUG_FRAME;
        }
        if need_unwind_info != 0 {
            if debug_len != 0 {
                (*pi).gp = base;
            }
            (*pi).format = if is_local || di.format == UnwDynInfoFormat::Table as c_int {
                UnwDynInfoFormat::Table as c_int
            } else {
                di.format
            };
            (*pi).unwind_info = fde.fde_addr as usize as *mut c_void;
            (*pi).unwind_info_size = size;
        }
    }
    0
}
