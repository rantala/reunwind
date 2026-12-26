// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Procedure lookup in ELF32 and dynamically registered i386 tables.

use super::{debug_frame, dynamic};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use reunwind_cabi_common::addr_space::{self, AccessorMemory};
use reunwind_cabi_common::{dwarf, dwarf32};
use reunwind_common_x86::{
    UnwAddrSpace, UnwAddrSpacePtr, UnwDynInfo, UnwElfDynInfo, UnwProcInfo, UnwWord,
};
use reunwind_core::{UnwDynInfoFormat, UnwindError};
use reunwind_dwarf::FdeInfo;
use reunwind_os_linux::{mem_validate::LocalMemory, phdr};

#[path = "../native32/elf.rs"]
mod elf32;
pub(super) use elf32::{local_get_elf_filename, local_get_proc_name};
#[path = "../native32/tables.rs"]
mod debug_tables;
pub(super) use debug_tables::table_info;

fn dwarf_info(fde: FdeInfo, gp: u32, need: c_int) -> Result<UnwProcInfo, UnwindError> {
    // Corrupt values above the 32-bit target width must fail instead of truncating.
    let to_u32 = |v: u64| u32::try_from(v).map_err(|_| UnwindError::NoInfo);
    let unwind_info_size = if need == 0 {
        0
    } else {
        let span = fde
            .insns_end
            .checked_sub(fde.fde_addr)
            .ok_or(UnwindError::NoMem)?;
        c_int::try_from(span).map_err(|_| UnwindError::NoMem)?
    };
    Ok(UnwProcInfo {
        start_ip: to_u32(fde.start_ip)?,
        end_ip: to_u32(fde.end_ip)?,
        lsda: to_u32(fde.lsda)?,
        handler: to_u32(fde.cie.handler)?,
        gp,
        flags: if fde.cie.is_signal_frame {
            dwarf::UNW_PI_FLAG_SIGNAL_FRAME as u32
        } else {
            0
        },
        format: if need == 0 {
            UnwDynInfoFormat::Table
        } else {
            UnwDynInfoFormat::RemoteTable
        } as c_int,
        unwind_info: if need == 0 {
            ptr::null_mut()
        } else {
            fde.fde_addr as usize as *mut c_void
        },
        unwind_info_size,
        extra: Default::default(),
    })
}

// SAFETY: A supplied hook must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub(super) unsafe fn loaded_info(
    ip: u32,
    need: c_int,
    hook: Option<phdr::RawIteratePhdrFunc>,
) -> Result<UnwProcInfo, UnwindError> {
    let lookup = |tables: elf32::ImageTables, debug: &mut dyn FnMut() -> Option<UnwProcInfo>| {
        let result = tables
            .eh
            .ok_or(UnwindError::NoInfo)
            .and_then(|(header, len)| {
                dwarf32::find_fde(
                    &LocalMemory,
                    header,
                    len,
                    Some((tables.start, tables.end)),
                    tables.gp,
                    ip,
                )
            })
            .and_then(|fde| dwarf_info(fde, tables.gp, need));
        let mut info = match result {
            Err(UnwindError::NoInfo) => debug().ok_or(UnwindError::NoInfo)?,
            info => info?,
        };
        if need == 0 {
            info.format = 0;
            info.gp = tables.gp;
            info.unwind_info_size = 0;
        } else {
            info.format = UnwDynInfoFormat::Table as c_int;
        }
        Ok(info)
    };
    // SAFETY: Forwards the caller's hook.
    unsafe { elf32::with_tables(ip, need, hook, lookup) }
}

// SAFETY: A successful lookup may write one record to pi.
unsafe fn write_info(pi: *mut UnwProcInfo, result: Result<UnwProcInfo, UnwindError>) -> c_int {
    match result {
        Ok(info) => {
            // SAFETY: The caller provides one writable procedure record.
            unsafe { pi.write(info) };
            0
        }
        Err(error) => error.to_c_return(),
    }
}

// SAFETY: pi is writable procedure-info storage. The table helper ABI updates
// the range and GOT. Preserve opaque fields for metadata-only requests.
unsafe fn write_table_info(
    pi: *mut UnwProcInfo,
    result: Result<UnwProcInfo, UnwindError>,
    need: c_int,
    local: bool,
) -> c_int {
    let info = match result {
        Ok(info) => info,
        Err(error) => return error.to_c_return(),
    };
    // SAFETY: Write individual outputs without reading uninitialized C fields.
    unsafe {
        (*pi).start_ip = info.start_ip;
        (*pi).end_ip = info.end_ip;
        (*pi).lsda = info.lsda;
        (*pi).handler = info.handler;
        // Always overwrite flags, as the native64 writer does: a reused record
        // must not keep a stale signal-frame bit from an earlier lookup.
        (*pi).flags = info.flags;
        // The FDE is parsed again during stepping. Its data-relative
        // operands need the same GOT (Intel386 psABI §2.5).
        if need != 0 || info.flags & reunwind_core::UNW_PI_FLAG_DEBUG_FRAME as u32 == 0 {
            (*pi).gp = info.gp;
        }
        if need != 0 {
            (*pi).format = if local {
                UnwDynInfoFormat::Table as c_int
            } else {
                info.format
            };
            (*pi).unwind_info_size = info.unwind_info_size;
            (*pi).unwind_info = info.unwind_info;
        }
    }
    0
}

// SAFETY: The address space and its iterator remain live and pi is writable.
pub(super) unsafe extern "C" fn local_find_proc_info(
    space: UnwAddrSpacePtr,
    ip: u32,
    pi: *mut UnwProcInfo,
    need: c_int,
    _: *mut c_void,
) -> c_int {
    if space.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller keeps the registered iterator and address space live.
    let hook = unsafe { addr_space::iterate_phdr_function(space) };
    // SAFETY: The caller keeps the registered iterator live.
    let result = unsafe {
        dynamic::lookup(ip, need, hook)
            .and_then(|entry| entry.map_or_else(|| loaded_info(ip, need, hook), Ok))
    };
    // SAFETY: The caller provides a writable procedure record.
    unsafe { write_info(pi, result) }
}

// SAFETY: The caller supplies valid C ABI input and output buffers for this address space.
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_get_proc_name_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name-by-ip lookup.
    unsafe { addr_space::get_proc_name_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

// SAFETY: The caller supplies valid C ABI input and output buffers for this address space.
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_get_elf_filename_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename-by-ip lookup.
    unsafe { addr_space::get_elf_filename_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

// SAFETY: The caller supplies valid C ABI input and output buffers for this address space.
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { addr_space::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

// SAFETY: The caller supplies valid C ABI input and output buffers for this address space.
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_get_proc_info_in_range(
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
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Search no
    // table through a foreign space.
    //
    // SAFETY: The caller keeps a non-null address space live for the call.
    let Some(local) = (unsafe { UnwAddrSpace::locality(as_ptr) }) else {
        return UnwindError::Invalid.to_c_return();
    };
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    if !(start_ip..end_ip).contains(&ip) || eh_frame_table_len == 0 {
        return UnwindError::NoInfo.to_c_return();
    }
    // SAFETY: The address space and accessor argument remain live during lookup.
    let result = unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }.and_then(|mem| {
        // The range API supplies no GOT for data-relative FDE fields.
        dwarf32::find_fde(&mem, eh_frame_table, eh_frame_table_len, None, 0, ip)
            .and_then(|fde| dwarf_info(fde, 0, need_unwind_info))
    });
    // SAFETY: The caller provides one writable procedure record.
    unsafe { write_table_info(pi, result, need_unwind_info, local) }
}

// SAFETY: edi is a writable image descriptor; a supplied image or pathname
// remains readable throughout the call.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    space: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: u32,
    mapoff: u32,
    ip: u32,
) -> c_int {
    // SAFETY: Forward the original image, path, and coordinates. This opens an absent image.
    let found = unsafe { dwarf32::find_unwind_table(edi, space, path, segbase, mapoff, ip) };
    // SAFETY: The caller keeps the ELF image and path live.
    unsafe { debug_tables::add_debug_table(found, edi, path, segbase, mapoff, ip) }
}

// SAFETY: The address space, table, output and optional callback argument obey the public ABI.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_dwarf_search_unwind_table(
    space: UnwAddrSpacePtr,
    ip: u32,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Search no
    // table through a foreign space.
    //
    // SAFETY: The caller keeps a non-null address space live for the call.
    let Some(local) = (unsafe { UnwAddrSpace::locality(space) }) else {
        return UnwindError::Invalid.to_c_return();
    };
    if di.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The table and accessor argument remain live during the search.
    let result = unsafe {
        table_info(&*di, ip, need, || {
            AccessorMemory::from_addr_space(space, arg)
        })
    };
    // SAFETY: The caller provides a writable procedure record.
    unsafe { write_table_info(pi, result, need, local) }
}
