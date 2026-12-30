// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native Arm ELF lookups. Loaded EXIDX and EH frame data use fault-checked
//! process memory. File-only debug frames remain available after the file map closes.

use super::{METHOD_DWARF, METHOD_EXIDX, debug_frame, dynamic, tables};
use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::Ordering;
use reunwind_cabi_common::{addr_space, dwarf32};
use reunwind_common_arm::{UnwAddrSpacePtr, UnwDynInfo, UnwElfDynInfo, UnwProcInfo, UnwWord};
use reunwind_core::{UnwDynInfoFormat, UnwindError};

use reunwind_os::{mem_validate::LocalMemory, phdr};

#[path = "../native32/elf.rs"]
mod elf32;
use elf32::ImageTables;
pub(super) use elf32::{local_get_elf_filename, local_get_proc_name};

#[path = "../native32/tables.rs"]
mod debug_tables;
use tables::dwarf_info;

// SAFETY: The caller keeps the descriptor and its active table live.
// Both registered and explicitly supplied indices use the Arm FDE data
// base. File-only debug tables require the shared retained-section path.
pub(super) unsafe fn table_info<M: reunwind_core::MemoryAccess>(
    di: &UnwDynInfo,
    ip: u32,
    need: c_int,
    memory: impl FnOnce() -> Result<M, UnwindError>,
) -> Result<UnwProcInfo, UnwindError> {
    let format = di.format;
    if format == UnwDynInfoFormat::RemoteTable as c_int
        || format == UnwDynInfoFormat::RemoteTable64 as c_int
        || format == UnwDynInfoFormat::IpOffset as c_int
    {
        // SAFETY: The validated descriptor contains a live remote index.
        return unsafe { tables::dwarf_table_info(&memory()?, ip, di, need) };
    }
    // SAFETY: The caller keeps the debug table live through the lookup.
    unsafe { debug_tables::table_info(di, ip, need, memory) }
}

impl ImageTables {
    fn lookup(
        &self,
        ip: u32,
        need: c_int,
        methods: c_int,
        debug: impl FnOnce() -> Option<UnwProcInfo>,
    ) -> Result<UnwProcInfo, UnwindError> {
        // The native Arm find_proc_info ABI first checks DWARF, including a
        // file-only .debug_frame. EXIDX uses an inclusive end_ip on this ABI.
        let mut info = if methods & METHOD_DWARF != 0 {
            let from_header = match self.eh {
                Some((addr, len)) => dwarf32::find_fde(
                    &LocalMemory,
                    addr,
                    len,
                    Some((self.start, self.end)),
                    self.gp,
                    ip,
                )
                .and_then(|fde| dwarf_info(fde, self.gp, need)),
                None => Err(UnwindError::NoInfo),
            };
            match from_header {
                Ok(info) => Some(info),
                Err(UnwindError::NoInfo) => debug(),
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        if info.is_none()
            && methods & METHOD_EXIDX != 0
            && let Some((addr, len)) = self.exidx
        {
            info = Some(tables::exidx_info(
                &LocalMemory,
                ip,
                self.start,
                self.end,
                addr,
                len,
                need,
            )?);
        }
        let mut info = info.ok_or(UnwindError::NoInfo)?;
        if need == 0 {
            info.gp = if info.format == UnwDynInfoFormat::ArmExidx as c_int {
                0
            } else {
                self.gp
            };
            info.format = 0;
            info.unwind_info_size = 0;
            info.unwind_info = core::ptr::null_mut();
        }
        Ok(info)
    }
}

// SAFETY: A supplied hook must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub(super) unsafe fn loaded_info(
    ip: u32,
    need: c_int,
    methods: c_int,
    hook: Option<phdr::RawIteratePhdrFunc>,
) -> Result<UnwProcInfo, UnwindError> {
    let ip = ip & !1; // AAELF32 §5.5.3: Thumb function pointers carry the state in bit zero.
    // SAFETY: Forwards the caller's hook.
    unsafe {
        elf32::with_tables(ip, need, hook, |tables, debug| {
            tables.lookup(ip, need, methods, debug)
        })
    }
}

// SAFETY: space is live and pi points to writable procedure information.
pub(super) unsafe extern "C" fn local_find_proc_info(
    space: UnwAddrSpacePtr,
    ip: u32,
    pi: *mut UnwProcInfo,
    need: c_int,
    _: *mut c_void,
) -> c_int {
    if pi.is_null() || space.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    super::init_unwind_method();
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Only read
    // the private method pointer from an address space owned by this library.
    // SAFETY: `is_own` validates ownership before dereferencing private fields.
    let method = unsafe {
        if reunwind_common_arm::UnwAddrSpace::is_own(space) {
            (*space)
                .arm_unwind_method
                .unwrap_or(&super::_Uarm_unwind_method)
        } else {
            &super::_Uarm_unwind_method
        }
    }
    .load(Ordering::Relaxed);
    // SAFETY: `iterate_phdr_function` checks ownership before reading the hook.
    let hook = unsafe { addr_space::iterate_phdr_function(space) };
    let (method, need) = if need == reunwind_common_arm::native::LOCAL_DWARF_ONLY {
        (METHOD_DWARF, 1)
    } else {
        (method, need)
    };
    // SAFETY: The caller keeps the registered iterator live.
    let result = unsafe {
        dynamic::lookup(ip, need, method, hook)
            .and_then(|entry| entry.map_or_else(|| loaded_info(ip, need, method, hook), Ok))
    };
    // SAFETY: The caller supplies writable procedure info.
    unsafe { tables::write_info(pi, result) }
}

// SAFETY: The caller supplies valid C ABI input and output buffers for this address space.
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_proc_name_by_ip(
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
pub unsafe extern "C" fn _ULarm_get_elf_filename_by_ip(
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
pub unsafe extern "C" fn _ULarm_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    super::init_unwind_method();
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine,
    // searching both Arm EXIDX and DWARF dynamic registrations.
    unsafe {
        addr_space::get_proc_info_by_ip_with(as_ptr, ip, pip, arg, tables::search_unwind_table)
    }
}

// SAFETY: The caller supplies valid C ABI input and output buffers for this address space.
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_proc_info_in_range(
    start_ip: UnwWord,
    end_ip: UnwWord,
    eh_frame_table: UnwWord,
    eh_frame_table_len: UnwWord,
    exidx_frame_table: UnwWord,
    exidx_frame_table_len: UnwWord,
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    super::init_unwind_method();
    // SAFETY: Forwards C ABI arguments to validated range lookup routine.
    unsafe {
        tables::get_proc_info_in_range(
            &super::_Uarm_unwind_method,
            start_ip,
            end_ip,
            eh_frame_table,
            eh_frame_table_len,
            exidx_frame_table,
            exidx_frame_table_len,
            as_ptr,
            ip,
            pi,
            need_unwind_info,
            arg,
        )
    }
}

// SAFETY: edi is a writable image descriptor; a supplied image or pathname
// remains readable throughout the call.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    space: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: u32,
    mapoff: u32,
    ip: u32,
) -> c_int {
    // SAFETY: Forward the original image, path, and coordinates. This opens an absent image.
    let found = unsafe { tables::dwarf_find_unwind_table(edi, space, path, segbase, mapoff, ip) };
    // SAFETY: The caller keeps the ELF image and path live.
    unsafe { debug_tables::add_debug_table(found, edi, path, segbase, mapoff, ip) }
}

// SAFETY: The address space, table, output and optional callback argument obey the public ABI.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_dwarf_search_unwind_table(
    space: UnwAddrSpacePtr,
    ip: u32,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject
    // foreign address spaces before searching even host-memory TABLE entries.
    // SAFETY: The caller keeps a non-null handle live for the call.
    if !unsafe { reunwind_common_arm::UnwAddrSpace::is_own(space) } || di.is_null() || pi.is_null()
    {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The table and accessor argument remain live during the search.
    let result = unsafe {
        table_info(&*di, ip, need, || {
            tables::TargetMemory::from_addr_space(space, arg)
        })
    };
    // SAFETY: The caller provides a writable procedure record.
    unsafe { tables::write_info(pi, result) }
}

// SAFETY: The address space, descriptor and writable output obey the Arm search-table ABI.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_search_unwind_table(
    space: UnwAddrSpacePtr,
    ip: u32,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: A non-null descriptor can be read throughout the search.
    if !di.is_null() && unsafe { (*di).format } == UnwDynInfoFormat::ArmExidx as c_int {
        // SAFETY: Forward the caller's EHABI table and address space.
        unsafe { tables::search_unwind_table(space, ip, di, pi, need, arg) }
    } else {
        // SAFETY: Forward the caller's DWARF table and address space.
        unsafe { _ULarm_dwarf_search_unwind_table(space, ip, di, pi, need, arg) }
    }
}
