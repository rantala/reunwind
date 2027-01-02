// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

#[cfg(not(test))]
extern crate reunwind_panic;
mod remote;

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::AtomicPtr;
use reunwind_cabi_common::{addr_space, cursor_entry, dwarf};
pub use reunwind_common_ppc64::{
    _Uppc64_flush_cache, _Uppc64_get_accessors, _Uppc64_get_elf_image, _Uppc64_is_fpreg,
    _Uppc64_regname, _Uppc64_strerror,
};
use reunwind_common_ppc64::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord,
};
use reunwind_core::{UnwDynInfoFormat, UnwindError};

/// The x86-64-hosted library has no local ppc64 address space.
#[unsafe(no_mangle)]
pub static _Uppc64_local_addr_space: AtomicPtr<reunwind_common_ppc64::UnwAddrSpace> =
    AtomicPtr::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_create_addr_space(
    acc: *mut UnwAccessors,
    byteorder: c_int,
) -> UnwAddrSpacePtr {
    // unw_create_addr_space(3): zero selects host order. Linux perf
    // passes zero, so x86-64 defaults to PPC64LE. glibc <endian.h>.
    let order = if byteorder == 4321 {
        reunwind_core::ByteOrder::Big
    } else {
        reunwind_core::ByteOrder::Little
    };
    // SAFETY: The caller provides a readable accessor table.
    unsafe { addr_space::create_addr_space_ordered(acc, byteorder, order) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::destroy_addr_space(as_ptr) }
}

// libunwind's UNW_REMOTE_ONLY ABI includes the legacy init_local entry point.
#[unsafe(no_mangle)]
pub extern "C" fn _Uppc64_init_local(_cursor: *mut UnwCursor, _uc: *mut c_void) -> c_int {
    UnwindError::Invalid.to_c_return()
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
pub unsafe extern "C" fn _Uppc64_init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated remote cursor initializer.
    unsafe { remote::init_remote(cursor, as_ptr, arg) }
}

cursor_entry!(_Uppc64_step, _ULppc64_step, step);

cursor_entry!(_Uppc64_resume, _ULppc64_resume, resume);

cursor_entry!(_Uppc64_get_reg, _ULppc64_get_reg, get_reg, reg: c_int, valp: *mut UnwWord);

cursor_entry!(_Uppc64_set_reg, _ULppc64_set_reg, set_reg, reg: c_int, val: UnwWord);

cursor_entry!(_Uppc64_get_fpreg, _ULppc64_get_fpreg, get_fpreg, reg: c_int, valp: *mut UnwFpreg);

// OpenPOWER ELFv2 §2.2 and AMD64 psABI v1.0 §3.2.3 pass C double
// by value in a floating-point register.
cursor_entry!(_Uppc64_set_fpreg, _ULppc64_set_fpreg, set_fpreg, reg: c_int, value: UnwFpreg);

cursor_entry!(_Uppc64_get_save_loc, _ULppc64_get_save_loc, get_save_loc, reg: c_int, locp: *mut UnwSaveLoc);

cursor_entry!(
    _Uppc64_is_signal_frame,
    _ULppc64_is_signal_frame,
    is_signal_frame
);

cursor_entry!(_Uppc64_is_plt_entry, _ULppc64_is_plt_entry, is_plt_entry);

cursor_entry!(_Uppc64_get_proc_info, _ULppc64_get_proc_info, get_proc_info, pip: *mut UnwProcInfo);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { addr_space::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_get_proc_info_in_range(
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
    // SAFETY: Forwards C ABI arguments to validated range lookup routine.
    unsafe {
        dwarf::get_proc_info_in_range(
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

cursor_entry!(_Uppc64_get_proc_name, _ULppc64_get_proc_name, get_proc_name, buf: *mut c_char, len: usize, offp: *mut UnwWord);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_get_proc_name_by_ip(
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

cursor_entry!(_Uppc64_get_elf_filename, _ULppc64_get_elf_filename, get_elf_filename, buf: *mut c_char, len: usize, offp: *mut UnwWord);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_get_elf_filename_by_ip(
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

cursor_entry!(_Uppc64_reg_states_iterate, _ULppc64_reg_states_iterate, reg_states_iterate, cb: UnwRegStatesCallback, token: *mut c_void);

cursor_entry!(_Uppc64_apply_reg_state, _ULppc64_apply_reg_state, apply_reg_state, reg_states_data: *mut c_void);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_set_caching_policy(
    as_ptr: UnwAddrSpacePtr,
    policy: c_int,
) -> c_int {
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { addr_space::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { addr_space::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { addr_space::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF unwind table discovery.
    unsafe { dwarf::dwarf_find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uppc64_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to the shared table search routine.
    let rc = unsafe { dwarf::dwarf_search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) };
    if rc == 0 && need_unwind_info == 0 && !pi.is_null() {
        // SAFETY: The successful table lookup wrote a valid descriptor at pi. With no FDE
        // requested, expose libunwind's DWARF procedure format independently of table encoding.
        unsafe { (*pi).format = UnwDynInfoFormat::Table as c_int };
    }
    rc
}

/// Resolve a function pointer using the Linux ABI for this address space.
///
/// # Safety
/// SAFETY: The caller keeps the address space and callback argument live
/// and supplies writable word storage (ppc64 GNU/Linux ABI baseline).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uppc64_get_func_addr(
    as_ptr: UnwAddrSpacePtr,
    addr: UnwWord,
    entry: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    use reunwind_core::{ByteOrder, MemoryAccess};
    // SAFETY: The caller keeps the non-null handle live during validation.
    if entry.is_null() || !unsafe { reunwind_common_ppc64::UnwAddrSpace::is_own(as_ptr) } {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The validated address space has immutable byte order.
    let address = if unsafe { (*as_ptr).byte_order } == ByteOrder::Big {
        // PowerPC64 ELFv1 §3.2.5: the first descriptor word is the entry.
        // SAFETY: The caller keeps the memory accessor and argument live.
        match unsafe { addr_space::AccessorMemory::from_addr_space(as_ptr, arg) }
            .and_then(|memory| memory.read_u64(addr))
        {
            Ok(value) => value,
            Err(error) => return error.to_c_return(),
        }
    } else {
        // OpenPOWER ELFv2 §2.3: function pointers name the global entry.
        addr
    };
    // SAFETY: The output word is writable by contract.
    unsafe { entry.write(address) };
    0
}
