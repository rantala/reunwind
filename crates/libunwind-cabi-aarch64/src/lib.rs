// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg(all(
    any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(
            target_arch = "aarch64",
            any(target_os = "linux", target_os = "freebsd")
        )
    ),
    target_endian = "little"
))]

#[cfg(not(test))]
extern crate reunwind_panic;

#[cfg(target_arch = "aarch64")]
reunwind_cabi_common::native_generic!(reunwind_common_aarch64, "aarch64");
#[cfg(target_arch = "aarch64")]
mod native;
mod remote;

use core::ffi::{c_char, c_int, c_void};
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicPtr;

use reunwind_cabi_common::{addr_space, cursor_entry, dwarf};
#[cfg(target_arch = "aarch64")]
pub use reunwind_common_aarch64::native::{_UIaarch64_debug_level, _Uaarch64_get_exe_image_path};
pub use reunwind_common_aarch64::{
    _Uaarch64_flush_cache, _Uaarch64_get_accessors, _Uaarch64_get_elf_image, _Uaarch64_is_fpreg,
    _Uaarch64_regname, _Uaarch64_strerror,
};
use reunwind_common_aarch64::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord,
};
use reunwind_core::{UnwDynInfoFormat, UnwindError};

/// The x86-64-hosted library has no local AArch64 address space.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub static _Uaarch64_local_addr_space: AtomicPtr<reunwind_common_aarch64::UnwAddrSpace> =
    AtomicPtr::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_create_addr_space(
    acc: *mut UnwAccessors,
    byteorder: c_int,
) -> UnwAddrSpacePtr {
    // DEVIATION(aarch64-target-order, unw_create_addr_space man page): Reject
    // big-endian AArch64 address spaces at creation.
    // Why: The native libunwind (commit 80cf9885) accepts both orders. This
    // backend only supports little-endian register lanes and signal records.

    // SAFETY: Forwards the caller's accessor table and byte order.
    unsafe { addr_space::create_addr_space(acc, byteorder) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::destroy_addr_space(as_ptr) }
}

// libunwind's UNW_REMOTE_ONLY ABI includes the legacy init_local entry point.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn _Uaarch64_init_local(_cursor: *mut UnwCursor, _uc: *mut c_void) -> c_int {
    UnwindError::Invalid.to_c_return()
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
pub unsafe extern "C" fn _Uaarch64_init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // unw_init_remote(3) accepts a saved context for the native local space.
    #[cfg(target_arch = "aarch64")]
    if generic::is_local_space(as_ptr) {
        // SAFETY: The caller provides a context for this address space.
        return unsafe { generic::init_local(cursor, arg) };
    }
    // SAFETY: Forwards C ABI pointers to validated remote cursor initializer.
    unsafe { remote::init_remote(cursor, as_ptr, arg) }
}

cursor_entry!(_Uaarch64_step, _ULaarch64_step, step);

cursor_entry!(_Uaarch64_resume, _ULaarch64_resume, resume);

cursor_entry!(_Uaarch64_get_reg, _ULaarch64_get_reg, get_reg, reg: c_int, valp: *mut UnwWord);

cursor_entry!(_Uaarch64_set_reg, _ULaarch64_set_reg, set_reg, reg: c_int, val: UnwWord);

cursor_entry!(_Uaarch64_get_fpreg, _ULaarch64_get_fpreg, get_fpreg, reg: c_int, valp: *mut UnwFpreg);

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    // SAFETY: The C caller supplies the stack argument at the SysV ABI offset.
    reunwind_cabi_common::x86_64_fpreg_trampoline!(remote::set_fpreg_by_ptr)
}

// SAFETY: The caller provides an initialized cursor. AAPCS64 §6.8.2
// passes the binary128 long double in q0 independently of x0 and w1.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    core::arch::naked_asm!(
        "umov x2, v0.d[0]",
        "umov x3, v0.d[1]",
        "b {set}",
        set = sym native_set_fpreg,
    );
}

// SAFETY: The trampoline supplies the complete register value in two words.
#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn native_set_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    low: u64,
    high: u64,
) -> c_int {
    // SAFETY: The cursor is initialized and exclusively accessible.
    if unsafe { generic::is_local_cursor(cursor) } {
        // SAFETY: The native adapter restores both halves to q0.
        return unsafe { native::set_local_fpreg(cursor, reg, low, high) };
    }
    let mut value = UnwFpreg((u128::from(low) | (u128::from(high) << 64)).to_le_bytes());
    // SAFETY: The caller owns the cursor and the input slot lives throughout the callback.
    unsafe { remote::set_fpreg_by_ptr(cursor, reg, &raw mut value) }
}

cursor_entry!(_Uaarch64_get_save_loc, _ULaarch64_get_save_loc, get_save_loc, reg: c_int, locp: *mut UnwSaveLoc);

cursor_entry!(
    _Uaarch64_is_signal_frame,
    _ULaarch64_is_signal_frame,
    is_signal_frame
);

cursor_entry!(
    _Uaarch64_is_plt_entry,
    _ULaarch64_is_plt_entry,
    is_plt_entry
);

cursor_entry!(_Uaarch64_get_proc_info, _ULaarch64_get_proc_info, get_proc_info, pip: *mut UnwProcInfo);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { addr_space::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_get_proc_info_in_range(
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

cursor_entry!(_Uaarch64_get_proc_name, _ULaarch64_get_proc_name, get_proc_name, buf: *mut c_char, len: usize, offp: *mut UnwWord);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_get_proc_name_by_ip(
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

cursor_entry!(_Uaarch64_get_elf_filename, _ULaarch64_get_elf_filename, get_elf_filename, buf: *mut c_char, len: usize, offp: *mut UnwWord);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_get_elf_filename_by_ip(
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

cursor_entry!(_Uaarch64_reg_states_iterate, _ULaarch64_reg_states_iterate, reg_states_iterate, cb: UnwRegStatesCallback, token: *mut c_void);

cursor_entry!(_Uaarch64_apply_reg_state, _ULaarch64_apply_reg_state, apply_reg_state, reg_states_data: *mut c_void);

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_set_caching_policy(
    as_ptr: UnwAddrSpacePtr,
    policy: c_int,
) -> c_int {
    #[cfg(target_arch = "aarch64")]
    if generic::is_local_space(as_ptr) {
        let space = generic::local_space_for_base();
        // SAFETY: The base library receives a live local space it can interpret.
        return unsafe { generic::base_set_caching_policy(space, policy) };
    }
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { addr_space::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    #[cfg(target_arch = "aarch64")]
    if generic::is_local_space(as_ptr) {
        // A foreign base sizes its own local cache, never this generic
        // space through its private layout.
        let space = generic::local_space_for_base();
        // SAFETY: The base library receives a live local space it can interpret.
        return unsafe { generic::base_set_cache_size(space, size, flag) };
    }
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { addr_space::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    #[cfg(target_arch = "aarch64")]
    if generic::is_local_space(as_ptr) {
        let space = generic::local_space_for_base();
        // SAFETY: The base library receives a live local space it can interpret.
        unsafe { generic::base_set_iterate_phdr_function(space, func) };
        return;
    }
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { addr_space::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uaarch64_dwarf_find_unwind_table(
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
pub unsafe extern "C" fn _Uaarch64_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: A non-null di points to a live registration under the C API contract.
        let host_table = !di.is_null()
            && unsafe { di.as_ref() }
                .is_some_and(|di| di.format == UnwDynInfoFormat::Table as c_int);
        if generic::is_local_space(as_ptr)
            && let Some(space) = generic::space_for_base(as_ptr)
        {
            // SAFETY: The base owns the retained debug descriptors and local FDEs.
            return unsafe {
                generic::base_dwarf_search_unwind_table(space, ip, di, pi, need_unwind_info, arg)
            };
        }
        if host_table && let Some(space) = generic::space_for_base(as_ptr) {
            if pi.is_null() {
                return UnwindError::Invalid.to_c_return();
            }
            // Stage into a zeroed descriptor so remote callers with uninitialized `pi`
            // receive fully initialized fields on success and untouched `*pi` on miss.
            // SAFETY: `di` was validated non-null with Table format above.
            let segbase = unsafe { (*di).u.ti.segbase };
            let mut staged = UnwProcInfo {
                gp: segbase,
                format: UnwDynInfoFormat::Table as c_int,
                ..UnwProcInfo::default()
            };
            // SAFETY: The base owns retained debug descriptors and `staged` is writable.
            let rc = unsafe {
                generic::base_dwarf_search_unwind_table(
                    space,
                    ip,
                    di,
                    &mut staged,
                    need_unwind_info,
                    arg,
                )
            };
            if rc == 0 {
                if need_unwind_info == 0 {
                    staged.format = UnwDynInfoFormat::Table as c_int;
                }
                // SAFETY: Caller supplies writable procedure info storage.
                unsafe { pi.write(staged) };
            }
            return rc;
        }
    }
    // SAFETY: Forwards C ABI pointers to the shared table search routine.
    let rc = unsafe { dwarf::dwarf_search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) };
    if rc == 0 && need_unwind_info == 0 && !pi.is_null() {
        // SAFETY: The successful table lookup wrote a valid descriptor at pi. With no FDE
        // requested, expose libunwind's DWARF procedure format independently of table encoding.
        unsafe { (*pi).format = UnwDynInfoFormat::Table as c_int };
    }
    rc
}
