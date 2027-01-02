// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]
#[cfg(not(target_arch = "x86_64"))]
compile_error!("libunwind-cabi-x86_64 builds only for x86_64");

#[cfg(not(test))]
extern crate reunwind_panic;

pub use reunwind_common_x86_64::{
    _Ux86_64_flush_cache, _Ux86_64_get_accessors, _Ux86_64_get_elf_image,
    _Ux86_64_get_exe_image_path, _Ux86_64_is_fpreg, _Ux86_64_regname, _Ux86_64_strerror,
};

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void};

use reunwind_arch_x86_64::{
    UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord, local, remote,
};

#[repr(transparent)]
struct SyncAddrSpace(UnsafeCell<UnwAddrSpace>);

// SAFETY: Access to the static local address space is synchronized before mutation.
unsafe impl Sync for SyncAddrSpace {}

/// Pointer wrapper allowing `static _Ux86_64_local_addr_space` to be `Sync`.
#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct SyncAddrSpacePtr(pub UnwAddrSpacePtr);

// SAFETY: Points to static local address space storage for the lifetime of the library.
unsafe impl Sync for SyncAddrSpacePtr {}

// Shared builds keep the registry lock in libunwind.so.11. Let its local
// accessor hold the lock through the name copy, as on other native targets.
// The generic static archive must also work without the local archive.
//
// SAFETY: The caller satisfies the unw_accessors_t get_proc_name contract.
unsafe extern "C" fn local_name(
    space: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    let owner: *const UnwAddrSpacePtr;
    let lookup: usize;
    // SAFETY: Read the two GOT slots (AMD64 psABI §3.5.2). Unresolved
    // STB_WEAK references have value zero (System V gABI, Symbol Table).
    unsafe {
        core::arch::asm!(
            ".weak _ULx86_64_local_addr_space",
            ".weak _ULx86_64_get_proc_name_by_ip",
            "mov {owner}, qword ptr [rip + _ULx86_64_local_addr_space@GOTPCREL]",
            "mov {lookup}, qword ptr [rip + _ULx86_64_get_proc_name_by_ip@GOTPCREL]",
            owner = out(reg) owner,
            lookup = out(reg) lookup,
            options(nostack, preserves_flags, pure, readonly),
        );
    }
    if !owner.is_null() && lookup != 0 {
        type Lookup = unsafe extern "C" fn(
            UnwAddrSpacePtr,
            UnwWord,
            *mut c_char,
            usize,
            *mut UnwWord,
            *mut c_void,
        ) -> c_int;
        // SAFETY: The local ABI exports unw_get_proc_name_by_ip(3) with
        // this signature and a process-lifetime local address space.
        let lookup = unsafe { core::mem::transmute::<usize, Lookup>(lookup) };
        // SAFETY: Forward the caller's writable outputs to the owning DSO. The
        // argument is NULL for the local space (unw_get_proc_name_by_ip(3)).
        return unsafe { lookup(*owner, ip, buf, len, offp, core::ptr::null_mut()) };
    }
    // SAFETY: The standalone accessor takes the original callback arguments.
    unsafe { local::local_get_proc_name(space, ip, buf, len, offp, arg) }
}

static LOCAL_RS_CACHE: reunwind_arch_x86_64::RsCache = reunwind_arch_x86_64::RsCache::new();

static LOCAL_ADDR_SPACE_STORAGE: SyncAddrSpace =
    SyncAddrSpace(UnsafeCell::new(UnwAddrSpace::new_local(
        UnwAccessors {
            get_proc_name: Some(local_name),
            ..local::local_accessors()
        },
        &LOCAL_RS_CACHE,
    )));

/// Public pointer to the local address space (`unw_local_addr_space` in generic builds).
#[unsafe(no_mangle)]
pub static _Ux86_64_local_addr_space: SyncAddrSpacePtr =
    SyncAddrSpacePtr(LOCAL_ADDR_SPACE_STORAGE.0.get());

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_create_addr_space(
    acc: *mut UnwAccessors,
    byteorder: c_int,
) -> UnwAddrSpacePtr {
    // SAFETY: Forwards the caller's accessor table and byte order.
    unsafe { remote::create_addr_space(acc, byteorder) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { remote::destroy_addr_space(as_ptr) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `uc` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _Ux86_64_init_local(cursor: *mut UnwCursor, uc: *mut c_void) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated local cursor initializer.
    unsafe { local::init_local(cursor, LOCAL_ADDR_SPACE_STORAGE.0.get(), uc, 0) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `uc` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _Ux86_64_init_local2(
    cursor: *mut UnwCursor,
    uc: *mut c_void,
    flag: c_int,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated local cursor initializer.
    unsafe { local::init_local(cursor, LOCAL_ADDR_SPACE_STORAGE.0.get(), uc, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
pub unsafe extern "C" fn _Ux86_64_init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated remote cursor initializer.
    unsafe { remote::init_remote(cursor, as_ptr, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated step routine.
    unsafe { remote::step(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated resume routine.
    unsafe { remote::resume(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register read routine.
    unsafe { remote::get_reg(cursor, reg, valp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_set_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    val: UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointer to validated register write routine.
    unsafe { remote::set_reg(cursor, reg, val) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwFpreg,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated fpreg read routine.
    unsafe { remote::get_fpreg(cursor, reg, valp) }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    // SAFETY: The C caller supplies the stack argument at the SysV ABI offset.
    remote::x86_64_fpreg_trampoline!(remote::set_fpreg_by_ptr)
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_save_loc(
    cursor: *mut UnwCursor,
    reg: c_int,
    locp: *mut UnwSaveLoc,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated save-loc query routine.
    unsafe { remote::get_save_loc(cursor, reg, locp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated signal-frame probe.
    unsafe { remote::is_signal_frame(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated PLT check.
    unsafe { remote::is_plt_entry(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_proc_info(
    cursor: *mut UnwCursor,
    pip: *mut UnwProcInfo,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info routine.
    unsafe { remote::get_proc_info(cursor, pip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { remote::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_proc_info_in_range(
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
        remote::get_proc_info_in_range(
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

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name lookup.
    unsafe { remote::get_proc_name(cursor, buf, len, offp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_proc_name_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name-by-ip lookup.
    unsafe { remote::get_proc_name_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename lookup.
    unsafe { remote::get_elf_filename(cursor, buf, len, offp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_get_elf_filename_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename-by-ip lookup.
    unsafe { remote::get_elf_filename_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_reg_states_iterate(
    cursor: *mut UnwCursor,
    cb: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI arguments to validated register-state iterator.
    unsafe { remote::reg_states_iterate(cursor, cb, token) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_apply_reg_state(
    cursor: *mut UnwCursor,
    reg_states_data: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register-state applier.
    unsafe { remote::apply_reg_state(cursor, reg_states_data) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_set_caching_policy(
    as_ptr: UnwAddrSpacePtr,
    policy: c_int,
) -> c_int {
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { remote::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { remote::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { remote::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF unwind table discovery.
    unsafe { remote::dwarf_find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

/// Discover a host-local debug-frame table for a sampled x86-64 mapping.
///
/// # Safety
/// SAFETY: The caller supplies a readable C path and writable table storage.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_64_dwarf_find_debug_frame(
    found: c_int,
    di: *mut UnwDynInfo,
    ip: UnwWord,
    segbase: UnwWord,
    path: *const c_char,
    start: UnwWord,
    end: UnwWord,
) -> c_int {
    // SAFETY: Forward the caller's path and output buffer.
    unsafe { remote::dwarf_find_debug_frame(found, di, ip, segbase, path, start, end) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated table search routine.
    unsafe { remote::dwarf_search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) }
}
