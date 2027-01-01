// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::{c_int, c_void};
use core::sync::atomic::AtomicPtr;
use reunwind_cabi_common::addr_space;
use reunwind_common_arm::native::LocalSpace;
use reunwind_common_arm::{
    UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwIteratePhdrFunc, UnwProcInfo, UnwWord,
};
use reunwind_core::UnwindError;
use reunwind_os::mem_validate;

use super::{context, dynamic, metadata};

static LOCAL_RS_CACHE: reunwind_cabi_common::cache::RsCache =
    reunwind_cabi_common::cache::RsCache::new();

static LOCAL: LocalSpace = LocalSpace::new_arm(
    UnwAccessors {
        find_proc_info: Some(metadata::local_find_proc_info),
        put_unwind_info: Some(put_unwind_info),
        get_dyn_info_list_addr: Some(dynamic::list_address),
        access_mem: Some(access_mem),
        access_reg: Some(context::access_reg),
        access_fpreg: Some(context::access_fpreg),
        resume: Some(context::resume),
        get_proc_name: Some(metadata::local_get_proc_name),
        get_elf_filename: Some(metadata::local_get_elf_filename),
        ..UnwAccessors::empty()
    },
    &LOCAL_RS_CACHE,
    &super::_Uarm_unwind_method,
);

#[unsafe(no_mangle)]
pub static _ULarm_local_addr_space: AtomicPtr<UnwAddrSpace> = AtomicPtr::new(LOCAL.as_ptr());

pub(super) fn local_space() -> UnwAddrSpacePtr {
    LOCAL.as_ptr()
}

// unw_create_addr_space(3): the local-only library has only its permanent local space.
#[unsafe(no_mangle)]
pub extern "C" fn _ULarm_create_addr_space(_: *mut UnwAccessors, _: c_int) -> UnwAddrSpacePtr {
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn _ULarm_destroy_addr_space(_: UnwAddrSpacePtr) {}

// SAFETY: The caller keeps a non-null address space and the installed callback live.
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_set_iterate_phdr_function(
    space: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    // SAFETY: Forward the registered iterator with its address space.
    unsafe { addr_space::set_iterate_phdr_function(space, func) };
}

// SAFETY: A non-null handle refers to a live address space.
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_set_caching_policy(space: UnwAddrSpacePtr, policy: c_int) -> c_int {
    // SAFETY: The shared setter validates the raw C enum value.
    unsafe { addr_space::set_caching_policy(space, policy) }
}

// SAFETY: A non-null handle refers to a live address space.
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_set_cache_size(
    space: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    // SAFETY: The handle remains live throughout this call.
    unsafe { addr_space::set_cache_size(space, size, flag) }
}

// SAFETY: Loaded ELF tables belong to their image. Retained debug data has process lifetime.
unsafe extern "C" fn put_unwind_info(_: UnwAddrSpacePtr, _: *mut UnwProcInfo, _: *mut c_void) {}

// SAFETY: The caller supplies one readable or writable word according to write.
// In write mode the caller must permit exclusive modification of the destination.
unsafe extern "C" fn access_mem(
    _: UnwAddrSpacePtr,
    address: UnwWord,
    value: *mut UnwWord,
    write: c_int,
    _: *mut c_void,
) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    let address = u64::from(address);
    if write == 0 {
        let Some(word) = mem_validate::read_u32(address) else {
            return UnwindError::Invalid.to_c_return();
        };
        // SAFETY: The caller supplies one writable word.
        unsafe { value.write(word) };
    } else {
        // SAFETY: The caller supplies initialized input and permits writes to the destination word.
        if !unsafe { mem_validate::write(address, &value.read().to_ne_bytes()) } {
            return UnwindError::Invalid.to_c_return();
        }
    }
    0
}
