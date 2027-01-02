// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::abi::native::LocalSpace;
use core::ffi::{c_int, c_void};
use core::sync::atomic::AtomicPtr;

use super::abi::{
    UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo, UnwWord,
};
use reunwind_core::{FrameSource, UNW_PI_FLAG_DEBUG_FRAME, UnwindError};
use reunwind_os::mem_validate;

use super::LocalCursor;
use reunwind_cabi_common::addr_space;
use reunwind_os::local_dwarf::BufferedLocalMemory;
use reunwind_os::phdr::RawIteratePhdrFunc;

use super::metadata::{local_find_proc_info, local_get_elf_filename, local_get_proc_name};

static LOCAL_RS_CACHE: reunwind_cabi_common::cache::RsCache =
    reunwind_cabi_common::cache::RsCache::new();

pub(super) static LOCAL: LocalSpace = LocalSpace::new(
    UnwAccessors {
        find_proc_info: Some(local_find_proc_info),
        put_unwind_info: Some(put_unwind_info),
        access_mem: Some(access_mem),
        access_reg: Some(access_reg),
        access_fpreg: Some(access_fpreg),
        resume: Some(resume),
        get_dyn_info_list_addr: Some(super::dynamic::list_address),
        get_proc_name: Some(local_get_proc_name),
        get_elf_filename: Some(local_get_elf_filename),
        ..UnwAccessors::empty()
    },
    &LOCAL_RS_CACHE,
);

/// `unw_local_addr_space` with `UNW_LOCAL_ONLY` (libunwind-common.h).
#[unsafe(export_name = local_symbol!("local_addr_space"))]
pub static LOCAL_ADDR_SPACE: AtomicPtr<UnwAddrSpace> = AtomicPtr::new(LOCAL.as_ptr());

// unw_create_addr_space(3): the local-only library cannot create a remote space.
#[unsafe(export_name = local_symbol!("create_addr_space"))]
pub extern "C" fn create_addr_space(
    _accessors: *mut UnwAccessors,
    _byteorder: c_int,
) -> UnwAddrSpacePtr {
    core::ptr::null_mut()
}

// The local-only ABI owns only its static unw_local_addr_space.
#[unsafe(export_name = local_symbol!("destroy_addr_space"))]
pub extern "C" fn destroy_addr_space(_as_ptr: UnwAddrSpacePtr) {}

// unw_init_remote(3) specifies -UNW_EINVAL for a local-only library.
#[unsafe(export_name = local_symbol!("init_remote"))]
pub extern "C" fn init_remote(
    _cursor: *mut UnwCursor,
    _as_ptr: UnwAddrSpacePtr,
    _arg: *mut c_void,
) -> c_int {
    UnwindError::Invalid.to_c_return()
}

// SAFETY: The handle is a live native local space.
pub(super) unsafe fn local_hook(space: UnwAddrSpacePtr) -> Option<RawIteratePhdrFunc> {
    // SAFETY: The caller guarantees the handle lifetime.
    unsafe { addr_space::iterate_phdr_function(space) }
}

pub(super) fn flush_local() {
    // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): Discard cached rows
    // when a registration changes so the next step sees the current JIT table. The pinned
    // AArch64 and x86-64 unwinders can keep the cancelled row after a same-address
    // replacement until the caller explicitly flushes the cache.

    // SAFETY: LOCAL owns the synchronized cache for the lifetime of the process.
    unsafe { UnwAddrSpace::cache(LOCAL.as_ptr()).flush(0, 0) };
}

// SAFETY: The cursor's native local address space remains live throughout the call.
pub(super) unsafe fn step(
    cursor: &mut LocalCursor,
    space: UnwAddrSpacePtr,
) -> Result<bool, UnwindError> {
    // SAFETY: `is_own` validates nullability, `ADDR_SPACE_MAGIC`, and the live
    // `rs_cache` layout before reading cache or policy fields.
    let own_space = unsafe { UnwAddrSpace::is_own(space) };
    if own_space {
        // SAFETY: `is_own(space)` succeeded above. Borrow only synchronized fields;
        // no cache lock spans an accessor callback.
        let (cache, seen) = unsafe { (UnwAddrSpace::cache(space), &(*space).dyn_list_key) };
        // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): Check
        // the shared JIT list generation before using either native local cache.
        cache.sync_dyn_list(seen, reunwind_cabi_common::registry::DynListState::own());
    }
    // SAFETY: The cursor's address space supplies its iterator.
    let hook = unsafe { local_hook(space) };
    let fetch = |ip: u64| {
        let (fde, bases, info) = if let Some(entry) = super::dynamic::lookup(ip, 0, hook)? {
            let (fde, bases) = entry.dwarf.ok_or(UnwindError::NoInfo)?;
            (fde, bases, entry.info)
        } else {
            // SAFETY: The installed iterator follows the public setter contract.
            match unsafe { super::metadata::loaded_fde(ip, hook, 0) } {
                Err(UnwindError::BadVersion) => return Err(UnwindError::NoInfo),
                result => result?,
            }
        };
        let mem = BufferedLocalMemory::new();
        let row = reunwind_dwarf::evaluate_cfi(&mem, &fde, ip, &bases)?;
        Ok((info, row, true))
    };
    let note_source = |info: &reunwind_cabi_common::abi::UnwProcInfo| {
        if info.flags & UNW_PI_FLAG_DEBUG_FRAME != 0 {
            FrameSource::DebugFrame.note();
        } else {
            FrameSource::EhFrame.note();
        }
    };
    let step = |cursor: &mut LocalCursor| {
        cursor.step_with(|ip| {
            if !own_space {
                let (info, row, _) = fetch(ip)?;
                note_source(&info);
                return Ok(row);
            }
            // SAFETY: `is_own(space)` succeeded above.
            let (cache, policy) = unsafe { (UnwAddrSpace::cache(space), &(*space).caching_policy) };
            cache.lookup_or_fetch(
                policy,
                reunwind_cabi_common::abi::CacheTarget::UNKEYED,
                ip,
                || fetch(ip),
                |info, row| {
                    note_source(&info);
                    *row
                },
            )
        })
    };
    reunwind_cabi_common::step_trace::traced("local", cursor, LocalCursor::pc, step)
}

// SAFETY: A non-null handle refers to a live address space and the caller
// keeps the installed C callback valid for all concurrent lookups.
#[unsafe(export_name = local_symbol!("set_iterate_phdr_function"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: super::abi::UnwIteratePhdrFunc,
) {
    // SAFETY: Forwards the caller's address space and iterator.
    unsafe { addr_space::set_iterate_phdr_function(as_ptr, func) };
}

// SAFETY: A non-null handle refers to a live address space.
#[unsafe(export_name = local_symbol!("set_caching_policy"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn set_caching_policy(as_ptr: UnwAddrSpacePtr, policy: c_int) -> c_int {
    // SAFETY: Forward the handle and raw C enum value to the shared implementation.
    unsafe { addr_space::set_caching_policy(as_ptr, policy) }
}

// SAFETY: A non-null handle refers to a live address space.
#[unsafe(export_name = local_symbol!("set_cache_size"))]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    // SAFETY: Forward the live handle and scalar arguments.
    unsafe { addr_space::set_cache_size(as_ptr, size, flag) }
}

// SAFETY: The FDE returned by the local accessor belongs to the loaded ELF, so there is no
// buffer to release. This callback does not dereference its arguments.
unsafe extern "C" fn put_unwind_info(
    _as_ptr: UnwAddrSpacePtr,
    _pi: *mut UnwProcInfo,
    _arg: *mut c_void,
) {
}

// SAFETY: A non-null value points to a readable or writable word as indicated by write.
// In write mode the caller must permit exclusive modification of the destination.
unsafe extern "C" fn access_mem(
    _as_ptr: UnwAddrSpacePtr,
    address: UnwWord,
    value: *mut UnwWord,
    write: c_int,
    _arg: *mut c_void,
) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }

    if write == 0 {
        let Some(word) = mem_validate::read_u64(address) else {
            return UnwindError::Invalid.to_c_return();
        };
        // SAFETY: The caller provides a writable output word.
        unsafe { value.write(word) };
    } else {
        // SAFETY: The caller provides an initialized input word.
        let word = unsafe { value.read() };
        // SAFETY: A local write requires exclusive access to the destination word.
        if !unsafe { mem_validate::write(address, &word.to_ne_bytes()) } {
            return UnwindError::Invalid.to_c_return();
        }
    }
    0
}

// SAFETY: arg is an initialized local cursor and value is a readable or writable word.
// Writes require exclusive access to the selected context slot.
unsafe extern "C" fn access_reg(
    as_ptr: UnwAddrSpacePtr,
    reg: c_int,
    value: *mut UnwWord,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: The native local accessor argument identifies the cursor's original capture.
    #[cfg_attr(not(target_arch = "aarch64"), allow(unused_mut))]
    let mut cursor = match unsafe { super::CCursor::from_raw(arg.cast()) } {
        Ok(cursor) => cursor,
        Err(e) => return e.to_c_return(),
    };
    // Linux stores the PC in slot zero. x0 is immutable
    // (RISC-V psABI, Integer Register Convention).
    #[cfg(target_arch = "riscv64")]
    if reg == reunwind_arch_riscv::regnum::UNW_RISCV_X0 {
        if value.is_null() {
            return UnwindError::Invalid.to_c_return();
        }
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        // SAFETY: The caller provides one writable word.
        unsafe { value.write(0) };
        return 0;
    }
    let address = match cursor.frame.context_register_address(reg as u64) {
        Ok(address) => address,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The caller supplies one word. access_mem checks its pointer and probes the slot.
    let rc = unsafe { access_mem(as_ptr, address, value, write, arg) };
    #[cfg(target_arch = "aarch64")]
    if rc == 0 && write != 0 {
        // SAFETY: A successful write consumed this initialized, non-null input.
        cursor
            .frame
            .update_captured_register(reg as u64, unsafe { value.read() });
    }
    rc
}

// SAFETY: arg identifies a live local cursor and value is a valid unw_fpreg_t slot.
// Writes require exclusive access to the context slot, disjoint from value.
unsafe extern "C" fn access_fpreg(
    _: UnwAddrSpacePtr,
    reg: c_int,
    value: *mut UnwFpreg,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies the initialized cursor as the local accessor argument.
    #[cfg_attr(not(target_arch = "aarch64"), allow(unused_mut))]
    let mut cursor = match unsafe { super::CCursor::from_raw(arg.cast()) } {
        Ok(cursor) => cursor,
        Err(e) => return e.to_c_return(),
    };
    let address = match cursor.frame.context_fpreg_address(reg as u64) {
        Ok(address) => address,
        Err(e) => return e.to_c_return(),
    };
    if write == 0 {
        let mut bytes = [0; size_of::<UnwFpreg>()];
        if !mem_validate::read(address, &mut bytes) {
            return UnwindError::BadFrame.to_c_return();
        }
        // SAFETY: The C caller supplies a writable slot even when its old value is uninitialized.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), value.cast(), bytes.len()) };
        return 0;
    }
    // SAFETY: In write mode the caller supplies the initialized object representation
    // of an AArch64 long double or RV64 LP64D double, both of which have no padding.
    let bytes = unsafe { core::slice::from_raw_parts(value.cast::<u8>(), size_of::<UnwFpreg>()) };
    // SAFETY: The caller permits modification of this context slot, disjoint from value.
    if !unsafe { mem_validate::write(address, bytes) } {
        return UnwindError::BadFrame.to_c_return();
    }
    #[cfg(target_arch = "aarch64")]
    cursor.frame.mark_captured_fpreg_initialized(reg as u64);
    0
}

// SAFETY: The caller supplies a live cursor and permits control transfer to its frame.
unsafe extern "C" fn resume(_: UnwAddrSpacePtr, cursor: *mut UnwCursor, _: *mut c_void) -> c_int {
    // SAFETY: Delegate the unchanged cursor to the native resume operation.
    unsafe { super::local_resume(cursor) }
}
