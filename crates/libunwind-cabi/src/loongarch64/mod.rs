// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! C entry points for local unwinding on Linux loongarch64.

use abi::native::CursorHeader;
use abi::{
    GENERIC_LOCAL_CURSOR_MAGIC, LOCAL_CURSOR_MAGIC, UnwCursor, UnwFpreg, UnwSaveLoc,
    UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord,
};
use core::ffi::{c_int, c_void};
use reunwind_arch_loongarch64::local::LocalCursor;
use reunwind_common_loongarch64 as abi;
use reunwind_core::{UnwSaveLocType, UnwindError};
use reunwind_dwarf::RegisterLocation;

use self::_ULloongarch64_resume as local_resume;
macro_rules! local_symbol {
    ($name:literal) => {
        concat!("_ULloongarch64_", $name)
    };
}
#[path = "../native64/address_space.rs"]
mod address_space;
mod backtrace;
mod context;
#[path = "../native64/dynamic.rs"]
mod dynamic;
#[path = "../native64/metadata.rs"]
mod metadata;
#[path = "../native64/reg_state.rs"]
mod reg_state;
mod resume;

pub use abi::native::{_UIloongarch64_debug_level, _Uloongarch64_get_exe_image_path};
pub use abi::{
    _Uloongarch64_flush_cache, _Uloongarch64_get_accessors, _Uloongarch64_get_elf_image,
    _Uloongarch64_is_fpreg, _Uloongarch64_regname, _Uloongarch64_strerror,
};
pub use backtrace::{backtrace, unw_backtrace, unw_backtrace2};
pub use context::_Uloongarch64_getcontext;

// libunwind-common.h, unw_init_local2(3).
const UNW_INIT_SIGNAL_FRAME: c_int = 1;

#[repr(C)]
struct CCursor {
    header: CursorHeader,
    frame: LocalCursor,
}

const _: () = assert!(size_of::<CCursor>() <= size_of::<UnwCursor>());
const _: () = assert!(align_of::<CCursor>() <= align_of::<UnwCursor>());

impl CCursor {
    // SAFETY: The caller supplies exclusive access to an initialized C cursor.
    unsafe fn from_raw<'a>(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::Claimed<'a, Self>, UnwindError> {
        if cursor.is_null() || !cursor.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        let raw = cursor.cast::<Self>();
        // SAFETY: All supported C cursors start with an initialized word.
        let magic = unsafe { (&raw const (*raw).header.magic).read() };
        if !matches!(magic, LOCAL_CURSOR_MAGIC | GENERIC_LOCAL_CURSOR_MAGIC) {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: The initialized storage belongs to this backend and is exclusively borrowed.
        Ok(reunwind_cabi_common::cursor_claim::Claimed::new(
            unsafe { &mut *raw },
            claim,
        ))
    }

    fn apply_dwarf_row_with_expr(
        &mut self,
        row: &reunwind_dwarf::CfiRegState,
        memory: &dyn reunwind_core::MemoryAccess,
    ) -> Result<bool, UnwindError> {
        self.frame.apply_dwarf_row_with_expr(row, memory)
    }
}

// SAFETY: The caller supplies a writable cursor and a live Linux ucontext.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _ULloongarch64_init_local(
    cursor: *mut UnwCursor,
    context: *mut c_void,
) -> c_int {
    // SAFETY: Forward the public API's arguments.
    unsafe { _ULloongarch64_init_local2(cursor, context, 0) }
}

// SAFETY: The cursor is writable and the context remains live throughout its use.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _ULloongarch64_init_local2(
    cursor: *mut UnwCursor,
    context: *mut c_void,
    flags: c_int,
) -> c_int {
    if cursor.is_null() || !cursor.is_aligned() || context.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // Reinitializing storage another thread is using is overlapping use:
    // in debug builds hold a claim on the storage for the whole
    // initialization. Claiming never reads the possibly uninitialized
    // storage.
    let _claim = match reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor) {
        Ok(claim) => claim,
        Err(e) => return e.to_c_return(),
    };
    let signal = match flags {
        0 => false,
        UNW_INIT_SIGNAL_FRAME => true,
        _ => return UnwindError::Invalid.to_c_return(),
    };
    let frame = match LocalCursor::from_context(context as u64, signal) {
        Ok(frame) => frame,
        Err(error) => return error.to_c_return(),
    };
    // SAFETY: The layout assertions guarantee that the aligned cursor can hold CCursor.
    unsafe {
        cursor.cast::<CCursor>().write(CCursor {
            header: CursorHeader {
                magic: LOCAL_CURSOR_MAGIC,
                space: address_space::LOCAL.as_ptr(),
            },
            frame,
        });
    }
    0
}

// SAFETY: The cursor is initialized and exclusively accessible.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Initialization records a process-lifetime local address space.
    unsafe {
        CCursor::from_raw(cursor).and_then(|mut c| {
            let space = c.header.space;
            address_space::step(&mut c.frame, space)
        })
    }
    .map_or_else(UnwindError::to_c_return, c_int::from)
}

// SAFETY: The caller supplies an initialized cursor and a writable output word.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_get_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: *mut UnwWord,
) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies exclusive access to the cursor.
    let c = match unsafe { CCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    match c.frame.read_register(reg as u64) {
        Ok(bits) => {
            // SAFETY: The output word is writable and aligned.
            unsafe { value.write(bits) };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

// SAFETY: The caller owns the initialized cursor and the selected register's save slot.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_set_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: UnwWord,
) -> c_int {
    // SAFETY: The caller provides the required cursor and save slot.
    unsafe { write_register(cursor, reg, value) }
}

// libunwind-loongarch64.h defines unw_fpreg_t as long double but assigns
// no floating-point register numbers. LoongArch PCS, "Argument passing":
// LP64D passes IEEE binary128 in two GARs, as for this 16-byte aligned pair.
#[unsafe(no_mangle)]
pub extern "C" fn _ULloongarch64_get_fpreg(
    _cursor: *mut UnwCursor,
    _reg: c_int,
    _value: *mut UnwFpreg,
) -> c_int {
    UnwindError::BadReg.to_c_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn _ULloongarch64_set_fpreg(
    _cursor: *mut UnwCursor,
    _reg: c_int,
    _value: UnwFpreg,
) -> c_int {
    UnwindError::BadReg.to_c_return()
}

// SAFETY: The caller owns the cursor and any backing storage for the register.
unsafe fn write_register(cursor: *mut UnwCursor, reg: c_int, value: u64) -> c_int {
    // SAFETY: The caller supplies exclusive access.
    let mut c = match unsafe { CCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The live save location can be updated by the caller.
    unsafe { c.frame.write_register(reg as u64, value) }.map_or_else(|e| e.to_c_return(), |()| 0)
}

// SAFETY: The caller supplies an initialized cursor and a writable save-location descriptor.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_get_save_loc(
    cursor: *mut UnwCursor,
    reg: c_int,
    out: *mut UnwSaveLoc,
) -> c_int {
    if out.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies exclusive access.
    let c = match unsafe { CCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    let (kind, u) = match c
        .frame
        .save_location(reg as u64, c.header.magic == GENERIC_LOCAL_CURSOR_MAGIC)
    {
        RegisterLocation::Mem(addr) => (UnwSaveLocType::Memory, UnwSaveLocUnion { addr }),
        RegisterLocation::Reg(regnum) => (UnwSaveLocType::Reg, UnwSaveLocUnion { regnum }),
        _ => (UnwSaveLocType::None, UnwSaveLocUnion { addr: 0 }),
    };
    // SAFETY: The caller supplies an aligned, writable descriptor.
    unsafe {
        out.write(UnwSaveLoc {
            kind,
            u,
            extra: UnwTdepSaveLoc::default(),
        })
    };
    0
}

// SAFETY: The cursor must be initialized and exclusively accessible.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller supplies exclusive access.
    unsafe { CCursor::from_raw(cursor) }
        .and_then(|c| c.frame.is_signal_frame())
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

// SAFETY: The cursor must be initialized and exclusively accessible.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // The pinned loongarch64 ABI reports zero for this query, including in a PLT entry.
    // SAFETY: The caller supplies exclusive access.
    unsafe { CCursor::from_raw(cursor) }.map_or_else(UnwindError::to_c_return, |_| 0)
}

// SAFETY: The cursor identifies a live frame in this thread. The caller permits control transfer.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULloongarch64_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller supplies the initialized cursor and its live target.
    unsafe {
        CCursor::from_raw(cursor).and_then(|mut c| {
            // Collect the frame while claimed, then release the debug
            // claim before the transfer, which need not return.
            let frame = c.frame.clone();
            c.release_claim();
            resume::resume(&frame)
        })
    }
    .unwrap_or_else(UnwindError::to_c_return)
}
