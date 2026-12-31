// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! C interfaces for local AArch64 unwinding.

use core::ffi::{c_int, c_void};
use core::ptr;
use reunwind_common_aarch64::native::CursorHeader;
use reunwind_common_aarch64::{GENERIC_LOCAL_CURSOR_MAGIC, LOCAL_CURSOR_MAGIC};

use reunwind_arch_aarch64::local::LocalCursor;
use reunwind_arch_aarch64::{LR, PC, SP};
use reunwind_common_aarch64::{UnwCursor, UnwSaveLoc, UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord};
use reunwind_core::{UnwSaveLocType, UnwindError};
use reunwind_dwarf::RegisterLocation;

use self::_ULaarch64_resume as local_resume;
use reunwind_common_aarch64 as abi;

macro_rules! local_symbol {
    ($name:literal) => {
        concat!("_ULaarch64_", $name)
    };
}

#[path = "../native64/address_space.rs"]
mod address_space;
mod backtrace;
#[path = "../debug_frame.rs"]
mod debug_frame;
#[path = "../native64/dynamic.rs"]
mod dynamic;
#[path = "../native64/metadata.rs"]
mod metadata;
#[path = "../native64/reg_state.rs"]
mod reg_state;
mod resume;

pub use backtrace::{backtrace, unw_backtrace, unw_backtrace2};
pub use reunwind_common_aarch64::{
    _Uaarch64_flush_cache, _Uaarch64_get_accessors, _Uaarch64_get_elf_image, _Uaarch64_is_fpreg,
    _Uaarch64_regname, _Uaarch64_strerror,
};

pub use reunwind_common_aarch64::native::{_UIaarch64_debug_level, _Uaarch64_get_exe_image_path};

/// libunwind-common.h, `unw_init_local2(3)`.
const UNW_INIT_SIGNAL_FRAME: c_int = 1;

#[repr(C)]
struct CCursor {
    header: CursorHeader,
    frame: LocalCursor,
    context_pc: u64,
}

impl CCursor {
    /// SAFETY: The caller must pass an initialized, exclusively accessible cursor.
    unsafe fn from_raw<'a>(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::Claimed<'a, Self>, UnwindError> {
        if cursor.is_null() || !cursor.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        let raw = cursor.cast::<Self>();
        // SAFETY: The caller initialized at least the first word of the cursor.
        let magic = unsafe { ptr::addr_of!((*raw).header.magic).read() };
        if !matches!(magic, LOCAL_CURSOR_MAGIC | GENERIC_LOCAL_CURSOR_MAGIC) {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: The initialized storage belongs to this backend and is exclusively borrowed.
        Ok(reunwind_cabi_common::cursor_claim::Claimed::new(
            unsafe { &mut *raw },
            claim,
        ))
    }

    fn step(&mut self) -> Result<bool, UnwindError> {
        let signal_frame = self.frame.signal_frame_address();
        // SAFETY: Both native initializers store their process-lifetime local space.
        let stepped = unsafe { address_space::step(&mut self.frame, self.header.space) }?;
        if stepped && self.frame.signal_frame_address() != signal_frame {
            self.context_pc = self.frame.pc();
        }
        Ok(stepped)
    }

    fn apply_dwarf_row_with_expr(
        &mut self,
        row: &reunwind_dwarf::CfiRegState,
        memory: &dyn reunwind_core::MemoryAccess,
    ) -> Result<bool, UnwindError> {
        let signal_frame = self.frame.signal_frame_address();
        let stepped = self.frame.apply_dwarf_row_with_expr(row, memory)?;
        if stepped && self.frame.signal_frame_address() != signal_frame {
            self.context_pc = self.frame.pc();
        }
        Ok(stepped)
    }
}

const _: () = assert!(size_of::<CCursor>() <= size_of::<UnwCursor>());
const _: () = assert!(align_of::<CCursor>() <= align_of::<UnwCursor>());

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _ULaarch64_init_local(
    cursor: *mut UnwCursor,
    context: *mut c_void,
) -> c_int {
    // SAFETY: Forwards the caller's context and writable cursor according to unw_init_local.
    unsafe { _ULaarch64_init_local2(cursor, context, 0) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _ULaarch64_init_local2(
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
    let frame = match LocalCursor::from_libunwind_context(context as usize as u64, signal) {
        Ok(frame) => frame,
        Err(error) => return error.to_c_return(),
    };
    let context_pc = frame.pc();
    // SAFETY: The caller provides a complete aligned cursor; the ABI size is asserted above.
    unsafe {
        cursor.cast::<CCursor>().write(CCursor {
            header: CursorHeader {
                magic: LOCAL_CURSOR_MAGIC,
                space: address_space::LOCAL.as_ptr(),
            },
            frame,
            context_pc,
        });
    }
    0
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards the caller's initialized, exclusive cursor.
    unsafe { CCursor::from_raw(cursor) }
        .and_then(|mut c| c.step())
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_get_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: *mut UnwWord,
) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies an initialized, exclusive cursor.
    let result = unsafe { CCursor::from_raw(cursor) }.and_then(|state| match reg as u64 {
        // libunwind-aarch64.h aliases UNW_REG_IP to X30. The PC register separately
        // reports the captured context's PC, including after an ordinary return.
        LR => Ok(state.frame.pc()),
        PC => Ok(state.context_pc),
        reg => state.frame.read_reg(reg),
    });
    match result {
        Ok(result) => {
            // SAFETY: The caller supplies a writable word at this non-null pointer.
            unsafe { value.write(result) };
            0
        }
        Err(error) => error.to_c_return(),
    }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_set_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: UnwWord,
) -> c_int {
    // SAFETY: The caller supplies an initialized, exclusive cursor.
    unsafe { CCursor::from_raw(cursor) }
        .and_then(|mut state| match reg as u64 {
            SP => Err(UnwindError::ReadOnlyReg),
            LR => state.frame.set_reg(PC, value),
            PC => {
                state.context_pc = value;
                Ok(())
            }
            reg => state.frame.set_reg(reg, value),
        })
        .map_or_else(UnwindError::to_c_return, |()| 0)
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_get_save_loc(
    cursor: *mut UnwCursor,
    reg: c_int,
    out: *mut UnwSaveLoc,
) -> c_int {
    if out.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies an initialized, exclusive cursor.
    let state = match unsafe { CCursor::from_raw(cursor) } {
        Ok(state) => state,
        Err(error) => return error.to_c_return(),
    };
    let location = if state.header.magic == GENERIC_LOCAL_CURSOR_MAGIC {
        state.frame.generic_save_location(reg as u64)
    } else {
        state.frame.save_location(reg as u64)
    };
    let (kind, u) = match location {
        RegisterLocation::Reg(regnum) => (UnwSaveLocType::Reg, UnwSaveLocUnion { regnum }),
        RegisterLocation::Mem(addr) => (UnwSaveLocType::Memory, UnwSaveLocUnion { addr }),
        _ => (UnwSaveLocType::None, UnwSaveLocUnion { addr: 0 }),
    };
    // SAFETY: The C caller supplies a writable save-location descriptor.
    unsafe {
        out.write(UnwSaveLoc {
            kind,
            u,
            extra: UnwTdepSaveLoc::default(),
        })
    };
    0
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards the caller's initialized, exclusive cursor.
    unsafe { CCursor::from_raw(cursor) }
        .and_then(|state| state.frame.try_is_signal_frame())
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

// SAFETY: The caller provides an initialized local cursor.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The cursor is exclusively accessible for this call.
    unsafe { CCursor::from_raw(cursor) }.map_or_else(UnwindError::to_c_return, |state| {
        c_int::from(state.frame.is_plt_entry())
    })
}

// SAFETY: The cursor must describe a live frame in the calling thread, and
// the caller must allow this operation to abandon the intervening frames.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller provides an initialized, exclusive cursor for a live frame.
    unsafe {
        CCursor::from_raw(cursor).map_or_else(UnwindError::to_c_return, |mut state| {
            // Collect the frame while claimed, then release the debug
            // claim before the transfer, which need not return.
            let frame = state.frame.clone();
            state.release_claim();
            resume::resume(&frame)
        })
    }
}

// SAFETY: The caller provides an initialized local cursor and a writable unw_fpreg_t.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_get_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: *mut reunwind_common_aarch64::UnwFpreg,
) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The cursor is exclusively borrowed for this call.
    let bits = unsafe { CCursor::from_raw(cursor) }.and_then(|c| c.frame.read_fpreg(reg as u64));
    bits.map_or_else(UnwindError::to_c_return, |bits| {
        // SAFETY: The caller supplies an aligned, writable unw_fpreg_t.
        unsafe { value.write(reunwind_common_aarch64::UnwFpreg(bits)) };
        0
    })
}

// SAFETY: The cursor and its register save locations must be live and writable.
// AAPCS64 §6.8.2: the C long double argument is passed in q0.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULaarch64_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    core::arch::naked_asm!(
        "umov x2, v0.d[0]",
        "umov x3, v0.d[1]",
        "b {set}",
        set = sym set_fpreg,
    );
}

// SAFETY: Called by the public entry point with the two halves of its q0 argument.
unsafe extern "C" fn set_fpreg(cursor: *mut UnwCursor, reg: c_int, low: u64, high: u64) -> c_int {
    let bits = u128::from(low) | (u128::from(high) << u64::BITS);
    // SAFETY: The caller supplies exclusive access to the cursor and permission
    // to update the register's live save slot.
    unsafe {
        CCursor::from_raw(cursor)
            .and_then(|mut c| c.frame.write_fpreg(reg as u64, &bits.to_le_bytes()))
    }
    .map_or_else(UnwindError::to_c_return, |()| 0)
}
