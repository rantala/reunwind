// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::{c_int, c_void};

use super::abi::{UnwCursor, UnwRegStatesCallback};
use reunwind_cabi_common::dwarf;
use reunwind_core::{UnwDynInfoFormat, UnwindError};
use reunwind_os::local_dwarf::LocalMemory;

use super::{CCursor, address_space};

// SAFETY: The caller supplies an initialized cursor and a callback that accepts token
// and the opaque state described by unw_reg_states_iterate(3).
#[unsafe(export_name = local_symbol!("reg_states_iterate"))]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn reg_states_iterate(
    cursor: *mut UnwCursor,
    callback: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    let Some(callback) = callback else {
        return UnwindError::Invalid.to_c_return();
    };
    // SAFETY: Read the lookup IP before invoking any callback that might reuse the cursor.
    let (ip, space) = match unsafe { CCursor::from_raw(cursor) } {
        Ok(c) => (c.frame.metadata_lookup_ip(), c.header.space),
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The cursor records its process-lifetime address space.
    let hook = unsafe { address_space::local_hook(space) };
    let generation = reunwind_cabi_common::registry::generation();
    let current = || generation == reunwind_cabi_common::registry::generation();
    let (fde, bases, registered) = match super::dynamic::lookup(ip, 0, hook) {
        Ok(Some(entry)) => match entry.dwarf {
            Some((fde, bases)) => (fde, bases, true),
            None => return UnwindError::NoInfo.to_c_return(),
        },
        Ok(None) => {
            // SAFETY: The installed hook follows the program-header iterator contract.
            match unsafe { super::metadata::loaded_fde(ip, hook, 0) } {
                Ok((fde, bases, _)) => (fde, bases, false),
                Err(e) => return e.to_c_return(),
            }
        }
        Err(_) if !current() => return UnwindError::NoInfo.to_c_return(),
        Err(e) => return e.to_c_return(),
    };
    dwarf::iterate_saved_states(
        &LocalMemory,
        &fde,
        &bases,
        UnwDynInfoFormat::Table as c_int,
        || !registered || current(),
        |data, len, start, end| {
            // SAFETY: The callback accepts token and may copy the payload during the call.
            unsafe { callback(token, data, len, start, end) }
        },
    )
}

// SAFETY: The caller supplies an exclusive initialized cursor and an intact opaque state
// (or a byte copy) from unw_reg_states_iterate(3) for the applicable frame.
#[unsafe(export_name = local_symbol!("apply_reg_state"))]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn apply_reg_state(cursor: *mut UnwCursor, state: *mut c_void) -> c_int {
    if state.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller provides initialized cursor storage.
    let mut c = match unsafe { CCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The caller keeps a complete copy of the payload live through
    // application, and `memory` reads its copied expression bytes without
    // touching the original unwind table.
    unsafe {
        dwarf::apply_saved_state(state, |_, row, memory| {
            c.frame.apply_dwarf_row_with_expr(row, memory)
        })
    }
}
