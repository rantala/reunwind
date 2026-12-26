// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::ffi::{c_char, c_int};
#[cfg(target_arch = "aarch64")]
use reunwind_common_aarch64::{UnwDynInfo, UnwWord};
#[cfg(target_arch = "arm")]
use reunwind_common_arm::{UnwDynInfo, UnwWord};
#[cfg(target_arch = "x86")]
use reunwind_common_x86::{UnwDynInfo, UnwWord};

#[cfg(any(target_arch = "arm", target_arch = "x86"))]
pub(super) use reunwind_cabi_common::debug_frame::{
    compressed_contents, fill_from_image, fill_from_section,
};

pub(super) fn lookup(
    di: &UnwDynInfo,
    ip: u64,
) -> Option<Result<(reunwind_dwarf::FdeInfo, u64, c_int), reunwind_core::UnwindError>> {
    if di.format != reunwind_core::UnwDynInfoFormat::Table as c_int {
        return None;
    }
    // SAFETY: Native callers provide the initialized ti member for TABLE descriptors.
    reunwind_cabi_common::debug_frame::lookup(unsafe { &di.u.ti }, ip)
}

// SAFETY: The caller supplies a readable path and writable table storage.
#[cfg_attr(
    target_arch = "arm",
    unsafe(export_name = "_ULarm_dwarf_find_debug_frame")
)]
#[cfg_attr(
    target_arch = "aarch64",
    unsafe(export_name = "_ULaarch64_dwarf_find_debug_frame")
)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn find_debug_frame(
    found: c_int,
    di: *mut UnwDynInfo,
    ip: UnwWord,
    segbase: UnwWord,
    name: *const c_char,
    start: UnwWord,
    end: UnwWord,
) -> c_int {
    // SAFETY: Forward the caller's path and output buffer.
    unsafe {
        reunwind_cabi_common::debug_frame::find_debug_frame(
            found, di, ip, segbase, name, start, end,
        )
    }
}
