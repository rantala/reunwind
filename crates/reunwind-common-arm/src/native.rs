// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

pub use super::init_unwind_method;
use core::ffi::c_char;

/// Writable C long exported in the Arm GNU/Linux ABI baseline.
pub use reunwind_native_debug::DEBUG_LEVEL as _UIarm_debug_level;

/// # Safety
/// SAFETY: On Linux, a non-null `path` must be writable for the 15 bytes of `"/proc/self/exe"` and
/// its terminator; the link itself is not resolved. On FreeBSD, a non-null `path` must be
/// writable for `PATH_MAX` bytes and receives the resolved executable pathname (or an empty string
/// if the kernel does not know the name).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uarm_get_exe_image_path(path: *mut c_char) {
    // SAFETY: The caller supplies the path buffer.
    unsafe { reunwind_cabi_common::elf::get_exe_image_path(path) };
}

pub type LocalSpace =
    reunwind_cabi_common::abi::LocalSpace<{ super::CURSOR_WORDS }, super::UnwFpreg, super::UnwWord>;

/// Native local callbacks use this private need_unwind_info value for DWARF
/// register-state iteration even when the selected step method prefers EXIDX.
pub const LOCAL_DWARF_ONLY: core::ffi::c_int = -1;
