// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};

use reunwind_cabi_common::{addr_space, elf};
use reunwind_core::error::strerror_ptr;
pub use reunwind_core::{ElfImage, UnwRegnum};

pub use reunwind_cabi_common::abi::{
    UnwDynInfo, UnwElfDynInfo, UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc,
    UnwSaveLocUnion, UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};

/// Opaque cursor bound from libunwind-s390x.h (UNW_TDEP_CURSOR_LEN).
pub const CURSOR_WORDS: usize = 384;

/// The s390x floating-point register is C `double` (libunwind-s390x.h).
pub type UnwFpreg = f64;

/// Callback table passed to `unw_create_addr_space`.
pub type UnwAccessors = reunwind_cabi_common::abi::UnwAccessors<CURSOR_WORDS, UnwWord, UnwFpreg>;
/// Address-space storage used by the local and generic C libraries.
pub type UnwAddrSpace = reunwind_cabi_common::abi::UnwAddrSpace<CURSOR_WORDS, UnwWord, UnwFpreg>;
/// Opaque C address-space handle (`unw_addr_space_t`).
pub type UnwAddrSpacePtr =
    reunwind_cabi_common::abi::UnwAddrSpacePtr<CURSOR_WORDS, UnwWord, UnwFpreg>;
/// Caller-owned storage for an initialized `unw_cursor_t`.
pub type UnwCursor = reunwind_cabi_common::abi::UnwCursor<CURSOR_WORDS>;

/// Private cursor tags used by the native local and generic libraries.
#[cfg(target_arch = "s390x")]
pub const LOCAL_CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RU39LOC1");
#[cfg(target_arch = "s390x")]
pub const GENERIC_LOCAL_CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RU39GEN1");

#[cfg(target_arch = "s390x")]
pub mod native {
    use super::{CURSOR_WORDS, UnwFpreg};
    use core::ffi::c_char;

    /// Writable C long exported by both libraries in the s390x GNU/Linux ABI baseline.
    pub use reunwind_native_debug::DEBUG_LEVEL as _UIs390x_debug_level;

    /// # Safety
    /// SAFETY: On Linux, a non-null `path` must be writable for the 15 bytes of `"/proc/self/exe"`
    /// and its terminator; the link itself is not resolved. On FreeBSD, a non-null `path` must be
    /// writable for `PATH_MAX` bytes and receives the resolved executable pathname (or an empty
    /// string if the kernel does not know the name).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn _Us390x_get_exe_image_path(path: *mut c_char) {
        // SAFETY: The caller provides the path buffer under the native ELF image ABI.
        unsafe { reunwind_cabi_common::elf::get_exe_image_path(path) };
    }

    pub type CursorHeader = reunwind_cabi_common::abi::CursorHeader<CURSOR_WORDS, UnwFpreg>;
    pub type LocalSpace = reunwind_cabi_common::abi::LocalSpace<CURSOR_WORDS, UnwFpreg>;
}

/// Names of the GPRs in the public s390x ABI (libunwind-s390x.h).
const GPR_NAMES: [&CStr; 16] = [
    c"R0", c"R1", c"R2", c"R3", c"R4", c"R5", c"R6", c"R7", c"R8", c"R9", c"R10", c"R11", c"R12",
    c"R13", c"R14", c"R15",
];

// Public register order from libunwind-s390x.h.
const FPR_NAMES: [&CStr; 16] = [
    c"F0", c"F1", c"F2", c"F3", c"F4", c"F5", c"F6", c"F7", c"F8", c"F9", c"F10", c"F11", c"F12",
    c"F13", c"F14", c"F15",
];

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Us390x_strerror(code: c_int) -> *const c_char {
    strerror_ptr(code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Us390x_regname(reg: UnwRegnum) -> *const c_char {
    if is_fpreg(reg) {
        // DEVIATION(s390x-fpreg-names, unw_regname man page): Name every FPR.
        // Why: libunwind (commit 80cf9885) returns NULL where callers expect a static string.
        return FPR_NAMES[reg as usize - GPR_NAMES.len()].as_ptr();
    }
    // Upstream's s390x regname table (src/s390x/regname.c) stops at IP (32);
    // CFA (33) therefore also resolves to "???" below it - kept for parity.
    if reg == 32 {
        return c"IP".as_ptr();
    }
    // DEVIATION(regname-negative, unw_regname man page): Return "???" for negative
    // register numbers on every target.
    // Why: Pinned s390x libunwind indexes its table with the signed register number
    // without a lower-bound check, returning NULL for -1 and faulting on INT_MIN.
    GPR_NAMES
        .get(reg as usize)
        .copied()
        .unwrap_or(c"???")
        .as_ptr()
}

/// Return a nonzero value if the register uses the floating-point accessors.
#[unsafe(no_mangle)]
pub extern "C" fn _Us390x_is_fpreg(reg: UnwRegnum) -> c_int {
    c_int::from(is_fpreg(reg))
}

/// Whether the register uses the floating-point accessors.
pub const fn is_fpreg(reg: UnwRegnum) -> bool {
    // libunwind-s390x.h: F0 through F15 follow the 16 GPRs.
    matches!(reg, 16..=31)
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Us390x_flush_cache(
    as_ptr: UnwAddrSpacePtr,
    start: UnwWord,
    end: UnwWord,
) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe {
        addr_space::flush_cache_for_arch(
            as_ptr,
            start,
            end,
            _Us390x_flush_cache as *const () as usize,
            b"libunwind-s390x.so.11",
            b"_Us390x_flush_cache",
            b"_Us390x_local_addr_space",
            b"_ULs390x_local_addr_space",
        );
    }
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Us390x_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::get_accessors(as_ptr) }
}

/// # Safety
/// Non-null output pointers and the callback argument must obey the libunwind ELF image ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Us390x_get_elf_image(
    as_ptr: UnwAddrSpacePtr,
    ei: *mut ElfImage,
    pid: c_int,
    ip: UnwWord,
    segbase: *mut c_ulong,
    mapoff: *mut c_ulong,
    path: *mut c_char,
    pathlen: usize,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards the C caller's output buffers and accessor argument.
    unsafe { elf::get_elf_image(as_ptr, ei, pid, ip, segbase, mapoff, path, pathlen, arg) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(reg: UnwRegnum) -> &'static str {
        // SAFETY: `_Us390x_regname` always returns a static NUL-terminated string.
        unsafe { CStr::from_ptr(_Us390x_regname(reg)) }
            .to_str()
            .unwrap()
    }

    #[test]
    fn regname_boundaries_and_negative_registers() {
        // regname-negative, s390x-fpreg-names
        assert_eq!(name(i32::MIN), "???");
        assert_eq!(name(-1), "???");
        assert_eq!(name(0), "R0");
        assert_eq!(name(15), "R15");
        assert_eq!(name(16), "F0");
        assert_eq!(name(31), "F15");
        assert_eq!(name(32), "IP");
        assert_eq!(name(33), "???");
        assert_eq!(name(i32::MAX), "???");
    }
}
