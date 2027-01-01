// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};

use reunwind_cabi_common::{addr_space, elf};
use reunwind_core::error::strerror_ptr;
pub use reunwind_core::{ElfImage, UnwRegnum};

pub use reunwind_cabi_common::abi::{
    UnwDynInfo, UnwElfDynInfo, UnwFpreg, UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback,
    UnwSaveLoc, UnwSaveLocUnion, UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};

/// Opaque cursor bound from libunwind-aarch64.h (UNW_TDEP_CURSOR_LEN).
pub const CURSOR_WORDS: usize = 250;

/// These markers identify the two-word CursorHeader. Older local libraries
/// used RUALOC64 followed immediately by frame data instead of a space pointer.
#[cfg(target_arch = "aarch64")]
pub const LOCAL_CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RUALOC03");
#[cfg(target_arch = "aarch64")]
pub const GENERIC_LOCAL_CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RUAGEN03");

/// Callback table passed to `unw_create_addr_space`.
pub type UnwAccessors = reunwind_cabi_common::abi::UnwAccessors<CURSOR_WORDS>;
/// Address-space storage used by the local and generic C libraries.
pub type UnwAddrSpace = reunwind_cabi_common::abi::UnwAddrSpace<CURSOR_WORDS>;
/// Opaque C address-space handle (`unw_addr_space_t`).
pub type UnwAddrSpacePtr = reunwind_cabi_common::abi::UnwAddrSpacePtr<CURSOR_WORDS>;
/// Caller-owned storage for an initialized `unw_cursor_t`.
pub type UnwCursor = reunwind_cabi_common::abi::UnwCursor<CURSOR_WORDS>;

#[cfg(target_arch = "aarch64")]
pub mod native {
    use super::{CURSOR_WORDS, UnwFpreg};
    use core::ffi::c_char;

    /// Writable C long exported in the upstream AArch64 GNU/Linux ABI baseline.
    pub use reunwind_native_debug::DEBUG_LEVEL as _UIaarch64_debug_level;

    /// # Safety
    /// SAFETY: On Linux, a non-null `path` must be writable for the 15 bytes of `"/proc/self/exe"`
    /// and its terminator; the link itself is not resolved. On FreeBSD, a non-null `path` must be
    /// writable for `PATH_MAX` bytes and receives the resolved executable pathname (or an empty
    /// string if the kernel does not know the name).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn _Uaarch64_get_exe_image_path(path: *mut c_char) {
        // SAFETY: Forward the caller's path buffer to the OS-specific image helper.
        unsafe { reunwind_cabi_common::elf::get_exe_image_path(path) };
    }

    pub type CursorHeader = reunwind_cabi_common::abi::CursorHeader<CURSOR_WORDS, UnwFpreg>;
    pub type LocalSpace = reunwind_cabi_common::abi::LocalSpace<CURSOR_WORDS, UnwFpreg>;
}

/// Integer names in libunwind-aarch64.h order (AADWARF64 §4.1).
const INTEGER_NAMES: [&CStr; 33] = [
    c"x0", c"x1", c"x2", c"x3", c"x4", c"x5", c"x6", c"x7", c"x8", c"x9", c"x10", c"x11", c"x12",
    c"x13", c"x14", c"x15", c"ip0", c"ip1", c"x18", c"x19", c"x20", c"x21", c"x22", c"x23", c"x24",
    c"x25", c"x26", c"x27", c"x28", c"fp", c"lr", c"sp", c"pc",
];

/// Vector register bounds and FPSR/FPCR names come from libunwind-aarch64.h.
pub const V0: c_int = 64;
pub const V31: c_int = 95;
pub const FPSR: c_int = 96;
pub const FPCR: c_int = 97;
const VECTOR_NAMES: [&CStr; 32] = [
    c"v0", c"v1", c"v2", c"v3", c"v4", c"v5", c"v6", c"v7", c"v8", c"v9", c"v10", c"v11", c"v12",
    c"v13", c"v14", c"v15", c"v16", c"v17", c"v18", c"v19", c"v20", c"v21", c"v22", c"v23", c"v24",
    c"v25", c"v26", c"v27", c"v28", c"v29", c"v30", c"v31",
];

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Uaarch64_strerror(code: c_int) -> *const c_char {
    strerror_ptr(code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Uaarch64_regname(reg: UnwRegnum) -> *const c_char {
    // DEVIATION(regname-negative, unw_regname man page): Return "???" for a
    // negative register number, on every target.
    // Why: libunwind (commit 80cf9885) checks only the upper bound and indexes
    // its name table with the negative number.
    let name = match reg {
        V0..=V31 => VECTOR_NAMES
            .get((reg - V0) as usize)
            .copied()
            .unwrap_or(c"???"),
        FPSR => c"fpsr",
        FPCR => c"fpcr",
        _ => INTEGER_NAMES.get(reg as usize).copied().unwrap_or(c"???"),
    };
    name.as_ptr()
}

/// Return a nonzero value if the register uses the floating-point accessors.
#[unsafe(no_mangle)]
pub extern "C" fn _Uaarch64_is_fpreg(reg: UnwRegnum) -> c_int {
    c_int::from((V0..=V31).contains(&reg))
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uaarch64_flush_cache(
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
            _Uaarch64_flush_cache as *const () as usize,
            b"libunwind-aarch64.so.11",
            b"_Uaarch64_flush_cache",
            b"_Uaarch64_local_addr_space",
            b"_ULaarch64_local_addr_space",
        );
    }
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uaarch64_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::get_accessors(as_ptr) }
}

/// # Safety
/// Non-null output pointers and the callback argument must obey the libunwind ELF image ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uaarch64_get_elf_image(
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

// The vector table covers exactly V0..=V31 (AADWARF64 §4.1).
const _: () = assert!(VECTOR_NAMES.len() == (V31 - V0 + 1) as usize);
const _: () = assert!(INTEGER_NAMES.len() == 33);

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::ffi::CStr;

    fn name(reg: UnwRegnum) -> &'static str {
        // SAFETY: `_Uaarch64_regname` returns a static C string.
        unsafe { CStr::from_ptr(_Uaarch64_regname(reg)) }
            .to_str()
            .unwrap()
    }

    #[test]
    fn regname_boundaries() {
        assert_eq!(name(0), "x0");
        assert_eq!(name(30), "lr");
        assert_eq!(name(31), "sp");
        assert_eq!(name(32), "pc");
        // libunwind-aarch64.h names X16, X17, X29 and X30 by their PCS roles.
        assert_eq!((name(16), name(17)), ("ip0", "ip1"));
        assert_eq!((name(28), name(29)), ("x28", "fp"));
        // Numbers without a name between PC and V0, and after FPCR.
        for reg in [i32::MIN, -1, 33, 34, 63, 98, 999, i32::MAX] {
            assert_eq!(name(reg), "???", "{reg}");
        }
    }

    #[test]
    fn vector_names_align_with_registers() {
        for n in 0..=31 {
            assert_eq!(name(64 + n), std::format!("v{n}"));
        }
        assert_eq!(name(FPSR), "fpsr");
        assert_eq!(name(FPCR), "fpcr");
    }

    #[test]
    fn is_fpreg_only_for_vectors() {
        assert_eq!(_Uaarch64_is_fpreg(V0), 1);
        assert_eq!(_Uaarch64_is_fpreg(V31), 1);
        assert_eq!(_Uaarch64_is_fpreg(0), 0);
        assert_eq!(_Uaarch64_is_fpreg(FPSR), 0);
        assert_eq!(_Uaarch64_is_fpreg(-1), 0);
    }
}
