// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 Tommi Rantala <tt.rantala@gmail.com>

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

/// Opaque cursor bound from libunwind-ppc64.h (UNW_TDEP_CURSOR_LEN).
pub const CURSOR_WORDS: usize = 280;

/// The ppc64 floating-point register is C `double` (libunwind-ppc64.h).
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

// libunwind-ppc64.h, ppc64_regnum_t. Names verified against the
// GNU/Linux reference libraries under QEMU. Column 64 is reserved.
const NAMES: [&CStr; 115] = [
    c"GPR0",
    c"GPR1",
    c"GPR2",
    c"GPR3",
    c"GPR4",
    c"GPR5",
    c"GPR6",
    c"GPR7",
    c"GPR8",
    c"GPR9",
    c"GPR10",
    c"GPR11",
    c"GPR12",
    c"GPR13",
    c"GPR14",
    c"GPR15",
    c"GPR16",
    c"GPR17",
    c"GPR18",
    c"GPR19",
    c"GPR20",
    c"GPR21",
    c"GPR22",
    c"GPR23",
    c"GPR24",
    c"GPR25",
    c"GPR26",
    c"GPR27",
    c"GPR28",
    c"GPR29",
    c"GPR30",
    c"GPR31",
    c"FPR0",
    c"FPR1",
    c"FPR2",
    c"FPR3",
    c"FPR4",
    c"FPR5",
    c"FPR6",
    c"FPR7",
    c"FPR8",
    c"FPR9",
    c"FPR10",
    c"FPR11",
    c"FPR12",
    c"FPR13",
    c"FPR14",
    c"FPR15",
    c"FPR16",
    c"FPR17",
    c"FPR18",
    c"FPR19",
    c"FPR20",
    c"FPR21",
    c"FPR22",
    c"FPR23",
    c"FPR24",
    c"FPR25",
    c"FPR26",
    c"FPR27",
    c"FPR28",
    c"FPR29",
    c"FPR30",
    c"FPR31",
    c"???",
    c"LR",
    c"CTR",
    c"ARG_POINTER",
    c"CR0",
    c"CR1",
    c"CR2",
    c"CR3",
    c"CR4",
    c"CR5",
    c"CR6",
    c"CR7",
    c"XER",
    c"VR0",
    c"VR1",
    c"VR2",
    c"VR3",
    c"VR4",
    c"VR5",
    c"VR6",
    c"VR7",
    c"VR8",
    c"VR9",
    c"VR10",
    c"VR11",
    c"VR12",
    c"VR13",
    c"VR14",
    c"VR15",
    c"VR16",
    c"VR17",
    c"VR18",
    c"VR19",
    c"VR20",
    c"VR21",
    c"VR22",
    c"VR23",
    c"VR24",
    c"VR25",
    c"VR26",
    c"VR27",
    c"VR28",
    c"VR29",
    c"VR30",
    c"VR31",
    c"VRSAVE",
    c"VSCR",
    c"SPE_ACC",
    c"SPEFSCR",
    c"FRAME_POINTER",
    c"NIP",
];

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Uppc64_strerror(code: c_int) -> *const c_char {
    strerror_ptr(code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Uppc64_regname(reg: UnwRegnum) -> *const c_char {
    NAMES.get(reg as usize).copied().unwrap_or(c"???").as_ptr()
}

/// Return a nonzero value if the register uses the floating-point accessors.
#[unsafe(no_mangle)]
pub extern "C" fn _Uppc64_is_fpreg(reg: UnwRegnum) -> c_int {
    c_int::from(is_fpreg(reg))
}

/// Whether the register uses the floating-point accessors.
pub const fn is_fpreg(reg: UnwRegnum) -> bool {
    // libunwind-ppc64.h: F0 through F31 follow the 32 GPRs.
    matches!(reg, 32..=63)
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uppc64_flush_cache(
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
            _Uppc64_flush_cache as *const () as usize,
            b"libunwind-ppc64.so.11",
            b"_Uppc64_flush_cache",
            b"_Uppc64_local_addr_space",
            b"_ULppc64_local_addr_space",
        );
    }
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uppc64_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::get_accessors(as_ptr) }
}

/// # Safety
/// Non-null output pointers and the callback argument must obey the libunwind ELF image ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uppc64_get_elf_image(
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
        // SAFETY: `_Uppc64_regname` always returns a static NUL-terminated string.
        unsafe { CStr::from_ptr(_Uppc64_regname(reg)) }
            .to_str()
            .unwrap()
    }

    #[test]
    fn regname_boundaries_and_negative_registers() {
        assert_eq!(name(i32::MIN), "???");
        assert_eq!(name(0), "GPR0");
        assert_eq!(name(31), "GPR31");
        assert_eq!(name(32), "FPR0");
        assert_eq!(name(63), "FPR31");
        assert_eq!(name(65), "LR");
        assert_eq!(name(114), "NIP");
        assert_eq!(name(115), "???");
    }
}
