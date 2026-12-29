// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    any(target_arch = "x86", target_arch = "x86_64")
))]
pub mod remote;

#[cfg(target_arch = "x86")]
pub mod native;

use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};

use reunwind_cabi_common::{addr_space, elf};
use reunwind_core::error::strerror_ptr;
pub use reunwind_core::{ElfImage, UnwRegnum};

pub use reunwind_cabi_common::abi::{UnwIteratePhdrFunc, UnwTdepProcInfo, UnwTdepSaveLoc};

/// Opaque cursor bound from libunwind-x86.h (UNW_TDEP_CURSOR_LEN).
pub const CURSOR_WORDS: usize = 127;

/// Target-width unsigned integer used for register values and addresses.
pub type UnwWord = u32;

/// The byte-array union `unw_tdep_fpreg_t` from libunwind-x86.h.
/// Its 16 byte size and byte alignment give it two INTEGER classes on x86-64
/// (System V AMD64 psABI v1.0 §3.2.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UnwFpreg(pub [u8; 16]);

/// Callback table passed to `unw_create_addr_space`.
pub type UnwAccessors = reunwind_cabi_common::abi::UnwAccessors<CURSOR_WORDS, UnwWord, UnwFpreg>;
/// Address-space storage used by the local and generic C libraries.
pub type UnwAddrSpace = reunwind_cabi_common::abi::UnwAddrSpace<CURSOR_WORDS, UnwWord, UnwFpreg>;
/// Opaque C address-space handle (`unw_addr_space_t`).
pub type UnwAddrSpacePtr =
    reunwind_cabi_common::abi::UnwAddrSpacePtr<CURSOR_WORDS, UnwWord, UnwFpreg>;
/// Caller-owned storage for an initialized `unw_cursor_t`.
pub type UnwCursor = reunwind_cabi_common::abi::UnwCursor<CURSOR_WORDS, UnwWord>;
/// Procedure bounds and unwind metadata returned by `unw_get_proc_info`.
pub type UnwProcInfo = reunwind_cabi_common::abi::UnwProcInfo<UnwWord>;
/// Location reported by `unw_get_save_loc` for a register.
pub type UnwSaveLoc = reunwind_cabi_common::abi::UnwSaveLoc<UnwWord>;
/// Payload selected by the register save-location tag.
pub type UnwSaveLocUnion = reunwind_cabi_common::abi::UnwSaveLocUnion<UnwWord>;
/// Callback invoked for each register-state range in a procedure.
pub type UnwRegStatesCallback = reunwind_cabi_common::abi::UnwRegStatesCallback<UnwWord>;
/// Descriptor used to register dynamically generated unwind information.
pub type UnwDynInfo = reunwind_core::UnwDynInfo<UnwWord>;
/// Unwind table descriptors discovered in an ELF image.
pub type UnwElfDynInfo = reunwind_core::ElfDynInfo<UnwWord>;

/// libunwind-x86.h register numbers.
pub const CFA: c_int = 52;
const ST0: c_int = 11;
const ST7: c_int = 18;
const XMM0_LO: c_int = 27;
const XMM7_HI: c_int = 42;
const XMM0: c_int = 53;
const XMM7: c_int = 60;

// Indexed in x86_regnum_t order (libunwind-x86.h).
const REGISTER_NAMES: [&CStr; XMM7 as usize + 1] = [
    c"eax", c"edx", c"ecx", c"ebx", c"esi", c"edi", c"ebp", c"esp", c"eip", c"eflags", c"trapno",
    c"st0", c"st1", c"st2", c"st3", c"st4", c"st5", c"st6", c"st7", c"fcw", c"fsw", c"ftw", c"fop",
    c"fcs", c"fip", c"fea", c"fds", c"xmm0_lo", c"xmm0_hi", c"xmm1_lo", c"xmm1_hi", c"xmm2_lo",
    c"xmm2_hi", c"xmm3_lo", c"xmm3_hi", c"xmm4_lo", c"xmm4_hi", c"xmm5_lo", c"xmm5_hi", c"xmm6_lo",
    c"xmm6_hi", c"xmm7_lo", c"xmm7_hi", c"mxcsr", c"gs", c"fs", c"es", c"ds", c"ss", c"cs", c"tss",
    c"ldt", c"cfi", c"xmm0", c"xmm1", c"xmm2", c"xmm3", c"xmm4", c"xmm5", c"xmm6", c"xmm7",
];

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_strerror(code: c_int) -> *const c_char {
    strerror_ptr(code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_regname(reg: UnwRegnum) -> *const c_char {
    // DEVIATION(regname-negative, unw_regname man page): A negative number
    // becomes an index beyond the table.
    REGISTER_NAMES
        .get(reg as usize)
        .copied()
        .unwrap_or(c"???")
        .as_ptr()
}

/// Return a nonzero value if the register uses the floating-point accessors.
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_is_fpreg(reg: UnwRegnum) -> c_int {
    c_int::from(is_fpreg(reg))
}

/// Whether the register uses the floating-point accessors.
pub const fn is_fpreg(reg: UnwRegnum) -> bool {
    matches!(reg, ST0..=ST7 | XMM0_LO..=XMM7_HI | XMM0..=XMM7)
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_flush_cache(as_ptr: UnwAddrSpacePtr, start: UnwWord, end: UnwWord) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe {
        addr_space::flush_cache_for_arch(
            as_ptr,
            start,
            end,
            _Ux86_flush_cache as *const () as usize,
            b"libunwind-x86.so.11",
            b"_Ux86_flush_cache",
            b"_Ux86_local_addr_space",
            b"_ULx86_local_addr_space",
        );
    }
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::get_accessors(as_ptr) }
}

/// # Safety
/// Non-null output pointers and the callback argument must obey the libunwind ELF image ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_get_elf_image(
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
    use core::ffi::CStr;

    fn cstr(ptr: *const c_char) -> &'static str {
        // SAFETY: The accessor returns a static NUL-terminated string.
        unsafe { CStr::from_ptr(ptr) }.to_str().unwrap()
    }

    #[test]
    fn regname_handles_negative_and_huge_registers() {
        assert_eq!(cstr(_Ux86_regname(-1)), "???");
        assert_eq!(cstr(_Ux86_regname(i32::MIN)), "???");
        assert_eq!(cstr(_Ux86_regname(i32::MAX)), "???");
        assert_eq!(cstr(_Ux86_regname(0)), "eax");
    }

    #[test]
    fn strerror_sign_discipline() {
        assert_eq!(cstr(_Ux86_strerror(0)), "no error");
        assert_eq!(cstr(_Ux86_strerror(1)), "invalid error code");
        assert_eq!(cstr(_Ux86_strerror(-1)), "unspecified (general) error");
        assert_eq!(cstr(_Ux86_strerror(-3)), "bad register number");
    }

    // Checked by Miri: a C caller may leave the bytes past the register uninitialized.
    #[cfg(all(
        target_os = "linux",
        target_endian = "little",
        any(target_arch = "x86", target_arch = "x86_64")
    ))]
    #[test]
    fn set_fpreg_reads_only_the_register() {
        for (reg, width) in [(ST0, 10), (XMM0_LO, 8), (XMM0, 16)] {
            let mut value = core::mem::MaybeUninit::<UnwFpreg>::uninit();
            // SAFETY: width is at most the 16 bytes of the value.
            unsafe { value.as_mut_ptr().cast::<u8>().write_bytes(0x55, width) };
            assert_eq!(
                // SAFETY: A null cursor is rejected.
                unsafe { remote::set_fpreg(core::ptr::null_mut(), reg, value) },
                reunwind_core::UnwindError::Invalid.to_c_return()
            );
        }
    }

    #[test]
    fn is_fpreg_ranges() {
        assert!(is_fpreg(11));
        assert!(is_fpreg(18));
        assert!(!is_fpreg(0));
        assert!(!is_fpreg(-1));
        assert!(!is_fpreg(43)); // MXCSR stays outside the pinned fpreg set.
    }
}
