// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};

use reunwind_arch_riscv::regnum::{UNW_RISCV_F0, UNW_RISCV_F31, UNW_RISCV_PC};
use reunwind_cabi_common::{addr_space, elf};
use reunwind_core::error::strerror_ptr;
pub use reunwind_core::{ElfImage, UnwRegnum};

pub use reunwind_cabi_common::abi::{
    UnwDynInfo, UnwElfDynInfo, UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc,
    UnwSaveLocUnion, UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};

/// Opaque cursor bound from libunwind-riscv.h (UNW_TDEP_CURSOR_LEN).
pub const CURSOR_WORDS: usize = 4096;

/// The RV64 LP64D floating-point register is C `double` (libunwind-riscv.h, FLEN=64).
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
#[cfg(target_arch = "riscv64")]
pub const LOCAL_CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RURVLOC1");
#[cfg(target_arch = "riscv64")]
pub const GENERIC_LOCAL_CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RURVGEN1");

#[cfg(target_arch = "riscv64")]
pub mod native {
    use super::{CURSOR_WORDS, UnwFpreg};
    use core::ffi::c_char;

    /// Writable C long exported by both libraries in the RV64 GNU/Linux ABI baseline.
    pub use reunwind_native_debug::DEBUG_LEVEL as _UIriscv_debug_level;

    /// # Safety
    /// SAFETY: On Linux, a non-null `path` must be writable for the 15 bytes of `"/proc/self/exe"`
    /// and its terminator; the link itself is not resolved. On FreeBSD, a non-null `path` must be
    /// writable for `PATH_MAX` bytes and receives the resolved executable pathname (or an empty
    /// string if the kernel does not know the name).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn _Uriscv_get_exe_image_path(path: *mut c_char) {
        // SAFETY: The caller provides the path buffer under the native ELF image ABI.
        unsafe { reunwind_cabi_common::elf::get_exe_image_path(path) };
    }

    pub type CursorHeader = reunwind_cabi_common::abi::CursorHeader<CURSOR_WORDS, UnwFpreg>;
    pub type LocalSpace = reunwind_cabi_common::abi::LocalSpace<CURSOR_WORDS, UnwFpreg>;
}

/// The RV64 unw_get_proc_info ABI returns a one-byte range at the exact
/// cursor PC when the lookup fails, including unsigned wrap at the last address.
///
/// Intended: every lookup error gets this range, as in libunwind. See
/// docs/intended-behaviour.md.
pub fn fallback_proc_info(pc: u64) -> UnwProcInfo {
    UnwProcInfo {
        start_ip: pc,
        end_ip: pc.wrapping_add(1),
        lsda: 0,
        handler: 0,
        gp: 0,
        flags: 0,
        format: reunwind_core::UnwDynInfoFormat::Dynamic as c_int,
        unwind_info_size: 0,
        unwind_info: core::ptr::null_mut(),
        extra: Default::default(),
    }
}

/// Names in libunwind-riscv.h order (RISC-V psABI, Integer Register Convention
/// and DWARF Register Numbers).
const REGISTER_NAMES: [&CStr; UNW_RISCV_PC as usize + 1] = [
    c"zero", c"ra", c"sp", c"gp", c"tp", c"t0", c"t1", c"t2", c"s0", c"s1", c"a0", c"a1", c"a2",
    c"a3", c"a4", c"a5", c"a6", c"a7", c"s2", c"s3", c"s4", c"s5", c"s6", c"s7", c"s8", c"s9",
    c"s10", c"s11", c"t3", c"t4", c"t5", c"t6", c"f0", c"f1", c"f2", c"f3", c"f4", c"f5", c"f6",
    c"f7", c"f8", c"f9", c"f10", c"f11", c"f12", c"f13", c"f14", c"f15", c"f16", c"f17", c"f18",
    c"f19", c"f20", c"f21", c"f22", c"f23", c"f24", c"f25", c"f26", c"f27", c"f28", c"f29", c"f30",
    c"f31", c"pc",
];

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Uriscv_strerror(code: c_int) -> *const c_char {
    strerror_ptr(code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Uriscv_regname(reg: UnwRegnum) -> *const c_char {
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
pub extern "C" fn _Uriscv_is_fpreg(reg: UnwRegnum) -> c_int {
    c_int::from(is_fpreg(reg))
}

/// Whether the register uses the floating-point accessors.
pub const fn is_fpreg(reg: UnwRegnum) -> bool {
    matches!(reg, UNW_RISCV_F0..=UNW_RISCV_F31)
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uriscv_flush_cache(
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
            _Uriscv_flush_cache as *const () as usize,
            b"libunwind-riscv.so.11",
            b"_Uriscv_flush_cache",
            b"_Uriscv_local_addr_space",
            b"_ULriscv_local_addr_space",
        );
    }
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uriscv_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::get_accessors(as_ptr) }
}

/// # Safety
/// Non-null output pointers and the callback argument must obey the libunwind ELF image ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uriscv_get_elf_image(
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

    fn name(reg: UnwRegnum) -> &'static str {
        // SAFETY: `_Uriscv_regname` returns a static C string.
        unsafe { CStr::from_ptr(_Uriscv_regname(reg)) }
            .to_str()
            .unwrap()
    }

    #[test]
    fn regname_boundaries() {
        assert_eq!(name(0), "zero");
        assert_eq!(name(1), "ra");
        assert_eq!(name(2), "sp");
        assert_eq!(name(31), "t6");
        assert_eq!(name(64), "pc");
        assert_eq!(name(-1), "???");
        assert_eq!(name(i32::MIN), "???");
        assert_eq!(name(65), "???");
        assert_eq!(name(999), "???");
    }

    #[test]
    fn is_fpreg_ranges() {
        assert_eq!(_Uriscv_is_fpreg(32), 1);
        assert_eq!(_Uriscv_is_fpreg(63), 1);
        assert_eq!(_Uriscv_is_fpreg(31), 0);
        assert_eq!(_Uriscv_is_fpreg(64), 0);
        assert_eq!(_Uriscv_is_fpreg(-1), 0);
    }
}
