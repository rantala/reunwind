// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(all(
    any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "arm", any(target_os = "linux", target_os = "freebsd"))
    ),
    target_endian = "little"
))]
pub mod remote;
#[cfg(all(
    any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "arm", any(target_os = "linux", target_os = "freebsd"))
    ),
    target_endian = "little"
))]
pub mod tables;

#[cfg(target_arch = "arm")]
pub mod native;

use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};

use reunwind_cabi_common::{addr_space, elf};
use reunwind_core::error::strerror_ptr;
pub use reunwind_core::{ElfImage, UnwRegnum};

/// Enable DWARF frame stepping (libunwind Arm method bits).
pub const METHOD_DWARF: c_int = 0x01;
/// Enable Arm EHABI exception index lookup (libunwind Arm method bits).
pub const METHOD_EXIDX: c_int = 0x04;
/// Enable the link-register fallback (libunwind Arm method bits).
pub const METHOD_LR: c_int = 0x08;

// AAPCS32 §8.1.1 maps C long double to IEEE 754 double precision.
#[cfg(target_arch = "arm")]
pub type UnwFpreg = f64;
#[cfg(not(target_arch = "arm"))]
pub use reunwind_cabi_common::abi::UnwFpreg;
pub use reunwind_cabi_common::abi::{UnwIteratePhdrFunc, UnwTdepProcInfo, UnwTdepSaveLoc};

/// Opaque cursor bound from libunwind-arm.h (UNW_TDEP_CURSOR_LEN).
pub const CURSOR_WORDS: usize = 4096;

/// Target-width unsigned integer used for register values and addresses.
pub type UnwWord = u32;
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

/// Internal ELF image descriptor, including the ARM EHABI table (libunwind ARM ABI).
#[repr(C)]
#[derive(Debug)]
pub struct UnwElfDynInfo {
    pub ei: ElfImage,
    pub di_cache: UnwDynInfo,
    pub di_debug: UnwDynInfo,
    pub di_arm: UnwDynInfo,
}

// struct elf_dyn_info of the armhf ABI: an 8-byte image descriptor, then three
// 48-byte tables. Pointers are wider in the hosted x86-64 build.
#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(core::mem::offset_of!(UnwElfDynInfo, di_arm) == 104);
    assert!(size_of::<UnwElfDynInfo>() == 152);
};

/// `UNW_ARM_CFA`, `UNW_ARM_S0`, `UNW_ARM_D0`, and `UNW_ARM_D31` from libunwind-arm.h.
pub const CFA: c_int = 288;
pub const S0: c_int = 64;
pub const D0: c_int = 256;
pub const D31: c_int = 287;

/// Translate the D-register number used by libunwind to the register-accessor ABI.
pub fn fp_accessor_reg(reg: c_int) -> Option<c_int> {
    (D0..D0 + 16).contains(&reg).then(|| reg - D0 + S0)
}

// Names and indexes returned by the pinned public unw_regname API.
const REG_NAMES_0: [&CStr; 24] = [
    c"r0", c"r1", c"r2", c"r3", c"r4", c"r5", c"r6", c"r7", c"r8", c"r9", c"r10", c"fp", c"ip",
    c"sp", c"lr", c"pc", c"f0", c"f1", c"f2", c"f3", c"f4", c"f5", c"f6", c"f7",
];
const REG_NAMES_64: [&CStr; 62] = [
    c"s0",
    c"s1",
    c"s2",
    c"s3",
    c"s4",
    c"s5",
    c"s6",
    c"s7",
    c"s8",
    c"s9",
    c"s10",
    c"s11",
    c"s12",
    c"s13",
    c"s14",
    c"s15",
    c"s16",
    c"s17",
    c"s18",
    c"s19",
    c"s20",
    c"s21",
    c"s22",
    c"s23",
    c"s24",
    c"s25",
    c"s26",
    c"s27",
    c"s28",
    c"s29",
    c"s30",
    c"s31",
    c"f0",
    c"f1",
    c"f2",
    c"f3",
    c"f4",
    c"f5",
    c"f6",
    c"f7",
    c"wCGR0",
    c"wCGR1",
    c"wCGR2",
    c"wCGR3",
    c"wCGR4",
    c"wCGR5",
    c"wCGR6",
    c"wCGR7",
    c"wR0",
    c"wR1",
    c"wR2",
    c"wR3",
    c"wR4",
    c"wR5",
    c"wR6",
    c"wR7",
    c"spsr",
    c"spsr_fiq",
    c"spsr_irq",
    c"spsr_abt",
    c"spsr_und",
    c"spsr_svc",
];
const REG_NAMES_136: [&CStr; 22] = [
    c"r8_usr", c"r9_usr", c"r10_usr", c"r11_usr", c"r12_usr", c"r13_usr", c"r14_usr", c"r8_fiq",
    c"r9_fiq", c"r10_fiq", c"r11_fiq", c"r12_fiq", c"r13_fiq", c"r14_fiq", c"r13_irq", c"r14_irq",
    c"r13_abt", c"r14_abt", c"r13_und", c"r14_und", c"r13_svc", c"r14_svc",
];
const REG_NAMES_184: [&CStr; 8] = [
    c"wC0", c"wC1", c"wC2", c"wC3", c"wC4", c"wC5", c"wC6", c"wC7",
];
const REG_NAMES_248: [&CStr; 32] = [
    c"d0", c"d1", c"d2", c"d3", c"d4", c"d5", c"d6", c"d7", c"d8", c"d9", c"d10", c"d11", c"d12",
    c"d13", c"d14", c"d15", c"d16", c"d17", c"d18", c"d19", c"d20", c"d21", c"d22", c"d23", c"d24",
    c"d25", c"d26", c"d27", c"d28", c"d29", c"d30", c"d31",
];

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Uarm_strerror(code: c_int) -> *const c_char {
    strerror_ptr(code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Uarm_regname(reg: UnwRegnum) -> *const c_char {
    // Intended: packed as in libunwind, whose table omits wR8-wR15, so a number from 120 on
    // gets the name of the register eight higher. See docs/intended-behaviour.md.
    match reg {
        0..=23 => REG_NAMES_0[reg as usize].as_ptr(),
        64..=125 => REG_NAMES_64[(reg - 64) as usize].as_ptr(),
        136..=157 => REG_NAMES_136[(reg - 136) as usize].as_ptr(),
        184..=191 => REG_NAMES_184[(reg - 184) as usize].as_ptr(),
        248..=279 => REG_NAMES_248[(reg - 248) as usize].as_ptr(),
        _ => c"???".as_ptr(),
    }
}

/// Return a nonzero value if the register uses the floating-point accessors.
#[unsafe(no_mangle)]
pub extern "C" fn _Uarm_is_fpreg(reg: UnwRegnum) -> c_int {
    // libunwind-arm.h register classes and the public unw_is_fpreg result.
    c_int::from(matches!(reg, 64..=127 | 192..=199 | 256..=287))
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uarm_flush_cache(as_ptr: UnwAddrSpacePtr, start: UnwWord, end: UnwWord) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe {
        addr_space::flush_cache_for_arch(
            as_ptr,
            start,
            end,
            _Uarm_flush_cache as *const () as usize,
            b"libunwind-arm.so.11",
            b"_Uarm_flush_cache",
            b"_Uarm_local_addr_space",
            b"_ULarm_local_addr_space",
        );
    }
}

/// # Safety
/// A non-null `as_ptr` must be a live address space.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uarm_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::get_accessors(as_ptr) }
}

/// # Safety
/// Non-null output pointers and the callback argument must obey the libunwind ELF image ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Uarm_get_elf_image(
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

/// Honor the Arm unwinder environment setting once per library. Each DSO's
/// exported method word remains writable by callers after initialization.
pub fn init_unwind_method(
    method: &'static core::sync::atomic::AtomicI32,
    initialized: &'static core::sync::atomic::AtomicBool,
) {
    use core::sync::atomic::Ordering;
    // DEVIATION(arm-method-before-init, unw_get_proc_info_by_ip man page): Honor
    // method selection on native metadata queries before the first cursor.
    // Why: libunwind (commit 80cf9885) can still select EXIDX when the
    // environment disables it, or fail on a first-call range lookup.
    if initialized.load(Ordering::Acquire) {
        return;
    }
    unsafe extern "C" {
        fn getenv(name: *const c_char) -> *const c_char;
    }
    // SAFETY: The GNU C Library manual, Environment Access, specifies getenv is
    // AS-Safe. POSIX requires applications to serialize environment modifications.
    let value = unsafe { getenv(c"UNW_ARM_UNWIND_METHOD".as_ptr()) };
    if !value.is_null() {
        // SAFETY: getenv returns a NUL-terminated string owned by the environment.
        let bytes = unsafe { core::ffi::CStr::from_ptr(value) }.to_bytes();
        // Match the decimal prefix accepted by libunwind's Arm ABI
        // (80cf9885), including leading C whitespace and an optional sign.
        let mut bytes = bytes
            .iter()
            .copied()
            .skip_while(|b| matches!(b, b' ' | b'\t'..=b'\r'))
            .peekable();
        let negative = bytes.next_if(|b| matches!(b, b'+' | b'-')) == Some(b'-');
        // Like the host's atoi, saturate at the host long bounds before
        // narrowing to int. The native and hosted pins differ above INT_MAX.
        let mut number: core::ffi::c_long = 0;
        for digit in bytes.take_while(u8::is_ascii_digit) {
            number = number
                .saturating_mul(10)
                .saturating_sub((digit - b'0').into());
        }
        let bits = if negative {
            number
        } else {
            number.saturating_neg()
        };
        let _ = method.compare_exchange(0xff, bits as i32, Ordering::Relaxed, Ordering::Relaxed);
    }
    initialized.store(true, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    fn name(reg: UnwRegnum) -> &'static str {
        // SAFETY: `_Uarm_regname` returns a static C string for named registers.
        unsafe { CStr::from_ptr(_Uarm_regname(reg)) }
            .to_str()
            .unwrap()
    }

    #[test]
    fn regname_bases_match_upstream_table() {
        // Sequential layout of upstream src/arm/regname.c: the C array packs
        // entries, so the margin comments (d0 at 256) are off by one block;
        // s0 is at 64 and d0 packs at 248 in both implementations.
        assert_eq!(name(0), "r0");
        assert_eq!(name(15), "pc");
        assert_eq!(name(16), "f0");
        assert_eq!(name(64), "s0");
        assert_eq!(name(95), "s31");
        assert_eq!(name(120), "spsr");
        assert_eq!(name(136), "r8_usr");
        assert_eq!(name(184), "wC0");
        assert_eq!(name(248), "d0");
        assert_eq!(name(279), "d31");
        assert_eq!(name(280), "???");
        assert_eq!(name(-1), "???");
        assert_eq!(name(999), "???");
    }

    #[test]
    fn fp_accessor_reg_maps_only_low_d_registers() {
        assert_eq!(fp_accessor_reg(D0), Some(S0));
        assert_eq!(fp_accessor_reg(D0 + 15), Some(S0 + 15));
        assert_eq!(fp_accessor_reg(D0 + 16), None);
        assert_eq!(fp_accessor_reg(S0), None);
        assert_eq!(fp_accessor_reg(-1), None);
    }
}
