// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! x86-64 `libunwind` register numbering and metadata.

use core::ffi::{CStr, c_char, c_int};

/// Register indices matching `x86_64_regnum_t` (`libunwind` x86-64 C ABI).
///
/// Indices `0..=16` correspond 1-to-1 to the DWARF register numbers in
/// AMD64 System V psABI v1.0 §3.6.2 (Figure 3.36); index `17` (`Cfa`) is a
/// `libunwind` read-only pseudo-register for the Canonical Frame Address (DWARF 5 §6.4).
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum X86_64Regnum {
    /// `%rax` — AMD64 psABI v1.0 §3.6.2 DWARF reg 0.
    Rax = 0,
    /// `%rdx` — AMD64 psABI v1.0 §3.6.2 DWARF reg 1.
    Rdx = 1,
    /// `%rcx` — AMD64 psABI v1.0 §3.6.2 DWARF reg 2.
    Rcx = 2,
    /// `%rbx` — AMD64 psABI v1.0 §3.6.2 DWARF reg 3.
    Rbx = 3,
    /// `%rsi` — AMD64 psABI v1.0 §3.6.2 DWARF reg 4.
    Rsi = 4,
    /// `%rdi` — AMD64 psABI v1.0 §3.6.2 DWARF reg 5.
    Rdi = 5,
    /// `%rbp` — AMD64 psABI v1.0 §3.6.2 DWARF reg 6.
    Rbp = 6,
    /// `%rsp` — AMD64 psABI v1.0 §3.6.2 DWARF reg 7.
    Rsp = 7,
    /// `%r8` — AMD64 psABI v1.0 §3.6.2 DWARF reg 8.
    R8 = 8,
    /// `%r9` — AMD64 psABI v1.0 §3.6.2 DWARF reg 9.
    R9 = 9,
    /// `%r10` — AMD64 psABI v1.0 §3.6.2 DWARF reg 10.
    R10 = 10,
    /// `%r11` — AMD64 psABI v1.0 §3.6.2 DWARF reg 11.
    R11 = 11,
    /// `%r12` — AMD64 psABI v1.0 §3.6.2 DWARF reg 12.
    R12 = 12,
    /// `%r13` — AMD64 psABI v1.0 §3.6.2 DWARF reg 13.
    R13 = 13,
    /// `%r14` — AMD64 psABI v1.0 §3.6.2 DWARF reg 14.
    R14 = 14,
    /// `%r15` — AMD64 psABI v1.0 §3.6.2 DWARF reg 15.
    R15 = 15,
    /// Return address / `%rip` — AMD64 psABI v1.0 §3.6.2 DWARF reg 16.
    Rip = 16,
    /// Canonical Frame Address pseudo-register (`UNW_X86_64_CFA`, `libunwind` x86-64 ABI).
    Cfa = 17,
}

impl X86_64Regnum {
    /// Instruction pointer register index (`UNW_TDEP_IP`, `libunwind` x86-64 ABI).
    pub const IP: c_int = Self::Rip as c_int;
    /// Stack pointer register index (`UNW_TDEP_SP`, `libunwind` x86-64 ABI).
    pub const SP: c_int = Self::Rsp as c_int;
    /// Frame pointer register index (`UNW_TDEP_BP`, `libunwind` x86-64 ABI).
    pub const BP: c_int = Self::Rbp as c_int;
    /// First exception-handling argument register (`UNW_TDEP_EH = %rax`, AMD64 psABI v1.0 §3.6.2).
    pub const EH: c_int = Self::Rax as c_int;
    /// Last general register index (`UNW_TDEP_LAST_REG`, `libunwind` x86-64 ABI).
    pub const LAST_REG: c_int = Self::Rip as c_int;
}

const REG_NAMES: [&CStr; 17] = [
    c"RAX", c"RDX", c"RCX", c"RBX", c"RSI", c"RDI", c"RBP", c"RSP", c"R8", c"R9", c"R10", c"R11",
    c"R12", c"R13", c"R14", c"R15", c"RIP",
];

/// Return the canonical uppercase register name, or `"???"` if out of range.
#[inline]
pub const fn regname_cstr(reg: c_int) -> &'static CStr {
    if reg < 0 {
        return c"???";
    }
    let idx = reg as usize;
    if idx < REG_NAMES.len() {
        REG_NAMES[idx]
    } else {
        c"???"
    }
}

/// Return a NUL-terminated C string pointer for `unw_regname`.
#[inline]
pub const fn regname_ptr(reg: c_int) -> *const c_char {
    regname_cstr(reg).as_ptr()
}

/// Return non-zero if `regnum` is a floating-point register on x86-64.
///
/// Matches reference `libunwind` x86-64 behavior (always `0`).
#[inline]
pub const fn is_fpreg(_regnum: c_int) -> c_int {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regname_lookup() {
        assert_eq!(regname_cstr(X86_64Regnum::Rax as i32), c"RAX");
        assert_eq!(regname_cstr(X86_64Regnum::Rsp as i32), c"RSP");
        assert_eq!(regname_cstr(X86_64Regnum::Rip as i32), c"RIP");
        assert_eq!(regname_cstr(-1), c"???");
        assert_eq!(regname_cstr(17), c"???");
        assert_eq!(is_fpreg(0), 0);
    }
}
