// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Recognizes the accessors of `libunwind-ptrace` and `libunwind-coredump`.

use crate::abi::UnwAccessors;

/// Address of a function that the companion libraries define, or zero if none is loaded.
///
/// A weak undefined reference neither requires the library nor pulls a member out of a static
/// archive (System V gABI, "Symbol Table", `STB_WEAK`).
#[cfg(all(target_arch = "x86_64", not(miri)))]
macro_rules! weak_function {
    ($name:literal) => {{
        let addr: usize;
        // SAFETY: Loads the symbol's GOT slot (`name@GOTPCREL`, AMD64 psABI §3.5.2), which
        // holds zero when the weak symbol stays unresolved. No other memory is touched.
        unsafe {
            core::arch::asm!(
                concat!(".weak ", $name),
                concat!(".type ", $name, ", @function"),
                concat!("mov {addr}, qword ptr [rip + ", $name, "@GOTPCREL]"),
                addr = out(reg) addr,
                options(nostack, preserves_flags, pure, readonly),
            );
        }
        addr
    }};
}

/// Whether registers are read by `_UCD_access_reg` or `_UPT_access_reg`.
///
/// libunwind's own companions match too. They reject numbers that they do not know.
///
/// `#[inline(never)]` keeps the `.weak` directives in this crate's object.
#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline(never)]
pub(crate) fn is_companion(accessors: &UnwAccessors) -> bool {
    accessors.access_reg.is_some_and(|access| {
        let access = access as usize;
        access == weak_function!("_UCD_access_reg") || access == weak_function!("_UPT_access_reg")
    })
}

/// The companions are native libraries, so no other host has any for x86-64 targets.
#[cfg(not(all(target_arch = "x86_64", not(miri))))]
pub(crate) fn is_companion(_accessors: &UnwAccessors) -> bool {
    false
}
