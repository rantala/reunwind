// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! libunwind's RISC-V register numbers (`riscv_regnum_t`, `libunwind-riscv.h`) and DWARF.
//!
//! libunwind numbers x0–x31 and f0–f31 like the DWARF register map (RISC-V psABI, DWARF Register Numbers) and
//! adds `UNW_RISCV_PC` after them. DWARF has no PC register, and its number 64 is the
//! alternate frame return column instead.

use reunwind_core::UnwRegnum;

/// `UNW_RISCV_X0`; `UNW_RISCV_X<n>` is `n` for x0–x31 (`libunwind-riscv.h`).
pub const UNW_RISCV_X0: UnwRegnum = 0;
/// `UNW_RISCV_X1` (`libunwind-riscv.h`).
pub const UNW_RISCV_X1: UnwRegnum = 1;
/// `UNW_RISCV_X2` (`libunwind-riscv.h`).
pub const UNW_RISCV_X2: UnwRegnum = 2;
/// `UNW_RISCV_X3` (`libunwind-riscv.h`).
pub const UNW_RISCV_X3: UnwRegnum = 3;
/// `UNW_RISCV_X4` (`libunwind-riscv.h`).
pub const UNW_RISCV_X4: UnwRegnum = 4;
/// `UNW_RISCV_X5` (`libunwind-riscv.h`).
pub const UNW_RISCV_X5: UnwRegnum = 5;
/// `UNW_RISCV_X6` (`libunwind-riscv.h`).
pub const UNW_RISCV_X6: UnwRegnum = 6;
/// `UNW_RISCV_X7` (`libunwind-riscv.h`).
pub const UNW_RISCV_X7: UnwRegnum = 7;
/// `UNW_RISCV_X8` (`libunwind-riscv.h`).
pub const UNW_RISCV_X8: UnwRegnum = 8;
/// `UNW_RISCV_X9` (`libunwind-riscv.h`).
pub const UNW_RISCV_X9: UnwRegnum = 9;
/// `UNW_RISCV_X10` (`libunwind-riscv.h`).
pub const UNW_RISCV_X10: UnwRegnum = 10;
/// `UNW_RISCV_X11` (`libunwind-riscv.h`).
pub const UNW_RISCV_X11: UnwRegnum = 11;
/// `UNW_RISCV_X12` (`libunwind-riscv.h`).
pub const UNW_RISCV_X12: UnwRegnum = 12;
/// `UNW_RISCV_X13` (`libunwind-riscv.h`).
pub const UNW_RISCV_X13: UnwRegnum = 13;
/// `UNW_RISCV_X14` (`libunwind-riscv.h`).
pub const UNW_RISCV_X14: UnwRegnum = 14;
/// `UNW_RISCV_X15` (`libunwind-riscv.h`).
pub const UNW_RISCV_X15: UnwRegnum = 15;
/// `UNW_RISCV_X16` (`libunwind-riscv.h`).
pub const UNW_RISCV_X16: UnwRegnum = 16;
/// `UNW_RISCV_X17` (`libunwind-riscv.h`).
pub const UNW_RISCV_X17: UnwRegnum = 17;
/// `UNW_RISCV_X18` (`libunwind-riscv.h`).
pub const UNW_RISCV_X18: UnwRegnum = 18;
/// `UNW_RISCV_X19` (`libunwind-riscv.h`).
pub const UNW_RISCV_X19: UnwRegnum = 19;
/// `UNW_RISCV_X20` (`libunwind-riscv.h`).
pub const UNW_RISCV_X20: UnwRegnum = 20;
/// `UNW_RISCV_X21` (`libunwind-riscv.h`).
pub const UNW_RISCV_X21: UnwRegnum = 21;
/// `UNW_RISCV_X22` (`libunwind-riscv.h`).
pub const UNW_RISCV_X22: UnwRegnum = 22;
/// `UNW_RISCV_X23` (`libunwind-riscv.h`).
pub const UNW_RISCV_X23: UnwRegnum = 23;
/// `UNW_RISCV_X24` (`libunwind-riscv.h`).
pub const UNW_RISCV_X24: UnwRegnum = 24;
/// `UNW_RISCV_X25` (`libunwind-riscv.h`).
pub const UNW_RISCV_X25: UnwRegnum = 25;
/// `UNW_RISCV_X26` (`libunwind-riscv.h`).
pub const UNW_RISCV_X26: UnwRegnum = 26;
/// `UNW_RISCV_X27` (`libunwind-riscv.h`).
pub const UNW_RISCV_X27: UnwRegnum = 27;
/// `UNW_RISCV_X28` (`libunwind-riscv.h`).
pub const UNW_RISCV_X28: UnwRegnum = 28;
/// `UNW_RISCV_X29` (`libunwind-riscv.h`).
pub const UNW_RISCV_X29: UnwRegnum = 29;
/// `UNW_RISCV_X30` (`libunwind-riscv.h`).
pub const UNW_RISCV_X30: UnwRegnum = 30;
/// `UNW_RISCV_X31` (`libunwind-riscv.h`).
pub const UNW_RISCV_X31: UnwRegnum = 31;
/// `UNW_RISCV_F0`; `UNW_RISCV_F<n>` is `32 + n` for f0–f31 (`libunwind-riscv.h`).
pub const UNW_RISCV_F0: UnwRegnum = 32;
/// `UNW_RISCV_F1` (`libunwind-riscv.h`).
pub const UNW_RISCV_F1: UnwRegnum = 33;
/// `UNW_RISCV_F2` (`libunwind-riscv.h`).
pub const UNW_RISCV_F2: UnwRegnum = 34;
/// `UNW_RISCV_F3` (`libunwind-riscv.h`).
pub const UNW_RISCV_F3: UnwRegnum = 35;
/// `UNW_RISCV_F4` (`libunwind-riscv.h`).
pub const UNW_RISCV_F4: UnwRegnum = 36;
/// `UNW_RISCV_F5` (`libunwind-riscv.h`).
pub const UNW_RISCV_F5: UnwRegnum = 37;
/// `UNW_RISCV_F6` (`libunwind-riscv.h`).
pub const UNW_RISCV_F6: UnwRegnum = 38;
/// `UNW_RISCV_F7` (`libunwind-riscv.h`).
pub const UNW_RISCV_F7: UnwRegnum = 39;
/// `UNW_RISCV_F8` (`libunwind-riscv.h`).
pub const UNW_RISCV_F8: UnwRegnum = 40;
/// `UNW_RISCV_F9` (`libunwind-riscv.h`).
pub const UNW_RISCV_F9: UnwRegnum = 41;
/// `UNW_RISCV_F10` (`libunwind-riscv.h`).
pub const UNW_RISCV_F10: UnwRegnum = 42;
/// `UNW_RISCV_F11` (`libunwind-riscv.h`).
pub const UNW_RISCV_F11: UnwRegnum = 43;
/// `UNW_RISCV_F12` (`libunwind-riscv.h`).
pub const UNW_RISCV_F12: UnwRegnum = 44;
/// `UNW_RISCV_F13` (`libunwind-riscv.h`).
pub const UNW_RISCV_F13: UnwRegnum = 45;
/// `UNW_RISCV_F14` (`libunwind-riscv.h`).
pub const UNW_RISCV_F14: UnwRegnum = 46;
/// `UNW_RISCV_F15` (`libunwind-riscv.h`).
pub const UNW_RISCV_F15: UnwRegnum = 47;
/// `UNW_RISCV_F16` (`libunwind-riscv.h`).
pub const UNW_RISCV_F16: UnwRegnum = 48;
/// `UNW_RISCV_F17` (`libunwind-riscv.h`).
pub const UNW_RISCV_F17: UnwRegnum = 49;
/// `UNW_RISCV_F18` (`libunwind-riscv.h`).
pub const UNW_RISCV_F18: UnwRegnum = 50;
/// `UNW_RISCV_F19` (`libunwind-riscv.h`).
pub const UNW_RISCV_F19: UnwRegnum = 51;
/// `UNW_RISCV_F20` (`libunwind-riscv.h`).
pub const UNW_RISCV_F20: UnwRegnum = 52;
/// `UNW_RISCV_F21` (`libunwind-riscv.h`).
pub const UNW_RISCV_F21: UnwRegnum = 53;
/// `UNW_RISCV_F22` (`libunwind-riscv.h`).
pub const UNW_RISCV_F22: UnwRegnum = 54;
/// `UNW_RISCV_F23` (`libunwind-riscv.h`).
pub const UNW_RISCV_F23: UnwRegnum = 55;
/// `UNW_RISCV_F24` (`libunwind-riscv.h`).
pub const UNW_RISCV_F24: UnwRegnum = 56;
/// `UNW_RISCV_F25` (`libunwind-riscv.h`).
pub const UNW_RISCV_F25: UnwRegnum = 57;
/// `UNW_RISCV_F26` (`libunwind-riscv.h`).
pub const UNW_RISCV_F26: UnwRegnum = 58;
/// `UNW_RISCV_F27` (`libunwind-riscv.h`).
pub const UNW_RISCV_F27: UnwRegnum = 59;
/// `UNW_RISCV_F28` (`libunwind-riscv.h`).
pub const UNW_RISCV_F28: UnwRegnum = 60;
/// `UNW_RISCV_F29` (`libunwind-riscv.h`).
pub const UNW_RISCV_F29: UnwRegnum = 61;
/// `UNW_RISCV_F30` (`libunwind-riscv.h`).
pub const UNW_RISCV_F30: UnwRegnum = 62;
/// `UNW_RISCV_F31` (`libunwind-riscv.h`).
pub const UNW_RISCV_F31: UnwRegnum = 63;
/// `UNW_RISCV_PC`, also `UNW_TDEP_IP` and `UNW_TDEP_LAST_REG` (`libunwind-riscv.h`).
pub const UNW_RISCV_PC: UnwRegnum = 64;

/// The DWARF register for a libunwind register number, or `None` for `UNW_RISCV_PC` and
/// numbers outside the enum.
pub const fn to_dwarf(reg: UnwRegnum) -> Option<u64> {
    match reg {
        // RISC-V psABI, DWARF Register Numbers: x0–x31 are DWARF 0–31 and f0–f31 are DWARF 32–63.
        UNW_RISCV_X0..=UNW_RISCV_F31 => Some(reg as u64),
        _ => None,
    }
}

/// The libunwind register number for a DWARF register, or `None` for a number that names no
/// x or f register, such as the alternate frame return column.
pub const fn from_dwarf(reg: u64) -> Option<UnwRegnum> {
    if reg <= UNW_RISCV_F31 as u64 {
        Some(reg as UnwRegnum)
    } else {
        None
    }
}
