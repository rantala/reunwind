// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! x86-64 opmask and APX registers, which `libunwind-x86_64.h` does not number.
//!
//! CFI names them by DWARF column. A cursor asks only the ptrace and coredump companions for
//! their initial values, with register numbers that no public header uses. When libunwind
//! assigns numbers, map them to [`ExtendedRegister`] in the public accessors.

/// AMD64 psABI §3.6.2: `%k0` to `%k7` are DWARF columns 118 to 125.
const OPMASK_COLUMN: u64 = 118;
const OPMASKS: u64 = 8;
/// AMD64 psABI §3.6.2: the APX registers `%r16` to `%r31` are DWARF columns 130 to 145.
const APX_COLUMN: u64 = 130;
const APX_GPRS: u64 = 16;

/// Private `access_reg` number of DWARF column 0, far from the small numbers that
/// `libunwind-x86_64.h` assigns. No other accessor ever receives these numbers.
const COMPANION_BASE: i32 = 0x5258_0000;

/// AMD64 psABI §3.6.2: `%rflags` is DWARF column 49.
pub const RFLAGS_COLUMN: u64 = 49;
/// Private companion `access_reg` number for `%rflags`, outside `libunwind-x86_64.h`.
pub const COMPANION_RFLAGS: i32 = COMPANION_BASE + RFLAGS_COLUMN as i32;

/// A register of the opmask or APX bank.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExtendedRegister {
    /// `%k0` to `%k7`.
    Opmask(u8),
    /// `%r16` to `%r31`, counted from zero.
    Apx(u8),
}

impl ExtendedRegister {
    /// Number of registers in both banks.
    pub const COUNT: usize = (OPMASKS + APX_GPRS) as usize;

    /// The register that a DWARF column names.
    pub const fn from_column(column: u64) -> Option<Self> {
        match column {
            OPMASK_COLUMN..=125 => Some(Self::Opmask((column - OPMASK_COLUMN) as u8)),
            APX_COLUMN..=145 => Some(Self::Apx((column - APX_COLUMN) as u8)),
            _ => None,
        }
    }

    /// The register at a position below [`Self::COUNT`]: the opmasks, then the APX registers.
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0..=7 => Some(Self::Opmask(index as u8)),
            8..=23 => Some(Self::Apx(index as u8 - OPMASKS as u8)),
            _ => None,
        }
    }

    /// Position of the register, as in [`Self::from_index`].
    pub const fn index(self) -> usize {
        match self {
            Self::Opmask(n) => n as usize,
            Self::Apx(n) => OPMASKS as usize + n as usize,
        }
    }

    /// The number that a cursor passes to a companion's `access_reg`.
    pub const fn companion_number(self) -> i32 {
        let column = match self {
            Self::Opmask(n) => OPMASK_COLUMN + n as u64,
            Self::Apx(n) => APX_COLUMN + n as u64,
        };
        COMPANION_BASE + column as i32
    }

    /// The register that a cursor asked a companion for.
    pub const fn from_companion_number(number: i32) -> Option<Self> {
        match number.checked_sub(COMPANION_BASE) {
            Some(column) if column >= 0 => Self::from_column(column as u64),
            _ => None,
        }
    }

    /// XSAVE state component and position in it (Intel SDM Vol. 1 §13.1 for the opmasks,
    /// Intel APX Architecture Specification, "XSAVE", and Linux `XFEATURE_APX`).
    pub const fn xsave_slot(self) -> (u32, usize) {
        match self {
            Self::Opmask(n) => (5, n as usize),
            Self::Apx(n) => (19, n as usize),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_positions_and_companion_numbers_agree() {
        let columns = (118..=125).chain(130..=145);
        assert_eq!(columns.clone().count(), ExtendedRegister::COUNT);
        for (index, column) in columns.enumerate() {
            let register = ExtendedRegister::from_column(column).unwrap();
            assert_eq!(register.index(), index);
            assert_eq!(ExtendedRegister::from_index(index), Some(register));
            let number = register.companion_number();
            assert_eq!(
                ExtendedRegister::from_companion_number(number),
                Some(register)
            );
        }
        assert_eq!(ExtendedRegister::from_index(ExtendedRegister::COUNT), None);
        for column in [0, 16, 17, RFLAGS_COLUMN, 117, 126, 129, 146, u64::MAX] {
            assert_eq!(ExtendedRegister::from_column(column), None);
        }
        // Neither a public number nor a plain DWARF column reaches the private bank.
        for number in (-1..=200).chain([
            i32::MIN,
            i32::MAX,
            COMPANION_BASE - 1,
            COMPANION_BASE,
            COMPANION_RFLAGS,
        ]) {
            assert_eq!(ExtendedRegister::from_companion_number(number), None);
        }
    }

    #[test]
    fn xsave_slots() {
        assert_eq!(
            ExtendedRegister::from_column(119).unwrap().xsave_slot(),
            (5, 1)
        );
        assert_eq!(
            ExtendedRegister::from_column(145).unwrap().xsave_slot(),
            (19, 15)
        );
    }
}
