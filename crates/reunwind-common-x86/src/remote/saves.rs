// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! CFI saves of EFLAGS, x87 registers, MXCSR and segment selectors.

use super::{RegisterLocation, RemoteCursor, Target, UnwFpreg, UnwWord, UnwindError, c_int, check};
use crate::{ST0, ST7};
use reunwind_arch_x86::dwarf_to_unw;

/// DWARF column and width of a register that `simd_save` and the integer bank do not cover.
fn column(reg: c_int) -> Option<(u64, usize)> {
    // DEVIATION(x86-selector-width, unw_set_reg man page): Read and write
    // only the low halfword of an i386 segment slot, including when CFI
    // saves or moves a selector.
    // Why: Linux UAPI asm/sigcontext.h, sigcontext_32 separates the six
    // selectors from their padding. libunwind (commit 80cf9885) exposes and
    // overwrites both halves of the greg even for a single selector.
    // libunwind-x86.h x86_regnum_t and Intel386 psABI v1.2 §2.4.2 Table 2.14. FNSTCW and
    // FNSTSW store two bytes and FSTP a ten-byte register (Intel SDM Vol. 2).
    Some(match reg {
        9 => (9, 4),
        ST0..=ST7 => (reg as u64, 10),
        19 | 20 => (reg as u64 + 18, 2), // FCW, FSW
        super::simd::MXCSR => (39, 4),
        44 => (45, 2), // GS
        45 => (44, 2), // FS
        46 => (40, 2), // ES
        47 => (43, 2), // DS
        48 => (42, 2), // SS
        49 => (41, 2), // CS
        _ => return None,
    })
}

/// Public number of a DWARF column.
pub(super) fn public(source: i32) -> Option<c_int> {
    // The integer columns come first, and every other one has a single public number.
    dwarf_to_unw(source as u64)
        .or_else(|| (9..50).find(|&reg| column(reg).is_some_and(|(c, _)| c == source as u64)))
}

impl RemoteCursor {
    /// Where CFI put a register and how wide it is there, with a register source by its public
    /// number. `None` leaves it where the capture or signal frame has it.
    pub(super) fn explicit_save(&self, reg: c_int) -> Option<(RegisterLocation, usize)> {
        let (column, width) = column(reg)?;
        let location = if column == 39 {
            self.frame.simd_location(column)
        } else {
            self.frame.other_location(column)
        };
        match location {
            RegisterLocation::Reg(source) if source as u64 == column => None,
            RegisterLocation::Reg(source) => Some((
                public(source).map_or(RegisterLocation::Null, RegisterLocation::Reg),
                width,
            )),
            location => Some((location, width)),
        }
    }

    /// [`Self::explicit_save`] for a register that the word accessors transfer.
    pub(super) fn explicit_word(&self, reg: c_int) -> Option<(RegisterLocation, usize)> {
        self.explicit_save(reg).filter(|&(_, width)| width <= 4)
    }

    /// Whether CFI saved a register away from its slot in the capture.
    pub(super) fn saved_elsewhere(&self, reg: c_int) -> bool {
        self.explicit_save(reg)
            .is_some_and(|(location, _)| location != RegisterLocation::Null)
    }
}

/// EFLAGS, FCW, FSW and the selectors in `x86_regnum_t` order.
const WORDS: [c_int; 9] = [9, 19, 20, 44, 45, 46, 47, 48, 49];

/// Explicit saves read before a resume overwrites any of their sources.
#[derive(Default)]
pub(super) struct Snapshot {
    /// Registers with a rule, including undefined ones, by public number.
    ruled: u64,
    words: [Option<UnwWord>; WORDS.len()],
    st: [Option<UnwFpreg>; 8],
}

impl Snapshot {
    /// Whether the signal frame's own slot no longer holds the register.
    pub(super) fn overrides(&self, reg: c_int) -> bool {
        self.ruled >> reg & 1 != 0
    }

    pub(super) fn install(&self, target: Target) -> Result<(), UnwindError> {
        self.each(|reg, value| match value {
            Saved::Word(mut word) => check(target.register(reg, &mut word, 1)),
            Saved::X87(mut value) => check(target.fpreg(reg, &mut value, 1)),
        })
    }

    pub(super) fn each(
        &self,
        mut action: impl FnMut(c_int, Saved) -> Result<(), UnwindError>,
    ) -> Result<(), UnwindError> {
        for (reg, word) in WORDS.into_iter().zip(self.words) {
            word.map_or(Ok(()), |word| action(reg, Saved::Word(word)))?;
        }
        for (reg, value) in (ST0..=ST7).zip(self.st) {
            value.map_or(Ok(()), |value| action(reg, Saved::X87(value)))?;
        }
        Ok(())
    }
}

pub(super) enum Saved {
    Word(UnwWord),
    X87(UnwFpreg),
}

impl RemoteCursor {
    /// Read the explicit saves of the registers that the resume target `provides`.
    pub(super) fn other_snapshot(
        &self,
        provides: impl Fn(c_int) -> Result<bool, UnwindError>,
    ) -> Result<Snapshot, UnwindError> {
        let mut state = Snapshot::default();
        for reg in WORDS
            .into_iter()
            .chain(ST0..=ST7)
            .chain([super::simd::MXCSR])
        {
            if self.explicit_save(reg).is_some() {
                state.ruled |= 1 << reg;
            }
        }
        for (reg, word) in WORDS.into_iter().zip(&mut state.words) {
            if self.saved_elsewhere(reg) && provides(reg)? {
                *word = Some(self.get_reg(reg)?);
            }
        }
        for (reg, slot) in (ST0..=ST7).zip(&mut state.st) {
            if self.saved_elsewhere(reg) && provides(reg)? {
                let mut value = UnwFpreg::default();
                // SAFETY: Read mode fills a local union.
                check(unsafe { self.transfer_fp(reg, &mut value, false) })?;
                *slot = Some(value);
            }
        }
        Ok(state)
    }
}

impl Target {
    /// Whether the accessors transfer a register: unw_create_addr_space(3) lets a target report
    /// `-UNW_EBADREG` for one that it lacks.
    pub(super) fn provides(self, reg: c_int) -> Result<bool, UnwindError> {
        let rc = if (ST0..=ST7).contains(&reg) {
            self.fpreg(reg, &mut UnwFpreg::default(), 0)
        } else {
            self.register(reg, &mut 0, 0)
        };
        if rc == UnwindError::BadReg.to_c_return() {
            return Ok(false);
        }
        check(rc).map(|()| true)
    }
}
