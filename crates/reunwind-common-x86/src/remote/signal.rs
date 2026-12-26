// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux i386 sigcontext and FP save locations outside the DWARF bank.

use super::{MemoryAccess, SignalFrame, Target, UnwFpreg, UnwindError, c_int, greg_offset};
use crate::{ST0, ST7, XMM0, XMM7};

type Slot = (u64, usize);

// DEVIATION(x86-selector-width, unw_set_reg man page): Read and write
// only the low halfword of an i386 segment slot, including when a
// ucontext supplies the interrupted frame directly.
// Why: Linux UAPI asm/sigcontext.h, sigcontext_32 separates the six
// selectors from their padding. The pin (commit 9bec6eea) exposes and
// overwrites both halves of the greg even for a single selector.
pub(super) fn greg_slot(sc: u64, reg: c_int) -> Option<Slot> {
    // libunwind-x86.h x86_regnum_t orders GS through CS consecutively.
    let width = if matches!(reg, 44..=49) { 2 } else { 4 };
    Some((sc + greg_offset(reg)?, width))
}

// Linux arch/x86/include/uapi/asm/sigcontext.h, sigcontext_32 and
// _fpstate_32. Register numbers follow libunwind-x86.h x86_regnum_t.
pub(super) fn slot(
    signal: SignalFrame,
    reg: c_int,
    read: impl Fn(u64) -> Result<u32, UnwindError>,
) -> Result<Option<Slot>, UnwindError> {
    let sc = signal.sigcontext;
    if let Some(slot) = greg_slot(sc, reg) {
        return Ok(Some(slot));
    }
    if !matches!(reg, ST0..=21 | 23..=43 | XMM0..=XMM7) {
        return Ok(None);
    }
    let fp = u64::from(read(sc + 76)?);
    if fp == 0 {
        return Ok(None);
    }
    // Intended: the 16-bit cw, sw, tag and data selector are read as their four-byte slots,
    // kernel fill included, as in libunwind. See docs/intended-behaviour.md.
    let (offset, width) = match reg {
        ST0..=ST7 => (28 + (reg - ST0) * 10, 10), // packed _st
        19..=21 => ((reg - 19) * 4, 4),           // cw, sw, tag
        23 => (16, 4),
        24 => (12, 4),
        25 => (20, 4),
        26 => (24, 4),
        // magic == X86_FXSR_MAGIC indicates that the SSE block is present.
        _ if read(fp + 108)? >> 16 != 0 => return Ok(None),
        27..=42 => (272 + (reg - 27) * 8, 8),
        43 => (136, 4), // mxcsr
        _ => (272 + (reg - XMM0) * 16, 16),
    };
    Ok(Some((fp + offset as u64, width)))
}

fn check(rc: c_int) -> Result<(), UnwindError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::BadReg))
    }
}

impl Target {
    pub(super) fn signal_slot(
        self,
        signal: SignalFrame,
        reg: c_int,
    ) -> Result<Option<Slot>, UnwindError> {
        slot(signal, reg, |addr| self.memory()?.read_u32(addr))
    }

    // unw_create_addr_space(3) requires aligned target-word accesses.
    // DEVIATION(x86-signal-fpreg-width, unw_set_fpreg man page): Preserve
    // bytes outside packed x87 and partial XMM saves on remote writes too.
    pub(super) fn transfer(
        self,
        (mut addr, width): Slot,
        buf: &mut [u8],
        write: bool,
    ) -> Result<(), UnwindError> {
        if width > buf.len()
            || addr
                .checked_add(width as u64)
                .is_none_or(|end| end > 1 << 32)
        {
            return Err(UnwindError::BadFrame);
        }
        let memory = self.memory()?;
        let mut bytes = &mut buf[..width];
        while !bytes.is_empty() {
            let base = addr & !3;
            let skip = (addr - base) as usize;
            let len = bytes.len().min(4 - skip);
            let mut word = if write && len == 4 {
                [0; 4]
            } else {
                memory.read_u32(base)?.to_le_bytes()
            };
            let field = &mut word[skip..skip + len];
            if write {
                field.copy_from_slice(&bytes[..len]);
                check(self.write_memory(base as u32, u32::from_le_bytes(word)))?;
            } else {
                bytes[..len].copy_from_slice(field);
            }
            bytes = &mut bytes[len..];
            addr += len as u64;
        }
        Ok(())
    }

    pub(super) fn saved_value(
        self,
        signal: SignalFrame,
        reg: c_int,
        buf: &mut [u8],
        write: bool,
    ) -> Result<(), UnwindError> {
        let slot = self.signal_slot(signal, reg)?.ok_or(UnwindError::BadReg)?;
        self.transfer(slot, buf, write)
    }

    // unw_resume(3): the accessor installs the recovered state before
    // continuing. Probe optional target banks for support (unw_create_addr_space(3)
    // permits BadReg), and propagate every failed write to a supported slot.
    pub(super) fn restore_signal(
        self,
        signal: SignalFrame,
        simd: super::simd::Snapshot,
    ) -> Result<(), UnwindError> {
        // DEVIATION(x86-signal-eflags, unw_resume man page): Read, edit and
        // install the interrupted i386 EFLAGS on remote resume. The pin
        // leaves the handler's flags in effect at the resumed instruction.
        // Why: The i386 pin (commit 9bec6eea) omits this saved register,
        // so a resumed conditional branch can take the wrong path.

        // libunwind-x86.h: EFLAGS, x87 environment (no separate FOP in
        // Linux _fpstate_32), MXCSR and six segment selectors. TRAPNO
        // describes the exception and is not restorable machine state.
        const WORD_REGS: [c_int; 15] = [9, 19, 20, 21, 23, 24, 25, 26, 43, 44, 45, 46, 47, 48, 49];
        // libunwind-x86.h x86_regnum_t: UNW_X86_XMM0_lo..=UNW_X86_XMM7_hi are 27..=42.
        const XMM0_LO: c_int = 27;
        let mut words = [None; WORD_REGS.len()];
        // At most 8 x87 registers plus either 8 full XMM registers or 16 XMM halves.
        let mut fp = [None; 24];
        let mut fp_len = 0;
        for (reg, entry) in WORD_REGS.into_iter().zip(&mut words) {
            if reg == super::simd::MXCSR && simd.mask & (1 << 8) != 0 {
                continue;
            }
            let rc = self.register(reg, &mut 0, 0);
            if rc == UnwindError::BadReg.to_c_return() {
                continue;
            }
            check(rc)?;
            if let Some(slot) = self.signal_slot(signal, reg)? {
                let mut bytes = [0; 4];
                self.transfer(slot, &mut bytes, false)?;
                *entry = Some(u32::from_le_bytes(bytes));
            }
        }
        if self.accessors().access_fpreg.is_some() {
            let mut probe_fp = |reg: c_int| -> Result<bool, UnwindError> {
                let rc = self.fpreg(reg, &mut UnwFpreg::default(), 0);
                if rc == UnwindError::BadReg.to_c_return() {
                    return Ok(false);
                }
                check(rc)?;
                if let Some(slot) = self.signal_slot(signal, reg)? {
                    let mut value = UnwFpreg::default();
                    self.transfer(slot, &mut value.0, false)?;
                    fp[fp_len] = Some((reg, value));
                    fp_len += 1;
                }
                Ok(true)
            };
            for reg in ST0..=ST7 {
                probe_fp(reg)?;
            }
            for index in 0..=(XMM7 - XMM0) {
                if simd.mask & (1 << index) != 0 {
                    continue;
                }
                if !probe_fp(XMM0 + index)? {
                    // Providers that only expose 64-bit XMM halves reject XMM0..=XMM7 with
                    // BadReg; restore their lo/hi halves individually instead.
                    probe_fp(XMM0_LO + index * 2)?;
                    probe_fp(XMM0_LO + index * 2 + 1)?;
                }
            }
        }
        // All reads have completed. Explicit caller saves replace the
        // corresponding interrupted slots and must be installed only once.
        simd.install(self)?;
        for (reg, value) in WORD_REGS.into_iter().zip(words) {
            if let Some(mut value) = value {
                check(self.register(reg, &mut value, 1))?;
            }
        }
        for (reg, mut value) in fp[..fp_len].iter().copied().flatten() {
            check(self.fpreg(reg, &mut value, 1))?;
        }
        Ok(())
    }
}
