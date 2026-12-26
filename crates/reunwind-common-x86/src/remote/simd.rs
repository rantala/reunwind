// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Intel386 psABI v1.2 §2.4.2 Table 2.14, libunwind-x86.h x86_regnum_t.

use super::{RegisterLocation, RemoteCursor, UnwFpreg, UnwindError, c_int, check};
use crate::{XMM0, XMM0_LO, XMM7, XMM7_HI};

pub(super) const MXCSR: c_int = 43;

impl RemoteCursor {
    // x86-simd-cfi: both public halves alias the full DWARF XMM slot.
    pub(super) fn simd_save(&self, reg: c_int) -> Option<RegisterLocation> {
        let (column, half) = match reg {
            XMM0..=XMM7 => (21 + reg - XMM0, None),
            XMM0_LO..=XMM7_HI => (21 + (reg - XMM0_LO) / 2, Some((reg - XMM0_LO) % 2)),
            _ => return None,
        };
        Some(match self.frame.simd_location(column as u64) {
            RegisterLocation::Reg(source) => RegisterLocation::Reg(match half {
                Some(i) => XMM0_LO + (source - 21) * 2 + i,
                None => XMM0 + source - 21,
            }),
            RegisterLocation::Mem(addr) => {
                if addr > (1u64 << 32) - 16 {
                    return Some(RegisterLocation::Null);
                }
                RegisterLocation::Mem(addr + 8 * half.unwrap_or(0) as u64)
            }
            RegisterLocation::Val(_) | RegisterLocation::Null => RegisterLocation::Null,
        })
    }

    // SAFETY: The caller grants exclusive access to the saved slot for writes.
    pub(super) unsafe fn transfer_fp(
        &self,
        reg: c_int,
        value: &mut UnwFpreg,
        write: bool,
    ) -> c_int {
        let reg = match self.simd_save(reg) {
            Some(RegisterLocation::Mem(addr)) => {
                let width = if reg >= XMM0 { 16 } else { 8 };
                return self
                    .target
                    .transfer((addr, width), &mut value.0, write)
                    .map_or_else(UnwindError::to_c_return, |()| 0);
            }
            Some(RegisterLocation::Reg(source)) => source,
            Some(_) => return UnwindError::BadReg.to_c_return(),
            None => match self.explicit_save(reg) {
                Some((RegisterLocation::Mem(addr), width)) => {
                    return self
                        .target
                        .transfer((addr, width), &mut value.0, write)
                        .map_or_else(UnwindError::to_c_return, |()| 0);
                }
                Some((RegisterLocation::Reg(source), _)) => source,
                Some(_) => return UnwindError::BadReg.to_c_return(),
                None => reg,
            },
        };
        #[cfg(target_arch = "x86")]
        if let Some(local) = self.local {
            // SAFETY: The caller permits writes to this saved register.
            return unsafe { local.fpreg(self.signal, reg, value, write) };
        }
        if let Some(signal) = self.signal {
            return self
                .target
                .saved_value(signal, reg, &mut value.0, write)
                .map_or_else(UnwindError::to_c_return, |()| 0);
        }
        self.target.fpreg(reg, value, c_int::from(write))
    }
}

// A resume can alias its sources, for example when XMM0 is in XMM1.
// Collect all explicit saves before overwriting any target state.
#[repr(C)]
#[derive(Default)]
pub(super) struct Snapshot {
    pub mask: u32,
    pub mxcsr: u32,
    pub xmm: [UnwFpreg; 8],
}

impl RemoteCursor {
    pub(super) fn simd_snapshot(&self) -> Result<Snapshot, UnwindError> {
        let mut state = Snapshot::default();
        for (i, dst) in state.xmm.iter_mut().enumerate() {
            let reg = XMM0 + i as i32;
            // Only a genuinely absent rule may be skipped. An explicit
            // save crossing the address limit must fail the resume.
            let column = 21 + i as u64;
            match self.frame.simd_location(column) {
                RegisterLocation::Reg(r) if r == column as i32 => continue,
                // The ordinary i386 ucontext lacks XMM. An explicit
                // register rule requires either a saved signal bank or
                // a remote provider, never the handler's live register.
                #[cfg(target_arch = "x86")]
                RegisterLocation::Reg(_) if self.local.is_some() && self.signal.is_none() => {
                    return Err(UnwindError::BadReg);
                }
                RegisterLocation::Null => continue,
                _ => {}
            }
            // SAFETY: Read mode fills a local union.
            check(unsafe { self.transfer_fp(reg, dst, false) })?;
            state.mask |= 1 << i;
        }
        if self.saved_elsewhere(MXCSR) {
            state.mxcsr = self.get_reg(MXCSR)?;
            state.mask |= 1 << 8;
        }
        Ok(state)
    }
}

impl Snapshot {
    pub(super) fn install(mut self, target: super::Target) -> Result<(), UnwindError> {
        // A target can reject reserved MXCSR bits. Try it before modifying XMM.
        if self.mask & (1 << 8) != 0 {
            check(target.register(MXCSR, &mut self.mxcsr, 1))?;
        }
        for (i, src) in self.xmm.iter_mut().enumerate() {
            if self.mask & (1 << i) == 0 {
                continue;
            }
            let reg = XMM0 + i as i32;
            let rc = target.fpreg(reg, src, 1);
            if rc == UnwindError::BadReg.to_c_return() {
                // Some providers expose only the two 64-bit aliases.
                for (half, bytes) in src.0.as_chunks::<8>().0.iter().enumerate() {
                    let mut value = UnwFpreg::default();
                    value.0[..8].copy_from_slice(bytes);
                    check(target.fpreg(XMM0_LO + (2 * i + half) as i32, &mut value, 1))?;
                }
            } else {
                check(rc)?;
            }
        }
        Ok(())
    }
}

#[cfg(target_arch = "x86")]
const _: () = {
    assert!(core::mem::offset_of!(Snapshot, mask) == 0);
    assert!(core::mem::offset_of!(Snapshot, mxcsr) == 4);
    assert!(core::mem::offset_of!(Snapshot, xmm) == 8);
};
