// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Stack-pointer recovery for a stopped AArch64 leaf with no unwind tables.

use reunwind_core::UnwindError;

use super::{LocalCursor, LocalMemory, find_symbol_range, strip_pac};
use crate::leaf;

impl LocalCursor {
    pub(super) fn step_without_cfi(&mut self) -> Result<bool, UnwindError> {
        let pc = self.cursor.pc();
        // DEVIATION(aarch64-frameless-leaf, AAPCS64 §6.4.6): Use the live LR
        // once on an activation without CFI, including when X29 is zero.
        // The pinned fallback stops at a zero X29. If the interrupted
        // function has overwritten LR, this can report a spurious caller.
        // If the symbol or code is unavailable or the bounded scan cannot
        // determine SP, we retain the sampled SP. For an allocating leaf
        // this can make subsequent SP-relative caller rules inaccurate.
        // Why: A leaf can omit its frame record and keep LR intact. The frame
        // chain used by the fallback (issue #1061, commit 26020f94) is needed
        // only for older frames.
        let caller_sp = if self.cursor.is_activation() && pc != 0 {
            match find_symbol_range(pc) {
                Some(range) => leaf::local_sp(&LocalMemory, range, pc, self.cursor.sp)?,
                None => None,
            }
        } else {
            None
        };
        let stepped = self.cursor.step_frame_pointer_with(
            &LocalMemory,
            &self.registers,
            strip_pac,
            caller_sp,
        )?;
        if stepped {
            self.stepped = true;
        }
        Ok(stepped)
    }
}
