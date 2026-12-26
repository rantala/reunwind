// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_os_linux::mem_validate;

// Read all source values before changing the frame. DW_CFA_register can
// exchange two registers whose original values are both in the kernel frame.
#[derive(Clone, Copy, Default)]
struct WordEdit {
    address: u64,
    before: u64,
    after: u64,
}

pub(crate) struct SignalEdits<const N: usize> {
    words: [WordEdit; N],
    count: usize,
}

impl<const N: usize> Default for SignalEdits<N> {
    fn default() -> Self {
        Self {
            words: [WordEdit::default(); N],
            count: 0,
        }
    }
}

impl<const N: usize> SignalEdits<N> {
    pub(crate) fn record(&mut self, address: u64, after: u64) -> bool {
        let Some(before) = mem_validate::read_u64(address) else {
            return false;
        };
        if before != after {
            let Some(slot) = self.words.get_mut(self.count) else {
                return false;
            };
            *slot = WordEdit {
                address,
                before,
                after,
            };
            self.count += 1;
        }
        true
    }

    // SAFETY: All recorded slots must belong to a live signal frame that
    // the caller may exclusively modify, including partial writes and rollback.
    pub(crate) unsafe fn apply(&self) -> bool {
        for (index, word) in self.words[..self.count].iter().enumerate() {
            // SAFETY: The caller authorizes writes to every recorded frame slot.
            if !unsafe { mem_validate::write(word.address, &word.after.to_ne_bytes()) } {
                for prior in self.words[..index].iter().rev() {
                    // SAFETY: The same permission covers restoring previously written slots.
                    unsafe { mem_validate::write(prior.address, &prior.before.to_ne_bytes()) };
                }
                return false;
            }
        }
        true
    }
}
