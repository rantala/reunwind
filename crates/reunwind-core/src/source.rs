// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Diagnostic record of the method that recovered the last frame.
//!
//! Only builds with `RUSTFLAGS="--cfg unwind_step_trace"` keep it. In any other build
//! [`FrameSource::note`] does nothing. See `docs/building.md`.

/// A way to recover the caller of a frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FrameSource {
    /// No method applied: the end of the stack, or an error before any was chosen.
    None,
    /// A row of `.eh_frame`.
    EhFrame,
    /// A row of `.debug_frame`.
    DebugFrame,
    /// A row of a procedure that `_U_dyn_register` or its remote list describes.
    Dynamic,
    /// An Arm `.ARM.exidx` entry.
    Ehabi,
    /// The register context that the kernel saved for a signal.
    Signal,
    /// The saved frame pointer and return address.
    FramePointer,
    /// The instructions of the procedure before or after the PC.
    PrologueScan,
    /// The live link register.
    LinkRegister,
    /// The return address at the top of the stack, as in a PLT entry.
    StackTop,
}

impl FrameSource {
    /// Every source, in the order of the discriminants.
    #[cfg(any(test, unwind_step_trace))]
    const ALL: [Self; 10] = [
        Self::None,
        Self::EhFrame,
        Self::DebugFrame,
        Self::Dynamic,
        Self::Ehabi,
        Self::Signal,
        Self::FramePointer,
        Self::PrologueScan,
        Self::LinkRegister,
        Self::StackTop,
    ];

    /// Name for diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::EhFrame => "eh_frame",
            Self::DebugFrame => "debug_frame",
            Self::Dynamic => "dynamic",
            Self::Ehabi => "ehabi",
            Self::Signal => "signal",
            Self::FramePointer => "frame_pointer",
            Self::PrologueScan => "prologue_scan",
            Self::LinkRegister => "link_register",
            Self::StackTop => "stack_top",
        }
    }

    /// Record that this method is about to be applied. The last one before the end of a step
    /// is the one that produced its result.
    #[inline(always)]
    pub fn note(self) {
        #[cfg(unwind_step_trace)]
        last::set(self);
    }

    /// Return the last recorded method and forget it.
    #[cfg(unwind_step_trace)]
    pub fn take() -> Self {
        last::take()
    }
}

#[cfg(unwind_step_trace)]
mod last {
    use core::sync::atomic::{AtomicU8, Ordering};

    use super::FrameSource;

    /// Shared by all threads, which a diagnostic of one unwinding thread can live with.
    static LAST: AtomicU8 = AtomicU8::new(FrameSource::None as u8);

    pub(super) fn set(source: FrameSource) {
        LAST.store(source as u8, Ordering::Relaxed);
    }

    pub(super) fn take() -> FrameSource {
        let last = LAST.swap(FrameSource::None as u8, Ordering::Relaxed);
        FrameSource::ALL
            .get(usize::from(last))
            .copied()
            .unwrap_or(FrameSource::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_follow_their_discriminants() {
        for (index, source) in FrameSource::ALL.into_iter().enumerate() {
            assert_eq!(source as usize, index);
        }
    }

    #[test]
    #[cfg(unwind_step_trace)]
    fn the_last_note_wins_once() {
        FrameSource::EhFrame.note();
        FrameSource::StackTop.note();
        assert_eq!(FrameSource::take(), FrameSource::StackTop);
        assert_eq!(FrameSource::take(), FrameSource::None);
    }
}
