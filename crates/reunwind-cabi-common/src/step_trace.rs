// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Report how each frame was recovered, for comparisons with another unwinder.
//!
//! Builds with `RUSTFLAGS="--cfg unwind_step_trace"` write one line for each step to standard
//! error. `scripts/annotate-unwind-steps.sh` reads them. Other builds call the step directly.

use reunwind_core::UnwindError;

/// Run `step` on `cursor`, and report the method behind its result. `pc` reads the cursor's
/// program counter.
#[inline(always)]
pub fn traced<C>(
    arch: &str,
    cursor: &mut C,
    pc: impl Fn(&C) -> u64,
    step: impl FnOnce(&mut C) -> Result<bool, UnwindError>,
) -> Result<bool, UnwindError> {
    // A sampled stack is often shorter than the whole stack. perf drops every frame of a walk
    // that ends with an error, so end it at the last frame that the sample describes.
    let step = |cursor: &mut C| match step(cursor) {
        Err(
            UnwindError::OutsideSample
            | UnwindError::NoFpRegisters
            | UnwindError::RegisterNotSampled,
        ) => Ok(false),
        result => result,
    };
    #[cfg(unwind_step_trace)]
    {
        let from = pc(cursor);
        reunwind_core::FrameSource::take();
        let result = step(cursor);
        report(arch, from, pc(cursor), result);
        result
    }
    #[cfg(not(unwind_step_trace))]
    {
        let _ = (arch, pc);
        step(cursor)
    }
}

/// Write `unwind-step: <arch> <pc> <caller pc> <result> <source>`.
#[cfg(unwind_step_trace)]
#[inline(never)]
fn report(arch: &str, from: u64, to: u64, result: Result<bool, UnwindError>) {
    use core::fmt::Write;

    struct Line {
        bytes: [u8; 128],
        len: usize,
    }
    impl Write for Line {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let end = self.len + text.len();
            let slot = self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?;
            slot.copy_from_slice(text.as_bytes());
            self.len = end;
            Ok(())
        }
    }

    let source = reunwind_core::FrameSource::take().name();
    let rc = result.map_or_else(UnwindError::to_c_return, i32::from);
    let mut line = Line {
        bytes: [0; 128],
        len: 0,
    };
    if writeln!(line, "unwind-step: {arch} {from:#x} {to:#x} {rc} {source}").is_ok() {
        // SAFETY: The buffer holds `len` initialized bytes. One write keeps the line whole.
        unsafe { libc::write(libc::STDERR_FILENO, line.bytes.as_ptr().cast(), line.len) };
    }
}
