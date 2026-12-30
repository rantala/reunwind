// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Pure frame-walk decision logic for [`crate::jump`], factored out so unit tests
//! and Miri can exercise it on every host target without linking `_UL*` symbols.

/// Result of advancing a cursor from the current frame to its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Caller(usize),
    End,
    Err,
}

/// Whether the NUL-terminated symbol name in `buf` names a whole function rather than a
/// compiler-split cold or basic-block-section part (`.cold` or `.__part.`).
pub(crate) fn is_whole_function_name(buf: &[u8]) -> bool {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = &buf[..end];
    ![&b".cold"[..], b".__part."]
        .iter()
        .any(|marker| name.windows(marker.len()).any(|part| part == *marker))
}

/// Decide whether `target` belongs to an active frame at or above `jumper`.
///
/// Mirrors `frame_is_active` in `crate::jump`, preserving callback order:
/// `is_signal`, optional `ip_is_trampoline` (only on consecutive signal frames when
/// `signal_marks_interrupted_frame` is set), `current_proc_bounds` (before stepping),
/// `step_caller`, and `is_other_function` (only when `sp == jumper` and bounds exceed
/// 4 bytes).
#[expect(
    clippy::too_many_arguments,
    reason = "explicit closures keep the pure decision loop no_std and allocation-free"
)]
pub(crate) fn walk_frames(
    initial_sp: usize,
    target: usize,
    return_ip: Option<usize>,
    jumper: usize,
    signal_marks_interrupted_frame: bool,
    mut is_signal: impl FnMut() -> bool,
    mut ip_is_trampoline: impl FnMut() -> bool,
    mut current_proc_bounds: impl FnMut() -> Option<(usize, usize)>,
    mut step_caller: impl FnMut() -> Step,
    mut is_other_function: impl FnMut(usize, (usize, usize)) -> bool,
) -> bool {
    let mut sp = initial_sp;
    let mut found_jumper = false;
    let mut prev_was_trampoline = false;
    loop {
        found_jumper |= sp == jumper;
        let signal = is_signal();
        let is_trampoline = if signal_marks_interrupted_frame {
            // On x86-64 `is_signal_frame` returns 1 on both the signal trampoline and the
            // immediately following interrupted frame. When the previous frame was already a
            // trampoline, probe `ip` on a fresh cursor so a nested signal interrupting a
            // trampoline is still recognized as a trampoline rather than toggling to false.
            let is_tramp = signal && (!prev_was_trampoline || ip_is_trampoline());
            prev_was_trampoline = is_tramp;
            is_tramp
        } else {
            // On AArch64, Arm and RV64 `is_signal_frame` returns 1 only on the trampoline itself.
            signal
        };
        let bounds = if !is_trampoline && sp == jumper && sp <= target && return_ip.is_some() {
            current_proc_bounds()
        } else {
            None
        };
        let caller = match step_caller() {
            Step::Caller(caller) => caller,
            Step::End => break,
            Step::Err => return false,
        };
        // DEVIATION(setjmp-extended-frame, libunwind-setjmp man page): libunwind accepts only a
        // frame whose stack pointer still equals the saved one, and aborts otherwise. Accept a
        // frame that has grown since setjmp, so a jump past alloca works as with the C library's longjmp.
        // Why: the C standard allows the jump while the function is active (commit 95ce9146).
        if found_jumper && (sp == target || (!is_trampoline && (sp..caller).contains(&target))) {
            let accept = if sp == jumper {
                match (return_ip, bounds) {
                    (Some(pc), Some((start, end))) if end.saturating_sub(start) > 4 => {
                        !is_other_function(pc, (start, end))
                    }
                    _ => true,
                }
            } else {
                true
            };
            if accept {
                return true;
            }
        }
        sp = caller;
    }
    // The size of the last frame is unknown.
    (found_jumper || sp == jumper) && sp == target
}

#[cfg(test)]
mod tests {
    use super::{Step, is_whole_function_name, walk_frames};

    struct Frame {
        sp: usize,
        signal: bool,
        trampoline_ip: bool,
        bounds: Option<(usize, usize)>,
        step_err: bool,
    }

    impl Frame {
        const fn plain(sp: usize) -> Self {
            Self {
                sp,
                signal: false,
                trampoline_ip: false,
                bounds: None,
                step_err: false,
            }
        }

        const fn tramp(sp: usize) -> Self {
            Self {
                sp,
                signal: true,
                trampoline_ip: true,
                bounds: None,
                step_err: false,
            }
        }

        const fn interrupted(sp: usize) -> Self {
            Self {
                sp,
                signal: true,
                trampoline_ip: false,
                bounds: None,
                step_err: false,
            }
        }
    }

    fn run_walk(
        frames: &[Frame],
        target: usize,
        return_ip: Option<usize>,
        jumper: usize,
        signal_marks_interrupted_frame: bool,
        is_other: bool,
    ) -> (bool, usize, usize) {
        let idx = core::cell::Cell::new(0usize);
        let ip_probes = core::cell::Cell::new(0usize);
        let other_calls = core::cell::Cell::new(0usize);
        let ok = walk_frames(
            frames[0].sp,
            target,
            return_ip,
            jumper,
            signal_marks_interrupted_frame,
            || frames[idx.get()].signal,
            || {
                ip_probes.set(ip_probes.get() + 1);
                frames[idx.get()].trampoline_ip
            },
            || frames[idx.get()].bounds,
            || {
                let i = idx.get();
                if frames[i].step_err {
                    return Step::Err;
                }
                if i + 1 < frames.len() {
                    idx.set(i + 1);
                    Step::Caller(frames[i + 1].sp)
                } else {
                    Step::End
                }
            },
            |_pc, _bounds| {
                other_calls.set(other_calls.get() + 1);
                is_other
            },
        );
        (ok, ip_probes.get(), other_calls.get())
    }

    #[test]
    fn exact_sp_at_jumper_middle_and_terminal_frames() {
        let frames = [
            Frame::plain(0x100),
            Frame::plain(0x200),
            Frame::plain(0x300),
        ];
        assert!(run_walk(&frames, 0x100, None, 0x100, true, false).0);
        assert!(run_walk(&frames, 0x200, None, 0x100, true, false).0);
        assert!(run_walk(&frames, 0x300, None, 0x100, true, false).0);
        // Terminal frame size is unknown, so addresses above its SP are rejected.
        assert!(!run_walk(&frames, 0x310, None, 0x100, true, false).0);

        // `target == caller` belongs to caller, not callee (so callee's `is_other` is skipped).
        let sibling = [
            Frame {
                bounds: Some((0x1000, 0x1020)),
                ..Frame::plain(0x100)
            },
            Frame::plain(0x200),
        ];
        assert_eq!(
            run_walk(&sibling, 0x200, Some(0x2000), 0x100, true, true),
            (true, 0, 0)
        );
    }

    #[test]
    fn grown_frame_and_interrupted_grown_frame_are_accepted() {
        // Plain alloca growth (setjmp-extended-frame).
        let frames = [Frame::plain(0x100), Frame::plain(0x200)];
        assert!(run_walk(&frames, 0x180, None, 0x100, true, false).0);

        // x86-64: frame interrupted by a signal also has `signal = true` with `trampoline_ip = false`.
        let interrupted_grown = [
            Frame::plain(0x100),
            Frame::tramp(0x40),
            Frame::interrupted(0x180),
            Frame::plain(0x240),
        ];
        let (ok, probes, _) = run_walk(&interrupted_grown, 0x1e0, None, 0x100, true, false);
        assert!(ok);
        assert_eq!(probes, 1);
    }

    #[test]
    fn internal_frames_below_jumper_never_match_stale_target() {
        let frames = [
            Frame::plain(0x100),
            Frame::plain(0x180),
            Frame::plain(0x200),
            Frame::plain(0x300),
        ];
        assert!(!run_walk(&frames, 0x100, None, 0x200, true, false).0);
        assert!(!run_walk(&frames, 0x140, None, 0x200, true, false).0);
        assert!(!run_walk(&frames, 0x180, None, 0x200, true, false).0);
        assert!(run_walk(&frames, 0x200, None, 0x200, true, false).0);
    }

    #[test]
    fn stale_returned_sibling_split_and_tiny_bounds() {
        let returned = [Frame::plain(0x200), Frame::plain(0x300)];
        assert!(!run_walk(&returned, 0x180, None, 0x200, true, false).0);

        // Equal or larger sibling frame at `sp == jumper` with `return_ip` in another function.
        let sibling = [
            Frame {
                bounds: Some((0x1000, 0x1040)),
                ..Frame::plain(0x100)
            },
            Frame::plain(0x200),
        ];
        assert_eq!(
            run_walk(&sibling, 0x140, Some(0x2000), 0x100, true, true),
            (false, 0, 1)
        );
        // Split `.cold`/`.__part.` functions report `is_other_function == false`.
        assert_eq!(
            run_walk(&sibling, 0x140, Some(0x2000), 0x100, true, false),
            (true, 0, 1)
        );
        // Bounds <= 4 bytes skip `is_other_function`.
        let tiny = [
            Frame {
                bounds: Some((0x1000, 0x1004)),
                ..Frame::plain(0x100)
            },
            Frame::plain(0x200),
        ];
        assert_eq!(
            run_walk(&tiny, 0x140, Some(0x2000), 0x100, true, true),
            (true, 0, 0)
        );
    }

    #[test]
    fn whole_function_name_checks_cold_and_part_before_nul() {
        assert!(is_whole_function_name(b"ordinary\0"));
        assert!(is_whole_function_name(b"ordinary"));
        assert!(!is_whole_function_name(b"split_frame.cold\0"));
        assert!(!is_whole_function_name(b"split_frame.cold.0\0"));
        assert!(!is_whole_function_name(b"split_frame.__part.2\0"));
        // Ignore stale `.cold` bytes after the first NUL terminator.
        assert!(is_whole_function_name(b"ordinary\0split_frame.cold\0"));
    }

    #[test]
    fn single_signal_trampoline_on_lower_and_upper_altstack() {
        // Altstack [0x1000, 0x2000) below main stack [0x2000, 0x3000): stale target at 0x1800
        // lies inside (0x1200..0x2400) and must be rejected.
        let lower = [
            Frame::plain(0x1100),
            Frame::tramp(0x1200),
            Frame::interrupted(0x2400),
            Frame::plain(0x2600),
        ];
        assert!(!run_walk(&lower, 0x1800, None, 0x1100, true, false).0);
        assert!(run_walk(&lower, 0x2400, None, 0x1100, true, false).0);
        assert!(run_walk(&lower, 0x2500, None, 0x1100, true, false).0);

        // Altstack above main stack: active target on main stack is accepted.
        let upper = [
            Frame::plain(0x5100),
            Frame::tramp(0x5200),
            Frame::plain(0x2400),
            Frame::plain(0x2600),
        ];
        assert!(run_walk(&upper, 0x2400, None, 0x5100, false, false).0);
        assert!(run_walk(&upper, 0x2500, None, 0x5100, false, false).0);
    }

    #[test]
    fn nested_signal_trampolines_never_toggle_is_trampoline() {
        // 2 consecutive trampolines on lower altstack before interrupted main-stack frame.
        let two = [
            Frame::plain(0x1100),
            Frame::tramp(0x1200),
            Frame::tramp(0x1300),
            Frame::interrupted(0x2400),
            Frame::plain(0x2600),
        ];
        // x86-64: stale target in (0x1300..0x2400) must be rejected; probes run on frames 2 & 3.
        assert_eq!(
            run_walk(&two, 0x1800, None, 0x1100, true, false),
            (false, 2, 0)
        );
        // Active target in grown interrupted main-stack frame is accepted.
        assert_eq!(
            run_walk(&two, 0x2500, None, 0x1100, true, false),
            (true, 2, 0)
        );
        // Non-x86-64: `is_signal_frame` is true only on trampolines, not the interrupted frame.
        let two_plain = [
            Frame::plain(0x1100),
            Frame::tramp(0x1200),
            Frame::tramp(0x1300),
            Frame::plain(0x2400),
            Frame::plain(0x2600),
        ];
        assert_eq!(
            run_walk(&two_plain, 0x1800, None, 0x1100, false, false),
            (false, 0, 0)
        );
        assert_eq!(
            run_walk(&two_plain, 0x2400, None, 0x1100, false, false),
            (true, 0, 0)
        );
        assert_eq!(
            run_walk(&two_plain, 0x2500, None, 0x1100, false, false),
            (true, 0, 0)
        );

        // 3 consecutive trampolines before interrupted main-stack frame.
        let three = [
            Frame::plain(0x1100),
            Frame::tramp(0x1200),
            Frame::tramp(0x1300),
            Frame::tramp(0x1400),
            Frame::interrupted(0x2400),
            Frame::plain(0x2600),
        ];
        assert_eq!(
            run_walk(&three, 0x1900, None, 0x1100, true, false),
            (false, 3, 0)
        );
        assert_eq!(
            run_walk(&three, 0x2500, None, 0x1100, true, false),
            (true, 3, 0)
        );
        let three_plain = [
            Frame::plain(0x1100),
            Frame::tramp(0x1200),
            Frame::tramp(0x1300),
            Frame::tramp(0x1400),
            Frame::plain(0x2400),
            Frame::plain(0x2600),
        ];
        assert_eq!(
            run_walk(&three_plain, 0x1900, None, 0x1100, false, false),
            (false, 0, 0)
        );
        assert_eq!(
            run_walk(&three_plain, 0x2500, None, 0x1100, false, false),
            (true, 0, 0)
        );
    }

    #[test]
    fn broken_walk_or_step_error_fails_closed() {
        // Walk stops at an un-unwindable frame (e.g. CFI-less, FP-less raise()) below target.
        let truncated = [Frame::plain(0x100), Frame::plain(0x140)];
        assert!(!run_walk(&truncated, 0x200, None, 0x100, true, false).0);
        // Step error before reaching target fails closed.
        let errored = [
            Frame::plain(0x100),
            Frame {
                step_err: true,
                ..Frame::plain(0x140)
            },
            Frame::plain(0x200),
        ];
        assert!(!run_walk(&errored, 0x200, None, 0x100, true, false).0);
    }
}
