// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::eh_frame::visit_section_fdes;
use reunwind_dwarf::{
    parse_cie, parse_fde, scan_section_for_fde, DebugFrameSection, FdeInfo, PointerBases,
};

const BASE: u64 = 0x3_0000;
const MAX_INPUT: usize = 16384;
/// FDEs to parse again on their own.
const MAX_CHECKED: usize = 16;

/// The FDE ranges in a section, and the error that ended the walk if one did.
#[derive(Debug, Default, PartialEq)]
struct Walk {
    fdes: Vec<(u64, u64)>,
    error: Option<UnwindError>,
}

fn walk(mem: &SliceMemory<'_>, len: u64, is_debug: bool, bases: &PointerBases) -> Walk {
    // Each record consumes at least 4 bytes, so the input length bounds the work.
    let mut fdes: Vec<FdeInfo> = Vec::new();
    let result = visit_section_fdes(mem, BASE, len, is_debug, 0, bases, |fde| {
        assert!(fde.start_ip <= fde.end_ip);
        assert!(fde.insns_start <= fde.insns_end && fde.insns_end <= BASE + len);
        assert!(fde.cie.initial_insns_start <= fde.cie.initial_insns_end);
        fdes.push(fde);
        true
    });
    let section = is_debug.then_some(DebugFrameSection { start: BASE, len });
    for fde in fdes.iter().take(MAX_CHECKED) {
        assert_eq!(
            parse_fde(mem, fde.fde_addr, section, bases).as_ref(),
            Ok(fde)
        );
    }
    // A lookup finds the nearest covering start, then the first record. An
    // exact start ends it (overlapping-fdes).
    let starts = fdes.iter().take(MAX_CHECKED).map(|fde| fde.start_ip);
    for ip in starts.chain([0x1050, BASE + 0x100]) {
        let mut nearest: Option<&FdeInfo> = None;
        for fde in &fdes {
            if (fde.start_ip..fde.end_ip).contains(&ip)
                && nearest.is_none_or(|best| fde.start_ip > best.start_ip)
            {
                nearest = Some(fde);
            }
        }
        let found = scan_section_for_fde(mem, BASE, len, is_debug, 0, bases, ip);
        assert_eq!(found.as_ref().ok(), nearest, "{ip:#x}");
    }
    if is_debug {
        // A load offset can wrap the addresses of a shared object.
        for bias in [0x1000, u64::MAX - 0x1000] {
            let _ = scan_section_for_fde(mem, BASE, len, true, bias, bases, 0x2040);
        }
    }
    Walk {
        fdes: fdes.iter().map(|fde| (fde.start_ip, fde.end_ip)).collect(),
        error: result.err(),
    }
}

/// The walks over the input as `.eh_frame` and as `.debug_frame` of a 64-bit
/// object, in the byte order that gives the first record a length below 2^24.
fn exercise(data: &[u8]) -> [Walk; 2] {
    let mut outcome = <[Walk; 2]>::default();
    if data.len() > MAX_INPUT {
        return outcome;
    }
    let len = data.len() as u64;
    let big = data.len() > 4 && data[0] == 0;
    for order in [ByteOrder::Little, ByteOrder::Big] {
        let mem = SliceMemory::with_byte_order(BASE, data, order);
        for addr_size in [4, 8] {
            let bases = PointerBases {
                addr_size,
                ..PointerBases::new_64(Some(BASE))
            };
            // CIE parsing at the section start, as .eh_frame and as .debug_frame.
            let _ = parse_cie(&mem, BASE, false, &bases);
            let _ = parse_cie(&mem, BASE, true, &bases);
            // FDE parsing at the start and at a fuzzer-chosen record offset.
            let section = DebugFrameSection { start: BASE, len };
            let offset = data.first().map_or(0, |&byte| u64::from(byte) % len);
            for at in [BASE, BASE + offset] {
                let _ = parse_fde(&mem, at, None, &bases);
                let _ = parse_fde(&mem, at, Some(section), &bases);
            }
            let walks = [false, true].map(|is_debug| walk(&mem, len, is_debug, &bases));
            if addr_size == 8 && big == (order == ByteOrder::Big) {
                outcome = walks;
            }
        }
    }
    outcome
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;

    fn fdes(fdes: &[(u64, u64)]) -> Walk {
        Walk {
            fdes: fdes.to_vec(),
            error: None,
        }
    }

    fn fails(error: UnwindError, fdes: &[(u64, u64)]) -> Walk {
        Walk {
            fdes: fdes.to_vec(),
            error: Some(error),
        }
    }

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            (
                "augmentation-length-wraps",
                [fails(BadFrame, &[]), fdes(&[])],
            ),
            ("augmentation-past-end", [fails(BadFrame, &[]), fdes(&[])]),
            (
                "augmentation-unterminated",
                [fails(BadFrame, &[]), fdes(&[])],
            ),
            ("big-endian", [fdes(&[(0x1000, 0x1040)]), fdes(&[])]),
            (
                "cie-pointer-before-section",
                [fails(BadFrame, &[]), fdes(&[])],
            ),
            (
                "cie-pointer-to-fde",
                [fails(BadFrame, &[(0x1000, 0x1040)]), fdes(&[])],
            ),
            ("cie-pointer-to-itself", [fails(BadFrame, &[]), fdes(&[])]),
            (
                "debug-frame-dwarf64",
                [
                    fails(BadFrame, &[]),
                    fdes(&[(0x1000, 0x1040), (0x3000, 0x3040)]),
                ],
            ),
            (
                "debug-frame-v3",
                [
                    fails(BadFrame, &[]),
                    fdes(&[(0x1000, 0x1040), (0x3000, 0x3040)]),
                ],
            ),
            ("debug-frame-v4-addr2", [fails(BadFrame, &[]), fdes(&[])]),
            (
                "debug-frame-v4-addr4",
                [
                    fails(BadFrame, &[]),
                    fdes(&[(0x1000, 0x1040), (0x3000, 0x3040)]),
                ],
            ),
            (
                "debug-frame-v4-segment",
                [
                    fails(BadFrame, &[]),
                    fdes(&[(0x1000, 0x1040), (0x3000, 0x3040)]),
                ],
            ),
            (
                "debug-frame-zero-padding",
                [fails(BadFrame, &[]), fdes(&[(0x1000, 0x1040)])],
            ),
            ("dwarf64-length-wraps", [fails(BadFrame, &[]), fdes(&[])]),
            ("dwarf64-sentinel", [fails(BadFrame, &[]), fdes(&[])]),
            (
                "fde-augmentation-past-end",
                [fails(BadFrame, &[]), fdes(&[])],
            ),
            ("gcc2-eh-data", [fdes(&[(0x1000, 0x1040)]), fdes(&[])]),
            ("length-past-end", [fails(BadFrame, &[]), fdes(&[])]),
            ("length-reserved", [fails(BadFrame, &[]), fdes(&[])]),
            ("length-shorter-than-id", [fails(BadFrame, &[]), fdes(&[])]),
            (
                "lld-nested-and-duplicate-start",
                [
                    fdes(&[(0x1000, 0x1100), (0x1040, 0x1080), (0x1000, 0x1080)]),
                    fdes(&[]),
                ],
            ),
            (
                "lsda-and-personality",
                [fdes(&[(0x1000, 0x1040)]), fdes(&[])],
            ),
            (
                "personality-indirect-unmapped",
                [fails(Invalid, &[]), fdes(&[])],
            ),
            ("range-empty", [fdes(&[(0x1000, 0x1000)]), fdes(&[])]),
            (
                "range-ends-at-top",
                [fdes(&[(0xffffffffffffffc0, 0xffffffffffffffff)]), fdes(&[])],
            ),
            ("range-negative-sdata4", [fails(BadFrame, &[]), fdes(&[])]),
            ("range-wraps", [fails(BadFrame, &[]), fdes(&[])]),
            ("records-after-terminator", [fdes(&[]), fdes(&[])]),
            ("reserved-version", [fails(BadVersion, &[]), fdes(&[])]),
            ("return-column-uleb", [fdes(&[(0x1000, 0x1040)]), fdes(&[])]),
            ("signal-and-b-key", [fdes(&[(0x1000, 0x1040)]), fdes(&[])]),
            ("single-fde", [fdes(&[(0x1000, 0x1040)]), fdes(&[])]),
            ("truncated-cie", [fails(BadFrame, &[]), fdes(&[])]),
            ("unknown-augmentation", [fails(Invalid, &[]), fdes(&[])]),
            (
                "unknown-flag-after-z",
                [fdes(&[(0x1000, 0x1040)]), fdes(&[])],
            ),
            ("zero-terminator", [fdes(&[]), fdes(&[])]),
            ("zrs-pcrel", [fdes(&[(0x2f01c, 0x2f05c)]), fdes(&[])]),
        ];
        reunwind_fuzz::check_seeds("cie_fde", &expected, exercise);
    }
}
