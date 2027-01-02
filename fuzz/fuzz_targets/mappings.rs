// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The records that describe the mappings of another process: lines of
//! `/proc/<pid>/maps` (proc(5)) and FreeBSD `kinfo_vmentry` records.

#![cfg_attr(not(test), no_main)]

use reunwind_core::{ByteOrder, UnwindError};
use reunwind_os::maps::parse_maps_line;
use reunwind_os::vmmap::VmEntries;

const MAX_INPUT: usize = 16384;

/// The ranges that one input describes, as maps lines and as records of a
/// core note in either byte order.
#[derive(Debug, Default, PartialEq)]
struct Found {
    lines: Vec<(u64, u64)>,
    records: [Vec<(u64, u64)>; 2],
    errors: [Option<UnwindError>; 2],
}

fn exercise(data: &[u8]) -> Found {
    let mut found = Found::default();
    if data.len() > MAX_INPUT {
        return found;
    }
    for line in data.split(|&byte| byte == b'\n') {
        if let Some(entry) = parse_maps_line(line) {
            assert!(entry.path.len() < line.len());
            found.lines.push((entry.start, entry.end));
        }
    }
    for (i, order) in [ByteOrder::Little, ByteOrder::Big].into_iter().enumerate() {
        let entries = || VmEntries::from_core_note(data, order);
        let records = match entries() {
            Ok(records) => records,
            Err(error) => {
                found.errors[i] = Some(error);
                continue;
            }
        };
        for record in records {
            match record {
                Ok(entry) => {
                    assert!(entry.start <= entry.end && !entry.path.contains(&0));
                    found.records[i].push((entry.start, entry.end));
                }
                // A corrupt record ends the list.
                Err(error) => assert_eq!(found.errors[i].replace(error), None),
            }
        }
        for &(start, end) in found.records[i].iter().take(64) {
            if start < end {
                let hit = entries().unwrap().find(start).unwrap().unwrap();
                assert!((hit.start..hit.end).contains(&start));
            }
        }
    }
    found
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;

    fn records(
        little: &[(u64, u64)],
        big: &[(u64, u64)],
        errors: [Option<UnwindError>; 2],
    ) -> Found {
        Found {
            lines: Vec::new(),
            records: [little.to_vec(), big.to_vec()],
            errors,
        }
    }

    fn lines(lines: &[(u64, u64)]) -> Found {
        Found {
            lines: lines.to_vec(),
            ..records(&[], &[], [Some(Invalid); 2])
        }
    }

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("maps-damaged", lines(&[(0x3000, 0x4000)])),
            (
                "maps-lines",
                lines(&[
                    (0x55d0c0000000, 0x55d0c0001000),
                    (0x7ffd10000000, 0x7ffd10021000),
                    (0xffffffffff600000, 0xffffffffff601000),
                ]),
            ),
            (
                "vmmap-records",
                records(
                    &[(0x1000, 0x2000), (0x3000, 0x3000)],
                    &[],
                    [None, Some(Invalid)],
                ),
            ),
            (
                "vmmap-records-be",
                records(
                    &[],
                    &[(0x1000, 0x2000), (0x3000, 0x3000)],
                    [Some(Invalid), None],
                ),
            ),
            (
                "vmmap-reversed-range",
                records(&[(0x1000, 0x2000)], &[], [Some(Invalid), Some(Invalid)]),
            ),
            (
                "vmmap-size-below-header",
                records(&[(0x1000, 0x2000)], &[], [Some(Invalid), Some(Invalid)]),
            ),
            (
                "vmmap-size-past-end",
                records(&[(0x1000, 0x2000)], &[], [Some(Invalid), Some(Invalid)]),
            ),
            (
                "vmmap-struct-too-small",
                records(&[], &[], [Some(BadVersion), Some(Invalid)]),
            ),
        ];
        reunwind_fuzz::check_seeds("mappings", &expected, exercise);
    }
}
