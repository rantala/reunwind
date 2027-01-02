// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{read_sleb128, read_uleb128};

const BASE: u64 = 0x1000;
const MAX_INPUT: usize = 4096;

/// The unsigned and signed readings of the input.
fn exercise(data: &[u8]) -> (Result<u64, UnwindError>, Result<i64, UnwindError>) {
    if data.len() > MAX_INPUT {
        return (Err(UnwindError::Invalid), Err(UnwindError::Invalid));
    }
    let mem = SliceMemory::new(BASE, data);
    let end = BASE + data.len() as u64;
    // Bounded: each decoder reads at most 10 bytes (DWARF 5 section 7.6).
    let mut addr = BASE;
    let unsigned = read_uleb128(&mem, &mut addr, Some(end));
    assert!(addr >= BASE && addr <= end);
    // The last byte of a number is its first without the continuation bit.
    let length = data.iter().position(|byte| byte & 0x80 == 0);
    if unsigned.is_ok() {
        assert_eq!(length.map(|at| BASE + at as u64 + 1), Some(addr));
    }
    let mut addr = BASE;
    let _ = read_uleb128(&mem, &mut addr, None);
    let mut addr = BASE;
    let signed = read_sleb128(&mem, &mut addr, Some(end));
    assert!(addr >= BASE && addr <= end);
    if let (Ok(unsigned), Ok(signed), Some(at)) = (unsigned, signed, length) {
        // DWARF 5 section 7.6: only the sign extension tells the two apart.
        let bits = 7 * (at as u32 + 1);
        let mask = if bits < 64 { (1 << bits) - 1 } else { u64::MAX };
        assert_eq!(unsigned & mask, signed as u64 & mask);
    }
    let mut addr = BASE;
    let _ = read_sleb128(&mem, &mut addr, None);
    // Also start at every offset in a short prefix to hit truncated forms.
    for off in 0..data.len().min(16) {
        let mut a = BASE + off as u64;
        let _ = read_uleb128(&mem, &mut a, Some(end));
        let mut a = BASE + off as u64;
        let _ = read_sleb128(&mem, &mut a, Some(end));
    }
    (unsigned, signed)
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::BadFrame;

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("eleven-bytes", (Err(BadFrame), Err(BadFrame))),
            ("empty", (Err(BadFrame), Err(BadFrame))),
            ("negative-one", (Ok(0x7f), Ok(-1))),
            ("overflow-10th", (Err(BadFrame), Err(BadFrame))),
            ("positive-with-bit-6", (Ok(0x7f), Ok(0x7f))),
            ("redundant-negative-one", (Err(BadFrame), Ok(-1))),
            ("redundant-zero", (Ok(0), Ok(0))),
            ("sleb-min", (Err(BadFrame), Ok(-0x8000000000000000))),
            (
                "sleb-sign-mismatch",
                (Ok(0x8000000000000000), Err(BadFrame)),
            ),
            ("table-example", (Ok(0x98765), Ok(0x98765))),
            ("truncated", (Err(BadFrame), Err(BadFrame))),
            ("uleb-max", (Ok(0xffffffffffffffff), Err(BadFrame))),
            ("zero", (Ok(0), Ok(0))),
        ];
        reunwind_fuzz::check_seeds("leb128", &expected, exercise);
    }
}
