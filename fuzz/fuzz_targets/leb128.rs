// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::SliceMemory;
use reunwind_dwarf::{read_sleb128, read_uleb128};

const BASE: u64 = 0x1000;
const MAX_INPUT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let mem = SliceMemory::new(BASE, data);
    let end = BASE + data.len() as u64;
    // Bounded: each decoder reads at most 10 bytes (DWARF 5 section 7.6).
    let mut addr = BASE;
    let _ = read_uleb128(&mem, &mut addr, Some(end));
    assert!(addr >= BASE && addr <= end);
    let mut addr = BASE;
    let _ = read_uleb128(&mem, &mut addr, None);
    let mut addr = BASE;
    let _ = read_sleb128(&mem, &mut addr, Some(end));
    assert!(addr >= BASE && addr <= end);
    let mut addr = BASE;
    let _ = read_sleb128(&mem, &mut addr, None);
    // Also start at every offset in a short prefix to hit truncated forms.
    for off in 0..data.len().min(16) {
        let mut a = BASE + off as u64;
        let _ = read_uleb128(&mem, &mut a, Some(end));
        let mut a = BASE + off as u64;
        let _ = read_sleb128(&mem, &mut a, Some(end));
    }
});
