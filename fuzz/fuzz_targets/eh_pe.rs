// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_core::{ByteOrder, SliceMemory};
use reunwind_dwarf::{read_encoded_pointer, read_encoded_scalar, PointerBases};

const BASE: u64 = 0x4000;
const MAX_INPUT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > MAX_INPUT {
        return;
    }
    // Byte 0 selects the encoding, byte 1 the address size and base presence.
    let encoding = data[0];
    let selector = data[1];
    let payload = &data[2..];
    let addr_size = if selector & 1 == 0 { 4 } else { 8 };
    let order = if selector & 16 != 0 {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let mem = SliceMemory::with_byte_order(BASE, payload, order);
    let end = BASE + payload.len() as u64;
    let bases = PointerBases {
        addr_size,
        text_base: (selector & 2 != 0).then_some(BASE),
        data_base: (selector & 4 != 0).then_some(BASE),
        func_base: (selector & 8 != 0).then_some(BASE),
    };
    let mut addr = BASE;
    let _ = read_encoded_pointer(&mem, &mut addr, Some(end), encoding, &bases);
    // Bounded: a single pointer reads at most 10 bytes plus one indirect word.
    assert!(payload.is_empty() || (addr >= BASE && addr <= end));
    // Exercise every encoding byte against a fixed well-formed payload too.
    let mut addr = BASE;
    let _ = read_encoded_pointer(&mem, &mut addr, None, encoding, &bases);
    let mut addr = BASE;
    let _ = read_encoded_scalar(&mem, &mut addr, Some(end), encoding, addr_size);
});
