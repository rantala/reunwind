// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::{ByteOrder, SliceMemory, UnwindError};
use reunwind_dwarf::{read_encoded_pointer, read_encoded_scalar, PointerBases};

const BASE: u64 = 0x4000;
const MAX_INPUT: usize = 4096;

fn exercise(data: &[u8]) -> Result<Option<u64>, UnwindError> {
    if data.len() < 2 || data.len() > MAX_INPUT {
        return Err(UnwindError::Invalid);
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
    let pointer = read_encoded_pointer(&mem, &mut addr, Some(end), encoding, &bases);
    // Bounded: a single pointer reads at most 10 bytes plus one indirect word.
    assert!(payload.is_empty() || (addr >= BASE && addr <= end));
    if let Ok(Some(value)) = pointer {
        assert!(addr_size == 8 || value <= u64::from(u32::MAX));
        // The bound only rejects pointers that extend past it.
        let mut unbounded = BASE;
        assert_eq!(
            read_encoded_pointer(&mem, &mut unbounded, None, encoding, &bases),
            pointer
        );
        assert_eq!(unbounded, addr);
    }
    let mut addr = BASE;
    let _ = read_encoded_pointer(&mem, &mut addr, None, encoding, &bases);
    let mut addr = BASE;
    let _ = read_encoded_scalar(&mem, &mut addr, Some(end), encoding, addr_size);
    pointer
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("absptr-4", Ok(Some(0x89abcdef))),
            ("absptr-8-be", Ok(Some(0x123456789abcdef))),
            ("aligned-truncated", Err(BadFrame)),
            ("aligned-udata8", Ok(Some(0x12340000))),
            ("bad-encoding", Err(BadVersion)),
            ("datarel-indirect", Ok(Some(0xdeadbeef))),
            ("funcrel", Ok(Some(0x4020))),
            ("indirect-4", Ok(Some(0xcafef00d))),
            ("indirect-slot-past-end", Err(Invalid)),
            ("indirect-unmapped", Err(Invalid)),
            ("omit", Ok(None)),
            ("pcrel-null-is-zero", Ok(Some(0))),
            ("pcrel-sdata4", Ok(Some(0x4120))),
            ("pcrel-wraps-32-bits", Ok(Some(0xffffffff))),
            ("reserved-application", Err(BadVersion)),
            ("reserved-format", Err(BadVersion)),
            ("sdata2-wraps-32-bits", Ok(Some(0xfffffffe))),
            ("sdata8", Ok(Some(0xfffffffffffffff0))),
            ("sleb128-negative", Ok(Some(0xfffffffffffffffe))),
            ("textrel", Ok(Some(0x3ff0))),
            ("textrel-without-base", Err(Invalid)),
            ("udata2", Ok(Some(0xfffe))),
            ("uleb128", Ok(Some(0x12345))),
        ];
        reunwind_fuzz::check_seeds("eh_pe", &expected, exercise);
    }
}
