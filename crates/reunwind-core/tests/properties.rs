// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};

proptest! {
    #![proptest_config(ProptestConfig::with_failure_persistence(
        FileFailurePersistence::WithSource("proptest-regressions")
    ))]

    #[test]
    fn reads_match_the_addressable_prefix(
        data in prop::collection::vec(any::<u8>(), 0..=32),
        base in prop_oneof![any::<u64>(), (0..32u64).prop_map(|n| u64::MAX - n)],
        offset in 0..=32usize,
        len in 0..=32usize,
    ) {
        let addr = base.saturating_add(offset as u64);
        // Model the exclusive end in a wider type so the last byte can be at u64::MAX.
        let capacity = (1u128 << 64) - u128::from(base);
        let mapped = &data[..capacity.min(data.len() as u128) as usize];
        let expected = mapped.get((addr - base) as usize..).unwrap_or_default();

        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mem = SliceMemory::with_byte_order(base, &data, order);
            let mut buf = [0; 32];
            let result = mem.read_bytes(addr, &mut buf[..len]);
            if len <= expected.len() {
                prop_assert_eq!(result, Ok(()));
                prop_assert_eq!(&buf[..len], &expected[..len]);
            } else {
                prop_assert_eq!(result, Err(UnwindError::Invalid));
            }

            for (width, result) in [
                (1, mem.read_u8(addr).map(u64::from)),
                (2, mem.read_u16(addr).map(u64::from)),
                (4, mem.read_u32(addr).map(u64::from)),
                (8, mem.read_u64(addr)),
            ] {
                let value = expected.get(..width).and_then(|bytes| order.unsigned(bytes));
                prop_assert_eq!(result, value.ok_or(UnwindError::Invalid));
            }
        }
    }

    #[test]
    fn empty_reads_ignore_the_address(base in any::<u64>(), addr in any::<u64>()) {
        prop_assert_eq!(SliceMemory::new(base, &[]).read_bytes(addr, &mut []), Ok(()));
    }
}
