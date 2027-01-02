// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Unsigned and signed LEB128 decoders (DWARF 5 §7.6).

use reunwind_core::{MemoryAccess, UnwindError};

/// Continuation bit (bit 7) in a LEB128 byte (DWARF 5 §7.6).
const LEB128_CONT_MASK: u8 = 0x80;

/// Payload mask (bits 0..=6) in a LEB128 byte (DWARF 5 §7.6).
const LEB128_DATA_MASK: u8 = 0x7f;

/// Sign bit (bit 6) of the final payload byte in signed LEB128 (DWARF 5 §7.6).
const SLEB128_SIGN_BIT: u8 = 0x40;

/// Maximum encoded bytes for a 64-bit LEB128 integer (`ceil(64 / 7) = 10`, DWARF 5 §7.6).
const MAX_LEB128_BYTES: usize = 10;

/// Read an unsigned LEB128 integer from `mem` at `*addr`, advancing `*addr` past the encoding
/// (DWARF 5 §7.6, Figure 7.22).
///
/// Rejects encodings exceeding 64 bits (including non-zero upper bits in the 10th byte).
pub fn read_uleb128<M: MemoryAccess + ?Sized>(
    mem: &M,
    addr: &mut u64,
    end: Option<u64>,
) -> Result<u64, UnwindError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;

    for i in 0..MAX_LEB128_BYTES {
        if let Some(limit) = end
            && *addr >= limit
        {
            return Err(UnwindError::BadFrame);
        }
        let byte = mem.read_u8(*addr)?;
        *addr = addr.checked_add(1).ok_or(UnwindError::BadFrame)?;

        // On the 10th byte (shift == 63), only bit 0 fits into u64; bits 1..=6 would overflow,
        // and bit 7 set means the encoding exceeds 64 bits.
        if i == MAX_LEB128_BYTES - 1 && byte > 0x01 {
            return Err(UnwindError::BadFrame);
        }

        result |= u64::from(byte & LEB128_DATA_MASK) << shift;
        if (byte & LEB128_CONT_MASK) == 0 {
            return Ok(result);
        }
        shift += 7;
    }

    Err(UnwindError::BadFrame)
}

/// Read a signed LEB128 integer from `mem` at `*addr`, advancing `*addr` past the encoding
/// (DWARF 5 §7.6, Figure 7.23).
///
/// Rejects encodings exceeding 64 bits (including inconsistent sign bits in the 10th byte).
pub fn read_sleb128<M: MemoryAccess + ?Sized>(
    mem: &M,
    addr: &mut u64,
    end: Option<u64>,
) -> Result<i64, UnwindError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;

    for i in 0..MAX_LEB128_BYTES {
        if let Some(limit) = end
            && *addr >= limit
        {
            return Err(UnwindError::BadFrame);
        }
        let byte = mem.read_u8(*addr)?;
        *addr = addr.checked_add(1).ok_or(UnwindError::BadFrame)?;

        // On the 10th byte (shift == 63), bit 7 must be 0 and bits 0..=6 must be all 0 (non-negative)
        // or all 1 (0x7f, negative) to represent a valid 64-bit two's-complement value.
        if i == MAX_LEB128_BYTES - 1 {
            if (byte & LEB128_CONT_MASK) != 0 || (byte != 0x00 && byte != 0x7f) {
                return Err(UnwindError::BadFrame);
            }
            result |= u64::from(byte & 0x01) << 63;
            return Ok(result as i64);
        }

        result |= u64::from(byte & LEB128_DATA_MASK) << shift;
        shift += 7;

        if (byte & LEB128_CONT_MASK) == 0 {
            if (byte & SLEB128_SIGN_BIT) != 0 {
                result |= !0u64 << shift;
            }
            return Ok(result as i64);
        }
    }

    Err(UnwindError::BadFrame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    #[test]
    fn uleb128_vectors() {
        // DWARF 5 §7.6 Table 7.7 examples + boundary values
        let cases: &[(&[u8], u64)] = &[
            (&[0x00], 0),
            (&[0x80, 0x00], 0),
            (&[0x81, 0x00], 1),
            (&[0x02], 2),
            (&[0x7f], 127),
            (&[0x80, 0x01], 128),
            (&[0x81, 0x01], 129),
            (&[0x82, 0x01], 130),
            (&[0xb9, 0x64], 12857),
            (&[0xe5, 0x8e, 0x26], 624_485),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
                u64::MAX,
            ),
            // 1 << 58 (used in x64-test-dwarf-expressions.S)
            (
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x04],
                1u64 << 58,
            ),
        ];

        for &(bytes, expected) in cases {
            let mem = SliceMemory::new(0x1000, bytes);
            let mut addr = 0x1000;
            let got = read_uleb128(&mem, &mut addr, Some(0x1000 + bytes.len() as u64)).unwrap();
            assert_eq!(got, expected);
            assert_eq!(addr, 0x1000 + bytes.len() as u64);
        }
    }

    #[test]
    fn uleb128_errors() {
        // Overflow in 10th byte
        let overflow = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        let mem = SliceMemory::new(0, &overflow);
        let mut addr = 0;
        assert_eq!(
            read_uleb128(&mem, &mut addr, None),
            Err(UnwindError::BadFrame)
        );

        // Truncated
        let trunc = [0x80, 0x80];
        let mem = SliceMemory::new(0, &trunc);
        let mut addr = 0;
        assert_eq!(
            read_uleb128(&mem, &mut addr, Some(2)),
            Err(UnwindError::BadFrame)
        );

        // Unterminated (> 10 continuation bytes)
        let unterminated = [0x80; 12];
        let mem = SliceMemory::new(0, &unterminated);
        let mut addr = 0;
        assert_eq!(
            read_uleb128(&mem, &mut addr, Some(unterminated.len() as u64)),
            Err(UnwindError::BadFrame)
        );
    }

    #[test]
    fn sleb128_vectors() {
        // DWARF 5 §7.6 Table 7.8 examples + min/max boundaries
        let cases: &[(&[u8], i64)] = &[
            (&[0x00], 0),
            (&[0x80, 0x00], 0),
            (&[0x81, 0x00], 1),
            (&[0x02], 2),
            (&[0x7e], -2),
            (&[0xff, 0x00], 127),
            (&[0x81, 0x7f], -127),
            (&[0x80, 0x01], 128),
            (&[0x80, 0x7f], -128),
            (&[0x81, 0x01], 129),
            (&[0xff, 0x7e], -129),
            (&[0xc0, 0xbb, 0x78], -123_456),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00],
                i64::MAX,
            ),
            (
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f],
                i64::MIN,
            ),
            (&[0x7f], -1),
            (&[0xff, 0x7f], -1),
            (&[0xff, 0xff, 0x7f], -1),
        ];

        for &(bytes, expected) in cases {
            let mem = SliceMemory::new(0x2000, bytes);
            let mut addr = 0x2000;
            let got = read_sleb128(&mem, &mut addr, Some(0x2000 + bytes.len() as u64)).unwrap();
            assert_eq!(got, expected);
            assert_eq!(addr, 0x2000 + bytes.len() as u64);
        }
    }

    #[test]
    fn sleb128_errors() {
        // Invalid sign bits in 10th byte (positive/negative overflow and
        // continuation bit set), truncated sequence, and >10-byte run.
        let cases: &[&[u8]] = &[
            &[],
            &[0x80, 0x80],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7e],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x80; 12],
        ];
        for bytes in cases {
            let mem = SliceMemory::new(0, bytes);
            let mut addr = 0;
            assert_eq!(
                read_sleb128(&mem, &mut addr, Some(bytes.len() as u64)),
                Err(UnwindError::BadFrame)
            );
        }

        // Address wrap at u64::MAX must fail cleanly.
        let mem = SliceMemory::new(u64::MAX, &[0x00]);
        let mut addr = u64::MAX;
        assert_eq!(
            read_uleb128(&mem, &mut addr, None),
            Err(UnwindError::BadFrame)
        );
        let mut addr = u64::MAX;
        assert_eq!(
            read_sleb128(&mem, &mut addr, None),
            Err(UnwindError::BadFrame)
        );
    }
}
