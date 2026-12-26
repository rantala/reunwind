// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Safe memory access abstraction shared by DWARF, ELF, and architecture unwinders.

use crate::UnwindError;

/// Byte order of fixed-width integers in the target image. DWARF data uses
/// the order of the target machine (DWARF 5 §7.5.5, class constant).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ByteOrder {
    #[default]
    Little,
    Big,
}

impl ByteOrder {
    /// Byte order of the machine running the unwinder.
    pub const NATIVE: Self = if cfg!(target_endian = "big") {
        Self::Big
    } else {
        Self::Little
    };

    /// Read a 16-bit integer from a byte slice at `offset`.
    #[inline]
    pub fn u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let value = *bytes.get(offset..)?.first_chunk()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(value),
            Self::Big => u16::from_be_bytes(value),
        })
    }

    /// Read a 32-bit integer from a byte slice at `offset`.
    #[inline]
    pub fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let value = *bytes.get(offset..)?.first_chunk()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(value),
            Self::Big => u32::from_be_bytes(value),
        })
    }

    /// Read a 64-bit integer from a byte slice at `offset`.
    #[inline]
    pub fn u64(self, bytes: &[u8], offset: usize) -> Option<u64> {
        let value = *bytes.get(offset..)?.first_chunk()?;
        Some(match self {
            Self::Little => u64::from_le_bytes(value),
            Self::Big => u64::from_be_bytes(value),
        })
    }

    /// Zero-extend an integer of up to eight bytes to the DWARF generic type.
    ///
    /// An empty slice yields `Some(0)` in both orders (zero bytes read as the
    /// value zero); more than eight bytes yield `None`.
    pub fn unsigned(self, bytes: &[u8]) -> Option<u64> {
        let mut word = [0; 8];
        match self {
            Self::Little => {
                word.get_mut(..bytes.len())?.copy_from_slice(bytes);
                Some(u64::from_le_bytes(word))
            }
            Self::Big => {
                let start = word.len().checked_sub(bytes.len())?;
                word[start..].copy_from_slice(bytes);
                Some(u64::from_be_bytes(word))
            }
        }
    }
}

/// Abstract read-only view over a target address space (local process, ptrace, coredump, or test slice).
pub trait MemoryAccess {
    /// Byte order for interpreting raw target bytes as integers.
    fn byte_order(&self) -> ByteOrder {
        ByteOrder::Little
    }

    /// Read an unsigned 8-bit integer at target address `addr`.
    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError>;

    /// Read an unsigned 16-bit integer (target endianness) at `addr`.
    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError>;

    /// Read an unsigned 32-bit integer (target endianness) at `addr`.
    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError>;

    /// Read an unsigned 64-bit integer (target endianness) at `addr`.
    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError>;

    /// Copy `buf.len()` bytes starting at `addr`. An empty read succeeds at any address.
    ///
    /// On error the contents of `buf` are unspecified: the default
    /// implementation may have overwritten a prefix before failing.
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        for (i, slot) in buf.iter_mut().enumerate() {
            let offset = u64::try_from(i).map_err(|_| UnwindError::Invalid)?;
            let byte_addr = addr.checked_add(offset).ok_or(UnwindError::Invalid)?;
            *slot = self.read_u8(byte_addr)?;
        }
        Ok(())
    }

    /// Read a signed 16-bit integer (two's complement, target endianness) at `addr`.
    #[inline]
    fn read_i16(&self, addr: u64) -> Result<i16, UnwindError> {
        Ok(self.read_u16(addr)? as i16)
    }

    /// Read a signed 32-bit integer (two's complement, target endianness) at `addr`.
    #[inline]
    fn read_i32(&self, addr: u64) -> Result<i32, UnwindError> {
        Ok(self.read_u32(addr)? as i32)
    }

    /// Read a signed 64-bit integer (two's complement, target endianness) at `addr`.
    #[inline]
    fn read_i64(&self, addr: u64) -> Result<i64, UnwindError> {
        Ok(self.read_u64(addr)? as i64)
    }
}

/// Forwards reads and remembers whether any of them returned
/// [`UnwindError::StopUnwind`], so a heuristic that treats failed reads as
/// "unknown" can still pass an explicit accessor stop to its caller
/// (unw_create_addr_space(3)).
pub struct StopWatch<'a> {
    inner: &'a dyn MemoryAccess,
    stopped: core::cell::Cell<bool>,
}

impl<'a> StopWatch<'a> {
    /// Wraps `inner`.
    pub const fn new(inner: &'a dyn MemoryAccess) -> Self {
        Self {
            inner,
            stopped: core::cell::Cell::new(false),
        }
    }

    /// `Err(StopUnwind)` if a read through this view returned it.
    pub fn result(&self) -> Result<(), UnwindError> {
        if self.stopped.get() {
            Err(UnwindError::StopUnwind)
        } else {
            Ok(())
        }
    }

    fn watch<T>(&self, result: Result<T, UnwindError>) -> Result<T, UnwindError> {
        if result.as_ref().err() == Some(&UnwindError::StopUnwind) {
            self.stopped.set(true);
        }
        result
    }
}

impl core::fmt::Debug for StopWatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StopWatch")
            .field("stopped", &self.stopped.get())
            .finish_non_exhaustive()
    }
}

impl MemoryAccess for StopWatch<'_> {
    fn byte_order(&self) -> ByteOrder {
        self.inner.byte_order()
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.watch(self.inner.read_u8(addr))
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.watch(self.inner.read_u16(addr))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.watch(self.inner.read_u32(addr))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.watch(self.inner.read_u64(addr))
    }

    // An implementation can override the signed reads separately.
    fn read_i16(&self, addr: u64) -> Result<i16, UnwindError> {
        self.watch(self.inner.read_i16(addr))
    }

    fn read_i32(&self, addr: u64) -> Result<i32, UnwindError> {
        self.watch(self.inner.read_i32(addr))
    }

    fn read_i64(&self, addr: u64) -> Result<i64, UnwindError> {
        self.watch(self.inner.read_i64(addr))
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        self.watch(self.inner.read_bytes(addr, buf))
    }
}

/// Read-only memory view backed by an in-memory byte slice mapped at `base`.
#[derive(Copy, Clone, Debug)]
pub struct SliceMemory<'a> {
    base: u64,
    data: &'a [u8],
    byte_order: ByteOrder,
}

impl<'a> SliceMemory<'a> {
    /// Create a little-endian slice-backed memory region starting at virtual address `base`.
    #[inline]
    pub const fn new(base: u64, data: &'a [u8]) -> Self {
        Self::with_byte_order(base, data, ByteOrder::Little)
    }

    /// Map target bytes with the specified byte order.
    pub const fn with_byte_order(base: u64, data: &'a [u8], byte_order: ByteOrder) -> Self {
        Self {
            base,
            data,
            byte_order,
        }
    }

    /// Base virtual address of the slice.
    #[inline]
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// Length of the mapped slice in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the mapped slice is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[inline]
    fn offset(&self, addr: u64, len: usize) -> Result<usize, UnwindError> {
        // A backing slice can extend beyond the last representable target address.
        // Check the last byte, since a read ending at u64::MAX is valid.
        addr.checked_add(len.saturating_sub(1) as u64)
            .ok_or(UnwindError::Invalid)?;
        let rel = addr.checked_sub(self.base).ok_or(UnwindError::Invalid)?;
        usize::try_from(rel).map_err(|_| UnwindError::Invalid)
    }
}

impl MemoryAccess for SliceMemory<'_> {
    fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    #[inline]
    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.data
            .get(self.offset(addr, 1)?)
            .copied()
            .ok_or(UnwindError::Invalid)
    }

    #[inline]
    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.byte_order
            .u16(self.data, self.offset(addr, size_of::<u16>())?)
            .ok_or(UnwindError::Invalid)
    }

    #[inline]
    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.byte_order
            .u32(self.data, self.offset(addr, size_of::<u32>())?)
            .ok_or(UnwindError::Invalid)
    }

    #[inline]
    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.byte_order
            .u64(self.data, self.offset(addr, size_of::<u64>())?)
            .ok_or(UnwindError::Invalid)
    }

    #[inline]
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        if buf.is_empty() {
            return Ok(());
        }
        let src = self
            .data
            .get(self.offset(addr, buf.len())?..)
            .and_then(|b| b.get(..buf.len()))
            .ok_or(UnwindError::Invalid)?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_lengths_and_orders() {
        let le = ByteOrder::Little;
        let be = ByteOrder::Big;
        assert_eq!(le.unsigned(&[]), Some(0));
        assert_eq!(be.unsigned(&[]), Some(0));
        assert_eq!(le.unsigned(&[0xff]), Some(0xff));
        assert_eq!(be.unsigned(&[0xff]), Some(0xff));
        assert_eq!(le.unsigned(&[1, 2]), Some(0x0201));
        assert_eq!(be.unsigned(&[1, 2]), Some(0x0102));
        assert_eq!(le.unsigned(&[1; 8]), Some(0x0101_0101_0101_0101));
        assert_eq!(be.unsigned(&[1; 8]), Some(0x0101_0101_0101_0101));
        assert_eq!(le.unsigned(&[1; 9]), None);
        assert_eq!(be.unsigned(&[1; 9]), None);
    }

    #[test]
    fn slice_reads_both_orders_and_bounds() {
        let data = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let le = SliceMemory::new(0x1000, &data);
        let be = SliceMemory::with_byte_order(0x1000, &data, ByteOrder::Big);
        assert_eq!(le.read_u16(0x1000), Ok(0x0201));
        assert_eq!(be.read_u16(0x1000), Ok(0x0102));
        assert_eq!(le.read_u32(0x1000), Ok(0x0403_0201));
        assert_eq!(be.read_u32(0x1000), Ok(0x0102_0304));
        assert_eq!(le.read_u64(0x1000), Ok(0x0807_0605_0403_0201));
        assert_eq!(be.read_u64(0x1000), Ok(0x0102_0304_0506_0708));
        // Truncation at the slice end and an address below the base.
        assert_eq!(le.read_u16(0x1007), Err(UnwindError::Invalid));
        assert_eq!(le.read_u32(0x1006), Err(UnwindError::Invalid));
        assert_eq!(le.read_u64(0x1001), Err(UnwindError::Invalid));
        assert_eq!(le.read_u8(0x0fff), Err(UnwindError::Invalid));
        // Overflow of the end address is an error, never a wrap.
        let top = SliceMemory::new(u64::MAX - 3, &data[..4]);
        assert_eq!(top.read_u64(u64::MAX - 3), Err(UnwindError::Invalid));
        assert_eq!(top.read_u8(u64::MAX), Ok(4));
    }

    #[test]
    fn empty_reads_outside_the_slice_succeed() {
        let mem = SliceMemory::new(1, &[0; 8]);
        assert_eq!(mem.read_bytes(0, &mut []), Ok(()));
        assert_eq!(mem.read_bytes(10, &mut []), Ok(()));
    }

    #[test]
    fn slice_reads_check_the_last_target_address() {
        let base = u64::MAX - 3;
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mem = SliceMemory::with_byte_order(base, &[0; 8], order);
            assert_eq!(mem.read_u32(base), Ok(0));
            assert_eq!(mem.read_bytes(base, &mut [0; 4]), Ok(()));
            assert_eq!(mem.read_u64(base), Err(UnwindError::Invalid));
            assert_eq!(mem.read_u16(u64::MAX), Err(UnwindError::Invalid));
            assert_eq!(mem.read_u32(base + 1), Err(UnwindError::Invalid));
            assert_eq!(mem.read_bytes(base, &mut [0; 8]), Err(UnwindError::Invalid));
            assert_eq!(
                mem.read_bytes(u64::MAX, &mut [0; 2]),
                Err(UnwindError::Invalid)
            );
        }
    }

    #[test]
    fn signed_reads_sign_extend() {
        let data = [0xffu8; 8];
        let mem = SliceMemory::new(0, &data);
        assert_eq!(mem.read_i16(0), Ok(-1));
        assert_eq!(mem.read_i32(0), Ok(-1));
        assert_eq!(mem.read_i64(0), Ok(-1));
        let min = [0u8, 0, 0, 0, 0, 0, 0, 0x80];
        let mem = SliceMemory::new(0, &min);
        assert_eq!(mem.read_i64(0), Ok(i64::MIN));
    }

    #[test]
    fn stop_watch_forwards_signed_overrides() {
        /// Unsigned reads succeed. Signed reads stop below address 8.
        struct Signed;
        fn signed<T: From<i8>>(addr: u64) -> Result<T, UnwindError> {
            if addr < 8 {
                Err(UnwindError::StopUnwind)
            } else {
                Ok((-2).into())
            }
        }
        impl MemoryAccess for Signed {
            fn read_u8(&self, _: u64) -> Result<u8, UnwindError> {
                Ok(1)
            }
            fn read_u16(&self, _: u64) -> Result<u16, UnwindError> {
                Ok(1)
            }
            fn read_u32(&self, _: u64) -> Result<u32, UnwindError> {
                Ok(1)
            }
            fn read_u64(&self, _: u64) -> Result<u64, UnwindError> {
                Ok(1)
            }
            fn read_i16(&self, addr: u64) -> Result<i16, UnwindError> {
                signed(addr)
            }
            fn read_i32(&self, addr: u64) -> Result<i32, UnwindError> {
                signed(addr)
            }
            fn read_i64(&self, addr: u64) -> Result<i64, UnwindError> {
                signed(addr)
            }
        }
        type Read = fn(&StopWatch<'_>, u64) -> Result<i64, UnwindError>;
        let reads: [Read; 3] = [
            |mem, addr| mem.read_i16(addr).map(i64::from),
            |mem, addr| mem.read_i32(addr).map(i64::from),
            |mem, addr| mem.read_i64(addr),
        ];
        for read in reads {
            let mem = StopWatch::new(&Signed);
            assert_eq!(mem.read_u64(0), Ok(1));
            assert_eq!(read(&mem, 8), Ok(-2));
            assert_eq!(mem.result(), Ok(()));
            assert_eq!(read(&mem, 0), Err(UnwindError::StopUnwind));
            assert_eq!(read(&mem, 8), Ok(-2));
            assert_eq!(mem.result(), Err(UnwindError::StopUnwind));
        }
    }

    #[test]
    fn read_bytes_past_end_fails_without_touching() {
        let mem = SliceMemory::new(0x2000, &[1, 2, 3]);
        let mut buf = [9u8; 4];
        assert_eq!(mem.read_bytes(0x2000, &mut buf), Err(UnwindError::Invalid));
        assert_eq!(buf, [9; 4]);
        assert_eq!(mem.read_bytes(0x2001, &mut buf[..2]), Ok(()));
        assert_eq!(&buf[..2], &[2, 3]);
    }
}
