// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Target-order `MemoryAccess` over byte regions loaded from an ELF file at their link-time
//! addresses, so reunwind's parsers read unwind tables exactly as laid out in memory.

use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};

/// One contiguous region of the image.
#[derive(Debug)]
struct Region {
    addr: u64,
    data: Vec<u8>,
}

/// A sparse image of non-overlapping regions sorted by address.
#[derive(Debug)]
pub struct Image {
    endian: ByteOrder,
    regions: Vec<Region>,
}

impl Image {
    pub fn new(endian: ByteOrder) -> Self {
        Self {
            endian,
            regions: Vec::new(),
        }
    }

    /// Add `data` at `addr` unless it would overlap an existing region.
    pub fn add(&mut self, addr: u64, data: Vec<u8>) -> bool {
        if data.is_empty() {
            return false;
        }
        let Some(end) = addr.checked_add(data.len() as u64) else {
            return false;
        };
        let pos = self.regions.partition_point(|r| r.addr < addr);
        if let Some(prev) = pos.checked_sub(1).and_then(|i| self.regions.get(i))
            && prev.addr + prev.data.len() as u64 > addr
        {
            return false;
        }
        if let Some(next) = self.regions.get(pos)
            && next.addr < end
        {
            return false;
        }
        self.regions.insert(pos, Region { addr, data });
        true
    }

    /// The bytes `[addr, addr + len)`, which must lie in one region.
    pub fn slice(&self, addr: u64, len: u64) -> Option<&[u8]> {
        let pos = self.regions.partition_point(|r| r.addr <= addr);
        let r = self.regions.get(pos.checked_sub(1)?)?;
        let start = usize::try_from(addr - r.addr).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        r.data.get(start..end)
    }
}

impl MemoryAccess for Image {
    fn byte_order(&self) -> ByteOrder {
        self.endian
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.slice(addr, 1)
            .map(|s| s[0])
            .ok_or(UnwindError::Invalid)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.slice(addr, 2)
            .and_then(|s| self.endian.u16(s, 0))
            .ok_or(UnwindError::Invalid)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.slice(addr, 4)
            .and_then(|s| self.endian.u32(s, 0))
            .ok_or(UnwindError::Invalid)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.slice(addr, 8)
            .and_then(|s| self.endian.u64(s, 0))
            .ok_or(UnwindError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_do_not_overlap_and_reads_stay_inside() {
        let mut img = Image::new(ByteOrder::Little);
        assert!(img.add(0x1000, vec![1, 2, 3, 4]));
        assert!(!img.add(0x1002, vec![9; 4]));
        assert!(img.add(0x1004, vec![5, 6, 7, 8]));
        assert_eq!(img.read_u32(0x1000), Ok(0x0403_0201));
        // A read straddling two regions fails rather than stitching them.
        assert!(img.read_u32(0x1002).is_err());
        assert!(img.read_u8(0x0fff).is_err());
        assert!(img.read_u8(u64::MAX).is_err());
    }
}
