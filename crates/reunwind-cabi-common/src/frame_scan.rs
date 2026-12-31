// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Find `.eh_frame` records that the `.eh_frame_hdr` index of an ELF file leaves out.
//!
//! The companion libraries own the mapped file, which supplies the exact section bounds that the
//! `unw_dyn_info_t` table formats cannot express.

// NativeWord is u64 on 64-bit targets.
#![allow(clippy::useless_conversion)]

use core::cell::OnceCell;
use core::ptr::NonNull;
use core::slice;

use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwDynInfoFormat, UnwindError};
use reunwind_dwarf::FdeInfo;
use reunwind_dwarf::eh_frame::{parse_fde, visit_section_fdes};
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8};
use reunwind_dwarf::{PointerBases, parse_eh_frame_hdr};
use reunwind_elf::ElfRange;
use reunwind_os::mmap_pool;

use crate::abi::UnwProcInfo;
use crate::dwarf::{NativeElf, NativeWord, write_table_proc_info};

/// The records that the index of one mapped file leaves out, collected at its first lookup miss.
/// This depends only on the file, never on what a target's memory returned.
#[derive(Debug, Default)]
pub struct FrameIndexCheck(OnceCell<Option<Unindexed>>);

/// The link-time range of a record.
#[derive(Clone, Copy, Debug)]
struct Record {
    start: u64,
    end: u64,
    /// The greatest `end` up to this record in the list, which bounds a search for an
    /// enclosing range.
    reach: u64,
    fde_addr: u64,
}

/// Records sorted by start, those with one start in reverse section order.
#[derive(Debug)]
struct Unindexed {
    records: NonNull<Record>,
    len: usize,
}

impl Unindexed {
    /// Collect `len` records, or `None` if there is no memory for them.
    fn collect(len: usize, frames: &Frames<'_>, index: Option<&Index<'_>>) -> Option<Self> {
        if len == 0 {
            return Some(Self {
                records: NonNull::dangling(),
                len,
            });
        }
        let bytes = len.checked_mul(size_of::<Record>())?;
        let records = NonNull::new(mmap_pool::alloc_bytes(bytes)?.cast::<Record>())?;
        let list = Self { records, len };
        // SAFETY: The new mapping is exclusively owned, aligned and zeroed, which is a valid
        // value of every field.
        let slots = unsafe { slice::from_raw_parts_mut(records.as_ptr(), len) };
        let mut free = slots.iter_mut();
        frames.visit_missing(index, |fde| {
            let slot = free.next();
            let more = slot.is_some();
            if let Some(slot) = slot {
                *slot = Record {
                    start: fde.start_ip,
                    end: fde.end_ip,
                    reach: 0,
                    fde_addr: fde.fde_addr,
                };
            }
            more
        });
        slots.sort_unstable_by_key(|record| (record.start, !record.fde_addr));
        let mut reach = 0;
        for record in slots {
            reach = reach.max(record.end);
            record.reach = reach;
        }
        Some(list)
    }

    fn records(&self) -> &[Record] {
        // SAFETY: The list owns this many initialized records and never changes them.
        unsafe { slice::from_raw_parts(self.records.as_ptr(), self.len) }
    }

    /// Find the greatest start that covers `ip`, breaking ties in section order.
    fn find(&self, ip: u64) -> Option<u64> {
        let records = self.records();
        let above = records.partition_point(|record| record.start <= ip);
        records[..above]
            .iter()
            .rev()
            .take_while(|record| record.reach > ip)
            .find(|record| record.end > ip)
            .map(|record| record.fde_addr)
    }
}

impl Drop for Unindexed {
    fn drop(&mut self) {
        // SAFETY: A list with records owns their mapping. The size was checked on allocation.
        unsafe {
            mmap_pool::free_bytes(self.records.as_ptr().cast(), self.len * size_of::<Record>());
        }
    }
}

/// The section, with reads elsewhere passed to `target`.
///
/// LSB Core 5.0 §10.5.1: an indirect pointer, such as a personality slot, is outside the section.
/// Without a target it reads as null, so it cannot end a walk over records whose ranges matter.
struct SectionMemory<'a, 't> {
    section: SliceMemory<'a>,
    target: Option<&'t dyn Fn(NativeWord) -> Option<NativeWord>>,
}

impl SectionMemory<'_, '_> {
    fn word(&self, addr: u64) -> Result<u64, UnwindError> {
        let Some(target) = self.target else {
            return Ok(0);
        };
        NativeWord::try_from(addr)
            .ok()
            .and_then(target)
            .map(u64::from)
            .ok_or(UnwindError::Invalid)
    }
}

impl MemoryAccess for SectionMemory<'_, '_> {
    fn byte_order(&self) -> ByteOrder {
        self.section.byte_order()
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.section.read_u8(addr)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.section.read_u16(addr)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        let read = self.section.read_u32(addr);
        #[cfg(target_pointer_width = "32")]
        let read = read.or_else(|_| self.word(addr).map(|word| word as u32));
        read
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        let read = self.section.read_u64(addr);
        #[cfg(target_pointer_width = "64")]
        let read = read.or_else(|_| self.word(addr));
        read
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        self.section.read_bytes(addr, buf)
    }
}

/// The `.eh_frame` section and `.eh_frame_hdr` header of a file at its load bias.
struct Frames<'a> {
    memory: SectionMemory<'a, 'static>,
    start: u64,
    size: u64,
    bases: PointerBases,
}

fn contents<'a>(elf: &NativeElf<'a>, range: &ElfRange) -> Option<&'a [u8]> {
    let start = usize::try_from(range.file_offset).ok()?;
    let size = usize::try_from(range.size).ok()?;
    elf.bytes().get(start..start.checked_add(size)?)
}

fn memory_at<'a>(
    elf: &NativeElf<'a>,
    range: &ElfRange,
    bias: NativeWord,
) -> Option<(SliceMemory<'a>, u64)> {
    let start = u64::from(NativeWord::try_from(range.vaddr).ok()?.wrapping_add(bias));
    start.checked_add(range.size)?;
    let bytes = contents(elf, range)?;
    #[cfg(target_pointer_width = "64")]
    let memory = SliceMemory::with_byte_order(start, bytes, elf.byte_order());
    #[cfg(target_pointer_width = "32")]
    let memory = SliceMemory::new(start, bytes);
    Some((memory, start))
}

impl<'a> Frames<'a> {
    fn new(elf: &NativeElf<'a>, bias: NativeWord) -> Option<Self> {
        let range = elf.eh_frame_range()?;
        let (memory, start) = memory_at(elf, &range, bias)?;
        #[cfg(target_pointer_width = "64")]
        let bases = reunwind_os::local_dwarf::elf_pointer_bases(elf, bias);
        #[cfg(target_pointer_width = "32")]
        let bases = PointerBases {
            addr_size: 4,
            ..PointerBases::new_64(Some(u64::from(
                elf.pltgot().map_or(0, |got| got.wrapping_add(bias)),
            )))
        };
        Some(Self {
            memory: SectionMemory {
                section: memory,
                target: None,
            },
            start,
            size: range.size,
            bases,
        })
    }
}

/// A sorted `.eh_frame_hdr` table at link-time addresses.
struct Index<'a> {
    memory: SliceMemory<'a>,
    header: u64,
    table: u64,
    count: u64,
    stride: u64,
}

impl<'a> Index<'a> {
    /// Return the index if a binary search can rely on it.
    fn new(elf: &NativeElf<'a>) -> Option<Self> {
        let range = elf.eh_frame_hdr_range()?;
        let (memory, header) = memory_at(elf, &range, 0)?;
        let bases = PointerBases {
            addr_size: size_of::<NativeWord>() as u8,
            #[cfg(target_pointer_width = "64")]
            text_base: reunwind_os::local_dwarf::elf_pointer_bases(elf, 0).text_base,
            ..PointerBases::new_64(Some(header))
        };
        let table = parse_eh_frame_hdr(&memory, header, header + range.size, &bases)
            .ok()?
            .table?;
        // The other encodings never reach the dyn-info search.
        let stride = match table.encoding {
            x if x == DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 => 8,
            x if x == DW_EH_PE_DATAREL | DW_EH_PE_SDATA8 => 16,
            _ => return None,
        };
        let index = Self {
            memory,
            header,
            table: table.addr,
            count: table.count,
            stride,
        };
        let mut last = i64::MIN;
        for at in 0..index.count {
            let start = index.word(at, 0)?;
            if start < last {
                return None;
            }
            last = start;
        }
        Some(index)
    }

    /// Read one of the two data-relative values of an entry (LSB Core 5.0 §10.6.2).
    fn word(&self, at: u64, column: u64) -> Option<i64> {
        let addr = self.table + at * self.stride + column * self.stride / 2;
        if self.stride == 8 {
            Some(self.memory.read_u32(addr).ok()? as i32 as i64)
        } else {
            Some(self.memory.read_u64(addr).ok()? as i64)
        }
    }

    /// Whether a lookup of the record's start arrives at the record.
    fn holds(&self, fde: &FdeInfo) -> bool {
        let start = fde.start_ip.wrapping_sub(self.header) as i64;
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.word(mid, 0).is_some_and(|entry| entry <= start) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo.checked_sub(1).and_then(|at| self.word(at, 1))
            == Some(fde.fde_addr.wrapping_sub(self.header) as i64)
    }
}

impl Frames<'_> {
    /// Visit the records that cover any code. A damaged one ends the walk.
    fn visit(&self, mut visit: impl FnMut(&FdeInfo) -> bool) {
        let _ = visit_section_fdes(
            &self.memory,
            self.start,
            self.size,
            false,
            0,
            &self.bases,
            |fde| fde.start_ip >= fde.end_ip || visit(&fde),
        );
    }

    /// Visit the records that `index` does not lead to.
    fn visit_missing(&self, index: Option<&Index<'_>>, mut visit: impl FnMut(&FdeInfo) -> bool) {
        self.visit(|fde| index.is_some_and(|index| index.holds(fde)) || visit(fde));
    }
}

/// Collect the records that the index leaves out. The outer `None` means that there was no
/// memory for them, and the inner one that the index is complete.
fn unindexed(elf: &NativeElf<'_>) -> Option<Option<Unindexed>> {
    let Some(frames) = Frames::new(elf, 0) else {
        return Some(None);
    };
    let index = Index::new(elf);
    if let Some(index) = &index {
        let mut records = 0u64;
        frames.visit(|_| {
            records += 1;
            records <= index.count
        });
        if records <= index.count {
            return Some(None);
        }
    }
    let mut missing = 0;
    frames.visit_missing(index.as_ref(), |_| {
        missing += 1;
        true
    });
    Unindexed::collect(missing, &frames, index.as_ref()).map(Some)
}

impl FrameIndexCheck {
    /// Look up `ip` after the index has missed. `base` and `offset` describe its file mapping.
    /// `read_word` reads the target's memory.
    ///
    /// Return the record and any text base needed to parse it again.
    pub fn find_unindexed(
        &self,
        elf: &NativeElf<'_>,
        base: NativeWord,
        offset: NativeWord,
        ip: NativeWord,
        need_unwind_info: bool,
        read_word: &dyn Fn(NativeWord) -> Option<NativeWord>,
    ) -> Result<(UnwProcInfo<NativeWord>, Option<u64>), UnwindError> {
        // DEVIATION(eh-frame-hdr-section-scan, LSB 5.0 §10.6.2): After a miss, scan the file's
        // .eh_frame when its index is absent, has another version or encoding, is unsorted or
        // has fewer entries than the section has records.
        // Why: The records are complete without the index (§10.6.1). libunwind's companions
        // (commit 80cf9885) search only the index. LLD also drops one of two FDEs with the
        // same start. One scan per file collects what later misses need.
        let list = match self.0.get() {
            Some(list) => list,
            None => {
                let list = unindexed(elf).ok_or(UnwindError::NoInfo)?;
                self.0.get_or_init(|| list)
            }
        };
        let list = list.as_ref().ok_or(UnwindError::NoInfo)?;
        let bias = elf
            .load_offset(base, offset, ip)
            .ok_or(UnwindError::NoInfo)?;
        let Frames { memory, bases, .. } = Frames::new(elf, bias).ok_or(UnwindError::NoInfo)?;
        let unbias = |addr: NativeWord| u64::from(addr.wrapping_sub(bias));
        let fde_addr = list.find(unbias(ip)).ok_or(UnwindError::NoInfo)?;
        let fde_addr = NativeWord::try_from(fde_addr)
            .map_err(|_| UnwindError::NoInfo)?
            .wrapping_add(bias);
        // Decode the match in place, and follow its indirect pointers in the target. A failure
        // to read those can be transient, so it is not kept.
        let memory = SectionMemory {
            section: memory.section,
            target: Some(read_word),
        };
        let bare = PointerBases {
            text_base: None,
            ..bases
        };
        let (fde, text) = match parse_fde(&memory, fde_addr.into(), None, &bare) {
            Err(UnwindError::Invalid) if bases.text_base.is_some() => (
                parse_fde(&memory, fde_addr.into(), None, &bases)?,
                bases.text_base,
            ),
            result => (result?, None),
        };
        let mut info = core::mem::MaybeUninit::uninit();
        // SAFETY: The output is writable. The FDE is part of the target's loaded image.
        let rc = unsafe {
            write_table_proc_info(
                info.as_mut_ptr(),
                UnwDynInfoFormat::RemoteTable as i32,
                need_unwind_info.into(),
                Ok((fde, bases.data_base.unwrap_or(0), 0)),
            )
        };
        match UnwindError::from_c_code(rc) {
            Some(error) if error != UnwindError::Success => Err(error),
            // SAFETY: Success initialized the record.
            _ => Ok((unsafe { info.assume_init() }, text)),
        }
    }
}

#[cfg(all(test, target_pointer_width = "64", target_endian = "little"))]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "reads the test executable")]
    /// Covers `eh-frame-hdr-section-scan` after a missed index lookup.
    fn scans_only_for_a_missing_or_damaged_index() {
        let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let elf = NativeElf::parse(&image).unwrap();
        let range = elf.eh_frame_hdr_range().unwrap();
        let hdr = usize::try_from(range.file_offset).unwrap();
        let end = hdr + usize::try_from(range.size).unwrap();
        assert!(unindexed(&elf).unwrap().is_none());
        let bias = 0x7f00_0000_0000;
        // An FDE with an LSDA has a personality, which position-independent code reads
        // through a slot in the target (LSB Core 5.0 §10.5.1).
        let frames = Frames::new(&elf, 0).unwrap();
        // A text-relative record uses .text even when neither the first
        // load segment nor the start of the executable segment equals it.
        let text = elf.find_section_by_name(b".text").unwrap().sh_addr;
        assert_eq!(
            Frames::new(&elf, bias).unwrap().bases.text_base,
            Some(text + bias)
        );
        let mut found = None;
        visit_section_fdes(
            &frames.memory,
            frames.start,
            frames.size,
            false,
            0,
            &frames.bases,
            |fde| {
                found = (fde.lsda != 0).then_some(fde);
                found.is_none()
            },
        )
        .unwrap();
        let fde = found.unwrap();
        let ip = fde.start_ip + bias;
        let lookup = |bytes: &[u8]| {
            let elf = NativeElf::parse(bytes).unwrap();
            let code = elf
                .program_headers()
                .find(|p| p.p_type == reunwind_elf::PT_LOAD && p.p_flags & reunwind_elf::PF_X != 0)
                .unwrap();
            let (base, offset) = (bias + (code.p_vaddr & !0xfff), code.p_offset & !0xfff);
            FrameIndexCheck::default()
                .find_unindexed(&elf, base, offset, ip, true, &|_| Some(0x1234))
        };
        assert!(lookup(&image).is_err());

        // LSB Core 5.0 §10.6.2: version, count at 8 and data-relative pairs from 12.
        let last = end - 8;
        for damage in 0..3 {
            let mut bytes = image.clone();
            match damage {
                0 => bytes[hdr] = 2,
                1 => bytes[hdr + 8..hdr + 12].copy_from_slice(&1u32.to_le_bytes()),
                _ => {
                    bytes.copy_within(last..last + 8, hdr + 12);
                    bytes[last..last + 8].copy_from_slice(&image[hdr + 12..hdr + 20]);
                }
            }
            let (info, _) = lookup(&bytes).unwrap();
            assert_eq!(
                (info.start_ip, info.end_ip, info.unwind_info as u64),
                (fde.start_ip + bias, fde.end_ip + bias, fde.fde_addr + bias)
            );
            assert_eq!(info.handler, 0x1234);
            assert_eq!(info.gp, elf.pltgot().unwrap() + bias);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "reads the test executable")]
    fn a_short_index_is_scanned_once_and_target_errors_are_not_kept() {
        let mut image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let (hdr, count) = {
            let elf = NativeElf::parse(&image).unwrap();
            let range = elf.eh_frame_hdr_range().unwrap();
            let count = Index::new(&elf).unwrap().count as u32;
            (usize::try_from(range.file_offset).unwrap(), count)
        };
        let kept = count / 2;
        image[hdr + 8..hdr + 12].copy_from_slice(&kept.to_le_bytes());
        let elf = NativeElf::parse(&image).unwrap();
        let mut all = std::vec::Vec::new();
        Frames::new(&elf, 0).unwrap().visit(|fde| {
            all.push(*fde);
            true
        });
        all.sort_by_key(|fde| fde.start_ip);
        let code = elf
            .program_headers()
            .find(|p| p.p_type == reunwind_elf::PT_LOAD && p.p_flags & reunwind_elf::PF_X != 0)
            .unwrap();
        let (base, offset) = (code.p_vaddr & !0xfff, code.p_offset & !0xfff);
        let check = FrameIndexCheck::default();
        let find =
            |ip, word: Option<u64>| check.find_unindexed(&elf, base, offset, ip, true, &|_| word);
        let handled = all.iter().rfind(|fde| fde.lsda != 0).unwrap();
        assert!(find(handled.start_ip, None).is_err());
        let list = check.0.get().unwrap().as_ref().unwrap();
        // Only the records that the shortened index lacks.
        assert_eq!(list.len as u32, all.len() as u32 - kept);
        let first = list.records.as_ptr();
        assert_eq!(find(handled.start_ip, Some(8)).unwrap().0.handler, 8);
        for fde in &all[kept as usize..] {
            let (info, _) = find(fde.end_ip - 1, Some(8)).unwrap();
            assert_eq!((info.start_ip, info.end_ip), (fde.start_ip, fde.end_ip));
        }
        assert!(find(all[0].start_ip, Some(8)).is_err());
        assert_eq!(
            check.0.get().unwrap().as_ref().unwrap().records.as_ptr(),
            first
        );
    }

    #[test]
    fn enclosing_ranges_are_found_behind_nested_ones() {
        // The third record repeats a start later in the section.
        let mut records = [
            (0x100, 0x200, 1),
            (0x110, 0x120, 2),
            (0x110, 0x130, 3),
            (0x140, 0x150, 4),
            (0x300, 0x310, 5),
        ]
        .map(|(start, end, fde_addr)| Record {
            start,
            end,
            reach: if end < 0x200 { 0x200 } else { end },
            fde_addr,
        });
        records.swap(1, 2);
        let list = core::mem::ManuallyDrop::new(Unindexed {
            records: NonNull::from(&mut records).cast(),
            len: records.len(),
        });
        for (ip, expected) in [
            (0xff, None),
            (0x100, Some(1)),
            (0x110, Some(2)),
            (0x128, Some(3)),
            (0x145, Some(4)),
            (0x1ff, Some(1)),
            (0x200, None),
            (0x30f, Some(5)),
            (0x310, None),
        ] {
            assert_eq!(list.find(ip), expected, "{ip:#x}");
        }
    }
}
