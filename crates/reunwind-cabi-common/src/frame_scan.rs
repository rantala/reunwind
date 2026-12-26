// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Find `.eh_frame` records that the `.eh_frame_hdr` index of an ELF file leaves out.
//!
//! The companion libraries own the mapped file, which supplies the exact section bounds that the
//! `unw_dyn_info_t` table formats cannot express.

// NativeWord is u64 on 64-bit targets.
#![allow(clippy::useless_conversion)]

use core::cell::OnceCell;

use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwDynInfoFormat, UnwindError};
use reunwind_dwarf::eh_frame::{parse_fde, scan_section_for_fde, visit_section_fdes};
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8};
use reunwind_dwarf::{PointerBases, parse_eh_frame_hdr};
use reunwind_elf::ElfRange;

use crate::abi::UnwProcInfo;
use crate::dwarf::{NativeElf, NativeWord, write_table_proc_info};

/// Whether the index of one mapped file is reliable, decided at its first lookup miss.
#[derive(Debug, Default)]
pub struct FrameIndexCheck(OnceCell<bool>);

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
        // LSB Core 5.0 §10.5.1 and Intel386 psABI §2.5. As for an indexed record, the data base
        // is the header on 64-bit targets and the relocated GOT on 32-bit ones.
        #[cfg(target_pointer_width = "64")]
        let data_base = elf
            .eh_frame_hdr_range()
            .map(|hdr| hdr.vaddr.wrapping_add(bias));
        #[cfg(target_pointer_width = "32")]
        let data_base = Some(u64::from(
            elf.pltgot().map_or(0, |got| got.wrapping_add(bias)),
        ));
        Some(Self {
            memory: SectionMemory {
                section: memory,
                target: None,
            },
            start,
            size: range.size,
            bases: PointerBases {
                addr_size: size_of::<NativeWord>() as u8,
                ..PointerBases::new_64(data_base)
            },
        })
    }
}

/// Count the index entries that a binary search can rely on. An unsorted index counts as empty.
fn sorted_entries(elf: &NativeElf<'_>) -> Option<u64> {
    let range = elf.eh_frame_hdr_range()?;
    let (memory, start) = memory_at(elf, &range, 0)?;
    let bases = PointerBases {
        addr_size: size_of::<NativeWord>() as u8,
        ..PointerBases::new_64(Some(start))
    };
    let table = parse_eh_frame_hdr(&memory, start, start + range.size, &bases)
        .ok()?
        .table?;
    // The other encodings never reach the dyn-info search.
    let stride = match table.encoding {
        x if x == DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 => 8,
        x if x == DW_EH_PE_DATAREL | DW_EH_PE_SDATA8 => 16,
        _ => return None,
    };
    let mut last = i64::MIN;
    for index in 0..table.count {
        let addr = table.addr + index * stride;
        let start = if stride == 8 {
            i64::from(memory.read_u32(addr).ok()? as i32)
        } else {
            memory.read_u64(addr).ok()? as i64
        };
        if start < last {
            return None;
        }
        last = start;
    }
    Some(table.count)
}

/// Whether the section holds records that the index does not.
fn index_lacks_records(elf: &NativeElf<'_>) -> bool {
    let Some(indexed) = sorted_entries(elf) else {
        return true;
    };
    let Some(frames) = Frames::new(elf, 0) else {
        return false;
    };
    let mut records = 0u64;
    // A damaged record ends the walk, and also a later scan.
    let _ = visit_section_fdes(
        &frames.memory,
        frames.start,
        frames.size,
        false,
        0,
        &frames.bases,
        |fde| {
            records += u64::from(fde.start_ip < fde.end_ip);
            records <= indexed
        },
    );
    records > indexed
}

impl FrameIndexCheck {
    /// Look up `ip` after the index has missed. `base` and `offset` describe its file mapping.
    /// `read_word` reads the target's memory.
    ///
    /// The result refers to target memory, like one from the index, so it needs no loan.
    pub fn find_unindexed(
        &self,
        elf: &NativeElf<'_>,
        base: NativeWord,
        offset: NativeWord,
        ip: NativeWord,
        need_unwind_info: bool,
        read_word: &dyn Fn(NativeWord) -> Option<NativeWord>,
    ) -> Result<UnwProcInfo<NativeWord>, UnwindError> {
        // DEVIATION(eh-frame-hdr-section-scan, LSB 5.0 §10.6.2): After a miss, scan the file's
        // .eh_frame when its index is absent, has another version or encoding, is unsorted or
        // has fewer entries than the section has records.
        // Why: The records are complete without the index (§10.6.1). The pinned companions
        // (commit 9bec6eea) search only the index. LLD also drops one of two FDEs with the
        // same start. One check per file keeps an ordinary miss from scanning again.
        if !*self.0.get_or_init(|| index_lacks_records(elf)) {
            return Err(UnwindError::NoInfo);
        }
        let bias = elf
            .load_offset(base, offset, ip)
            .ok_or(UnwindError::NoInfo)?;
        let Frames {
            memory,
            start,
            size,
            bases,
        } = Frames::new(elf, bias).ok_or(UnwindError::NoInfo)?;
        // A damaged record leaves the address without information, not the caller with an error.
        let found = scan_section_for_fde(&memory, start, size, false, 0, &bases, u64::from(ip))
            .map_err(|_| UnwindError::NoInfo)?;
        // Decode the match again to follow its indirect pointers in the target.
        let memory = SectionMemory {
            section: memory.section,
            target: Some(read_word),
        };
        let fde = parse_fde(&memory, found.fde_addr, None, &bases)?;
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
            _ => Ok(unsafe { info.assume_init() }),
        }
    }
}

#[cfg(all(test, target_pointer_width = "64", target_endian = "little"))]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "reads the test executable")]
    fn scans_only_for_a_missing_or_damaged_index() {
        let image = std::fs::read("/proc/self/exe").unwrap();
        let elf = NativeElf::parse(&image).unwrap();
        let range = elf.eh_frame_hdr_range().unwrap();
        let hdr = usize::try_from(range.file_offset).unwrap();
        let end = hdr + usize::try_from(range.size).unwrap();
        assert!(!index_lacks_records(&elf));
        let bias = 0x7f00_0000_0000;
        // An FDE with an LSDA has a personality, which position-independent code reads
        // through a slot in the target (LSB Core 5.0 §10.5.1).
        let frames = Frames::new(&elf, 0).unwrap();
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
            let info = lookup(&bytes).unwrap();
            assert_eq!(
                (info.start_ip, info.end_ip, info.unwind_info as u64),
                (fde.start_ip + bias, fde.end_ip + bias, fde.fde_addr + bias)
            );
            assert_eq!(info.handler, 0x1234);
            assert_eq!(info.gp, range.vaddr + bias);
        }
    }
}
