// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux ET_CORE segments and notes (ELF gABI chapters 4–5 and core(5)).
use super::{ByteOrder, Elf32File, Elf64File, PT_LOAD, PT_NOTE};

/// Linux UAPI linux/elf.h, elfcore.h: process status and mapped files.
pub const NT_PRSTATUS: u32 = 1;
pub const NT_FILE: u32 = 0x4649_4c45;

#[derive(Clone, Copy, Debug)]
enum Headers<'a> {
    Narrow(Elf32File<'a>),
    Wide(Elf64File<'a>),
}

#[derive(Clone, Copy, Debug)]
pub struct CoreFile<'a> {
    bytes: &'a [u8],
    headers: Headers<'a>,
    count: usize,
    load_start: usize,
    load_end: usize,
    ordered_loads: bool,
    contiguous_ordered_loads: bool,
    pub machine: u16,
    pub order: ByteOrder,
    pub word_size: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub kind: u32,
    pub address: u64,
    pub mem_size: u64,
    pub offset: u64,
    pub file_size: u64,
}

impl Segment {
    pub fn contains(self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|off| off < self.mem_size)
    }

    fn bytes(self, file: &[u8]) -> Option<&[u8]> {
        let start = usize::try_from(self.offset).ok()?;
        let size = usize::try_from(self.file_size).ok()?;
        file.get(start..start.checked_add(size)?)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Note<'a> {
    pub owner: &'a [u8],
    pub kind: u32,
    pub data: &'a [u8],
}

// Linux fs/binfmt_elf.c uses ELF note alignment of four for both classes.
fn next_note<'a>(input: &mut &'a [u8], order: ByteOrder) -> Option<Note<'a>> {
    let name = order.u32(input, 0)? as usize;
    let size = order.u32(input, 4)? as usize;
    let kind = order.u32(input, 8)?;
    let fields = input.get(12..)?;
    let body = fields.get(name.checked_next_multiple_of(4)?..)?;
    let note = Note {
        owner: fields.get(..name)?,
        kind,
        data: body.get(..size)?,
    };
    *input = body.get(size.checked_next_multiple_of(4)?..)?;
    Some(note)
}

fn area_records(
    mut bytes: &[u8],
    order: ByteOrder,
    mut truncated: bool,
) -> impl Iterator<Item = Option<Note<'_>>> + Clone {
    core::iter::from_fn(move || {
        if bytes.is_empty() {
            return core::mem::take(&mut truncated).then_some(None);
        }
        let note = next_note(&mut bytes, order);
        if note.is_none() {
            bytes = &[];
            truncated = false;
        }
        Some(note)
    })
}

impl<'a> CoreFile<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (headers, count, machine, order, word_size) = if let Some(elf) = Elf64File::parse(bytes)
        {
            let hdr = elf.header();
            (
                Headers::Wide(elf),
                elf.program_header_count(),
                hdr.e_machine,
                elf.byte_order(),
                8,
            )
        } else {
            let elf = Elf32File::parse(bytes)?;
            (
                Headers::Narrow(elf),
                elf.program_header_count(),
                elf.machine(),
                // The supported ELF32 targets are little-endian i386 and armhf.
                ByteOrder::Little,
                4,
            )
        };
        // ELF gABI chapter 4: e_type = ET_CORE (4).
        if order.u16(bytes, 16)? != 4 || count == 0 {
            return None;
        }
        let mut core = Self {
            ordered_loads: true,
            contiguous_ordered_loads: false,
            load_start: 0,
            load_end: 0,
            bytes,
            headers,
            count,
            machine,
            order,
            word_size,
        };
        core.segment(count - 1)?;
        let mut previous_end = 0;
        let mut first_load = None;
        let mut last_load = 0;
        let mut saw_non_load_after_load = false;
        let mut contiguous = true;
        for idx in 0..core.count {
            let Some(seg) = core.segment(idx) else {
                continue;
            };
            if seg.kind == PT_LOAD {
                if first_load.is_none() {
                    first_load = Some(idx);
                } else if saw_non_load_after_load {
                    contiguous = false;
                }
                last_load = idx + 1;
                if core.ordered_loads {
                    core.ordered_loads &= seg.address >= previous_end;
                    // Keep the fast path only for disjoint, representable ranges.
                    if let Some(end) = seg.address.checked_add(seg.mem_size) {
                        previous_end = end;
                    } else {
                        core.ordered_loads = false;
                    }
                }
            } else if first_load.is_some() {
                saw_non_load_after_load = true;
            }
        }
        if let Some(start) = first_load {
            core.load_start = start;
            core.load_end = last_load;
            core.contiguous_ordered_loads = contiguous && core.ordered_loads && start < last_load;
        }
        Some(core)
    }

    fn segment(self, index: usize) -> Option<Segment> {
        match self.headers {
            Headers::Wide(elf) => {
                let p = elf.phdr(index)?;
                Some(Segment {
                    kind: p.p_type,
                    address: p.p_vaddr,
                    mem_size: p.p_memsz,
                    offset: p.p_offset,
                    file_size: p.p_filesz,
                })
            }
            Headers::Narrow(elf) => {
                let p = elf.phdr(index)?;
                Some(Segment {
                    kind: p.kind,
                    address: p.vaddr.into(),
                    mem_size: p.mem_size.into(),
                    offset: p.file_offset.into(),
                    file_size: p.file_size.into(),
                })
            }
        }
    }

    fn raw_segments(self) -> impl Iterator<Item = Segment> + Clone + 'a {
        (0..self.count).filter_map(move |idx| self.segment(idx))
    }

    /// Whether a range ends within the class's address space (System V gABI
    /// Ch. 4, Elf32_Addr and Elf64_Addr). An ELF32 range can end at 4 GiB. Mapping
    /// ends are exclusive u64 addresses, so an ELF64 range cannot hold the last byte.
    fn addressable(self, address: u64, size: u64) -> bool {
        address
            .checked_add(size)
            .is_some_and(|end| self.word_size != 4 || end <= 1 << 32)
    }

    fn valid_load(self, seg: Segment) -> bool {
        seg.file_size <= seg.mem_size
            && self.addressable(seg.address, seg.mem_size)
            && (seg.file_size == 0 || seg.bytes(self.bytes).is_some())
    }

    /// Headers usable by consumers of the core's memory layout.
    pub fn segments(self) -> impl Iterator<Item = Segment> + Clone + 'a {
        self.raw_segments()
            .filter(move |s| s.kind != PT_LOAD || self.valid_load(*s))
    }

    /// Only valid when `self.contiguous_ordered_loads` is true. Returns the first `PT_LOAD`
    /// index whose exclusive end exceeds `address`, or `self.load_end`.
    fn find_first_load_ending_after(self, address: u64) -> usize {
        let (mut lo, mut hi) = (self.load_start, self.load_end);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let Some(seg) = self.segment(mid) else {
                return self.load_end;
            };
            if seg.address + seg.mem_size <= address {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Return the dumped portion of the load segment containing an address.
    /// Embedded images such as the Linux vDSO borrow these bytes from the core.
    pub fn dumped_segment(self, address: u64) -> Option<(Segment, &'a [u8])> {
        let seg = if self.contiguous_ordered_loads {
            let idx = self.find_first_load_ending_after(address);
            if idx >= self.load_end {
                return None;
            }
            let seg = self.segment(idx)?;
            (self.valid_load(seg) && seg.contains(address) && address - seg.address < seg.file_size)
                .then_some(seg)?
        } else {
            self.segments().find(|s| {
                s.kind == PT_LOAD && s.contains(address) && address - s.address < s.file_size
            })?
        };
        Some((seg, seg.bytes(self.bytes)?))
    }

    fn dumped_bytes_from(self, address: u64) -> Option<&'a [u8]> {
        let (seg, bytes) = self.dumped_segment(address)?;
        bytes.get(usize::try_from(address - seg.address).ok()?..)
    }

    /// Return the GNU build ID from the live ELF header and `PT_NOTE` segment dumped
    /// starting at `header_address`, without requiring section headers at EOF.
    pub fn dumped_build_id(self, header_address: u64) -> Option<&'a [u8]> {
        let header = self.dumped_bytes_from(header_address)?;
        if self.word_size == 8 {
            let (hdr, order) = super::Elf64Header::parse_live(header)?;
            // System V gABI Ch. 4: ET_EXEC (2) or ET_DYN (3).
            if order != self.order
                || !matches!(hdr.e_type, 2 | 3)
                || usize::from(hdr.e_phentsize) < super::ELF64_PHDR_SIZE
            {
                return None;
            }
            let phoff = usize::try_from(hdr.e_phoff).ok()?;
            let phentsize = usize::from(hdr.e_phentsize);
            let phnum = usize::from(hdr.e_phnum);
            let phdr_at = |i: usize| {
                let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
                let end = off.checked_add(super::ELF64_PHDR_SIZE)?;
                super::Elf64Phdr::parse(header.get(off..end)?, order)
            };
            let mut bias = None;
            for i in 0..phnum {
                let ph = phdr_at(i)?;
                if ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz != 0 {
                    bias = Some(header_address.wrapping_sub(ph.p_vaddr));
                    break;
                }
            }
            let bias = bias?;
            for i in 0..phnum {
                let ph = phdr_at(i)?;
                if ph.p_type != PT_NOTE || ph.p_filesz == 0 {
                    continue;
                }
                let note_addr = bias.wrapping_add(ph.p_vaddr);
                let Ok(len) = usize::try_from(ph.p_filesz) else {
                    continue;
                };
                if let Some(notes) = self.dumped_bytes_from(note_addr).and_then(|b| b.get(..len))
                    && let Some(id) = super::find_gnu_build_id(order, notes, ph.p_align)
                {
                    return Some(id);
                }
            }
            None
        } else {
            // System V gABI Ch. 4: 52-byte Elf32_Ehdr.
            if header.len() < 52
                || header[0..4] != super::ELF_MAGIC
                || header[4] != super::ELFCLASS32
                || header[6] != super::EV_CURRENT
            {
                return None;
            }
            let order = match header[5] {
                super::ELFDATA2LSB => ByteOrder::Little,
                super::ELFDATA2MSB => ByteOrder::Big,
                _ => return None,
            };
            // System V gABI Ch. 4: e_type (16), e_phoff (28), e_phentsize (42), e_phnum (44).
            let e_type = order.u16(header, 16)?;
            let e_phnum = order.u16(header, 44)?;
            let phentsize = usize::from(order.u16(header, 42)?);
            if order != self.order
                || !matches!(e_type, 2 | 3)
                || e_phnum == super::PN_XNUM
                || phentsize < 32
            {
                return None;
            }
            let phoff = usize::try_from(order.u32(header, 28)?).ok()?;
            let phnum = usize::from(e_phnum);
            // System V gABI Ch. 4: 32-byte Elf32_Phdr: p_type (0), p_offset (4),
            // p_vaddr (8), p_filesz (16), p_align (28).
            let phdr_at = |i: usize| {
                let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
                let bytes = header.get(off..off.checked_add(32)?)?;
                Some((
                    order.u32(bytes, 0)?,
                    order.u32(bytes, 4)?,
                    order.u32(bytes, 8)?,
                    order.u32(bytes, 16)?,
                    order.u32(bytes, 28)?,
                ))
            };
            let mut bias = None;
            for i in 0..phnum {
                let (p_type, p_offset, p_vaddr, p_filesz, _) = phdr_at(i)?;
                if p_type == PT_LOAD && p_offset == 0 && p_filesz != 0 {
                    bias = Some(header_address.wrapping_sub(u64::from(p_vaddr)));
                    break;
                }
            }
            let bias = bias?;
            for i in 0..phnum {
                let (p_type, _, p_vaddr, p_filesz, p_align) = phdr_at(i)?;
                if p_type != PT_NOTE || p_filesz == 0 {
                    continue;
                }
                let note_addr = bias.wrapping_add(u64::from(p_vaddr));
                let Ok(len) = usize::try_from(p_filesz) else {
                    continue;
                };
                if let Some(notes) = self.dumped_bytes_from(note_addr).and_then(|b| b.get(..len))
                    && let Some(id) = super::find_gnu_build_id(order, notes, u64::from(p_align))
                {
                    return Some(id);
                }
            }
            None
        }
    }

    /// Read the complete records in a PT_NOTE range. A missing or malformed
    /// suffix yields one None so consumers can discard the current thread.
    pub fn note_records_in(
        self,
        offset: u64,
        size: u64,
    ) -> impl Iterator<Item = Option<Note<'a>>> + Clone + 'a {
        let available = usize::try_from(offset)
            .ok()
            .and_then(|off| self.bytes.get(off..))
            .unwrap_or(&[]);
        let len = size.min(available.len() as u64) as usize;
        area_records(&available[..len], self.order, size > len as u64)
    }

    /// Complete notes in header order. A missing or malformed tail yields a
    /// single None so consumers can discard thread context before the next area.
    pub fn note_records(self) -> impl Iterator<Item = Option<Note<'a>>> + 'a {
        self.raw_segments()
            .filter(|s| s.kind == PT_NOTE)
            .flat_map(move |s| self.note_records_in(s.offset, s.file_size))
    }

    pub fn notes(self) -> impl Iterator<Item = Note<'a>> + 'a {
        self.note_records().flatten()
    }

    pub fn linux_notes(self, kind: u32) -> impl Iterator<Item = &'a [u8]> {
        self.notes()
            .filter(move |n| n.owner == b"CORE\0" && n.kind == kind)
            .map(|n| n.data)
    }
}

/// One file interval in a Linux NT_FILE note (linux/elf.h, fs/binfmt_elf.c).
#[derive(Clone, Copy, Debug)]
pub struct FileMapping<'a> {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub path: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct FileMappings<'a> {
    entries: &'a [u8],
    names: &'a [u8],
    page: u64,
    width: usize,
    order: ByteOrder,
}

impl<'a> FileMappings<'a> {
    /// Whether this NT_FILE record has any remaining address ranges.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn parse(data: &'a [u8], width: usize, order: ByteOrder) -> Option<Self> {
        if width != 4 && width != 8 {
            return None;
        }
        let count = usize::try_from(order.unsigned(data.get(..width)?)?).ok()?;
        let page = order.unsigned(data.get(width..2 * width)?)?;
        if page == 0 {
            return None;
        }
        let (entries, names) = data
            .get(2 * width..)?
            .split_at_checked(count.checked_mul(3 * width)?)?;
        let mappings = Self {
            entries,
            names,
            page,
            order,
            width,
        };
        (mappings.count() == count).then_some(mappings)
    }
}

impl<'a> Iterator for FileMappings<'a> {
    type Item = FileMapping<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let (entry, rest) = self.entries.split_at_checked(3 * self.width)?;
        let (start, tail) = entry.split_at(self.width);
        let (end, pages) = tail.split_at(self.width);
        let start = self.order.unsigned(start)?;
        let end = self.order.unsigned(end)?;
        if end <= start {
            return None;
        }
        let offset = self.order.unsigned(pages)?.checked_mul(self.page)?;
        offset.checked_add(end - start)?;
        let nul = self.names.iter().position(|&b| b == 0)?;
        let path = self.names.get(..nul)?;
        self.names = self.names.get(nul + 1..)?;
        self.entries = rest;
        Some(FileMapping {
            start,
            end,
            offset,
            path,
        })
    }
}

impl CoreFile<'_> {
    /// Fill a memory read across PT_LOAD boundaries. Dumped bytes take priority;
    /// the caller resolves undumped bytes using NT_FILE or explicit backing files.
    pub fn read_memory(
        self,
        mut address: u64,
        mut out: &mut [u8],
        mut backing: impl FnMut(u64, &mut [u8]) -> Option<usize>,
    ) -> Option<()> {
        // Neither the core nor a backing file can supply a wrapped address.
        if !self.addressable(address, out.len() as u64) {
            return None;
        }
        while !out.is_empty() {
            let mut len = out.len();
            let mut dumped = None;
            let mut invalid_dump = false;
            if self.contiguous_ordered_loads {
                let idx = self.find_first_load_ending_after(address);
                if idx < self.load_end
                    && let Some(seg) = self.segment(idx)
                {
                    if address < seg.address {
                        len = len.min(usize::try_from(seg.address - address).unwrap_or(usize::MAX));
                    } else {
                        let off = address - seg.address;
                        len = len.min(usize::try_from(seg.mem_size - off).unwrap_or(usize::MAX));
                        if !self.valid_load(seg) {
                            invalid_dump = true;
                        } else if off < seg.file_size {
                            dumped =
                                Some(seg.bytes(self.bytes)?.get(usize::try_from(off).ok()?..)?);
                        }
                    }
                }
            } else {
                // Core producers can describe overlapping loads. Use the first
                // dumped copy in header order and consult the backing file only
                // where no load supplies bytes. Split at starts even on overlap.
                for seg in self.raw_segments().filter(|s| s.kind == PT_LOAD) {
                    if address < seg.address {
                        len = len.min(usize::try_from(seg.address - address).unwrap_or(usize::MAX));
                    } else if dumped.is_none() && seg.contains(address) {
                        let off = address - seg.address;
                        len = len.min(usize::try_from(seg.mem_size - off).unwrap_or(usize::MAX));
                        if !self.valid_load(seg) {
                            invalid_dump = true;
                        } else if off < seg.file_size {
                            dumped =
                                Some(seg.bytes(self.bytes)?.get(usize::try_from(off).ok()?..)?);
                        }
                    }
                    if self.ordered_loads && address < seg.address + seg.mem_size {
                        break;
                    }
                }
            }
            let n = if let Some(bytes) = dumped {
                let n = len.min(bytes.len());
                out[..n].copy_from_slice(&bytes[..n]);
                n
            } else if invalid_dump {
                return None;
            } else {
                backing(address, &mut out[..len])?
            };
            if n == 0 || n > len {
                return None;
            }
            address = address.checked_add(n as u64)?;
            out = out.get_mut(n..)?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn elf32_core_uses_target_width_program_headers() {
        // ELF gABI Elf32_Ehdr and Elf32_Phdr, EM_386 = 3.
        let mut bytes = [0u8; 88];
        bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&3u16.to_le_bytes());
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        for (i, n) in [PT_LOAD, 84, 0x1000, 0, 4, 8, 4, 4].into_iter().enumerate() {
            bytes[52 + i * 4..56 + i * 4].copy_from_slice(&n.to_le_bytes());
        }
        bytes[84..].copy_from_slice(b"dump");
        let core = CoreFile::parse(&bytes).unwrap();
        assert_eq!((core.machine, core.word_size), (3, 4));
        let mut value = [0; 8];
        core.read_memory(0x1000, &mut value, |addr, part| {
            assert_eq!(addr, 0x1004);
            part.copy_from_slice(b"file");
            Some(part.len())
        })
        .unwrap();
        assert_eq!(&value, b"dumpfile");
        let short = CoreFile::parse(&bytes[..87]).unwrap();
        assert!(
            short
                .read_memory(0x1000, &mut value, |_, _| Some(1))
                .is_none()
        );
    }

    // System V gABI Ch. 4–5. An ET_CORE image with one PT_NOTE of `note`
    // bytes and loads of (address, memory size, dumped bytes).
    fn core_image(
        word: usize,
        order: ByteOrder,
        note: &[u8],
        loads: &[(u64, u64, &[u8])],
        extended: bool,
    ) -> std::vec::Vec<u8> {
        let (ehsize, phsize, shsize) = if word == 4 {
            (52, 32, 40)
        } else {
            (64, 56, 64)
        };
        let put = |out: &mut [u8], at: usize, width: usize, value: u64| {
            let field = &mut out[at..at + width];
            match order {
                ByteOrder::Little => field.copy_from_slice(&value.to_le_bytes()[..width]),
                ByteOrder::Big => field.copy_from_slice(&value.to_be_bytes()[8 - width..]),
            }
        };
        let count = loads.len() + 1;
        let shoff = ehsize + count * phsize;
        let mut out = std::vec![0u8; shoff + if extended { shsize } else { 0 }];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = if word == 4 { 1 } else { 2 };
        out[5] = if order == ByteOrder::Little { 1 } else { 2 };
        out[6] = 1;
        put(&mut out, 16, 2, 4); // ET_CORE
        put(&mut out, 18, 2, 1);
        let (phoff_at, half) = if word == 4 { (28, 40) } else { (32, 52) };
        put(&mut out, phoff_at, word, ehsize as u64);
        put(&mut out, half + 2, 2, phsize as u64);
        put(
            &mut out,
            half + 4,
            2,
            if extended { 0xffff } else { count as u64 },
        );
        if extended {
            // PN_XNUM: section zero holds the count in sh_info.
            put(&mut out, phoff_at + word, word, shoff as u64);
            put(&mut out, half + 6, 2, shsize as u64);
            put(&mut out, half + 8, 2, 1);
            put(
                &mut out,
                shoff + if word == 4 { 28 } else { 44 },
                4,
                count as u64,
            );
        }
        let segments = core::iter::once((PT_NOTE, 0, 0, note)).chain(
            loads
                .iter()
                .map(|&(address, size, bytes)| (PT_LOAD, address, size, bytes)),
        );
        for (index, (kind, address, size, bytes)) in segments.enumerate() {
            let at = ehsize + index * phsize;
            let offset = out.len() as u64;
            put(&mut out, at, 4, kind.into());
            // Elf32_Phdr has p_flags near the end, Elf64_Phdr after p_type.
            put(&mut out, at + word, word, offset);
            put(&mut out, at + 2 * word, word, address);
            put(&mut out, at + 4 * word, word, bytes.len() as u64);
            put(&mut out, at + 5 * word, word, size);
            out.extend_from_slice(bytes);
        }
        out
    }

    #[test]
    fn loads_and_reads_stay_in_the_address_space_of_the_class() {
        for (word, order, top) in [
            (4, ByteOrder::Little, u64::from(u32::MAX)),
            (8, ByteOrder::Little, u64::MAX - 1),
            (8, ByteOrder::Big, u64::MAX - 1),
        ] {
            for extended in [false, true] {
                let parse = |address| {
                    core_image(
                        word,
                        order,
                        &[],
                        &[(0x1000, 8, b"low!"), (address, 4, b"high")],
                        extended,
                    )
                };
                let fits = parse(top - 3);
                let core = CoreFile::parse(&fits).unwrap();
                assert_eq!((core.word_size, core.order), (word, order));
                let mut buf = [0; 4];
                core.read_memory(top - 3, &mut buf, |_, _| None).unwrap();
                assert_eq!(&buf, b"high");
                assert_eq!(core.dumped_segment(top).unwrap().1, b"high");
                // A read across the top never reaches the backing file.
                let wrapped = core.read_memory(top - 1, &mut buf, |_, part| Some(part.len()));
                assert_eq!(wrapped, None);
                // An undumped tail is the caller's to resolve.
                let mut sparse = [0; 8];
                core.read_memory(0x1000, &mut sparse, |at, part| {
                    assert_eq!(at, 0x1004);
                    part.fill(b'f');
                    Some(part.len())
                })
                .unwrap();
                assert_eq!(&sparse, b"low!ffff");

                let past = parse(top - 1);
                let core = CoreFile::parse(&past).unwrap();
                assert!(core.dumped_segment(top - 1).is_none());
                assert_eq!(
                    core.read_memory(top - 1, &mut buf[..1], |_, _| Some(1)),
                    None
                );
                assert_eq!(core.segments().filter(|s| s.kind == PT_LOAD).count(), 1);
            }
        }
    }

    #[test]
    fn short_notes_end_the_records_in_both_byte_orders() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let word = |n: u32| match order {
                ByteOrder::Little => n.to_le_bytes(),
                ByteOrder::Big => n.to_be_bytes(),
            };
            let note = [
                &word(5)[..],
                &word(4),
                &word(NT_PRSTATUS),
                b"CORE\0\0\0\0",
                b"data",
            ]
            .concat();
            for len in 0..=note.len() {
                let image = core_image(8, order, &note[..len], &[], false);
                let core = CoreFile::parse(&image).unwrap();
                let data = core.linux_notes(NT_PRSTATUS).next();
                assert_eq!(data, (len == note.len()).then_some(b"data".as_slice()));
                let malformed = core.note_records().filter(Option::is_none).count();
                assert_eq!(malformed, usize::from(len != 0 && len != note.len()));
            }
        }
    }

    #[test]
    fn overlapping_loads_prefer_dumped_bytes_then_header_order() {
        let mut bytes = [0u8; 158];
        bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&3u16.to_le_bytes());
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&3u16.to_le_bytes());
        let loads = [
            [PT_LOAD, 0, 0x1000, 0, 0, 8, 4, 1],
            [PT_LOAD, 148, 0x1002, 0, 2, 2, 4, 1],
            [PT_LOAD, 150, 0x1000, 0, 8, 8, 4, 1],
        ];
        for (ph, fields) in bytes[52..148].as_chunks_mut::<32>().0.iter_mut().zip(loads) {
            for (dst, field) in ph.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
                dst.copy_from_slice(&field.to_le_bytes());
            }
        }
        bytes[148..].copy_from_slice(b"XYabcdefgh");
        let core = CoreFile::parse(&bytes).unwrap();
        let mut word = [0; 8];
        core.read_memory(0x1000, &mut word, |_, _| None).unwrap();
        assert_eq!(&word, b"abXYefgh");
        assert_eq!(core.dumped_segment(0x1002).unwrap().1, b"XY");
    }

    #[test]
    fn note_fields_and_padding_must_fit_the_segment() {
        let mut bytes = [0; 24];
        bytes[..4].copy_from_slice(&5u32.to_be_bytes());
        bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
        bytes[12..17].copy_from_slice(b"CORE\0");
        bytes[20] = 42;
        for len in 0..24 {
            assert!(next_note(&mut &bytes[..len], ByteOrder::Big).is_none());
        }
        let mut rest = bytes.as_slice();
        let note = next_note(&mut rest, ByteOrder::Big).unwrap();
        assert_eq!(
            (note.owner, note.data),
            (b"CORE\0".as_slice(), [42].as_slice())
        );
        assert!(rest.is_empty());
    }

    #[test]
    fn pn_xnum_elf64_core_without_enumerable_sections_parses() {
        // ELF64 header (64) + 1 PT_LOAD phdr (56) + section header 0 (64) + 8 bytes payload.
        let phoff = 64u64;
        let shoff = phoff + 56;
        let data_off = shoff + 64;
        let mut bytes = [0u8; 64 + 56 + 64 + 8];
        // ELF64 little-endian ET_CORE for x86-64.
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes()); // e_type = ET_CORE
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine = EM_X86_64
        bytes[32..40].copy_from_slice(&phoff.to_le_bytes()); // e_phoff
        bytes[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[56..58].copy_from_slice(&u16::MAX.to_le_bytes()); // e_phnum = PN_XNUM
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        bytes[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 (only shdr[0])
        // One PT_LOAD mapping [0x4000, 0x4008) from `data_off`.
        let ph = &mut bytes[64..120];
        ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        ph[8..16].copy_from_slice(&data_off.to_le_bytes());
        ph[16..24].copy_from_slice(&0x4000u64.to_le_bytes());
        ph[32..40].copy_from_slice(&8u64.to_le_bytes());
        ph[40..48].copy_from_slice(&8u64.to_le_bytes());
        // Section header 0: sh_size = 0 (no enumerable sections), sh_info = 1 (phnum).
        let sh0 = &mut bytes[120..184];
        sh0[44..48].copy_from_slice(&1u32.to_le_bytes());
        bytes[184..192].copy_from_slice(b"pnxnum64");

        let core = CoreFile::parse(&bytes).expect("PN_XNUM core with sh_size=0 must parse");
        let mut out = [0u8; 8];
        core.read_memory(0x4000, &mut out, |_, _| None).unwrap();
        assert_eq!(&out, b"pnxnum64");
    }

    fn build_elf64_core(phdrs: &[(u32, u64, u64, u64, u64)], payload: &[u8]) -> std::vec::Vec<u8> {
        let mut out = std::vec![0u8; 64 + phdrs.len() * 56];
        out[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        out[16..18].copy_from_slice(&4u16.to_le_bytes());
        out[18..20].copy_from_slice(&62u16.to_le_bytes());
        out[32..40].copy_from_slice(&64u64.to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (i, &(kind, off, addr, filesz, memsz)) in phdrs.iter().enumerate() {
            let ph = &mut out[64 + i * 56..64 + (i + 1) * 56];
            ph[0..4].copy_from_slice(&kind.to_le_bytes());
            ph[8..16].copy_from_slice(&off.to_le_bytes());
            ph[16..24].copy_from_slice(&addr.to_le_bytes());
            ph[32..40].copy_from_slice(&filesz.to_le_bytes());
            ph[40..48].copy_from_slice(&memsz.to_le_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn binary_search_handles_ordered_contiguous_loads_and_fallbacks() {
        let data_off = (64 + 6 * 56) as u64;
        let payload = b"AAAABBBBCCCC";
        // PT_NOTE before and after contiguous ordered PT_LOADs, plus zero-size, gap, and invalid.
        let bytes = build_elf64_core(
            &[
                (PT_NOTE, 0, 0, 0, 0),
                (PT_LOAD, data_off, 0x1000, 0, 0),
                (PT_LOAD, data_off, 0x2000, 4, 8),
                (PT_LOAD, data_off + 4, 0x3000, 4, 4),
                // Invalid: file_size > mem_size
                (PT_LOAD, data_off + 8, 0x4000, 8, 4),
                (PT_NOTE, 0, 0, 0, 0),
            ],
            payload,
        );
        let core = CoreFile::parse(&bytes).unwrap();
        assert!(core.contiguous_ordered_loads);
        assert_eq!(core.load_start, 1);
        assert_eq!(core.load_end, 5);
        assert!(core.dumped_segment(0x1000).is_none());
        assert_eq!(core.dumped_segment(0x2000).unwrap().1, b"AAAA");
        assert!(core.dumped_segment(0x2004).is_none());
        assert_eq!(core.dumped_segment(0x3000).unwrap().1, b"BBBB");
        assert!(core.dumped_segment(0x4000).is_none());

        // Cross dumped prefix [0x2000, 0x2004) into undumped backing [0x2004, 0x2008).
        let mut out = [0u8; 8];
        core.read_memory(0x2000, &mut out, |addr, dst| {
            assert_eq!(addr, 0x2004);
            dst.copy_from_slice(b"ZZZZ");
            Some(4)
        })
        .unwrap();
        assert_eq!(&out, b"AAAAZZZZ");
        // Invalid load returns None instead of consulting backing.
        let mut small = [0u8; 2];
        assert!(
            core.read_memory(0x4000, &mut small, |_, _| Some(2))
                .is_none()
        );

        // Interleaved PT_NOTE disables contiguous_ordered_loads and falls back to linear scan.
        let off2 = (64 + 3 * 56) as u64;
        let interleaved = build_elf64_core(
            &[
                (PT_LOAD, off2, 0x1000, 4, 4),
                (PT_NOTE, 0, 0, 0, 0),
                (PT_LOAD, off2 + 4, 0x2000, 4, 4),
            ],
            b"XXXXYYYY",
        );
        let core2 = CoreFile::parse(&interleaved).unwrap();
        assert!(!core2.contiguous_ordered_loads);
        assert_eq!(core2.dumped_segment(0x2000).unwrap().1, b"YYYY");
    }

    #[test]
    fn dumped_build_id_handles_elf64_and_elf32_without_sections() {
        fn build_id_note(id: &[u8]) -> [u8; 24] {
            let mut n = [0u8; 24];
            n[0..4].copy_from_slice(&4u32.to_le_bytes());
            n[4..8].copy_from_slice(&(id.len() as u32).to_le_bytes());
            n[8..12].copy_from_slice(&crate::NT_GNU_BUILD_ID.to_le_bytes());
            n[12..16].copy_from_slice(b"GNU\0");
            n[16..16 + id.len()].copy_from_slice(id);
            n
        }
        let id = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22];
        let note = build_id_note(&id);

        // ELF64 relocated PIE first page with SHN_XINDEX and missing section table at EOF.
        let mut page64 = [0u8; 256];
        page64[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        page64[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        page64[18..20].copy_from_slice(&62u16.to_le_bytes());
        page64[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        page64[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        page64[40..48].copy_from_slice(&0x10000u64.to_le_bytes()); // missing e_shoff
        page64[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        page64[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        page64[62..64].copy_from_slice(&crate::SHN_XINDEX.to_le_bytes());
        // phdr 0: PT_LOAD at offset 0, vaddr 0, filesz 256.
        page64[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        page64[96..104].copy_from_slice(&256u64.to_le_bytes());
        // phdr 1: PT_NOTE at offset 192, vaddr 192, filesz 24, align 4.
        page64[120..124].copy_from_slice(&PT_NOTE.to_le_bytes());
        page64[128..136].copy_from_slice(&192u64.to_le_bytes());
        page64[136..144].copy_from_slice(&192u64.to_le_bytes());
        page64[152..160].copy_from_slice(&24u64.to_le_bytes());
        page64[168..176].copy_from_slice(&4u64.to_le_bytes());
        page64[192..216].copy_from_slice(&note);

        let pie_base = 0x5555_5555_4000u64;
        let mut core64 = [0u8; 64 + 56 + 256];
        core64[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        core64[16..18].copy_from_slice(&4u16.to_le_bytes());
        core64[18..20].copy_from_slice(&62u16.to_le_bytes());
        core64[32..40].copy_from_slice(&64u64.to_le_bytes());
        core64[54..56].copy_from_slice(&56u16.to_le_bytes());
        core64[56..58].copy_from_slice(&1u16.to_le_bytes());
        core64[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        core64[72..80].copy_from_slice(&120u64.to_le_bytes());
        core64[80..88].copy_from_slice(&pie_base.to_le_bytes());
        core64[96..104].copy_from_slice(&256u64.to_le_bytes());
        core64[104..112].copy_from_slice(&4096u64.to_le_bytes());
        core64[120..].copy_from_slice(&page64);

        let parsed64 = CoreFile::parse(&core64).unwrap();
        assert_eq!(parsed64.dumped_build_id(pie_base), Some(id.as_slice()));
        assert_eq!(parsed64.dumped_build_id(pie_base + 0x1000), None);

        // Dumpless PT_LOAD returns None.
        core64[96..104].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            CoreFile::parse(&core64).unwrap().dumped_build_id(pie_base),
            None
        );

        // ELF32 non-PIE first page with vaddr 0x400000 and truncated section table.
        let mut page32 = [0u8; 256];
        page32[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        page32[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        page32[18..20].copy_from_slice(&3u16.to_le_bytes());
        page32[20..24].copy_from_slice(&1u32.to_le_bytes());
        page32[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        page32[32..36].copy_from_slice(&0x10000u32.to_le_bytes()); // missing e_shoff
        page32[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        page32[44..46].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        page32[50..52].copy_from_slice(&crate::SHN_XINDEX.to_le_bytes());
        // phdr 0: PT_LOAD at offset 0, vaddr 0x400000, filesz 256.
        page32[52..56].copy_from_slice(&PT_LOAD.to_le_bytes());
        page32[60..64].copy_from_slice(&0x40_0000u32.to_le_bytes());
        page32[68..72].copy_from_slice(&256u32.to_le_bytes());
        // phdr 1: PT_NOTE at offset 128, vaddr 0x400080, filesz 24, align 4.
        page32[84..88].copy_from_slice(&PT_NOTE.to_le_bytes());
        page32[88..92].copy_from_slice(&128u32.to_le_bytes());
        page32[92..96].copy_from_slice(&0x40_0080u32.to_le_bytes());
        page32[100..104].copy_from_slice(&24u32.to_le_bytes());
        page32[112..116].copy_from_slice(&4u32.to_le_bytes());
        page32[128..152].copy_from_slice(&note);

        let mut core32 = [0u8; 52 + 32 + 256];
        core32[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        core32[16..18].copy_from_slice(&4u16.to_le_bytes());
        core32[18..20].copy_from_slice(&3u16.to_le_bytes());
        core32[28..32].copy_from_slice(&52u32.to_le_bytes());
        core32[42..44].copy_from_slice(&32u16.to_le_bytes());
        core32[44..46].copy_from_slice(&1u16.to_le_bytes());
        core32[52..56].copy_from_slice(&PT_LOAD.to_le_bytes());
        core32[56..60].copy_from_slice(&84u32.to_le_bytes());
        core32[60..64].copy_from_slice(&0x40_0000u32.to_le_bytes());
        core32[68..72].copy_from_slice(&256u32.to_le_bytes());
        core32[72..76].copy_from_slice(&4096u32.to_le_bytes());
        core32[84..].copy_from_slice(&page32);

        let parsed32 = CoreFile::parse(&core32).unwrap();
        assert_eq!(parsed32.dumped_build_id(0x40_0000), Some(id.as_slice()));
        // Truncated PT_NOTE returns None.
        core32[84 + 100..84 + 104].copy_from_slice(&512u32.to_le_bytes());
        assert_eq!(
            CoreFile::parse(&core32).unwrap().dumped_build_id(0x40_0000),
            None
        );
    }
}

#[cfg(test)]
mod mapping_tests {
    use super::*;
    #[test]
    fn file_notes_validate_all_entries_before_lookup() {
        let mut data = [0; 24];
        for (i, n) in [1u32, 4096, 0x1000, 0x2000, 3].into_iter().enumerate() {
            data[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        data[20..].copy_from_slice(b"abc\0");
        let entry = FileMappings::parse(&data, 4, ByteOrder::Little)
            .unwrap()
            .next()
            .unwrap();
        assert_eq!((entry.offset, entry.path), (12288, b"abc".as_slice()));
        for len in 0..data.len() {
            assert!(FileMappings::parse(&data[..len], 4, ByteOrder::Little).is_none());
        }
        data[0] = 2;
        assert!(FileMappings::parse(&data, 4, ByteOrder::Little).is_none());
    }
}
