// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! ELF32 metadata for unwinding AArch32 and other little-endian 32-bit targets.

use reunwind_core::ByteOrder;

use crate::{
    CompressedSection, ELF_MAGIC, ELFCLASS32, ELFDATA2LSB, EM_ARM, EV_CURRENT, Elf64Sym, ElfRange,
    GnuDebugLink, LoadSegment, PN_XNUM, PT_ARM_EXIDX, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_LOAD,
    PT_NOTE, SHF_ALLOC, SHN_XINDEX, SHT_DYNSYM, SHT_NOBITS, SHT_NOTE, SHT_NULL, SHT_STRTAB,
    SHT_SYMTAB, SHT_SYMTAB_SHNDX, STT_FUNC, STT_GNU_IFUNC, SectionScope, StringTable, SymbolLookup,
    SymbolMatch, cstr_eq, find_gnu_build_id, load_offset_for_segment, parse_gnu_debuglink,
    read_cstr, readable_header_count, resolve_symbol_section,
};

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    ByteOrder::Little.u16(bytes, offset)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    ByteOrder::Little.u32(bytes, offset)
}

/// Elf32_Ehdr size and field layout (System V gABI, ELF Ch. 4).
const EHDR_SIZE: usize = 52;
/// Elf32_Phdr size and field layout (System V gABI, ELF Ch. 5).
const PHDR_SIZE: usize = 32;
/// Elf32_Shdr size and field layout (System V gABI, ELF Ch. 4).
const SHDR_SIZE: usize = 40;
/// Elf32_Sym size and field layout (System V gABI, ELF Ch. 4).
const SYM_SIZE: usize = 16;
/// Arm exception index section type (AAELF32, *Section Headers*).
const SHT_ARM_EXIDX: u32 = 0x7000_0001;

#[derive(Clone, Copy, Debug)]
struct HeaderTable {
    offset: u32,
    stride: usize,
    count: usize,
}

impl HeaderTable {
    fn readable_count(self, data: &[u8], entry_size: usize) -> usize {
        self.count.min(readable_header_count(
            data.len(),
            u64::from(self.offset),
            self.stride,
            entry_size,
        ))
    }

    fn entry(self, data: &[u8], index: usize, len: usize) -> Option<&[u8]> {
        if self.offset == 0 || self.stride < len || index >= self.count {
            return None;
        }
        let start = usize::try_from(self.offset)
            .ok()?
            .checked_add(index.checked_mul(self.stride)?)?;
        data.get(start..start.checked_add(len)?)
    }
}

/// Fields of the program header (System V gABI, ELF Ch. 5).
#[derive(Clone, Copy, Debug)]
pub struct Elf32Phdr {
    pub kind: u32,
    pub file_offset: u32,
    pub vaddr: u32,
    pub file_size: u32,
    pub mem_size: u32,
    pub flags: u32,
    /// Segment alignment (`p_align`); note areas in the segment use it as padding.
    pub align: u32,
}

/// Fields of the section header (System V gABI, ELF Ch. 4).
#[derive(Clone, Copy, Debug)]
pub struct Elf32Shdr {
    pub name: u32,
    pub kind: u32,
    /// Section flags (`sh_flags`, System V gABI Ch. 4).
    pub flags: u32,
    pub vaddr: u32,
    pub file_offset: u32,
    pub size: u32,
    pub link: u32,
    pub entry_size: u32,
    /// Section alignment (`sh_addralign`); note sections use it as padding.
    pub align: u32,
}

/// Borrowed, little-endian ELF32 reader for unwind tables and symbol metadata.
#[derive(Clone, Copy, Debug)]
pub struct Elf32File<'a> {
    data: &'a [u8],
    program_headers: HeaderTable,
    section_headers: HeaderTable,
    shstrndx: usize,
    machine: u16,
    entry: u32,
}

impl<'a> Elf32File<'a> {
    /// Underlying ELF bytes borrowed by this file.
    pub const fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Validate the ELF class and read the header table descriptors.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < EHDR_SIZE
            || !data.starts_with(&ELF_MAGIC)
            || data.get(4..7)? != [ELFCLASS32, ELFDATA2LSB, EV_CURRENT]
        {
            return None;
        }
        // Extended numbering (System V gABI Ch. 4–5): section zero stores
        // the section count, string table index and program header count.
        let shoff = read_u32_le(data, 32)?;
        let shentsize = usize::from(read_u16_le(data, 46)?);
        // Section 0 is probed best-effort: a truncated image without extended
        // numbering must still parse (its header reads fail individually).
        // When extended numbering is declared, section 0 is required.
        // See docs/intended-behaviour.md.
        let sec0 = (shoff != 0 && shentsize >= SHDR_SIZE)
            .then(|| {
                let base = usize::try_from(shoff).ok()?;
                let entry = data.get(base..)?.get(..SHDR_SIZE)?;
                Some((
                    read_u32_le(entry, 20)?,
                    read_u32_le(entry, 24)?,
                    read_u32_le(entry, 28)?,
                ))
            })
            .flatten();
        let phnum_raw = read_u16_le(data, 44)?;
        let shnum_raw = read_u16_le(data, 48)?;
        let shstrndx_raw = read_u16_le(data, 50)?;
        Some(Self {
            data,
            program_headers: HeaderTable {
                offset: read_u32_le(data, 28)?,
                stride: usize::from(read_u16_le(data, 42)?),
                count: if phnum_raw == PN_XNUM {
                    usize::try_from(sec0?.2).ok()?
                } else {
                    usize::from(phnum_raw)
                },
            },
            section_headers: HeaderTable {
                offset: shoff,
                stride: shentsize,
                count: if shnum_raw == 0 && shoff != 0 {
                    usize::try_from(sec0?.0).ok()?
                } else {
                    usize::from(shnum_raw)
                },
            },
            shstrndx: if shstrndx_raw == SHN_XINDEX {
                usize::try_from(sec0?.1).ok()?
            } else {
                usize::from(shstrndx_raw)
            },
            machine: read_u16_le(data, 18)?,
            entry: read_u32_le(data, 24)?,
        })
    }

    /// The ELF machine identifier (`e_machine`, System V gABI, ELF Ch. 4).
    pub const fn machine(&self) -> u16 {
        self.machine
    }

    /// Entry point virtual address (System V gABI, ELF Ch. 4, `e_entry`).
    pub const fn entry(&self) -> u32 {
        self.entry
    }

    /// Number of program headers declared by the ELF file header.
    pub const fn program_header_count(&self) -> usize {
        self.program_headers.count
    }

    /// Number of section headers declared by the ELF file header.
    pub const fn section_header_count(&self) -> usize {
        self.section_headers.count
    }

    /// Read program header `index`.
    pub fn phdr(&self, index: usize) -> Option<Elf32Phdr> {
        let entry = self.program_headers.entry(self.data, index, PHDR_SIZE)?;
        Some(Elf32Phdr {
            kind: read_u32_le(entry, 0)?,
            file_offset: read_u32_le(entry, 4)?,
            vaddr: read_u32_le(entry, 8)?,
            file_size: read_u32_le(entry, 16)?,
            mem_size: read_u32_le(entry, 20)?,
            flags: read_u32_le(entry, 24)?,
            align: read_u32_le(entry, 28)?,
        })
    }

    fn program_headers(&self) -> impl Iterator<Item = Elf32Phdr> + '_ {
        (0..self.program_headers.readable_count(self.data, PHDR_SIZE))
            .filter_map(|index| self.phdr(index))
    }

    /// Read section header `index`.
    pub fn shdr(&self, index: usize) -> Option<Elf32Shdr> {
        let entry = self.section_headers.entry(self.data, index, SHDR_SIZE)?;
        Some(Elf32Shdr {
            name: read_u32_le(entry, 0)?,
            kind: read_u32_le(entry, 4)?,
            flags: read_u32_le(entry, 8)?,
            vaddr: read_u32_le(entry, 12)?,
            file_offset: read_u32_le(entry, 16)?,
            size: read_u32_le(entry, 20)?,
            link: read_u32_le(entry, 24)?,
            entry_size: read_u32_le(entry, 36)?,
            align: read_u32_le(entry, 32)?,
        })
    }

    fn sections(&self) -> impl Iterator<Item = Elf32Shdr> + '_ {
        (0..self.section_headers.readable_count(self.data, SHDR_SIZE))
            .filter_map(|index| self.shdr(index))
    }

    fn file_slice(&self, file_offset: u32, size: u32) -> Option<&'a [u8]> {
        let start = usize::try_from(file_offset).ok()?;
        let len = usize::try_from(size).ok()?;
        self.data.get(start..start.checked_add(len)?)
    }

    fn range(&self, file_offset: u32, vaddr: u32, size: u32) -> Option<ElfRange> {
        if size == 0 {
            return None;
        }
        self.file_slice(file_offset, size)?;
        Some(ElfRange {
            file_offset: u64::from(file_offset),
            vaddr: u64::from(vaddr),
            size: u64::from(size),
        })
    }

    fn segment_range(&self, kind: u32) -> Option<ElfRange> {
        self.program_headers()
            .filter(|header| header.kind == kind)
            .find_map(|header| self.range(header.file_offset, header.vaddr, header.file_size))
    }

    fn section_names(&self) -> Option<&'a [u8]> {
        let strtab = self.shdr(self.shstrndx)?;
        if strtab.kind != SHT_STRTAB {
            return None;
        }
        self.file_slice(strtab.file_offset, strtab.size)
    }

    /// Look up the section's name in the section-header string table.
    pub fn section_name(&self, section: &Elf32Shdr) -> Option<&'a [u8]> {
        read_cstr(self.section_names()?, usize::try_from(section.name).ok()?)
    }

    fn named_sections<'b>(
        &'b self,
        expected: &'b [u8],
    ) -> Option<impl Iterator<Item = Elf32Shdr> + 'b> {
        let names = self.section_names()?;
        Some(self.sections().filter(move |section| {
            section.kind != SHT_NULL
                && section.kind != SHT_NOBITS
                && usize::try_from(section.name)
                    .is_ok_and(|offset| cstr_eq(names, offset, expected))
        }))
    }

    fn named_section_range(&self, expected: &[u8]) -> Option<ElfRange> {
        self.named_sections(expected)?
            .find_map(|section| self.range(section.file_offset, section.vaddr, section.size))
    }

    /// Locate `.eh_frame_hdr` via `PT_GNU_EH_FRAME` or the section header.
    pub fn eh_frame_hdr_range(&self) -> Option<ElfRange> {
        self.segment_range(PT_GNU_EH_FRAME)
            .or_else(|| self.named_section_range(b".eh_frame_hdr"))
    }

    /// Locate the `.eh_frame` section.
    pub fn eh_frame_range(&self) -> Option<ElfRange> {
        self.named_section_range(b".eh_frame")
    }

    /// Locate the Arm exception index via `PT_ARM_EXIDX` or an `SHT_ARM_EXIDX` section.
    pub fn arm_exidx_range(&self) -> Option<ElfRange> {
        self.segment_range(PT_ARM_EXIDX).or_else(|| {
            self.sections()
                .filter(|section| section.kind == SHT_ARM_EXIDX)
                .find_map(|section| self.range(section.file_offset, section.vaddr, section.size))
        })
    }

    /// Locate an uncompressed `.debug_frame` section.
    ///
    /// `SHF_COMPRESSED` sections start with `Chdr` (System V gABI Ch. 4), not a
    /// DWARF CIE. See [`Self::compressed_debug_frame`].
    pub fn debug_frame_range(&self) -> Option<ElfRange> {
        self.named_sections(b".debug_frame")?
            .filter(|section| u64::from(section.flags) & super::SHF_COMPRESSED == 0)
            .find_map(|section| self.range(section.file_offset, section.vaddr, section.size))
    }

    /// Locate a compressed `.debug_frame` or GNU `.zdebug_frame` section.
    pub fn compressed_debug_frame(&self) -> Option<CompressedSection<'a>> {
        self.named_sections(b".debug_frame")?
            .filter(|section| u64::from(section.flags) & super::SHF_COMPRESSED != 0)
            .find_map(|section| {
                let bytes = self.file_slice(section.file_offset, section.size)?;
                super::parse_compressed(ByteOrder::Little, 4, bytes)
            })
            .or_else(|| {
                self.named_sections(b".zdebug_frame")?.find_map(|section| {
                    super::parse_zdebug(self.file_slice(section.file_offset, section.size)?)
                })
            })
    }

    /// Contents of the `.gnu_debugdata` section, an XZ stream with an ELF file (GDB Manual
    /// §18.4, MiniDebugInfo).
    pub fn gnu_debugdata(&self) -> Option<&'a [u8]> {
        self.named_sections(b".gnu_debugdata")?
            .find_map(|section| self.file_slice(section.file_offset, section.size))
    }

    /// Return the GNU build ID from a `PT_NOTE` segment or, failing that, an `SHT_NOTE`
    /// section (GDB Manual §18.3).
    pub fn gnu_build_id(&self) -> Option<&'a [u8]> {
        self.program_headers()
            .filter(|header| header.kind == PT_NOTE)
            .find_map(|header| {
                let notes = self.file_slice(header.file_offset, header.file_size)?;
                find_gnu_build_id(ByteOrder::Little, notes, header.align.into())
            })
            .or_else(|| {
                self.sections()
                    .filter(|section| section.kind == SHT_NOTE)
                    .find_map(|section| {
                        let notes = self.file_slice(section.file_offset, section.size)?;
                        find_gnu_build_id(ByteOrder::Little, notes, section.align.into())
                    })
            })
    }

    /// Parse `.gnu_debuglink` if present (GDB Manual §18.3).
    pub fn gnu_debuglink(&self) -> Option<GnuDebugLink<'a>> {
        self.named_sections(b".gnu_debuglink")?.find_map(|section| {
            parse_gnu_debuglink(
                ByteOrder::Little,
                self.file_slice(section.file_offset, section.size)?,
            )
        })
    }

    /// Link-time GOT address from the ELF32 dynamic section (System V gABI §5).
    pub fn pltgot(&self) -> Option<u32> {
        let header = self.program_headers().find(|ph| ph.kind == PT_DYNAMIC)?;
        let bytes = self.file_slice(header.file_offset, header.file_size)?;
        crate::dynamic_pltgot32(header.file_size.into(), |off| {
            read_u32_le(bytes, off as usize)
        })
    }

    /// Resolve a runtime instruction pointer through `.symtab` and `.dynsym`.
    ///
    /// Uses the same ranking as [`crate::Elf64File::lookup_symbol`]. The load bias is
    /// subtracted modulo the ELF32 virtual address width.
    pub fn lookup_symbol(&self, ip: u32, load_offset: u32) -> Option<SymbolMatch<'a>> {
        self.lookup_symbol_with(ip, load_offset, false)
    }

    /// The native unw_get_proc_name ABI uses the ELF symbol value, including
    /// the AAELF32 Thumb bit, as the origin of the returned offset. The first
    /// instruction of a Thumb function has offset zero, as its tagged address does.
    pub fn lookup_proc_name(&self, ip: u32, load_offset: u32) -> Option<SymbolMatch<'a>> {
        self.lookup_symbol_with(ip, load_offset, true)
    }

    fn lookup_symbol_with(
        &self,
        ip: u32,
        load_offset: u32,
        tagged_offsets: bool,
    ) -> Option<SymbolMatch<'a>> {
        let vaddr = ip.wrapping_sub(load_offset);
        let scope = self.find_section_scope(vaddr);
        let zero_based = matches!(scope, SectionScope::InSection(index)
            if self.shdr(index).is_some_and(|section| section.vaddr == 0));
        let mut lookup =
            SymbolLookup::new(ip.into(), vaddr.into(), self.machine, scope, zero_based);
        lookup.tagged_offsets = tagged_offsets;
        let count = self.section_headers.readable_count(self.data, SHDR_SIZE);
        for kind in [SHT_SYMTAB, SHT_DYNSYM] {
            for index in 0..count {
                let Some(section) = self.shdr(index) else {
                    continue;
                };
                if section.kind == kind {
                    self.scan_symtab_section(index, section, &mut lookup);
                }
            }
        }
        if count == 0
            && let Some((symbols, names)) = self.dynamic_symbols()
        {
            Self::scan_symbols(symbols, SYM_SIZE, names, None, &mut lookup);
        }
        lookup.finish()
    }

    fn dynamic_symbols(&self) -> Option<(&'a [u8], &'a [u8])> {
        let ph = self.program_headers().find(|ph| ph.kind == PT_DYNAMIC)?;
        let dynamic = self.file_slice(ph.file_offset, ph.file_size)?;
        crate::dynamic::tables::<4>(ByteOrder::Little, self.machine, dynamic, SYM_SIZE, |addr| {
            self.load_segments()
                .find_map(|segment| crate::dynamic::suffix(self.data, segment, addr))
        })
    }

    fn find_section_scope(&self, vaddr: u32) -> SectionScope {
        // DEVIATION(elf-symbol-ranking, SysV gABI Ch. 4): On equal-offset matches, prefer
        // explicit function types, tighter `st_size`, and stronger ELF binding
        // (`STB_GLOBAL`/`STB_GNU_UNIQUE > STB_WEAK > STB_LOCAL`), and bound unsized labels
        // to their own allocated (`SHF_ALLOC`) section (excluding inter-section gaps), exact
        // reserved-index matches (`st_shndx >= SHN_LORESERVE` without a resolved
        // `SHT_SYMTAB_SHNDX` entry), and addresses at or after preceding sized symbols in
        // that section (`min_label`). An unsized label at the queried address itself matches
        // even inside an unnamed function. Interop impact: because ELF places all `STB_LOCAL`
        // entries before global and weak entries in `.symtab`, pinned libunwind reports
        // internal aliases such as glibc's `__GI___kill` where reunwind reports the
        // public symbol (`kill`) at the same offset; and an IP in an inter-section gap or
        // past a sized function returns no name where pinned libunwind returns a preceding
        // unsized label.
        // Why: Upstream's symbol lookup only updates on strictly smaller distance
        // (commit a35ff787, commit ca855cb4), so local aliases earlier in `.symtab` win
        // equal-offset ties and unsized labels can extend across gaps or past sized functions.

        let count = self.section_headers.readable_count(self.data, SHDR_SIZE);
        let mut has_allocated_sections = false;
        for index in 0..count {
            let Some(section) = self.shdr(index) else {
                continue;
            };
            if section.kind != SHT_NULL
                && (u64::from(section.flags) & SHF_ALLOC) != 0
                && section.size > 0
            {
                has_allocated_sections = true;
                if vaddr
                    .checked_sub(section.vaddr)
                    .is_some_and(|offset| offset < section.size)
                {
                    return SectionScope::InSection(index);
                }
            }
        }
        if has_allocated_sections {
            SectionScope::Gap
        } else {
            SectionScope::Unknown
        }
    }

    fn find_symtab_shndx_bytes(&self, symtab_idx: usize) -> Option<&'a [u8]> {
        let link = u32::try_from(symtab_idx).ok()?;
        let section = self.sections().find(|section| {
            section.kind == SHT_SYMTAB_SHNDX
                && section.link == link
                && (section.entry_size == 0 || section.entry_size == 4)
        })?;
        self.file_slice(section.file_offset, section.size)
    }

    fn scan_symtab_section(
        &self,
        symtab_idx: usize,
        section: Elf32Shdr,
        lookup: &mut SymbolLookup<'a>,
    ) {
        let Ok(stride) = usize::try_from(section.entry_size) else {
            return;
        };
        if stride < SYM_SIZE {
            return;
        }
        let Some(symbols) = self.file_slice(section.file_offset, section.size) else {
            return;
        };
        let Some(strtab) = usize::try_from(section.link)
            .ok()
            .and_then(|index| self.shdr(index))
        else {
            return;
        };
        if strtab.kind != SHT_STRTAB {
            return;
        }
        let Some(names) = self.file_slice(strtab.file_offset, strtab.size) else {
            return;
        };
        let shndx_table = self.find_symtab_shndx_bytes(symtab_idx);
        Self::scan_symbols(symbols, stride, names, shndx_table, lookup);
    }

    fn scan_symbols(
        symbols: &[u8],
        stride: usize,
        names: &'a [u8],
        shndx_table: Option<&[u8]>,
        lookup: &mut SymbolLookup<'a>,
    ) {
        let names = StringTable::new(names);
        for (sym_idx, entry) in symbols.chunks_exact(stride).enumerate() {
            let Some(sym) = parse_sym32(entry) else {
                continue;
            };
            let Some(sym_section) =
                resolve_symbol_section(sym.st_shndx, sym_idx, shndx_table, ByteOrder::Little)
            else {
                continue;
            };
            // AAELF32, *Symbol Values*: a Thumb function stores the instruction address
            // with bit zero set. GNU tools and Clang tag STT_GNU_IFUNC values the same way.
            // Preserve st_value and use the untagged address for matching.
            // DEVIATION(arm-thumb-name-bounds, AAELF32 §5.5.3): Bound a Thumb function
            // by its instruction addresses. Interop impact: the first byte of a Thumb function
            // names that function, where pinned libunwind names an adjacent preceding one.
            // Why: libunwind compares the PC with the tagged symbol value (commit 80cf9885).
            let address =
                if lookup.machine == EM_ARM && matches!(sym.sym_type(), STT_FUNC | STT_GNU_IFUNC) {
                    sym.st_value & !1
                } else {
                    sym.st_value
                };
            lookup.consider(sym, sym_section, address, names);
        }
    }

    /// Compute the load bias from the mapping holding `ip`. See [`crate::Elf64File::load_offset`]
    /// for the segment selection rules shared by both ELF classes.
    pub fn load_offset(&self, segbase: u32, mapoff: u32, ip: u32) -> Option<u32> {
        let offset = load_offset_for_segment(
            self.load_segments(),
            segbase.into(),
            mapoff.into(),
            ip.into(),
        )?;
        // Negative load biases are represented modulo the ELF32 virtual address width.
        Some(offset as u32)
    }

    fn load_segments(&self) -> impl Iterator<Item = LoadSegment> + '_ {
        self.program_headers()
            .filter(|header| header.kind == PT_LOAD && header.mem_size != 0)
            .map(|header| LoadSegment {
                vaddr: u64::from(header.vaddr),
                file_offset: u64::from(header.file_offset),
                file_size: u64::from(header.file_size),
                mem_size: u64::from(header.mem_size),
                flags: header.flags,
            })
    }

    /// Return the virtual bounds of the mapped `PT_LOAD` segments.
    pub fn runtime_load_bounds(&self, load_offset: u32) -> Option<(u32, u32)> {
        let mut min_lo = u32::MAX;
        let mut max_hi = 0;
        for header in self
            .program_headers()
            .filter(|header| header.kind == PT_LOAD && header.mem_size != 0)
        {
            let lo = load_offset.wrapping_add(header.vaddr);
            let hi = lo.checked_add(header.mem_size)?;
            min_lo = min_lo.min(lo);
            max_hi = max_hi.max(hi);
        }
        (min_lo < max_hi).then_some((min_lo, max_hi))
    }
}

fn parse_sym32(entry: &[u8]) -> Option<Elf64Sym> {
    Some(Elf64Sym {
        st_name: read_u32_le(entry, 0)?,
        st_value: read_u32_le(entry, 4)?.into(),
        st_size: read_u32_le(entry, 8)?.into(),
        st_info: *entry.get(12)?,
        st_other: *entry.get(13)?,
        st_shndx: read_u16_le(entry, 14)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ET_DYN, PF_X};

    mod metadata;

    fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn extended_counts_use_section_zero_and_iteration_is_bounded() {
        let mut bytes = elf_fixture();
        put_u16(&mut bytes, 44, PN_XNUM);
        put_u16(&mut bytes, 48, 0);
        put_u32(&mut bytes, 0xc0 + 20, u32::MAX);
        put_u32(&mut bytes, 0xc0 + 28, u32::from(PN_XNUM));
        let phoff = 0xc0 + SHDR_SIZE;
        put_u32(&mut bytes, 28, phoff as u32);
        let elf = Elf32File::parse(&bytes[..phoff + PHDR_SIZE]).unwrap();
        assert_eq!(elf.program_header_count(), usize::from(PN_XNUM));
        assert_eq!(elf.program_headers().count(), 1);
        assert_eq!(elf.sections().count(), 1);
        // A miss must stop after the only complete header even though section
        // zero declares u32::MAX sections (System V gABI Ch. 4, e_shnum).
        assert!(elf.lookup_symbol(0x1000, 0).is_none());
        assert!(elf.lookup_proc_name(0x1000, 0).is_none());
    }

    #[test]
    fn extended_counts_require_readable_section_zero() {
        let base = elf_fixture();
        // Truncate just before section header table at offset 0xc0.
        let truncated = &base[..0xc0];
        // Non-extended truncated image still parses.
        assert!(Elf32File::parse(truncated).is_some());

        // Each extended-numbering marker makes section header 0 authoritative.
        for (offset, value) in [(44, PN_XNUM), (48, 0), (50, SHN_XINDEX)] {
            let mut bytes = base;
            put_u16(&mut bytes, offset, value);
            assert!(
                Elf32File::parse(&bytes[..0xc0]).is_none(),
                "offset={offset} value={value:#x}"
            );
        }
    }

    /// ELF32 DYN with three program headers and three named sections (System V gABI Ch. 4–5).
    fn elf_fixture() -> [u8; 512] {
        let mut bytes = [0; 512];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[4..7].copy_from_slice(&[1, 1, EV_CURRENT]); // ELFCLASS32, ELFDATA2LSB, EV_CURRENT
        put_u16(&mut bytes, 16, ET_DYN);
        put_u16(&mut bytes, 18, 40); // EM_ARM (AAELF32, ELF Header)
        put_u32(&mut bytes, 20, u32::from(EV_CURRENT));
        put_u32(&mut bytes, 28, 52); // Program header offset, right after Elf32_Ehdr.
        put_u32(&mut bytes, 32, 0xc0); // Section header offset.
        put_u16(&mut bytes, 40, 52);
        put_u16(&mut bytes, 42, 32);
        put_u16(&mut bytes, 44, 3);
        put_u16(&mut bytes, 46, 40);
        put_u16(&mut bytes, 48, 4);
        put_u16(&mut bytes, 50, 1); // Index of the section name string table.

        for (number, kind, offset, address, file_len, mem_len) in [
            (0, PT_LOAD, 0, 0x1000, 0xc0, 0x120),
            (1, PT_GNU_EH_FRAME, 0xa0, 0x10a0, 16, 16),
            (2, PT_ARM_EXIDX, 0xb0, 0x10b0, 8, 8),
        ] {
            let at = 52 + number * 32;
            put_u32(&mut bytes, at, kind);
            put_u32(&mut bytes, at + 4, offset);
            put_u32(&mut bytes, at + 8, address);
            put_u32(&mut bytes, at + 16, file_len);
            put_u32(&mut bytes, at + 20, mem_len);
            put_u32(&mut bytes, at + 24, PF_X);
        }

        // Entries are SHT_STRTAB, SHT_PROGBITS, and SHT_ARM_EXIDX (gABI Ch. 4, AAELF32).
        let strtab = b"\0.shstrtab\0.debug_frame\0.ARM.exidx\0";
        bytes[0x190..0x190 + strtab.len()].copy_from_slice(strtab);
        for (number, name, kind, offset, address, size) in [
            (1, 1, 3, 0x190, 0, strtab.len() as u32),
            (2, 11, 1, 0x1b8, 0, 8),
            (3, 24, 0x7000_0001, 0x1c0, 0x11c0, 8),
        ] {
            let at = 0xc0 + number * 40;
            put_u32(&mut bytes, at, name);
            put_u32(&mut bytes, at + 4, kind);
            put_u32(&mut bytes, at + 12, address);
            put_u32(&mut bytes, at + 16, offset);
            put_u32(&mut bytes, at + 20, size);
        }
        bytes
    }

    #[test]
    fn reads_elf32_header_tables_by_index() {
        let mut bytes = elf_fixture();
        put_u32(&mut bytes, 24, 0x10ac); // Elf32_Ehdr.e_entry (System V gABI Ch. 4).
        let elf = Elf32File::parse(&bytes).unwrap();
        assert_eq!(elf.entry(), 0x10ac);
        assert_eq!(elf.program_header_count(), 3);
        assert_eq!(elf.phdr(1).unwrap().vaddr, 0x10a0);
        assert!(elf.phdr(3).is_none());
        assert_eq!(elf.section_header_count(), 4);
        let section = elf.shdr(2).unwrap();
        assert_eq!(elf.section_name(&section), Some(b".debug_frame".as_slice()));
        assert!(elf.shdr(4).is_none());
    }

    #[test]
    fn locates_arm_unwind_metadata_and_prefers_program_headers() {
        let mut bytes = elf_fixture();
        let elf = Elf32File::parse(&bytes).unwrap();
        assert_eq!(
            elf.arm_exidx_range(),
            Some(ElfRange {
                file_offset: 0xb0,
                vaddr: 0x10b0,
                size: 8
            })
        );
        assert_eq!(
            elf.eh_frame_hdr_range(),
            Some(ElfRange {
                file_offset: 0xa0,
                vaddr: 0x10a0,
                size: 16
            })
        );
        assert_eq!(
            elf.debug_frame_range(),
            Some(ElfRange {
                file_offset: 0x1b8,
                vaddr: 0,
                size: 8
            })
        );

        put_u16(&mut bytes, 44, 2); // Omit PT_ARM_EXIDX.
        let elf = Elf32File::parse(&bytes).unwrap();
        assert_eq!(
            elf.arm_exidx_range(),
            Some(ElfRange {
                file_offset: 0x1c0,
                vaddr: 0x11c0,
                size: 8
            })
        );
    }

    #[test]
    fn computes_elf32_load_bias_and_rejects_truncated_file_ranges() {
        let bytes = elf_fixture();
        let elf = Elf32File::parse(&bytes).unwrap();
        assert_eq!(
            elf.load_offset(0x7000_1000, 0, 0x7000_1034),
            Some(0x7000_0000)
        );
        assert_eq!(
            elf.runtime_load_bounds(0x7000_0000),
            Some((0x7000_1000, 0x7000_1120))
        );
        assert_eq!(elf.runtime_load_bounds(0xffff_ef00), None);

        let truncated = Elf32File::parse(&bytes[..0xb3]).unwrap();
        assert_eq!(truncated.arm_exidx_range(), None);
        assert_eq!(truncated.debug_frame_range(), None);
        assert!(Elf32File::parse(&bytes[..51]).is_none());
    }

    #[test]
    fn load_bounds_in_the_upper_half_and_with_a_negative_bias() {
        let mut bytes = elf_fixture();
        // System V gABI Ch. 5, Base Address: a mapping below the link address has a
        // negative bias, which wraps at 32 bits.
        for start in [0xf700_1000u32, 0x1000, 0xfffe_f000] {
            for vaddr in [0x1000, 0xf800_1000] {
                put_u32(&mut bytes, EHDR_SIZE + 8, vaddr);
                let elf = Elf32File::parse(&bytes).unwrap();
                let bias = elf.load_offset(start, 0, start + 0x34).unwrap();
                assert_eq!(bias, start.wrapping_sub(vaddr));
                assert_eq!(elf.runtime_load_bounds(bias), Some((start, start + 0x120)));
            }
        }
    }

    #[test]
    fn separate_debug_code_keeps_its_memory_extent() {
        // System V gABI Ch. 5, Elf32_Phdr. Code and data share offset
        // zero after objcopy removed the code from the separate file.
        let mut bytes = elf_fixture();
        put_u32(&mut bytes, EHDR_SIZE + 16, 0);
        let data = EHDR_SIZE + PHDR_SIZE;
        put_u32(&mut bytes, data, PT_LOAD);
        put_u32(&mut bytes, data + 4, 0);
        put_u32(&mut bytes, data + 8, 0x2000);
        put_u32(&mut bytes, data + 24, 4); // PF_R
        let elf = Elf32File::parse(&bytes).unwrap();
        assert_eq!(
            elf.load_offset(0x7000_1000, 0, 0x7000_1004),
            Some(0x7000_0000)
        );
    }

    #[test]
    fn compressed_debug_frame_is_not_handed_to_the_dwarf_reader() {
        // System V gABI Ch. 4: Elf32_Chdr is ch_type, ch_size, ch_addralign.
        let mut bytes = elf_fixture();
        let header = 0xc0 + 2 * 40;
        put_u32(&mut bytes, header + 8, crate::SHF_COMPRESSED as u32);
        // The eight-byte payload is shorter than a header; the flag alone must hide it.
        bytes[0x1b8..0x1bc].copy_from_slice(&crate::ELFCOMPRESS_ZLIB.to_le_bytes());
        let elf = Elf32File::parse(&bytes).unwrap();
        let section = elf.shdr(2).unwrap();
        assert_eq!(elf.section_name(&section), Some(b".debug_frame".as_slice()));
        assert_eq!(section.flags, crate::SHF_COMPRESSED as u32);
        assert_eq!(elf.debug_frame_range(), None);
    }
}
