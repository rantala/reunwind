// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

mod dynamic;
mod elf32;

pub use elf32::{Elf32File, Elf32Phdr, Elf32Shdr};
pub use reunwind_core::ByteOrder;
pub mod corefile;

/// ELF identification magic bytes `\x7fELF` (System V gABI, ELF Ch. 4, `EI_MAG0..EI_MAG3`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// 32-bit ELF object class `ELFCLASS32` (System V gABI, ELF Ch. 4, `e_ident[EI_CLASS] = 1`).
pub const ELFCLASS32: u8 = 1;

/// 64-bit ELF object class `ELFCLASS64` (System V gABI, ELF Ch. 4, `e_ident[EI_CLASS] = 2`).
pub const ELFCLASS64: u8 = 2;

/// Two's complement little-endian data encoding `ELFDATA2LSB` (System V gABI, ELF Ch. 4, `e_ident[EI_DATA] = 1`).
pub const ELFDATA2LSB: u8 = 1;

/// Big-endian ELF fields (System V gABI, ELF Ch. 4, `e_ident[EI_DATA]`).
pub const ELFDATA2MSB: u8 = 2;

/// Current ELF version `EV_CURRENT` (System V gABI, ELF Ch. 4, `1`).
pub const EV_CURRENT: u8 = 1;

/// Executable ELF file type `ET_EXEC` (System V gABI, ELF Ch. 4, `2`).
pub const ET_EXEC: u16 = 2;

/// Shared object / PIE ELF file type `ET_DYN` (System V gABI, ELF Ch. 4, `3`).
pub const ET_DYN: u16 = 3;

/// Loadable program segment `PT_LOAD` (System V gABI, ELF Ch. 5, `p_type = 1`).
pub const PT_LOAD: u32 = 1;

/// Dynamic linking information segment `PT_DYNAMIC` (System V gABI, ELF Ch. 5, `p_type = 2`).
pub const PT_DYNAMIC: u32 = 2;

/// Read DT_PLTGOT from Elf64_Dyn records in a PT_DYNAMIC segment
/// (System V gABI, Dynamic Section). Offsets are relative to the segment.
pub fn dynamic_pltgot(size: u64, read_word: impl FnMut(u64) -> Option<u64>) -> Option<u64> {
    dynamic_pltgot_sized::<8>(size, read_word)
}

/// Read DT_PLTGOT from Elf32_Dyn records in a PT_DYNAMIC segment
/// (System V gABI, Dynamic Section). Offsets are relative to the segment.
pub fn dynamic_pltgot32(size: u64, mut read_word: impl FnMut(u64) -> Option<u32>) -> Option<u32> {
    dynamic_pltgot_sized::<4>(size, |off| read_word(off).map(u64::from)).map(|got| got as u32)
}

fn dynamic_pltgot_sized<const WORD: u64>(
    size: u64,
    mut read_word: impl FnMut(u64) -> Option<u64>,
) -> Option<u64> {
    const DT_NULL: u64 = 0;
    const DT_PLTGOT: u64 = 3;
    let mut offset = 0;
    while size - offset >= 2 * WORD {
        match read_word(offset)? {
            DT_NULL => return None,
            DT_PLTGOT => return read_word(offset + WORD),
            _ => offset += 2 * WORD,
        }
    }
    None
}

/// Auxiliary information segment `PT_NOTE` (System V gABI, ELF Ch. 5, `p_type = 4`).
pub const PT_NOTE: u32 = 4;

/// Exception-handling frame header segment `PT_GNU_EH_FRAME` (LSB Core 5.0 §11.2, Table 11-1).
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

/// Arm exception index table segment `PT_ARM_EXIDX` (AAELF32, *Program Header*,
/// `0x70000001`), covering `.ARM.exidx`.
pub const PT_ARM_EXIDX: u32 = 0x7000_0001;

/// Executable segment flag `PF_X` (System V gABI, ELF Ch. 5, `0x1`).
pub const PF_X: u32 = 0x1;

/// Inactive section header `SHT_NULL` (System V gABI, ELF Ch. 4, `0`).
pub const SHT_NULL: u32 = 0;

/// Program-defined section `SHT_PROGBITS` (System V gABI, ELF Ch. 4, `1`).
pub const SHT_PROGBITS: u32 = 1;

/// Full symbol table section `SHT_SYMTAB` (System V gABI, ELF Ch. 4, `2`).
pub const SHT_SYMTAB: u32 = 2;

/// String table section `SHT_STRTAB` (System V gABI, ELF Ch. 4, `3`).
pub const SHT_STRTAB: u32 = 3;

/// Note section `SHT_NOTE` (System V gABI, ELF Ch. 4, `7`).
pub const SHT_NOTE: u32 = 7;

/// Section without file contents `SHT_NOBITS` (System V gABI, ELF Ch. 4, `8`).
pub const SHT_NOBITS: u32 = 8;

/// Dynamic linker symbol table section `SHT_DYNSYM` (System V gABI, ELF Ch. 4, `11`).
pub const SHT_DYNSYM: u32 = 11;

/// Extended symbol section index table `SHT_SYMTAB_SHNDX` (System V gABI, ELF Ch. 4, `18`).
pub const SHT_SYMTAB_SHNDX: u32 = 18;

/// GNU build ID note type `NT_GNU_BUILD_ID` in a `"GNU"` note (`elf(5)`, `3`; written by
/// `ld --build-id`, GDB Manual §18.3).
pub const NT_GNU_BUILD_ID: u32 = 3;

/// Owner name of GNU notes including its NUL terminator (`ELF_NOTE_GNU`, `elf(5)`).
const ELF_NOTE_GNU: &[u8] = b"GNU\0";

/// Allocated section flag `SHF_ALLOC` (System V gABI, ELF Ch. 4, `0x2`).
pub const SHF_ALLOC: u64 = 0x2;

/// Executable section flag `SHF_EXECINSTR` (System V gABI, ELF Ch. 4, `0x4`).
pub const SHF_EXECINSTR: u64 = 0x4;

/// Section contents begin with a compression header (`SHF_COMPRESSED`, System V gABI Ch. 4, `0x800`).
pub const SHF_COMPRESSED: u64 = 0x800;

/// Zlib compression in an `SHF_COMPRESSED` header (`ELFCOMPRESS_ZLIB`, System V gABI Ch. 4, `1`).
pub const ELFCOMPRESS_ZLIB: u32 = 1;
/// Zstandard compression in an `SHF_COMPRESSED` header (`ELFCOMPRESS_ZSTD`, ELF gABI 4.3 draft §3.7, Table 3.6).
pub const ELFCOMPRESS_ZSTD: u32 = 2;

/// Undefined section index `SHN_UNDEF` (System V gABI, ELF Ch. 4, `0`).
pub const SHN_UNDEF: u16 = 0;

/// Start of reserved section index range `SHN_LORESERVE` (System V gABI, ELF Ch. 4, `0xff00`).
pub const SHN_LORESERVE: u16 = 0xff00;

/// `e_machine` values with mapping symbols (AAELF32 and AAELF64, *ELF Header*;
/// RISC-V ELF psABI, *File Header*).
const EM_ARM: u16 = 40;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;

/// Absolute symbol section index `SHN_ABS` (System V gABI, ELF Ch. 4, `0xfff1`).
pub const SHN_ABS: u16 = 0xfff1;

/// Local symbol binding `STB_LOCAL` (System V gABI, ELF Ch. 4, `0`).
pub const STB_LOCAL: u8 = 0;

/// Global symbol binding `STB_GLOBAL` (System V gABI, ELF Ch. 4, `1`).
pub const STB_GLOBAL: u8 = 1;

/// Weak symbol binding `STB_WEAK` (System V gABI, ELF Ch. 4, `2`).
pub const STB_WEAK: u8 = 2;

/// GNU unique symbol binding `STB_GNU_UNIQUE` (GNU ELF extension, `10`).
pub const STB_GNU_UNIQUE: u8 = 10;

/// Unspecified symbol type `STT_NOTYPE` (System V gABI, ELF Ch. 4, `0`).
pub const STT_NOTYPE: u8 = 0;

/// Executable code symbol type `STT_FUNC` (System V gABI, ELF Ch. 4, `2`).
pub const STT_FUNC: u8 = 2;

/// GNU indirect function symbol type `STT_GNU_IFUNC` (GNU ELF extension, `10`).
pub const STT_GNU_IFUNC: u8 = 10;

/// Size of `Elf64_Ehdr` in bytes (System V gABI, ELF Ch. 4, `64`).
pub const ELF64_EHDR_SIZE: usize = 64;

/// Standard size of `Elf64_Phdr` in bytes (System V gABI, ELF Ch. 5, `56`).
pub const ELF64_PHDR_SIZE: usize = 56;

/// Standard size of `Elf64_Shdr` in bytes (System V gABI, ELF Ch. 4, `64`).
pub const ELF64_SHDR_SIZE: usize = 64;

/// Standard size of `Elf64_Sym` in bytes (System V gABI, ELF Ch. 4, `24`).
pub const ELF64_SYM_SIZE: usize = 24;

/// Parsed 64-bit little-endian ELF file header (`Elf64_Ehdr`, System V gABI Ch. 4).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Elf64Header {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// Parsed 64-bit ELF program header (`Elf64_Phdr`, System V gABI Ch. 5).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl Elf64Phdr {
    /// Decode one program header (System V gABI Ch. 5), including from
    /// a live image whose complete file is unavailable.
    pub fn parse(entry: &[u8], order: ByteOrder) -> Option<Self> {
        Some(Self {
            p_type: order.u32(entry, 0)?,
            p_flags: order.u32(entry, 4)?,
            p_offset: order.u64(entry, 8)?,
            p_vaddr: order.u64(entry, 16)?,
            p_paddr: order.u64(entry, 24)?,
            p_filesz: order.u64(entry, 32)?,
            p_memsz: order.u64(entry, 40)?,
            p_align: order.u64(entry, 48)?,
        })
    }
}

/// Parsed 64-bit ELF section header (`Elf64_Shdr`, System V gABI Ch. 4).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Elf64Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

/// Parsed ELF symbol table entry with 64-bit value and size (`Elf64_Sym` fields,
/// System V gABI Ch. 4).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Elf64Sym {
    /// Extract the symbol binding (`ELF32_ST_BIND` and `ELF64_ST_BIND`, System V gABI, ELF Ch. 4).
    #[inline]
    pub const fn sym_bind(self) -> u8 {
        self.st_info >> 4
    }

    /// Extract the symbol type (`ELF32_ST_TYPE` and `ELF64_ST_TYPE`, System V gABI, ELF Ch. 4).
    #[inline]
    pub const fn sym_type(self) -> u8 {
        self.st_info & 0x0f
    }
}

/// Result of resolving an instruction pointer against an ELF symbol table.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SymbolMatch<'a> {
    /// Symbol name bytes without trailing NUL.
    pub name: &'a [u8],
    /// Byte offset of the queried address from the start of the symbol (`ip - sym_addr`).
    pub offset: u64,
    /// Link-time virtual address of the symbol (`st_value`).
    pub st_value: u64,
    /// Symbol size in bytes (`st_size`, may be `0` for unsized assembly labels).
    pub st_size: u64,
}

/// Parsed `.gnu_debuglink` section payload (GDB Manual §18.3, *Debugging Information in
/// Separate Files*).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GnuDebugLink<'a> {
    /// Separate debuginfo filename (basename without directory separators).
    pub filename: &'a [u8],
    /// Expected IEEE 802.3 CRC32 checksum of the separate debuginfo file.
    pub crc32: u32,
}

/// How the data of a [`CompressedSection`] is encoded.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Compression {
    /// A zlib stream (RFC 1950).
    Zlib,
    /// Zstandard frames (RFC 8878).
    Zstd,
}

/// The contents of a compressed section (System V gABI Ch. 4, Compression Header).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CompressedSection<'a> {
    /// The encoding of `data`.
    pub format: Compression,
    /// The compressed bytes, without the header.
    pub data: &'a [u8],
    /// Size of the uncompressed contents that the file states.
    pub size: u64,
}

/// Split the bytes of an `SHF_COMPRESSED` section of a file with `word`-byte addresses.
fn parse_compressed(
    order: ByteOrder,
    word: usize,
    section: &[u8],
) -> Option<CompressedSection<'_>> {
    // System V gABI Ch. 4: Elf64_Chdr has a reserved word after ch_type, and both classes end
    // with ch_size and ch_addralign.
    let format = match order.u32(section, 0)? {
        ELFCOMPRESS_ZLIB => Compression::Zlib,
        ELFCOMPRESS_ZSTD => Compression::Zstd,
        _ => return None,
    };
    let size = order.unsigned(section.get(word..2 * word)?)?;
    let data = section.get(3 * word..)?;
    Some(CompressedSection { format, data, size })
}

/// Split the bytes of a GNU `.zdebug_*` section, which begin with "ZLIB" and the big-endian
/// uncompressed size (GNU binutils, objcopy `--compress-debug-sections=zlib-gnu`).
fn parse_zdebug(section: &[u8]) -> Option<CompressedSection<'_>> {
    let rest = section.strip_prefix(b"ZLIB")?;
    let size = ByteOrder::Big.u64(rest, 0)?;
    let data = rest.get(size_of::<u64>()..)?;
    Some(CompressedSection {
        format: Compression::Zlib,
        data,
        size,
    })
}

/// Parse a debuglink payload according to GDB Manual §18.3.
fn parse_gnu_debuglink(order: ByteOrder, section: &[u8]) -> Option<GnuDebugLink<'_>> {
    let filename = read_cstr(section, 0)?;
    if filename.is_empty() || filename.contains(&b'/') || filename == b".." || filename == b"." {
        return None;
    }
    // Pad after trailing NUL up to next 4-byte boundary before the 4-byte CRC32.
    let crc_off = filename.len().checked_add(4)? & !3;
    let crc32 = order.u32(section, crc_off)?;
    Some(GnuDebugLink { filename, crc32 })
}

/// Reflected generator polynomial of the IEEE 802.3 CRC32 (RFC 1952 §8).
const CRC32_POLY: u32 = 0xedb8_8320;

/// `CRC32_TABLES[k][b]` is the CRC register contribution of byte `b` followed by `k` zero
/// bytes, so eight input bytes can be folded in per step, one table lookup each.
static CRC32_TABLES: [[u32; 256]; 8] = crc32_tables();

const fn crc32_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut b = 0;
    while b < 256 {
        let mut crc = b as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (CRC32_POLY & (crc & 1).wrapping_neg());
            bit += 1;
        }
        tables[0][b] = crc;
        b += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut b = 0;
        while b < 256 {
            let prev = tables[k - 1][b];
            tables[k][b] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            b += 1;
        }
        k += 1;
    }
    tables
}

/// Compute the IEEE 802.3 CRC32 checksum used by `.gnu_debuglink`
/// (GDB Manual §18.3 / RFC 1952 §8, reflected polynomial `0xedb8_8320`).
pub fn gnu_debuglink_crc32(bytes: &[u8]) -> u32 {
    let t = &CRC32_TABLES;
    let mut crc = !0u32;
    let (words, tail) = bytes.as_chunks::<8>();
    for &[b0, b1, b2, b3, b4, b5, b6, b7] in words {
        let lo = crc ^ u32::from_le_bytes([b0, b1, b2, b3]);
        let hi = u32::from_le_bytes([b4, b5, b6, b7]);
        crc = t[7][(lo & 0xff) as usize]
            ^ t[6][(lo >> 8 & 0xff) as usize]
            ^ t[5][(lo >> 16 & 0xff) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][(hi & 0xff) as usize]
            ^ t[2][(hi >> 8 & 0xff) as usize]
            ^ t[1][(hi >> 16 & 0xff) as usize]
            ^ t[0][(hi >> 24) as usize];
    }
    for &b in tail {
        crc = (crc >> 8) ^ t[0][((crc ^ u32::from(b)) & 0xff) as usize];
    }
    !crc
}

/// `.debug_frame` or `.zdebug_frame` section discovered in a single header pass.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ElfDebugFrame<'a> {
    /// Uncompressed `.debug_frame` section range within the file.
    Uncompressed(ElfRange),
    /// Compressed `SHF_COMPRESSED` `.debug_frame` or GNU `.zdebug_frame` section payload.
    Compressed(CompressedSection<'a>),
}

/// File and virtual-address range of an ELF section or segment.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ElfRange {
    /// Offset from start of ELF file image.
    pub file_offset: u64,
    /// Link-time virtual address (`sh_addr` or `p_vaddr`; `0` for non-alloc sections like `.debug_frame`).
    pub vaddr: u64,
    /// Byte length in the ELF file (`sh_size` or `p_filesz`).
    pub size: u64,
}

/// Zero-copy, bounds-checked 64-bit ELF image reader.
#[derive(Copy, Clone, Debug)]
pub struct Elf64File<'a> {
    data: &'a [u8],
    hdr: Elf64Header,
    byte_order: ByteOrder,
    /// Resolved program-header count (extended numbering applied, System V gABI Ch. 4).
    phnum: usize,
    /// Resolved section-header count (extended numbering applied).
    shnum: usize,
    /// Resolved section-header string table index (extended numbering applied).
    shstrndx: usize,
    /// Declared program-header count before clamping to the readable image
    /// (extended numbering applied, System V gABI Ch. 4-5).
    declared_phnum: usize,
    /// Declared section-header count before clamping to the readable image
    /// (extended numbering applied, System V gABI Ch. 4-5).
    declared_shnum: usize,
}

/// Extended program-header count (`PN_XNUM`, System V gABI Ch. 5): the true count is
/// section header 0's `sh_info`.
const PN_XNUM: u16 = 0xffff;
/// Extended section index (`SHN_XINDEX`, System V gABI Ch. 4): the true index is
/// section header 0's `sh_link`.
const SHN_XINDEX: u16 = 0xffff;

fn readable_header_count(image_len: usize, offset: u64, stride: usize, entry_size: usize) -> usize {
    if offset == 0 || stride < entry_size {
        return 0;
    }
    usize::try_from(offset)
        .ok()
        .and_then(|offset| image_len.checked_sub(offset))
        .and_then(|remaining| remaining.checked_sub(entry_size))
        .map_or(0, |remaining| 1 + remaining / stride)
}

/// Scan an ELF note area for a non-empty `"GNU"` [`NT_GNU_BUILD_ID`] descriptor.
///
/// Each entry holds `namesz`, `descsz` and `type` as 32-bit words, then the name and the
/// descriptor. The descriptor and next entry start at aligned offsets (System V
/// gABI, ELF Ch. 5, *Note Section*). Follow the container alignment (Linux ABI,
/// *Alignment of Note Sections*) with the four-byte minimum used by GNU
/// readelf and GDB, even when the file declares a smaller alignment.
fn find_gnu_build_id(order: ByteOrder, notes: &[u8], align: u64) -> Option<&[u8]> {
    let pad = match align {
        0..=3 => 4,
        n if n.is_power_of_two() => usize::try_from(n).ok()?,
        _ => return None,
    };
    let padded = |n: usize| n.checked_add(pad - 1).map(|v| v & !(pad - 1));
    let mut off = 0usize;
    loop {
        let namesz = usize::try_from(order.u32(notes, off)?).ok()?;
        let descsz = usize::try_from(order.u32(notes, off.checked_add(4)?)?).ok()?;
        let n_type = order.u32(notes, off.checked_add(8)?)?;
        let name_off = off.checked_add(12)?;
        let name_end = name_off.checked_add(namesz)?;
        let desc_off = padded(name_end)?;
        let name = notes.get(name_off..name_end)?;
        let desc = notes.get(desc_off..desc_off.checked_add(descsz)?)?;
        if n_type == NT_GNU_BUILD_ID && name == ELF_NOTE_GNU && !desc.is_empty() {
            return Some(desc);
        }
        off = padded(desc_off.checked_add(descsz)?)?;
    }
}

/// Read a NUL-terminated string from `strtab` starting at `offset`.
fn read_cstr(strtab: &[u8], offset: usize) -> Option<&[u8]> {
    let tail = strtab.get(offset..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

/// Whether the NUL-terminated string at `offset` in `strtab` equals `expected`.
/// Inspects only `expected.len() + 1` bytes so a long string-table suffix does not cause
/// repeated linear scans.
fn cstr_eq(strtab: &[u8], offset: usize, expected: &[u8]) -> bool {
    if expected.contains(&0) {
        return false;
    }
    let Some(tail) = strtab.get(offset..) else {
        return false;
    };
    tail.get(..expected.len()) == Some(expected) && tail.get(expected.len()) == Some(&0)
}

/// String table paired with its last NUL byte offset so non-empty NUL-terminated name checks
/// run in O(1) per symbol without rescanning a shared tail on every improving candidate.
#[derive(Clone, Copy)]
struct StringTable<'a> {
    bytes: &'a [u8],
    last_nul: Option<usize>,
}

impl<'a> StringTable<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            last_nul: bytes.iter().rposition(|&b| b == 0),
        }
    }

    fn len(self) -> usize {
        self.bytes.len()
    }

    /// Return the table offset and up to 4 bytes of a non-empty, NUL-terminated name at
    /// `st_name` (enough to classify mapping symbols in O(1)).
    fn nonempty_prefix(self, st_name: u32) -> Option<(usize, &'a [u8])> {
        let last_nul = self.last_nul?;
        let offset = usize::try_from(st_name).ok()?;
        if offset >= last_nul {
            return None;
        }
        let tail = &self.bytes[offset..];
        if tail.first() == Some(&0) {
            return None;
        }
        let head = &tail[..tail.len().min(4)];
        let len = head.iter().position(|&b| b == 0).unwrap_or(head.len());
        Some((offset, &head[..len]))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SectionScope {
    /// No allocated section headers are available to bound unsized symbols.
    Unknown,
    /// Section headers are present, and the queried address falls outside every section.
    Gap,
    /// Section headers are present, and the queried address falls inside this section index.
    InSection(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SymbolSection {
    /// Regular (or resolved `SHN_XINDEX`) section index.
    Regular(usize),
    /// `SHN_ABS`: relocation does not change the value (System V gABI Ch. 4).
    Absolute,
    /// Other reserved section index (`SHN_LORESERVE..=SHN_HIRESERVE`, or unresolved `SHN_XINDEX`).
    Reserved,
}

fn resolve_symbol_section(
    sym_shndx: u16,
    sym_idx: usize,
    shndx_table: Option<&[u8]>,
    order: ByteOrder,
) -> Option<SymbolSection> {
    if sym_shndx == SHN_UNDEF {
        return None;
    }
    if sym_shndx == SHN_XINDEX {
        if let Some(table) = shndx_table
            && let Some(off) = sym_idx.checked_mul(4)
            && let Some(ext) = order.u32(table, off)
        {
            if ext == 0 {
                return None;
            }
            if let Ok(sec) = usize::try_from(ext) {
                return Some(SymbolSection::Regular(sec));
            }
        }
        return Some(SymbolSection::Reserved);
    }
    if sym_shndx == SHN_ABS {
        Some(SymbolSection::Absolute)
    } else if sym_shndx >= SHN_LORESERVE {
        Some(SymbolSection::Reserved)
    } else {
        Some(SymbolSection::Regular(usize::from(sym_shndx)))
    }
}

#[derive(Clone, Copy)]
struct CandidateRank {
    offset: u64,
    type_rank: u8,
    st_size: u64,
    bind_rank: u8,
}

impl CandidateRank {
    fn beats(&self, other: &Self) -> bool {
        // DEVIATION(elf-symbol-ranking, SysV gABI Ch. 4): On equal-offset matches, prefer
        // explicit function types, tighter `st_size`, and stronger ELF binding
        // (`STB_GLOBAL`/`STB_GNU_UNIQUE > STB_WEAK > STB_LOCAL`), and bound unsized labels
        // to their own allocated section (excluding inter-section gaps), exact reserved-index
        // matches (`st_shndx >= SHN_LORESERVE` without a resolved `SHT_SYMTAB_SHNDX` entry),
        // and addresses at or after preceding sized symbols in that section (`min_label`).
        // An unsized label at the queried address itself matches even inside an unnamed function.
        // Interop impact: because ELF places all `STB_LOCAL` entries before global and weak
        // entries in `.symtab`, pinned libunwind reports internal aliases such as glibc's
        // `__GI___kill` where reunwind reports the public symbol (`kill`) at the same
        // offset; and an IP in an inter-section gap or past a sized function returns no name
        // where pinned libunwind returns a preceding unsized label.
        // Why: Upstream's symbol lookup only updates on strictly smaller distance
        // (commit a35ff787, commit ca855cb4), so local aliases earlier in `.symtab` win
        // equal-offset ties and unsized labels can extend across gaps or past sized functions.

        // Ranking policy (following elfutils's `dwfl_module_addrsym`): prefer closer start
        // address, explicit function type, tighter size, then stronger binding. True ties keep
        // the first candidate so `.symtab` stays ahead of `.dynsym`.
        (
            self.offset,
            core::cmp::Reverse(self.type_rank),
            self.st_size,
            core::cmp::Reverse(self.bind_rank),
        ) < (
            other.offset,
            core::cmp::Reverse(other.type_rank),
            other.st_size,
            core::cmp::Reverse(other.bind_rank),
        )
    }
}

#[derive(Clone, Copy)]
struct SymbolCandidate<'a> {
    strtab: &'a [u8],
    name_offset: usize,
    offset: u64,
    st_value: u64,
    st_size: u64,
    address: u64,
    rank: CandidateRank,
}

/// Whether `name` marks a run of instructions or data rather than a procedure.
/// AAELF32 and AAELF64, *Mapping symbols*: `$a`, `$t`, `$x` and `$d`, each with
/// an optional `.suffix`. RISC-V ELF psABI, *Mapping Symbol*: `$x` can also
/// name an ISA, as in `$xrv64gc`.
fn is_mapping_symbol(machine: u16, sym: &Elf64Sym, name: &[u8]) -> bool {
    if sym.sym_type() != STT_NOTYPE || sym.sym_bind() != STB_LOCAL || sym.st_size != 0 {
        return false;
    }
    let [b'$', class, suffix @ ..] = name else {
        return false;
    };
    let plain = matches!(suffix, [] | [b'.', ..]);
    match machine {
        EM_ARM => matches!(class, b'a' | b't' | b'd') && plain,
        EM_AARCH64 => matches!(class, b'x' | b'd') && plain,
        EM_RISCV => {
            *class == b'd' && plain || *class == b'x' && (plain || suffix.starts_with(b"rv"))
        }
        _ => false,
    }
}

struct SymbolLookup<'a> {
    /// Runtime address, for symbols that the load bias does not move.
    ip: u64,
    machine: u16,
    /// Report offsets from `st_value`, including the AAELF32 Thumb bit.
    tagged_offsets: bool,
    vaddr: u64,
    section_scope: SectionScope,
    /// Whether that section starts at link-time address zero.
    zero_based: bool,
    min_label: u64,
    best_sized: Option<SymbolCandidate<'a>>,
    best_unsized: Option<SymbolCandidate<'a>>,
}

impl<'a> SymbolLookup<'a> {
    fn new(
        ip: u64,
        vaddr: u64,
        machine: u16,
        section_scope: SectionScope,
        zero_based: bool,
    ) -> Self {
        Self {
            zero_based,
            ip,
            machine,
            tagged_offsets: false,
            vaddr,
            section_scope,
            min_label: 0,
            best_sized: None,
            best_unsized: None,
        }
    }

    fn consider(
        &mut self,
        sym: Elf64Sym,
        section: SymbolSection,
        address: u64,
        strtab: StringTable<'a>,
    ) {
        // System V gABI Ch. 4. Zero is an ordinary link-time address when the
        // symbol's own section starts there and holds the PC. Without that
        // evidence an unsized or reserved zero value is a placeholder.
        if address == 0 {
            let defined = match (section, self.section_scope) {
                (SymbolSection::Regular(sec), SectionScope::InSection(ip_sec)) => {
                    sec == ip_sec && self.zero_based
                }
                (SymbolSection::Regular(_), SectionScope::Unknown) => sym.st_size > 0,
                _ => false,
            };
            if !defined {
                return;
            }
        }
        let type_rank = match sym.sym_type() {
            STT_FUNC | STT_GNU_IFUNC => 2,
            STT_NOTYPE => 1,
            _ => return,
        };
        let origin = if section == SymbolSection::Absolute {
            self.ip
        } else {
            self.vaddr
        };
        let Some(offset) = origin.checked_sub(address) else {
            return;
        };
        // DEVIATION(elf-symbol-ranking, SysV gABI Ch. 4): Match reserved section indices
        // (`SHN_LORESERVE..=SHN_HIRESERVE` without a resolved `SHT_SYMTAB_SHNDX` entry)
        // only on exact address equality.
        if !matches!(section, SymbolSection::Regular(_)) && offset != 0 {
            return;
        }
        // System V gABI, ELF Ch. 4 defines `STB_LOCAL`/`STB_GLOBAL`/`STB_WEAK` (and GNU adds
        // `STB_GNU_UNIQUE`); our tie-breaking policy ranks global/unique > weak > local.
        let bind_rank = match sym.sym_bind() {
            STB_GLOBAL | STB_GNU_UNIQUE => 3,
            STB_WEAK => 2,
            STB_LOCAL => 1,
            _ => 0,
        };

        let best = if sym.st_size > 0 {
            if let SymbolSection::Regular(sec) = section {
                // DEVIATION(elf-symbol-ranking, SysV gABI Ch. 4): Track the highest exclusive
                // upper bound across sized symbols in the active section (or globally when no
                // allocated sections are known) so earlier unsized labels cannot shadow past
                // a sized function's end, including unnamed (`st_name == 0`) sized functions.
                let bounds_scope = match self.section_scope {
                    SectionScope::InSection(ip_sec) => sec == ip_sec,
                    SectionScope::Unknown => true,
                    SectionScope::Gap => false,
                };
                if bounds_scope && usize::try_from(sym.st_name).is_ok_and(|off| off < strtab.len())
                {
                    let end = address.saturating_add(sym.st_size);
                    if end > self.min_label {
                        self.min_label = end;
                    }
                }
            }
            if offset >= sym.st_size {
                return;
            }
            &mut self.best_sized
        } else {
            // DEVIATION(elf-symbol-ranking, SysV gABI Ch. 4): Bound unsized regular-section
            // symbols to their own allocated section and reject inter-section gaps.
            if let SymbolSection::Regular(sec) = section {
                match self.section_scope {
                    SectionScope::Unknown => {}
                    SectionScope::Gap => return,
                    SectionScope::InSection(ip_sec) if sec != ip_sec => return,
                    SectionScope::InSection(_) => {}
                }
            }
            &mut self.best_unsized
        };

        let rank = CandidateRank {
            offset,
            type_rank,
            st_size: sym.st_size,
            bind_rank,
        };
        if best.is_some_and(|current| !rank.beats(&current.rank)) {
            return;
        }
        let Some((name_offset, prefix)) = strtab.nonempty_prefix(sym.st_name) else {
            return;
        };
        if is_mapping_symbol(self.machine, &sym, prefix) {
            return;
        }
        *best = Some(SymbolCandidate {
            strtab: strtab.bytes,
            name_offset,
            offset: if self.tagged_offsets {
                // The first instruction precedes a Thumb symbol's value.
                offset.saturating_sub(sym.st_value.saturating_sub(address))
            } else {
                offset
            },
            st_value: sym.st_value,
            st_size: sym.st_size,
            address,
            rank,
        });
    }

    fn finish(self) -> Option<SymbolMatch<'a>> {
        self.best_sized
            .or_else(|| {
                self.best_unsized
                    .filter(|best| best.rank.offset == 0 || best.address >= self.min_label)
            })
            .and_then(|candidate| {
                let name = read_cstr(candidate.strtab, candidate.name_offset)?;
                Some(SymbolMatch {
                    name,
                    offset: candidate.offset,
                    st_value: candidate.st_value,
                    st_size: candidate.st_size,
                })
            })
    }
}

#[derive(Clone, Copy)]
struct LoadSegment {
    file_offset: u64,
    vaddr: u64,
    file_size: u64,
    mem_size: u64,
    flags: u32,
}

fn load_offset_for_segment(
    segments: impl Iterator<Item = LoadSegment>,
    segbase: u64,
    mapoff: u64,
    ip: u64,
) -> Option<u64> {
    // Kernels map whole pages of up to 64 KiB (Linux arch/arm64/Kconfig, "Page size").
    const LARGE_PAGE: u64 = 0x10000;
    let ip_off = ip.checked_sub(segbase).and_then(|d| d.checked_add(mapoff));
    // The first segment of the lowest rank wins.
    let mut best: Option<(u8, LoadSegment)> = None;

    for phdr in segments {
        // An end past `u64::MAX` is a malformed segment: it holds nothing.
        let file_end = phdr.file_offset.checked_add(phdr.file_size);
        let exec = phdr.flags & PF_X != 0;
        let covers = |end: Option<u64>| {
            ip_off.is_some_and(|off| phdr.file_offset <= off && end.is_some_and(|end| off < end))
        };
        let rank = if exec && covers(file_end) {
            0
        } else if exec && phdr.file_size != 0 && ip_off.is_some() && ip_off == file_end {
            1
        } else if exec && phdr.file_size == 0 && covers(phdr.file_offset.checked_add(phdr.mem_size))
        {
            // GDB Manual §18.3, System V gABI Ch. 5. In separate debuginfo
            // objcopy can empty the executable PT_LOAD and reuse its offset
            // for a read-only segment. The code retains its memory extent.
            2
        } else if covers(file_end) {
            3
        } else if phdr.file_offset == mapoff {
            4
        } else if phdr.file_offset & !0xfff <= mapoff && file_end.is_some_and(|end| mapoff < end) {
            5
        } else if phdr.file_offset & !(LARGE_PAGE - 1) <= mapoff
            && file_end.is_some_and(|end| mapoff < end)
        {
            6
        } else {
            7
        };
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, phdr));
        }
        if rank == 0 {
            break;
        }
    }

    let (_, phdr) = best?;
    // Within a PT_LOAD segment, (vaddr - offset) is invariant, so the ELF vaddr
    // corresponding to file offset `mapoff` is `p_vaddr - p_offset + mapoff`.
    let vaddr_at_mapoff = phdr
        .vaddr
        .wrapping_sub(phdr.file_offset)
        .wrapping_add(mapoff);
    Some(segbase.wrapping_sub(vaddr_at_mapoff))
}

impl Elf64Header {
    /// Decode an in-memory header without requiring a mapped section table.
    /// PN_XNUM needs section zero. Only the file reader can resolve it.
    pub fn parse_live(data: &[u8]) -> Option<(Self, ByteOrder)> {
        let (hdr, order) = Self::parse_raw(data)?;
        (hdr.e_phnum != PN_XNUM).then_some((hdr, order))
    }

    fn parse_raw(data: &[u8]) -> Option<(Self, ByteOrder)> {
        if data.len() < ELF64_EHDR_SIZE {
            return None;
        }
        if data[0..4] != ELF_MAGIC || data[4] != ELFCLASS64 || data[6] != EV_CURRENT {
            return None;
        }
        let order = match data[5] {
            ELFDATA2LSB => ByteOrder::Little,
            ELFDATA2MSB => ByteOrder::Big,
            _ => return None,
        };
        let hdr = Elf64Header {
            e_type: order.u16(data, 16)?,
            e_machine: order.u16(data, 18)?,
            e_version: order.u32(data, 20)?,
            e_entry: order.u64(data, 24)?,
            e_phoff: order.u64(data, 32)?,
            e_shoff: order.u64(data, 40)?,
            e_flags: order.u32(data, 48)?,
            e_ehsize: order.u16(data, 52)?,
            e_phentsize: order.u16(data, 54)?,
            e_phnum: order.u16(data, 56)?,
            e_shentsize: order.u16(data, 58)?,
            e_shnum: order.u16(data, 60)?,
            e_shstrndx: order.u16(data, 62)?,
        };
        Some((hdr, order))
    }
}

impl<'a> Elf64File<'a> {
    /// Validate and parse an ELF64 image from `data`.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (hdr, order) = Elf64Header::parse_raw(data)?;
        // Extended numbering (System V gABI Ch. 4–5): section zero stores
        // the section count, string table index and program header count.
        // Section 0 is probed best-effort: a truncated image without extended
        // numbering must still parse (its header reads fail individually).
        // When extended numbering is declared, section 0 is required; live
        // headers without section tables use `Elf64Header::parse_live`.
        // See docs/intended-behaviour.md.
        let sec0 = (hdr.e_shoff != 0 && usize::from(hdr.e_shentsize) >= ELF64_SHDR_SIZE)
            .then(|| {
                let base = usize::try_from(hdr.e_shoff).ok()?;
                let entry = data.get(base..)?.get(..ELF64_SHDR_SIZE)?;
                Some((
                    order.u64(entry, 32)?,
                    order.u32(entry, 40)?,
                    order.u32(entry, 44)?,
                ))
            })
            .flatten();
        let phnum = if hdr.e_phnum == PN_XNUM {
            usize::try_from(sec0?.2).ok()?
        } else {
            usize::from(hdr.e_phnum)
        };
        let shnum = if hdr.e_shnum == 0 && hdr.e_shoff != 0 {
            usize::try_from(sec0?.0).unwrap_or(usize::MAX)
        } else {
            usize::from(hdr.e_shnum)
        };
        let shstrndx = if hdr.e_shstrndx == SHN_XINDEX {
            usize::try_from(sec0?.1).ok()?
        } else {
            usize::from(hdr.e_shstrndx)
        };
        Some(Self {
            data,
            hdr,
            byte_order: order,
            phnum: phnum.min(readable_header_count(
                data.len(),
                hdr.e_phoff,
                usize::from(hdr.e_phentsize),
                ELF64_PHDR_SIZE,
            )),
            shnum: shnum.min(readable_header_count(
                data.len(),
                hdr.e_shoff,
                usize::from(hdr.e_shentsize),
                ELF64_SHDR_SIZE,
            )),
            shstrndx,
            declared_phnum: phnum,
            declared_shnum: shnum,
        })
    }

    /// Byte order declared by this image's EI_DATA field.
    pub const fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    /// Underlying ELF bytes.
    #[inline]
    pub const fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Link-time GOT address from the ELF file's dynamic segment (System V gABI, DT_PLTGOT).
    pub fn pltgot(&self) -> Option<u64> {
        let ph = self.program_headers().find(|ph| ph.p_type == PT_DYNAMIC)?;
        let start = usize::try_from(ph.p_offset).ok()?;
        let end = usize::try_from(ph.p_offset.checked_add(ph.p_filesz)?).ok()?;
        let bytes = self.data.get(start..end)?;
        dynamic_pltgot(ph.p_filesz, |offset| {
            self.byte_order.u64(bytes, offset as usize)
        })
    }

    /// Parsed ELF file header.
    #[inline]
    pub const fn header(&self) -> Elf64Header {
        self.hdr
    }

    /// Number of program headers declared by the ELF file header, with
    /// extended numbering resolved from section header 0 (`PN_XNUM`,
    /// System V gABI Ch. 5). This is the count GNU `readelf -h` prints.
    /// It may exceed the headers readable in a truncated image, which
    /// [`Self::program_headers`] stays bounded by.
    pub const fn program_header_count(&self) -> usize {
        self.declared_phnum
    }

    /// Number of section headers declared by the ELF file header, with
    /// extended numbering resolved from section header 0 (System V gABI
    /// Ch. 4). This is the count GNU `readelf -h` prints for a
    /// well-formed image. It may exceed the headers readable in a
    /// truncated image, which [`Self::section_headers`] stays bounded
    /// by. A malformed count that does not fit in `usize` saturates at
    /// `usize::MAX`.
    pub const fn section_header_count(&self) -> usize {
        self.declared_shnum
    }

    /// Read program header at index `idx`.
    pub fn phdr(&self, idx: usize) -> Option<Elf64Phdr> {
        if idx >= self.phnum
            || usize::from(self.hdr.e_phentsize) < ELF64_PHDR_SIZE
            || self.hdr.e_phoff == 0
        {
            return None;
        }
        let base = usize::try_from(self.hdr.e_phoff).ok()?;
        let off = base.checked_add(idx.checked_mul(usize::from(self.hdr.e_phentsize))?)?;
        let entry = self.data.get(off..)?.get(..ELF64_PHDR_SIZE)?;
        Elf64Phdr::parse(entry, self.byte_order)
    }

    /// Iterate over all valid program headers.
    pub fn program_headers(&self) -> impl Iterator<Item = Elf64Phdr> + '_ {
        (0..self.phnum).filter_map(|i| self.phdr(i))
    }

    /// Read section header at index `idx`.
    pub fn shdr(&self, idx: usize) -> Option<Elf64Shdr> {
        if idx >= self.shnum
            || usize::from(self.hdr.e_shentsize) < ELF64_SHDR_SIZE
            || self.hdr.e_shoff == 0
        {
            return None;
        }
        let base = usize::try_from(self.hdr.e_shoff).ok()?;
        let off = base.checked_add(idx.checked_mul(usize::from(self.hdr.e_shentsize))?)?;
        let entry = self.data.get(off..)?.get(..ELF64_SHDR_SIZE)?;
        Some(Elf64Shdr {
            sh_name: self.byte_order.u32(entry, 0)?,
            sh_type: self.byte_order.u32(entry, 4)?,
            sh_flags: self.byte_order.u64(entry, 8)?,
            sh_addr: self.byte_order.u64(entry, 16)?,
            sh_offset: self.byte_order.u64(entry, 24)?,
            sh_size: self.byte_order.u64(entry, 32)?,
            sh_link: self.byte_order.u32(entry, 40)?,
            sh_info: self.byte_order.u32(entry, 44)?,
            sh_addralign: self.byte_order.u64(entry, 48)?,
            sh_entsize: self.byte_order.u64(entry, 56)?,
        })
    }

    /// Iterate over all valid section headers.
    pub fn section_headers(&self) -> impl Iterator<Item = Elf64Shdr> + '_ {
        (0..self.shnum).filter_map(|i| self.shdr(i))
    }

    /// Slice the file bytes belonging to section `shdr`.
    ///
    /// `SHT_NOBITS` sections occupy no file space even when `sh_size` is non-zero (System V
    /// gABI, ELF Ch. 4). Separate debug files turn every allocated section into one, so
    /// their `sh_offset` must not be read.
    pub fn section_bytes(&self, shdr: &Elf64Shdr) -> Option<&'a [u8]> {
        if shdr.sh_type == SHT_NULL || shdr.sh_type == SHT_NOBITS {
            return None;
        }
        let start = usize::try_from(shdr.sh_offset).ok()?;
        let len = usize::try_from(shdr.sh_size).ok()?;
        let end = start.checked_add(len)?;
        self.data.get(start..end)
    }

    /// Return nonempty file bytes that are mapped at the section's address.
    /// System V gABI Ch. 4–5. SHF_ALLOC alone does not establish that a
    /// PT_LOAD covers the same bytes in both the file and memory.
    pub fn loaded_section_bytes(&self, shdr: &Elf64Shdr) -> Option<&'a [u8]> {
        if shdr.sh_flags & SHF_ALLOC == 0 || shdr.sh_size == 0 {
            return None;
        }
        let bytes = self.section_bytes(shdr)?;
        shdr.sh_addr.checked_add(shdr.sh_size)?;
        self.program_headers()
            .any(|ph| {
                ph.p_type == PT_LOAD
                    && shdr
                        .sh_offset
                        .checked_sub(ph.p_offset)
                        .is_some_and(|delta| {
                            ph.p_vaddr.checked_add(delta) == Some(shdr.sh_addr)
                                && delta
                                    .checked_add(shdr.sh_size)
                                    .is_some_and(|end| end <= ph.p_filesz && end <= ph.p_memsz)
                        })
            })
            .then_some(bytes)
    }

    /// Return the section-header string table bytes (`.shstrtab`).
    fn shstrtab(&self) -> Option<&'a [u8]> {
        let shstr = self.shdr(self.shstrndx)?;
        if shstr.sh_type != SHT_STRTAB {
            return None;
        }
        self.section_bytes(&shstr)
    }

    /// Return the name of section `shdr` from `.shstrtab`.
    pub fn section_name(&self, shdr: &Elf64Shdr) -> Option<&'a [u8]> {
        let strtab = self.shstrtab()?;
        read_cstr(strtab, usize::try_from(shdr.sh_name).ok()?)
    }

    /// Iterate over the active section headers named `name`. An `SHT_NULL`
    /// header is inactive and its other members are undefined (System V gABI
    /// Ch. 4). Names need not be unique, so skip duplicates that lack the
    /// needed bytes or addresses.
    pub fn sections_named<'b>(&'b self, name: &'b [u8]) -> impl Iterator<Item = Elf64Shdr> + 'b {
        let strtab = self.shstrtab().unwrap_or(&[]);
        self.section_headers().filter(move |shdr| {
            shdr.sh_type != SHT_NULL
                && usize::try_from(shdr.sh_name).is_ok_and(|off| cstr_eq(strtab, off, name))
        })
    }

    /// Locate the first active section header matching `name` (e.g. `b".eh_frame"`).
    pub fn find_section_by_name(&self, name: &[u8]) -> Option<Elf64Shdr> {
        self.sections_named(name).next()
    }

    /// Range of the first section named `name` with bytes in the file and
    /// none of the `rejected` flags.
    fn section_range(&self, name: &[u8], rejected: u64) -> Option<ElfRange> {
        self.sections_named(name)
            .find(|sh| {
                sh.sh_size != 0
                    && sh.sh_flags & rejected == 0
                    && sh.sh_type != SHT_NOBITS
                    && self.range_in_file(sh.sh_offset, sh.sh_size)
            })
            .map(|sh| ElfRange {
                file_offset: sh.sh_offset,
                vaddr: sh.sh_addr,
                size: sh.sh_size,
            })
    }

    /// Compute the runtime load bias (`runtime_addr - elf_vaddr`) from the mapping that holds
    /// `ip`, given its runtime start address `segbase` and file offset `mapoff` (from
    /// `/proc/<pid>/maps`).
    ///
    /// Each `PT_LOAD` segment is mapped from the file page holding its `p_offset` (System V
    /// gABI, ELF Ch. 5 "Program Loading"), and lld starts several segments in one file page,
    /// so the code and the read-only data before it can both be mapped at file offset 0.
    /// The segment is therefore the one whose file bytes hold `ip`'s file offset
    /// `mapoff + (ip - segbase)`, preferring an executable segment, which also claims a return
    /// address just past its last instruction. In separate debuginfo an executable segment
    /// without file bytes still takes precedence over data within its memory extent.
    /// Failing that, prefer the segment that starts at `mapoff`, then the one whose
    /// page-aligned file range holds `mapoff`, for 4 KiB and then for 64 KiB pages, then the
    /// first `PT_LOAD`. Segments without memory are never mapped and do not count.
    pub fn load_offset(&self, segbase: u64, mapoff: u64, ip: u64) -> Option<u64> {
        load_offset_for_segment(self.load_segments(), segbase, mapoff, ip)
    }

    fn load_segments(&self) -> impl Iterator<Item = LoadSegment> + '_ {
        self.program_headers()
            .filter(|phdr| phdr.p_type == PT_LOAD && phdr.p_memsz != 0)
            .map(|phdr| LoadSegment {
                file_offset: phdr.p_offset,
                vaddr: phdr.p_vaddr,
                file_size: phdr.p_filesz,
                mem_size: phdr.p_memsz,
                flags: phdr.p_flags,
            })
    }

    /// Compute the lowest and highest runtime virtual addresses across all `PT_LOAD` segments
    /// shifted by `load_offset`.
    pub fn runtime_load_bounds(&self, load_offset: u64) -> Option<(u64, u64)> {
        let mut min_lo = u64::MAX;
        let mut max_hi = 0u64;
        let mut found = false;
        for phdr in self.program_headers() {
            if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
                continue;
            }
            // System V gABI Ch. 5, Base Address. load_offset stores the
            // signed difference between the mapping and link address in a word.
            let lo = phdr.p_vaddr.checked_add_signed(load_offset as i64)?;
            let hi = lo.checked_add(phdr.p_memsz)?;
            if lo < min_lo {
                min_lo = lo;
            }
            if hi > max_hi {
                max_hi = hi;
            }
            found = true;
        }
        found.then_some((min_lo, max_hi))
    }

    /// Whether `[file_offset, file_offset + size)` lies inside the file bytes.
    fn range_in_file(&self, file_offset: u64, size: u64) -> bool {
        let Some(start) = usize::try_from(file_offset).ok() else {
            return false;
        };
        let Some(len) = usize::try_from(size).ok() else {
            return false;
        };
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        end <= self.data.len()
    }

    /// Locate `.eh_frame_hdr` via `PT_GNU_EH_FRAME` (preferred) or `.eh_frame_hdr` section header.
    pub fn eh_frame_hdr_range(&self) -> Option<ElfRange> {
        for phdr in self.program_headers() {
            // A segment whose file range escapes the image is ignored, so the
            // section fallback below still gets its chance.
            if phdr.p_type == PT_GNU_EH_FRAME
                && phdr.p_filesz > 0
                && self.range_in_file(phdr.p_offset, phdr.p_filesz)
            {
                return Some(ElfRange {
                    file_offset: phdr.p_offset,
                    vaddr: phdr.p_vaddr,
                    size: phdr.p_filesz,
                });
            }
        }
        self.section_range(b".eh_frame_hdr", 0)
    }

    /// Locate the `.eh_frame` section.
    pub fn eh_frame_range(&self) -> Option<ElfRange> {
        self.section_range(b".eh_frame", 0)
    }

    /// Locate an uncompressed `.debug_frame` section.
    ///
    /// `SHF_COMPRESSED` sections start with `Chdr` (System V gABI Ch. 4), not a
    /// DWARF CIE. See [`Self::compressed_debug_frame`].
    pub fn debug_frame_range(&self) -> Option<ElfRange> {
        self.section_range(b".debug_frame", SHF_COMPRESSED)
    }

    /// Locate a compressed `.debug_frame` or GNU `.zdebug_frame` section.
    pub fn compressed_debug_frame(&self) -> Option<CompressedSection<'a>> {
        self.sections_named(b".debug_frame")
            .filter(|sh| sh.sh_flags & SHF_COMPRESSED != 0)
            .find_map(|sh| parse_compressed(self.byte_order, 8, self.section_bytes(&sh)?))
            .or_else(|| {
                self.sections_named(b".zdebug_frame")
                    .find_map(|sh| parse_zdebug(self.section_bytes(&sh)?))
            })
    }

    /// Locate an uncompressed `.debug_frame`, compressed `.debug_frame`, or GNU `.zdebug_frame`
    /// section in a single pass over the section headers, with uncompressed `.debug_frame`
    /// taking priority over `SHF_COMPRESSED` `.debug_frame` and then `.zdebug_frame`.
    pub fn debug_frame(&self) -> Option<ElfDebugFrame<'a>> {
        let strtab = self.shstrtab()?;
        let mut compressed_debug = None;
        let mut zdebug = None;
        for sh in self.section_headers() {
            if sh.sh_type == SHT_NULL || sh.sh_type == SHT_NOBITS || sh.sh_size == 0 {
                continue;
            }
            let Ok(name_off) = usize::try_from(sh.sh_name) else {
                continue;
            };
            if cstr_eq(strtab, name_off, b".debug_frame") {
                if sh.sh_flags & SHF_COMPRESSED == 0 {
                    if self.range_in_file(sh.sh_offset, sh.sh_size) {
                        return Some(ElfDebugFrame::Uncompressed(ElfRange {
                            file_offset: sh.sh_offset,
                            vaddr: sh.sh_addr,
                            size: sh.sh_size,
                        }));
                    }
                } else if compressed_debug.is_none()
                    && let Some(bytes) = self.section_bytes(&sh)
                {
                    compressed_debug = parse_compressed(self.byte_order, 8, bytes);
                }
            } else if compressed_debug.is_none()
                && zdebug.is_none()
                && cstr_eq(strtab, name_off, b".zdebug_frame")
                && let Some(bytes) = self.section_bytes(&sh)
            {
                zdebug = parse_zdebug(bytes);
            }
        }
        compressed_debug.or(zdebug).map(ElfDebugFrame::Compressed)
    }

    /// Contents of the `.gnu_debugdata` section, an XZ stream with an ELF file (GDB Manual
    /// §18.4, MiniDebugInfo).
    pub fn gnu_debugdata(&self) -> Option<&'a [u8]> {
        self.sections_named(b".gnu_debugdata")
            .find_map(|sh| self.section_bytes(&sh))
    }

    /// Return the GNU build ID: the descriptor of the first `"GNU"` note of type
    /// [`NT_GNU_BUILD_ID`] (GDB Manual §18.3). `PT_NOTE` segments are searched first, then
    /// `SHT_NOTE` sections, since separate debug files may keep only the latter.
    pub fn gnu_build_id(&self) -> Option<&'a [u8]> {
        let from_segments = self.program_headers().find_map(|ph| {
            if ph.p_type != PT_NOTE {
                return None;
            }
            let start = usize::try_from(ph.p_offset).ok()?;
            let len = usize::try_from(ph.p_filesz).ok()?;
            let notes = self.data.get(start..start.checked_add(len)?)?;
            find_gnu_build_id(self.byte_order, notes, ph.p_align)
        });
        from_segments.or_else(|| {
            self.section_headers().find_map(|sh| {
                if sh.sh_type != SHT_NOTE {
                    return None;
                }
                find_gnu_build_id(self.byte_order, self.section_bytes(&sh)?, sh.sh_addralign)
            })
        })
    }

    /// Parse the `.gnu_debuglink` section if present (GDB Manual §18.3).
    ///
    /// Rejects filenames containing path separators (`/`) or `..` traversal components.
    pub fn gnu_debuglink(&self) -> Option<GnuDebugLink<'a>> {
        self.sections_named(b".gnu_debuglink")
            .find_map(|sh| parse_gnu_debuglink(self.byte_order, self.section_bytes(&sh)?))
    }

    /// Return `true` if runtime address `ip` (shifted by `load_offset`) falls inside
    /// an allocated procedure linkage table section (`.plt`, `.plt.got`, `.plt.sec` or `.iplt`).
    pub fn is_in_plt(&self, ip: u64, load_offset: u64) -> bool {
        // DEVIATION(x86-64-plt-sections, AMD64 psABI §5.2): Identify local PLT entries by
        // their section, including the `.iplt` section in which LLD places IFUNC stubs.
        // Interop impact: unw_is_plt_entry returns 1 for non-lazy, IBT and IFUNC entries
        // where pinned libunwind returns 0.
        // Why: libunwind matches the instruction bytes of one lazy binding stub
        // (commit 9fd5fe66).
        let vaddr = ip.wrapping_sub(load_offset);
        self.section_headers().any(|sh| {
            sh.sh_type != SHT_NULL
                && sh.sh_flags & SHF_ALLOC != 0
                && vaddr
                    .checked_sub(sh.sh_addr)
                    .is_some_and(|off| off < sh.sh_size)
                && matches!(
                    self.section_name(&sh),
                    Some(b".plt" | b".plt.got" | b".plt.sec" | b".iplt")
                )
        })
    }

    /// Resolve a procedure name for `unw_get_proc_name`.
    ///
    /// The supported ELF64 processor supplements define no tag bits in function symbol
    /// values, unlike [`Elf32File::lookup_proc_name`] for Thumb.
    pub fn lookup_proc_name(&self, ip: u64, load_offset: u64) -> Option<SymbolMatch<'a>> {
        self.lookup_symbol(ip, load_offset)
    }

    /// Resolve runtime instruction pointer `ip` (using `load_offset`) to the best matching
    /// symbol in `.symtab` or `.dynsym`.
    ///
    /// Prefers exact in-bounds matches (`st_value <= vaddr < st_value + st_size`), falling back
    /// to the closest preceding unsized (`st_size == 0`) symbol in the same section.
    pub fn lookup_symbol(&self, ip: u64, load_offset: u64) -> Option<SymbolMatch<'a>> {
        let vaddr = ip.wrapping_sub(load_offset);
        let scope = self.find_section_scope(vaddr);
        let zero_based = matches!(scope, SectionScope::InSection(index)
            if self.shdr(index).is_some_and(|sh| sh.sh_addr == 0));
        let mut lookup = SymbolLookup::new(ip, vaddr, self.hdr.e_machine, scope, zero_based);

        // Scan `.symtab` before `.dynsym` since `.symtab` includes static/local symbols.
        for target_type in [SHT_SYMTAB, SHT_DYNSYM] {
            for idx in 0..self.shnum {
                let Some(shdr) = self.shdr(idx) else {
                    continue;
                };
                if shdr.sh_type == target_type {
                    self.scan_symtab_section(idx, &shdr, &mut lookup);
                }
            }
        }

        if self.shnum == 0
            && let Some((symbols, names)) = self.dynamic_symbols()
        {
            self.scan_symbols(symbols, ELF64_SYM_SIZE, names, None, &mut lookup);
        }
        lookup.finish()
    }

    fn dynamic_symbols(&self) -> Option<(&'a [u8], &'a [u8])> {
        let ph = self.program_headers().find(|ph| ph.p_type == PT_DYNAMIC)?;
        let start = usize::try_from(ph.p_offset).ok()?;
        let end = usize::try_from(ph.p_offset.checked_add(ph.p_filesz)?).ok()?;
        dynamic::tables::<8>(
            self.byte_order,
            self.hdr.e_machine,
            self.data.get(start..end)?,
            ELF64_SYM_SIZE,
            |addr| {
                self.load_segments()
                    .find_map(|segment| dynamic::suffix(self.data, segment, addr))
            },
        )
    }

    fn find_section_scope(&self, vaddr: u64) -> SectionScope {
        // DEVIATION(elf-symbol-ranking, SysV gABI Ch. 4): Classify allocated (`SHF_ALLOC`)
        // sections so unsized symbols match only inside their own section and never in gaps.
        let mut has_allocated_sections = false;
        for idx in 0..self.shnum {
            let Some(sh) = self.shdr(idx) else {
                continue;
            };
            if sh.sh_type != SHT_NULL && (sh.sh_flags & SHF_ALLOC) != 0 && sh.sh_size > 0 {
                has_allocated_sections = true;
                if vaddr
                    .checked_sub(sh.sh_addr)
                    .is_some_and(|off| off < sh.sh_size)
                {
                    return SectionScope::InSection(idx);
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
        let sh = self.section_headers().find(|sh| {
            sh.sh_type == SHT_SYMTAB_SHNDX
                && sh.sh_link == link
                && (sh.sh_entsize == 0 || sh.sh_entsize == 4)
        })?;
        self.section_bytes(&sh)
    }

    fn scan_symtab_section(
        &self,
        symtab_idx: usize,
        symtab_shdr: &Elf64Shdr,
        lookup: &mut SymbolLookup<'a>,
    ) {
        // A stride below the entry size is malformed (System V gABI Ch. 4); scanning
        // at a guessed stride would invent symbols, as the ELF32 reader rejects too.
        if symtab_shdr.sh_entsize < ELF64_SYM_SIZE as u64 {
            return;
        }
        let Ok(entsize) = usize::try_from(symtab_shdr.sh_entsize) else {
            return;
        };

        let Some(sym_bytes) = self.section_bytes(symtab_shdr) else {
            return;
        };
        let Ok(strtab_idx) = usize::try_from(symtab_shdr.sh_link) else {
            return;
        };
        let Some(strtab_shdr) = self.shdr(strtab_idx) else {
            return;
        };
        if strtab_shdr.sh_type != SHT_STRTAB {
            return;
        }
        let Some(strtab) = self.section_bytes(&strtab_shdr) else {
            return;
        };
        let shndx_table = self.find_symtab_shndx_bytes(symtab_idx);

        self.scan_symbols(sym_bytes, entsize, strtab, shndx_table, lookup);
    }

    fn scan_symbols(
        &self,
        sym_bytes: &[u8],
        entsize: usize,
        strtab: &'a [u8],
        shndx_table: Option<&[u8]>,
        lookup: &mut SymbolLookup<'a>,
    ) {
        match self.byte_order {
            ByteOrder::Little => {
                scan_symbols_ordered::<true>(sym_bytes, entsize, strtab, shndx_table, lookup);
            }
            ByteOrder::Big => {
                scan_symbols_ordered::<false>(sym_bytes, entsize, strtab, shndx_table, lookup);
            }
        }
    }
}

#[inline]
fn u16_at<const LE: bool>(bytes: &[u8], offset: usize) -> u16 {
    let raw = [bytes[offset], bytes[offset + 1]];
    if LE {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    }
}

#[inline]
fn u32_at<const LE: bool>(bytes: &[u8], offset: usize) -> u32 {
    let raw = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ];
    if LE {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

#[inline]
fn u64_at<const LE: bool>(bytes: &[u8], offset: usize) -> u64 {
    let raw = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ];
    if LE {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    }
}

fn scan_symbols_ordered<'a, const LE: bool>(
    sym_bytes: &[u8],
    entsize: usize,
    strtab: &'a [u8],
    shndx_table: Option<&[u8]>,
    lookup: &mut SymbolLookup<'a>,
) {
    if entsize < ELF64_SYM_SIZE {
        return;
    }
    let order = if LE {
        ByteOrder::Little
    } else {
        ByteOrder::Big
    };
    let strtab = StringTable::new(strtab);
    for (sym_idx, bytes) in sym_bytes.chunks_exact(entsize).enumerate() {
        // System V gABI Ch. 4, Elf64_Sym: st_name (0), st_info (4),
        // st_other (5), st_shndx (6), st_value (8), st_size (16).
        let entry = &bytes[..ELF64_SYM_SIZE];
        let st_info = entry[4];
        let sym_type = st_info & 0x0f;
        if sym_type != STT_FUNC && sym_type != STT_GNU_IFUNC && sym_type != STT_NOTYPE {
            continue;
        }
        let st_shndx = u16_at::<LE>(entry, 6);
        if st_shndx == SHN_UNDEF {
            continue;
        }
        let st_value = u64_at::<LE>(entry, 8);
        // SHN_XINDEX only resolves to Regular or Reserved, never Absolute, so any
        // non-SHN_ABS symbol uses lookup.vaddr as origin.
        if st_shndx != SHN_ABS && st_value > lookup.vaddr {
            continue;
        }
        let st_size = u64_at::<LE>(entry, 16);
        if st_size > 0 && st_shndx != SHN_ABS {
            let offset = lookup.vaddr - st_value;
            if offset >= st_size && st_value.saturating_add(st_size) <= lookup.min_label {
                continue;
            }
        } else if st_size == 0 {
            // Sized matches always win over unsized labels and unsized labels never raise
            // min_label.
            if lookup.best_sized.is_some() {
                continue;
            }
            if st_shndx < SHN_LORESERVE {
                match lookup.section_scope {
                    SectionScope::Gap => continue,
                    SectionScope::InSection(ip_sec) if usize::from(st_shndx) != ip_sec => continue,
                    SectionScope::Unknown | SectionScope::InSection(_) => {}
                }
            }
        }
        let sym = Elf64Sym {
            st_name: u32_at::<LE>(entry, 0),
            st_info,
            st_other: entry[5],
            st_shndx,
            st_value,
            st_size,
        };
        let Some(section) = resolve_symbol_section(sym.st_shndx, sym_idx, shndx_table, order)
        else {
            continue;
        };
        lookup.consider(sym, section, sym.st_value, strtab);
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16, le: bool) {
        let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
        buf[off..off + 2].copy_from_slice(&b);
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32, le: bool) {
        let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
        buf[off..off + 4].copy_from_slice(&b);
    }

    fn put_u64(buf: &mut [u8], off: usize, v: u64, le: bool) {
        let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
        buf[off..off + 8].copy_from_slice(&b);
    }

    fn push_sym(
        out: &mut Vec<u8>,
        name: u32,
        info: u8,
        shndx: u16,
        value: u64,
        size: u64,
        le: bool,
    ) {
        let mut s = [0u8; ELF64_SYM_SIZE];
        put_u32(&mut s, 0, name, le);
        s[4] = info;
        put_u16(&mut s, 6, shndx, le);
        put_u64(&mut s, 8, value, le);
        put_u64(&mut s, 16, size, le);
        out.extend_from_slice(&s);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_shdr(
        out: &mut Vec<u8>,
        name: u32,
        sh_type: u32,
        flags: u64,
        addr: u64,
        offset: u64,
        size: u64,
        link: u32,
        entsize: u64,
        le: bool,
    ) {
        let mut sh = [0u8; ELF64_SHDR_SIZE];
        put_u32(&mut sh, 0, name, le);
        put_u32(&mut sh, 4, sh_type, le);
        put_u64(&mut sh, 8, flags, le);
        put_u64(&mut sh, 16, addr, le);
        put_u64(&mut sh, 24, offset, le);
        put_u64(&mut sh, 32, size, le);
        put_u32(&mut sh, 40, link, le);
        put_u64(&mut sh, 56, entsize, le);
        out.extend_from_slice(&sh);
    }

    fn build_symbol_elf(le: bool) -> Vec<u8> {
        let mut shstrtab = Vec::new();
        shstrtab.push(0);
        let n_text = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".text\0");
        let n_symtab = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".symtab\0");
        let n_strtab = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".strtab\0");
        let n_shndx = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".symtab_shndx\0");
        let n_shstr = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut strtab = Vec::new();
        strtab.push(0);
        let s_obj = strtab.len() as u32;
        strtab.extend_from_slice(b"obj_at_ip\0");
        let s_early = strtab.len() as u32;
        strtab.extend_from_slice(b"early_label\0");
        let s_exact = strtab.len() as u32;
        strtab.extend_from_slice(b"exact_label\0");
        let s_func = strtab.len() as u32;
        strtab.extend_from_slice(b"sized_func\0");
        let s_abs = strtab.len() as u32;
        strtab.extend_from_slice(b"abs_sym\0");
        let s_xidx = strtab.len() as u32;
        strtab.extend_from_slice(b"xidx_func\0");
        let s_after = strtab.len() as u32;
        strtab.extend_from_slice(b"after_func\0");

        let mut syms = Vec::new();
        let mut shndx = Vec::new();
        let push_x = |shndx: &mut Vec<u8>, v: u32| {
            shndx.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
        };

        // 0: null
        push_sym(&mut syms, 0, 0, SHN_UNDEF, 0, 0, le);
        push_x(&mut shndx, 0);
        // 1: STT_OBJECT at 0x1020 must be skipped
        push_sym(&mut syms, s_obj, (STB_GLOBAL << 4) | 1, 1, 0x1020, 0x40, le);
        push_x(&mut shndx, 0);
        // 2: unsized label at 0x1000
        push_sym(&mut syms, s_early, STB_GLOBAL << 4, 1, 0x1000, 0, le);
        push_x(&mut shndx, 0);
        // 3: sized function [0x1010, 0x1030) raises min_label to 0x1030
        push_sym(
            &mut syms,
            s_func,
            (STB_GLOBAL << 4) | STT_FUNC,
            1,
            0x1010,
            0x20,
            le,
        );
        push_x(&mut shndx, 0);
        // 4: unsized label at exact offset 0 (0x1038)
        push_sym(&mut syms, s_exact, STB_GLOBAL << 4, 1, 0x1038, 0, le);
        push_x(&mut shndx, 0);
        // 5: SHN_ABS at runtime ip 0x5060 (vaddr 0x1060 with bias 0x4000)
        push_sym(&mut syms, s_abs, STB_GLOBAL << 4, SHN_ABS, 0x5060, 0, le);
        push_x(&mut shndx, 0);
        // 6: SHN_XINDEX sized function [0x1080, 0x1090) in section 1
        push_sym(
            &mut syms,
            s_xidx,
            (STB_GLOBAL << 4) | STT_FUNC,
            SHN_XINDEX,
            0x1080,
            0x10,
            le,
        );
        push_x(&mut shndx, 1);
        // 7: STT_FILE (type 4) skipped even at exact address
        push_sym(&mut syms, s_after, (STB_LOCAL << 4) | 4, 1, 0x1040, 0, le);
        push_x(&mut shndx, 0);
        // 8: sized function [0x10a0, 0x10c0) shadows unsized label at 0x10a0
        push_sym(
            &mut syms,
            s_after,
            (STB_GLOBAL << 4) | STT_NOTYPE,
            1,
            0x10a0,
            0,
            le,
        );
        push_x(&mut shndx, 0);
        push_sym(
            &mut syms,
            s_func,
            (STB_GLOBAL << 4) | STT_FUNC,
            1,
            0x10a0,
            0x20,
            le,
        );
        push_x(&mut shndx, 0);

        let mut img = vec![0u8; ELF64_EHDR_SIZE];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[5] = if le { ELFDATA2LSB } else { ELFDATA2MSB };
        img[6] = EV_CURRENT;
        put_u16(&mut img, 16, ET_DYN, le);
        put_u16(&mut img, 18, 62, le);
        put_u32(&mut img, 20, 1, le);
        put_u16(&mut img, 52, ELF64_EHDR_SIZE as u16, le);
        put_u16(&mut img, 58, ELF64_SHDR_SIZE as u16, le);
        put_u16(&mut img, 60, 6, le);
        put_u16(&mut img, 62, 5, le);

        let sym_off = img.len() as u64;
        img.extend_from_slice(&syms);
        let str_off = img.len() as u64;
        img.extend_from_slice(&strtab);
        let shndx_off = img.len() as u64;
        img.extend_from_slice(&shndx);
        let shstr_off = img.len() as u64;
        img.extend_from_slice(&shstrtab);

        let shoff = img.len() as u64;
        put_u64(&mut img, 40, shoff, le);
        // 0: SHT_NULL
        push_shdr(&mut img, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, le);
        // 1: .text [0x1000, 0x1100)
        push_shdr(
            &mut img,
            n_text,
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            0x1000,
            0,
            0x100,
            0,
            0,
            le,
        );
        // 2: .symtab
        push_shdr(
            &mut img,
            n_symtab,
            SHT_SYMTAB,
            0,
            0,
            sym_off,
            syms.len() as u64,
            3,
            ELF64_SYM_SIZE as u64,
            le,
        );
        // 3: .strtab
        push_shdr(
            &mut img,
            n_strtab,
            SHT_STRTAB,
            0,
            0,
            str_off,
            strtab.len() as u64,
            0,
            0,
            le,
        );
        // 4: .symtab_shndx
        push_shdr(
            &mut img,
            n_shndx,
            SHT_SYMTAB_SHNDX,
            0,
            0,
            shndx_off,
            shndx.len() as u64,
            2,
            4,
            le,
        );
        // 5: .shstrtab
        push_shdr(
            &mut img,
            n_shstr,
            SHT_STRTAB,
            0,
            0,
            shstr_off,
            shstrtab.len() as u64,
            0,
            0,
            le,
        );
        img
    }

    #[test]
    fn fast_symbol_scan_preserves_ranking_endianness_and_min_label() {
        for le in [true, false] {
            let bytes = build_symbol_elf(le);
            let elf = Elf64File::parse(&bytes).unwrap();
            let bias = 0x4000;
            // Inside sized_func; STT_OBJECT skipped.
            assert_eq!(
                elf.lookup_symbol(bias + 0x1020, bias)
                    .map(|m| (m.name, m.offset)),
                Some((b"sized_func".as_slice(), 0x10))
            );
            // Past sized_func: early_label must NOT leak past min_label (0x1030).
            assert_eq!(elf.lookup_symbol(bias + 0x1034, bias), None);
            // Exact unsized label at 0x1038 matches.
            assert_eq!(
                elf.lookup_symbol(bias + 0x1038, bias)
                    .map(|m| (m.name, m.offset)),
                Some((b"exact_label".as_slice(), 0))
            );
            // STT_FILE at 0x1040 skipped; exact_label (0x1038 >= min_label 0x1030) wins.
            assert_eq!(
                elf.lookup_symbol(bias + 0x1040, bias)
                    .map(|m| (m.name, m.offset)),
                Some((b"exact_label".as_slice(), 8))
            );
            // SHN_ABS compares against runtime IP.
            assert_eq!(
                elf.lookup_symbol(bias + 0x1060, bias)
                    .map(|m| (m.name, m.offset)),
                Some((b"abs_sym".as_slice(), 0))
            );
            // SHN_XINDEX resolves regular section 1.
            assert_eq!(
                elf.lookup_symbol(bias + 0x1088, bias)
                    .map(|m| (m.name, m.offset)),
                Some((b"xidx_func".as_slice(), 8))
            );
            // Sized function shadows unsized label at same address.
            assert_eq!(
                elf.lookup_symbol(bias + 0x10a0, bias)
                    .map(|m| (m.name, m.offset)),
                Some((b"sized_func".as_slice(), 0))
            );
        }
    }

    #[test]
    fn single_pass_debug_frame_matches_priority_order() {
        let mut shstrtab = Vec::new();
        shstrtab.push(0);
        let n_zdebug = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".zdebug_frame\0");
        let n_debug = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".debug_frame\0");
        let n_shstr = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        // Valid .zdebug_frame payload ("ZLIB" + BE64 size + 1 byte).
        let mut zpayload = b"ZLIB".to_vec();
        zpayload.extend_from_slice(&1u64.to_be_bytes());
        zpayload.push(0);
        // Valid SHF_COMPRESSED .debug_frame payload (Elf64_Chdr + 1 byte).
        let mut cpayload = vec![0u8; 24];
        cpayload[0..4].copy_from_slice(&ELFCOMPRESS_ZLIB.to_le_bytes());
        cpayload[8..16].copy_from_slice(&1u64.to_le_bytes());
        cpayload.push(0);
        let raw_payload = [0x11u8; 12];

        let build = |include_raw: bool, include_comp: bool, include_z: bool| {
            let mut img = vec![0u8; ELF64_EHDR_SIZE];
            img[0..4].copy_from_slice(&ELF_MAGIC);
            img[4] = ELFCLASS64;
            img[5] = ELFDATA2LSB;
            img[6] = EV_CURRENT;
            put_u16(&mut img, 16, ET_DYN, true);
            put_u16(&mut img, 52, ELF64_EHDR_SIZE as u16, true);
            put_u16(&mut img, 58, ELF64_SHDR_SIZE as u16, true);

            let z_off = img.len() as u64;
            img.extend_from_slice(&zpayload);
            let c_off = img.len() as u64;
            img.extend_from_slice(&cpayload);
            let r_off = img.len() as u64;
            img.extend_from_slice(&raw_payload);
            let s_off = img.len() as u64;
            img.extend_from_slice(&shstrtab);

            let shoff = img.len() as u64;
            put_u64(&mut img, 40, shoff, true);
            push_shdr(&mut img, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, true);
            let mut count = 1u16;
            if include_z {
                push_shdr(
                    &mut img,
                    n_zdebug,
                    SHT_PROGBITS,
                    0,
                    0,
                    z_off,
                    zpayload.len() as u64,
                    0,
                    0,
                    true,
                );
                count += 1;
            }
            if include_comp {
                push_shdr(
                    &mut img,
                    n_debug,
                    SHT_PROGBITS,
                    SHF_COMPRESSED,
                    0,
                    c_off,
                    cpayload.len() as u64,
                    0,
                    0,
                    true,
                );
                count += 1;
            }
            if include_raw {
                push_shdr(
                    &mut img,
                    n_debug,
                    SHT_PROGBITS,
                    0,
                    0,
                    r_off,
                    raw_payload.len() as u64,
                    0,
                    0,
                    true,
                );
                count += 1;
            }
            let shstrndx = count;
            push_shdr(
                &mut img,
                n_shstr,
                SHT_STRTAB,
                0,
                0,
                s_off,
                shstrtab.len() as u64,
                0,
                0,
                true,
            );
            count += 1;
            put_u16(&mut img, 60, count, true);
            put_u16(&mut img, 62, shstrndx, true);
            img
        };

        let raw_img = build(true, true, true);
        let raw_elf = Elf64File::parse(&raw_img).unwrap();
        assert_eq!(
            raw_elf.debug_frame(),
            Some(ElfDebugFrame::Uncompressed(
                raw_elf.debug_frame_range().unwrap()
            ))
        );
        let comp_img = build(false, true, true);
        let comp_elf = Elf64File::parse(&comp_img).unwrap();
        assert_eq!(
            comp_elf.debug_frame(),
            Some(ElfDebugFrame::Compressed(
                comp_elf.compressed_debug_frame().unwrap()
            ))
        );
        let z_img = build(false, false, true);
        let z_elf = Elf64File::parse(&z_img).unwrap();
        assert_eq!(
            z_elf.debug_frame(),
            Some(ElfDebugFrame::Compressed(
                z_elf.compressed_debug_frame().unwrap()
            ))
        );
        let none_img = build(false, false, false);
        let none_elf = Elf64File::parse(&none_img).unwrap();
        assert_eq!(none_elf.debug_frame(), None);

        // Truncated section headers yield no debug_frame safely without panicking.
        let mut trunc = raw_img[..raw_img.len() - 4].to_vec();
        assert_eq!(Elf64File::parse(&trunc).and_then(|e| e.debug_frame()), None);
        // Corrupt .debug_frame offset beyond EOF still yields None safely.
        trunc = build(true, false, false);
        let shoff = u64::from_le_bytes(trunc[40..48].try_into().unwrap()) as usize;
        // Section 1 is the only .debug_frame; push sh_offset past EOF.
        let past_eof = trunc.len() as u64 + 64;
        put_u64(&mut trunc, shoff + 64 + 24, past_eof, true);
        let bad_elf = Elf64File::parse(&trunc).unwrap();
        assert_eq!(bad_elf.debug_frame(), None);
    }

    #[test]
    fn scan_symbols_ordered_handles_edge_cases_and_truncation() {
        // Minimal ELF64 LE with SHT_SYMTAB (1) + SHT_STRTAB (2) + PROGBITS .text (3) at [0x1000, 0x1100).
        let mut strtab = vec![0u8];
        let mut add_name = |name: &[u8]| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name);
            strtab.push(0);
            off
        };
        let n_abs = add_name(b"abs_hi");
        let n_wrap = add_name(b"wrap_big");
        let n_label = add_name(b"unsized_lbl");
        let n_other = add_name(b"other_sec");
        let n_cover = add_name(b"cover_fn");
        let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16, val: u64, size: u64| {
            let mut e = [0u8; 24];
            e[0..4].copy_from_slice(&name.to_le_bytes());
            e[4] = info;
            e[6..8].copy_from_slice(&shndx.to_le_bytes());
            e[8..16].copy_from_slice(&val.to_le_bytes());
            e[16..24].copy_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(&e);
        };
        let mut syms = vec![0u8; 24]; // STN_UNDEF
        // SHN_ABS above vaddr must not match.
        push_sym(&mut syms, n_abs, 0x12, SHN_ABS, 0x2000, 0x10);
        // st_value + st_size overflow saturates safely and covers vaddr.
        push_sym(&mut syms, n_wrap, 0x12, 3, 0x1000, u64::MAX);
        // Unsized label in another section is ignored when IP is in section 3.
        push_sym(&mut syms, n_other, 0x10, 4, 0x1010, 0);
        // Unsized label in section 3 loses to covering sized symbol.
        push_sym(&mut syms, n_label, 0x10, 3, 0x1010, 0);
        push_sym(&mut syms, n_cover, 0x12, 3, 0x1010, 0x20);
        // Trailing truncated entry (8 bytes) must be ignored by chunks_exact.
        syms.extend_from_slice(&[0u8; 8]);

        let sym_off = 64usize;
        let str_off = sym_off + syms.len();
        let sh_off = (str_off + strtab.len()).next_multiple_of(8);
        let mut buf = vec![0u8; sh_off + 5 * 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&5u16.to_le_bytes());
        buf[sym_off..sym_off + syms.len()].copy_from_slice(&syms);
        buf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
        // Section 1: SHT_SYMTAB
        let s1 = sh_off + 64;
        buf[s1 + 4..s1 + 8].copy_from_slice(&2u32.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(syms.len() as u64).to_le_bytes());
        buf[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes());
        buf[s1 + 56..s1 + 64].copy_from_slice(&24u64.to_le_bytes());
        // Section 2: SHT_STRTAB
        let s2 = sh_off + 128;
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[s2 + 24..s2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
        // Section 3: SHT_PROGBITS SHF_ALLOC|SHF_EXECINSTR at [0x1000, 0x1100)
        let s3 = sh_off + 192;
        buf[s3 + 4..s3 + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[s3 + 8..s3 + 16].copy_from_slice(&6u64.to_le_bytes());
        buf[s3 + 16..s3 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[s3 + 32..s3 + 40].copy_from_slice(&0x100u64.to_le_bytes());
        // Section 4: SHT_PROGBITS SHF_ALLOC|SHF_EXECINSTR at [0x2000, 0x2100)
        let s4 = sh_off + 256;
        buf[s4 + 4..s4 + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[s4 + 8..s4 + 16].copy_from_slice(&6u64.to_le_bytes());
        buf[s4 + 16..s4 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        buf[s4 + 32..s4 + 40].copy_from_slice(&0x100u64.to_le_bytes());

        let elf = Elf64File::parse(&buf).unwrap();
        // Covering sized symbol beats unsized label and overflowing wrap_big.
        let m = elf.lookup_symbol(0x1018, 0).unwrap();
        assert_eq!(m.name, b"cover_fn");
        assert_eq!(m.offset, 8);
        // Outside cover_fn, wrap_big matches by saturating range check.
        let m = elf.lookup_symbol(0x1080, 0).unwrap();
        assert_eq!(m.name, b"wrap_big");
        // In a gap (SectionScope::Gap), unsized symbols in section 3/4 are skipped.
        assert_eq!(
            elf.lookup_symbol(0x1500, 0).map(|m| m.name),
            Some(&b"wrap_big"[..])
        );
    }
}
