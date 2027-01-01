// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Minimal bounds-checked ELF32/ELF64 reader for either byte order (System V gABI §4–5).
//!
//! Reads headers, sections, symbols and notes on demand without mapping the whole file.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;

use reunwind_core::ByteOrder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};

/// `ELFCLASS32` / `ELFCLASS64` (gABI §4, `e_ident[EI_CLASS]`).
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
/// `ELFDATA2LSB` / `ELFDATA2MSB` (gABI §4, `e_ident[EI_DATA]`).
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

/// `e_type` values (gABI §4).
pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const ET_CORE: u16 = 4;

/// `e_machine` values (gABI §4, ELF machine registry).
pub const EM_386: u16 = 3;
pub const EM_PPC: u16 = 20;
pub const EM_PPC64: u16 = 21;
pub const EM_S390: u16 = 22;
pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;
pub const EM_LOONGARCH: u16 = 258;

/// Section types (gABI §4, Figure 4-9; GNU extensions from the LSB Core 5.0 §10.3).
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_DYNSYM: u32 = 11;
/// `SHT_SYMTAB_SHNDX` (gABI §4, Figure 4-9).
pub const SHT_SYMTAB_SHNDX: u32 = 18;
/// `SHT_ARM_EXIDX` (AAELF32 §5.3.3).
pub const SHT_ARM_EXIDX: u32 = 0x7000_0001;

/// Section flags (gABI §4, Figure 4-11).
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const SHF_COMPRESSED: u64 = 0x800;

/// Program header types (gABI §5, Figure 5-2; LSB Core 5.0 §11.2 for `PT_GNU_EH_FRAME`).
pub const PT_LOAD: u32 = 1;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
/// `PT_ARM_EXIDX` (AAELF32 §5.4.1, same value as `PT_LOPROC + 1`).
pub const PT_ARM_EXIDX: u32 = 0x7000_0001;
/// Segment permission flag `PF_X` (gABI §5, Figure 5-3).
pub const PF_X: u32 = 0x1;

/// Symbol types and binding (gABI §4, Figure 4-17, 4-18; `STT_GNU_IFUNC` from the GNU ABI).
pub const STT_NOTYPE: u8 = 0;
pub const STT_FUNC: u8 = 2;
pub const STT_GNU_IFUNC: u8 = 10;
pub const SHN_UNDEF: u16 = 0;
/// First reserved section index (`SHN_LORESERVE`, gABI §4, Figure 4-7).
pub const SHN_LORESERVE: u16 = 0xff00;
/// Escape index indicating the real section index is in `SHT_SYMTAB_SHNDX` (gABI §4, Figure 4-7).
pub const SHN_XINDEX: u16 = 0xffff;

/// `NT_GNU_BUILD_ID` note type in the "GNU" namespace (LSB Core 5.0 §10.2 / GNU ld docs).
pub const NT_GNU_BUILD_ID: u32 = 3;

/// `ELFCOMPRESS_ZLIB` / `ELFCOMPRESS_ZSTD` (ELF gABI 4.3 draft §3.7, Table 3.6).
pub const ELFCOMPRESS_ZLIB: u32 = 1;
pub const ELFCOMPRESS_ZSTD: u32 = 2;

/// Refuse to read single objects larger than this (defensive bound on corrupt headers).
const MAX_READ: u64 = 1 << 31;
/// Refuse section/program/symbol tables with more entries than this.
const MAX_ENTRIES: u64 = 1 << 24;

/// One section header (gABI §4, Figure 4-8).
#[derive(Clone, Debug, Default)]
pub struct Section {
    pub index: usize,
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub addralign: u64,
    pub entsize: u64,
}

impl Section {
    pub fn is_alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }

    pub fn is_exec(&self) -> bool {
        self.flags & SHF_EXECINSTR != 0
    }

    pub fn has_file_data(&self) -> bool {
        self.sh_type != SHT_NOBITS && self.sh_type != 0
    }

    /// EHABI32 "Object file format" permits separate exception tables. Linkers
    /// can retain input section suffixes, including .ARM.extab__lcxx_override.
    pub fn is_arm_extab(&self) -> bool {
        self.is_alloc()
            && self.has_file_data()
            && self.name.strip_prefix(".ARM.extab").is_some_and(|suffix| {
                suffix.is_empty() || suffix.starts_with('.') || suffix.starts_with("__")
            })
    }

    /// Exclusive end address, saturating on corrupt sizes.
    pub fn addr_end(&self) -> u64 {
        self.addr.saturating_add(self.size)
    }
}

/// One program header (gABI §5, Figure 5-1).
#[derive(Clone, Debug, Default)]
pub struct Phdr {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

impl Phdr {
    pub fn contains_vaddr(&self, addr: u64) -> bool {
        addr >= self.vaddr && addr - self.vaddr < self.memsz
    }
}

/// One symbol table entry (gABI §4, Figure 4-16).
#[derive(Clone, Debug)]
pub struct Sym {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub st_type: u8,
    /// Resolved defining section index (`None` for `SHN_UNDEF`, reserved special
    /// indexes such as `SHN_ABS`/`SHN_COMMON`, or an unresolvable `SHN_XINDEX`).
    pub section_index: Option<usize>,
}

/// Parsed headers of one ELF file, reading section contents lazily from the file.
#[derive(Debug)]
pub struct Elf {
    file: File,
    pub file_size: u64,
    pub is64: bool,
    pub endian: ByteOrder,
    pub e_type: u16,
    pub machine: u16,
    pub sections: Vec<Section>,
    pub phdrs: Vec<Phdr>,
    /// Problems with the headers themselves (truncated tables, bad string table, ...).
    pub header_problems: Vec<String>,
}

/// Returns `true` if `head` starts with the ELF magic (gABI §4, `e_ident[EI_MAG0..3]`).
pub fn is_elf_magic(head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF")
}

impl Elf {
    /// Open `path` and parse its ELF, section, and program headers.
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open: {e}"))?;
        let file_size = file.metadata().map_err(|e| format!("stat: {e}"))?.len();
        let mut ident = [0u8; 64];
        let head_len = usize::try_from(file_size.min(64)).unwrap_or(64);
        let head = ident.get_mut(..head_len).ok_or("short header")?;
        file.read_exact_at(head, 0)
            .map_err(|e| format!("read: {e}"))?;
        if !is_elf_magic(head) {
            return Err("not ELF".into());
        }
        let is64 = match head.get(4) {
            Some(&ELFCLASS32) => false,
            Some(&ELFCLASS64) => true,
            other => return Err(format!("bad EI_CLASS {other:?}")),
        };
        let e = match head.get(5) {
            Some(&ELFDATA2LSB) => ByteOrder::Little,
            Some(&ELFDATA2MSB) => ByteOrder::Big,
            other => return Err(format!("bad EI_DATA {other:?}")),
        };
        let h = &*head;
        let bad = || "truncated ELF header".to_string();
        let e_type = e.u16(h, 16).ok_or_else(bad)?;
        let machine = e.u16(h, 18).ok_or_else(bad)?;
        // RISC-V psABI, File Header. RV32 and RV64 share e_machine and differ in EI_CLASS.
        if machine == EM_RISCV && !is64 {
            return Err("unsupported ELF32 RISC-V".into());
        }
        // These machines have a psABI for one class only.
        if (is64 && matches!(machine, EM_386 | EM_ARM)) || (!is64 && machine == EM_PPC64) {
            return Err(format!(
                "{} cannot be ELF{}",
                machine_name(machine, is64),
                if is64 { 64 } else { 32 }
            ));
        }
        let (phoff, shoff, _eflags, phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {
            (
                e.u64(h, 32).ok_or_else(bad)?,
                e.u64(h, 40).ok_or_else(bad)?,
                e.u32(h, 48).ok_or_else(bad)?,
                e.u16(h, 54).ok_or_else(bad)?,
                e.u16(h, 56).ok_or_else(bad)?,
                e.u16(h, 58).ok_or_else(bad)?,
                e.u16(h, 60).ok_or_else(bad)?,
                e.u16(h, 62).ok_or_else(bad)?,
            )
        } else {
            (
                u64::from(e.u32(h, 28).ok_or_else(bad)?),
                u64::from(e.u32(h, 32).ok_or_else(bad)?),
                e.u32(h, 36).ok_or_else(bad)?,
                e.u16(h, 42).ok_or_else(bad)?,
                e.u16(h, 44).ok_or_else(bad)?,
                e.u16(h, 46).ok_or_else(bad)?,
                e.u16(h, 48).ok_or_else(bad)?,
                e.u16(h, 50).ok_or_else(bad)?,
            )
        };
        let mut elf = Elf {
            file,
            file_size,
            is64,
            endian: e,
            e_type,
            machine,
            sections: Vec::new(),
            phdrs: Vec::new(),
            header_problems: Vec::new(),
        };
        let sec0_info = elf.load_sections(shoff, shentsize, shnum, shstrndx);
        let phnum = if phnum == 0xffff {
            // PN_XNUM: the real count is in sh_info of section 0 (gABI §4, Figure 4-7).
            match sec0_info {
                Some(info) => u64::from(info),
                None => {
                    elf.header_problems
                        .push("PN_XNUM without section header 0".into());
                    0
                }
            }
        } else {
            u64::from(phnum)
        };
        elf.load_phdrs(phoff, phentsize, phnum);
        Ok(elf)
    }

    /// Read `len` bytes at file offset `off`, or `None` if out of range or too large.
    pub fn read(&self, off: u64, len: u64) -> Option<Vec<u8>> {
        if len > MAX_READ || off.checked_add(len)? > self.file_size {
            return None;
        }
        let mut buf = vec![0u8; usize::try_from(len).ok()?];
        self.file.read_exact_at(&mut buf, off).ok()?;
        Some(buf)
    }

    fn load_sections(
        &mut self,
        shoff: u64,
        shentsize: u16,
        shnum: u16,
        shstrndx: u16,
    ) -> Option<u32> {
        if shoff == 0 {
            if shnum != 0 {
                self.header_problems
                    .push(format!("{shnum} section headers without a table"));
            }
            return None;
        }
        let want = if self.is64 { 64 } else { 40 };
        if usize::from(shentsize) < want {
            self.header_problems
                .push(format!("e_shentsize {shentsize} < {want}"));
            return None;
        }
        let e = self.endian;
        let ent = u64::from(shentsize);
        let Some(first) = self.read(shoff, ent) else {
            self.header_problems
                .push("section header table out of file".into());
            return None;
        };
        let first_size = self.sh_field_size(&first);
        let first_link = e.u32(&first, if self.is64 { 40 } else { 24 }).unwrap_or(0);
        let first_info = e.u32(&first, if self.is64 { 44 } else { 28 }).unwrap_or(0);
        // Extended numbering: e_shnum == 0 puts the count in sh_size of section 0, and
        // SHN_XINDEX in e_shstrndx puts the index in its sh_link (gABI §4, Figure 4-7).
        let count = if shnum == 0 {
            first_size
        } else {
            u64::from(shnum)
        };
        let strndx = if shstrndx == 0xffff {
            u64::from(first_link)
        } else {
            u64::from(shstrndx)
        };
        if count > MAX_ENTRIES {
            self.header_problems
                .push(format!("absurd section count {count}"));
            return Some(first_info);
        }
        let Some(table) = count.checked_mul(ent).and_then(|len| self.read(shoff, len)) else {
            self.header_problems
                .push("section header table truncated".into());
            return Some(first_info);
        };
        let mut sections = Vec::new();
        for i in 0..count {
            let Some(off) = i.checked_mul(ent).and_then(|o| usize::try_from(o).ok()) else {
                break;
            };
            let Some(b) = table.get(off..) else { break };
            let s = if self.is64 {
                Section {
                    index: sections.len(),
                    name: String::new(),
                    sh_type: e.u32(b, 4).unwrap_or(0),
                    flags: e.u64(b, 8).unwrap_or(0),
                    addr: e.u64(b, 16).unwrap_or(0),
                    offset: e.u64(b, 24).unwrap_or(0),
                    size: e.u64(b, 32).unwrap_or(0),
                    link: e.u32(b, 40).unwrap_or(0),
                    addralign: e.u64(b, 48).unwrap_or(0),
                    entsize: e.u64(b, 56).unwrap_or(0),
                }
            } else {
                Section {
                    index: sections.len(),
                    name: String::new(),
                    sh_type: e.u32(b, 4).unwrap_or(0),
                    flags: u64::from(e.u32(b, 8).unwrap_or(0)),
                    addr: u64::from(e.u32(b, 12).unwrap_or(0)),
                    offset: u64::from(e.u32(b, 16).unwrap_or(0)),
                    size: u64::from(e.u32(b, 20).unwrap_or(0)),
                    link: e.u32(b, 24).unwrap_or(0),
                    addralign: u64::from(e.u32(b, 32).unwrap_or(0)),
                    entsize: u64::from(e.u32(b, 36).unwrap_or(0)),
                }
            };
            let name_off = e.u32(b, 0).unwrap_or(0);
            sections.push((s, name_off));
        }
        let strtab = if strndx == u64::from(SHN_UNDEF) {
            None
        } else {
            let tab = usize::try_from(strndx)
                .ok()
                .and_then(|i| sections.get(i))
                // Section names cannot be compressed and must come from a file-backed section.
                .filter(|(s, _)| s.flags & SHF_COMPRESSED == 0)
                .and_then(|(s, _)| self.section_data(s));
            if tab.is_none() && count > 0 {
                self.header_problems
                    .push("section name string table unreadable".into());
            }
            tab
        };
        if let Some(tab) = &strtab {
            let bad = sections
                .iter()
                .filter(|(_, name_off)| *name_off != 0 && *name_off as usize >= tab.len())
                .count();
            if bad > 0 {
                self.header_problems
                    .push(format!("{bad} section names outside the string table"));
            }
        }
        self.sections = sections
            .into_iter()
            .map(|(mut s, name_off)| {
                if let Some(tab) = &strtab {
                    s.name = cstr_at(tab, name_off as usize);
                }
                s
            })
            .collect();
        Some(first_info)
    }

    fn sh_field_size(&self, b: &[u8]) -> u64 {
        if self.is64 {
            self.endian.u64(b, 32).unwrap_or(0)
        } else {
            u64::from(self.endian.u32(b, 20).unwrap_or(0))
        }
    }

    fn load_phdrs(&mut self, phoff: u64, phentsize: u16, phnum: u64) {
        if phnum == 0 {
            return;
        }
        if phoff == 0 {
            self.header_problems
                .push(format!("{phnum} program headers without a table"));
            return;
        }
        let want = if self.is64 { 56 } else { 32 };
        if usize::from(phentsize) < want || phnum > MAX_ENTRIES {
            self.header_problems
                .push(format!("bad program header table ({phentsize} x {phnum})"));
            return;
        }
        let ent = u64::from(phentsize);
        let Some(table) = phnum.checked_mul(ent).and_then(|len| self.read(phoff, len)) else {
            self.header_problems
                .push("program header table truncated".into());
            return;
        };
        let e = self.endian;
        for i in 0..phnum {
            let Some(b) = i
                .checked_mul(ent)
                .and_then(|o| usize::try_from(o).ok())
                .and_then(|o| table.get(o..))
            else {
                break;
            };
            let p = if self.is64 {
                Phdr {
                    p_type: e.u32(b, 0).unwrap_or(0),
                    flags: e.u32(b, 4).unwrap_or(0),
                    offset: e.u64(b, 8).unwrap_or(0),
                    vaddr: e.u64(b, 16).unwrap_or(0),
                    filesz: e.u64(b, 32).unwrap_or(0),
                    memsz: e.u64(b, 40).unwrap_or(0),
                    align: e.u64(b, 48).unwrap_or(0),
                }
            } else {
                Phdr {
                    p_type: e.u32(b, 0).unwrap_or(0),
                    offset: u64::from(e.u32(b, 4).unwrap_or(0)),
                    vaddr: u64::from(e.u32(b, 8).unwrap_or(0)),
                    filesz: u64::from(e.u32(b, 16).unwrap_or(0)),
                    memsz: u64::from(e.u32(b, 20).unwrap_or(0)),
                    flags: e.u32(b, 24).unwrap_or(0),
                    align: u64::from(e.u32(b, 28).unwrap_or(0)),
                }
            };
            self.phdrs.push(p);
        }
    }

    /// Size of an address in bytes.
    pub fn addr_size(&self) -> u8 {
        if self.is64 { 8 } else { 4 }
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn sections_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Section> {
        self.sections.iter().filter(move |s| s.name == name)
    }

    /// Raw (possibly compressed) contents of a section with file data.
    pub fn section_data(&self, s: &Section) -> Option<Vec<u8>> {
        if !s.has_file_data() {
            return None;
        }
        self.read(s.offset, s.size)
    }

    /// The `PT_LOAD` segment containing virtual address `addr`.
    pub fn load_segment_for(&self, addr: u64) -> Option<&Phdr> {
        self.phdrs
            .iter()
            .find(|p| p.p_type == PT_LOAD && p.contains_vaddr(addr))
    }

    /// Read the symbol table of `s` (`SHT_SYMTAB` or `SHT_DYNSYM`) with names from its
    /// linked string table, or `None` if the table cannot be read. Adds what is wrong with
    /// the table to `problems`.
    pub fn symbols(&self, s: &Section, problems: &mut Vec<String>) -> Option<Vec<Sym>> {
        let mut out = Vec::new();
        let ent: usize = if self.is64 { 24 } else { 16 };
        let Some(data) = self.section_data(s) else {
            problems.push(format!("{}: contents unreadable", s.name));
            return None;
        };
        if s.entsize != ent as u64 {
            problems.push(format!("{}: sh_entsize {} is not {ent}", s.name, s.entsize));
        }
        if data.len() % ent != 0 {
            problems.push(format!("{}: partial last entry", s.name));
        }
        if (data.len() / ent) as u64 > MAX_ENTRIES {
            problems.push(format!("{}: over {MAX_ENTRIES} symbols", s.name));
        }
        let strtab = usize::try_from(s.link)
            .ok()
            .and_then(|i| self.sections.get(i))
            .and_then(|st| self.section_data(st));
        if strtab.is_none() {
            problems.push(format!("{}: string table unreadable", s.name));
        }
        let strtab = strtab.unwrap_or_default();
        let shndx_data = self
            .sections
            .iter()
            .find(|sec| sec.sh_type == SHT_SYMTAB_SHNDX && sec.link as usize == s.index)
            .and_then(|sec| self.section_data(sec));
        let mut bad_names = 0u64;
        let mut bad_xindex = 0u64;
        let e = self.endian;
        for (sym_idx, b) in data
            .chunks_exact(ent)
            .take(MAX_ENTRIES as usize)
            .enumerate()
        {
            let name_off = e.u32(b, 0).unwrap_or(0) as usize;
            let (value, size, info, raw_shndx) = if self.is64 {
                (
                    e.u64(b, 8).unwrap_or(0),
                    e.u64(b, 16).unwrap_or(0),
                    b.get(4).copied().unwrap_or(0),
                    e.u16(b, 6).unwrap_or(0),
                )
            } else {
                (
                    u64::from(e.u32(b, 4).unwrap_or(0)),
                    u64::from(e.u32(b, 8).unwrap_or(0)),
                    b.get(12).copied().unwrap_or(0),
                    e.u16(b, 14).unwrap_or(0),
                )
            };
            let section_index = if raw_shndx == SHN_XINDEX {
                let resolved = shndx_data
                    .as_deref()
                    .and_then(|tbl| sym_idx.checked_mul(4).and_then(|off| e.u32(tbl, off)));
                match resolved {
                    Some(0) => None,
                    Some(idx) => usize::try_from(idx).ok(),
                    None => {
                        bad_xindex += 1;
                        None
                    }
                }
            } else if raw_shndx == SHN_UNDEF || raw_shndx >= SHN_LORESERVE {
                None
            } else {
                Some(usize::from(raw_shndx))
            };
            bad_names += u64::from(!strtab.is_empty() && name_off >= strtab.len());
            out.push(Sym {
                name: cstr_at(&strtab, name_off),
                value,
                size,
                st_type: info & 0xf,
                section_index,
            });
        }
        if bad_names > 0 {
            problems.push(format!(
                "{}: {bad_names} names outside the string table",
                s.name
            ));
        }
        if bad_xindex > 0 {
            problems.push(format!(
                "{}: {bad_xindex} SHN_XINDEX entries without SHT_SYMTAB_SHNDX data",
                s.name
            ));
        }
        Some(out)
    }

    /// Iterate the notes in a `SHT_NOTE` section's bytes (gABI §5, Note Section). The second
    /// value is `false` if they end in the middle of a note.
    pub fn notes(&self, data: &[u8], align: u64) -> (Vec<Note>, bool) {
        let mut out = Vec::new();
        let e = self.endian;
        let align = if align == 8 { 8usize } else { 4usize };
        let pad = |n: usize| n.checked_add(align - 1).map(|v| v & !(align - 1));
        let mut off = 0usize;
        while off.saturating_add(12) <= data.len() {
            let (Some(namesz), Some(descsz), Some(ntype)) =
                (e.u32(data, off), e.u32(data, off + 4), e.u32(data, off + 8))
            else {
                break;
            };
            let name_start = off + 12;
            let Some(name_end) = name_start.checked_add(namesz as usize) else {
                break;
            };
            let Some(desc_start) = pad(name_end) else {
                break;
            };
            let Some(desc_end) = desc_start.checked_add(descsz as usize) else {
                break;
            };
            let (Some(name), Some(desc)) = (
                data.get(name_start..name_end),
                data.get(desc_start..desc_end),
            ) else {
                break;
            };
            out.push(Note {
                name: name.split(|&b| b == 0).next().unwrap_or(&[]).to_vec(),
                ntype,
                desc: desc.to_vec(),
            });
            match pad(desc_end) {
                Some(next) if next > off => off = next,
                _ => break,
            }
        }
        let rest = data.get(off..).unwrap_or(&[]);
        (out, rest.iter().all(|&b| b == 0))
    }

    /// The `NT_GNU_BUILD_ID` descriptor, from `SHT_NOTE` sections or, without sections,
    /// from `PT_NOTE` segments.
    pub fn build_id(&self) -> Option<Vec<u8>> {
        self.build_id_reporting(&mut Vec::new())
    }

    /// [`Self::build_id`], adding what is wrong with the notes read to `problems`.
    pub fn build_id_reporting(&self, problems: &mut Vec<String>) -> Option<Vec<u8>> {
        for s in self.sections.iter().filter(|s| s.sh_type == SHT_NOTE) {
            let Some(data) = self.section_data(s) else {
                problems.push(format!("{}: contents unreadable", s.name));
                continue;
            };
            let (notes, complete) = self.notes(&data, s.addralign);
            if !complete {
                problems.push(format!("{}: truncated note", s.name));
            }
            if let Some(n) = notes
                .into_iter()
                .find(|n| n.name == b"GNU" && n.ntype == NT_GNU_BUILD_ID && !n.desc.is_empty())
            {
                return Some(n.desc);
            }
        }
        // PT_NOTE = 4 (gABI §5, Figure 5-2).
        for p in self.phdrs.iter().filter(|p| p.p_type == 4) {
            let Some(data) = self.read(p.offset, p.filesz) else {
                problems.push(format!("PT_NOTE at {:#x}: contents unreadable", p.offset));
                continue;
            };
            let (notes, complete) = self.notes(&data, p.align);
            if !complete {
                problems.push(format!("PT_NOTE at {:#x}: truncated note", p.offset));
            }
            if let Some(n) = notes
                .into_iter()
                .find(|n| n.name == b"GNU" && n.ntype == NT_GNU_BUILD_ID && !n.desc.is_empty())
            {
                return Some(n.desc);
            }
        }
        None
    }
}

/// One ELF note (gABI §5, Note Section).
#[derive(Clone, Debug)]
pub struct Note {
    pub name: Vec<u8>,
    pub ntype: u32,
    pub desc: Vec<u8>,
}

/// NUL-terminated string at `off` in `tab`, lossily decoded.
pub fn cstr_at(tab: &[u8], off: usize) -> String {
    let Some(rest) = tab.get(off..) else {
        return String::new();
    };
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(rest.get(..end).unwrap_or(&[])).into_owned()
}

/// Short `e_machine` name, matching the Debian architecture family where one exists.
pub fn machine_name(machine: u16, is64: bool) -> String {
    match machine {
        EM_386 => "i386".into(),
        EM_X86_64 => {
            if is64 {
                "x86_64".into()
            } else {
                "x32".into()
            }
        }
        EM_ARM => "arm".into(),
        EM_AARCH64 => "aarch64".into(),
        EM_RISCV if is64 => "riscv64".into(),
        EM_PPC => "ppc".into(),
        EM_PPC64 => "ppc64".into(),
        EM_S390 => {
            if is64 {
                "s390x".into()
            } else {
                "s390".into()
            }
        }
        EM_LOONGARCH => "loongarch".into(),
        8 => "mips".into(),
        43 => "sparcv9".into(),
        247 => "bpf".into(),
        other => format!("em{other}"),
    }
}

/// Decompress an `SHF_COMPRESSED` section (ELF gABI 4.3 draft §3.7) or a legacy GNU
/// `.zdebug_*` section (`"ZLIB"` + 8-byte big-endian size, as produced by GNU binutils
/// `--compress-debug-sections=zlib-gnu`).
pub fn decompress_section(
    elf: &Elf,
    s: &Section,
    raw: Vec<u8>,
) -> Result<(Vec<u8>, &'static str), String> {
    let (out, encoding, expected) = if s.flags & SHF_COMPRESSED != 0 {
        let e = elf.endian;
        let (ch_type, ch_size, hdr) = if elf.is64 {
            (e.u32(&raw, 0), e.u64(&raw, 8), 24usize)
        } else {
            (e.u32(&raw, 0), e.u32(&raw, 4).map(u64::from), 12usize)
        };
        let (Some(ch_type), Some(ch_size)) = (ch_type, ch_size) else {
            return Err("truncated Chdr".into());
        };
        let payload = raw.get(hdr..).ok_or("truncated Chdr")?;
        let (out, encoding) = match ch_type {
            ELFCOMPRESS_ZLIB => (zlib_decompress(payload, ch_size)?, "zlib"),
            ELFCOMPRESS_ZSTD => (zstd_decompress(payload, ch_size)?, "zstd"),
            other => return Err(format!("unknown ch_type {other}")),
        };
        (out, encoding, ch_size)
    } else if raw.starts_with(b"ZLIB") {
        let size_bytes: [u8; 8] = raw
            .get(4..12)
            .and_then(|b| b.try_into().ok())
            .ok_or("truncated ZLIB header")?;
        let size = u64::from_be_bytes(size_bytes);
        let payload = raw.get(12..).ok_or("truncated ZLIB header")?;
        (zlib_decompress(payload, size)?, "zlib-gnu", size)
    } else {
        return Ok((raw, "none"));
    };
    if out.len() as u64 != expected {
        return Err(format!(
            "expected {expected} bytes but decompressed {}",
            out.len()
        ));
    }
    Ok((out, encoding))
}

fn zlib_decompress(mut payload: &[u8], expected: u64) -> Result<Vec<u8>, String> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    if expected > MAX_READ || expected >= isize::MAX as u64 {
        return Err("zlib: section too large".into());
    }
    let limit = expected as usize;
    // Grow output lazily so a small corrupt payload with a huge declared size cannot force an
    // upfront allocation. Retain TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF so the full decoded
    // prefix remains the LZ77 history buffer across resizes.
    let initial = if limit == 0 {
        0
    } else {
        payload.len().saturating_mul(2).clamp(64, 65_536).min(limit)
    };
    let mut out = vec![0; initial];
    let mut out_pos = 0usize;
    // The decoder validates the stream header and Adler-32 (RFC 1950 §§2.2–2.3).
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
        | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut state = Box::<DecompressorOxide>::default();
    loop {
        let (status, consumed, written) = decompress(&mut state, payload, &mut out, out_pos, flags);
        payload = &payload[consumed..];
        out_pos += written;
        match status {
            TINFLStatus::Done => break,
            TINFLStatus::HasMoreOutput => {
                if out.len() == limit {
                    return Err("zlib: output exceeds declared section size".into());
                }
                let next = out.len().saturating_mul(2).max(4096).min(limit);
                out.resize(next, 0);
            }
            other => return Err(format!("zlib: {other:?}")),
        }
    }
    // RFC 1950 §2.2: Adler-32 ends the stream, and the section holds nothing else (ELF gABI
    // 4.3 draft §3.7).
    if !payload.is_empty() {
        return Err(format!("zlib: {} bytes after the stream", payload.len()));
    }
    out.truncate(out_pos);
    Ok(out)
}

/// Whether the frame header at the start of `frame` has a `Frame_Content_Size` field
/// (RFC 8878 §3.1.1.1.1). The field can hold an explicit 0.
fn zstd_has_content_size(frame: &[u8]) -> bool {
    const FCS_FLAG: u8 = 0xc0;
    const SINGLE_SEGMENT_FLAG: u8 = 0x20;
    // The descriptor follows the 4-byte magic number.
    frame
        .get(4)
        .is_some_and(|descriptor| descriptor & (FCS_FLAG | SINGLE_SEGMENT_FLAG) != 0)
}

fn zstd_decompress(mut payload: &[u8], expected: u64) -> Result<Vec<u8>, String> {
    // Leave room for one extra byte to detect output exceeding the ELF size.
    if expected > MAX_READ || expected >= isize::MAX as u64 {
        return Err("zstd: section too large".into());
    }
    if payload.is_empty() {
        return Err("zstd: missing frame".into());
    }

    // Bound the history window independently of the output size. RFC 8878 §3.1.1.1.2
    // recommends that decoders support at least 8 MiB.
    let mut frame = FrameDecoder::new();
    frame.set_max_window_size(128 << 20);
    let mut out = Vec::new();
    // RFC 8878 §3.1 allows multiple ordinary and skippable frames in one stream.
    while !payload.is_empty() {
        // RFC 8878 §§3.1.1 and 3.1.1.1.1. Skippable frames have a
        // length here instead of a Frame_Header_Descriptor.
        if let [0x28, 0xb5, 0x2f, 0xfd, descriptor, ..] = payload
            && descriptor & 0x08 != 0
        {
            return Err("zstd: reserved frame header bit set".into());
        }
        let has_size = zstd_has_content_size(payload);
        let mut decoder = match StreamingDecoder::new_with_decoder(&mut payload, &mut frame) {
            Ok(decoder) => decoder,
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                let skip =
                    usize::try_from(length).map_err(|_| "zstd: truncated skippable frame")?;
                payload = payload
                    .get(skip..)
                    .ok_or("zstd: truncated skippable frame")?;
                continue;
            }
            Err(e) => return Err(format!("zstd: {e}")),
        };
        let remaining = expected
            .checked_sub(out.len() as u64)
            .ok_or("zstd: output exceeds declared section size")?;
        let frame_size = decoder.decoder.content_size();
        if frame_size > remaining {
            return Err("zstd: output exceeds declared section size".into());
        }
        let decoded = (&mut decoder)
            .take(remaining + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd: {e}"))? as u64;
        if decoded > remaining {
            return Err("zstd: output exceeds declared section size".into());
        }
        if has_size && decoded != frame_size {
            return Err("zstd: decoded size does not match the frame header".into());
        }
        // RFC 8878 §3.1.1: an optional content checksum covers the decoded frame.
        if let Some(checksum) = decoder.decoder.get_checksum_from_data()
            && decoder.decoder.get_calculated_checksum() != Some(checksum)
        {
            return Err("zstd: content checksum mismatch".into());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8878 §3.1 frame containing "abc", generated with `zstd --check`.
    const ZSTD_ABC: &[u8] = b"\x28\xb5\x2f\xfd\x04\x58\x19\x00\x00abc\x99\x09\x77\xad";

    // RFC 1950 §2.2 zlib stream with a stored "abc" block and its Adler-32.
    const ZLIB_ABC: &[u8] = b"\x78\x01\x01\x03\x00\xfc\xffabc\x02\x4d\x01\x27";

    #[test]
    fn zlib_decodes_stored_and_fixed_blocks() {
        assert_eq!(zlib_decompress(ZLIB_ABC, 3).unwrap(), b"abc");
        // Fixed-Huffman "a" produced by zlib level 9.
        let fixed = b"\x78\xda\x4b\x04\x00\x00\x62\x00\x62";
        assert_eq!(zlib_decompress(fixed, 1).unwrap(), b"a");
    }

    #[test]
    fn zlib_rejects_a_missing_checksum() {
        assert!(zlib_decompress(&ZLIB_ABC[..10], 3).is_err());
    }

    #[test]
    fn zlib_rejects_output_larger_than_declared() {
        assert!(zlib_decompress(ZLIB_ABC, 2).is_err());
    }

    #[test]
    fn zlib_rejects_bytes_after_the_checksum() {
        for (stream, size) in [(ZLIB_ABC, 3), (b"\x78\x01\x03\x00\x00\x00\x00\x01", 0)] {
            assert!(zlib_decompress(stream, size).is_ok());
            let longer = [stream, b"\0"].concat();
            assert!(zlib_decompress(&longer, size).is_err());
        }
    }

    #[test]
    fn zlib_grows_lazily_without_allocating_declared_max_upfront() {
        // Tiny truncated payload declaring the 2 GiB cap must fail immediately without reserving
        // 2 GiB of memory.
        assert!(zlib_decompress(b"", MAX_READ).is_err());
        assert!(zlib_decompress(&ZLIB_ABC[..4], MAX_READ).is_err());

        // Multi-chunk inflation: 40-byte RFC 1950 zlib stream for 12 KiB of "abcd" repeats
        // (> initial 80-byte buffer), exercising multiple HasMoreOutput resizes and Adler-32.
        const ZLIB_ABCD_12K: &[u8] = &[
            120, 218, 237, 195, 49, 13, 0, 0, 8, 3, 48, 173, 131, 249, 215, 128, 13, 142, 54, 105,
            102, 27, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 85, 245, 245, 3, 42, 205, 121, 15,
        ];
        let plain = b"abcd".repeat(3072);
        assert_eq!(
            zlib_decompress(ZLIB_ABCD_12K, plain.len() as u64).unwrap(),
            plain
        );
        assert!(zlib_decompress(ZLIB_ABCD_12K, (plain.len() - 1) as u64).is_err());
    }

    #[test]
    fn zstd_checks_an_explicit_content_size_of_zero() {
        // RFC 8878 §3.1.1: magic, descriptor, window or content size, then one last raw
        // block. A single-segment frame has a content size and no window descriptor.
        let raw_block = |head: &[u8], data: &[u8]| {
            let block = ((data.len() as u32) << 3 | 1).to_le_bytes();
            [b"\x28\xb5\x2f\xfd", head, &block[..3], data].concat()
        };
        let omitted = raw_block(&[0x00, 0x58], b"a");
        assert_eq!(zstd_decompress(&omitted, 1).unwrap(), b"a");
        // The two-byte field holds the size minus 256, so use the four-byte form.
        let sized = |size| raw_block(&[0x80, 0x58, size, 0, 0, 0], b"a");
        assert_eq!(zstd_decompress(&sized(1), 1).unwrap(), b"a");
        assert!(zstd_decompress(&sized(0), 1).is_err());
        let empty = raw_block(&[0x80, 0x58, 0, 0, 0, 0], b"");
        assert_eq!(zstd_decompress(&empty, 0).unwrap(), b"");
    }

    #[test]
    fn zstd_rejects_output_larger_than_declared() {
        assert!(zstd_decompress(ZSTD_ABC, 2).is_err());
    }

    #[test]
    fn zstd_decodes_concatenated_frames_with_metadata() {
        // RFC 8878 §3.1.2 skippable frame with one byte of metadata.
        let skippable = b"\x50\x2a\x4d\x18\x01\x00\x00\x00x";
        let payload = [ZSTD_ABC, skippable, ZSTD_ABC].concat();
        assert_eq!(zstd_decompress(&payload, 6).unwrap(), b"abcabc");
    }

    #[test]
    fn zstd_checks_the_reserved_bit_on_each_ordinary_frame() {
        let mut bad = ZSTD_ABC.to_vec();
        bad[4] |= 8; // RFC 8878 §3.1.1.1.1 Reserved_bit
        assert!(zstd_decompress(&[ZSTD_ABC, &bad].concat(), 6).is_err());
        let skip = b"\x50\x2a\x4d\x18\x08\0\0\0metadata";
        assert_eq!(
            zstd_decompress(&[skip.as_slice(), ZSTD_ABC].concat(), 3).unwrap(),
            b"abc"
        );
    }

    #[test]
    fn zstd_rejects_bad_checksum() {
        let mut payload = ZSTD_ABC.to_vec();
        *payload.last_mut().unwrap() ^= 1;
        assert!(zstd_decompress(&payload, 3).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "writes a temporary file")]
    fn pn_xnum_reads_section_zero_even_when_sh_size_is_zero() {
        for is64 in [true, false] {
            let (eh_size, ph_size, sh_size) = if is64 { (64, 56, 64) } else { (52, 32, 40) };
            let phoff = eh_size;
            let shoff = phoff + 2 * ph_size;
            let mut img = vec![0u8; shoff + sh_size];
            img[..4].copy_from_slice(b"\x7fELF");
            img[4] = if is64 { 2 } else { 1 };
            img[5] = 1; // ELFDATA2LSB
            img[6] = 1; // EV_CURRENT
            img[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
            img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            if is64 {
                img[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
                img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
                img[52..54].copy_from_slice(&(eh_size as u16).to_le_bytes());
                img[54..56].copy_from_slice(&(ph_size as u16).to_le_bytes());
                img[56..58].copy_from_slice(&0xffffu16.to_le_bytes()); // PN_XNUM
                img[58..60].copy_from_slice(&(sh_size as u16).to_le_bytes());
                img[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum == 0
                img[shoff + 44..shoff + 48].copy_from_slice(&2u32.to_le_bytes()); // sh_info = 2
            } else {
                img[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
                img[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
                img[40..42].copy_from_slice(&(eh_size as u16).to_le_bytes());
                img[42..44].copy_from_slice(&(ph_size as u16).to_le_bytes());
                img[44..46].copy_from_slice(&0xffffu16.to_le_bytes()); // PN_XNUM
                img[46..48].copy_from_slice(&(sh_size as u16).to_le_bytes());
                img[48..50].copy_from_slice(&0u16.to_le_bytes()); // e_shnum == 0
                img[shoff + 28..shoff + 32].copy_from_slice(&2u32.to_le_bytes()); // sh_info = 2
            }
            // Populate 2 valid PT_LOAD headers.
            for i in 0..2 {
                let p = phoff + i * ph_size;
                img[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            }

            let path = std::env::temp_dir().join(format!(
                "reunwind-audit-pnxnum-{}-{}.elf",
                if is64 { 64 } else { 32 },
                std::process::id()
            ));
            std::fs::write(&path, &img).unwrap();
            let elf = Elf::open(&path).unwrap();
            let _ = std::fs::remove_file(&path);
            assert_eq!(elf.phdrs.len(), 2, "is64={is64}");
            assert!(elf.sections.is_empty(), "is64={is64}");
            assert!(elf.header_problems.is_empty(), "{:?}", elf.header_problems);
        }

        // Without section header 0 (e_shoff == 0), PN_XNUM still records the problem.
        let mut img = vec![0u8; 64];
        img[..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
        img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
        let path = std::env::temp_dir().join(format!(
            "reunwind-audit-pnxnum-missing-{}.elf",
            std::process::id()
        ));
        std::fs::write(&path, &img).unwrap();
        let elf = Elf::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(elf.phdrs.is_empty());
        assert!(
            elf.header_problems
                .iter()
                .any(|p| p == "PN_XNUM without section header 0"),
            "{:?}",
            elf.header_problems
        );
    }
}
