// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Inspect this executable or ELF files from any supported unwind target.
//! Run with `cargo run -p reunwind-elf --example readelf -- --help`.

use std::{env, fs, path::PathBuf, process::ExitCode};

use reunwind_elf::{
    ByteOrder, ELF_MAGIC, ELFCLASS32, ELFCLASS64, ELFDATA2MSB, Elf32File, Elf64File, PT_ARM_EXIDX,
    PT_DYNAMIC, PT_GNU_EH_FRAME, PT_LOAD, PT_NOTE,
};

const USAGE: &str = "Usage: readelf [-hlS] [--] [FILE ...]
  -h  Show the ELF header summary
  -l  List program headers
  -S  List section headers
With no flags, show the ELF header and unwind metadata. With no files, inspect this executable.";

#[derive(Default)]
struct Options {
    header: bool,
    programs: bool,
    sections: bool,
}

// System V gABI, ELF header e_machine (and the RISC-V ELF psABI for EM_RISCV).
fn machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "i386",
        22 => "IBM S/390",
        40 => "Arm",
        62 => "x86-64",
        183 => "AArch64",
        243 => "RISC-V",
        258 => "LoongArch",
        _ => "unknown",
    }
}

// System V gABI, program header p_type, LSB Core §10, and AAELF32 (PT_ARM_EXIDX).
fn segment_name(kind: u32, machine: u16) -> &'static str {
    match kind {
        0 => "NULL",
        PT_LOAD => "LOAD",
        PT_DYNAMIC => "DYNAMIC",
        3 => "INTERP",
        PT_NOTE => "NOTE",
        6 => "PHDR",
        7 => "TLS",
        PT_GNU_EH_FRAME => "GNU_EH_FRAME",
        0x6474_e551 => "GNU_STACK",
        0x6474_e552 => "GNU_RELRO",
        PT_ARM_EXIDX if machine == 40 => "ARM_EXIDX",
        _ => "other",
    }
}

enum Image<'a> {
    Elf32(Elf32File<'a>),
    Elf64(Elf64File<'a>),
}

struct Segment {
    kind: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    mem_size: u64,
    flags: u32,
}

struct Section<'a> {
    name: Option<&'a [u8]>,
    kind: u32,
    offset: u64,
    address: u64,
    size: u64,
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if !bytes.starts_with(&ELF_MAGIC) {
            return Err("missing ELF magic");
        }
        // System V gABI, e_ident[EI_CLASS] and e_ident[EI_DATA].
        match bytes.get(4) {
            Some(&ELFCLASS32) if bytes.get(5) == Some(&ELFDATA2MSB) => {
                Err("big-endian ELF32 is unsupported")
            }
            Some(&ELFCLASS32) => Elf32File::parse(bytes)
                .map(Self::Elf32)
                .ok_or("invalid ELF32 header"),
            Some(&ELFCLASS64) => Elf64File::parse(bytes)
                .map(Self::Elf64)
                .ok_or("invalid ELF64 header"),
            _ => Err("missing or unsupported ELF class"),
        }
    }

    fn segment(&self, index: usize) -> Option<Segment> {
        Some(match self {
            Self::Elf32(file) => {
                let p = file.phdr(index)?;
                Segment {
                    kind: p.kind,
                    offset: p.file_offset.into(),
                    address: p.vaddr.into(),
                    file_size: p.file_size.into(),
                    mem_size: p.mem_size.into(),
                    flags: p.flags,
                }
            }
            Self::Elf64(file) => {
                let p = file.phdr(index)?;
                Segment {
                    kind: p.p_type,
                    offset: p.p_offset,
                    address: p.p_vaddr,
                    file_size: p.p_filesz,
                    mem_size: p.p_memsz,
                    flags: p.p_flags,
                }
            }
        })
    }

    fn section(&self, index: usize) -> Option<Section<'a>> {
        Some(match self {
            Self::Elf32(file) => {
                let s = file.shdr(index)?;
                Section {
                    name: file.section_name(&s),
                    kind: s.kind,
                    offset: s.file_offset.into(),
                    address: s.vaddr.into(),
                    size: s.size.into(),
                }
            }
            Self::Elf64(file) => {
                let s = file.shdr(index)?;
                Section {
                    name: file.section_name(&s),
                    kind: s.sh_type,
                    offset: s.sh_offset,
                    address: s.sh_addr,
                    size: s.sh_size,
                }
            }
        })
    }

    fn dump(&self, options: &Options) -> Result<(), &'static str> {
        let (class, order, machine, entry, programs, sections) = match self {
            Self::Elf32(f) => (
                "ELF32",
                ByteOrder::Little,
                f.machine(),
                u64::from(f.entry()),
                f.program_header_count(),
                f.section_header_count(),
            ),
            Self::Elf64(f) => {
                let h = f.header();
                (
                    "ELF64",
                    f.byte_order(),
                    h.e_machine,
                    h.e_entry,
                    f.program_header_count(),
                    f.section_header_count(),
                )
            }
        };
        let summary = !(options.header || options.programs || options.sections);
        if options.header || summary {
            let endian = match order {
                ByteOrder::Little => "little",
                ByteOrder::Big => "big",
            };
            println!(
                "  Class: {class}\n  Byte order: {endian}-endian\n  Machine: {} ({machine})",
                machine_name(machine)
            );
            println!(
                "  Entry point: {entry:#x}\n  Program headers: {programs}\n  Section headers: {sections}"
            );
        }
        if summary {
            let id = match self {
                Self::Elf32(f) => f.gnu_build_id(),
                Self::Elf64(f) => f.gnu_build_id(),
            };
            if let Some(id) = id {
                print!("  Build ID: ");
                for byte in id {
                    print!("{byte:02x}");
                }
                println!();
            }
            println!("Unwind metadata (virtual address and size):");
        }
        if options.programs {
            println!(
                "Program headers:\n  [Nr] Type          Value      Offset     VirtAddr   FileSize   MemSize    Flags"
            );
        }
        let mut found = false;
        if options.programs || summary {
            for i in 0..programs {
                let p = self.segment(i).ok_or("invalid program header table")?;
                let name = segment_name(p.kind, machine);
                if options.programs {
                    println!(
                        "  [{i:2}] {name:13} {:#010x} {:#010x} {:#010x} {:#010x} {:#010x} {:#x}",
                        p.kind, p.offset, p.address, p.file_size, p.mem_size, p.flags
                    );
                } else if matches!(name, "GNU_EH_FRAME" | "ARM_EXIDX") {
                    println!("  PT_{name}: {:#x}  {:#x}", p.address, p.file_size);
                    found = true;
                }
            }
        }
        if options.sections {
            println!("Section headers:\n  [Nr] Type       Offset     VirtAddr   Size       Name");
        }
        if options.sections || summary {
            for i in 0..sections {
                let s = self.section(i).ok_or("invalid section header table")?;
                let name = s.name.unwrap_or(b"<unnamed>").escape_ascii();
                if options.sections {
                    println!(
                        "  [{i:2}] {:#010x} {:#010x} {:#010x} {:#010x} {name}",
                        s.kind, s.offset, s.address, s.size
                    );
                } else if matches!(
                    s.name,
                    Some(b".eh_frame_hdr" | b".eh_frame" | b".debug_frame" | b".ARM.exidx")
                ) {
                    println!("  {name}: {:#x}  {:#x}", s.address, s.size);
                    found = true;
                }
            }
        }
        if summary && !found {
            println!("  none");
        }
        Ok(())
    }
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut options = Options::default();
    let mut files = Vec::new();
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--" {
            files.extend(args.map(PathBuf::from));
            break;
        }
        if arg == "--help" {
            println!("{USAGE}");
            return Ok(ExitCode::SUCCESS);
        }
        if let Some(flags) = arg
            .to_str()
            .and_then(|s| s.strip_prefix('-'))
            .filter(|s| !s.is_empty())
        {
            for flag in flags.chars() {
                match flag {
                    'h' => options.header = true,
                    'l' => options.programs = true,
                    'S' => options.sections = true,
                    _ => {
                        return Err(
                            format!("unknown option {}\n{USAGE}", arg.to_string_lossy()).into()
                        );
                    }
                }
            }
        } else {
            files.push(PathBuf::from(arg));
        }
    }
    if files.is_empty() {
        files.push(env::current_exe()?);
    }
    let mut status = ExitCode::SUCCESS;
    for file in files {
        println!("File: {}", file.display());
        let result = fs::read(&file).and_then(|bytes| {
            Image::parse(&bytes)
                .and_then(|elf| elf.dump(&options))
                .map_err(std::io::Error::other)
        });
        if let Err(e) = result {
            eprintln!("{}: {e}", file.display());
            status = ExitCode::FAILURE;
        }
    }
    Ok(status)
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("{e}");
        ExitCode::FAILURE
    })
}
