// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `objcopy --compress-debug-sections=zlib` output must not reach the DWARF reader.

#![cfg(test)]

use std::fs;
use std::path::Path;
use std::process::Command;

use reunwind_elf::{ELFCOMPRESS_ZLIB, Elf32File, Elf64File, SHF_COMPRESSED};

fn assemble(dir: &Path, bits: &str) -> Vec<u8> {
    let source = dir.join(format!("frame{bits}.s"));
    let object = dir.join(format!("frame{bits}.o"));
    let compressed = dir.join(format!("frame{bits}.zlib.o"));
    // A repeated payload is large enough for objcopy to keep the compressed form.
    let mut assembly = String::from(".section .debug_frame,\"\",@progbits\n.byte ");
    assembly.push_str(&["0xab"; 256].join(","));
    assembly.push('\n');
    fs::write(&source, assembly).unwrap();
    let as_status = Command::new("as")
        .args([format!("--{bits}"), source.display().to_string()])
        .arg("-o")
        .arg(&object)
        .status()
        .expect("as");
    assert!(as_status.success(), "as --{bits}");
    let copy_status = Command::new("objcopy")
        .args(["--compress-debug-sections=zlib"])
        .arg(&object)
        .arg(&compressed)
        .status()
        .expect("objcopy");
    assert!(copy_status.success(), "objcopy");
    fs::read(compressed).unwrap()
}

fn assert_hidden(flags: u64, payload: Option<&[u8]>, range: Option<reunwind_elf::ElfRange>) {
    assert_ne!(flags & SHF_COMPRESSED, 0);
    let bytes = payload.expect("compressed section bytes");
    assert!(bytes.len() > 4);
    assert_eq!(
        u32::from_le_bytes(bytes[..4].try_into().unwrap()),
        ELFCOMPRESS_ZLIB
    );
    assert!(range.is_none());
}

#[test]
fn objcopy_zlib_debug_frame_stays_out_of_runtime_lookup() {
    let dir = std::env::temp_dir().join(format!("unwind-compressed-frame-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();

    let elf64 = assemble(&dir, "64");
    let parsed = Elf64File::parse(&elf64).expect("ELF64");
    let section = parsed.find_section_by_name(b".debug_frame").unwrap();
    assert_hidden(
        section.sh_flags,
        parsed.section_bytes(&section),
        parsed.debug_frame_range(),
    );

    let elf32 = assemble(&dir, "32");
    let parsed = Elf32File::parse(&elf32).expect("ELF32");
    let section = (0..parsed.section_header_count())
        .filter_map(|index| parsed.shdr(index))
        .find(|section| parsed.section_name(section) == Some(b".debug_frame".as_slice()))
        .unwrap();
    let start = usize::try_from(section.file_offset).unwrap();
    let end = start + usize::try_from(section.size).unwrap();
    assert_hidden(
        u64::from(section.flags),
        elf32.get(start..end),
        parsed.debug_frame_range(),
    );

    let _ = fs::remove_dir_all(&dir);
}
