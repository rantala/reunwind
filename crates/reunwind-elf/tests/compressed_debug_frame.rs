// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Compressed `.debug_frame` contents must not reach the DWARF reader. Both ELF classes are
//! built by hand for every host, and by `as` and `objcopy` on x86 hosts.

#![cfg(test)]

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use std::{fs, path::Path, process::Command};

use reunwind_elf::{ELFCOMPRESS_ZLIB, Elf32File, Elf64File, SHF_COMPRESSED};

/// A relocatable object with one section compressed as gABI ch. 4, "Compression Header"
/// describes. The payload is one stored zlib block (RFC 1950, RFC 1951 §3.2.4).
fn synthesize(is_64: bool) -> Vec<u8> {
    let word = |out: &mut Vec<u8>, value: u64| {
        out.extend_from_slice(&value.to_le_bytes()[..if is_64 { 8 } else { 4 }]);
    };
    const DATA: [u8; 16] = [0xab; 16];
    let mut frame = ELFCOMPRESS_ZLIB.to_le_bytes().to_vec();
    if is_64 {
        frame.extend_from_slice(&[0; 4]); // ch_reserved
    }
    word(&mut frame, DATA.len() as u64);
    word(&mut frame, 1);
    frame.extend_from_slice(&[0x78, 0x01, 1, 16, 0, !16, 0xff]);
    frame.extend_from_slice(&DATA);
    let (a, b) = DATA.iter().fold((1u32, 0u32), |(a, b), &byte| {
        let a = (a + u32::from(byte)) % 65521;
        (a, (b + a) % 65521)
    });
    frame.extend_from_slice(&(b << 16 | a).to_be_bytes());

    let names = b"\0.debug_frame\0.shstrtab\0";
    let (ehdr, shdr, machine) = if is_64 { (64, 64, 62u16) } else { (52, 40, 3) };
    let (frame_at, names_at) = (ehdr, ehdr + frame.len());
    let sections = (names_at + names.len()).next_multiple_of(8);

    let mut out = b"\x7fELF".to_vec();
    out.extend_from_slice(&[1 + u8::from(is_64), 1, 1, 0]);
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    word(&mut out, 0);
    word(&mut out, 0);
    word(&mut out, sections as u64);
    out.extend_from_slice(&0u32.to_le_bytes());
    for half in [ehdr as u16, 0, 0, shdr as u16, 3, 2] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    assert_eq!(out.len(), ehdr);
    out.extend_from_slice(&frame);
    out.extend_from_slice(names);
    out.resize(sections + shdr, 0); // the null section header
    for (name, kind, flags, at, len) in [
        (1u32, 1u32, SHF_COMPRESSED, frame_at, frame.len()),
        (14, 3, 0, names_at, names.len()),
    ] {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        for value in [flags, 0, at as u64, len as u64] {
            word(&mut out, value);
        }
        out.extend_from_slice(&[0; 8]);
        word(&mut out, 1);
        word(&mut out, 0);
    }
    out
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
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
fn compressed_debug_frame_stays_out_of_runtime_lookup() {
    check(&synthesize(true), &synthesize(false));
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn objcopy_zlib_debug_frame_stays_out_of_runtime_lookup() {
    let dir = std::env::temp_dir().join(format!("unwind-compressed-frame-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    check(&assemble(&dir, "64"), &assemble(&dir, "32"));
    let _ = fs::remove_dir_all(&dir);
}

fn check(elf64: &[u8], elf32: &[u8]) {
    let parsed = Elf64File::parse(elf64).expect("ELF64");
    let section = parsed.find_section_by_name(b".debug_frame").unwrap();
    assert_hidden(
        section.sh_flags,
        parsed.section_bytes(&section),
        parsed.debug_frame_range(),
    );

    let parsed = Elf32File::parse(elf32).expect("ELF32");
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
}
