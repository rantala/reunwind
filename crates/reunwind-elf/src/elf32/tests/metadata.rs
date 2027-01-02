// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{elf_fixture, put_u16, put_u32};
use crate::{
    EM_ARM, Elf32File, GnuDebugLink, NT_GNU_BUILD_ID, PT_NOTE, SHF_ALLOC, SHN_ABS, SHN_LORESERVE,
    SHT_DYNSYM, SHT_NOBITS, SHT_NOTE, SHT_NULL, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL,
    STB_GNU_UNIQUE, STB_LOCAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, SymbolMatch,
};

const METADATA_SHOFF: usize = 0x100;
const TEXT: usize = 2;
const DYNSYM: usize = 4;
const SYMTAB: usize = 5;
const STRTAB: usize = 6;
const DEBUGLINK: usize = 8;
const NOTE: usize = 9;
const DEBUGLINK_OFF: usize = 0x4c0;
const NOTE_SEGMENT_OFF: usize = 0x4e0;
const NOTE_SECTION_OFF: usize = 0x500;

fn metadata_shdr(index: usize) -> usize {
    METADATA_SHOFF + index * 40 // Elf32_Shdr (System V gABI, ELF Ch. 4).
}

fn metadata_fixture() -> [u8; 0x540] {
    let mut bytes = [0; 0x540];
    bytes[..52].copy_from_slice(&elf_fixture()[..52]);
    put_u16(&mut bytes, 18, 3); // EM_386 (System V gABI, ELF Ch. 4).
    put_u32(&mut bytes, 32, METADATA_SHOFF as u32);
    put_u16(&mut bytes, 44, 1);
    put_u16(&mut bytes, 48, 10);

    let names = b"\0.shstrtab\0.text\0.data\0.dynsym\0.symtab\0.strtab\0.dynstr\0.gnu_debuglink\0.note.gnu.build-id\0";
    let strs = b"\0static_fn\0label\0object\0";
    let dynstrs = b"\0dyn_alias\0dyn_ifunc\0";
    for (off, payload) in [
        (0x300, names.as_slice()),
        (0x460, strs.as_slice()),
        (0x490, dynstrs.as_slice()),
    ] {
        bytes[off..off + payload.len()].copy_from_slice(payload);
    }

    for (index, name, kind, flags, vaddr, offset, size, link, align, stride) in [
        (1, 1, SHT_STRTAB, 0, 0, 0x300, names.len() as u32, 0, 1, 0),
        // Separate debug files retain executable section addresses and SHF_ALLOC without file bytes.
        (
            TEXT,
            11,
            SHT_NOBITS,
            SHF_ALLOC as u32,
            0x1100,
            0,
            0x180,
            0,
            4,
            0,
        ),
        (
            3,
            17,
            SHT_NOBITS,
            SHF_ALLOC as u32,
            0x1280,
            0,
            0x80,
            0,
            4,
            0,
        ),
        (DYNSYM, 23, SHT_DYNSYM, 0, 0, 0x3e0, 60, 7, 4, 20),
        (SYMTAB, 31, SHT_SYMTAB, 0, 0, 0x380, 64, 6, 4, 16),
        (
            STRTAB,
            39,
            SHT_STRTAB,
            0,
            0,
            0x460,
            strs.len() as u32,
            0,
            1,
            0,
        ),
        (
            7,
            47,
            SHT_STRTAB,
            0,
            0,
            0x490,
            dynstrs.len() as u32,
            0,
            1,
            0,
        ),
        (
            DEBUGLINK,
            55,
            SHT_PROGBITS,
            0,
            0,
            DEBUGLINK_OFF as u32,
            16,
            0,
            4,
            0,
        ),
        (
            NOTE,
            70,
            SHT_NOTE,
            0,
            0,
            NOTE_SECTION_OFF as u32,
            20,
            0,
            8,
            0,
        ),
    ] {
        let at = metadata_shdr(index);
        put_u32(&mut bytes, at, name);
        put_u32(&mut bytes, at + 4, kind);
        put_u32(&mut bytes, at + 8, flags);
        put_u32(&mut bytes, at + 12, vaddr);
        put_u32(&mut bytes, at + 16, offset);
        put_u32(&mut bytes, at + 20, size);
        put_u32(&mut bytes, at + 24, link);
        put_u32(&mut bytes, at + 32, align);
        put_u32(&mut bytes, at + 36, stride);
    }

    // Elf32_Sym fields and STT_OBJECT (1) are from System V gABI, ELF Ch. 4.
    for (at, st_name, st_value, st_size, st_info) in [
        (0x390, 1, 0x1100, 0x40, STT_FUNC),
        (0x3a0, 11, 0x1200, 0, STT_NOTYPE),
        (0x3b0, 17, 0x1108, 8, 1),
        (0x3f4, 1, 0x1100, 0x40, STT_FUNC),
        (0x408, 11, 0x1210, 0x10, STT_GNU_IFUNC),
    ] {
        put_u32(&mut bytes, at, st_name);
        put_u32(&mut bytes, at + 4, st_value);
        put_u32(&mut bytes, at + 8, st_size);
        bytes[at + 12] = st_info;
        put_u16(&mut bytes, at + 14, TEXT as u16);
    }

    // GDB Manual §18.3 specifies a NUL-terminated basename, padding, then the CRC.
    bytes[DEBUGLINK_OFF..DEBUGLINK_OFF + 10].copy_from_slice(b"app.debug\0");
    put_u32(&mut bytes, DEBUGLINK_OFF + 12, 0x8abc_def0);

    // The GNU descriptor starts at byte 16 for both container alignments.
    put_u32(&mut bytes, 52, PT_NOTE);
    put_u32(&mut bytes, 56, NOTE_SEGMENT_OFF as u32);
    put_u32(&mut bytes, 68, 20);
    put_u32(&mut bytes, 80, 4);
    for (at, desc) in [(NOTE_SEGMENT_OFF, [1, 2, 3]), (NOTE_SECTION_OFF, [4, 5, 6])] {
        put_u32(&mut bytes, at, 4); // namesz, including trailing NUL.
        put_u32(&mut bytes, at + 4, 3); // descsz.
        put_u32(&mut bytes, at + 8, NT_GNU_BUILD_ID);
        bytes[at + 12..at + 16].copy_from_slice(b"GNU\0");
        bytes[at + 16..at + 19].copy_from_slice(&desc);
    }
    bytes
}

#[test]
fn prefers_symtab_on_ties_and_wraps_elf32_load_bias() {
    let bytes = metadata_fixture();
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(
        elf.lookup_symbol(0x108, 0xffff_f000),
        Some(SymbolMatch {
            name: b"static_fn",
            offset: 8,
            st_value: 0x1100,
            st_size: 0x40,
        })
    );
}

#[test]
fn prefers_sized_dynsym_match_and_bounds_unsized_symbols_to_their_section() {
    let bytes = metadata_fixture();
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(
        elf.lookup_symbol(0x1208, 0),
        Some(SymbolMatch {
            name: b"label",
            offset: 8,
            st_value: 0x1200,
            st_size: 0,
        })
    );
    assert_eq!(
        elf.lookup_symbol(0x1214, 0),
        Some(SymbolMatch {
            name: b"dyn_ifunc",
            offset: 4,
            st_value: 0x1210,
            st_size: 0x10,
        })
    );
    // `dyn_ifunc` ends at 0x1220, so the preceding unsized `label` at 0x1200 cannot
    // shadow addresses past `dyn_ifunc`.
    assert_eq!(elf.lookup_symbol(0x1220, 0), None);
    assert_eq!(elf.lookup_symbol(0x1280, 0), None);
}

#[test]
fn unsized_symbols_stop_at_section_end_and_reject_inter_section_gaps() {
    let mut bytes = metadata_fixture();
    // Move `.data` (section 3) to 0x1300 so 0x1280..0x1300 is an unmapped gap after `.text`.
    put_u32(&mut bytes, metadata_shdr(3) + 12, 0x1300);
    // Place unsized `label` after `dyn_ifunc` (0x1210..0x1220) so it covers the tail of `.text`.
    put_u32(&mut bytes, 0x3a4, 0x1230);
    let elf = Elf32File::parse(&bytes).unwrap();

    // Last byte of `.text` (0x1100..0x1280) matches.
    assert_eq!(
        elf.lookup_symbol(0x127f, 0),
        Some(SymbolMatch {
            name: b"label",
            offset: 0x4f,
            st_value: 0x1230,
            st_size: 0,
        })
    );
    // Exclusive end of `.text`, middle of the gap, and start of `.data` are rejected.
    assert_eq!(elf.lookup_symbol(0x1280, 0), None);
    assert_eq!(elf.lookup_symbol(0x12c0, 0), None);
    assert_eq!(elf.lookup_symbol(0x1300, 0), None);
}

#[test]
fn reserved_section_index_symbols_match_only_at_exact_address() {
    let mut bytes = metadata_fixture();
    // Move `.data` to 0x1300 so 0x1280..0x1300 is a gap.
    put_u32(&mut bytes, metadata_shdr(3) + 12, 0x1300);
    // Repurpose `label` as an unsized label at 0x1230 in `.text`.
    put_u32(&mut bytes, 0x3a4, 0x1230);
    // Repurpose `dyn_alias` as an SHN_ABS unsized symbol inside the gap at 0x12a0.
    put_u32(&mut bytes, 0x3f4 + 4, 0x12a0);
    put_u32(&mut bytes, 0x3f4 + 8, 0);
    put_u16(&mut bytes, 0x3f4 + 14, SHN_ABS);
    // Repurpose `object` (symtab entry at 0x3b0) as a sized SHN_LORESERVE function at 0x1240.
    put_u32(&mut bytes, 0x3b0 + 4, 0x1240);
    put_u32(&mut bytes, 0x3b0 + 8, 0x10);
    bytes[0x3b0 + 12] = (STB_GLOBAL << 4) | STT_FUNC;
    put_u16(&mut bytes, 0x3b0 + 14, SHN_LORESERVE);

    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(
        elf.lookup_symbol(0x12a0, 0),
        Some(SymbolMatch {
            name: b"dyn_alias",
            offset: 0,
            st_value: 0x12a0,
            st_size: 0,
        })
    );
    assert_eq!(elf.lookup_symbol(0x12a1, 0), None);

    // Exact match on sized reserved-index symbol succeeds, while +1 does not match it
    // and falls back to `label` (reserved-index symbols do not advance `min_label`).
    assert_eq!(
        elf.lookup_symbol(0x1240, 0),
        Some(SymbolMatch {
            name: b"object",
            offset: 0,
            st_value: 0x1240,
            st_size: 0x10,
        })
    );
    assert_eq!(
        elf.lookup_symbol(0x1241, 0),
        Some(SymbolMatch {
            name: b"label",
            offset: 0x11,
            st_value: 0x1230,
            st_size: 0,
        })
    );
}

#[test]
fn equal_offset_ties_prefer_tighter_size_and_stronger_binding() {
    // Tighter `st_size` beats a wider symbol at the same offset even when in `.dynsym`.
    let mut bytes = metadata_fixture();
    put_u32(&mut bytes, 0x3f4 + 8, 0x10); // `dyn_alias`: 0x1100..0x1110 vs `static_fn`: 0x1100..0x1140
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.lookup_symbol(0x1108, 0).unwrap().name, b"dyn_alias");
    assert_eq!(elf.lookup_symbol(0x1120, 0).unwrap().name, b"static_fn");

    // Equal size: STB_GLOBAL > STB_WEAK > STB_LOCAL.
    let mut bytes = metadata_fixture();
    bytes[0x390 + 12] = (STB_LOCAL << 4) | STT_FUNC; // `static_fn`
    bytes[0x3f4 + 12] = (STB_WEAK << 4) | STT_FUNC; // `dyn_alias`
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.lookup_symbol(0x1108, 0).unwrap().name, b"dyn_alias");

    bytes[0x390 + 12] = (STB_GLOBAL << 4) | STT_FUNC;
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.lookup_symbol(0x1108, 0).unwrap().name, b"static_fn");

    // STB_GNU_UNIQUE ranks with global above weak.
    bytes[0x390 + 12] = (STB_WEAK << 4) | STT_FUNC;
    bytes[0x3f4 + 12] = (STB_GNU_UNIQUE << 4) | STT_FUNC;
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.lookup_symbol(0x1108, 0).unwrap().name, b"dyn_alias");
}

#[test]
fn zero_based_allocated_section_and_thumb_min_label() {
    // Allocated `.text` at vaddr 0..0x180 alongside nonzero `.data` at 0x1280..0x1300.
    let mut bytes = metadata_fixture();
    put_u32(&mut bytes, metadata_shdr(TEXT) + 12, 0);
    put_u32(&mut bytes, 0x394, 0x40); // static_fn: 0x40..0x80
    put_u32(&mut bytes, 0x3a4, 0x90); // label: 0x90 (unsized)
    put_u32(&mut bytes, metadata_shdr(DYNSYM) + 4, SHT_NULL);
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(
        elf.lookup_symbol(0xa0, 0),
        Some(SymbolMatch {
            name: b"label",
            offset: 0x10,
            st_value: 0x90,
            st_size: 0,
        })
    );
    assert_eq!(elf.lookup_symbol(0x17f, 0).unwrap().name, b"label");
    assert_eq!(elf.lookup_symbol(0x180, 0), None);

    // Thumb (EM_ARM) untagging applies to min_label and equal-offset ties.
    let mut bytes = metadata_fixture();
    put_u16(&mut bytes, 18, 40); // EM_ARM
    put_u32(&mut bytes, 0x394, 0x1101); // static_fn: Thumb 0x1100..0x1140 (STB_LOCAL)
    put_u32(&mut bytes, 0x3f4 + 4, 0x1101); // dyn_alias: Thumb 0x1100..0x1140
    bytes[0x3f4 + 12] = (STB_GLOBAL << 4) | STT_FUNC;
    put_u32(&mut bytes, 0x3a4, 0x1080); // label before static_fn
    put_u32(&mut bytes, metadata_shdr(TEXT) + 12, 0x1000);
    put_u32(&mut bytes, metadata_shdr(TEXT) + 20, 0x280);
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.lookup_symbol(0x1100, 0).unwrap().name, b"dyn_alias");
    // Past Thumb `static_fn` (0x1100..0x1140), the preceding unsized `label` is blocked.
    assert_eq!(elf.lookup_symbol(0x1140, 0), None);
}

#[test]
fn ignores_malformed_elf32_symbol_tables() {
    for (offset, value) in [
        (metadata_shdr(SYMTAB) + 24, u32::MAX), // Out-of-range string table index.
        (metadata_shdr(SYMTAB) + 24, TEXT as u32), // Wrong section type.
        (metadata_shdr(SYMTAB) + 36, 15),       // Short symbol stride.
        (metadata_shdr(SYMTAB) + 20, u32::MAX), // Oversize table.
        (metadata_shdr(STRTAB) + 20, 10),       // Missing name terminator.
        (0x390, u32::MAX),                      // Out-of-range name offset.
    ] {
        let mut bytes = metadata_fixture();
        put_u32(&mut bytes, offset, value);
        let elf = Elf32File::parse(&bytes).unwrap();
        assert_eq!(elf.lookup_symbol(0x1108, 0).unwrap().name, b"dyn_alias");
    }
}

#[test]
fn matches_thumb_function_from_the_first_instruction() {
    let mut bytes = metadata_fixture();
    put_u16(&mut bytes, 18, 40); // EM_ARM (AAELF32, ELF Header).
    put_u32(&mut bytes, 0x394, 0x1101); // Thumb function (AAELF32, Symbol Values).
    put_u32(&mut bytes, metadata_shdr(DYNSYM) + 4, SHT_NULL);
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(
        elf.lookup_symbol(0x1100, 0),
        Some(SymbolMatch {
            name: b"static_fn",
            offset: 0,
            st_value: 0x1101,
            st_size: 0x40,
        })
    );
    assert_eq!(elf.lookup_symbol(0x1140, 0), None);
}

#[test]
fn adjacent_thumb_functions_and_literal_pools_keep_their_names() {
    // AAELF32, Symbol Values and Mapping symbols. Two Thumb functions meet at
    // 0x1140. `label` becomes the `$d` of a literal pool after the first.
    let mut bytes = metadata_fixture();
    put_u16(&mut bytes, 18, EM_ARM);
    put_u32(&mut bytes, 0x394, 0x1101); // static_fn: 0x1100..0x1140
    put_u32(&mut bytes, 0x3f4 + 4, 0x1141); // dyn_alias: 0x1140..0x1180
    // Clang and GNU tools set the Thumb bit on IFUNC symbols too.
    bytes[0x3f4 + 12] = (STB_GLOBAL << 4) | STT_GNU_IFUNC;
    let elf = Elf32File::parse(&bytes).unwrap();
    let bias = 0x7000_0000;
    for (vaddr, name, offset) in [
        // The tagged address is the origin, so 0x1102 is one byte in.
        (0x1100, b"static_fn", 0),
        (0x1101, b"static_fn", 0),
        (0x1102, b"static_fn", 1),
        (0x113f, b"static_fn", 0x3e),
        (0x1140, b"dyn_alias", 0),
        (0x1141, b"dyn_alias", 0),
        (0x117f, b"dyn_alias", 0x3e),
    ] {
        let found = elf.lookup_proc_name(vaddr + bias, bias).unwrap();
        assert_eq!((found.name, found.offset), (name.as_slice(), offset));
        // The untagged origin differs only in the offset.
        let found = elf.lookup_symbol(vaddr + bias, bias).unwrap();
        let offset = u64::from(vaddr) & 0x3f;
        assert_eq!((found.name, found.offset), (name.as_slice(), offset));
    }

    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let label = word(metadata_shdr(STRTAB) + 16) + word(0x3a0);
    put_u32(&mut bytes, 0x3a4, 0x1124);
    put_u32(&mut bytes, 0x390 + 8, 0x20);
    const EM_386: u16 = 3;
    for (text, machine, hidden) in [
        (b"$d\0", EM_ARM, true),
        (b"$t\0", EM_ARM, true),
        (b"$a\0", EM_ARM, true),
        (b"$x\0", EM_ARM, false),
        (b"$d\0", EM_386, false),
    ] {
        bytes[label..label + 3].copy_from_slice(text);
        put_u16(&mut bytes, 18, machine);
        // Only local symbols are mapping symbols.
        for (bind, hidden) in [(STB_LOCAL, hidden), (STB_GLOBAL, false)] {
            bytes[0x3a0 + 12] = (bind << 4) | STT_NOTYPE;
            let elf = Elf32File::parse(&bytes).unwrap();
            let found = elf.lookup_symbol(0x1130, 0).map(|symbol| symbol.name);
            assert_eq!(found, (!hidden).then_some(&text[..2]));
        }
    }
}

#[test]
fn an_unusable_duplicate_does_not_hide_a_later_section() {
    let mut bytes = metadata_fixture();
    let original = bytes;
    let expected = Elf32File::parse(&original).unwrap().gnu_debuglink();
    assert!(expected.is_some());
    // Give .data, which comes first, the name of .gnu_debuglink.
    let first = metadata_shdr(3);
    assert!(first < metadata_shdr(DEBUGLINK));
    let name = u32::from_le_bytes(bytes[metadata_shdr(DEBUGLINK)..][..4].try_into().unwrap());
    put_u32(&mut bytes, first, name);
    put_u32(&mut bytes, first + 4, 1); // SHT_PROGBITS
    for (file_offset, size) in [(u32::MAX, 16), (0, 3)] {
        put_u32(&mut bytes, first + 16, file_offset);
        put_u32(&mut bytes, first + 20, size);
        assert_eq!(Elf32File::parse(&bytes).unwrap().gnu_debuglink(), expected);
    }
}

#[test]
fn parses_debuglink_crc_and_rejects_bad_filenames_and_truncation() {
    let mut bytes = metadata_fixture();
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(
        elf.gnu_debuglink(),
        Some(GnuDebugLink {
            filename: b"app.debug",
            crc32: 0x8abc_def0,
        })
    );

    for bad in [b"\0".as_slice(), b"./bad\0", b"..\0", b".\0"] {
        let mut malformed = bytes;
        malformed[DEBUGLINK_OFF..DEBUGLINK_OFF + bad.len()].copy_from_slice(bad);
        assert_eq!(Elf32File::parse(&malformed).unwrap().gnu_debuglink(), None);
    }
    put_u32(&mut bytes, metadata_shdr(DEBUGLINK) + 20, 15);
    assert_eq!(Elf32File::parse(&bytes).unwrap().gnu_debuglink(), None);
}

#[test]
fn prefers_note_segments_and_falls_back_to_note_sections() {
    let mut bytes = metadata_fixture();
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.gnu_build_id(), Some([1, 2, 3].as_slice()));

    let mut no_sections = bytes;
    put_u16(&mut no_sections, 48, 0);
    let elf = Elf32File::parse(&no_sections).unwrap();
    assert_eq!(elf.gnu_build_id(), Some([1, 2, 3].as_slice()));

    put_u32(&mut bytes, 68, 18); // Truncated note segment descriptor.
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.gnu_build_id(), Some([4, 5, 6].as_slice()));

    put_u32(&mut bytes, metadata_shdr(NOTE) + 20, 18);
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.gnu_build_id(), None);
}

#[test]
fn build_id_accepts_small_segment_and_section_alignments() {
    let mut bytes = metadata_fixture();
    // System V gABI, ELF32 program and section headers, p_align and sh_addralign.
    put_u32(&mut bytes, 80, 2);
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.gnu_build_id(), Some([1, 2, 3].as_slice()));

    // An unsupported segment alignment still allows section fallback.
    put_u32(&mut bytes, 80, 6);
    put_u32(&mut bytes, metadata_shdr(NOTE) + 32, 2);
    let elf = Elf32File::parse(&bytes).unwrap();
    assert_eq!(elf.gnu_build_id(), Some([4, 5, 6].as_slice()));

    put_u32(&mut bytes, metadata_shdr(NOTE) + 32, 6);
    assert_eq!(Elf32File::parse(&bytes).unwrap().gnu_build_id(), None);
}

#[test]
fn section_lookup_rejects_wrapping_offsets_and_invalid_shstrndx() {
    let base = metadata_fixture();
    let elf = Elf32File::parse(&base).unwrap();
    let debuglink = elf.shdr(DEBUGLINK).unwrap();
    assert_eq!(
        elf.section_name(&debuglink),
        Some(b".gnu_debuglink".as_slice())
    );
    assert!(elf.gnu_debuglink().is_some());

    // Wrapping sh_offset + sh_size on .gnu_debuglink must yield no bytes.
    let mut wrap_section = base;
    put_u32(
        &mut wrap_section,
        metadata_shdr(DEBUGLINK) + 16,
        u32::MAX - 15,
    );
    put_u32(&mut wrap_section, metadata_shdr(DEBUGLINK) + 20, 16);
    let elf = Elf32File::parse(&wrap_section).unwrap();
    assert!(elf.gnu_debuglink().is_none());

    // Wrapping sh_offset + sh_size on .shstrtab must hide section names.
    let mut wrap_strtab = base;
    put_u32(&mut wrap_strtab, metadata_shdr(1) + 16, u32::MAX - 15);
    put_u32(&mut wrap_strtab, metadata_shdr(1) + 20, 16);
    let elf = Elf32File::parse(&wrap_strtab).unwrap();
    assert_eq!(elf.section_name(&elf.shdr(DEBUGLINK).unwrap()), None);
    assert!(elf.gnu_debuglink().is_none());

    // Out-of-range e_shstrndx (== e_shnum) must hide section names.
    let mut bad_shstrndx = base;
    put_u16(&mut bad_shstrndx, 50, 10);
    let elf = Elf32File::parse(&bad_shstrndx).unwrap();
    assert_eq!(elf.section_name(&elf.shdr(DEBUGLINK).unwrap()), None);
    assert!(elf.gnu_debuglink().is_none());

    // Non-SHT_STRTAB .shstrtab must also hide section names.
    let mut wrong_strtab_kind = base;
    put_u32(&mut wrong_strtab_kind, metadata_shdr(1) + 4, SHT_PROGBITS);
    let elf = Elf32File::parse(&wrong_strtab_kind).unwrap();
    assert_eq!(elf.section_name(&elf.shdr(DEBUGLINK).unwrap()), None);
    assert!(elf.gnu_debuglink().is_none());

    // Zero-sized .debug_frame yields no range even when its file offset is in bounds.
    let mut zero_debug_frame = elf_fixture();
    put_u32(&mut zero_debug_frame, 0xc0 + 2 * 40 + 20, 0);
    let elf = Elf32File::parse(&zero_debug_frame).unwrap();
    assert_eq!(elf.debug_frame_range(), None);
}
