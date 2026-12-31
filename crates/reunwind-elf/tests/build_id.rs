// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use reunwind_elf::{
    ELF_MAGIC, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, Elf64File,
    NT_GNU_BUILD_ID, PT_NOTE,
};

// System V gABI Ch. 4–5: one ELF64 program header followed by the note
// area. Keep its file offset aligned even for the over-aligned cases.
fn read_id(notes: &[u8], align: u64) -> Option<Vec<u8>> {
    let offset = (ELF64_EHDR_SIZE + ELF64_PHDR_SIZE).next_multiple_of(32);
    let mut image = vec![0; offset];
    image[..4].copy_from_slice(&ELF_MAGIC);
    image[4..7].copy_from_slice(&[ELFCLASS64, ELFDATA2LSB, EV_CURRENT]);
    image[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
    image[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    image[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    image[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = &mut image[ELF64_EHDR_SIZE..];
    ph[..4].copy_from_slice(&PT_NOTE.to_le_bytes());
    ph[8..16].copy_from_slice(&(offset as u64).to_le_bytes());
    ph[32..40].copy_from_slice(&(notes.len() as u64).to_le_bytes());
    ph[48..56].copy_from_slice(&align.to_le_bytes());
    image.extend_from_slice(notes);
    Elf64File::parse(&image)
        .unwrap()
        .gnu_build_id()
        .map(<[u8]>::to_vec)
}

fn note(name: &[u8], n_type: u32, desc: &[u8], pad: usize) -> Vec<u8> {
    let padded = |n: usize| n.div_ceil(pad) * pad;
    let mut out = Vec::new();
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    out.extend_from_slice(&n_type.to_le_bytes());
    out.extend_from_slice(name);
    out.resize(padded(out.len()), 0);
    out.extend_from_slice(desc);
    out.resize(padded(out.len()), 0);
    out
}

#[test]
fn finds_gnu_build_id_after_other_notes() {
    let id = [0x8c, 0xeb, 0xda, 0x42, 0x01];
    for align in [4, 8] {
        let build_id = note(b"GNU\0", NT_GNU_BUILD_ID, &id, align);
        // The 12-byte header and "GNU\0" end on both alignment boundaries.
        assert_eq!(&build_id[16..21], &id);
        // GNU ABI tag (type 1) before the build ID in a mixed note area.
        for mut notes in [Vec::new(), note(b"GNU\0", 1, &[0; 16], align)] {
            notes.extend_from_slice(&build_id);
            assert_eq!(read_id(&notes, align as u64), Some(id.to_vec()));
        }
    }
}

#[test]
fn build_id_after_variable_length_notes() {
    let id = [1, 2, 3];
    for name in [b"abcd\0".as_slice(), b"abcde\0", b"abcdef\0"] {
        let mut notes = note(name, 1, &[9, 8, 7], 8);
        // gABI Ch. 5, Note Section: 12 + namesz rounds to 24.
        assert_eq!(&notes[24..27], &[9, 8, 7]);
        assert_eq!(notes.len(), 32);
        notes.extend(note(b"GNU\0", NT_GNU_BUILD_ID, &id, 8));
        assert_eq!(read_id(&notes, 8), Some(id.to_vec()));
        assert_eq!(read_id(&notes[..50], 8), None);
    }
    let notes = note(b"GNU\0", NT_GNU_BUILD_ID, &id, 4);
    for align in [16, 32] {
        let mut area = note(b"GNU\0", 1, &[9], align);
        area.extend(note(b"GNU\0", NT_GNU_BUILD_ID, &id, align));
        assert_eq!(read_id(&area, align as u64), Some(id.to_vec()));
    }
    assert_eq!(read_id(&notes, 32), None);
    assert_eq!(read_id(&notes, 6), None);
    for align in [0, 1, 4] {
        assert_eq!(read_id(&notes, align), Some(id.to_vec()));
    }
}

#[test]
fn build_id_rejects_two_byte_note_alignment() {
    let id = [1, 2, 3, 4];
    let build_id = note(b"GNU\0", NT_GNU_BUILD_ID, &id, 4);
    // Reject the container even when the first descriptor happens to be aligned.
    assert_eq!(read_id(&build_id, 2), None);

    // A one-byte descriptor places the next note at byte 18 with two-byte
    // padding, or byte 20 with the GNU four-byte layout.
    for pad in [2, 4] {
        let mut area = note(b"XYZ\0", 1, &[9], pad);
        area.extend_from_slice(&build_id);
        assert_eq!(read_id(&area, 2), None);
        if pad == 4 {
            for align in [0, 1, 4] {
                assert_eq!(read_id(&area, align), Some(id.to_vec()));
            }
        }
    }
}

#[test]
fn ignores_foreign_empty_and_truncated_build_id_notes() {
    let id = [1u8, 2, 3, 4];
    assert_eq!(read_id(&note(b"GNX\0", NT_GNU_BUILD_ID, &id, 4), 4), None);
    assert_eq!(read_id(&note(b"GNU", NT_GNU_BUILD_ID, &id, 4), 4), None);
    assert_eq!(read_id(&note(b"GNU\0", NT_GNU_BUILD_ID, &[], 4), 4), None);

    let full = note(b"GNU\0", NT_GNU_BUILD_ID, &id, 4);
    for len in 0..full.len() {
        assert_eq!(read_id(&full[..len], 4), None, "truncated to {len}");
    }

    // Sizes near `u32::MAX` must not overflow or index out of bounds.
    let mut huge = full.clone();
    huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(read_id(&huge, 4), None);
    let mut huge_desc = full;
    huge_desc[4..8].copy_from_slice(&(u32::MAX - 2).to_le_bytes());
    assert_eq!(read_id(&huge_desc, 8), None);
}
