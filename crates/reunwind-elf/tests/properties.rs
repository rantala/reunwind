// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use reunwind_elf::{
    ELF_MAGIC, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ET_DYN, EV_CURRENT, Elf32File, Elf64File,
    PT_LOAD, dynamic_pltgot, dynamic_pltgot32,
};

// System V gABI Ch. 4, ELF Header, and Ch. 5, Program Header. One PT_LOAD
// maps the whole file, followed by a variable amount of zero-filled memory.
fn load_image(class: u8, vaddr: u32, mem_size: u32) -> Vec<u8> {
    let (ehsize, phsize, phoff, sizes) = if class == ELFCLASS32 {
        (52u16, 32u16, 28, 40)
    } else {
        (64, 56, 32, 52)
    };
    let file_size = u32::from(ehsize + phsize);
    let mut image = vec![0; file_size as usize];
    image[..4].copy_from_slice(&ELF_MAGIC);
    image[4..7].copy_from_slice(&[class, ELFDATA2LSB, EV_CURRENT]);
    image[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    image[20..24].copy_from_slice(&u32::from(EV_CURRENT).to_le_bytes());
    // Both classes are little-endian and all high words are zero.
    image[phoff..phoff + 2].copy_from_slice(&ehsize.to_le_bytes());
    image[sizes..sizes + 2].copy_from_slice(&ehsize.to_le_bytes());
    image[sizes + 2..sizes + 4].copy_from_slice(&phsize.to_le_bytes());
    image[sizes + 4..sizes + 6].copy_from_slice(&1u16.to_le_bytes());
    let ph = &mut image[usize::from(ehsize)..];
    let (addr, filesz, memsz) = if class == ELFCLASS32 {
        (8, 16, 20)
    } else {
        (16, 32, 40)
    };
    ph[..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    ph[addr..addr + 4].copy_from_slice(&vaddr.to_le_bytes());
    ph[filesz..filesz + 4].copy_from_slice(&file_size.to_le_bytes());
    ph[memsz..memsz + 4].copy_from_slice(&mem_size.to_le_bytes());
    image
}

#[test]
fn load_below_link_address() {
    let small = load_image(ELFCLASS32, 0x400000, 0x1000);
    let large = load_image(ELFCLASS64, 0x400000, 0x1000);
    let elf32 = Elf32File::parse(&small).unwrap();
    let elf64 = Elf64File::parse(&large).unwrap();
    let bias32 = elf32.load_offset(0x100000, 0, 0x100000).unwrap();
    let bias64 = elf64.load_offset(0x100000, 0, 0x100000).unwrap();
    assert_eq!(
        elf32.runtime_load_bounds(bias32),
        Some((0x100000, 0x101000))
    );
    assert_eq!(
        elf64.runtime_load_bounds(bias64),
        Some((0x100000, 0x101000))
    );
    assert_eq!(elf64.runtime_load_bounds(0u64.wrapping_sub(0x400001)), None);
}

#[test]
fn negative_bias_checks_every_load_segment() {
    // System V gABI Ch. 4–5: append another ELF64 program header.
    let mut image = load_image(ELFCLASS64, 0x400000, 0x1000);
    image[56..58].copy_from_slice(&2u16.to_le_bytes());
    image.extend_from_within(64..);
    let bounds = |addr: u64| {
        let mut bytes = image.clone();
        let second = 64 + 56;
        bytes[second + 16..second + 24].copy_from_slice(&addr.to_le_bytes());
        Elf64File::parse(&bytes)
            .unwrap()
            .runtime_load_bounds(0u64.wrapping_sub(0x800))
    };
    assert_eq!(bounds(0x402000), Some((0x3ff800, 0x402800)));
    assert_eq!(bounds(0x7ff), None); // second segment starts below zero
    assert_eq!(bounds(u64::MAX), None); // second segment ends past the address space
}

proptest! {
    #![proptest_config(ProptestConfig::with_failure_persistence(
        FileFailurePersistence::WithSource("proptest-regressions")
    ))]

    #[test]
    fn both_classes_relocate_the_same_segment(
        vaddr in 0..=u32::MAX / 3,
        mapped in 0..=u32::MAX / 2,
        size in 128..=u32::MAX / 3,
        cut in 1..=32usize,
    ) {
        // Keep both the relocated address and exclusive end representable in ELF32.
        let bias = mapped.wrapping_sub(vaddr);
        let bias64 = u64::from(mapped).wrapping_sub(vaddr.into());
        let end = mapped + size;
        let small = load_image(ELFCLASS32, vaddr, size);
        let large = load_image(ELFCLASS64, vaddr, size);
        let elf32 = Elf32File::parse(&small).unwrap();
        let elf64 = Elf64File::parse(&large).unwrap();
        prop_assert_eq!(elf32.load_offset(mapped, 0, mapped), Some(bias));
        prop_assert_eq!(elf64.load_offset(mapped.into(), 0, mapped.into()), Some(bias64));
        prop_assert_eq!(elf32.runtime_load_bounds(bias), Some((mapped, end)));
        prop_assert_eq!(elf64.runtime_load_bounds(bias64), Some((mapped.into(), end.into())));

        // A complete file header still describes the image when the segment header is short.
        let short32 = Elf32File::parse(&small[..small.len() - cut]).unwrap();
        let short64 = Elf64File::parse(&large[..large.len() - cut]).unwrap();
        prop_assert!(short32.phdr(0).is_none());
        prop_assert!(short64.phdr(0).is_none());
        prop_assert_eq!(short32.runtime_load_bounds(bias), None);
        prop_assert_eq!(short64.runtime_load_bounds(bias64), None);
    }

    #[test]
    fn pltgot_stops_at_null_or_the_last_complete_record(
        entries in prop::collection::vec((0..=5u32, any::<u32>()), 0..32),
        partial in any::<bool>(),
    ) {
        // System V gABI Ch. 5, Dynamic Section. DT_NULL = 0 and DT_PLTGOT = 3.
        let count = entries.len().saturating_sub(usize::from(partial));
        let expected = entries[..count].iter().take_while(|(tag, _)| *tag != 0)
            .find(|(tag, _)| *tag == 3).map(|&(_, value)| value);
        let words: Vec<_> = entries.iter().flat_map(|&(tag, value)| [tag, value]).collect();
        let bytes = |width: u64| (words.len() as u64 * width).saturating_sub(u64::from(partial));
        let got32 = dynamic_pltgot32(bytes(4), |off| words.get((off / 4) as usize).copied());
        let got64 = dynamic_pltgot(bytes(8), |off| words.get((off / 8) as usize).copied().map(u64::from));
        prop_assert_eq!(got32, expected);
        prop_assert_eq!(got64, expected.map(u64::from));
    }
}
