// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use reunwind_elf::{
    ELF_MAGIC, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELF64_SHDR_SIZE, ELF64_SYM_SIZE, ELFCLASS64,
    ELFCOMPRESS_ZLIB, ELFDATA2LSB, ELFDATA2MSB, ET_DYN, EV_CURRENT, Elf64File, Elf64Header,
    GnuDebugLink, PF_X, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_LOAD, PT_NOTE, SHF_ALLOC, SHF_COMPRESSED,
    SHF_EXECINSTR, SHN_ABS, SHN_LORESERVE, SHT_NOBITS, SHT_NOTE, SHT_NULL, SHT_PROGBITS,
    SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_GLOBAL, STB_GNU_UNIQUE, STB_LOCAL, STB_WEAK,
    STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, gnu_debuglink_crc32,
};

// RFC 1952 §8, reflected IEEE CRC32 polynomial for the bitwise reference.
const CRC32_POLY: u32 = 0xedb8_8320;
// System V gABI Ch. 5, extended program-header count.
const PN_XNUM: u16 = 0xffff;

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    let bytes = if buf[5] == ELFDATA2LSB {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    buf[off..off + 2].copy_from_slice(&bytes);
}
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    let bytes = if buf[5] == ELFDATA2LSB {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    buf[off..off + 4].copy_from_slice(&bytes);
}
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    let bytes = if buf[5] == ELFDATA2LSB {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    buf[off..off + 8].copy_from_slice(&bytes);
}

/// Build a minimal synthetic ELF64 DYN image with 2 PT_LOAD, 1 PT_GNU_EH_FRAME,
/// `.text`, `.plt`, `.debug_frame`, `.symtab`, `.strtab`, and `.shstrtab`.
fn build_synthetic_elf(encoding: u8) -> [u8; 2048] {
    let mut buf = [0u8; 2048];
    // ELF header at 0..64
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = encoding;
    buf[6] = EV_CURRENT;
    put_u16(&mut buf, 16, ET_DYN);
    put_u16(&mut buf, 18, 62); // EM_X86_64
    put_u32(&mut buf, 20, 1);
    put_u64(&mut buf, 32, 64); // e_phoff
    put_u64(&mut buf, 40, 512); // e_shoff
    put_u16(&mut buf, 52, ELF64_EHDR_SIZE as u16);
    put_u16(&mut buf, 54, ELF64_PHDR_SIZE as u16);
    put_u16(&mut buf, 56, 3); // 3 phdrs
    put_u16(&mut buf, 58, ELF64_SHDR_SIZE as u16);
    put_u16(&mut buf, 60, 7); // 7 shdrs
    put_u16(&mut buf, 62, 6); // shstrndx = 6

    // Phdr 0: PT_LOAD (offset 0, vaddr 0, size 0x1000)
    let p0 = 64;
    put_u32(&mut buf, p0, PT_LOAD);
    put_u32(&mut buf, p0 + 4, 4); // PF_R
    put_u64(&mut buf, p0 + 8, 0);
    put_u64(&mut buf, p0 + 16, 0);
    put_u64(&mut buf, p0 + 32, 0x800);
    put_u64(&mut buf, p0 + 40, 0x800);

    // Phdr 1: PT_LOAD executable (offset 0x1000, vaddr 0x1000, size 0x1000)
    let p1 = p0 + ELF64_PHDR_SIZE;
    put_u32(&mut buf, p1, PT_LOAD);
    put_u32(&mut buf, p1 + 4, PF_X | 4);
    put_u64(&mut buf, p1 + 8, 0x1000);
    put_u64(&mut buf, p1 + 16, 0x1000);
    put_u64(&mut buf, p1 + 32, 0x1000);
    put_u64(&mut buf, p1 + 40, 0x1000);

    // Phdr 2: PT_GNU_EH_FRAME
    let p2 = p1 + ELF64_PHDR_SIZE;
    put_u32(&mut buf, p2, PT_GNU_EH_FRAME);
    put_u64(&mut buf, p2 + 8, 0x300);
    put_u64(&mut buf, p2 + 16, 0x2000);
    put_u64(&mut buf, p2 + 32, 32);
    put_u64(&mut buf, p2 + 40, 32);

    // .shstrtab at 1024
    let shstr_off = 1024usize;
    let shstr = b"\0.text\0.plt\0.debug_frame\0.symtab\0.strtab\0.shstrtab\0";
    buf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    // .strtab at 1152
    let str_off = 1152usize;
    let strs = b"\0foo_fn\0asm_label\0bar_fn\0";
    buf[str_off..str_off + strs.len()].copy_from_slice(strs);

    // .symtab at 1280 (4 entries: null, foo_fn, asm_label, bar_fn)
    let sym_off = 1280usize;
    // sym 1: foo_fn at 0x1100, size 0x40, STT_FUNC, sec 1 (.text)
    let s1 = sym_off + ELF64_SYM_SIZE;
    put_u32(&mut buf, s1, 1); // "foo_fn"
    buf[s1 + 4] = (1 << 4) | STT_FUNC;
    put_u16(&mut buf, s1 + 6, 1);
    put_u64(&mut buf, s1 + 8, 0x1100);
    put_u64(&mut buf, s1 + 16, 0x40);

    // sym 2: asm_label at 0x1200, size 0, STT_NOTYPE, sec 1 (.text)
    let s2 = sym_off + 2 * ELF64_SYM_SIZE;
    put_u32(&mut buf, s2, 8); // "asm_label"
    buf[s2 + 4] = (1 << 4) | STT_NOTYPE;
    put_u16(&mut buf, s2 + 6, 1);
    put_u64(&mut buf, s2 + 8, 0x1200);
    put_u64(&mut buf, s2 + 16, 0);

    // sym 3: bar_fn at 0x1300, size 0x20, STT_GNU_IFUNC, sec 1 (.text)
    let s3 = sym_off + 3 * ELF64_SYM_SIZE;
    put_u32(&mut buf, s3, 18); // "bar_fn"
    buf[s3 + 4] = (1 << 4) | STT_GNU_IFUNC;
    put_u16(&mut buf, s3 + 6, 1);
    put_u64(&mut buf, s3 + 8, 0x1300);
    put_u64(&mut buf, s3 + 16, 0x20);

    // Section headers at 512 (7 entries * 64 = 448 bytes -> ends at 960)
    let sh_base = 512usize;
    // 1: .text (sh_name = 1, addr 0x1000, size 0x400)
    let sh1 = sh_base + ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh1, 1);
    put_u32(&mut buf, sh1 + 4, SHT_PROGBITS);
    put_u64(&mut buf, sh1 + 8, SHF_ALLOC | SHF_EXECINSTR);
    put_u64(&mut buf, sh1 + 16, 0x1000);
    put_u64(&mut buf, sh1 + 24, 0x400);
    put_u64(&mut buf, sh1 + 32, 0x400);

    // 2: .plt (sh_name = 7, addr 0x1400, size 0x80)
    let sh2 = sh_base + 2 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh2, 7);
    put_u32(&mut buf, sh2 + 4, SHT_PROGBITS);
    put_u64(&mut buf, sh2 + 8, SHF_ALLOC | SHF_EXECINSTR);
    put_u64(&mut buf, sh2 + 16, 0x1400);
    put_u64(&mut buf, sh2 + 24, 0x400);
    put_u64(&mut buf, sh2 + 32, 0x80);

    // 3: .debug_frame (sh_name = 12, offset 1500, size 64)
    let sh3 = sh_base + 3 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh3, 12);
    put_u32(&mut buf, sh3 + 4, SHT_PROGBITS);
    put_u64(&mut buf, sh3 + 24, 1500);
    put_u64(&mut buf, sh3 + 32, 64);

    // 4: .symtab (sh_name = 25, link = 5, entsize = 24)
    let sh4 = sh_base + 4 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh4, 25);
    put_u32(&mut buf, sh4 + 4, SHT_SYMTAB);
    put_u64(&mut buf, sh4 + 24, sym_off as u64);
    put_u64(&mut buf, sh4 + 32, (4 * ELF64_SYM_SIZE) as u64);
    put_u32(&mut buf, sh4 + 40, 5);
    put_u64(&mut buf, sh4 + 56, ELF64_SYM_SIZE as u64);

    // 5: .strtab (sh_name = 33)
    let sh5 = sh_base + 5 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh5, 33);
    put_u32(&mut buf, sh5 + 4, SHT_STRTAB);
    put_u64(&mut buf, sh5 + 24, str_off as u64);
    put_u64(&mut buf, sh5 + 32, strs.len() as u64);

    // 6: .shstrtab (sh_name = 41)
    let sh6 = sh_base + 6 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh6, 41);
    put_u32(&mut buf, sh6 + 4, SHT_STRTAB);
    put_u64(&mut buf, sh6 + 24, shstr_off as u64);
    put_u64(&mut buf, sh6 + 32, shstr.len() as u64);

    buf
}

#[test]
fn parses_synthetic_elf_and_resolves_symbols() {
    let img = build_synthetic_elf(ELFDATA2LSB);
    let elf = Elf64File::parse(&img).expect("valid ELF64");

    let load_bias = 0x5555_0000_0000u64;
    let text_ip = load_bias + 0x1118;
    assert_eq!(
        elf.load_offset(load_bias + 0x1000, 0x1000, text_ip),
        Some(load_bias)
    );
    assert_eq!(
        elf.load_offset(load_bias, 0, load_bias + 0x10),
        Some(load_bias)
    );
    // An IP outside the mapping leaves the segment to `mapoff`.
    assert_eq!(
        elf.load_offset(load_bias + 0x1000, 0x1000, 0),
        Some(load_bias)
    );

    let m1 = elf
        .lookup_symbol(load_bias + 0x1118, load_bias)
        .expect("foo_fn");
    assert_eq!(m1.name, b"foo_fn");
    assert_eq!(m1.offset, 0x18);

    let m2 = elf
        .lookup_symbol(load_bias + 0x1210, load_bias)
        .expect("asm_label");
    assert_eq!(m2.name, b"asm_label");
    assert_eq!(m2.offset, 0x10);

    let m3 = elf
        .lookup_symbol(load_bias + 0x1304, load_bias)
        .expect("bar_fn");
    assert_eq!(m3.name, b"bar_fn");
    assert_eq!(m3.offset, 0x4);

    assert!(elf.is_in_plt(load_bias + 0x1410, load_bias));
    assert!(!elf.is_in_plt(load_bias + 0x1100, load_bias));

    let hdr = elf.eh_frame_hdr_range().expect("eh_frame_hdr");
    assert_eq!(hdr.vaddr, 0x2000);
    assert_eq!(hdr.size, 32);

    let dbg = elf.debug_frame_range().expect("debug_frame");
    assert_eq!(dbg.file_offset, 1500);
    assert_eq!(dbg.size, 64);
}

#[test]
fn build_id_accepts_small_note_section_alignments() {
    // System V gABI, ELF64 section header. Use a section without a PT_NOTE.
    for order in [ELFDATA2LSB, ELFDATA2MSB] {
        let mut img = build_synthetic_elf(order);
        let sh = 512 + 3 * ELF64_SHDR_SIZE;
        put_u32(&mut img, sh + 4, SHT_NOTE);
        put_u64(&mut img, sh + 24, 1600);
        put_u64(&mut img, sh + 32, 20);
        put_u32(&mut img, 1600, 4);
        put_u32(&mut img, 1604, 4);
        put_u32(&mut img, 1608, reunwind_elf::NT_GNU_BUILD_ID);
        img[1612..1620].copy_from_slice(b"GNU\0abcd");
        for align in 0..=4 {
            put_u64(&mut img, sh + 48, align);
            assert_eq!(
                Elf64File::parse(&img).unwrap().gnu_build_id(),
                Some(b"abcd".as_slice())
            );
        }
    }
}

#[test]
fn big_endian_elf_resolves_metadata() {
    let mut img = build_synthetic_elf(ELFDATA2MSB);
    let ph = ELF64_EHDR_SIZE;
    put_u32(&mut img, ph, PT_NOTE);
    put_u64(&mut img, ph + 8, 1600);
    put_u64(&mut img, ph + 32, 20);
    img[1600..1620].copy_from_slice(&[
        0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 3, b'G', b'N', b'U', 0, 0x11, 0x22, 0x33, 0x44,
    ]);
    let dynamic = ph + ELF64_PHDR_SIZE;
    put_u32(&mut img, dynamic, PT_DYNAMIC);
    put_u64(&mut img, dynamic + 8, 1650);
    put_u64(&mut img, dynamic + 32, 16);
    put_u64(&mut img, 1650, 3); // DT_PLTGOT, System V gABI, Dynamic Section
    put_u64(&mut img, 1658, 0x1234_5678);
    let shstr = 1024;
    let name = b".gnu_debuglink\0";
    img[shstr + 64..shstr + 64 + name.len()].copy_from_slice(name);
    put_u64(
        &mut img,
        512 + 6 * ELF64_SHDR_SIZE + 32,
        64 + name.len() as u64,
    );
    let debug = 512 + 3 * ELF64_SHDR_SIZE;
    put_u32(&mut img, debug, 64);
    img[1500..1512].copy_from_slice(b"a.debug\0\x12\x34\x56\x78");
    let elf = Elf64File::parse(&img).unwrap();
    assert_eq!(elf.eh_frame_hdr_range().unwrap().vaddr, 0x2000);
    assert_eq!(elf.lookup_symbol(0x1118, 0).unwrap().name, b"foo_fn");
    assert_eq!(elf.gnu_build_id(), Some(&[0x11, 0x22, 0x33, 0x44][..]));
    assert_eq!(elf.pltgot(), Some(0x1234_5678));
    assert_eq!(
        elf.gnu_debuglink(),
        Some(GnuDebugLink {
            filename: b"a.debug",
            crc32: 0x1234_5678
        })
    );
    put_u64(&mut img, 40, u64::MAX); // e_shoff
    assert!(Elf64File::parse(&img).unwrap().shdr(0).is_none());
    img[5] = 3; // Unassigned EI_DATA
    assert!(Elf64File::parse(&img).is_none());
}

fn put_load(buf: &mut [u8], index: usize, flags: u32, offset: u64, vaddr: u64, sizes: [u64; 2]) {
    let ph = 64 + index * ELF64_PHDR_SIZE;
    put_u32(buf, ph, PT_LOAD);
    put_u32(buf, ph + 4, flags);
    put_u64(buf, ph + 8, offset);
    put_u64(buf, ph + 16, vaddr);
    put_u64(buf, ph + 32, sizes[0]);
    put_u64(buf, ph + 40, sizes[1]);
}

#[test]
fn load_offset_follows_the_segment_holding_ip() {
    // lld's layout: the R, RX, and RW segments share file page 0 and are mapped one page
    // apart, every mapping at file offset 0.
    let mut img = build_synthetic_elf(ELFDATA2LSB);
    put_load(&mut img, 0, 4, 0, 0, [0x55c, 0x55c]);
    put_load(&mut img, 1, PF_X | 4, 0x560, 0x1560, [0x130, 0x130]);
    put_load(&mut img, 2, 6, 0x690, 0x2690, [0x170, 0x970]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    let bias = 0x7f00_0000_0000u64;

    assert_eq!(elf.load_offset(bias, 0, bias + 0x100), Some(bias));
    assert_eq!(elf.load_offset(bias + 0x1000, 0, bias + 0x1560), Some(bias));
    assert_eq!(elf.load_offset(bias + 0x1000, 0, bias + 0x161e), Some(bias));
    // A return address just past the last instruction, where the RW segment's bytes start.
    assert_eq!(elf.load_offset(bias + 0x1000, 0, bias + 0x1690), Some(bias));
    assert_eq!(elf.load_offset(bias + 0x2000, 0, bias + 0x2700), Some(bias));
}

#[test]
fn empty_and_overlapping_loads() {
    // System V gABI Ch. 5, Program Loading. A PT_LOAD without memory is never mapped, so it
    // neither extends the object nor claims the file offset of the next segment.
    let mut img = build_synthetic_elf(ELFDATA2LSB);
    put_load(&mut img, 0, PF_X | 4, 0x1000, 0, [0, 0]);
    put_load(&mut img, 1, 4, 0x1000, 0x5000, [0x100, 0x200]);
    put_load(&mut img, 2, 4, 0x1080, 0x5080, [0x100, 0x100]);
    let elf = Elf64File::parse(&img).unwrap();
    let bias = 0x7f00_0000_0000u64;
    assert_eq!(
        elf.runtime_load_bounds(bias),
        Some((bias + 0x5000, bias + 0x5200))
    );
    // The PC is in the memory past the file bytes, so only the mapped offset matches.
    assert_eq!(
        elf.load_offset(bias + 0x5000, 0x1000, bias + 0x51f0),
        Some(bias)
    );
    // Overlapping segments with the same offset delta give the same bias.
    assert_eq!(
        elf.load_offset(bias + 0x5000, 0x1000, bias + 0x5090),
        Some(bias)
    );
}

#[test]
fn load_offset_with_64_kib_pages() {
    // The kernel maps the data segment from file offset 0x10000, below its 4 KiB page. The
    // PC is in .bss, past the file bytes.
    let mut img = build_synthetic_elf(ELFDATA2LSB);
    put_load(&mut img, 0, 4, 0, 0, [0x8000, 0x8000]);
    put_load(&mut img, 1, PF_X | 4, 0x8000, 0x1_8000, [0x4000, 0x4000]);
    put_load(&mut img, 2, 6, 0x1_c000, 0x3_c000, [0x100, 0x2000]);
    let elf = Elf64File::parse(&img).unwrap();
    let bias = 0x7f00_0000_0000u64;
    let lookup = |start, offset, ip| elf.load_offset(bias + start, offset, bias + ip);
    assert_eq!(lookup(0x3_0000, 0x1_0000, 0x3_d000), Some(bias));
    assert_eq!(lookup(0x1_0000, 0, 0x1_8010), Some(bias));
    assert_eq!(lookup(0, 0, 0x10), Some(bias));
}

#[test]
fn separate_debug_code_and_data_can_share_a_file_offset() {
    // System V gABI Ch. 5, GDB Manual §18.3. objcopy --only-keep-debug
    // removes the code bytes but retains the executable segment's p_memsz.
    let bias = 0x7f00_0000_0000;
    for order in [ELFDATA2LSB, ELFDATA2MSB] {
        let mut img = build_synthetic_elf(order);
        let lookup = |img: &[u8], delta| {
            Elf64File::parse(img)
                .unwrap()
                .load_offset(bias + 0x1000, 0x1000, bias + 0x1000 + delta)
        };
        put_load(&mut img, 1, PF_X | 4, 0x1000, 0x1000, [0, 0x110]);
        put_load(&mut img, 2, 4, 0x1000, 0x2000, [0x118, 0x118]);
        assert_eq!(lookup(&img, 0x10d), Some(bias));
        assert_eq!(lookup(&img, 0x110), Some(bias - 0x1000));
        // An empty or overflowing range cannot cover the sampled PC.
        for size in [0, u64::MAX] {
            put_load(&mut img, 1, PF_X | 4, 0x1000, 0x1000, [0, size]);
            assert_eq!(lookup(&img, 0), Some(bias - 0x1000));
        }
        // File-backed instructions take precedence over a memory-only match.
        put_load(&mut img, 1, PF_X | 4, 0x1000, 0x1000, [0, 0x110]);
        put_load(&mut img, 2, PF_X | 4, 0x1000, 0x2000, [0x118, 0x118]);
        assert_eq!(lookup(&img, 0x10d), Some(bias - 0x1000));
    }
}

#[test]
fn nobits_sections_have_no_file_bytes() {
    // Separate debug files keep allocated sections as SHT_NOBITS with their sizes.
    let mut img = build_synthetic_elf(ELFDATA2LSB);
    let debug_frame_shdr = 512 + 3 * ELF64_SHDR_SIZE;
    put_u32(&mut img, debug_frame_shdr + 4, SHT_NOBITS);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    let sh = elf
        .find_section_by_name(b".debug_frame")
        .expect(".debug_frame header");
    assert_eq!(elf.section_bytes(&sh), None);
    assert_eq!(elf.debug_frame_range(), None);
}

#[test]
fn rejects_invalid_or_truncated_elf() {
    assert!(Elf64File::parse(&[]).is_none());
    let mut bad = [0u8; 64];
    bad[0..4].copy_from_slice(&ELF_MAGIC);
    bad[4] = 1; // ELFCLASS32
    assert!(Elf64File::parse(&bad).is_none());
}

#[test]
fn computes_standard_ieee_crc32() {
    // Standard IEEE 802.3 CRC32 check value for ASCII "123456789" (RFC 1952 / ISO 3309).
    assert_eq!(gnu_debuglink_crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(gnu_debuglink_crc32(b""), 0x0000_0000);

    // The table-driven loop agrees with the bitwise definition at every length and
    // alignment of the 8-byte steps.
    let bitwise = |bytes: &[u8]| {
        let mut crc = !0u32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (CRC32_POLY & (crc & 1).wrapping_neg());
            }
        }
        !crc
    };
    let data: Vec<u8> = (0u32..300)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for start in 0..8 {
        if cfg!(miri) {
            for len in (0..=24).chain([31, 32, 33, 64]) {
                let end = start + len;
                assert_eq!(
                    gnu_debuglink_crc32(&data[start..end]),
                    bitwise(&data[start..end])
                );
            }
        } else {
            for end in start..data.len() {
                assert_eq!(
                    gnu_debuglink_crc32(&data[start..end]),
                    bitwise(&data[start..end])
                );
            }
        }
    }
}

#[test]
fn runtime_load_bounds_rejects_overflow() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    // First PT_LOAD vaddr near the top of the address space: lo/hi overflow.
    put_u64(&mut buf, 64 + 16, u64::MAX - 0x100);
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    assert_eq!(elf.runtime_load_bounds(0), None);
    assert_eq!(elf.runtime_load_bounds(0x1000), None);
}

#[test]
fn loaded_section_needs_matching_file_and_memory_ranges() {
    for encoding in [ELFDATA2LSB, ELFDATA2MSB] {
        let mut buf = build_synthetic_elf(encoding);
        let elf = Elf64File::parse(&buf).unwrap();
        let mut sh = elf.find_section_by_name(b".text").unwrap();
        // The original address is loaded from another file offset.
        assert_eq!(elf.loaded_section_bytes(&sh), None);
        sh.sh_addr = sh.sh_offset;
        assert_eq!(elf.loaded_section_bytes(&sh), Some(&buf[0x400..0x800]));
        sh.sh_flags = 0;
        assert_eq!(elf.loaded_section_bytes(&sh), None);
        sh.sh_flags = SHF_ALLOC;
        sh.sh_type = SHT_NOBITS;
        assert_eq!(elf.loaded_section_bytes(&sh), None);
        sh.sh_type = SHT_PROGBITS;
        // gABI Ch. 5, Elf64_Phdr p_filesz and p_memsz.
        for field in [32, 40] {
            put_u64(&mut buf, ELF64_EHDR_SIZE + field, 0x7ff);
            assert_eq!(
                Elf64File::parse(&buf).unwrap().loaded_section_bytes(&sh),
                None
            );
            put_u64(&mut buf, ELF64_EHDR_SIZE + field, 0x800);
        }
    }
}

#[test]
fn eh_frame_hdr_segment_outside_file_falls_back_to_nothing() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    // PT_GNU_EH_FRAME (phdr 2) filesz spilling past the image must be ignored;
    // the synthetic image has no `.eh_frame_hdr` section, so no range remains.
    put_u64(&mut buf, 64 + 2 * ELF64_PHDR_SIZE + 32, 0x100_0000);
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    assert!(elf.eh_frame_hdr_range().is_none());
}

#[test]
fn symtab_with_tiny_entsize_is_rejected() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    // .symtab is section 4 at shoff 512: shrink its stride below one entry.
    let sh4 = 512 + 4 * ELF64_SHDR_SIZE;
    put_u64(&mut buf, sh4 + 56, 8);
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    // foo_fn lives at 0x1100 in the (now unscannable) symtab.
    let found = elf.lookup_symbol(0x1100, 0);
    assert!(
        found.is_none_or(|m| m.name != b"foo_fn".as_slice()),
        "tiny-entsize symtab must not yield foo_fn: {found:?}"
    );
}

#[test]
fn extended_section_count_from_section_zero() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    // e_shnum == 0 encodes the true count (7) in section 0's sh_size (gABI Ch. 4).
    put_u16(&mut buf, 60, 0);
    put_u64(&mut buf, 512 + 32, 7);
    let mut live = buf[..ELF64_EHDR_SIZE].to_vec();
    put_u16(&mut live, 62, 0xffff); // System V gABI Ch. 4, SHN_XINDEX.
    assert!(Elf64Header::parse_live(&live).is_some());
    assert!(Elf64File::parse(&live).is_none());
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    assert_eq!(elf.section_headers().count(), 7);
    assert!(elf.find_section_by_name(b".debug_frame").is_some());
}

#[test]
fn extended_program_count_uses_sh_info() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    put_u16(&mut buf, 56, PN_XNUM);
    assert!(Elf64Header::parse_live(&buf[..ELF64_EHDR_SIZE]).is_none());
    put_u32(&mut buf, 512 + 44, u32::from(PN_XNUM));
    // The image ends after three program headers and section zero.
    put_u64(&mut buf, 32, 576);
    let elf = Elf64File::parse(&buf[..576 + 3 * ELF64_PHDR_SIZE]).unwrap();
    assert_eq!(elf.program_headers().count(), 3);
}

#[test]
fn declared_counts_resolve_extended_numbering() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    // e_shnum == 0 encodes the true count in section 0's sh_size and
    // e_phnum == PN_XNUM encodes it in sh_info (System V gABI Ch. 4-5).
    // GNU readelf -h prints these resolved counts (65543 and 65539 for
    // this fixture), even though the 2048-byte image can only hold 24
    // section headers at offset 512 and 35 program headers at offset 64.
    put_u16(&mut buf, 60, 0);
    put_u64(&mut buf, 512 + 32, 65_543);
    put_u16(&mut buf, 56, PN_XNUM);
    put_u32(&mut buf, 512 + 44, 65_539);
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    assert_eq!(elf.section_header_count(), 65_543);
    assert_eq!(elf.program_header_count(), 65_539);
    // Iteration stays bounded by what the image actually holds.
    assert_eq!(elf.section_headers().count(), 24);
    assert_eq!(elf.program_headers().count(), 35);
}

#[test]
fn declared_counts_resolve_extended_numbering_big_endian() {
    let mut buf = build_synthetic_elf(ELFDATA2MSB);
    put_u16(&mut buf, 60, 0);
    put_u64(&mut buf, 512 + 32, 65_543);
    put_u16(&mut buf, 56, PN_XNUM);
    put_u32(&mut buf, 512 + 44, 65_539);
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    assert_eq!(elf.byte_order(), reunwind_elf::ByteOrder::Big);
    assert_eq!(elf.section_header_count(), 65_543);
    assert_eq!(elf.program_header_count(), 65_539);
    assert_eq!(elf.section_headers().count(), 24);
    assert_eq!(elf.program_headers().count(), 35);
}

#[test]
fn extended_counts_require_readable_section_zero() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    // e_shnum == 0 makes section header 0 at offset 512 authoritative,
    // so an image that ends before it cannot be parsed.
    put_u16(&mut buf, 60, 0);
    put_u64(&mut buf, 512 + 32, 7);
    assert!(Elf64File::parse(&buf[..512]).is_none());
}

#[test]
fn declared_counts_match_header_without_extended_numbering() {
    let buf = build_synthetic_elf(ELFDATA2LSB);
    let elf = Elf64File::parse(&buf).expect("synthetic ELF");
    assert_eq!(elf.program_header_count(), 3);
    assert_eq!(elf.section_header_count(), 7);
}

#[test]
fn compressed_debug_frame_is_not_handed_to_the_dwarf_reader() {
    // System V gABI Ch. 4: an SHF_COMPRESSED section begins with Chdr.
    // Elf64_Chdr is ch_type, ch_reserved, ch_size, ch_addralign.
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    let sh3 = 512 + 3 * ELF64_SHDR_SIZE;
    put_u64(&mut buf, sh3 + 8, SHF_COMPRESSED);
    put_u32(&mut buf, 1500, ELFCOMPRESS_ZLIB);
    let elf = Elf64File::parse(&buf).unwrap();
    let section = elf.find_section_by_name(b".debug_frame").unwrap();
    let bytes = elf.section_bytes(&section).unwrap();
    assert_eq!(
        u32::from_le_bytes(bytes[..4].try_into().unwrap()),
        ELFCOMPRESS_ZLIB
    );
    assert_eq!(elf.debug_frame_range(), None);
}

#[test]
fn extended_section_iteration_stops_at_end_of_image() {
    let mut buf = build_synthetic_elf(ELFDATA2LSB);
    put_u16(&mut buf, 60, 0);
    put_u64(&mut buf, 512 + 32, u64::MAX);
    let elf = Elf64File::parse(&buf[..512 + ELF64_SHDR_SIZE]).unwrap();
    assert_eq!(elf.section_headers().count(), 1);
}

struct TestSym<'a> {
    name: &'a [u8],
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

/// Build an ELF64 image with `.text` (`0x1000..0x1400`), an unmapped gap (`0x1400..0x1500`),
/// `.plt` (`0x1500..0x1580`), `.symtab`, `.strtab`, and `.shstrtab`.
fn build_symbol_test_elf(syms: &[TestSym<'_>]) -> Vec<u8> {
    let shstr = b"\0.text\0.plt\0.symtab\0.strtab\0.shstrtab\0";
    let mut strtab = vec![0u8];
    let mut sym_name_offsets = Vec::with_capacity(syms.len());
    for sym in syms {
        sym_name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(sym.name);
        strtab.push(0);
    }

    let sh_off = 64usize;
    let sh_count = 6usize; // null, .text, .plt, .symtab, .strtab, .shstrtab
    let shstr_off = sh_off + sh_count * ELF64_SHDR_SIZE;
    let strtab_off = shstr_off + shstr.len();
    let symtab_off = (strtab_off + strtab.len() + 7) & !7;
    let symtab_size = (syms.len() + 1) * ELF64_SYM_SIZE;
    let total = symtab_off + symtab_size;

    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    put_u16(&mut buf, 16, ET_DYN);
    put_u16(&mut buf, 18, 62); // EM_X86_64
    put_u32(&mut buf, 20, 1);
    put_u64(&mut buf, 40, sh_off as u64);
    put_u16(&mut buf, 52, ELF64_EHDR_SIZE as u16);
    put_u16(&mut buf, 58, ELF64_SHDR_SIZE as u16);
    put_u16(&mut buf, 60, sh_count as u16);
    put_u16(&mut buf, 62, 5); // .shstrtab index

    // 1: .text (0x1000..0x1400)
    let sh1 = sh_off + ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh1, 1);
    put_u32(&mut buf, sh1 + 4, SHT_PROGBITS);
    put_u64(&mut buf, sh1 + 8, SHF_ALLOC | SHF_EXECINSTR);
    put_u64(&mut buf, sh1 + 16, 0x1000);
    put_u64(&mut buf, sh1 + 24, 0);
    put_u64(&mut buf, sh1 + 32, 0x400);

    // 2: .plt (0x1500..0x1580), leaving an unmapped gap at 0x1400..0x1500
    let sh2 = sh_off + 2 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh2, 7);
    put_u32(&mut buf, sh2 + 4, SHT_PROGBITS);
    put_u64(&mut buf, sh2 + 8, SHF_ALLOC | SHF_EXECINSTR);
    put_u64(&mut buf, sh2 + 16, 0x1500);
    put_u64(&mut buf, sh2 + 24, 0);
    put_u64(&mut buf, sh2 + 32, 0x80);

    // 3: .symtab
    let sh3 = sh_off + 3 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh3, 12);
    put_u32(&mut buf, sh3 + 4, SHT_SYMTAB);
    put_u64(&mut buf, sh3 + 24, symtab_off as u64);
    put_u64(&mut buf, sh3 + 32, symtab_size as u64);
    put_u32(&mut buf, sh3 + 40, 4); // link -> .strtab
    put_u64(&mut buf, sh3 + 56, ELF64_SYM_SIZE as u64);

    // 4: .strtab
    let sh4 = sh_off + 4 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh4, 20);
    put_u32(&mut buf, sh4 + 4, SHT_STRTAB);
    put_u64(&mut buf, sh4 + 24, strtab_off as u64);
    put_u64(&mut buf, sh4 + 32, strtab.len() as u64);

    // 5: .shstrtab
    let sh5 = sh_off + 5 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh5, 28);
    put_u32(&mut buf, sh5 + 4, SHT_STRTAB);
    put_u64(&mut buf, sh5 + 24, shstr_off as u64);
    put_u64(&mut buf, sh5 + 32, shstr.len() as u64);

    buf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

    for (i, (sym, &name_off)) in syms.iter().zip(&sym_name_offsets).enumerate() {
        let off = symtab_off + (i + 1) * ELF64_SYM_SIZE;
        put_u32(&mut buf, off, name_off);
        buf[off + 4] = sym.info;
        put_u16(&mut buf, off + 6, sym.shndx);
        put_u64(&mut buf, off + 8, sym.value);
        put_u64(&mut buf, off + 16, sym.size);
    }

    buf
}

#[test]
fn unsized_symbols_stop_at_section_end_and_reject_inter_section_gaps() {
    let img = build_symbol_test_elf(&[TestSym {
        name: b"tail_label",
        info: (STB_GLOBAL << 4) | STT_NOTYPE,
        shndx: 1,
        value: 0x1300,
        size: 0,
    }]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");

    // Last byte of `.text` (0x1000..0x1400) matches.
    let m = elf.lookup_symbol(0x13ff, 0).expect("last byte of .text");
    assert_eq!(m.name, b"tail_label");
    assert_eq!(m.offset, 0xff);

    // Exclusive end of `.text`, unmapped gap before `.plt`, and `.plt` itself are rejected.
    assert_eq!(elf.lookup_symbol(0x1400, 0), None);
    assert_eq!(elf.lookup_symbol(0x1480, 0), None);
    assert_eq!(elf.lookup_symbol(0x1500, 0), None);
}

#[test]
fn reserved_section_index_symbols_match_only_at_exact_address() {
    let img = build_symbol_test_elf(&[
        TestSym {
            name: b"text_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1100,
            size: 0,
        },
        TestSym {
            name: b"abs_unsized",
            info: (STB_GLOBAL << 4) | STT_NOTYPE,
            shndx: SHN_ABS,
            value: 0x1440,
            size: 0,
        },
        TestSym {
            name: b"abs_sized",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: SHN_ABS,
            value: 0x1480,
            size: 0x20,
        },
        TestSym {
            name: b"reserved_lo",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: SHN_LORESERVE,
            value: 0x1180,
            size: 0x10,
        },
    ]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");

    let m = elf.lookup_symbol(0x1440, 0).expect("exact SHN_ABS unsized");
    assert_eq!(m.name, b"abs_unsized");
    assert_eq!(m.offset, 0);
    assert_eq!(elf.lookup_symbol(0x1441, 0), None);

    let m = elf.lookup_symbol(0x1480, 0).expect("exact SHN_ABS sized");
    assert_eq!(m.name, b"abs_sized");
    assert_eq!(m.offset, 0);
    assert_eq!(elf.lookup_symbol(0x1481, 0), None);

    let m = elf.lookup_symbol(0x1180, 0).expect("exact SHN_LORESERVE");
    assert_eq!(m.name, b"reserved_lo");
    assert_eq!(m.offset, 0);
    // +1 must not match `reserved_lo` and `reserved_lo` must not advance `min_label`.
    let m = elf
        .lookup_symbol(0x1181, 0)
        .expect("falls back to text_label");
    assert_eq!(m.name, b"text_label");
    assert_eq!(m.offset, 0x81);
}

#[test]
fn unsized_labels_cannot_shadow_addresses_past_sized_functions() {
    let forward = [
        TestSym {
            name: b"before_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1080,
            size: 0,
        },
        TestSym {
            name: b"sized_fn",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1100,
            size: 0x40,
        },
        TestSym {
            name: b"inside_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1120,
            size: 0,
        },
        TestSym {
            name: b"after_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1200,
            size: 0,
        },
    ];
    let reversed = [
        TestSym {
            name: b"after_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1200,
            size: 0,
        },
        TestSym {
            name: b"inside_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1120,
            size: 0,
        },
        TestSym {
            name: b"before_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1080,
            size: 0,
        },
        TestSym {
            name: b"sized_fn",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1100,
            size: 0x40,
        },
    ];

    for table in [&forward, &reversed] {
        let img = build_symbol_test_elf(table);
        let elf = Elf64File::parse(&img).expect("valid ELF64");

        let m = elf.lookup_symbol(0x1090, 0).expect("before_label");
        assert_eq!(m.name, b"before_label");
        assert_eq!(m.offset, 0x10);

        let m = elf.lookup_symbol(0x1124, 0).expect("sized_fn");
        assert_eq!(m.name, b"sized_fn");
        assert_eq!(m.offset, 0x24);

        // Past `sized_fn` (0x1100..0x1140), neither `before_label` nor `inside_label` may match.
        assert_eq!(elf.lookup_symbol(0x1140, 0), None);
        assert_eq!(elf.lookup_symbol(0x11ff, 0), None);

        // An unsized label at or after `sized_fn`'s exclusive end still matches.
        let m = elf.lookup_symbol(0x1200, 0).expect("after_label");
        assert_eq!(m.name, b"after_label");
        assert_eq!(m.offset, 0);
        let m = elf.lookup_symbol(0x1210, 0).expect("after_label+0x10");
        assert_eq!(m.name, b"after_label");
        assert_eq!(m.offset, 0x10);
    }
}

#[test]
fn equal_offset_ties_prefer_type_then_tighter_size_then_binding() {
    // Tighter `st_size` wins regardless of symbol order.
    for syms in [
        [
            TestSym {
                name: b"wide_fn",
                info: (STB_GLOBAL << 4) | STT_FUNC,
                shndx: 1,
                value: 0x1100,
                size: 0x80,
            },
            TestSym {
                name: b"tight_fn",
                info: (STB_LOCAL << 4) | STT_FUNC,
                shndx: 1,
                value: 0x1100,
                size: 0x20,
            },
        ],
        [
            TestSym {
                name: b"tight_fn",
                info: (STB_LOCAL << 4) | STT_FUNC,
                shndx: 1,
                value: 0x1100,
                size: 0x20,
            },
            TestSym {
                name: b"wide_fn",
                info: (STB_GLOBAL << 4) | STT_FUNC,
                shndx: 1,
                value: 0x1100,
                size: 0x80,
            },
        ],
    ] {
        let img = build_symbol_test_elf(&syms);
        let elf = Elf64File::parse(&img).expect("valid ELF64");
        assert_eq!(elf.lookup_symbol(0x1108, 0).unwrap().name, b"tight_fn");
        assert_eq!(elf.lookup_symbol(0x1140, 0).unwrap().name, b"wide_fn");
    }

    // Equal offset & size: explicit function type beats NOTYPE, and STB_GLOBAL > STB_WEAK > STB_LOCAL.
    let img = build_symbol_test_elf(&[
        TestSym {
            name: b"global_notype",
            info: (STB_GLOBAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1200,
            size: 0x10,
        },
        TestSym {
            name: b"local_fn",
            info: (STB_LOCAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
        TestSym {
            name: b"weak_fn",
            info: (STB_WEAK << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
        TestSym {
            name: b"global_fn",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
        TestSym {
            name: b"local_lbl",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1300,
            size: 0,
        },
        TestSym {
            name: b"weak_lbl",
            info: (STB_WEAK << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1300,
            size: 0,
        },
        TestSym {
            name: b"global_lbl",
            info: (STB_GLOBAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1300,
            size: 0,
        },
    ]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    assert_eq!(elf.lookup_symbol(0x1204, 0).unwrap().name, b"global_fn");
    assert_eq!(elf.lookup_symbol(0x1304, 0).unwrap().name, b"global_lbl");

    // Without the global symbols, weak beats local for both sized and unsized entries.
    let img = build_symbol_test_elf(&[
        TestSym {
            name: b"local_fn",
            info: (STB_LOCAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
        TestSym {
            name: b"weak_fn",
            info: (STB_WEAK << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
        TestSym {
            name: b"local_lbl",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1300,
            size: 0,
        },
        TestSym {
            name: b"weak_lbl",
            info: (STB_WEAK << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1300,
            size: 0,
        },
    ]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    assert_eq!(elf.lookup_symbol(0x1204, 0).unwrap().name, b"weak_fn");
    assert_eq!(elf.lookup_symbol(0x1304, 0).unwrap().name, b"weak_lbl");

    // STB_GNU_UNIQUE ranks with global above weak and local.
    let img = build_symbol_test_elf(&[
        TestSym {
            name: b"weak_fn",
            info: (STB_WEAK << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
        TestSym {
            name: b"unique_fn",
            info: (STB_GNU_UNIQUE << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1200,
            size: 0x20,
        },
    ]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    assert_eq!(elf.lookup_symbol(0x1204, 0).unwrap().name, b"unique_fn");
}

#[test]
fn zero_based_allocated_section_and_unknown_section_scope() {
    // Allocated `.text` at vaddr 0..0x400 alongside nonzero `.plt` at 0x1500..0x1580.
    let mut img = build_symbol_test_elf(&[TestSym {
        name: b"low_label",
        info: (STB_GLOBAL << 4) | STT_NOTYPE,
        shndx: 1,
        value: 0x80,
        size: 0,
    }]);
    let sh1 = 64 + ELF64_SHDR_SIZE;
    put_u64(&mut img, sh1 + 16, 0); // .text sh_addr = 0, still SHF_ALLOC
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    let m = elf.lookup_symbol(0x90, 0).expect("zero-based .text match");
    assert_eq!(m.name, b"low_label");
    assert_eq!(m.offset, 0x10);
    assert_eq!(elf.lookup_symbol(0x3ff, 0).unwrap().name, b"low_label");
    assert_eq!(elf.lookup_symbol(0x400, 0), None);

    // Without any SHF_ALLOC sections (`SectionScope::Unknown`), unsized fallback matches
    // across sections while still respecting `min_label` from preceding sized symbols.
    let mut img = build_symbol_test_elf(&[
        TestSym {
            name: b"early_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1080,
            size: 0,
        },
        TestSym {
            name: b"sized_fn",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1100,
            size: 0x40,
        },
        TestSym {
            name: b"tail_label",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1200,
            size: 0,
        },
    ]);
    let sh1 = 64 + ELF64_SHDR_SIZE;
    let sh2 = 64 + 2 * ELF64_SHDR_SIZE;
    put_u64(&mut img, sh1 + 8, 0);
    put_u64(&mut img, sh2 + 8, 0);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    assert_eq!(elf.lookup_symbol(0x1090, 0).unwrap().name, b"early_label");
    assert_eq!(elf.lookup_symbol(0x1140, 0), None);
    assert_eq!(elf.lookup_symbol(0x1600, 0).unwrap().name, b"tail_label");
}

#[test]
fn min_label_honors_unnamed_sized_functions_and_section_scope() {
    // Unnamed (`st_name == 0`) sized function bounds earlier unsized labels, while an
    // out-of-range corrupt `st_name` does not poison `min_label`, and an oversized symbol
    // in `.text` does not suppress an unsized label in `.plt`.
    let mut img = build_symbol_test_elf(&[
        TestSym {
            name: b"before_unnamed",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1080,
            size: 0,
        },
        TestSym {
            name: b"placeholder_unnamed",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1100,
            size: 0x40,
        },
        TestSym {
            name: b"after_unnamed",
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value: 0x1180,
            size: 0,
        },
        TestSym {
            name: b"corrupt_name",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x11a0,
            size: 0x40,
        },
        TestSym {
            name: b"huge_text_fn",
            info: (STB_GLOBAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x1010,
            size: 0x1000,
        },
        TestSym {
            name: b"plt_label",
            info: (STB_GLOBAL << 4) | STT_NOTYPE,
            shndx: 2,
            value: 0x1510,
            size: 0,
        },
    ]);
    // Locate .symtab offset from section 3's sh_offset.
    let sh3 = 64 + 3 * ELF64_SHDR_SIZE;
    let symtab_off = u64::from_le_bytes(img[sh3 + 24..sh3 + 32].try_into().unwrap()) as usize;
    // Set sym 2 (`placeholder_unnamed`) st_name = 0 (valid unnamed ELF symbol).
    put_u32(&mut img, symtab_off + 2 * ELF64_SYM_SIZE, 0);
    // Set sym 4 (`corrupt_name`) st_name = u32::MAX (out-of-bounds corrupt entry).
    put_u32(&mut img, symtab_off + 4 * ELF64_SYM_SIZE, u32::MAX);
    // Shrink sym 5 (`huge_text_fn`) for the first check, then expand it for the `.plt` check.
    put_u64(&mut img, symtab_off + 5 * ELF64_SYM_SIZE + 16, 0x20);

    let elf = Elf64File::parse(&img).expect("valid ELF64");
    // Past the unnamed function (0x1100..0x1140), `before_unnamed` is blocked.
    assert_eq!(elf.lookup_symbol(0x1140, 0), None);
    // Past the corrupt-name entry (0x11a0..0x11e0), `after_unnamed` still matches.
    assert_eq!(elf.lookup_symbol(0x11e0, 0).unwrap().name, b"after_unnamed");

    // Expand `huge_text_fn` in `.text` (sec 1) past `.plt` (sec 2): section-scoped
    // `min_label` must not suppress `plt_label` at 0x1520 (only `.text` symbols bound `.text`).
    // Put `huge_text_fn` at 0x1500? No, keep it in sec 1 at 0x1010 with size 0x4f0 (ends at 0x1500)
    // and test with size 0x520 (ends at 0x1530) — Wait: sized match at 0x1520 would win `best_sized`
    // if it covers 0x1520, so make it end at 0x1518 (covering 0x1010..0x1518) and query 0x1520!
    put_u64(&mut img, symtab_off + 5 * ELF64_SYM_SIZE + 16, 0x508);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    let m = elf
        .lookup_symbol(0x1520, 0)
        .expect("plt_label unaffected by .text symbol");
    assert_eq!(m.name, b"plt_label");
    assert_eq!(m.offset, 0x10);
}

#[test]
fn symtab_shndx_resolves_shn_xindex_and_falls_back_when_absent() {
    // Without SHT_SYMTAB_SHNDX, SHN_XINDEX (0xffff) falls back conservatively to exact match only.
    let img = build_symbol_test_elf(&[TestSym {
        name: b"xindex_fn",
        info: (STB_GLOBAL << 4) | STT_FUNC,
        shndx: 0xffff,
        value: 0x1100,
        size: 0x40,
    }]);
    let elf = Elf64File::parse(&img).expect("valid ELF64");
    assert_eq!(elf.lookup_symbol(0x1100, 0).unwrap().name, b"xindex_fn");
    assert_eq!(elf.lookup_symbol(0x1108, 0), None);

    // With an SHT_SYMTAB_SHNDX section linked to `.symtab`, SHN_XINDEX resolves to section 1
    // so both sized interior offsets and unsized labels in `.text` match normally.
    let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.symtab_shndx\0";
    let strtab = b"\0xindex_fn\0xindex_lbl\0";
    let sh_off = 64usize;
    let sh_count = 6usize; // null, .text, .symtab, .strtab, .shstrtab, .symtab_shndx
    let shstr_off = sh_off + sh_count * ELF64_SHDR_SIZE;
    let strtab_off = shstr_off + shstr.len();
    let symtab_off = (strtab_off + strtab.len() + 7) & !7;
    let symtab_size = 3 * ELF64_SYM_SIZE;
    let shndx_off = symtab_off + symtab_size;
    let shndx_size = 3 * 4;
    let mut buf = vec![0u8; shndx_off + shndx_size];

    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    put_u16(&mut buf, 16, ET_DYN);
    put_u16(&mut buf, 18, 62);
    put_u32(&mut buf, 20, 1);
    put_u64(&mut buf, 40, sh_off as u64);
    put_u16(&mut buf, 52, ELF64_EHDR_SIZE as u16);
    put_u16(&mut buf, 58, ELF64_SHDR_SIZE as u16);
    put_u16(&mut buf, 60, sh_count as u16);
    put_u16(&mut buf, 62, 4); // .shstrtab

    // 1: .text (0x1000..0x1400)
    let sh1 = sh_off + ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh1, 1);
    put_u32(&mut buf, sh1 + 4, SHT_PROGBITS);
    put_u64(&mut buf, sh1 + 8, SHF_ALLOC | SHF_EXECINSTR);
    put_u64(&mut buf, sh1 + 16, 0x1000);
    put_u64(&mut buf, sh1 + 32, 0x400);

    // 2: .symtab
    let sh2 = sh_off + 2 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh2, 7);
    put_u32(&mut buf, sh2 + 4, SHT_SYMTAB);
    put_u64(&mut buf, sh2 + 24, symtab_off as u64);
    put_u64(&mut buf, sh2 + 32, symtab_size as u64);
    put_u32(&mut buf, sh2 + 40, 3); // link -> .strtab
    put_u64(&mut buf, sh2 + 56, ELF64_SYM_SIZE as u64);

    // 3: .strtab
    let sh3 = sh_off + 3 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh3, 15);
    put_u32(&mut buf, sh3 + 4, SHT_STRTAB);
    put_u64(&mut buf, sh3 + 24, strtab_off as u64);
    put_u64(&mut buf, sh3 + 32, strtab.len() as u64);

    // 4: .shstrtab
    let sh4 = sh_off + 4 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh4, 23);
    put_u32(&mut buf, sh4 + 4, SHT_STRTAB);
    put_u64(&mut buf, sh4 + 24, shstr_off as u64);
    put_u64(&mut buf, sh4 + 32, shstr.len() as u64);

    // 5: .symtab_shndx (linked to .symtab = section 2)
    let sh5 = sh_off + 5 * ELF64_SHDR_SIZE;
    put_u32(&mut buf, sh5, 33);
    put_u32(&mut buf, sh5 + 4, SHT_SYMTAB_SHNDX);
    put_u64(&mut buf, sh5 + 24, shndx_off as u64);
    put_u64(&mut buf, sh5 + 32, shndx_size as u64);
    put_u32(&mut buf, sh5 + 40, 2); // link -> .symtab
    put_u64(&mut buf, sh5 + 56, 4);

    buf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);

    // sym 1: xindex_fn at 0x1100, size 0x40, SHN_XINDEX -> sec 1
    let s1 = symtab_off + ELF64_SYM_SIZE;
    put_u32(&mut buf, s1, 1);
    buf[s1 + 4] = (STB_GLOBAL << 4) | STT_FUNC;
    put_u16(&mut buf, s1 + 6, 0xffff);
    put_u64(&mut buf, s1 + 8, 0x1100);
    put_u64(&mut buf, s1 + 16, 0x40);
    put_u32(&mut buf, shndx_off + 4, 1);

    // sym 2: xindex_lbl at 0x1200, size 0, SHN_XINDEX -> sec 1
    let s2 = symtab_off + 2 * ELF64_SYM_SIZE;
    put_u32(&mut buf, s2, 11);
    buf[s2 + 4] = (STB_GLOBAL << 4) | STT_NOTYPE;
    put_u16(&mut buf, s2 + 6, 0xffff);
    put_u64(&mut buf, s2 + 8, 0x1200);
    put_u64(&mut buf, s2 + 16, 0);
    put_u32(&mut buf, shndx_off + 8, 1);

    let elf = Elf64File::parse(&buf).expect("valid ELF64");
    let m = elf
        .lookup_symbol(0x1108, 0)
        .expect("interior SHN_XINDEX match");
    assert_eq!(m.name, b"xindex_fn");
    assert_eq!(m.offset, 8);
    let m = elf
        .lookup_symbol(0x1210, 0)
        .expect("unsized SHN_XINDEX match");
    assert_eq!(m.name, b"xindex_lbl");
    assert_eq!(m.offset, 0x10);
    assert_eq!(elf.lookup_symbol(0x1400, 0), None);
}

#[test]
fn zero_valued_functions_and_absolute_symbols_under_a_bias() {
    let sym = |name, info, shndx, value, size| TestSym {
        name,
        info,
        shndx,
        value,
        size,
    };
    let mut img = build_symbol_test_elf(&[
        sym(b"at_zero", (STB_GLOBAL << 4) | STT_FUNC, 1, 0, 0x40),
        sym(b"zero_label", (STB_LOCAL << 4) | STT_NOTYPE, 2, 0, 0),
        sym(b"zero_abs", (STB_GLOBAL << 4) | STT_NOTYPE, SHN_ABS, 0, 0),
        sym(
            b"abs_fn",
            (STB_GLOBAL << 4) | STT_FUNC,
            SHN_ABS,
            0x5180,
            0x40,
        ),
    ]);
    // .text starts at 0x1000, so a zero value lies outside its section. It
    // must not name an address inside the section either, whatever its size.
    let elf = Elf64File::parse(&img).unwrap();
    assert_eq!(elf.lookup_symbol(0x10, 0), None);
    for size in [0, 0x2000] {
        let placeholder = sym(b"placeholder", (STB_LOCAL << 4) | STT_NOTYPE, 1, 0, size);
        let img = build_symbol_test_elf(&[placeholder]);
        assert_eq!(
            Elf64File::parse(&img).unwrap().lookup_symbol(0x1010, 0),
            None
        );
    }
    put_u64(&mut img, 64 + ELF64_SHDR_SIZE + 16, 0);
    let elf = Elf64File::parse(&img).unwrap();
    let bias = 0x5000;
    for offset in [0, 0x3f] {
        let found = elf.lookup_symbol(bias + offset, bias).unwrap();
        assert_eq!((found.name, found.offset), (b"at_zero".as_slice(), offset));
    }
    assert_eq!(elf.lookup_symbol(bias + 0x40, bias), None);
    // Relocation leaves SHN_ABS alone. It names 0x5180, not bias + 0x5180.
    assert_eq!(elf.lookup_symbol(0x5180, bias).unwrap().name, b"abs_fn");
    assert_eq!(elf.lookup_symbol(0x5181, bias), None);
    assert_eq!(elf.lookup_symbol(bias + 0x5180, bias), None);
}

#[test]
fn exact_labels_match_inside_unnamed_functions() {
    let sym = |name, info, value, size| TestSym {
        name,
        info,
        shndx: 1,
        value,
        size,
    };
    let mut img = build_symbol_test_elf(&[
        sym(b"placeholder", (STB_GLOBAL << 4) | STT_FUNC, 0x1100, 0x40),
        sym(b"entry", (STB_LOCAL << 4) | STT_NOTYPE, 0x1120, 0),
    ]);
    let sh3 = 64 + 3 * ELF64_SHDR_SIZE;
    let symtab = u64::from_le_bytes(img[sh3 + 24..sh3 + 32].try_into().unwrap()) as usize;
    put_u32(&mut img, symtab + ELF64_SYM_SIZE, 0);
    let elf = Elf64File::parse(&img).unwrap();
    // elf-symbol-ranking: the label names its own address, but the rest of
    // the unnamed function stays unnamed.
    assert_eq!(elf.lookup_symbol(0x1120, 0).unwrap().name, b"entry");
    assert_eq!(elf.lookup_symbol(0x1121, 0), None);
    assert_eq!(elf.lookup_symbol(0x1100, 0), None);
}

#[test]
fn mapping_symbols_never_name_a_procedure() {
    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;
    const EM_RISCV: u16 = 243;
    for (machine, name, hidden) in [
        (EM_AARCH64, b"$x".as_slice(), true),
        (EM_AARCH64, b"$d.12", true),
        (EM_AARCH64, b"$t", false),
        (EM_AARCH64, b"$xyz", false),
        (EM_RISCV, b"$xrv64i2p1_c2p0", true),
        (EM_RISCV, b"$x.pool", true),
        (EM_RISCV, b"$d", true),
        (EM_RISCV, b"$dx", false),
        (EM_X86_64, b"$d", false),
    ] {
        let label = |name, value| TestSym {
            name,
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            shndx: 1,
            value,
            size: 0,
        };
        let mut img = build_symbol_test_elf(&[label(b"real_label", 0x1100), label(name, 0x1140)]);
        put_u16(&mut img, 18, machine);
        let elf = Elf64File::parse(&img).unwrap();
        let expected = if hidden { b"real_label" } else { name };
        assert_eq!(elf.lookup_symbol(0x1150, 0).unwrap().name, expected);
    }
}

#[test]
fn unusable_sections_do_not_hide_later_ones() {
    // Rename the first header and leave the real .debug_frame after it.
    let base = build_synthetic_elf(ELFDATA2LSB);
    let elf = Elf64File::parse(&base).unwrap();
    let index = (0..elf.section_header_count())
        .find(|&i| elf.section_name(&elf.shdr(i).unwrap()) == Some(b".debug_frame"))
        .unwrap();
    assert!(index > 1);
    let good = elf.debug_frame_range().unwrap();
    let (first, real) = (512 + ELF64_SHDR_SIZE, 512 + index * ELF64_SHDR_SIZE);
    for (kind, flags, offset, size) in [
        (SHT_NULL, 0, good.file_offset, good.size),
        (SHT_NOBITS, 0, good.file_offset, good.size),
        (SHT_PROGBITS, SHF_COMPRESSED, good.file_offset, good.size),
        (SHT_PROGBITS, 0, u64::MAX, good.size),
        (SHT_PROGBITS, 0, good.file_offset, 0),
    ] {
        let mut buf = base;
        buf.copy_within(real..real + 4, first);
        put_u32(&mut buf, first + 4, kind);
        put_u64(&mut buf, first + 8, flags);
        put_u64(&mut buf, first + 24, offset);
        put_u64(&mut buf, first + 32, size);
        let elf = Elf64File::parse(&buf).unwrap();
        assert_eq!(
            elf.debug_frame_range(),
            Some(good),
            "type {kind} flags {flags:#x}"
        );
        assert_ne!(
            elf.find_section_by_name(b".debug_frame").unwrap().sh_type,
            SHT_NULL
        );
    }
}

#[test]
fn plt_lookup_needs_an_allocated_section() {
    // .plt is section 2 at 0x1500..0x1580 (x86-64-plt-sections).
    let mut img = build_symbol_test_elf(&[]);
    let elf = Elf64File::parse(&img).unwrap();
    assert!(elf.is_in_plt(0x9500, 0x8000) && elf.is_in_plt(0x957f, 0x8000));
    assert!(!elf.is_in_plt(0x9580, 0x8000) && !elf.is_in_plt(0x9100, 0x8000));
    // An unallocated .plt covers nothing and does not hide the real one.
    let (sh1, sh2) = (64 + ELF64_SHDR_SIZE, 64 + 2 * ELF64_SHDR_SIZE);
    img.copy_within(sh2..sh2 + 4, sh1);
    assert!(Elf64File::parse(&img).unwrap().is_in_plt(0x1100, 0));
    put_u64(&mut img, sh1 + 8, 0);
    let elf = Elf64File::parse(&img).unwrap();
    assert!(!elf.is_in_plt(0x1100, 0) && elf.is_in_plt(0x1500, 0));
}

#[test]
fn lookup_and_section_scans_stay_linear_on_long_shared_string_tables() {
    // 2000 sections whose names all point to offset 1 of a 256 KiB .shstrtab tail,
    // plus one real .debug_frame section and 2000 improving symbol candidates pointing
    // to the same long string-table tail (and one better-ranked unterminated candidate).
    const N: usize = if cfg!(miri) { 16 } else { 2000 };
    const LONG_LEN: usize = if cfg!(miri) { 1024 } else { 256 * 1024 };
    let mut shstrtab = vec![0u8; 1 + LONG_LEN + 1];
    shstrtab[1..1 + LONG_LEN].fill(b's');
    let debug_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".debug_frame\0");

    // strtab: \0 + 'a'*LONG_LEN + \0 + "unterminated" (no trailing NUL!)
    let mut strtab = vec![0u8; 1 + LONG_LEN + 1];
    strtab[1..1 + LONG_LEN].fill(b'a');
    let unterminated_off = strtab.len() as u32;
    strtab.extend_from_slice(b"unterminated");

    let mut symtab = vec![0u8; (N + 2) * ELF64_SYM_SIZE];
    for i in 0..N {
        let s = (i + 1) * ELF64_SYM_SIZE;
        let addr = 0x1000u64 + i as u64;
        let size = (N as u64 + 16) - i as u64;
        // Every successive symbol has a smaller offset to the query IP and beats the previous best.
        symtab[s..s + 4].copy_from_slice(&1u32.to_le_bytes());
        symtab[s + 4] = (STB_GLOBAL << 4) | STT_FUNC;
        symtab[s + 6..s + 8].copy_from_slice(&1u16.to_le_bytes());
        symtab[s + 8..s + 16].copy_from_slice(&addr.to_le_bytes());
        symtab[s + 16..s + 24].copy_from_slice(&size.to_le_bytes());
    }
    // Final candidate at exact query IP, but pointing into the unterminated tail: must be ignored.
    let bad = (N + 1) * ELF64_SYM_SIZE;
    let query_ip = 0x1000u64 + (N as u64 - 1);
    symtab[bad..bad + 4].copy_from_slice(&unterminated_off.to_le_bytes());
    symtab[bad + 4] = (STB_GLOBAL << 4) | STT_FUNC;
    symtab[bad + 6..bad + 8].copy_from_slice(&1u16.to_le_bytes());
    symtab[bad + 8..bad + 16].copy_from_slice(&query_ip.to_le_bytes());
    symtab[bad + 16..bad + 24].copy_from_slice(&8u64.to_le_bytes());

    let debug_payload = [0x42u8; 16];
    let shstr_idx = N + 4;
    let strtab_idx = N + 3;
    let symtab_idx = N + 2;
    let debug_idx = N + 1;
    let shnum = N + 5;

    let mut img = vec![0u8; ELF64_EHDR_SIZE];
    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = EV_CURRENT;
    put_u16(&mut img, 16, ET_DYN);
    put_u16(&mut img, 18, 62);
    put_u32(&mut img, 20, 1);
    put_u16(&mut img, 52, ELF64_EHDR_SIZE as u16);
    put_u16(&mut img, 58, ELF64_SHDR_SIZE as u16);
    put_u16(&mut img, 60, shnum as u16);
    put_u16(&mut img, 62, shstr_idx as u16);

    let debug_off = img.len() as u64;
    img.extend_from_slice(&debug_payload);
    let symtab_off = img.len() as u64;
    img.extend_from_slice(&symtab);
    let strtab_off = img.len() as u64;
    img.extend_from_slice(&strtab);
    let shstr_off = img.len() as u64;
    img.extend_from_slice(&shstrtab);

    let shoff = img.len() as u64;
    put_u64(&mut img, 40, shoff);
    img.resize(img.len() + shnum * ELF64_SHDR_SIZE, 0);
    let mut write_shdr = |idx: usize,
                          name: u32,
                          kind: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64,
                          link: u32,
                          entsize: u64| {
        let base = shoff as usize + idx * ELF64_SHDR_SIZE;
        put_u32(&mut img, base, name);
        put_u32(&mut img, base + 4, kind);
        put_u64(&mut img, base + 8, flags);
        put_u64(&mut img, base + 16, addr);
        put_u64(&mut img, base + 24, off);
        put_u64(&mut img, base + 32, size);
        put_u32(&mut img, base + 40, link);
        put_u64(&mut img, base + 56, entsize);
    };
    // Section 1..=N: allocated code/data with long shared sh_name offset 1.
    write_shdr(
        1,
        1,
        SHT_PROGBITS,
        SHF_ALLOC | SHF_EXECINSTR,
        0x1000,
        debug_off,
        0x2000,
        0,
        0,
    );
    for idx in 2..=N {
        write_shdr(idx, 1, SHT_PROGBITS, 0, 0, debug_off, 16, 0, 0);
    }
    write_shdr(
        debug_idx,
        debug_name_off,
        SHT_PROGBITS,
        0,
        0,
        debug_off,
        debug_payload.len() as u64,
        0,
        0,
    );
    write_shdr(
        symtab_idx,
        1,
        SHT_SYMTAB,
        0,
        0,
        symtab_off,
        symtab.len() as u64,
        strtab_idx as u32,
        ELF64_SYM_SIZE as u64,
    );
    write_shdr(
        strtab_idx,
        1,
        SHT_STRTAB,
        0,
        0,
        strtab_off,
        strtab.len() as u64,
        0,
        0,
    );
    write_shdr(
        shstr_idx,
        1,
        SHT_STRTAB,
        0,
        0,
        shstr_off,
        shstrtab.len() as u64,
        0,
        0,
    );

    let elf = Elf64File::parse(&img).unwrap();
    let range = elf.debug_frame_range().expect(".debug_frame found");
    assert_eq!(range.file_offset, debug_off);
    assert_eq!(range.size, debug_payload.len() as u64);

    let sym = elf.lookup_symbol(query_ip, 0).expect("winner resolved");
    assert_eq!(sym.st_value, query_ip);
    assert_eq!(sym.offset, 0);
    assert_eq!(sym.name.len(), LONG_LEN);
}

#[test]
fn section_lookup_rejects_wrapping_offsets_and_invalid_shstrndx() {
    let shstrtab = b"\0.shstrtab\0.debug_frame\0";
    let shnum = 3usize;
    let shstr_off = ELF64_EHDR_SIZE as u64;
    let frame_off = shstr_off + shstrtab.len() as u64;
    let frame_len = 16u64;
    let shoff = frame_off + frame_len;

    let build = |debug_off: u64, debug_size: u64, str_off: u64, str_size: u64, shstrndx: u16| {
        let mut img = vec![0u8; shoff as usize + shnum * ELF64_SHDR_SIZE];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[6] = EV_CURRENT;
        put_u16(&mut img, 16, ET_DYN);
        put_u16(&mut img, 18, 62);
        put_u32(&mut img, 20, 1);
        put_u64(&mut img, 40, shoff);
        put_u16(&mut img, 52, ELF64_EHDR_SIZE as u16);
        put_u16(&mut img, 58, ELF64_SHDR_SIZE as u16);
        put_u16(&mut img, 60, shnum as u16);
        put_u16(&mut img, 62, shstrndx);

        img[shstr_off as usize..frame_off as usize].copy_from_slice(shstrtab);

        let write_shdr = |img: &mut [u8], idx: usize, name: u32, kind: u32, off: u64, size: u64| {
            let base = shoff as usize + idx * ELF64_SHDR_SIZE;
            put_u32(img, base, name);
            put_u32(img, base + 4, kind);
            put_u64(img, base + 24, off);
            put_u64(img, base + 32, size);
        };
        write_shdr(&mut img, 1, 1, SHT_STRTAB, str_off, str_size);
        write_shdr(&mut img, 2, 11, SHT_PROGBITS, debug_off, debug_size);
        img
    };

    let valid = build(frame_off, frame_len, shstr_off, shstrtab.len() as u64, 1);
    let elf = Elf64File::parse(&valid).unwrap();
    let found = elf.find_section_by_name(b".debug_frame").unwrap();
    assert_eq!(found.sh_offset, frame_off);
    assert!(elf.section_bytes(&found).is_some());

    // Wrapping sh_offset + sh_size on .debug_frame must yield no file bytes.
    let wrap_frame = build(u64::MAX - 63, 64, shstr_off, shstrtab.len() as u64, 1);
    let elf = Elf64File::parse(&wrap_frame).unwrap();
    let found = elf.find_section_by_name(b".debug_frame").unwrap();
    assert!(elf.section_bytes(&found).is_none());
    assert!(elf.debug_frame_range().is_none());

    // Wrapping sh_offset + sh_size on .shstrtab must hide section names.
    let wrap_str = build(frame_off, frame_len, u64::MAX - 63, 64, 1);
    let elf = Elf64File::parse(&wrap_str).unwrap();
    assert!(elf.find_section_by_name(b".debug_frame").is_none());

    // Out-of-range e_shstrndx (== e_shnum) must hide section names.
    let bad_shstrndx = build(
        frame_off,
        frame_len,
        shstr_off,
        shstrtab.len() as u64,
        shnum as u16,
    );
    let elf = Elf64File::parse(&bad_shstrndx).unwrap();
    assert!(elf.find_section_by_name(b".debug_frame").is_none());

    // Non-SHT_STRTAB .shstrtab must also hide section names.
    let mut wrong_strtab_kind = valid.clone();
    put_u32(
        &mut wrong_strtab_kind,
        shoff as usize + ELF64_SHDR_SIZE + 4,
        SHT_PROGBITS,
    );
    let elf = Elf64File::parse(&wrong_strtab_kind).unwrap();
    assert!(elf.find_section_by_name(b".debug_frame").is_none());

    // Zero-sized .debug_frame yields no range even when its file offset is in bounds.
    let empty_frame = build(frame_off, 0, shstr_off, shstrtab.len() as u64, 1);
    let elf = Elf64File::parse(&empty_frame).unwrap();
    assert!(elf.debug_frame_range().is_none());
}
