// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_elf::corefile::{CoreFile, FileMappings, NT_FILE, NT_PRSTATUS};
use reunwind_elf::{gnu_debuglink_crc32, Elf32File, Elf64File, PT_LOAD};

const MAX_INPUT: usize = 65536;
// Header counts are clamped to readable entries. This bounds the time per input.
const MAX_ITEMS: usize = 8192;

/// Two words from the end of the input, where no ELF header points by default.
/// They select the addresses to look up.
fn trailer(data: &[u8]) -> (u64, u64) {
    let word = |back: usize| {
        data.len()
            .checked_sub(back)
            .and_then(|at| data.get(at..at + 8))
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    };
    (word(16), word(8))
}

/// The raw address, one near `base`, and the ends of a range.
fn addresses(raw: u64, base: u64, size: u64) -> [u64; 5] {
    let near = base.wrapping_add(raw & 0xffff);
    let end = base.wrapping_add(size);
    [raw, near, base, end.wrapping_sub(1), end]
}

fn fuzz_elf64(elf: &Elf64File, raw: u64, bias: u64) {
    for shdr in elf.section_headers().take(MAX_ITEMS) {
        let _ = elf.section_name(&shdr);
        let _ = elf.section_bytes(&shdr);
        let _ = elf.loaded_section_bytes(&shdr);
    }
    let _ = elf.eh_frame_hdr_range();
    let _ = elf.eh_frame_range();
    let _ = elf.debug_frame_range();
    let _ = elf.compressed_debug_frame();
    let _ = elf.gnu_debugdata();
    let _ = elf.gnu_build_id();
    let _ = elf.gnu_debuglink();
    let _ = elf.pltgot();
    let load = elf
        .program_headers()
        .take(MAX_ITEMS)
        .find(|phdr| phdr.p_type == PT_LOAD);
    let (vaddr, offset, size) = load.map_or((0, 0, 0), |p| (p.p_vaddr, p.p_offset, p.p_memsz));
    for bias in [0, bias] {
        let _ = elf.runtime_load_bounds(bias);
        for address in addresses(raw, vaddr, size) {
            let ip = address.wrapping_add(bias);
            let _ = elf.load_offset(vaddr.wrapping_add(bias), offset, ip);
            let _ = elf.load_offset(bias, raw, ip);
            let _ = elf.is_in_plt(ip, bias);
            let symbol = elf.lookup_symbol(ip, bias);
            let _ = elf.lookup_proc_name(ip, bias);
            if let Some(symbol) = symbol {
                assert!(symbol.name.len() <= elf.bytes().len());
            }
        }
    }
}

fn fuzz_elf32(elf: &Elf32File, raw: u32, bias: u32) {
    for index in 0..elf.section_header_count().min(MAX_ITEMS) {
        if let Some(shdr) = elf.shdr(index) {
            let _ = elf.section_name(&shdr);
        }
    }
    let _ = elf.eh_frame_hdr_range();
    let _ = elf.eh_frame_range();
    let _ = elf.arm_exidx_range();
    let _ = elf.debug_frame_range();
    let _ = elf.compressed_debug_frame();
    let _ = elf.gnu_debugdata();
    let _ = elf.gnu_build_id();
    let _ = elf.gnu_debuglink();
    let _ = elf.pltgot();
    let load = (0..elf.program_header_count().min(MAX_ITEMS))
        .filter_map(|index| elf.phdr(index))
        .find(|phdr| phdr.kind == PT_LOAD);
    let (vaddr, offset, size) = load.map_or((0, 0, 0), |p| (p.vaddr, p.file_offset, p.mem_size));
    for bias in [0, bias] {
        let _ = elf.runtime_load_bounds(bias);
        for address in addresses(raw.into(), vaddr.into(), size.into()) {
            let ip = (address as u32).wrapping_add(bias);
            let _ = elf.load_offset(vaddr.wrapping_add(bias), offset, ip);
            let _ = elf.load_offset(bias, raw, ip);
            // AAELF32 "Symbol Values": a Thumb function has bit 0 set. The native name
            // lookup counts offsets from the tagged value, so it can find one name less.
            for ip in [ip & !1, ip | 1] {
                let plain = elf.lookup_symbol(ip, bias);
                let tagged = elf.lookup_proc_name(ip, bias);
                assert!(plain.is_some() || tagged.is_none());
            }
        }
    }
}

fn fuzz_core(core: CoreFile, raw: u64) {
    let mut out = [0; 256];
    let load = core.segments().find(|seg| seg.kind == PT_LOAD);
    let (base, size) = load.map_or((0, 0), |seg| (seg.address, seg.mem_size));
    for address in addresses(raw, base, size) {
        if let Some((segment, bytes)) = core.dumped_segment(address) {
            assert!(segment.contains(address));
            assert!(address - segment.address < bytes.len() as u64);
        }
        for len in [1, 8, out.len()] {
            // The backing file supplies part of a request, as at the end of a mapping.
            let _ = core.read_memory(address, &mut out[..len], |_, part| {
                part.fill(0);
                Some(part.len().div_ceil(2))
            });
        }
    }
    let _ = core.segments().take(MAX_ITEMS).count();
    for note in core.notes().take(MAX_ITEMS) {
        for width in [4, 8] {
            if note.kind != NT_FILE {
                break;
            }
            if let Some(mappings) = FileMappings::parse(note.data, width, core.order) {
                for mapping in mappings {
                    assert!(mapping.start < mapping.end && !mapping.path.contains(&0));
                }
            }
        }
    }
    for kind in [NT_FILE, NT_PRSTATUS] {
        let _ = core.linux_notes(kind).take(MAX_ITEMS).count();
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let _ = gnu_debuglink_crc32(data);
    let (raw, bias) = trailer(data);
    if let Some(elf) = Elf64File::parse(data) {
        fuzz_elf64(&elf, raw, bias);
    }
    if let Some(elf) = Elf32File::parse(data) {
        fuzz_elf32(&elf, raw as u32, bias as u32);
    }
    if let Some(core) = CoreFile::parse(data) {
        fuzz_core(core, raw);
    }
});
