// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use reunwind_elf::corefile::CoreFile;
use reunwind_elf::{gnu_debuglink_crc32, Elf32File, Elf64File};

const MAX_INPUT: usize = 65536;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let _ = gnu_debuglink_crc32(data);
    if let Some(elf) = Elf64File::parse(data) {
        // Header counts are clamped to readable entries, so iteration is
        // bounded by input length.
        let mut count = 0usize;
        for phdr in elf.program_headers() {
            let _ = phdr;
            count += 1;
            if count > 8192 {
                break;
            }
        }
        let mut count = 0usize;
        for shdr in elf.section_headers() {
            let _ = elf.section_name(&shdr);
            let _ = elf.section_bytes(&shdr);
            count += 1;
            if count > 8192 {
                break;
            }
        }
        let _ = elf.eh_frame_hdr_range();
        let _ = elf.eh_frame_range();
        let _ = elf.debug_frame_range();
        let _ = elf.gnu_build_id();
        let _ = elf.gnu_debuglink();
        let _ = elf.pltgot();
        let _ = elf.runtime_load_bounds(0x1000);
        let _ = elf.load_offset(0x1000, 0, 0x1010);
        let _ = elf.lookup_symbol(0x1010, 0);
        let _ = elf.is_in_plt(0x1010, 0);
    }
    if let Some(elf) = Elf32File::parse(data) {
        let mut count = 0usize;
        for index in 0..elf.program_header_count().min(8192) {
            let _ = elf.phdr(index);
            count += 1;
        }
        let _ = count;
        let mut count = 0usize;
        for index in 0..elf.section_header_count().min(8192) {
            let _ = elf.shdr(index);
            count += 1;
        }
        let _ = count;
        let _ = elf.eh_frame_hdr_range();
        let _ = elf.arm_exidx_range();
        let _ = elf.debug_frame_range();
        let _ = elf.gnu_build_id();
        let _ = elf.gnu_debuglink();
        let _ = elf.pltgot();
        let _ = elf.runtime_load_bounds(0x1000);
        let _ = elf.load_offset(0x1000, 0, 0x1010);
        let _ = elf.lookup_symbol(0x1010, 0);
    }
    if let Some(core) = CoreFile::parse(data) {
        let mut count = 0usize;
        for seg in core.segments() {
            let _ = seg;
            count += 1;
            if count > 8192 {
                break;
            }
        }
        let mut count = 0usize;
        for note in core.notes() {
            let _ = note;
            count += 1;
            if count > 8192 {
                break;
            }
        }
        let _ = core.dumped_segment(0x1000);
    }
});
