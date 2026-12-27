// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Remote-only fallback after all identity-checked opens have failed.

use super::procfs::query_mapping_id;
use super::{MapMatch, MappedElf, open_build_id_debug_elf};
use reunwind_elf::{PF_X, PT_LOAD};

fn same_vma(a: &MapMatch, b: &MapMatch) -> bool {
    a.file == b.file
        && a.segbase == b.segbase
        && a.end == b.end
        && a.mapoff == b.mapoff
        && a.executable == b.executable
}

// Linux UAPI linux/fs.h, PROCMAP_QUERY. Leave room for IDs larger than
// the kernel's current BUILD_ID_SIZE_MAX. An absent ID proves nothing.
fn identity(pid: i32, ip: u64, buf: &mut [u8; 64]) -> Option<(MapMatch, &[u8])> {
    let (m, len) = query_mapping_id(pid, ip, &mut [], buf)?;
    (len != 0).then_some((m, buf.get(..len)?))
}

pub(super) fn resolve(pid: i32, ip: u64, mapping: &MapMatch) -> Option<MappedElf> {
    if !mapping.executable || mapping.file.inode == 0 {
        return None;
    }
    let mut before = [0; 64];
    let (original, id) = identity(pid, ip, &mut before)?;
    if !same_vma(mapping, &original) {
        return None;
    }
    let debug = open_build_id_debug_elf(id)?;
    let header = header_address(&debug, mapping, ip)?;
    // Check the independently located offset-zero VMA. objcopy can empty
    // executable segments and reset their file offsets in separate files.
    // Reject a guessed bias unless it maps the ELF header back to this file.
    let mut buf = [0; 64];
    let (base, header_id) = identity(pid, header, &mut buf)?;
    if base.file != mapping.file || base.segbase != header || base.mapoff != 0 || header_id != id {
        return None;
    }
    let (current, after) = identity(pid, ip, &mut buf)?;
    (same_vma(mapping, &current) && id == after).then_some(debug)
}

// System V gABI Ch. 5, Base Address. Check the same bias the symbol and
// table readers will use. Require an executable PT_LOAD containing the PC
// as well as a segment mapping the ELF header.
fn header_address(debug: &MappedElf, m: &MapMatch, ip: u64) -> Option<u64> {
    if let Some(elf) = debug.elf() {
        let bias = elf.load_offset(m.segbase, m.mapoff, ip)?;
        let pc = ip.wrapping_sub(bias);
        if !elf.program_headers().any(|ph| {
            ph.p_type == PT_LOAD
                && ph.p_flags & PF_X != 0
                && pc
                    .checked_sub(ph.p_vaddr)
                    .is_some_and(|off| off < ph.p_memsz)
        }) {
            return None;
        }
        let first = elf
            .program_headers()
            .find(|ph| ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz != 0)?;
        Some(first.p_vaddr.wrapping_add(bias))
    } else {
        let elf = debug.elf32()?;
        let ip = u32::try_from(ip).ok()?;
        let bias = elf.load_offset(m.segbase.try_into().ok()?, m.mapoff.try_into().ok()?, ip)?;
        let pc = ip.wrapping_sub(bias);
        let loads = || {
            (0..elf.program_header_count())
                .map_while(|i| elf.phdr(i))
                .filter(|ph| ph.kind == PT_LOAD)
        };
        if !loads().any(|ph| {
            ph.flags & PF_X != 0
                && pc
                    .checked_sub(ph.vaddr)
                    .is_some_and(|off| off < ph.mem_size)
        }) {
            return None;
        }
        let first = loads().find(|ph| ph.file_offset == 0 && ph.file_size != 0)?;
        Some(first.vaddr.wrapping_add(bias).into())
    }
}
