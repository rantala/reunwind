// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Retained .debug_frame and caller-supplied DWARF tables in native ELF32 images.

use super::{debug_frame, dwarf_info};
use core::ffi::{c_char, c_int};
use reunwind_cabi_common::dwarf;
#[cfg(target_arch = "arm")]
use reunwind_common_arm::{UnwDynInfo, UnwElfDynInfo, UnwProcInfo};
#[cfg(target_arch = "x86")]
use reunwind_common_x86::{UnwDynInfo, UnwElfDynInfo, UnwProcInfo};
use reunwind_core::{MemoryAccess, UnwDynInfoFormat, UnwindError};
use reunwind_elf::Elf32File;
use reunwind_os_linux::maps;

fn debug_info(di: &UnwDynInfo, ip: u32, need: c_int) -> Option<Result<UnwProcInfo, UnwindError>> {
    debug_frame::lookup(di, u64::from(ip)).map(|result| {
        result.and_then(|(fde, base, len)| {
            let gp = u32::try_from(base).map_err(|_| UnwindError::BadFrame)?;
            let mut info = dwarf_info(fde, gp, need)?;
            info.flags |= reunwind_core::UNW_PI_FLAG_DEBUG_FRAME as u32;
            info.format = UnwDynInfoFormat::Table as c_int;
            info.unwind_info_size = len;
            Ok(info)
        })
    })
}

pub(super) fn file_debug_info(
    image: &maps::MappedElf,
    path: &[u8],
    bias: u32,
    range: (u32, u32),
    ip: u32,
    need: c_int,
) -> Option<UnwProcInfo> {
    // SAFETY: All-zero links, integer fields and union storage form an empty descriptor.
    let mut di: UnwDynInfo = unsafe { core::mem::zeroed() };
    // SAFETY: The stack descriptor is exclusively writable during publication.
    if unsafe { debug_frame::fill_from_image(0, &mut di, bias, range.0, range.1, path, image) } == 0
    {
        return None;
    }
    debug_info(&di, ip, need)?.ok()
}

// SAFETY: Successful ELF discovery initialized the descriptor, and a non-null
// path remains a valid C string for this call.
pub(super) unsafe fn add_debug_table(
    found: c_int,
    edi: *mut UnwElfDynInfo,
    path: *const c_char,
    segbase: u32,
    mapoff: u32,
    ip: u32,
) -> c_int {
    if found < 0 {
        return found;
    }
    // SAFETY: A successful discovery validated the writable descriptor, image and size.
    let edi = unsafe { &mut *edi };
    // SAFETY: The ELF descriptor owns the mapping or borrows it from the caller.
    let bytes = unsafe { core::slice::from_raw_parts(edi.ei.image.cast::<u8>(), edi.ei.size) };
    let Some(elf) = Elf32File::parse(bytes) else {
        return found;
    };
    let Some(bias) = elf.load_offset(segbase, mapoff, ip) else {
        return found;
    };
    let Some((start, end)) = elf.runtime_load_bounds(bias) else {
        return found;
    };
    if let Some(range) = elf.debug_frame_range() {
        let start_off = range.file_offset as usize;
        let size = range.size as usize;
        if let Some(section) = start_off
            .checked_add(size)
            .and_then(|end| bytes.get(start_off..end))
        {
            // SAFETY: di_debug is writable; section is bounded by the validated ELF map.
            return unsafe {
                debug_frame::fill_from_section(found, &mut edi.di_debug, bias, start, end, section)
            };
        }
    }
    if let Some(section) = debug_frame::compressed_contents(elf.compressed_debug_frame()) {
        // SAFETY: di_debug is writable. The section is copied before return.
        return unsafe {
            debug_frame::fill_from_section(found, &mut edi.di_debug, bias, start, end, section)
        };
    }
    // SAFETY: If non-null, path is the caller's original C string.
    unsafe { debug_frame::find_debug_frame(found, &mut edi.di_debug, ip, bias, path, start, end) }
}

// SAFETY: The input table remains valid and memory refers to its target.
pub(in super::super) unsafe fn table_info<M: MemoryAccess>(
    di: &UnwDynInfo,
    ip: u32,
    need: c_int,
    memory: impl FnOnce() -> Result<M, UnwindError>,
) -> Result<UnwProcInfo, UnwindError> {
    if let Some(info) = debug_info(di, ip, need) {
        return info;
    }
    // SAFETY: The descriptor's table storage remains live throughout this lookup.
    let (fde, base, debug_len) = unsafe { dwarf::lookup_table_fde_with(ip, di, memory) }?;
    let mut info = dwarf_info(
        fde,
        u32::try_from(base).map_err(|_| UnwindError::BadFrame)?,
        need,
    )?;
    if di.format == UnwDynInfoFormat::Table as c_int {
        info.format = di.format;
    }
    if debug_len != 0 {
        info.flags |= reunwind_core::UNW_PI_FLAG_DEBUG_FRAME as u32;
        info.unwind_info_size = debug_len;
    }
    Ok(info)
}
