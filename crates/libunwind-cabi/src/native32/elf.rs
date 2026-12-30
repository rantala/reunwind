// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native ELF32 mapping and symbol lookup for the local i386 and Arm accessors.

use super::{debug_tables::file_debug_info, dwarf_info};
use core::ffi::{c_char, c_int, c_void};
use reunwind_cabi_common::registry;
#[cfg(target_arch = "arm")]
use reunwind_common_arm::{UnwAddrSpacePtr, UnwProcInfo, UnwWord};
#[cfg(target_arch = "x86")]
use reunwind_common_x86::{UnwAddrSpacePtr, UnwProcInfo, UnwWord};
use reunwind_core::{MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::{PointerBases, scan_section_for_fde};
use reunwind_elf::{Elf32File, ElfRange};
use reunwind_os::mem_validate::{LocalMemory, LocalSection};
use reunwind_os::{maps, phdr};

fn local_elf<R>(
    ip: u32,
    visit: impl FnOnce(&[u8], &maps::MappedElf, Elf32File<'_>, u32) -> Option<R>,
) -> Result<R, UnwindError> {
    maps::with_local_image(ip.into(), |path, image, mapping, mapoff| {
        if !mapping.executable {
            return None;
        }
        let elf = image.elf32()?;
        let bias = elf.load_offset(
            mapping.segbase.try_into().ok()?,
            mapoff.try_into().ok()?,
            ip,
        )?;
        visit(path, image, elf, bias)
    })
}

fn image_range(range: Option<ElfRange>, bias: u32, start: u32, end: u32) -> Option<(u32, u32)> {
    let range = range?;
    let addr = bias.wrapping_add(u32::try_from(range.vaddr).ok()?);
    let len = u32::try_from(range.size).ok()?;
    (addr >= start && addr.checked_add(len)? <= end).then_some((addr, len))
}

// SAFETY: The caller supplies a writable name buffer and optional output offset.
pub(in super::super) unsafe extern "C" fn local_get_proc_name(
    _: UnwAddrSpacePtr,
    ip: u32,
    buf: *mut c_char,
    len: usize,
    off: *mut u32,
    _: *mut c_void,
) -> c_int {
    if len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    if buf.is_null() || len > isize::MAX as usize {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The non-empty buffer is writable.
    unsafe { buf.write(0) };
    // Look in the ELF symbols when a registration or cancellation holds the list.
    // SAFETY: The output buffer and offset satisfy this accessor's contract.
    if let Ok(Some(rc)) = unsafe { registry::lookup_name(ip, buf, len, off) } {
        return rc;
    }
    local_elf(ip, |path, _, elf, bias| {
        let debug = maps::open_separate_debuginfo32(path, &elf);
        let separate = debug
            .as_ref()
            .and_then(|file| file.elf32()?.lookup_proc_name(ip, bias));
        let embedded;
        let sym = if let Some(symbol) = separate
            && symbol.st_size != 0
        {
            symbol
        } else {
            let main = elf.lookup_proc_name(ip, bias);
            let best = maps::closer_symbol(separate, main);
            // Nothing can improve on a symbol that covers the address, and decompression
            // of the MiniDebugInfo is slow.
            embedded = match best {
                Some(symbol) if symbol.st_size != 0 => None,
                _ => maps::open_embedded_debuginfo(elf.gnu_debugdata().unwrap_or(&[])).ok(),
            };
            let found = embedded
                .as_ref()
                .and_then(|file| file.elf32()?.lookup_proc_name(ip, bias));
            maps::closer_symbol(best, found)?
        };
        if !off.is_null() {
            // SAFETY: The caller provides a writable offset word when non-null.
            unsafe { off.write(sym.offset as u32) };
        }
        // SAFETY: The caller provides len writable bytes.
        Some(if unsafe { maps::write_cstr_buf(sym.name, buf, len) } {
            0
        } else {
            UnwindError::NoMem.to_c_return()
        })
    })
    .unwrap_or_else(UnwindError::to_c_return)
}

// SAFETY: The caller provides a writable buffer of at least len bytes and an optional offset.
pub(in super::super) unsafe extern "C" fn local_get_elf_filename(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    if len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    if buf.is_null() || len > isize::MAX as usize {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller provides len writable bytes at the non-null buf.
    let Some(mapping) = (unsafe {
        buf.write(0);
        maps::find_mapping_for_ip_raw(-1, ip.into(), buf, len)
    }) else {
        return UnwindError::Unspecified.to_c_return();
    };
    if mapping.path_truncated {
        return UnwindError::NoMem.to_c_return();
    }
    if mapping.path_len == 0 {
        return UnwindError::NoInfo.to_c_return();
    }
    if !offp.is_null() {
        let Some(offset) = (u64::from(ip) - mapping.segbase)
            .checked_add(mapping.mapoff)
            .and_then(|value| u32::try_from(value).ok())
        else {
            return UnwindError::NoInfo.to_c_return();
        };
        // SAFETY: A non-null offp is writable per the accessor contract.
        unsafe { offp.write(offset) };
    }
    0
}

/// Search the `.eh_frame` section of an i386 file without `.eh_frame_hdr`, which the linker
/// writes only on request (`--eh-frame-hdr`).
// DEVIATION(x86-unindexed-eh-frame, LSB 5.0 §10.6.2): Read the .eh_frame section
// of an i386 file that has no .eh_frame_hdr. libunwind finds no CFI for it and
// follows EBP instead.
// Why: .eh_frame_hdr is only an index, and GNU ld writes it only for
// --eh-frame-hdr. In a -O2 program without it, libunwind (commit 7980a47f)
// reported one PC in libc over and over. It reads the section on 64-bit
// targets.
fn unindexed_info(elf: &Elf32File<'_>, bias: u32, ip: u32, need: c_int) -> Option<UnwProcInfo> {
    if cfg!(target_arch = "arm") || elf.eh_frame_hdr_range().is_some() {
        return None;
    }
    let range = elf.eh_frame_range()?;
    let (start, _) = image_range(Some(range), bias, 0, u32::MAX)?;
    let offset = usize::try_from(range.file_offset).ok()?;
    let size = usize::try_from(range.size).ok()?;
    let bytes = elf.bytes().get(offset..offset.checked_add(size)?)?;
    let gp = elf.pltgot().map_or(0, |got| bias.wrapping_add(got));
    let section = LocalSection(SliceMemory::new(start.into(), bytes));
    let bases = PointerBases {
        addr_size: size_of::<u32>() as u8,
        ..PointerBases::new_64(Some(gp.into()))
    };
    let fde = scan_section_for_fde(
        &section,
        start.into(),
        range.size,
        false,
        0,
        &bases,
        ip.into(),
    );
    dwarf_info(fde.ok()?, gp, need).ok()
}

pub(super) struct ImageTables {
    pub(super) gp: u32,
    pub(super) start: u32,
    pub(super) end: u32,
    pub(super) eh: Option<(u32, u32)>,
    #[cfg(target_arch = "arm")]
    pub(super) exidx: Option<(u32, u32)>,
}

// SAFETY: A supplied hook must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub(super) unsafe fn with_tables(
    ip: u32,
    need: c_int,
    hook: Option<phdr::RawIteratePhdrFunc>,
    lookup: impl FnOnce(
        ImageTables,
        &mut dyn FnMut() -> Option<UnwProcInfo>,
    ) -> Result<UnwProcInfo, UnwindError>,
) -> Result<UnwProcInfo, UnwindError> {
    if hook.is_some() {
        // A single iterator visit supplies the loaded tables. A PT_LOAD alone
        // also identifies an image with only file-backed DWARF debug information.
        // SAFETY: Forwards the caller's hook.
        let object =
            unsafe { phdr::find_segment_for_ip_with(ip.into(), reunwind_elf::PT_LOAD, hook) }
                .ok_or(UnwindError::NoInfo)?;
        let checked = |(addr, len): (u64, u64)| {
            (addr >= object.start_ip && addr.checked_add(len)? <= object.end_ip)
                .then_some((u32::try_from(addr).ok()?, u32::try_from(len).ok()?))
        };
        let gp = object.dynamic.and_then(|(addr, len)| {
            let got = reunwind_elf::dynamic_pltgot32(len, |off| {
                LocalMemory.read_u32(addr.checked_add(off)?).ok()
            })?;
            if object.pltgot_is_relocated(got.into()) {
                Some(got)
            } else {
                // System V gABI Ch. 5, Base Address. ELF32 represents a
                // negative bias modulo the target word size.
                Some(u32::try_from(object.load_bias).ok()?.wrapping_add(got))
            }
        });
        let tables = ImageTables {
            gp: gp.unwrap_or(0),
            start: object
                .start_ip
                .try_into()
                .map_err(|_| UnwindError::BadFrame)?,
            end: object
                .end_ip
                .try_into()
                .map_err(|_| UnwindError::BadFrame)?,
            #[cfg(target_arch = "arm")]
            exidx: object.arm_exidx.and_then(checked),
            eh: object.eh_frame_hdr.and_then(checked),
        };
        let (start, end) = (tables.start, tables.end);
        return lookup(tables, &mut || {
            local_elf(ip, |path, image, elf, bias| {
                if u64::from(bias) != object.load_bias {
                    return None;
                }
                unindexed_info(&elf, bias, ip, need)
                    .or_else(|| file_debug_info(image, path, bias, (start, end), ip, need))
            })
            .ok()
        });
    }
    local_elf(ip, |path, image, elf, bias| {
        let (start, end) = elf.runtime_load_bounds(bias)?;
        let tables = ImageTables {
            // The file always holds the link-time DT_PLTGOT address.
            gp: elf.pltgot().map_or(0, |got| bias.wrapping_add(got)),
            start,
            end,
            eh: image_range(elf.eh_frame_hdr_range(), bias, start, end),
            #[cfg(target_arch = "arm")]
            exidx: image_range(elf.arm_exidx_range(), bias, start, end),
        };
        Some(lookup(tables, &mut || {
            unindexed_info(&elf, bias, ip, need)
                .or_else(|| file_debug_info(image, path, bias, (start, end), ip, need))
        }))
    })
    .map_err(|error| {
        if error == UnwindError::Unspecified {
            UnwindError::NoInfo
        } else {
            error
        }
    })?
}
