// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Loaded ELF64 images and native DWARF procedure lookup on Linux.

use crate::maps::{closer_symbol, open_embedded_debuginfo, open_separate_debuginfo};
use crate::phdr::{RawIteratePhdrFunc, find_segment_for_ip_with};
use reunwind_core::{MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::eh_frame::parse_eh_frame_hdr_if_supported;
pub use reunwind_dwarf::{CfiRegState, FdeInfo, PointerBases};
use reunwind_dwarf::{
    evaluate_cfi, evaluate_cfi_ranges, find_fde_in_eh_frame_hdr, scan_section_for_fde,
};
pub use reunwind_elf::SymbolMatch;
use reunwind_elf::{Elf64File, PT_GNU_EH_FRAME, PT_LOAD, dynamic_pltgot};

pub use crate::mem_validate::{BufferedLocalMemory, LocalMemory, LocalSection};

struct ObjectFrameHeader {
    start: u64,
    end: u64,
    object: (u64, u64),
    gp: u64,
    bases: PointerBases,
}

/// Relocated bases for .eh_frame records (LSB Core 5.0 §10.5.1).
/// Use DT_PLTGOT (gABI Ch. 5, Dynamic Section) as in live images.
/// The GOT origin can differ from the start of .got (AMD64 psABI
/// “Global Offset Table (GOT)”), in particular with a separate .got.plt.
/// Keep these separate from the public, target-specific procedure GP.
pub fn elf_pointer_bases(elf: &Elf64File<'_>, bias: u64) -> PointerBases {
    let section = |name: &[u8]| {
        elf.sections_named(name).find_map(|sh| {
            elf.loaded_section_bytes(&sh)?;
            sh.sh_addr.checked_add_signed(bias as i64)
        })
    };
    let got = match elf.pltgot() {
        Some(got) => got.checked_add_signed(bias as i64),
        None => section(b".got"),
    };
    PointerBases {
        text_base: section(b".text"),
        ..PointerBases::new_64(got)
    }
}

/// Recover the record bases for the same object that supplied the index.
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3).
pub unsafe fn local_pointer_bases(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
    index: Option<u64>,
) -> Result<PointerBases, UnwindError> {
    let mapped = |index: Option<u64>| {
        with_mapped_elf(ip, |_, elf, bias| {
            if let Some(expected) = index {
                let header = elf.eh_frame_hdr_range()?;
                if header.vaddr.checked_add_signed(bias as i64)? != expected {
                    return None;
                }
            }
            Some(elf_pointer_bases(&elf, bias))
        })
    };
    if hook.is_none()
        && let Ok(bases) = mapped(index)
    {
        return Ok(bases);
    }
    // SAFETY: The caller guarantees the iterator contract.
    let (header, from_live) = unsafe { find_frame_header(ip, hook) }?;
    if index.is_some_and(|addr| addr != header.start) {
        return Err(UnwindError::Invalid);
    }
    let mut bases = header.bases;
    // PT_LOAD alone cannot identify .text. A forwarding hook or live-header
    // hit may still have a matching file, though the live dynamic segment takes precedence.
    if (hook.is_some() || from_live)
        && let Ok(file) = mapped(Some(header.start))
    {
        bases.text_base = file.text_base;
        bases.data_base = bases.data_base.or(file.data_base);
    }
    Ok(bases)
}

fn with_mapped_elf<R>(
    ip: u64,
    visit: impl FnOnce(&[u8], Elf64File<'_>, u64) -> Option<R>,
) -> Result<R, UnwindError> {
    crate::maps::with_local_image(ip, |path, image, mapping, mapoff| {
        let elf = image.elf()?;
        let bias = elf.load_offset(mapping.segbase, mapoff, ip)?;
        visit(path, elf, bias)
    })
}

/// Visit the ELF symbol for a local address while its name bytes remain mapped. A local step
/// uses this, so it does not decompress MiniDebugInfo. See [`with_proc_name`].
pub fn with_proc_symbol<R>(
    ip: u64,
    visit: impl FnOnce(SymbolMatch<'_>) -> R,
) -> Result<R, UnwindError> {
    with_mapped_elf(ip, |path, elf, bias| {
        let debug = open_separate_debuginfo(path, &elf);
        let sym = lookup_with_fallback(
            &elf,
            debug.as_ref().and_then(|file| file.elf()),
            None,
            ip,
            bias,
        )?;
        Some(visit(sym))
    })
}

/// Like [`with_proc_symbol`], for `unw_get_proc_name`: when neither a separate debug file nor
/// the main ELF holds a covering symbol, look for a closer symbol in the file's MiniDebugInfo.
pub fn with_proc_name<R>(
    ip: u64,
    visit: impl FnOnce(SymbolMatch<'_>) -> R,
) -> Result<R, UnwindError> {
    with_mapped_elf(ip, |path, elf, bias| {
        let debug = open_separate_debuginfo(path, &elf);
        let separate = debug
            .as_ref()
            .and_then(|file| file.elf()?.lookup_symbol(ip, bias));
        if let Some(symbol) = separate
            && symbol.st_size != 0
        {
            return Some(visit(symbol));
        }
        let main = elf.lookup_symbol(ip, bias);
        let best = closer_symbol(separate, main);
        // Nothing can improve on a symbol that covers the address, and decompression is slow.
        let embedded = match best {
            Some(symbol) if symbol.st_size != 0 => None,
            _ => open_embedded_debuginfo(elf.gnu_debugdata().unwrap_or(&[])).ok(),
        };
        let found = embedded
            .as_ref()
            .and_then(|file| file.elf()?.lookup_symbol(ip, bias));
        Some(visit(closer_symbol(best, found)?))
    })
}

fn lookup_with_fallback<'a>(
    main_elf: &Elf64File<'a>,
    separate_elf: Option<Elf64File<'a>>,
    embedded_elf: Option<Elf64File<'a>>,
    ip: u64,
    bias: u64,
) -> Option<SymbolMatch<'a>> {
    let separate = separate_elf.and_then(|file| file.lookup_symbol(ip, bias));
    // A covering symbol from separate debuginfo cannot be beaten by main or MiniDebugInfo.
    if let Some(symbol) = separate
        && symbol.st_size != 0
    {
        return Some(symbol);
    }
    let main = main_elf.lookup_symbol(ip, bias);
    let best = closer_symbol(separate, main);
    if best.is_some_and(|symbol| symbol.st_size != 0) {
        return best;
    }
    let embedded = embedded_elf.and_then(|file| file.lookup_symbol(ip, bias));
    closer_symbol(best, embedded)
}

fn procedure_gp(pltgot: u64, bias: u64, relocated: bool) -> Option<u64> {
    // The pinned Linux RV64 unw_get_proc_info ABI returns DT_PLTGOT verbatim.
    // Other native targets report the runtime GOT address (System V gABI, Dynamic Section).
    if cfg!(target_arch = "riscv64") || relocated {
        Some(pltgot)
    } else {
        pltgot.checked_add_signed(bias as i64)
    }
}

fn mapped_frame_header(ip: u64) -> Result<ObjectFrameHeader, UnwindError> {
    with_mapped_elf(ip, |_, elf, bias| {
        let (object_start, object_end) = elf.runtime_load_bounds(bias)?;
        let header = elf.eh_frame_hdr_range()?;
        let start = header.vaddr.checked_add_signed(bias as i64)?;
        let end = start.checked_add(header.size)?;
        (object_start <= start && end <= object_end).then(|| ObjectFrameHeader {
            start,
            end,
            object: (object_start, object_end),
            bases: elf_pointer_bases(&elf, bias),
            gp: elf
                .pltgot()
                .and_then(|got| procedure_gp(got, bias, false))
                .unwrap_or(0),
        })
    })
}

// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
unsafe fn find_frame_header(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<(ObjectFrameHeader, bool), UnwindError> {
    if hook.is_some() {
        // SAFETY: Forwards the caller's iterator.
        let segment = unsafe { find_segment_for_ip_with(ip, PT_GNU_EH_FRAME, hook) }
            .ok_or(UnwindError::NoInfo)?;
        return live_frame_header(segment).map(|h| (h, false));
    }
    let live_err = if let Some(segment) = crate::phdr::live_eh_frame_segment(ip) {
        match live_frame_header(segment) {
            Ok(header) => return Ok((header, true)),
            Err(err) => Some(err),
        }
    } else {
        None
    };
    mapped_frame_header(ip)
        .map(|h| (h, false))
        .map_err(|_| live_err.unwrap_or(UnwindError::NoInfo))
}

fn live_frame_header(
    segment: crate::phdr::ObjectSegment,
) -> Result<ObjectFrameHeader, UnwindError> {
    let end = segment
        .vaddr
        .checked_add(segment.memsz)
        .ok_or(UnwindError::BadFrame)?;
    if segment.vaddr < segment.start_ip || end > segment.end_ip {
        return Err(UnwindError::BadFrame);
    }
    let got = segment.dynamic.and_then(|(start, size)| {
        let mem = BufferedLocalMemory::new();
        let ptr = dynamic_pltgot(size, |off| mem.read_u64(start.checked_add(off)?).ok())?;
        Some((ptr, segment.pltgot_is_relocated(ptr)))
    });
    Ok(ObjectFrameHeader {
        start: segment.vaddr,
        end,
        object: (segment.start_ip, segment.end_ip),
        gp: got
            .and_then(|(ptr, relocated)| procedure_gp(ptr, segment.load_bias, relocated))
            .unwrap_or(0),
        bases: PointerBases::new_64(got.and_then(|(ptr, relocated)| {
            if relocated {
                Some(ptr)
            } else {
                ptr.checked_add_signed(segment.load_bias as i64)
            }
        })),
    })
}

/// Evaluate the local DWARF row for an IP using the optional program-header iterator.
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub unsafe fn dwarf_row(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<(FdeInfo, u64, CfiRegState), UnwindError> {
    // SAFETY: Forward the iterator contract.
    let (fde, gp, bases) = unsafe { find_proc_fde_with_bases(ip, hook) }?;
    let mem = BufferedLocalMemory::new();
    let row = evaluate_cfi(&mem, &fde, ip, &bases)?;
    Ok((fde, gp, row))
}

/// Visit all DWARF rows of a native procedure (DWARF 5 §6.4).
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub unsafe fn visit_dwarf_rows(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
    visit: impl FnMut(u64, u64, &CfiRegState) -> i32,
) -> Result<i32, UnwindError> {
    // SAFETY: Forward the iterator contract.
    let (fde, _, bases) = unsafe { find_proc_fde_with_bases(ip, hook) }?;
    let mem = BufferedLocalMemory::new();
    evaluate_cfi_ranges(&mem, &fde, &bases, visit)
}

/// Find the loaded FDE and the image's GOT address for local procedure metadata.
pub fn find_proc_fde(ip: u64) -> Result<(FdeInfo, u64), UnwindError> {
    // SAFETY: No foreign iterator is used.
    unsafe { find_proc_fde_with(ip, None) }
}

/// Find local procedure metadata using the address space's program-header iterator.
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub unsafe fn find_proc_fde_with(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<(FdeInfo, u64), UnwindError> {
    // SAFETY: Forward the iterator contract.
    unsafe { find_proc_fde_with_bases(ip, hook) }.map(|(fde, gp, _)| (fde, gp))
}

/// Find an FDE and the pointer bases to evaluate its CFI at a relocated IP.
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub unsafe fn find_proc_fde_with_bases(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<(FdeInfo, u64, PointerBases), UnwindError> {
    // SAFETY: Forward the iterator contract.
    match unsafe { find_frame_header(ip, hook) } {
        Ok((header, from_live)) => {
            let bases = header.bases;
            match find_local_fde(ip, &header, &bases) {
                Ok((fde, effective_bases)) => Ok((fde, header.gp, effective_bases)),
                // Exotic encodings such as DW_EH_PE_textrel need `.text` from file section headers.
                Err(err @ (UnwindError::Invalid | UnwindError::BadVersion)) if from_live => {
                    let Ok(mapped) = mapped_frame_header(ip) else {
                        return Err(err);
                    };
                    let mapped_bases = mapped.bases;
                    let (fde, effective_bases) = find_local_fde(ip, &mapped, &mapped_bases)?;
                    Ok((fde, mapped.gp, effective_bases))
                }
                Err(err) => Err(err),
            }
        }
        Err(UnwindError::NoInfo) => {
            // SAFETY: Forward the iterator contract.
            unsafe { find_unindexed_fde_with_bases(ip, hook) }
        }
        Err(error) => Err(error),
    }
}

/// Find the local FDE for `ip`, falling back to a bounded scan of the
/// on-disk `.eh_frame` section when the loaded header's version is not
/// the one LSB Core 5.0 §10.6.2 defines and so must not be interpreted.
/// The mapped-file fallback runs only on that error, never on the
/// conforming fast path.
// DEVIATION(eh-frame-hdr-version-fallback, LSB 5.0 §10.6.2): Fall back
// to scanning the mapped `.eh_frame` section when the loaded header's
// version is not 1. Pinned libunwind rejects such a header outright.
// Why: LSB Core 5.0 §10.6.2 defines version 1 only, and pinned
// libunwind rejects any other version. Scanning the mapped section
// recovers frames from objects whose in-memory header is not conforming.
fn find_local_fde(
    ip: u64,
    header: &ObjectFrameHeader,
    bases: &PointerBases,
) -> Result<(FdeInfo, PointerBases), UnwindError> {
    // LSB Core 5.0 §10.6.2. Only the header and its pairs use this origin.
    let header_bases = PointerBases {
        data_base: Some(header.start),
        ..*bases
    };
    let mem = BufferedLocalMemory::new();
    match parse_eh_frame_hdr_if_supported(&mem, header.start, header.end, &header_bases)? {
        Some(parsed) => Ok((
            parsed.find_fde(&mem, Some(header.object), bases, ip)?,
            *bases,
        )),
        None => scan_mapped_eh_frame_with_bases(ip, header.start, None),
    }
}

/// Find the FDE and GOT address for an object whose program headers name no `.eh_frame_hdr`.
///
/// The linker writes the header only on request (`--eh-frame-hdr`), which `musl-gcc`, for one,
/// does not make. The file's section headers still give the bounds of `.eh_frame`.
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub unsafe fn find_unindexed_fde(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<(FdeInfo, u64), UnwindError> {
    // SAFETY: Forward the iterator contract.
    unsafe { find_unindexed_fde_with_bases(ip, hook) }.map(|(fde, gp, _)| (fde, gp))
}

/// Find an unindexed FDE together with the bases needed to evaluate it.
///
/// # Safety
/// SAFETY: A supplied iterator must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub unsafe fn find_unindexed_fde_with_bases(
    ip: u64,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<(FdeInfo, u64, PointerBases), UnwindError> {
    if hook.is_some()
        // SAFETY: Forwards the caller's iterator.
        && unsafe { find_segment_for_ip_with(ip, PT_LOAD, hook) }.is_none()
    {
        return Err(UnwindError::NoInfo);
    }
    with_mapped_elf(ip, |_, elf, bias| {
        let bases = elf_pointer_bases(&elf, bias);
        let fde = scan_eh_frame(&elf, bias, ip, &bases, None)?;
        let gp = elf
            .pltgot()
            .and_then(|got| procedure_gp(got, bias, false))
            .unwrap_or(0);
        Some((fde, gp, bases))
    })
    .map_err(|_| UnwindError::NoInfo)
}

/// Scan the `.eh_frame` section of the ELF file backing `ip`, bounded by
/// the section's file bytes, for the FDE covering `ip`.
/// When verifying an enclosing match, require the file to describe the
/// live index and contain its candidate. An unsupported header supplied
/// by an iterator can be a replacement at a different address. In that
/// case there is no index match to verify.
#[inline(never)]
pub fn scan_mapped_eh_frame(
    ip: u64,
    hdr_addr: u64,
    enclosing: Option<&FdeInfo>,
) -> Result<FdeInfo, UnwindError> {
    scan_mapped_eh_frame_with_bases(ip, hdr_addr, enclosing).map(|(fde, _)| fde)
}

#[inline(never)]
fn scan_mapped_eh_frame_with_bases(
    ip: u64,
    hdr_addr: u64,
    enclosing: Option<&FdeInfo>,
) -> Result<(FdeInfo, PointerBases), UnwindError> {
    with_mapped_elf(ip, |_, elf, bias| {
        if enclosing.is_some() {
            let header = elf.eh_frame_hdr_range()?;
            if header.vaddr.checked_add_signed(bias as i64)? != hdr_addr {
                return None;
            }
        }
        let bases = elf_pointer_bases(&elf, bias);
        Some((scan_eh_frame(&elf, bias, ip, &bases, enclosing)?, bases))
    })
}

/// Scan the file's `.eh_frame` section, which must contain a supplied `enclosing` candidate.
fn scan_eh_frame(
    elf: &Elf64File<'_>,
    bias: u64,
    ip: u64,
    bases: &PointerBases,
    enclosing: Option<&FdeInfo>,
) -> Option<FdeInfo> {
    let (shdr, bytes) = elf
        .sections_named(b".eh_frame")
        .find_map(|shdr| Some((shdr, elf.loaded_section_bytes(&shdr)?)))?;
    let start = shdr.sh_addr.checked_add_signed(bias as i64)?;
    let end = start.checked_add(shdr.sh_size)?;
    if enclosing.is_some_and(|fde| !(start..end).contains(&fde.fde_addr) || fde.insns_end > end) {
        return None;
    }
    let section = LocalSection(SliceMemory::with_byte_order(start, bytes, elf.byte_order()));
    scan_section_for_fde(&section, start, bytes.len() as u64, false, 0, bases, ip).ok()
}

/// Find an FDE using the caller-supplied `.eh_frame_hdr` table.
pub fn proc_fde_in_eh_frame_header(
    memory: &dyn MemoryAccess,
    start: u64,
    size: u64,
    ip: u64,
) -> Result<FdeInfo, UnwindError> {
    let end = start.checked_add(size).ok_or(UnwindError::BadFrame)?;
    find_fde_in_eh_frame_hdr(
        memory,
        start,
        end,
        None,
        &PointerBases::new_64(Some(start)),
        ip,
    )
}

/// AADWARF64 §4.1. The compact unw_getcontext layout has no VG slot.
/// Sample VL in the initializing thread before it starts walking.
#[cfg(target_arch = "aarch64")]
pub fn live_vector_granule() -> Option<u64> {
    // Linux arm64 elf_hwcaps.rst and FreeBSD arm64 <machine/elf.h> agree on this bit.
    const HWCAP_SVE: core::ffi::c_ulong = 1 << 22;
    if crate::sys::hwcap() & HWCAP_SVE == 0 {
        return None;
    }
    let bytes: u64;
    // SAFETY: HWCAP_SVE permits RDVL. Arm ARM, RDVL (Read vector length):
    // the multiplier 1 returns the current vector length in bytes in a GPR.
    unsafe {
        core::arch::asm!(".arch_extension sve", "rdvl {bytes}, #1",
            bytes = out(reg) bytes, options(nomem, nostack, preserves_flags));
    }
    Some(bytes / 8)
}

/// Execute `DW_OP_AARCH64_operation` (`0xea`) sub-operation
/// `DW_SUB_OP_AARCH64_sign` (`0x00`, AADWARF64 §4.5) using the calling
/// thread's pointer authentication keys when the CPU advertises support.
#[cfg(target_arch = "aarch64")]
pub fn aarch64_sign(
    key: reunwind_dwarf::AArch64SignKey,
    mut addr: u64,
    salt: u64,
) -> Result<u64, UnwindError> {
    use reunwind_dwarf::AArch64SignKey;

    // DEVIATION(aarch64-dw-op-operation, AADWARF64 §4.5): Sign with the
    // calling thread's PAC keys only when `HWCAP_PACA` or `HWCAP_PACG` is set.
    // Linux arm64 uapi/asm/hwcap.h and FreeBSD arm64 <machine/elf.h> agree on these bits.
    const HWCAP_PACA: core::ffi::c_ulong = 1 << 30;
    const HWCAP_PACG: core::ffi::c_ulong = 1 << 31;

    let caps = crate::sys::hwcap();
    match key {
        AArch64SignKey::InstructionA => {
            if caps & HWCAP_PACA == 0 {
                return Err(UnwindError::BadVersion);
            }
            // SAFETY: HWCAP_PACA permits PACIA; the instruction modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacia {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::InstructionB => {
            if caps & HWCAP_PACA == 0 {
                return Err(UnwindError::BadVersion);
            }
            // SAFETY: HWCAP_PACA permits PACIB; the instruction modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacib {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::DataA => {
            if caps & HWCAP_PACA == 0 {
                return Err(UnwindError::BadVersion);
            }
            // SAFETY: HWCAP_PACA permits PACDA; the instruction modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacda {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::DataB => {
            if caps & HWCAP_PACA == 0 {
                return Err(UnwindError::BadVersion);
            }
            // SAFETY: HWCAP_PACA permits PACDB; the instruction modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacdb {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::Generic => {
            if caps & HWCAP_PACG == 0 {
                return Err(UnwindError::BadVersion);
            }
            // SAFETY: HWCAP_PACG permits PACGA; the instruction modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacga {addr}, {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
    }
    Ok(addr)
}

#[cfg(test)]
mod eh_hdr_tests {
    use super::*;
    use reunwind_core::SliceMemory;
    use reunwind_dwarf::parse_eh_frame_hdr;

    // Layout (LSB Core 5.0 §10.6): .eh_frame_hdr at 0x40000, .eh_frame at
    // 0x40100 holding one CIE and two FDEs covering 0x41000..0x41040 and
    // 0x41100..0x41140, then the zero terminator. `table_enc` and
    // `eh_frame_ptr_enc` select the sdata4 variants under test.
    const HDR: u64 = 0x40000;
    const FRAME: u64 = 0x40100;
    const PCREL_SDATA4: u8 = 0x1b;
    const DATAREL_SDATA4: u8 = 0x3b;
    const UDATA4: u8 = 0x03;

    fn image(hdr: (u8, u8, u8), fde_count: u32, entries: [(u64, u64); 2]) -> [u8; 0x200] {
        image_at(HDR, HDR, FRAME, hdr, fde_count, entries)
    }

    fn image_at(
        base: u64,
        hdr_addr: u64,
        frame_addr: u64,
        hdr: (u8, u8, u8),
        fde_count: u32,
        entries: [(u64, u64); 2],
    ) -> [u8; 0x200] {
        let (version, eh_frame_ptr_enc, table_enc) = hdr;
        let mut buf = [0u8; 0x200];
        let frame = (frame_addr - base) as usize;
        let header = (hdr_addr - base) as usize;
        // CIE: version 1, "zR", code align 1, data align -8, RA column 16,
        // aug len 1, FDE encoding pcrel|sdata4, two dummy insn bytes.
        buf[frame..frame + 4].copy_from_slice(&16u32.to_le_bytes());
        buf[frame + 8] = 1;
        buf[frame + 9..frame + 12].copy_from_slice(b"zR\0");
        buf[frame + 12] = 1;
        buf[frame + 13] = 0x78;
        buf[frame + 14] = 16;
        buf[frame + 15] = 1;
        buf[frame + 16] = PCREL_SDATA4;
        buf[frame + 17] = 0x0c;
        buf[frame + 18] = 0x07;
        buf[frame + 19] = 0x08;
        for (i, start) in [0x41000u64, 0x41100].into_iter().enumerate() {
            let fde = frame_addr + 20 + 20 * i as u64;
            let at = (fde - base) as usize;
            buf[at..at + 4].copy_from_slice(&16u32.to_le_bytes());
            buf[at + 4..at + 8]
                .copy_from_slice(&u32::try_from(fde + 4 - frame_addr).unwrap().to_le_bytes());
            let loc = i64::try_from(start).unwrap() - i64::try_from(fde + 8).unwrap();
            buf[at + 8..at + 12].copy_from_slice(&i32::try_from(loc).unwrap().to_le_bytes());
            buf[at + 12..at + 16].copy_from_slice(&0x40i32.to_le_bytes());
        }
        // Header: version, the three encodings, eh_frame_ptr, fde_count, table.
        buf[header] = version;
        buf[header + 1] = eh_frame_ptr_enc;
        buf[header + 2] = UDATA4;
        buf[header + 3] = table_enc;
        let rel = |enc: u8, at: u64, target: u64| -> i32 {
            let base = if enc == DATAREL_SDATA4 { hdr_addr } else { at };
            i32::try_from(i64::try_from(target).unwrap() - i64::try_from(base).unwrap()).unwrap()
        };
        buf[header + 4..header + 8]
            .copy_from_slice(&rel(eh_frame_ptr_enc, hdr_addr + 4, frame_addr).to_le_bytes());
        buf[header + 8..header + 12].copy_from_slice(&fde_count.to_le_bytes());
        for (i, (start, fde)) in entries.into_iter().enumerate() {
            let at = hdr_addr + 12 + 8 * i as u64;
            let off = (at - base) as usize;
            buf[off..off + 4].copy_from_slice(&rel(table_enc, at, start).to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&rel(table_enc, at + 4, fde).to_le_bytes());
        }
        buf
    }

    const SORTED: [(u64, u64); 2] = [(0x41000, FRAME + 20), (0x41100, FRAME + 40)];
    // Header size: 4 encodings + ptr + count + two 8-byte entries.
    const HDR_SIZE: u64 = 28;

    /// Covers deviation `eh-frame-hdr-encodings` for a datarel table and pointer.
    #[test]
    fn datarel_table_and_pointer_find_fde() {
        let buf = image((1, DATAREL_SDATA4, DATAREL_SDATA4), 2, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        let fde = proc_fde_in_eh_frame_header(&mem, HDR, HDR_SIZE, 0x41120).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x41100, 0x41140));
    }

    /// Covers `eh-frame-hdr-encodings` with a text-relative pointer and data-relative pairs.
    #[test]
    fn text_relative_header_and_record_use_the_same_text_base() {
        // LSB Core 5.0 §§10.5.1 and 10.6.2. The pairs still use HDR.
        const TEXT: u64 = 0x3f000;
        const TEXTREL_SDATA4: u8 = 0x2b;
        let mut buf = image((1, DATAREL_SDATA4, DATAREL_SDATA4), 2, SORTED);
        buf[1] = TEXTREL_SDATA4;
        buf[4..8].copy_from_slice(&((FRAME - TEXT) as u32).to_le_bytes());
        buf[(FRAME - HDR) as usize + 16] = TEXTREL_SDATA4;
        for (start, addr) in SORTED {
            let at = (addr - HDR) as usize + 8;
            buf[at..at + 4].copy_from_slice(&((start - TEXT) as u32).to_le_bytes());
        }
        let mem = SliceMemory::new(HDR, &buf);
        let bases = PointerBases {
            text_base: Some(TEXT),
            ..PointerBases::new_64(Some(0x43000))
        };
        let fde =
            find_fde_in_eh_frame_hdr(&mem, HDR, HDR + HDR_SIZE, None, &bases, 0x41120).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x41100, 0x41140));
    }

    /// Covers deviation `eh-frame-hdr-encodings` for a pcrel search table.
    #[test]
    fn pcrel_table_finds_fde() {
        let buf = image((1, PCREL_SDATA4, PCREL_SDATA4), 2, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        let fde = proc_fde_in_eh_frame_header(&mem, HDR, HDR_SIZE, 0x41020).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x41000, 0x41040));
    }

    #[test]
    fn fde_count_past_the_header_is_clamped() {
        let buf = image((1, DATAREL_SDATA4, DATAREL_SDATA4), 999, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        let find = |size, ip| {
            proc_fde_in_eh_frame_header(&mem, HDR, size, ip).map(|fde| (fde.start_ip, fde.end_ip))
        };
        assert_eq!(find(HDR_SIZE, 0x41020), Ok((0x41000, 0x41040)));
        assert_eq!(find(HDR_SIZE, 0x41120), Ok((0x41100, 0x41140)));
        // A partial second pair is never read.
        assert_eq!(find(HDR_SIZE - 1, 0x41020), Ok((0x41000, 0x41040)));
        assert_eq!(find(HDR_SIZE - 1, 0x41120), Err(UnwindError::NoInfo));
    }

    #[test]
    fn indexed_fde_must_fit_the_object_even_when_adjacent_bytes_are_readable() {
        let buf = image((1, PCREL_SDATA4, DATAREL_SDATA4), 2, SORTED);
        let bases = PointerBases::new_64(Some(HDR));
        let fde = SORTED[1].1;
        let lookup = |bytes: &[u8], end| {
            find_fde_in_eh_frame_hdr(
                &SliceMemory::new(HDR, bytes),
                HDR,
                HDR + HDR_SIZE,
                Some((HDR, end)),
                &bases,
                0x41120,
            )
        };
        // DWARF 5 §7.4. Cover truncation inside the length field, CIE
        // pointer, encoded addresses, and trailing instructions. A read
        // past the shorter slice would return Invalid instead of BadFrame.
        for end in fde..fde + 20 {
            assert_eq!(lookup(&buf, end), Err(UnwindError::BadFrame));
            let truncated = &buf[..(end - HDR) as usize];
            assert_eq!(lookup(truncated, end), Err(UnwindError::BadFrame));
        }
        assert_eq!(lookup(&buf, fde + 20).unwrap().insns_end, fde + 20);
    }

    #[test]
    fn short_index_miss_preserves_a_truncated_record_error() {
        // eh-frame-hdr-scan-fallback. Only a record scan can reach the
        // missing second pair's FDE. Its last byte is outside the object.
        let buf = image((1, PCREL_SDATA4, DATAREL_SDATA4), 1, SORTED);
        assert_eq!(
            find_fde_in_eh_frame_hdr(
                &SliceMemory::new(HDR, &buf),
                HDR,
                HDR + HDR_SIZE,
                Some((FRAME, SORTED[1].1 + 19)),
                &PointerBases::new_64(Some(HDR)),
                0x41120,
            ),
            Err(UnwindError::BadFrame)
        );
    }

    /// Covers deviation `eh-frame-hdr-scan-fallback` for an unsorted table.
    #[test]
    fn unsorted_table_still_finds_fde() {
        let buf = image(
            (1, DATAREL_SDATA4, DATAREL_SDATA4),
            2,
            [SORTED[1], SORTED[0]],
        );
        let mem = SliceMemory::new(HDR, &buf);
        // Binary search over the swapped table settles on the first FDE
        // for this IP, which does not cover it; recovery must do better.
        let fde = proc_fde_in_eh_frame_header(&mem, HDR, HDR_SIZE, 0x41120).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x41100, 0x41140));
    }

    #[test]
    fn sorted_short_table_recovers_only_with_record_bounds() {
        // eh-frame-hdr-scan-fallback: a short count still fits and is
        // sorted. The uncounted pair must never be treated as index data.
        let buf = image((1, PCREL_SDATA4, DATAREL_SDATA4), 1, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        let bases = PointerBases::new_64(Some(HDR));
        let parsed = parse_eh_frame_hdr(&mem, HDR, HDR + HDR_SIZE, &bases).unwrap();
        assert_eq!(
            parsed.find_fde(&mem, None, &bases, 0x41120),
            Err(UnwindError::NoInfo)
        );
        let bounds = Some((FRAME, HDR + buf.len() as u64));
        assert_eq!(
            parsed
                .find_fde(&mem, bounds, &bases, 0x41120)
                .unwrap()
                .start_ip,
            0x41100
        );
    }

    #[test]
    fn shifted_index_keys_recover_from_indexed_records() {
        // eh-frame-hdr-scan-fallback: both keys were shifted forward
        // after linking, but the FDE pointers and ranges are intact.
        let shifted = SORTED.map(|(start, addr)| (start + 0x80, addr));
        let buf = image((1, PCREL_SDATA4, DATAREL_SDATA4), 2, shifted);
        let mem = SliceMemory::new(HDR, &buf);
        let bases = PointerBases::new_64(Some(HDR));
        let header = parse_eh_frame_hdr(&mem, HDR, HDR + HDR_SIZE, &bases).unwrap();
        let bounds = Some((FRAME, HDR + buf.len() as u64));
        for ip in [0x41100, 0x4113f] {
            let fde = header.find_fde(&mem, bounds, &bases, ip).unwrap();
            assert_eq!(header.find_fde(&mem, None, &bases, ip), Ok(fde));
            assert_eq!((fde.start_ip, fde.end_ip), (0x41100, 0x41140));
            let short = Some((FRAME, SORTED[1].1 + 19));
            assert_eq!(
                header.find_fde(&mem, short, &bases, ip),
                Err(UnwindError::BadFrame)
            );
        }
        assert_eq!(
            header.find_fde(&mem, bounds, &bases, 0x41140),
            Err(UnwindError::NoInfo)
        );
    }

    #[test]
    fn full_index_gap_does_not_visit_unrelated_records() {
        // Poison the second FDE's length. A record scan for this gap
        // would fail with BadFrame. Sub-entry padding is not a short count.
        let mut buf = image((1, PCREL_SDATA4, DATAREL_SDATA4), 2, SORTED);
        let at = (SORTED[1].1 - HDR) as usize;
        buf[at..at + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        let mem = SliceMemory::new(HDR, &buf);
        let bases = PointerBases::new_64(Some(HDR));
        for padding in [0, 4] {
            let parsed = parse_eh_frame_hdr(&mem, HDR, HDR + HDR_SIZE + padding, &bases).unwrap();
            let bounds = Some((FRAME, HDR + buf.len() as u64));
            // Below the first key the first record alone verifies that
            // key. Neither that probe nor the gap justifies a scan.
            for ip in [0x40fff, 0x41080] {
                assert_eq!(
                    parsed.find_fde(&mem, bounds, &bases, ip),
                    Err(UnwindError::NoInfo)
                );
            }
        }
    }

    #[test]
    fn eh_frame_before_the_header_finds_fde() {
        let entries = [(0x41000, HDR + 20), (0x41100, HDR + 40)];
        let buf = image_at(
            HDR,
            FRAME,
            HDR,
            (1, DATAREL_SDATA4, DATAREL_SDATA4),
            2,
            entries,
        );
        let mem = SliceMemory::new(HDR, &buf);
        let fde = proc_fde_in_eh_frame_header(&mem, FRAME, HDR_SIZE, 0x41120).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x41100, 0x41140));
    }

    #[test]
    fn nonzero_count_with_no_complete_entry_finds_nothing() {
        let buf = image((1, DATAREL_SDATA4, DATAREL_SDATA4), 2, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        assert_eq!(
            proc_fde_in_eh_frame_header(&mem, HDR, 12, 0x41020),
            Err(UnwindError::NoInfo)
        );
    }

    #[test]
    fn aligned_table_encoding_has_no_fixed_stride() {
        let buf = image((1, DATAREL_SDATA4, 0x50 | 0x0b), 2, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        let bases = PointerBases::new_64(Some(HDR));
        let parsed = parse_eh_frame_hdr(&mem, HDR, HDR + HDR_SIZE, &bases).unwrap();
        assert_eq!(parsed.table, None);
    }

    #[test]
    fn unknown_header_version_is_not_interpreted() {
        let buf = image((2, DATAREL_SDATA4, DATAREL_SDATA4), 2, SORTED);
        let mem = SliceMemory::new(HDR, &buf);
        assert_eq!(
            proc_fde_in_eh_frame_header(&mem, HDR, HDR_SIZE, 0x41020),
            Err(UnwindError::BadVersion)
        );
    }
}

/// The RISC-V ELF HWCAP of Linux advertises V only when vector state
/// is enabled for userspace (asm/hwcap.h, riscv_get_elf_hwcap).
#[cfg(target_arch = "riscv64")]
pub fn vector_enabled() -> bool {
    // FreeBSD 15 has no vector support.
    if cfg!(target_os = "freebsd") {
        return false;
    }
    const ISA_V: core::ffi::c_ulong = 1 << (b'V' - b'A');
    crate::sys::hwcap() & ISA_V != 0
}

#[cfg(all(test, not(target_arch = "riscv64")))]
#[test]
fn negative_load_bias_relocates_only_link_time_got_addresses() {
    let bias = 0x100000_u64.wrapping_sub(0x400000);
    assert_eq!(procedure_gp(0x401000, bias, false), Some(0x101000));
    assert_eq!(procedure_gp(0x101000, bias, true), Some(0x101000));
    assert_eq!(procedure_gp(0x101000, bias, false), None);
    assert_eq!(procedure_gp(u64::MAX, 1, false), None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_got_address_with_a_bias_smaller_than_the_object() {
        // System V gABI Ch. 5, Dynamic Section. DT_PLTGOT is 3 and DT_NULL is 0.
        let gp = |bias: u64, got: u64| {
            let dynamic = [3, got, 0, 0];
            live_frame_header(crate::phdr::ObjectSegment {
                load_bias: bias,
                dynamic: Some((dynamic.as_ptr() as u64, 32)),
                start_ip: bias,
                end_ip: bias + 0x10_0000,
                vaddr: bias + 0x100,
                memsz: 0x40,
            })
            .unwrap()
            .gp
        };
        let verbatim = cfg!(target_arch = "riscv64");
        let (link, bias) = (0x8_0000, 0x1_0000);
        // The link-time address is below a usual bias but inside this small one.
        let relocated = if verbatim { link } else { 0x7000_0000 + link };
        assert_eq!(gp(0x7000_0000, link), relocated);
        let small = if verbatim || cfg!(not(any(target_env = "musl", target_os = "freebsd"))) {
            link
        } else {
            bias + link
        };
        assert_eq!(gp(bias, link), small);
        assert_eq!(gp(0, link), link);
    }

    #[test]
    fn symbol_lookup_falls_back_from_separate_debuginfo_to_main_and_mini() {
        extern crate std;
        // Minimal ELF64 LE object with SHT_SYMTAB + SHT_STRTAB defining one STT_FUNC symbol.
        let build_elf = |sym: Option<(&[u8], u64, u64)>| -> std::vec::Vec<u8> {
            let mut strtab = std::vec![0u8];
            let (name_off, value, size) = match sym {
                Some((name, v, s)) => {
                    let off = strtab.len() as u32;
                    strtab.extend_from_slice(name);
                    strtab.push(0);
                    (off, v, s)
                }
                None => (0, 0, 0),
            };
            let mut symtab = std::vec![0u8; 24]; // STN_UNDEF
            if sym.is_some() {
                let mut e = [0u8; 24];
                e[0..4].copy_from_slice(&name_off.to_le_bytes());
                e[4] = 0x12; // STB_GLOBAL | STT_FUNC
                e[6..8].copy_from_slice(&1u16.to_le_bytes()); // shndx != SHN_UNDEF
                e[8..16].copy_from_slice(&value.to_le_bytes());
                e[16..24].copy_from_slice(&size.to_le_bytes());
                symtab.extend_from_slice(&e);
            }
            let sym_off = 64usize;
            let str_off = sym_off + symtab.len();
            let sh_off = (str_off + strtab.len()).next_multiple_of(8);
            let mut buf = std::vec![0u8; sh_off + 3 * 64];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2; // ELFCLASS64
            buf[5] = 1; // ELFDATA2LSB
            buf[6] = 1; // EV_CURRENT
            buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
            buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
            buf[20..24].copy_from_slice(&1u32.to_le_bytes());
            buf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
            buf[52..54].copy_from_slice(&64u16.to_le_bytes());
            buf[58..60].copy_from_slice(&64u16.to_le_bytes());
            buf[60..62].copy_from_slice(&3u16.to_le_bytes());
            buf[sym_off..sym_off + symtab.len()].copy_from_slice(&symtab);
            buf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
            // Section 1: SHT_SYMTAB (type 2), link = 2, entsize = 24
            let s1 = sh_off + 64;
            buf[s1 + 4..s1 + 8].copy_from_slice(&2u32.to_le_bytes());
            buf[s1 + 24..s1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
            buf[s1 + 32..s1 + 40].copy_from_slice(&(symtab.len() as u64).to_le_bytes());
            buf[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes());
            buf[s1 + 56..s1 + 64].copy_from_slice(&24u64.to_le_bytes());
            // Section 2: SHT_STRTAB (type 3)
            let s2 = sh_off + 128;
            buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
            buf[s2 + 24..s2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
            buf[s2 + 32..s2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
            buf
        };

        let empty = build_elf(None);
        let sep_unsized = build_elf(Some((b"sep_unsized", 0x1000, 0)));
        let sep_covering = build_elf(Some((b"sep_cover", 0x1000, 0x40)));
        let main_covering = build_elf(Some((b"main_cover", 0x1000, 0x40)));
        let main_empty = build_elf(None);
        let mini_covering = build_elf(Some((b"mini_cover", 0x1000, 0x40)));

        let e_empty = Elf64File::parse(&empty).unwrap();
        let e_sep_unsized = Elf64File::parse(&sep_unsized).unwrap();
        let e_sep_covering = Elf64File::parse(&sep_covering).unwrap();
        let e_main_covering = Elf64File::parse(&main_covering).unwrap();
        let e_main_empty = Elf64File::parse(&main_empty).unwrap();
        let e_mini_covering = Elf64File::parse(&mini_covering).unwrap();

        // Separate debuginfo misses -> falls back to main ELF.
        let sym = lookup_with_fallback(&e_main_covering, Some(e_empty), None, 0x1010, 0).unwrap();
        assert_eq!(sym.name, b"main_cover");

        // Separate debuginfo has only an unsized symbol -> covering symbol in main wins.
        let sym =
            lookup_with_fallback(&e_main_covering, Some(e_sep_unsized), None, 0x1010, 0).unwrap();
        assert_eq!(sym.name, b"main_cover");

        // Separate debuginfo misses and main is empty -> falls back to MiniDebugInfo.
        let sym = lookup_with_fallback(
            &e_main_empty,
            Some(e_empty),
            Some(e_mini_covering),
            0x1010,
            0,
        )
        .unwrap();
        assert_eq!(sym.name, b"mini_cover");

        // Separate debuginfo covers the address -> wins over main and MiniDebugInfo.
        let sym = lookup_with_fallback(
            &e_main_covering,
            Some(e_sep_covering),
            Some(e_mini_covering),
            0x1010,
            0,
        )
        .unwrap();
        assert_eq!(sym.name, b"sep_cover");
    }

    #[test]
    #[cfg_attr(miri, ignore = "reads /proc/self/maps and probes memory")]
    fn find_proc_fde_for_unmapped_ip_returns_no_info() {
        assert_eq!(find_proc_fde(1), Err(UnwindError::NoInfo));
        assert_eq!(find_proc_fde(0x100), Err(UnwindError::NoInfo));
    }

    #[test]
    #[cfg_attr(miri, ignore = "reads /proc/self/maps and probes memory")]
    fn local_pointer_bases_and_mapped_scan_include_text_base() {
        let ip = local_pointer_bases_and_mapped_scan_include_text_base as *const () as usize as u64;
        // SAFETY: No custom iterator is supplied.
        let bases = unsafe { local_pointer_bases(ip, None, None) }.expect("pointer bases");
        assert!(bases.text_base.is_some());
        let (fde, scan_bases) =
            scan_mapped_eh_frame_with_bases(ip, 0, None).expect("mapped eh_frame scan");
        assert!(fde.start_ip <= ip && ip < fde.end_ip);
        assert_eq!(scan_bases.text_base, bases.text_base);
    }
}
