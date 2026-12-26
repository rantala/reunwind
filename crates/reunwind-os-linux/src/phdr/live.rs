// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! ELF64 program headers probed without the loader lock or a backing file.

use super::ObjectSegment;
use crate::{maps, mem_validate};
use reunwind_elf::{
    ByteOrder, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, Elf64Header, Elf64Phdr, PF_X, PT_DYNAMIC,
    PT_GNU_EH_FRAME, PT_LOAD,
};

pub(crate) fn find(ip: u64) -> Option<ObjectSegment> {
    maps::with_local_header(ip, |base, end, offset| {
        from_headers(ip, base, end, Some(offset))
    })
}

// System V gABI Ch. 4–5. The ELF and program headers need not occupy
// the same load. Never borrow a slice across a possible dlclose.
pub(super) fn from_headers(
    ip: u64,
    base: u64,
    end: u64,
    offset: Option<u64>,
) -> Option<ObjectSegment> {
    let mut bytes = [0; ELF64_EHDR_SIZE];
    if base.checked_add(bytes.len() as u64)? > end || !mem_validate::read(base, &mut bytes) {
        return None;
    }
    let (hdr, order) = Elf64Header::parse_live(&bytes)?;
    if order != ByteOrder::NATIVE
        || usize::from(hdr.e_phentsize) != ELF64_PHDR_SIZE
        || hdr.e_phoff < ELF64_EHDR_SIZE as u64
    {
        return None;
    }
    let ph_start = base.checked_add(hdr.e_phoff)?;
    let mut addr = ph_start;
    let size = u64::from(hdr.e_phnum) * u64::from(hdr.e_phentsize);
    let ph_end = addr.checked_add(size)?;
    // The loader gives us an object bound. The maps path gives us
    // only the offset-zero mapping, so verify a separate table first.
    if ph_end > end
        && (offset.is_none()
            || ph_start < end
            || !maps::same_image_range(base, end, ph_start, ph_end))
    {
        return None;
    }

    let mut bias = None;
    let mut contains_phdrs = false;
    // A caller can query metadata in a read-only ELF mapping. Require
    // PF_X when pairing a separate code mapping with a header or using
    // a loader result without a file offset.
    let same_mapping = offset.is_some() && (base..end).contains(&ip);
    let mut contains_ip = false;
    let mut load_start = u64::MAX;
    let mut load_end = 0;
    let mut header = None;
    let mut dynamic = None;
    // Batch the probes to keep the number of process_vm_readv calls
    // small on the signal path. Do not fetch past the program headers.
    let mut batch = [0; 8 * ELF64_PHDR_SIZE];
    'batches: while addr < ph_end {
        let n = (ph_end - addr).min(batch.len() as u64) as usize;
        if !mem_validate::read(addr, &mut batch[..n]) {
            return None;
        }
        addr += n as u64;
        for bytes in batch[..n].as_chunks::<ELF64_PHDR_SIZE>().0 {
            let ph = Elf64Phdr::parse(bytes, order)?;
            match ph.p_type {
                // A segment without memory is never mapped.
                PT_LOAD if ph.p_memsz == 0 && ph.p_filesz == 0 => {}
                PT_LOAD => {
                    // gABI Ch. 5, Base Address. PT_LOADs are sorted by virtual
                    // address. Anchor the bias at the ELF header, then check
                    // *both* addresses even if several loads share file bytes.
                    if ph.p_filesz > ph.p_memsz {
                        return None;
                    }
                    if bias.is_none() && ph.p_offset == 0 && ph.p_filesz >= ELF64_EHDR_SIZE as u64 {
                        bias = Some(i64::try_from(i128::from(base) - i128::from(ph.p_vaddr)).ok()?);
                        // For a PC below the header, reconsider earlier loads
                        // once with the now-known bias. The usual layout needs
                        // just one pass over the program headers.
                        if ip < base {
                            addr = ph_start;
                            continue 'batches;
                        }
                    }
                    // gABI Ch. 5, PT_LOAD. Check that the bytes probed at
                    // base + e_phoff map the table at this load bias.
                    if let Some(bias) = bias
                        && let Some(delta) = hdr.e_phoff.checked_sub(ph.p_offset)
                        && delta.checked_add(size)? <= ph.p_filesz
                        && ph.p_vaddr.checked_add(delta)?.checked_add_signed(bias)? == ph_start
                    {
                        contains_phdrs = true;
                    }
                    if (same_mapping || ph.p_flags & PF_X != 0)
                        && let Some(bias) = bias
                        && let Some(delta) = ip.checked_sub(ph.p_vaddr.checked_add_signed(bias)?)
                        && delta < ph.p_filesz
                        && offset.is_none_or(|off| ph.p_offset.checked_add(delta) == Some(off))
                    {
                        contains_ip = true;
                    }
                    load_start = load_start.min(ph.p_vaddr);
                    load_end = load_end.max(ph.p_vaddr.checked_add(ph.p_memsz)?);
                }
                PT_GNU_EH_FRAME => header = Some(ph),
                PT_DYNAMIC => dynamic = Some(ph),
                _ => {}
            }
        }
    }
    let bias = bias?;
    let mut ph = header?;
    // LSB Core 5.0 §10.6.2. As in the iterator, bound the table by
    // its file bytes before checking that it fits in the image.
    ph.p_memsz = ph.p_memsz.min(ph.p_filesz);
    let within = |segment: &Elf64Phdr| {
        segment.p_vaddr >= load_start
            && segment
                .p_vaddr
                .checked_add(segment.p_memsz)
                .is_some_and(|end| end <= load_end)
    };
    if !contains_phdrs || !contains_ip || !within(&ph) {
        return None;
    }
    Some(ObjectSegment {
        load_bias: bias as u64,
        start_ip: load_start.checked_add_signed(bias)?,
        end_ip: load_end.checked_add_signed(bias)?,
        dynamic: dynamic
            .filter(within)
            .and_then(|d| Some((d.p_vaddr.checked_add_signed(bias)?, d.p_memsz))),
        vaddr: ph.p_vaddr.checked_add_signed(bias)?,
        memsz: ph.p_memsz,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{parse_eh_frame_segment, parse_table};
    use super::*;

    #[test]
    fn overlapping_loads_must_agree_with_the_header_mapping() {
        // System V gABI Ch. 4–5. Two executable segments and a later
        // read-only segment all map the same file bytes at different VAs.
        let mut bytes = [0u8; 512];
        bytes[..4].copy_from_slice(&reunwind_elf::ELF_MAGIC);
        bytes[4] = reunwind_elf::ELFCLASS64;
        bytes[5] = if cfg!(target_endian = "big") {
            reunwind_elf::ELFDATA2MSB
        } else {
            reunwind_elf::ELFDATA2LSB
        };
        bytes[6] = reunwind_elf::EV_CURRENT;
        bytes[16..18].copy_from_slice(&reunwind_elf::ET_DYN.to_ne_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_ne_bytes());
        bytes[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_ne_bytes());
        bytes[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_ne_bytes());
        bytes[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_ne_bytes());
        bytes[56..58].copy_from_slice(&5u16.to_ne_bytes());
        for (i, (kind, flags, off, va, len)) in [
            (PT_LOAD, 0, 0u64, 0u64, 512u64),
            (PT_LOAD, PF_X, 0x1000, 0x3000, 0x100),
            (PT_LOAD, PF_X, 0x1000, 0x4000, 0x100),
            (PT_LOAD, 0, 0x1000, 0x5000, 0x100),
            (PT_GNU_EH_FRAME, 0, 0x180, 0x180, 32),
        ]
        .into_iter()
        .enumerate()
        {
            let at = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            bytes[at..at + 4].copy_from_slice(&kind.to_ne_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&flags.to_ne_bytes());
            for (field, value) in [(8, off), (16, va), (32, len), (40, len)] {
                bytes[at + field..at + field + 8].copy_from_slice(&value.to_ne_bytes());
            }
        }
        let base = bytes.as_ptr() as u64;
        let lookup = |pc| from_headers(base + pc, base, base + bytes.len() as u64, Some(0x1020));
        for pc in [0x3020, 0x4020] {
            assert_eq!(lookup(pc).unwrap().vaddr, base + 0x180);
        }
        assert_eq!(lookup(0x3021), None);
        assert_eq!(lookup(0x5020), None);

        // The entire table is readable, but the last byte no longer
        // belongs to a file-backed PT_LOAD (gABI Ch. 5, p_filesz).
        let filesz = ELF64_EHDR_SIZE + 32;
        let short = (ELF64_EHDR_SIZE + 5 * ELF64_PHDR_SIZE - 1) as u64;
        bytes[filesz..filesz + 8].copy_from_slice(&short.to_ne_bytes());
        assert_eq!(
            from_headers(base + 0x3020, base, base + bytes.len() as u64, Some(0x1020)),
            None
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn vdso_uses_its_own_offset_zero_mapping() {
        // SAFETY: getauxval(3) reads the immutable auxiliary vector.
        let base = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) };
        if base != 0 {
            let segment = super::super::find_segment_for_ip(base, PT_GNU_EH_FRAME);
            // A static musl program has no link map entry for the vDSO.
            if segment.is_some() || cfg!(not(target_env = "musl")) {
                assert_eq!(find(base), segment);
            }
        }
    }

    #[test]
    fn live_headers_match_the_iterator_and_reject_truncation() {
        let ip = find as *const () as u64;
        let (base, end, offset) = maps::with_local_header(ip, |b, e, o| Some((b, e, o))).unwrap();
        let segment = super::super::find_segment_for_ip(ip, PT_GNU_EH_FRAME).unwrap();
        let expected = parse_eh_frame_segment(segment).unwrap();
        assert_eq!(find(ip).and_then(parse_eh_frame_segment), Some(expected));
        assert_eq!(from_headers(ip, base, end, Some(offset + 1)), None);
        let short = base + ELF64_EHDR_SIZE as u64;
        assert_eq!(from_headers(ip, base, short - 1, Some(offset)), None);
        assert_eq!(from_headers(ip, base, short, Some(offset)), None);
        assert_eq!(from_headers(ip, u64::MAX, u64::MAX, Some(offset)), None);
        assert_eq!(
            parse_table(
                expected.start_ip,
                expected.end_ip,
                expected.segbase,
                expected.table_data - expected.segbase
            ),
            None
        );
    }
}
