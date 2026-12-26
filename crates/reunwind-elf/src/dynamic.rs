// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Sectionless files. Dynamic pointers are link addresses, never file offsets.

use crate::{ByteOrder, LoadSegment};

// System V gABI Ch. 5, Dynamic Section, d_tag values.
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
// GNU extensions, <elf.h> DT_GNU_HASH and Jelinek, GNU_HASH section format,
// https://sourceware.org/pipermail/binutils/2006-October/049450.html
const DT_GNU_HASH: u64 = 0x6fff_fef5;

/// Resolve a file-backed PT_LOAD suffix, excluding any zero-filled tail.
pub(super) fn suffix(data: &[u8], segment: LoadSegment, addr: u64) -> Option<&[u8]> {
    let delta = addr.checked_sub(segment.vaddr)?;
    let len = segment.file_size.min(segment.mem_size);
    if delta >= len {
        return None;
    }
    let start = usize::try_from(segment.file_offset.checked_add(delta)?).ok()?;
    let end = usize::try_from(segment.file_offset.checked_add(len)?).ok()?;
    data.get(start..end)
}

pub(super) fn tables<'a, const WORD: usize>(
    order: ByteOrder,
    machine: u16,
    dynamic: &[u8],
    stride: usize,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Option<(&'a [u8], &'a [u8])> {
    let word = |entry: &[u8], offset| {
        if WORD == 4 {
            order.u32(entry, offset).map(u64::from)
        } else {
            order.u64(entry, offset)
        }
    };
    let (mut syms, mut strings, mut size, mut entry_size) = (None, None, None, None);
    let (mut sysv, mut gnu) = (None, None);
    let mut entries = dynamic.chunks_exact(2 * WORD);
    loop {
        let entry = entries.next()?;
        let value = word(entry, WORD)?;
        match word(entry, 0)? {
            DT_NULL => break,
            DT_HASH => sysv = Some(value),
            DT_GNU_HASH => gnu = Some(value),
            DT_SYMTAB => syms = Some(value),
            DT_STRTAB => strings = Some(value),
            DT_STRSZ => size = Some(usize::try_from(value).ok()?),
            DT_SYMENT => entry_size = Some(usize::try_from(value).ok()?),
            _ => {}
        }
    }
    if entry_size? != stride {
        return None;
    }
    // Never let an unterminated chain or an inflated count spill into a
    // following known table, even when both share one PT_LOAD.
    let table = |address| {
        let bytes = resolve(address)?;
        let len = [syms, strings, sysv, gnu]
            .into_iter()
            .flatten()
            .filter(|&next| next > address)
            .filter_map(|next| usize::try_from(next - address).ok())
            .fold(bytes.len(), usize::min);
        bytes.get(..len)
    };
    // z/Architecture ELF ABI §2.1.1 and §3.2.5. Only ELF64 EM_S390
    // uses Elf64_Xword for both the hash header and array elements.
    const EM_S390: u16 = 22;
    let wide_hash = WORD == 8 && machine == EM_S390;
    let symbols = table(syms?)?;
    let bounded = |count: usize| symbols.get(..count.checked_mul(stride)?);
    let entries = sysv
        .and_then(|addr| sysv_count(order, table(addr)?, wide_hash))
        .and_then(bounded)
        .or_else(|| bounded(gnu_count(order, table(gnu?)?, WORD)?))?;
    Some((entries, table(strings?)?.get(..size?)?))
}

// System V gABI Ch. 5, Hash Table. nchain is also the symbol count.
fn sysv_count(order: ByteOrder, bytes: &[u8], wide: bool) -> Option<usize> {
    let (buckets, count, width) = if wide {
        (order.u64(bytes, 0)?, order.u64(bytes, 8)?, 8)
    } else {
        (
            u64::from(order.u32(bytes, 0)?),
            u64::from(order.u32(bytes, 4)?),
            4,
        )
    };
    let words = buckets.checked_add(count)?.checked_add(2)?;
    if buckets == 0 || count == 0 || words > (bytes.len() / width) as u64 {
        return None;
    }
    usize::try_from(count).ok()
}

// GNU_HASH section format (above). Symbols in a bucket are consecutive.
// Walk only the last nonempty bucket, so malformed bucket arrays cannot
// cause repeated walks of the same chain. Only the bloom words are XLEN.
fn gnu_count(order: ByteOrder, bytes: &[u8], word: usize) -> Option<usize> {
    let buckets = usize::try_from(order.u32(bytes, 0)?).ok()?;
    let first = usize::try_from(order.u32(bytes, 4)?).ok()?;
    let bloom = usize::try_from(order.u32(bytes, 8)?).ok()?;
    if buckets == 0 || !bloom.is_power_of_two() {
        return None;
    }
    let start = 16usize.checked_add(bloom.checked_mul(word)?)?;
    let end = start.checked_add(buckets.checked_mul(4)?)?;
    let mut last = 0;
    for bucket in bytes.get(start..end)?.as_chunks::<4>().0 {
        let index = usize::try_from(order.u32(bucket, 0)?).ok()?;
        if index != 0 && index < first {
            return None;
        }
        last = last.max(index);
    }
    if last == 0 {
        return Some(first);
    }
    let chain = end.checked_add(last.checked_sub(first)?.checked_mul(4)?)?;
    for hash in bytes.get(chain..)?.as_chunks::<4>().0 {
        last = last.checked_add(1)?;
        if order.u32(hash, 0)? & 1 != 0 {
            return Some(last);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Elf32File, Elf64File, PT_DYNAMIC, PT_LOAD, STT_FUNC};

    fn put(data: &mut [u8], at: usize, width: usize, value: u64) {
        data[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
    }

    // System V gABI Ch. 4–5. One load with a nonzero link base and
    // PT_DYNAMIC. Place the hash immediately before the symbol table.
    fn image(word: usize, hash: u64) -> ([u8; 512], usize) {
        let mut data = [0; 512];
        let narrow = word == 4;
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        let (phoff, sizes, phsize, stride) = if narrow {
            data[4] = 1;
            (28, 42, 32, 16)
        } else {
            (32, 54, 56, 24)
        };
        let mut set = |at, w, v| put(&mut data, at, w, v);
        set(phoff, word, 64);
        set(sizes, 2, phsize as u64);
        set(sizes + 2, 2, 2);
        for (ph, kind, off, size) in [
            (64, PT_LOAD, 0, 512),
            (64 + phsize, PT_DYNAMIC, 192, 12 * word),
        ] {
            set(ph, 4, kind.into());
            set(ph + word, word, off);
            set(ph + 2 * word, word, 0x1000 + off);
            set(ph + 4 * word, word, size as u64);
            set(ph + 5 * word, word, size as u64);
        }
        let start = 352 - if hash == DT_HASH { 20 } else { 24 + word };
        for (i, (tag, val)) in [
            (hash, 0x1000 + start as u64),
            (DT_SYMTAB, 0x1000 + 352),
            (DT_STRTAB, 0x1000 + 400),
            (DT_STRSZ, 5),
            (DT_SYMENT, stride),
        ]
        .into_iter()
        .enumerate()
        {
            set(192 + 2 * i * word, word, tag);
            set(192 + (2 * i + 1) * word, word, val);
        }
        set(start, 4, 1);
        if hash == DT_HASH {
            set(start + 4, 4, 2);
            set(start + 8, 4, 1);
        } else {
            set(start + 4, 4, 1);
            set(start + 8, 4, 1);
            set(344, 4, 1);
            set(348, 4, 1);
        }
        let symbol = 352 + stride as usize;
        set(symbol, 4, 1);
        set(symbol + word, word, 0x1150);
        set(symbol + 2 * word, word, 16);
        set(symbol + if narrow { 12 } else { 4 }, 1, STT_FUNC.into());
        set(symbol + if narrow { 14 } else { 6 }, 2, 1);
        data[401..404].copy_from_slice(b"foo");
        (data, start)
    }

    #[test]
    fn s390x_hash_words_are_big_endian_xwords() {
        // z/Architecture ELF ABI §3.2.5. One bucket, two chain slots.
        let mut bytes = [0; 40];
        bytes[..8].copy_from_slice(&1u64.to_be_bytes());
        bytes[8..16].copy_from_slice(&2u64.to_be_bytes());
        bytes[16..24].copy_from_slice(&1u64.to_be_bytes());
        assert_eq!(sysv_count(ByteOrder::Big, &bytes, true), Some(2));
        assert_eq!(sysv_count(ByteOrder::Big, &bytes[..39], true), None);
        bytes[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(sysv_count(ByteOrder::Big, &bytes, true), None);
    }

    #[test]
    fn unusable_sysv_hash_falls_back_to_gnu() {
        let (mut data, _) = image(8, DT_GNU_HASH);
        // Add a DT_HASH before DT_NULL. A short table or an excessive
        // nchain must not hide a valid GNU table.
        put(&mut data, 64 + 56 + 32, 8, 14 * 8);
        put(&mut data, 64 + 56 + 40, 8, 14 * 8);
        put(&mut data, 192 + 10 * 8, 8, DT_HASH);
        put(&mut data, 192 + 11 * 8, 8, 0x1000 + 448);
        put(&mut data, 448, 4, 1);
        for count in [0, 3, 100] {
            put(&mut data, 452, 4, count);
            let elf = Elf64File::parse(&data).unwrap();
            let found = elf.lookup_symbol(0x5153, 0x4000).unwrap();
            assert_eq!((found.name, found.offset), (b"foo".as_slice(), 3));
        }
    }

    #[test]
    fn sectionless_tables_are_bounded_by_loads_and_adjacent_tables() {
        for word in [4, 8] {
            for hash in [DT_GNU_HASH, DT_HASH] {
                let (data, start) = image(word, hash);
                let lookup = |bytes: &[u8]| {
                    let found = if word == 4 {
                        Elf32File::parse(bytes)?.lookup_symbol(0x5153, 0x4000)?
                    } else {
                        Elf64File::parse(bytes)?.lookup_symbol(0x5153, 0x4000)?
                    };
                    assert_eq!(found.name, b"foo");
                    Some(found.offset)
                };
                assert_eq!(lookup(&data), Some(3));
                assert_eq!(lookup(&data[..404]), None);
                for (offset, value) in [
                    (start, u32::MAX),
                    (start + 4, u32::MAX),
                    (192 + 9 * word, 0),
                    (192 + 10 * word, 1),
                    (192 + 7 * word, 4),
                ] {
                    let mut malformed = data;
                    put(&mut malformed, offset, 4, value.into());
                    assert_eq!(lookup(&malformed), None);
                }
                if hash == DT_GNU_HASH {
                    let mut truncated = data;
                    put(&mut truncated, 348, 4, 0);
                    assert_eq!(lookup(&truncated), None);
                }
            }
        }
    }
}
