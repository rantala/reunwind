// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! MiniDebugInfo: an XZ-compressed ELF file in `.gnu_debugdata` (GDB Manual §18.4).

use core::ffi::c_void;

use reunwind_core::UnwindError;
use reunwind_elf::SymbolMatch;
use xz4rust::{DICT_SIZE_PROFILE_6, DICT_SIZE_PROFILE_9, XzError, XzStaticDecoder};

use super::MappedElf;
use crate::mmap_pool;

/// Limit on the uncompressed file. It holds little more than function symbols.
const MAX_SIZE: u64 = 256 << 20;

/// Read a multibyte integer (XZ file format 1.2.1 §1.2) and advance `pos`.
fn read_multibyte(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0;
    for index in 0..9 {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            // XZ §1.2 forbids a redundant most-significant zero group.
            return (index == 0 || byte != 0).then_some(value);
        }
    }
    None
}

/// Sum the uncompressed block sizes in the index of an XZ stream.
fn uncompressed_size(stream: &[u8]) -> Option<u64> {
    // XZ file format 1.2.1 §2.1.2: CRC32, Backward Size, Stream Flags and "YZ".
    let (rest, footer) = stream.split_last_chunk::<12>()?;
    let [_, _, _, _, s0, s1, s2, s3, _, _, b'Y', b'Z'] = *footer else {
        return None;
    };
    let index_size = (u64::from(u32::from_le_bytes([s0, s1, s2, s3])) + 1) * 4;
    let index = rest.get(rest.len().checked_sub(usize::try_from(index_size).ok()?)?..)?;
    // §4: an Index Indicator of 0, the number of records and their sizes.
    if *index.first()? != 0 {
        return None;
    }
    let mut pos = 1;
    let mut total = 0u64;
    for _ in 0..read_multibyte(index, &mut pos)? {
        read_multibyte(index, &mut pos)?;
        total = total.checked_add(read_multibyte(index, &mut pos)?)?;
    }
    Some(total)
}

/// Decode a whole stream into `out` with a dictionary of up to `DICT` bytes.
fn decode<const DICT: usize>(stream: &[u8], out: &mut [u8]) -> Result<bool, UnwindError> {
    let place = mmap_pool::alloc_zeroed::<XzStaticDecoder<DICT>>().ok_or(UnwindError::NoMem)?;
    let size = size_of::<XzStaticDecoder<DICT>>();
    // SAFETY: The new mapping is page-aligned, has this size and is exclusively owned.
    let decoder =
        unsafe { &mut *XzStaticDecoder::<DICT>::init_or_reset_at_address(place.cast(), size) };
    let (mut read, mut written) = (0, 0);
    let result = loop {
        // The positions never pass the ends, as the decoder consumes only what it was given.
        let (input, output) = (&stream[read..], &mut out[written..]);
        match decoder.decode(input, output) {
            Ok(step) => {
                read += step.input_consumed();
                written += step.output_produced();
                if step.is_end_of_stream() {
                    // XZ §2. MiniDebugInfo holds one embedded stream. Its
                    // footer must be the one used by uncompressed_size.
                    break Ok(read == stream.len() && written == out.len());
                }
                if !step.made_progress() {
                    break Ok(false);
                }
            }
            Err(XzError::DictionaryTooLarge(_)) => break Err(UnwindError::Invalid),
            Err(_) => break Ok(false),
        }
    };
    // SAFETY: The decoder holds no other resource, and its last use was above.
    unsafe { mmap_pool::free_mapped(place) };
    result
}

/// Decompress the contents of a `.gnu_debugdata` section into a private mapping.
///
/// Returns `-UNW_ENOMEM` if there was no memory for it, and another error if the section is
/// damaged or uses a filter or dictionary size that no `xz` preset does.
///
/// The decoder and its dictionary are in a temporary mapping, so that a name lookup in a signal
/// handler needs little stack.
pub fn open_embedded_debuginfo(stream: &[u8]) -> Result<MappedElf, UnwindError> {
    let size = uncompressed_size(stream)
        .filter(|size| (1..=MAX_SIZE).contains(size))
        .ok_or(UnwindError::Invalid)? as usize;
    let ptr = mmap_pool::alloc_bytes(size).ok_or(UnwindError::NoMem)?;
    let mapped = MappedElf {
        ptr: ptr.cast::<c_void>(),
        size,
        embedded: true,
        id: None,
    };
    // SAFETY: The new mapping is writable, and nothing reads it while `out` lives.
    let out = unsafe { core::slice::from_raw_parts_mut(ptr, size) };
    // Presets up to 6, the default, need at most 8 MiB, and the others 64 MiB (xz(1)).
    let complete = match decode::<DICT_SIZE_PROFILE_6>(stream, out) {
        Err(UnwindError::Invalid) => decode::<DICT_SIZE_PROFILE_9>(stream, out)?,
        result => result?,
    };
    (complete && (mapped.elf().is_some() || mapped.elf32().is_some()))
        .then_some(mapped)
        .ok_or(UnwindError::Invalid)
}

impl MappedElf {
    /// Whether this file came from [`open_embedded_debuginfo`].
    pub const fn is_embedded(&self) -> bool {
        self.embedded
    }
}

/// Choose between the symbols of a file and of its MiniDebugInfo, which leaves out the symbols
/// that the file has in `.dynsym`.
///
/// Like libunwind, take the closer symbol, and that of the file for the same start. A symbol
/// whose size covers the address always wins over one without a size.
pub fn closer_symbol<'a>(
    main: Option<SymbolMatch<'a>>,
    embedded: Option<SymbolMatch<'a>>,
) -> Option<SymbolMatch<'a>> {
    let rank = |symbol: &SymbolMatch<'_>| (symbol.st_size == 0, symbol.offset);
    match (main, embedded) {
        (Some(main), Some(embedded)) if rank(&embedded) < rank(&main) => Some(embedded),
        (main, embedded) => main.or(embedded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multibyte_numbers_use_the_shortest_encoding() {
        for (bytes, expected) in [
            (&[0][..], Some(0)),
            (&[0x80, 1], Some(128)),
            (&[0x80, 0], None),
            (&[0xff, 0xff, 0], None),
            (&[0x80], None),
        ] {
            assert_eq!(read_multibyte(bytes, &mut 0), expected);
        }
    }

    // A bare ELF64 header, compressed by xz 5.4.5: by default, with --check=crc32 --x86, with
    // -9 and with --check=none --block-size=40.
    const DEFAULT: [u8; 84] = [
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 0, 4, 0xe6, 0xd6, 0xb4, 0x46, 2, 0, 0x21, 1, 0x16, 0, 0,
        0, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0, 0x3f, 0, 0x16, 0x5d, 0, 0x3f, 0x91, 0x45, 0x84, 0x68,
        0x3d, 0x89, 0xa6, 0xda, 0x9c, 0xa6, 0xac, 0x2e, 0x2b, 0xcc, 0x81, 0xe3, 0x4a, 0xe0, 0x7a,
        0, 0, 0, 0, 0, 0x7a, 0x28, 0xe9, 0xdd, 0x26, 0x73, 0x44, 0xe2, 0, 1, 0x32, 0x40, 0xca,
        0xa0, 0x2a, 0xbb, 0x1f, 0xb6, 0xf3, 0x7d, 1, 0, 0, 0, 0, 4, 0x59, 0x5a,
    ];
    const X86_CRC32: [u8; 80] = [
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 0, 1, 0x69, 0x22, 0xde, 0x36, 2, 1, 4, 0, 0x21, 1, 0x16,
        0, 0xd, 0x86, 0x35, 0x1f, 0xe0, 0, 0x3f, 0, 0x16, 0x5d, 0, 0x3f, 0x91, 0x45, 0x84, 0x68,
        0x3d, 0x89, 0xa6, 0xda, 0x9c, 0xa6, 0xac, 0x2e, 0x2b, 0xcc, 0x81, 0xe3, 0x4a, 0xe0, 0x7a,
        0, 0, 0, 0, 0, 9, 0xbb, 0x60, 4, 0, 1, 0x2e, 0x40, 0x97, 0xfd, 0x5d, 0x5d, 0x90, 0x42,
        0x99, 0xd, 1, 0, 0, 0, 0, 1, 0x59, 0x5a,
    ];
    const PRESET_9: [u8; 84] = [
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 0, 4, 0xe6, 0xd6, 0xb4, 0x46, 2, 0, 0x21, 1, 0x1c, 0, 0,
        0, 0x10, 0xcf, 0x58, 0xcc, 0xe0, 0, 0x3f, 0, 0x16, 0x5d, 0, 0x3f, 0x91, 0x45, 0x84, 0x68,
        0x3d, 0x89, 0xa6, 0xda, 0x9c, 0xa6, 0xac, 0x2e, 0x2b, 0xcc, 0x81, 0xe3, 0x4a, 0xe0, 0x7a,
        0, 0, 0, 0, 0, 0x7a, 0x28, 0xe9, 0xdd, 0x26, 0x73, 0x44, 0xe2, 0, 1, 0x32, 0x40, 0xca,
        0xa0, 0x2a, 0xbb, 0x1f, 0xb6, 0xf3, 0x7d, 1, 0, 0, 0, 0, 4, 0x59, 0x5a,
    ];
    const BLOCKS: [u8; 108] = [
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 0, 0, 0xff, 0x12, 0xd9, 0x41, 2, 0, 0x21, 1, 0x16, 0, 0,
        0, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0, 0x27, 0, 0x13, 0x5d, 0, 0x3f, 0x91, 0x45, 0x84, 0x68,
        0x3d, 0x89, 0xa6, 0xda, 0x9c, 0xa6, 0xac, 0x2e, 0x2b, 0xcb, 0xc7, 0xa0, 0, 0, 0, 0, 2, 0,
        0x21, 1, 0x16, 0, 0, 0, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0, 0x17, 0, 9, 0x5d, 0, 0, 0x6c,
        0x46, 0x63, 0x24, 0x2e, 0xee, 0, 0, 0, 0, 0, 0, 0, 2, 0x27, 0x28, 0x1d, 0x18, 0, 0, 0x81,
        0xe2, 0xe3, 0xa9, 0xa8, 0, 0xa, 0xfc, 2, 0, 0, 0, 0, 0, 0x59, 0x5a,
    ];

    #[test]
    #[cfg_attr(miri, ignore = "clears dictionaries of up to 64 MiB")]
    fn decodes_xz_presets_filters_and_blocks() {
        for stream in [&DEFAULT[..], &X86_CRC32, &PRESET_9, &BLOCKS] {
            assert_eq!(uncompressed_size(stream), Some(64));
            let file = open_embedded_debuginfo(stream).unwrap();
            assert!(file.is_embedded());
            assert_eq!(file.elf().unwrap().header().e_machine, 62);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "clears a dictionary of 8 MiB")]
    fn rejects_damaged_streams() {
        assert!(open_embedded_debuginfo(&[]).is_err());
        for len in 0..DEFAULT.len() {
            assert!(open_embedded_debuginfo(&DEFAULT[..len]).is_err(), "{len}");
        }
        // The decoder ignores byte 30, the constant first byte of the LZMA range coder. It
        // does not affect the contents, which the CRC64 covers.
        for at in (0..DEFAULT.len()).filter(|&at| at != 30) {
            let mut stream = DEFAULT;
            stream[at] ^= 0x10;
            assert!(open_embedded_debuginfo(&stream).is_err(), "{at}");
        }
    }

    #[test]
    fn prefers_covering_then_closer_symbols() {
        let symbol = |offset, st_size| {
            Some(SymbolMatch {
                name: b"",
                offset,
                st_value: 0x1000 - offset,
                st_size,
            })
        };
        for (main, embedded, embedded_wins) in [
            (symbol(8, 16), symbol(8, 32), false),
            (symbol(8, 0), symbol(4, 0), true),
            (symbol(8, 16), symbol(4, 0), false),
            (symbol(4, 0), symbol(8, 16), true),
            (None, symbol(8, 0), true),
            (symbol(8, 0), None, false),
        ] {
            let want = if embedded_wins { embedded } else { main };
            assert_eq!(closer_symbol(main, embedded), want);
        }
    }
}
