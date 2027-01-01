// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Process-lifetime storage for decompressed `.debug_frame` sections, including that of
//! MiniDebugInfo.
//!
//! The ELF discovery ABI has no release callback, and Linux perf discovers the tables again
//! for every frame. Each distinct section is therefore decompressed once and kept. Only the
//! remote and explicit discovery calls come here. A local step never decompresses.

use core::ffi::c_int;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use core::{ptr, slice};

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
use reunwind_core::UnwindError;
use reunwind_elf::{CompressedSection, Compression};
use reunwind_os::{maps::open_embedded_debuginfo, mmap_pool};
use zstd_zero::{
    DecodeError, Decoder, DecoderBuffers, FSE_ENTRIES, FSE_SCRATCH_LEN, FseEntry, HUFFMAN_ENTRIES,
    HeaderStatus, HuffmanEntry, MAX_BLOCK_SIZE, StreamError, StreamHeader, inspect_frame,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacheKind {
    Zlib,
    Zstd,
    Embedded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CacheKey<'a> {
    kind: CacheKind,
    declared_size: Option<usize>,
    source: &'a [u8],
}

/// Followed in the same mapping by the compressed bytes and the contents. Damaged input has no
/// contents, so that it is not decompressed again.
struct Node {
    next: *mut Node,
    kind: CacheKind,
    declared_size: Option<usize>,
    source_len: usize,
    len: usize,
}

// Valid entries (including valid MiniDebugInfo without `.debug_frame`) stay mapped for process
// lifetime because the C discovery API has no release callback; negative entries for damaged
// inputs are capped. See docs/intended-behaviour.md.
static HEAD: AtomicPtr<Node> = AtomicPtr::new(ptr::null_mut());
const MAX_NEGATIVE_ENTRIES: usize = 64;
static NEGATIVE_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// The most that one byte of a DEFLATE stream can expand to: a match copies up to 258 bytes and
/// takes at least two bits (RFC 1951 §3.2.5). Zstandard has no such limit for repeated bytes, but
/// CFI stays far below this one, and a small damaged file must not fill the memory.
const MAX_RATIO: usize = 258 * 4;

/// Maximum decoded section size accepted by the C ABI (`unw_proc_info_t::unwind_info_size` is
/// `c_int`, and downstream table lookups reject sections larger than `c_int::MAX`).
const MAX_OUTPUT: usize = c_int::MAX as usize;

/// The largest window of a Zstandard frame to decode, as in the `zstd` tool by default
/// (`zstd(1)`, `--memory`).
const MAX_WINDOW: usize = 128 << 20;

/// Working storage of the Zstandard decoder, too large for the stack of a caller.
struct ZstdStorage {
    block: [u8; MAX_BLOCK_SIZE],
    literals: [u8; MAX_BLOCK_SIZE],
    fse_scratch: [i16; FSE_SCRATCH_LEN],
    fse: [FseEntry; FSE_ENTRIES],
    huffman: [HuffmanEntry; HUFFMAN_ENTRIES],
}

impl ZstdStorage {
    fn alloc() -> Option<*mut Self> {
        let storage = mmap_pool::alloc_zeroed::<Self>()?;
        // SAFETY: The new mapping is writable and aligned. Zero bytes are valid integers, and
        // the loops write every table entry.
        unsafe {
            let fse = (&raw mut (*storage).fse).cast::<FseEntry>();
            for index in 0..FSE_ENTRIES {
                fse.add(index).write(FseEntry::new());
            }
            let huffman = (&raw mut (*storage).huffman).cast::<HuffmanEntry>();
            for index in 0..HUFFMAN_ENTRIES {
                huffman.add(index).write(HuffmanEntry::new());
            }
        }
        Some(storage)
    }
}

impl Node {
    // SAFETY: `node` heads a published mapping, which is immutable and never unmapped.
    unsafe fn parts(node: *const Self) -> (CacheKey<'static>, &'static [u8]) {
        // SAFETY: The two extents follow the header in the mapping.
        unsafe {
            let source = node.add(1).cast::<u8>();
            let data = source.add((*node).source_len);
            (
                CacheKey {
                    kind: (*node).kind,
                    declared_size: (*node).declared_size,
                    source: slice::from_raw_parts(source, (*node).source_len),
                },
                slice::from_raw_parts(data, (*node).len),
            )
        }
    }
}

/// Find the contents decoded from `key` in the nodes from `head` up to `end`.
fn find(head: *mut Node, end: *mut Node, key: CacheKey<'_>) -> Option<&'static [u8]> {
    let mut node = head;
    while node != end && !node.is_null() {
        // SAFETY: Every node reachable from the published head stays valid.
        let (node_key, data) = unsafe { Node::parts(node) };
        if node_key == key {
            return Some(data);
        }
        // SAFETY: As above.
        node = unsafe { (*node).next };
    }
    None
}

/// Inflate a zlib stream (RFC 1950) that must fill `out` exactly. `None` means that no memory
/// was available for the decoder.
fn inflate(source: &[u8], out: &mut [u8]) -> Option<bool> {
    let state = mmap_pool::alloc_zeroed::<DecompressorOxide>()?;
    // SAFETY: The mapping is writable, aligned for the decoder and exclusively owned.
    let decoder = unsafe {
        state.write(DecompressorOxide::default());
        &mut *state
    };
    // The decoder checks the stream header and the Adler-32 (RFC 1950 §§2.2–2.3).
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
        | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, consumed, written) = decompress(decoder, source, out, 0, flags);
    // SAFETY: The decoder owns no other storage and is not used again.
    unsafe { mmap_pool::free_mapped(state) };
    // RFC 1950 §2.2 excludes bytes following ADLER32 from the stream.
    Some(status == TINFLStatus::Done && consumed == source.len() && written == out.len())
}

enum ZstdAttempt {
    Ok,
    NeedHistory(usize),
    Invalid,
}

/// Inspect the initial Zstandard frame's window size after skipping any leading RFC 8878 §3.1.2
/// skippable frames. Returns `None` if no valid Zstandard frame follows or its window exceeds
/// [`MAX_WINDOW`].
fn initial_zstd_window(mut rest: &[u8]) -> Option<usize> {
    loop {
        match inspect_frame(rest) {
            Ok(HeaderStatus::Complete {
                header:
                    StreamHeader::Skippable {
                        size: skip_size, ..
                    },
                size: header_size,
            }) => {
                let skip = header_size.checked_add(usize::try_from(skip_size).ok()?)?;
                rest = rest.get(skip..)?;
            }
            Ok(HeaderStatus::Complete {
                header: StreamHeader::Zstandard(header),
                ..
            }) => {
                // RFC 8878 §3.1.1.1.2: enforce the 128 MiB history cap regardless of output size.
                let window = usize::try_from(header.window_size).ok()?;
                return (window <= MAX_WINDOW).then_some(window.max(1));
            }
            _ => return None,
        }
    }
}

/// Decode Zstandard frames (RFC 8878) that must fill `out` exactly. `None` means that no memory
/// was available for the decoder.
fn decode_zstd(source: &[u8], out: &mut [u8]) -> Option<bool> {
    let Some(mut window) = initial_zstd_window(source) else {
        return Some(false);
    };
    let storage = ZstdStorage::alloc()?;
    let result = loop {
        let Some(history) = mmap_pool::alloc_bytes(window) else {
            break None;
        };
        // SAFETY: Both mappings are initialized, separate and exclusively owned.
        let attempt = unsafe {
            decode_zstd_with(
                source,
                out,
                slice::from_raw_parts_mut(history, window),
                &mut *storage,
            )
        };
        // SAFETY: The decoder is gone and no references into `history` remain.
        unsafe { mmap_pool::free_bytes(history, window) };
        match attempt {
            ZstdAttempt::Ok => break Some(true),
            ZstdAttempt::Invalid => break Some(false),
            ZstdAttempt::NeedHistory(required) => {
                if required > MAX_WINDOW || required <= window {
                    break Some(false);
                }
                // Grow at least exponentially up to MAX_WINDOW so multi-frame streams with
                // ascending windows retry at most O(log MAX_WINDOW) times.
                window = required.max(window.saturating_mul(2)).min(MAX_WINDOW);
            }
        }
    };
    // SAFETY: The decoder is gone, and the entries own no other storage.
    unsafe { mmap_pool::free_mapped(storage) };
    result
}

fn decode_zstd_with(
    source: &[u8],
    out: &mut [u8],
    history: &mut [u8],
    storage: &mut ZstdStorage,
) -> ZstdAttempt {
    let Ok(mut decoder) = Decoder::new(DecoderBuffers {
        fse_scratch: &mut storage.fse_scratch,
        fse: &mut storage.fse,
        huffman: &mut storage.huffman,
        history,
        block: &mut storage.block,
        literals: &mut storage.literals,
    }) else {
        return ZstdAttempt::Invalid;
    };
    let mut written = 0;
    let mut write = |bytes: &[u8]| {
        let end = written + bytes.len();
        out.get_mut(written..end).ok_or(())?.copy_from_slice(bytes);
        written = end;
        Ok::<(), ()>(())
    };
    // The decoder checks the XXH64 of a frame that has one (RFC 8878 §3.1.1).
    let status = decoder
        .push(source, &mut write)
        .and_then(|()| decoder.finish_with(&mut write));
    match status {
        Ok(()) if written == out.len() => ZstdAttempt::Ok,
        Err(StreamError::Decode(DecodeError::HistoryTooSmall { required, .. })) => {
            ZstdAttempt::NeedHistory(required)
        }
        _ => ZstdAttempt::Invalid,
    }
}

/// Return the contents of a compressed section, or `None` if it is damaged.
pub(crate) fn contents(section: &CompressedSection<'_>) -> Option<&'static [u8]> {
    let source = section.data;
    let size = usize::try_from(section.size).ok()?;
    if size == 0 || size > MAX_OUTPUT || size > source.len().saturating_mul(MAX_RATIO) {
        return None;
    }
    let key = CacheKey {
        kind: match section.format {
            Compression::Zlib => CacheKind::Zlib,
            Compression::Zstd => CacheKind::Zstd,
        },
        declared_size: Some(size),
        source,
    };
    cached(key, |head| {
        publish(key, size, head, |out| match section.format {
            Compression::Zlib => inflate(source, out),
            Compression::Zstd => decode_zstd(source, out),
        })
    })
}

/// Return the `.debug_frame` in the MiniDebugInfo `stream`, or `None` if there is none.
pub(crate) fn embedded_debug_frame(stream: &[u8]) -> Option<&'static [u8]> {
    let key = CacheKey {
        kind: CacheKind::Embedded,
        declared_size: None,
        source: stream,
    };
    cached(key, |head| {
        let file = match open_embedded_debuginfo(stream) {
            Ok(file) => Some(file),
            Err(UnwindError::NoMem) => return None,
            Err(_) => None,
        };
        let complete = file.is_some();
        let frame = file
            .as_ref()
            .and_then(crate::debug_frame::section)
            .unwrap_or(&[]);
        publish(key, frame.len(), head, |out| {
            out.copy_from_slice(frame);
            Some(complete)
        })
    })
}

fn cached(
    key: CacheKey<'_>,
    decode: impl FnOnce(*mut Node) -> Option<&'static [u8]>,
) -> Option<&'static [u8]> {
    if key.source.is_empty() {
        return None;
    }
    let head = HEAD.load(Ordering::Acquire);
    let data = match find(head, ptr::null_mut(), key) {
        Some(data) => data,
        None => decode(head)?,
    };
    (!data.is_empty()).then_some(data)
}

/// Keep `size` bytes that `fill` writes under `key`, unless another thread has done so.
/// `fill` returns whether the source is intact, or `None` if it had no memory to find out.
fn publish(
    key: CacheKey<'_>,
    size: usize,
    mut head: *mut Node,
    fill: impl FnOnce(&mut [u8]) -> Option<bool>,
) -> Option<&'static [u8]> {
    let source = key.source;
    let total = size_of::<Node>()
        .checked_add(source.len())?
        .checked_add(size)?;
    if total > isize::MAX as usize {
        return None;
    }
    let mapping = mmap_pool::alloc_bytes(total)?;
    let node = mapping.cast::<Node>();
    // SAFETY: The new mapping holds the header, the key and the contents, in that order, and
    // is not shared yet.
    let filled = unsafe {
        let key_dst = node.add(1).cast::<u8>();
        ptr::copy_nonoverlapping(source.as_ptr(), key_dst, source.len());
        fill(slice::from_raw_parts_mut(key_dst.add(source.len()), size))
    };
    let Some(complete) = filled else {
        // SAFETY: Until publication, this call owns the mapping.
        unsafe { mmap_pool::free_bytes(mapping, total) };
        return None;
    };
    // On a failed decode, release the output-sized mapping and retain only a minimal node for
    // the negative cache so damaged inputs with large declared sizes do not leak VA or pages.
    // Cap only damaged entries so valid MiniDebugInfo without `.debug_frame` stays cached.
    let is_damaged = !complete;
    if is_damaged {
        let mut cur = NEGATIVE_ENTRIES.load(Ordering::Relaxed);
        loop {
            if cur >= MAX_NEGATIVE_ENTRIES {
                // SAFETY: This call still exclusively owns `mapping`.
                unsafe { mmap_pool::free_bytes(mapping, total) };
                return None;
            }
            match NEGATIVE_ENTRIES.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }
    let (pub_mapping, pub_total, pub_len) = if complete || size == 0 {
        (mapping, total, if complete { size } else { 0 })
    } else {
        // SAFETY: This call still exclusively owns `mapping`.
        unsafe { mmap_pool::free_bytes(mapping, total) };
        let Some(neg_total) = size_of::<Node>().checked_add(source.len()) else {
            NEGATIVE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
            return None;
        };
        let Some(neg_mapping) = mmap_pool::alloc_bytes(neg_total) else {
            NEGATIVE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
            return None;
        };
        // SAFETY: `neg_mapping` is freshly allocated and exclusively owned.
        unsafe {
            let key_dst = neg_mapping.cast::<Node>().add(1).cast::<u8>();
            ptr::copy_nonoverlapping(source.as_ptr(), key_dst, source.len());
        }
        (neg_mapping, neg_total, 0)
    };
    let pub_node = pub_mapping.cast::<Node>();
    // SAFETY: The header is separate from the key and any contents.
    unsafe {
        pub_node.write(Node {
            next: head,
            kind: key.kind,
            declared_size: key.declared_size,
            source_len: source.len(),
            len: pub_len,
        });
    }
    loop {
        match HEAD.compare_exchange(head, pub_node, Ordering::AcqRel, Ordering::Acquire) {
            // SAFETY: The node is published and complete.
            Ok(_) => return Some(unsafe { Node::parts(pub_node) }.1),
            Err(new_head) => {
                if let Some(data) = find(new_head, head, key) {
                    // SAFETY: Failed publication left `pub_mapping` exclusively owned.
                    unsafe { mmap_pool::free_bytes(pub_mapping, pub_total) };
                    if is_damaged {
                        NEGATIVE_ENTRIES.fetch_sub(1, Ordering::Relaxed);
                    }
                    return Some(data);
                }
                head = new_head;
                // SAFETY: Failed publication left this node exclusively owned.
                unsafe { (*pub_node).next = head };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // One stored block with "abcd" (RFC 1950 §2.2, RFC 1951 §3.2.4).
    const STREAM: [u8; 15] = [
        0x78, 1, 1, 4, 0, !4, 0xff, b'a', b'b', b'c', b'd', 3, 0xd8, 1, 0x8b,
    ];

    #[test]
    fn decodes_once_and_rejects_damage() {
        fn section(data: &[u8], size: u64) -> CompressedSection<'_> {
            CompressedSection {
                format: Compression::Zlib,
                data,
                size,
            }
        }
        let first = contents(&section(&STREAM, 4)).unwrap();
        assert_eq!(first, b"abcd");
        assert!(ptr::eq(first, contents(&section(&STREAM, 4)).unwrap()));

        let mut damaged = STREAM;
        damaged[14] ^= 1;
        assert!(contents(&section(&damaged, 4)).is_none());
        assert!(contents(&section(&damaged, 4)).is_none());
        for size in [3, 5] {
            assert!(contents(&section(&STREAM, size)).is_none());
        }
        let mut trailing = [0; 16];
        trailing[..15].copy_from_slice(&STREAM);
        assert!(contents(&section(&trailing, 4)).is_none());
        assert!(contents(&section(&STREAM[..14], 4)).is_none());
        assert!(contents(&section(&STREAM[..13], u64::MAX)).is_none());
    }

    #[test]
    fn decodes_zstd_frames() {
        fn section(data: &[u8], size: u64) -> Option<&'static [u8]> {
            contents(&CompressedSection {
                format: Compression::Zstd,
                data,
                size,
            })
        }
        // RFC 8878 §3.1.1: a single-segment frame of four bytes with one raw block "abcd".
        const FRAME: [u8; 13] = [
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 4, 0x21, 0, 0, b'a', b'b', b'c', b'd',
        ];
        assert_eq!(section(&FRAME, 4).unwrap(), b"abcd");
        // Frames can follow each other. The second repeats one byte and has a 1 KiB window,
        // which is larger than its contents.
        let mut frames = [0; 23];
        frames[..13].copy_from_slice(&[
            0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x21, 0, 0, b'a', b'b', b'c', b'd',
        ]);
        frames[13..].copy_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x1b, 0, 0, b'x']);
        assert_eq!(section(&frames, 7).unwrap(), b"abcdxxx");

        assert!(section(&frames[..22], 7).is_none());
        assert!(section(&FRAME[..12], 4).is_none());
        for (at, value) in [
            (0, 0),    // not a frame
            (4, 0x21), // a dictionary
            (5, 3),    // less content than the block has
            (6, 0x27), // the reserved block type
        ] {
            let mut damaged = FRAME;
            damaged[at] = value;
            assert!(section(&damaged, 4).is_none(), "{at}");
        }
        // Contents of another size than the section header states.
        assert!(
            section(
                &[&FRAME[..], &[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]].concat(),
                3
            )
            .is_none()
        );
        // RFC 8878 §3.1.1.1.2: a window of 256 MiB.
        let mut window = frames;
        window[5] = 18 << 3;
        assert!(section(&window, 7).is_none());

        // Leading RFC 8878 §3.1.2 skippable frame before a valid Zstandard frame.
        let with_skip = [
            &[0x50, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, 0xde, 0xad][..],
            &FRAME,
        ]
        .concat();
        assert_eq!(section(&with_skip, 4).unwrap(), b"abcd");

        // Multi-frame stream where frame 1 has a tiny single-segment window (4 bytes) and
        // frame 2 requires a larger 1 KiB window.
        let growing = [
            &FRAME[..],
            &[0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x1b, 0, 0, b'x'],
        ]
        .concat();
        assert_eq!(section(&growing, 7).unwrap(), b"abcdxxx");

        // Cache key distinguishes declared size and format in both lookup orders.
        let keyed = [
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 4, 0x21, 0, 0, b'k', b'e', b'y', b'!',
        ];
        // Wrong size first must not hide the later valid lookup.
        assert!(section(&keyed, 3).is_none());
        assert_eq!(section(&keyed, 4).unwrap(), b"key!");
        // Valid lookup first must not satisfy a later wrong-size or wrong-format lookup.
        assert!(section(&keyed, 5).is_none());
        assert!(
            contents(&CompressedSection {
                format: Compression::Zlib,
                data: &keyed,
                size: 4,
            })
            .is_none()
        );
        // Declared size above MAX_OUTPUT (2 GiB - 1) is rejected before mapping.
        assert!(section(&keyed, MAX_OUTPUT as u64 + 1).is_none());
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = u32::MAX;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    // Valid `--check=none` XZ stream (XZ file format 1.2.1 §2.1) wrapping a bare 64-byte ELF64
    // header with no `.debug_frame`, tagged via `e_flags` so each stream is distinct.
    fn valid_empty_minidebuginfo_xz(tag: u32) -> [u8; 112] {
        let mut elf = [0u8; 64];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine = EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
        elf[48..52].copy_from_slice(&tag.to_le_bytes()); // e_flags
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize

        let mut out = [0u8; 112];
        // Stream header (--check=none).
        out[0..12].copy_from_slice(&[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 0, 0, 0xff, 0x12, 0xd9, 0x41,
        ]);
        // Block header: 12 bytes, LZMA2 8 MiB dict, no size fields.
        out[12..24].copy_from_slice(&[2, 0, 0x21, 1, 0x16, 0, 0, 0, 0x74, 0x2f, 0xe5, 0xa3]);
        // Uncompressed LZMA2 chunk with dictionary reset, followed by end-of-stream byte 0.
        out[24..27].copy_from_slice(&[0x01, 0x00, 0x3f]);
        out[27..91].copy_from_slice(&elf);
        out[91] = 0x00;
        // Index: indicator 0, 1 record, unpadded size 80 (0x50), uncompressed size 64 (0x40).
        let index = [0u8, 1, 0x50, 0x40];
        out[92..96].copy_from_slice(&index);
        out[96..100].copy_from_slice(&crc32(&index).to_le_bytes());
        // Footer: backward size (8 / 4) - 1 = 1, stream flags [0, 0], CRC32, "YZ".
        let footer_body = [1u8, 0, 0, 0, 0, 0];
        out[100..104].copy_from_slice(&crc32(&footer_body).to_le_bytes());
        out[104..110].copy_from_slice(&footer_body);
        out[110..112].copy_from_slice(b"YZ");
        out
    }

    #[test]
    fn negative_cache_is_bounded_and_valid_sections_still_decode() {
        for i in 0..(MAX_NEGATIVE_ENTRIES + 8) {
            let bad = [
                0x78, 1, 1, 4, 0, !4, 0xff, b'n', b'e', b'g', i as u8, 0, 0, 0, 0,
            ];
            assert!(
                contents(&CompressedSection {
                    format: Compression::Zlib,
                    data: &bad,
                    size: 4,
                })
                .is_none()
            );
        }
        assert_eq!(
            NEGATIVE_ENTRIES.load(Ordering::Relaxed),
            MAX_NEGATIVE_ENTRIES
        );

        // Once saturated, a fresh damaged zlib stream is rejected without being cached.
        let overflow_bad = [
            0x78, 1, 1, 4, 0, !4, 0xff, b'o', b'v', b'f', b'!', 0, 0, 0, 0,
        ];
        assert!(
            contents(&CompressedSection {
                format: Compression::Zlib,
                data: &overflow_bad,
                size: 4,
            })
            .is_none()
        );
        let overflow_key = CacheKey {
            kind: CacheKind::Zlib,
            declared_size: Some(4),
            source: &overflow_bad,
        };
        assert_eq!(
            find(HEAD.load(Ordering::Acquire), ptr::null_mut(), overflow_key),
            None
        );

        // A valid section still decodes and is cached even after negative cache saturation.
        const OK_STREAM: [u8; 15] = [
            0x78, 1, 1, 4, 0, !4, 0xff, b'o', b'k', b'!', b'!', 0x03, 0x64, 0x01, 0x1d,
        ];
        let first = contents(&CompressedSection {
            format: Compression::Zlib,
            data: &OK_STREAM,
            size: 4,
        })
        .unwrap();
        assert_eq!(first, b"ok!!");
        let second = contents(&CompressedSection {
            format: Compression::Zlib,
            data: &OK_STREAM,
            size: 4,
        })
        .unwrap();
        assert!(ptr::eq(first, second));

        // Valid empty MiniDebugInfo entries bypass the damaged-input cap and remain cached.
        for i in 0..(MAX_NEGATIVE_ENTRIES + 4) {
            let tag = [b'e', b'm', b'p', b't', i as u8];
            let key = CacheKey {
                kind: CacheKind::Embedded,
                declared_size: None,
                source: &tag,
            };
            let head = HEAD.load(Ordering::Acquire);
            assert_eq!(publish(key, 0, head, |_| Some(true)), Some(&[][..]));
            assert_eq!(
                find(HEAD.load(Ordering::Acquire), ptr::null_mut(), key),
                Some(&[][..])
            );
        }
        assert_eq!(
            NEGATIVE_ENTRIES.load(Ordering::Relaxed),
            MAX_NEGATIVE_ENTRIES
        );

        // Damaged empty MiniDebugInfo entries remain capped once NEGATIVE_ENTRIES is full.
        let bad_emb = b"bad-empty-emb";
        let bad_emb_key = CacheKey {
            kind: CacheKind::Embedded,
            declared_size: None,
            source: bad_emb,
        };
        let head = HEAD.load(Ordering::Acquire);
        assert_eq!(publish(bad_emb_key, 0, head, |_| Some(false)), None);
        assert_eq!(
            find(HEAD.load(Ordering::Acquire), ptr::null_mut(), bad_emb_key),
            None
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "clears an 8 MiB XZ dictionary")]
    fn embedded_debug_frame_caches_valid_empty_minidebuginfo_past_negative_cap() {
        for i in 0..(MAX_NEGATIVE_ENTRIES + 2) {
            let mut bad = *b"bad-xz-000";
            bad[7] = b'0' + (i / 100) as u8;
            bad[8] = b'0' + ((i / 10) % 10) as u8;
            bad[9] = b'0' + (i % 10) as u8;
            assert!(embedded_debug_frame(&bad).is_none());
        }
        assert_eq!(
            NEGATIVE_ENTRIES.load(Ordering::Relaxed),
            MAX_NEGATIVE_ENTRIES
        );
        let extra_bad = b"bad-xz-overflow";
        assert!(embedded_debug_frame(extra_bad).is_none());
        let extra_bad_key = CacheKey {
            kind: CacheKind::Embedded,
            declared_size: None,
            source: extra_bad,
        };
        assert_eq!(
            find(HEAD.load(Ordering::Acquire), ptr::null_mut(), extra_bad_key),
            None
        );

        let sample = valid_empty_minidebuginfo_xz(0);
        assert!(open_embedded_debuginfo(&sample).unwrap().elf().is_some());

        for tag in 0..(MAX_NEGATIVE_ENTRIES + 4) as u32 {
            let xz = valid_empty_minidebuginfo_xz(tag);
            assert!(embedded_debug_frame(&xz).is_none());
            let key = CacheKey {
                kind: CacheKind::Embedded,
                declared_size: None,
                source: &xz,
            };
            assert_eq!(
                find(HEAD.load(Ordering::Acquire), ptr::null_mut(), key),
                Some(&[][..]),
                "valid empty MiniDebugInfo tag={tag} was not cached"
            );
        }
        assert_eq!(
            NEGATIVE_ENTRIES.load(Ordering::Relaxed),
            MAX_NEGATIVE_ENTRIES
        );
    }
}
