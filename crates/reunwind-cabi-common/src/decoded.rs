// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Process-lifetime storage for decompressed `.debug_frame` sections, including that of
//! MiniDebugInfo.
//!
//! The ELF discovery ABI has no release callback, and Linux perf discovers the tables again
//! for every frame. Each distinct section is therefore decompressed once and kept. Only the
//! remote and explicit discovery calls come here. A local step never decompresses.

use core::sync::atomic::{AtomicPtr, Ordering};
use core::{ptr, slice};

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
use reunwind_core::UnwindError;
use reunwind_elf::ZlibSection;
use reunwind_os_linux::{maps::open_embedded_debuginfo, mmap_pool};

/// Followed in the same mapping by the compressed bytes and the contents. Damaged input has no
/// contents, so that it is not decompressed again.
struct Node {
    next: *mut Node,
    source_len: usize,
    len: usize,
}

static HEAD: AtomicPtr<Node> = AtomicPtr::new(ptr::null_mut());

/// The most that one byte of a DEFLATE stream can expand to: a match copies up to 258 bytes and
/// takes at least two bits (RFC 1951 §3.2.5).
const MAX_RATIO: usize = 258 * 4;

impl Node {
    // SAFETY: `node` heads a published mapping, which is immutable and never unmapped.
    unsafe fn parts(node: *const Self) -> (&'static [u8], &'static [u8]) {
        // SAFETY: The two extents follow the header in the mapping.
        unsafe {
            let source = node.add(1).cast::<u8>();
            let data = source.add((*node).source_len);
            (
                slice::from_raw_parts(source, (*node).source_len),
                slice::from_raw_parts(data, (*node).len),
            )
        }
    }
}

/// Find the contents decoded from `source` in the nodes from `head` up to `end`.
fn find(head: *mut Node, end: *mut Node, source: &[u8]) -> Option<&'static [u8]> {
    let mut node = head;
    while node != end && !node.is_null() {
        // SAFETY: Every node reachable from the published head stays valid.
        let (key, data) = unsafe { Node::parts(node) };
        if key == source {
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
    let (status, _, written) = decompress(decoder, source, out, 0, flags);
    // SAFETY: The decoder owns no other storage and is not used again.
    unsafe { mmap_pool::free_mapped(state) };
    Some(status == TINFLStatus::Done && written == out.len())
}

/// Return the contents of a compressed section, or `None` if it is damaged.
pub(crate) fn contents(section: &ZlibSection<'_>) -> Option<&'static [u8]> {
    let source = section.data;
    cached(source, |head| {
        let size = usize::try_from(section.size).ok()?;
        if size > source.len().saturating_mul(MAX_RATIO) {
            return None;
        }
        publish(source, size, head, |out| inflate(source, out))
    })
}

/// Return the `.debug_frame` in the MiniDebugInfo `stream`, or `None` if there is none.
pub(crate) fn embedded_debug_frame(stream: &[u8]) -> Option<&'static [u8]> {
    cached(stream, |head| {
        let file = match open_embedded_debuginfo(stream) {
            Ok(file) => Some(file),
            Err(UnwindError::NoMem) => return None,
            Err(_) => None,
        };
        let frame = file
            .as_ref()
            .and_then(crate::debug_frame::section)
            .unwrap_or(&[]);
        publish(stream, frame.len(), head, |out| {
            out.copy_from_slice(frame);
            Some(true)
        })
    })
}

fn cached(
    source: &[u8],
    decode: impl FnOnce(*mut Node) -> Option<&'static [u8]>,
) -> Option<&'static [u8]> {
    if source.is_empty() {
        return None;
    }
    let head = HEAD.load(Ordering::Acquire);
    let data = match find(head, ptr::null_mut(), source) {
        Some(data) => data,
        None => decode(head)?,
    };
    (!data.is_empty()).then_some(data)
}

/// Keep `size` bytes that `fill` writes under the key `source`, unless another thread has done
/// so. `fill` returns whether the source is intact, or `None` if it had no memory to find out.
fn publish(
    source: &[u8],
    size: usize,
    mut head: *mut Node,
    fill: impl FnOnce(&mut [u8]) -> Option<bool>,
) -> Option<&'static [u8]> {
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
        let key = node.add(1).cast::<u8>();
        ptr::copy_nonoverlapping(source.as_ptr(), key, source.len());
        fill(slice::from_raw_parts_mut(key.add(source.len()), size))
    };
    // SAFETY: Until publication, this call owns the mapping.
    let discard = || unsafe { mmap_pool::free_bytes(mapping, total) };
    let Some(complete) = filled else {
        discard();
        return None;
    };
    // SAFETY: The header is separate from the key and the contents.
    unsafe {
        node.write(Node {
            next: head,
            source_len: source.len(),
            len: if complete { size } else { 0 },
        });
    }
    loop {
        match HEAD.compare_exchange(head, node, Ordering::AcqRel, Ordering::Acquire) {
            // SAFETY: The node is published and complete.
            Ok(_) => return Some(unsafe { Node::parts(node) }.1),
            Err(new_head) => {
                if let Some(data) = find(new_head, head, source) {
                    discard();
                    return Some(data);
                }
                head = new_head;
                // SAFETY: Failed publication left this node exclusively owned.
                unsafe { (*node).next = head };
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
        fn section(data: &[u8], size: u64) -> ZlibSection<'_> {
            ZlibSection { data, size }
        }
        let first = contents(&section(&STREAM, 4)).unwrap();
        assert_eq!(first, b"abcd");
        assert!(ptr::eq(first, contents(&section(&STREAM, 4)).unwrap()));

        let mut damaged = STREAM;
        damaged[14] ^= 1;
        assert!(contents(&section(&damaged, 4)).is_none());
        assert!(contents(&section(&damaged, 4)).is_none());
        // Contents of another size than the header states.
        for (index, size) in [3, 5].into_iter().enumerate() {
            let mut stream = [0; 16];
            stream[..15].copy_from_slice(&STREAM);
            stream[15] = index as u8;
            assert!(contents(&section(&stream, size)).is_none());
        }
        assert!(contents(&section(&STREAM[..14], 4)).is_none());
        assert!(contents(&section(&STREAM[..13], u64::MAX)).is_none());
    }
}
