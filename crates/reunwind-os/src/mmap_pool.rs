// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Direct `mmap`-backed arena allocator avoiding `malloc`/`free` on the unwind hot path.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::null_mut;

// Protection and mapping flags come from `libc` (Linux
// `uapi/asm-generic/mman-common.h`); `MAP_FAILED` is the `mmap(2)` error sentinel.

/// Allocate zero-initialized anonymous pages sufficient to hold `T` via `mmap(2)`.
///
/// Async-signal-safe and avoids calling `malloc(3)`. Returns `None` on failure or zero-sized `T`.
/// A mapping is only guaranteed 4096-byte (minimum page) alignment, so a `T` with greater
/// alignment is rejected instead of returning a misaligned pointer.
pub fn alloc_zeroed<T>() -> Option<*mut T> {
    if core::mem::align_of::<T>() > 4096 {
        return None;
    }
    alloc_bytes(size_of::<T>()).map(|p| p.cast())
}

/// Allocate a page-aligned anonymous mapping of exactly `size` bytes.
pub fn alloc_bytes(size: usize) -> Option<*mut u8> {
    if size == 0 {
        return None;
    }
    let _errno = crate::errno::ErrnoGuard::save();
    // SAFETY: `mmap` with `MAP_PRIVATE | MAP_ANONYMOUS`, `fd = -1`, `offset = 0` allocates
    // page-aligned zeroed memory; page alignment satisfies any standard Rust alignment up to 4096.
    let ptr = unsafe {
        libc::mmap(
            null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr.is_null() || ptr == libc::MAP_FAILED {
        None
    } else {
        Some(ptr.cast::<u8>())
    }
}

/// Release memory previously allocated by [`alloc_zeroed::<T>`] via `munmap(2)`.
///
/// # Safety
///
/// `ptr` must have been returned by [`alloc_zeroed::<T>`] and must not be used after this call.
pub unsafe fn free_mapped<T>(ptr: *mut T) {
    // SAFETY: The caller owns the mapping allocated for T.
    unsafe { free_bytes(ptr.cast(), size_of::<T>()) };
}

/// # Safety
/// SAFETY: The caller owns a mapping from alloc_bytes(size) and no references survive.
pub unsafe fn free_bytes(ptr: *mut u8, size: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    // SAFETY: Caller guarantees `ptr` was allocated with `alloc_zeroed::<T>()` of length `size`.
    unsafe { crate::maps::unmap_raw(ptr.cast::<c_void>(), size) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(8192))]
    #[allow(dead_code, reason = "only its alignment is exercised")]
    struct OverAligned(u8);

    #[test]
    fn overaligned_type_is_rejected() {
        assert!(alloc_zeroed::<OverAligned>().is_none());
    }

    #[test]
    fn alloc_and_free_roundtrip() {
        let p = alloc_zeroed::<[u64; 512]>().expect("mmap allocation failed");
        // SAFETY: `p` is freshly mapped zeroed memory for `[u64; 512]`.
        unsafe {
            assert_eq!((*p)[0], 0);
            assert_eq!((*p)[511], 0);
            (*p)[0] = 0x1234_5678;
            (*p)[511] = 0xdead_beef;
            assert_eq!((*p)[0], 0x1234_5678);
            assert_eq!((*p)[511], 0xdead_beef);
            free_mapped(p);
        }
    }

    #[test]
    fn failed_alloc_bytes_preserves_errno() {
        let sentinel = libc::EXDEV;
        // SAFETY: `errno::slot()` returns the calling thread's errno location.
        unsafe { *crate::errno::slot() = sentinel };
        assert!(alloc_bytes(usize::MAX).is_none());
        assert_eq!(crate::errno::errno(), sentinel);
    }
}
