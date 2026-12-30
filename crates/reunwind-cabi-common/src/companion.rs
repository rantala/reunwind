// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native Linux companion types from the target libunwind public headers.
use crate::abi;

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const CURSOR_WORDS: usize = 127;
#[cfg(target_arch = "aarch64")]
const CURSOR_WORDS: usize = 250;
#[cfg(target_arch = "s390x")]
const CURSOR_WORDS: usize = 384;
#[cfg(any(
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "loongarch64"
))]
const CURSOR_WORDS: usize = 4096;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "loongarch64",
    target_arch = "x86_64"
))]
pub type UnwFpreg = abi::UnwFpreg;
#[cfg(any(target_arch = "arm", target_arch = "s390x", target_arch = "riscv64"))]
pub type UnwFpreg = f64;
#[cfg(target_arch = "x86")]
pub type UnwFpreg = [u8; 16];
#[cfg(target_pointer_width = "64")]
pub type Word = u64;
#[cfg(target_pointer_width = "32")]
pub type Word = u32;
pub type UnwAccessors = abi::UnwAccessors<CURSOR_WORDS, Word, UnwFpreg>;
pub type UnwAddrSpacePtr = abi::UnwAddrSpacePtr<CURSOR_WORDS, Word, UnwFpreg>;
pub type UnwCursor = abi::UnwCursor<CURSOR_WORDS, Word>;
pub type UnwProcInfo = abi::UnwProcInfo<Word>;
pub type UnwDynInfo = reunwind_core::UnwDynInfo<Word>;
#[cfg(not(target_arch = "arm"))]
pub type UnwElfDynInfo = reunwind_core::ElfDynInfo<Word>;
// The Arm architecture table-discovery ABI appends an EHABI descriptor.
#[cfg(target_arch = "arm")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UnwElfDynInfo {
    pub ei: reunwind_core::ElfImage,
    pub di_cache: UnwDynInfo,
    pub di_debug: UnwDynInfo,
    pub di_arm: UnwDynInfo,
}

/// Fill `dst` from target memory at `addr` using only word-aligned `access_mem` calls
/// (libunwind-common.h). Sets `stopped` if the callback returns `-UNW_ESTOPUNWIND`.
///
/// # Safety
/// `read` must accept `space` and `arg` and expect word-aligned target addresses.
#[allow(irrefutable_let_patterns)] // Native unw_word_t is 32 or 64 bits.
pub unsafe fn read_aligned_bytes(
    space: UnwAddrSpacePtr,
    arg: *mut core::ffi::c_void,
    read: unsafe extern "C" fn(
        UnwAddrSpacePtr,
        Word,
        *mut Word,
        core::ffi::c_int,
        *mut core::ffi::c_void,
    ) -> core::ffi::c_int,
    addr: u64,
    mut dst: &mut [u8],
    stopped: &core::cell::Cell<bool>,
) -> bool {
    const WORD_BYTES: usize = size_of::<Word>();
    const MASK: u64 = (WORD_BYTES - 1) as u64;
    let mut cur = addr;
    while !dst.is_empty() {
        let aligned = cur & !MASK;
        let Ok(aligned_word) = Word::try_from(aligned) else {
            return false;
        };
        let mut word = 0;
        // SAFETY: `aligned_word` is word-aligned, `word` is writable, and the callback accepts
        // `space` and `arg`.
        let rc = unsafe { read(space, aligned_word, &mut word, 0, arg) };
        if rc != 0 {
            stopped.set(rc == reunwind_core::UnwindError::StopUnwind.to_c_return());
            return false;
        }
        let offset = (cur - aligned) as usize;
        let take = (WORD_BYTES - offset).min(dst.len());
        dst[..take].copy_from_slice(&word.to_ne_bytes()[offset..offset + take]);
        let Some(next) = cur.checked_add(take as u64) else {
            return dst.len() == take;
        };
        cur = next;
        dst = &mut dst[take..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::ffi::{c_int, c_void};
    use reunwind_core::UnwindError;

    #[test]
    fn read_aligned_bytes_only_requests_word_aligned_addresses_and_propagates_stop() {
        struct Mem {
            data: [u8; 24],
            stop_at: Option<Word>,
        }
        unsafe extern "C" fn read_cb(
            _: UnwAddrSpacePtr,
            addr: Word,
            out: *mut Word,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            assert_eq!(write, 0);
            assert_eq!(
                addr as usize % size_of::<Word>(),
                0,
                "unaligned addr {addr:#x}"
            );
            // SAFETY: Test passes a valid exclusive `Mem` pointer and writable `out`.
            unsafe {
                let mem = &*arg.cast::<Mem>();
                if mem.stop_at == Some(addr) {
                    return UnwindError::StopUnwind.to_c_return();
                }
                let off = addr as usize - 0x1000;
                let mut raw = [0u8; size_of::<Word>()];
                raw.copy_from_slice(&mem.data[off..off + size_of::<Word>()]);
                out.write(Word::from_ne_bytes(raw));
            }
            0
        }

        let mut mem = Mem {
            data: core::array::from_fn(|i| i as u8 + 1),
            stop_at: None,
        };
        let stopped = Cell::new(false);
        let mut out = [0u8; 11];
        // SAFETY: `mem` outlives the call and `read_cb` accepts its pointer.
        let ok = unsafe {
            read_aligned_bytes(
                core::ptr::null_mut(),
                (&raw mut mem).cast(),
                read_cb,
                0x1003,
                &mut out,
                &stopped,
            )
        };
        assert!(ok);
        assert!(!stopped.get());
        assert_eq!(out, mem.data[3..14]);

        mem.stop_at = Some(0x1000 + size_of::<Word>() as Word);
        // SAFETY: Same live test buffer.
        let ok = unsafe {
            read_aligned_bytes(
                core::ptr::null_mut(),
                (&raw mut mem).cast(),
                read_cb,
                0x1003,
                &mut out,
                &stopped,
            )
        };
        assert!(!ok);
        assert!(stopped.get());
    }
}
