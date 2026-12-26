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
