// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Exact x86-64 C ABI layouts matching libunwind HEAD.

use core::ffi::c_int;

pub use reunwind_cabi_common::abi::{
    DlPhdrInfo, UnwDynInfo, UnwDynInfoList, UnwElfDynInfo, UnwFpreg, UnwIteratePhdrCallback,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwSword,
    UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};

/// Number of `unw_word_t` words reserved in `unw_cursor_t` on x86-64
/// (`UNW_TDEP_CURSOR_LEN = 127`, `libunwind` 1.11 x86-64 binary ABI).
pub const UNW_TDEP_CURSOR_LEN: usize = 127;

/// Number of exception-handler argument registers (`UNW_TDEP_NUM_EH_REGS = 2`: `%rax`, `%rdx`;
/// AMD64 psABI v1.0 §3.6.2 & Itanium C++ EH ABI).
pub const UNW_TDEP_NUM_EH_REGS: c_int = 2;

pub type UnwAccessors = reunwind_cabi_common::abi::UnwAccessors<UNW_TDEP_CURSOR_LEN>;
pub type UnwAddrSpace = reunwind_cabi_common::abi::UnwAddrSpace<UNW_TDEP_CURSOR_LEN>;
pub type UnwAddrSpacePtr = reunwind_cabi_common::abi::UnwAddrSpacePtr<UNW_TDEP_CURSOR_LEN>;
pub type UnwCursor = reunwind_cabi_common::abi::UnwCursor<UNW_TDEP_CURSOR_LEN>;

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn x86_64_abi_layouts() {
        assert_eq!(size_of::<UnwCursor>(), 127 * 8);
        assert_eq!(align_of::<UnwCursor>(), 8);

        assert_eq!(size_of::<UnwFpreg>(), 16);
        assert_eq!(align_of::<UnwFpreg>(), 16);

        assert_eq!(size_of::<UnwProcInfo>(), 72);
        assert_eq!(align_of::<UnwProcInfo>(), 8);
        assert_eq!(offset_of!(UnwProcInfo, format), 48);
        assert_eq!(offset_of!(UnwProcInfo, unwind_info_size), 52);
        assert_eq!(offset_of!(UnwProcInfo, unwind_info), 56);
        assert_eq!(offset_of!(UnwProcInfo, extra), 64);

        assert_eq!(size_of::<UnwSaveLoc>(), 24);
        assert_eq!(align_of::<UnwSaveLoc>(), 8);
        assert_eq!(offset_of!(UnwSaveLoc, u), 8);
        assert_eq!(offset_of!(UnwSaveLoc, extra), 16);

        assert_eq!(size_of::<UnwAccessors>(), 11 * 8);
        assert_eq!(align_of::<UnwAccessors>(), 8);

        assert_eq!(size_of::<UnwDynInfo>(), 80);
        assert_eq!(align_of::<UnwDynInfo>(), 8);
    }
}
