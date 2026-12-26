// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]

pub mod abi;
pub mod fallback;
pub mod regs;

pub use abi::{
    UNW_TDEP_CURSOR_LEN, UNW_TDEP_NUM_EH_REGS, UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr,
    UnwCursor, UnwDynInfo, UnwDynInfoList, UnwElfDynInfo, UnwFpreg, UnwIteratePhdrCallback,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwSword,
    UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};
pub use regs::{X86_64Regnum, is_fpreg, regname_cstr, regname_ptr};

pub use reunwind_core::{ByteOrder, UnwindError};
