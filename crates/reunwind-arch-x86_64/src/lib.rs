// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub mod abi;
mod companion;
#[cfg_attr(target_os = "freebsd", path = "context/freebsd.rs")]
#[cfg_attr(not(target_os = "freebsd"), path = "context/linux.rs")]
mod context;
pub mod fallback;
pub mod local;
pub mod regs;
pub mod remote;

pub use abi::{
    UNW_TDEP_CURSOR_LEN, UNW_TDEP_NUM_EH_REGS, UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr,
    UnwCursor, UnwDynInfo, UnwDynInfoList, UnwElfDynInfo, UnwFpreg, UnwIteratePhdrCallback,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwSword,
    UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};
pub use regs::{X86_64Regnum, is_fpreg, regname_cstr, regname_ptr};
pub use remote::RsCache;
pub use reunwind_cabi_common::cache::FastTraceCache;

pub use reunwind_core::{ByteOrder, UnwindError};
