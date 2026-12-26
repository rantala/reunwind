// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]

pub mod error;
pub mod types;

pub use error::UnwindError;
pub use types::{
    ElfDynInfo, ElfImage, UNW_PI_FLAG_DEBUG_FRAME, UNW_PI_FLAG_FIRST_TDEP_BIT, UnwCachingPolicy,
    UnwDynInfo, UnwDynInfoFormat, UnwDynInfoList, UnwDynInfoUnion, UnwDynOp, UnwDynOperation,
    UnwDynProcInfo, UnwDynRegionInfo, UnwDynRemoteTableInfo, UnwDynTableInfo, UnwInitLocal2Flags,
    UnwRegnum, UnwSaveLocType,
};
