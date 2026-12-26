// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::metadata;
use core::ffi::c_int;
use reunwind_common_x86::UnwProcInfo;
use reunwind_core::UnwindError;
use reunwind_os_linux::{mem_validate::LocalMemory, phdr::RawIteratePhdrFunc};

#[path = "../native32/dynamic.rs"]
mod registration;
pub(super) use registration::list_address;

pub(super) fn lookup(
    ip: u32,
    need: c_int,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<Option<UnwProcInfo>, UnwindError> {
    registration::lookup(
        ip,
        need,
        |di| {
            // SAFETY: The registry holds a reader guard throughout the table search.
            unsafe { metadata::table_info(di, ip, need, || Ok(LocalMemory)) }
        },
        |template| metadata::loaded_info(template, need, hook),
    )
}
