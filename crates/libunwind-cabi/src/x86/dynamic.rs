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

// SAFETY: A supplied hook must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub(super) unsafe fn lookup(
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
        // SAFETY: Forwards the caller's hook.
        |template| unsafe { metadata::loaded_info(template, need, hook) },
    )
}
