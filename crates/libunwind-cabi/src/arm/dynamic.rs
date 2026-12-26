// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{metadata, tables};
use core::ffi::c_int;
use reunwind_common_arm::UnwProcInfo;
use reunwind_core::{UnwDynInfoFormat, UnwindError};
use reunwind_os_linux::{mem_validate::LocalMemory, phdr::RawIteratePhdrFunc};

#[path = "../native32/dynamic.rs"]
mod registration;
pub(super) use registration::list_address;

// SAFETY: A supplied hook must honor dl_iterate_phdr(3)'s callback and lifetime contract.
pub(super) unsafe fn lookup(
    ip: u32,
    need: c_int,
    methods: c_int,
    hook: Option<RawIteratePhdrFunc>,
) -> Result<Option<UnwProcInfo>, UnwindError> {
    registration::lookup(
        ip,
        need,
        |di| {
            if di.format == UnwDynInfoFormat::ArmExidx as c_int {
                // SAFETY: The Arm EXIDX tag selects the remote table union member.
                let table = unsafe { di.u.rti };
                tables::exidx_info(
                    &LocalMemory,
                    ip,
                    di.start_ip,
                    di.end_ip,
                    table.table_data,
                    table.table_len,
                    need,
                )
            } else {
                // SAFETY: The registry guard keeps the complete table live during lookup.
                unsafe { metadata::table_info(di, ip, need, || Ok(LocalMemory)) }
            }
        },
        // SAFETY: Forwards the caller's hook.
        |template| unsafe { metadata::loaded_info(template, need, methods, hook) },
    )
}
