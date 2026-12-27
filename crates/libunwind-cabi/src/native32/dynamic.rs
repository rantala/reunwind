// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native libunwind-dynamic(3) registration, including relocated template procedures.

use super::super::address_space;
use core::ffi::{c_int, c_void};
use core::ptr;
use reunwind_cabi_common::registry;
#[cfg(target_arch = "arm")]
use reunwind_common_arm::{
    UnwAddrSpace, UnwAddrSpacePtr, UnwDynInfo, UnwProcInfo, UnwTdepProcInfo,
};
#[cfg(target_arch = "x86")]
use reunwind_common_x86::{
    UnwAddrSpace, UnwAddrSpacePtr, UnwDynInfo, UnwProcInfo, UnwTdepProcInfo,
};
use reunwind_core::{UnwDynInfoFormat, UnwDynOperation, UnwindError};

#[unsafe(no_mangle)]
pub extern "C" fn _U_dyn_info_list_addr() -> u32 {
    registry::dyn_info_list_addr()
}

// SAFETY: A non-null descriptor and its active table remain live until cancellation.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _U_dyn_register(di: *mut UnwDynInfo) {
    // SAFETY: The caller supplies the registration lifetime.
    unsafe { registry::dyn_register(di) };
    // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): Discard cached rows
    // when a registration changes so the next step sees the current JIT table. The pinned
    // AArch64 and x86-64 unwinders can keep the cancelled row after a same-address
    // replacement until the caller explicitly flushes the cache. The Arm and i386 local
    // libraries also invalidate their cached rows on registration and cancellation.
    // With a list written by libunwind or the application, a generic library caches no
    // rows of registered procedures.
    // Why: Upstream generation validation (commit 20a192c2) was introduced for IA-64.
    // Its DWARF-based ports do not call the validation routine on this path.

    // SAFETY: The process's local space owns this synchronized cache.
    unsafe { UnwAddrSpace::cache(address_space::local_space()).flush(0, 0) };
}

// SAFETY: The caller owns a previously registered descriptor, or passes null.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _U_dyn_cancel(di: *mut UnwDynInfo) {
    // SAFETY: The caller keeps the descriptor live until cancellation returns.
    unsafe { registry::dyn_cancel(di) };
    // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): Drop rows that
    // may still describe the cancelled registration.

    // SAFETY: The process's local space owns this synchronized cache.
    unsafe { UnwAddrSpace::cache(address_space::local_space()).flush(0, 0) };
}

// SAFETY: The accessor caller provides one writable word.
pub(in super::super) unsafe extern "C" fn list_address(
    _: UnwAddrSpacePtr,
    out: *mut u32,
    _: *mut c_void,
) -> c_int {
    if out.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: out points to a writable native word.
    unsafe { out.write(_U_dyn_info_list_addr()) };
    0
}

enum Registration {
    Procedure(UnwProcInfo),
    Alias { start: u32, end: u32, template: u32 },
}

fn registered(
    di: &UnwDynInfo,
    need: c_int,
    table: impl FnOnce(&UnwDynInfo) -> Result<UnwProcInfo, UnwindError>,
) -> Result<Registration, UnwindError> {
    if di.format == UnwDynInfoFormat::Dynamic as c_int {
        // SAFETY: The reader guard keeps the active dynamic procedure and its region live.
        let proc = unsafe { di.u.pi };
        let region = proc.regions;
        // SAFETY: A linked region header is live. A zero-op region may end before op[0].
        if !region.is_null() && unsafe { (*region).op_count } != 0 {
            // SAFETY: The first operation is present in this variable-length region.
            let first = unsafe { (*region).op[0] };
            if first.tag == UnwDynOperation::Alias as i8 {
                return Ok(Registration::Alias {
                    start: di.start_ip,
                    end: di.end_ip,
                    // AAELF32 §5.5.3 tags Thumb function pointers in bit zero.
                    #[cfg(target_arch = "arm")]
                    template: first.val & !1,
                    #[cfg(target_arch = "x86")]
                    template: first.val,
                });
            }
        }
        let info = UnwProcInfo {
            start_ip: di.start_ip,
            end_ip: di.end_ip,
            gp: di.gp,
            handler: proc.handler,
            lsda: 0,
            flags: proc.flags,
            format: di.format,
            unwind_info_size: 0,
            unwind_info: if need == 0 {
                ptr::null_mut()
            } else {
                ptr::from_ref(di).cast_mut().cast()
            },
            extra: UnwTdepProcInfo::default(),
        };
        return Ok(Registration::Procedure(info));
    }
    let info = table(di)?;
    Ok(Registration::Procedure(info))
}

pub(super) fn lookup(
    ip: u32,
    need: c_int,
    table: impl FnOnce(&UnwDynInfo) -> Result<UnwProcInfo, UnwindError>,
    template_info: impl FnOnce(u32) -> Result<UnwProcInfo, UnwindError>,
) -> Result<Option<UnwProcInfo>, UnwindError> {
    // Every other step still needs the ELF tables while a writer holds the list, and a
    // signal handler cannot wait for the thread it interrupted. Treat contention as a
    // miss. The writer flushes the cache afterwards, so no row fetched now survives it.
    let Ok(entry) = registry::with_entry(ip, |di| registered(di, need, table)) else {
        return Ok(None);
    };
    match entry.transpose()? {
        Some(Registration::Procedure(info)) => Ok(Some(info)),
        Some(Registration::Alias {
            start,
            end,
            template,
        }) => {
            // The installed program-header iterator can reenter libunwind. Resolve the
            // template after releasing the registry reader lock.
            let offset = ip.checked_sub(start).ok_or(UnwindError::BadFrame)?;
            let template_ip = template.checked_add(offset).ok_or(UnwindError::BadFrame)?;
            let mut info = template_info(template_ip)?;
            if need != 0 && info.format != UnwDynInfoFormat::ArmExidx as c_int {
                // Tag the DWARF template for the evaluator. The registered
                // range can be shorter than its FDE (libunwind-dynamic(3),
                // UNW_DYN_ALIAS). Metadata still reports the alias bounds.
                info.flags |= reunwind_cabi_common::dwarf::UNW_PI_FLAG_DEBUG_ALIAS;
            }
            info.start_ip = start;
            info.end_ip = end;
            Ok(Some(info))
        }
        None => Ok(None),
    }
}
