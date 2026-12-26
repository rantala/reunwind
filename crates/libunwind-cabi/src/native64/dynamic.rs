// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native dynamic registrations and DWARF tables for JIT code.

use super::abi::{UnwAddrSpacePtr, UnwDynInfo, UnwProcInfo, UnwTdepProcInfo};
use super::{address_space, metadata};
use core::ffi::{c_int, c_void};
use core::ptr;
use reunwind_cabi_common::registry;
use reunwind_core::{UNW_PI_FLAG_DEBUG_FRAME, UnwDynInfoFormat, UnwDynOperation, UnwindError};
use reunwind_dwarf::{FdeInfo, PointerBases};
use reunwind_os_linux::local_dwarf::{LocalMemory, find_proc_fde_with_bases};

#[unsafe(no_mangle)]
pub extern "C" fn _U_dyn_info_list_addr() -> u64 {
    registry::dyn_info_list_addr()
}

// SAFETY: A non-null registration and its table data stay live until cancellation.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _U_dyn_register(di: *mut UnwDynInfo) {
    // SAFETY: Forward the registration lifetime contract.
    unsafe { registry::dyn_register(di) };
    address_space::flush_local();
}

// SAFETY: A non-null pointer identifies an active registration owned by the caller.
#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _U_dyn_cancel(di: *mut UnwDynInfo) {
    // SAFETY: The registration remains live until this function returns.
    unsafe { registry::dyn_cancel(di) };
    address_space::flush_local();
}

// SAFETY: A non-null output pointer is writable under the unw_accessors_t contract.
pub(super) unsafe extern "C" fn list_address(
    _: UnwAddrSpacePtr,
    out: *mut u64,
    _: *mut c_void,
) -> c_int {
    if out.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller provides one writable word.
    unsafe { out.write(_U_dyn_info_list_addr()) };
    0
}

pub(super) struct Registration {
    pub info: UnwProcInfo,
    pub dwarf: Option<(FdeInfo, PointerBases)>,
}

#[allow(clippy::large_enum_variant)] // Keep the copied FDE on the stack on signal-handler paths.
enum Match {
    Resolved(Registration),
    Alias { start: u64, template: u64 },
}

fn read_registration(di: &UnwDynInfo, ip: u64, need: c_int) -> Result<Match, UnwindError> {
    if di.format == UnwDynInfoFormat::Dynamic as c_int {
        // SAFETY: DYNAMIC selects pi. The registry reader holds the registration live.
        let proc = unsafe { di.u.pi };
        let region = proc.regions;
        // SAFETY: The guard keeps the variable-length region live. Read the
        // first operation only when the header says its storage is present.
        if !region.is_null() && unsafe { (*region).op_count != 0 } {
            // SAFETY: The region contains at least one operation.
            let first = unsafe { (*region).op[0] };
            if first.tag == UnwDynOperation::Alias as i8 {
                return Ok(Match::Alias {
                    start: di.start_ip,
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
            flags: proc.flags.into(),
            format: di.format,
            unwind_info_size: 0,
            unwind_info: if need == 0 {
                ptr::null_mut()
            } else {
                ptr::from_ref(di).cast_mut().cast()
            },
            extra: UnwTdepProcInfo::default(),
        };
        return Ok(Match::Resolved(Registration { info, dwarf: None }));
    }
    // SAFETY: The registration remains live under the registry read lock throughout the search.
    let (fde, base, debug_len) = unsafe { metadata::lookup_table_fde(ip, di, || Ok(LocalMemory)) }?;
    let mut info = metadata::proc_info(fde, di.gp, need)?;
    if debug_len != 0 {
        info.flags |= UNW_PI_FLAG_DEBUG_FRAME;
        if need != 0 {
            info.format = UnwDynInfoFormat::Table as c_int;
            info.gp = base;
            info.unwind_info_size = debug_len;
        }
    }
    Ok(Match::Resolved(Registration {
        info,
        dwarf: Some((fde, PointerBases::new_64(Some(base)))),
    }))
}

pub(super) fn lookup(
    ip: u64,
    need: c_int,
    hook: Option<reunwind_os_linux::phdr::RawIteratePhdrFunc>,
) -> Result<Option<Registration>, UnwindError> {
    // Every other step still needs the ELF tables while a writer holds the list, and a
    // signal handler cannot wait for the thread it interrupted. Treat contention as a
    // miss. The writer flushes the cache afterwards, so no row fetched now survives it.
    let Ok(entry) = registry::with_entry(ip, |di| read_registration(di, ip, need)) else {
        return Ok(None);
    };
    match entry.transpose()? {
        Some(Match::Resolved(value)) => Ok(Some(value)),
        Some(Match::Alias { start, template }) => {
            let delta = start.wrapping_sub(template);
            // SAFETY: Invoke the installed iterator only after releasing the registry lock.
            let (mut fde, gp, bases) =
                unsafe { find_proc_fde_with_bases(ip.wrapping_sub(delta), hook) }?;
            fde.start_ip = fde.start_ip.wrapping_add(delta);
            fde.end_ip = fde.end_ip.wrapping_add(delta);
            Ok(Some(Registration {
                info: metadata::proc_info(fde, gp, need)?,
                dwarf: Some((fde, bases)),
            }))
        }
        None => Ok(None),
    }
}
