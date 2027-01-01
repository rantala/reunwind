// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Arm cursors stored in the four-byte-aligned public C buffer.
//!
//! Initialize writable [`UnwCursor`] storage with [`init_remote`] or, on a
//! native target, `init_local`. Subsequent operations require a cursor from
//! this backend and a live address space with its original accessor argument.
//! Libunwind errors are returned as negative C integers.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::{
    CFA, D0, D31, UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo,
    UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
    fp_accessor_reg,
};
use reunwind_arch_arm::ehabi::IndexEntry;
use reunwind_arch_arm::{Cursor, PC, SP};
use reunwind_cabi_common::abi;
use reunwind_cabi_common::addr_space::{
    self, accessor_result, fp_rule_error, lookup_error, register_error,
};
use reunwind_cabi_common::dwarf;
use reunwind_core::{MemoryAccess, UnwDynInfoFormat, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader, evaluate_cfi};

use super::tables::TargetMemory;
use super::{METHOD_DWARF, METHOD_EXIDX, METHOD_LR};

const CURSOR_MAGIC: u32 = u32::from_le_bytes(*b"RUAR");
const EXIDX_FORMAT: c_int = UnwDynInfoFormat::ArmExidx as c_int;

#[derive(Debug, Clone, Copy)]
struct Target {
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
}

impl Target {
    fn accessors(self) -> UnwAccessors {
        if self.as_ptr.is_null() {
            return UnwAccessors::empty();
        }
        // SAFETY: The caller's address space outlives the cursor.
        unsafe { (*self.as_ptr).accessors }
    }

    fn memory(self) -> Result<TargetMemory, UnwindError> {
        // SAFETY: The caller keeps this address space and callback argument alive.
        unsafe { TargetMemory::from_addr_space(self.as_ptr, self.arg) }
    }

    fn register(self, reg: c_int, value: &mut UnwWord, write: c_int) -> c_int {
        let Some(access) = self.accessors().access_reg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: Invokes the caller's callback with a valid word pointer.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    // SAFETY: value points to live long double storage for the requested direction.
    unsafe fn fpreg(self, reg: c_int, value: *mut UnwFpreg, write: c_int) -> c_int {
        if !(D0..=D31).contains(&reg) {
            return UnwindError::BadReg.to_c_return();
        }
        // DEVIATION(arm-upper-vfp, AAPCS32 §6.1.2.1): Use the public
        // D16-D31 numbers for providers with the optional upper bank.
        // Why: libunwind (commit 80cf9885) exposes only D0-D15 via legacy
        // S-slot aliases. Linux NT_ARM_VFP can also restore D16-D31.
        let remote_reg = fp_accessor_reg(reg).unwrap_or(reg);
        #[cfg(target_arch = "arm")]
        // SAFETY: The address-space handle outlives all cursor accesses.
        let reg = if unsafe { (*self.as_ptr).is_local } {
            reg
        } else {
            remote_reg
        };
        #[cfg(not(target_arch = "arm"))]
        let reg = remote_reg;
        let Some(access) = self.accessors().access_fpreg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The caller supplies long double storage for the requested direction.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    fn registered(self, ip: UnwWord, need: c_int) -> Result<Option<UnwProcInfo>, UnwindError> {
        // SAFETY: The cursor keeps the address space and argument live.
        // The Arm search uses target memory for both EXIDX and DWARF.
        unsafe {
            dwarf::remote_proc_info(
                self.as_ptr,
                ip,
                need,
                self.arg,
                super::tables::search_unwind_table,
            )
        }
    }

    fn with_proc_info<R>(
        self,
        ip: UnwWord,
        need: c_int,
        registered: Option<UnwProcInfo>,
        action: impl FnOnce(&UnwProcInfo) -> Result<R, UnwindError>,
    ) -> Result<R, UnwindError> {
        if let Some(info) = registered {
            return action(&info);
        }
        let accessors = self.accessors();
        let find = accessors.find_proc_info.ok_or(UnwindError::NoInfo)?;
        let mut pi = UnwProcInfo {
            start_ip: 0,
            end_ip: 0,
            lsda: 0,
            handler: 0,
            gp: 0,
            flags: 0,
            format: 0,
            unwind_info_size: 0,
            unwind_info: ptr::null_mut(),
            extra: UnwTdepProcInfo::default(),
        };
        // SAFETY: The callback receives its own argument and a writable procedure record.
        let rc = unsafe { find(self.as_ptr, ip, &mut pi, need, self.arg) };
        if rc != 0 {
            return Err(lookup_error(rc));
        }
        let result = action(&pi);
        // DEVIATION(arm-metadata-storage, unw_create_addr_space man page): Pair
        // each successful unwind storage request with a release after use.
        // Why: libunwind's Arm cursor (commit 80cf9885) can retain EXIDX
        // storage across queries without calling the release callback.
        if need != 0
            && let Some(put) = accessors.put_unwind_info
        {
            // SAFETY: The record came from a successful lookup on this address space.
            unsafe { put(self.as_ptr, &mut pi, self.arg) };
        }
        result
    }
}

impl RegisterReader for Target {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        let reg = c_int::try_from(reg).map_err(|_| UnwindError::BadReg)?;
        if (D0..=D31).contains(&reg) {
            let mut fp = UnwFpreg::default();
            // SAFETY: The FP accessor receives writable long double storage.
            let rc = unsafe { self.fpreg(reg, &mut fp, 0) };
            accessor_result(rc).map_err(fp_rule_error)?;
            // A DWARF word rule reads the raw Arm payload from the start of the buffer,
            // using the same layout as a D register saved in memory.
            #[cfg(target_arch = "arm")]
            return Ok(fp.to_bits());
            #[cfg(target_arch = "x86_64")]
            {
                let mut bytes = [0; size_of::<u64>()];
                bytes.copy_from_slice(&fp.0[..size_of::<u64>()]);
                return Ok(u64::from_le_bytes(bytes));
            }
        }
        let mut value = 0;
        match self.register(reg, &mut value, 0) {
            0 => Ok(u64::from(value)),
            rc => Err(register_error(rc)),
        }
    }
}

/// Private cursor storage used by the local backtrace collector.
#[derive(Debug)]
#[repr(C)]
pub struct RemoteCursor {
    magic: u32,
    frame: Cursor,
    target: Target,
    #[cfg(target_arch = "arm")]
    local: Option<LocalContext>,
}

#[cfg(target_arch = "arm")]
#[derive(Debug, Clone, Copy)]
struct LocalContext {
    core: u64,
    generic: bool,
    /// True only when the cursor started from a plain `unw_context_t` (`flags == 0`),
    /// independently of whether `signal` is later set or cleared during stepping.
    captured: bool,
    signal: Option<reunwind_arch_arm::signal::SignalContext>,
}

const _: () = assert!(size_of::<RemoteCursor>() <= size_of::<UnwCursor>());

impl RemoteCursor {
    /// SAFETY: The caller supplies an initialized unw_cursor_t and keeps
    /// the target and callback argument live while the copy is in use.
    unsafe fn load(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::ClaimedOwned<Self>, UnwindError> {
        if cursor.is_null() || !cursor.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        // SAFETY: The marker is the first field of the initialized C cursor storage.
        if unsafe { cursor.cast::<u32>().read() } != CURSOR_MAGIC {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: init_remote initialized this value. The C buffer can be only 4-byte aligned.
        let loaded = unsafe { cursor.cast::<Self>().read_unaligned() };
        if loaded.target.as_ptr.is_null() || !loaded.target.as_ptr.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        Ok(reunwind_cabi_common::cursor_claim::ClaimedOwned::new(
            loaded, claim,
        ))
    }

    /// SAFETY: The caller meets load's requirements and grants exclusive
    /// access to the cursor through the update and write back.
    unsafe fn update(cursor: *mut UnwCursor, action: impl FnOnce(&mut Self) -> c_int) -> c_int {
        // SAFETY: The buffer is initialized for this operation.
        let mut loaded = match unsafe { Self::load(cursor) } {
            Ok(state) => state,
            Err(e) => return e.to_c_return(),
        };
        let rc = action(&mut loaded);
        let (state, claim) = loaded.into_parts();
        // SAFETY: The C buffer has enough space for state and may be only 4-byte aligned.
        unsafe { cursor.cast::<Self>().write_unaligned(state) };
        drop(claim);
        rc
    }

    fn lookup_ip(&self) -> UnwWord {
        // DEVIATION(arm-exidx-return-ip, DWARF 5 §6.4.4): Look up the
        // call site after an EXIDX step too, including a tagged Thumb LR.
        // Cursor name and ELF filename queries use the same call site.
        // Why: libunwind (commit 80cf9885) can select the next function's
        // recipe when a call ends its caller (EHABI32 §6).
        if self.frame.is_activation() {
            self.frame.pc() as UnwWord
        } else {
            self.frame.lookup_ip() as UnwWord
        }
    }

    fn get_reg(&self, reg: c_int) -> Result<UnwWord, UnwindError> {
        match reg {
            x if x == PC as c_int => Ok(self.frame.pc() as UnwWord),
            x if x == SP as c_int || x == CFA => Ok(self.frame.sp() as UnwWord),
            _ => match self.frame.location(reg as u64) {
                RegisterLocation::Val(value) => Ok(value as UnwWord),
                RegisterLocation::Reg(reg) => {
                    self.target.read_dwarf_reg(reg as u64).map(|v| v as UnwWord)
                }
                RegisterLocation::Mem(address) => self.target.memory()?.read_u32(address),
                RegisterLocation::Null => Err(UnwindError::BadReg),
            },
        }
    }

    fn fpreg_location(&self, reg: c_int) -> Option<RegisterLocation> {
        if !(D0..=D31).contains(&reg) {
            return Some(RegisterLocation::Null);
        }
        self.frame.vfp_location(reg as u64)
    }

    /// The error for a D register that only the plain `unw_getcontext` capture holds.
    #[cfg(target_arch = "arm")]
    fn unlisted_capture(&self, reg: c_int) -> Option<UnwindError> {
        let local = self.local?;
        match self.fpreg_location(reg) {
            // DEVIATION(arm-vfp-register-source, DWARF 5 §6.4.1): An explicit rule can name
            // another captured register, whose slot then holds the caller's value.
            Some(RegisterLocation::Reg(source)) if source == reg => {}
            _ => return None,
        }
        // The pinned native ABI has no cursor-visible register save for D0–D15
        // in a plain unw_getcontext capture. Direct accessors can read those slots.
        Some(if !local.generic && (D0..D0 + 16).contains(&reg) {
            UnwindError::Unspecified
        } else {
            UnwindError::BadReg
        })
    }

    // SAFETY: value must point to a writable C floating-point register.
    unsafe fn read_fpreg(
        &self,
        reg: c_int,
        location: Option<RegisterLocation>,
        value: *mut UnwFpreg,
    ) -> c_int {
        match location {
            Some(RegisterLocation::Reg(reg)) => {
                // SAFETY: The caller supplies writable long double storage for the callback.
                accessor_result(unsafe { self.target.fpreg(reg, value, 0) })
                    .map_or_else(UnwindError::to_c_return, |()| 0)
            }
            Some(RegisterLocation::Null) => UnwindError::BadReg.to_c_return(),
            _ => match self
                .target
                .memory()
                .and_then(|memory| self.frame.read_reg(reg as u64, &memory, &self.target))
            {
                Ok(bits) => {
                    // Arm VFP registers are 64 bits (AAPCS32 §6.1.2.1). The foreign libunwind
                    // accessor ABI writes those bits into the first two target words of the
                    // caller's host long double buffer.
                    // SAFETY: The output buffer has at least eight writable bytes.
                    unsafe { value.cast::<u64>().write_unaligned(bits.to_le()) };
                    0
                }
                Err(e) => e.to_c_return(),
            },
        }
    }

    fn install_registers(&self) -> Result<(), UnwindError> {
        // DEVIATION(resume-zero-ip, unw_resume man page): As on AArch64.
        // Remote accessors such as ptrace report a Thumb PC without bit 0
        // (see docs/intended-behaviour.md).
        if self.frame.pc() & !1 == 0 {
            return Err(UnwindError::InvalidIp);
        }
        // unw_resume(3): snapshot all sources before overwriting any target
        // register. DW_CFA_register can make one register depend on another.
        let mut core = [None; PC as usize + 1];
        for (i, slot) in core.iter_mut().enumerate() {
            if i as u64 != PC && i as u64 != SP {
                match self.frame.location(i as u64) {
                    RegisterLocation::Null => continue,
                    RegisterLocation::Reg(src) if src == i as c_int => continue,
                    _ => {}
                }
            }
            *slot = Some(self.get_reg(i as c_int)?);
        }

        let mut doubles = [None; (D31 - D0 + 1) as usize];
        for (i, slot) in doubles.iter_mut().enumerate() {
            let reg = D0 + i as c_int;
            let location = self.fpreg_location(reg);
            match location {
                Some(RegisterLocation::Null) => continue,
                Some(RegisterLocation::Reg(src)) if src == reg => continue,
                _ => {}
            }
            // DEVIATION(remote-resume-errors, unw_resume man page): A value that
            // cannot be installed fails the resume.
            if self.target.accessors().access_fpreg.is_none() {
                return Err(UnwindError::BadReg);
            }
            // AAPCS32 §6.1.2.1: D16-D31 are optional. Keep the
            // probe separate so its bytes cannot leak into a saved
            // double in the wider host long double buffer.
            if fp_accessor_reg(reg).is_none() {
                let mut probe = UnwFpreg::default();
                // SAFETY: Probe the live target with a full host register.
                let rc = unsafe { self.target.fpreg(reg, &mut probe, 0) };
                if rc == UnwindError::BadReg.to_c_return() {
                    continue;
                }
                accessor_result(rc)?;
            }
            let value = slot.insert(UnwFpreg::default());
            // SAFETY: Each value has space for the entire C register.
            accessor_result(unsafe { self.read_fpreg(reg, location, value) })?;
        }
        for (i, slot) in doubles.iter_mut().enumerate() {
            if let Some(value) = slot {
                // SAFETY: All sources were read before any target writes.
                accessor_result(unsafe { self.target.fpreg(D0 + i as c_int, value, 1) })?;
            }
        }
        for (i, slot) in core.into_iter().enumerate() {
            if let Some(mut value) = slot {
                accessor_result(self.target.register(i as c_int, &mut value, 1))?;
            }
        }
        Ok(())
    }

    fn set_reg(&mut self, reg: c_int, mut value: UnwWord) -> c_int {
        if reg == SP as c_int || reg == CFA {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if reg == PC as c_int {
            self.frame.set_pc(value);
            return 0;
        }
        let target = self.target;
        match self.frame.location(reg as u64) {
            RegisterLocation::Reg(reg) => target.register(reg, &mut value, 1),
            RegisterLocation::Mem(address) => target
                .memory()
                .map_or_else(UnwindError::to_c_return, |memory| {
                    memory.write_word(address, value)
                }),
            RegisterLocation::Val(_) => UnwindError::ReadOnlyReg.to_c_return(),
            RegisterLocation::Null => UnwindError::BadReg.to_c_return(),
        }
    }

    fn apply_exidx(
        &mut self,
        addr: u64,
        memory: &TargetMemory,
        method: c_int,
    ) -> Result<bool, UnwindError> {
        // The callback already selected an EXIDX entry, including when a JIT
        // alias refers to a template on the other side of the address space.
        let entry = IndexEntry::at(memory, addr)?;
        if let Some(stepped) = self
            .frame
            .apply_exidx_entry(&entry, memory, memory, &self.target)?
        {
            return Ok(stepped);
        }
        if method & METHOD_LR != 0 {
            return self.frame.step_link_register(memory, &self.target);
        }
        // DEVIATION(arm-exidx-only-stop, EHABI32 §6): With UNW_ARM_METHOD_LR
        // clear, EXIDX_CANTUNWIND and the 0x80 0x00 "Refuse to unwind"
        // instruction (EHABI32 §10.3) end the walk and leave IP and SP
        // unchanged. Pinned libunwind treats CANTUNWIND as -UNW_ESTOPUNWIND
        // and then installs a nonzero LR without testing UNW_ARM_METHOD_LR,
        // so unw_step returns 1. "Refuse to unwind" is a decode failure
        // whether or not UNW_ARM_METHOD_LR is set, so the pin neither ends
        // the stack nor uses LR. Interop impact: an EXIDX-only walk stops at
        // a CANTUNWIND frame here and, with METHOD_LR, recovers the caller
        // from a "Refuse to unwind" frame; the pin reports the LR caller or
        // fails the step.
        // Why: commit 3f7ab0b7 added UNW_ARM_METHOD_LR and accepted it from
        // UNW_ARM_UNWIND_METHOD, but unw_step never tests the bit. commit
        // ed07f2b7 still consumes LR after every -UNW_ESTOPUNWIND from the
        // EXIDX step. EHABI32 §6 defines index word 0x1 as a function that
        // cannot be unwound.
        Ok(false)
    }

    fn apply_dwarf(
        &mut self,
        row: &CfiRegState,
        expressions: Option<&dyn MemoryAccess>,
    ) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        let cfi_memory = expressions.unwrap_or(&memory);
        let stepped = self.frame.step_dwarf(row, cfi_memory, &memory, &target)?;
        // A signal CIE describes another interruption but supplies no
        // Linux ucontext for it. Never replay a younger frame's mask.
        #[cfg(target_arch = "arm")]
        if stepped
            && row.is_signal_frame
            && let Some(local) = &mut self.local
        {
            local.signal = None;
        }
        Ok(stepped)
    }

    fn try_step(&mut self, method: &AtomicI32) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        let method = method.load(Ordering::Relaxed);
        if (self.frame.pc() & !1) == 0 {
            if !self.frame.is_activation() {
                return Ok(false);
            }
            // DEVIATION(null-call-recovery, unw_step man page): Recover an
            // interrupted zero PC from LR on both local and remote Arm cursors.
            return if method & METHOD_LR != 0 {
                self.frame.step_link_register(&memory, &target)
            } else {
                Ok(false)
            };
        }
        if let Some(signal) = self.frame.try_signal_context(&memory)? {
            let stepped = self.frame.step_signal_context(&memory, signal)?;
            #[cfg(target_arch = "arm")]
            if let Some(local) = &mut self.local {
                local.signal = Some(signal);
            }
            return Ok(stepped);
        }
        let ip = self.lookup_ip();
        // The provider selects an FDE at ip, but DWARF 5 §6.4 selects the
        // row at the call site for a return and at the PC for a sample.
        // For activations the row IP strips the Thumb tag, otherwise
        // it equals ip. Include that distinction and the enabled methods
        // so enabling EXIDX takes precedence over a cached DWARF row.
        let row_ip = self.frame.lookup_ip();
        let methods = method & (METHOD_DWARF | METHOD_EXIDX | METHOD_LR);
        let mode = (methods as u64) << 1 | u64::from(self.frame.is_activation());
        let cache_key = (mode << UnwWord::BITS) | u64::from(ip);
        // SAFETY: The cursor's address space is live. These fields only use atomic or shard-locked
        // mutation and are shared with other cursors.
        let (policy, cache, cache_target) = unsafe {
            (
                &(*target.as_ptr).caching_policy,
                crate::UnwAddrSpace::cache(target.as_ptr),
                (*target.as_ptr).cache_target(target.arg),
            )
        };
        #[allow(unused_mut, reason = "only a native local cursor shares the list")]
        let mut skip_registered = false;
        #[cfg(target_arch = "arm")]
        if self.local.is_some() {
            // The generic library's local cache shares the base library's JIT list.
            unsafe extern "C" {
                fn _U_dyn_info_list_addr() -> u32;
            }
            // SAFETY: The public registry head has process lifetime.
            let list =
                unsafe { _U_dyn_info_list_addr() as *const reunwind_core::UnwDynInfoList<u32> };
            if !list.is_null() {
                // SAFETY: Non-null list points to the process-lifetime registry header.
                let (state, seen) = unsafe {
                    (
                        reunwind_cabi_common::registry::DynListState::shared(list),
                        &(*target.as_ptr).dyn_list_key,
                    )
                };
                // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): Invalidate
                // cached DWARF rows when the shared JIT list changes.
                cache.sync_dyn_list(seen, state);
                skip_registered = state.cancels_silently();
            }
        }
        let context = cache.lookup_context(policy, cache_target);
        let registration = target.registered(ip, 1)?;
        let registered = registration.is_some();
        let context = context.filter(|_| !registered);
        if method & METHOD_DWARF != 0
            && let Some((_, tag)) = context
            && let Some((metadata, row)) = cache.get_for_thread(cache_key, tag)
        {
            dwarf::frame_source(false, &metadata).note();
            return self.apply_dwarf(&row, None);
        }

        // Look before the provider does. An entry that it finds and this
        // check misses is linked in between, which moves the list head.
        let covered = if skip_registered {
            // SAFETY: The cursor keeps the address space and argument live.
            unsafe { dwarf::local_list_covers(target.as_ptr, target.arg, ip) }?
        } else {
            false
        };
        let context = context.filter(|_| !covered);
        // The outer result describes lookup and row selection. Keep the
        // actual step in an inner result, just like the cache-hit path:
        // NoInfo reading a saved register is not a missing unwind recipe.
        let result = target.with_proc_info(ip, 1, registration, |pi| {
            if pi.format == EXIDX_FORMAT && method & METHOD_EXIDX != 0 {
                if pi.unwind_info.is_null() {
                    return Err(UnwindError::NoInfo);
                }
                return Ok(self.apply_exidx(pi.unwind_info as usize as u64, &memory, method));
            }
            if method & METHOD_DWARF == 0 {
                return Err(UnwindError::NoInfo);
            }
            // DEVIATION(arm-remote-dwarf-step, DWARF 5 §6.4): Evaluate a callback-provided Arm
            // DWARF FDE with 32-bit addresses. The pinned foreign libunwind produces procedure
            // info but stops with no caller on DWARF-only remote recordings.
            // Why: Arm's EXIDX-first stepping (commit 4d779f55) and its fallback from DWARF
            // without a personality routine (commit 2ac7faad) leave those callchains truncated.
            //
            // SAFETY: with_proc_info keeps the FDE live until this callback returns.
            unsafe {
                dwarf::eval_proc_info_fde(target.as_ptr, target.arg, pi, |mem, fde, bases| {
                    let lookup_ip = if row_ip < fde.start_ip {
                        u64::from(ip)
                    } else {
                        row_ip
                    };
                    let row = evaluate_cfi(mem, fde, lookup_ip, bases)?;
                    let metadata = abi::UnwProcInfo {
                        start_ip: u64::from(pi.start_ip),
                        end_ip: u64::from(pi.end_ip),
                        lsda: 0,
                        handler: 0,
                        gp: 0,
                        flags: pi.flags.into(),
                        format: pi.format,
                        unwind_info_size: 0,
                        unwind_info: ptr::null_mut(),
                        extra: UnwTdepProcInfo::default(),
                    };
                    dwarf::frame_source(registered, &metadata).note();
                    if let Some((epoch, tag)) = context {
                        cache.insert_for_thread(epoch, cache_key, tag, &metadata, &row);
                    }
                    Ok(self.apply_dwarf(&row, Some(mem)))
                })
            }
        });
        match result {
            Ok(step) => step,
            #[cfg(target_arch = "arm")]
            Err(UnwindError::NoInfo) if self.local.is_some() && method & METHOD_LR != 0 => {
                self.frame.step_link_register(&memory, &target)
            }
            // DEVIATION(arm-estopunwind-lr-fallback, unw_step man page): Propagate
            // `-UNW_ESTOPUNWIND` from procedure, memory and register callbacks
            // even with METHOD_LR, keeping them distinct from EHABI `EXIDX_CANTUNWIND`
            // and "Refuse to unwind" bytecode. Pinned libunwind conflates both through
            // `has_stopunwind` and can step through LR instead of returning `-UNW_ESTOPUNWIND`.
            // Why: Upstream propagated `find_proc_info` errors in commit 112c9273, while
            // Arm's `has_stopunwind` LR fallback (updated in commit ed07f2b7) handles
            // `-UNW_ESTOPUNWIND` uniformly across EXIDX refusal and callback errors.
            Err(UnwindError::NoInfo) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Initialize a native cursor from a captured context or a signal-handler context. The generic
/// DSO sets `generic` to select its register-access semantics.
///
/// # Safety
/// Provide exclusive writable cursor storage and a live native address space. The context must
/// match the flags and outlive all uses of the cursor.
#[cfg(target_arch = "arm")]
pub unsafe fn init_local(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    context: *mut c_void,
    flags: c_int,
    generic: bool,
) -> c_int {
    use reunwind_arch_arm::signal::SignalContext;
    if cursor.is_null() || !cursor.is_aligned() || context.is_null() || as_ptr.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // Reinitializing storage another thread is using is overlapping use:
    // in debug builds hold a claim on the storage for the whole
    // initialization. Claiming never reads the possibly uninitialized
    // storage.
    let _claim = match reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor) {
        Ok(claim) => claim,
        Err(e) => return e.to_c_return(),
    };
    let base = context as usize as u64;
    let signal = match flags {
        0 => None,
        // unw_init_local2(3), libunwind-common.h: the SIGINFO handler's third argument.
        1 => Some(SignalContext {
            ucontext: base,
            realtime: true,
        }),
        _ => return UnwindError::Invalid.to_c_return(),
    };
    let core = match signal.map_or(Ok(base), SignalContext::core_registers) {
        Ok(core) => core,
        Err(e) => return e.to_c_return(),
    };
    let target = Target {
        as_ptr,
        arg: context,
    };
    let frame = match target
        .memory()
        .and_then(|memory| Cursor::from_context(&memory, core, signal))
    {
        Ok(frame) => frame,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The caller owns a buffer large enough for the native or generic cursor.
    unsafe {
        cursor.cast::<RemoteCursor>().write_unaligned(RemoteCursor {
            magic: CURSOR_MAGIC,
            frame,
            target,
            local: Some(LocalContext {
                core,
                generic,
                captured: signal.is_none(),
                signal,
            }),
        })
    };
    0
}

/// Initialize a cursor from registers supplied by a remote address space.
///
/// # Safety
/// Provide exclusive writable cursor storage. The address space, callbacks and callback
/// argument must stay valid for the cursor lifetime.
pub unsafe fn init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject a
    // foreign space before the first callback. A cursor retains its space
    // for private cache and register access.
    if cursor.is_null() || !cursor.is_aligned()
        // SAFETY: The caller keeps a non-null handle live for the cursor.
        || !unsafe { reunwind_cabi_common::abi::UnwAddrSpace::is_own(as_ptr) }
    {
        return UnwindError::Invalid.to_c_return();
    }
    // Reinitializing storage another thread is using is overlapping use:
    // in debug builds hold a claim on the storage for the whole
    // initialization. Claiming never reads the possibly uninitialized
    // storage.
    let _claim = match reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor) {
        Ok(claim) => claim,
        Err(e) => return e.to_c_return(),
    };
    let target = Target { as_ptr, arg };
    let frame = match Cursor::new_remote(&target) {
        Ok(frame) => frame,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The caller supplies uninitialized storage large enough for a RemoteCursor.
    unsafe {
        cursor.cast::<RemoteCursor>().write_unaligned(RemoteCursor {
            magic: CURSOR_MAGIC,
            frame,
            target,
            #[cfg(target_arch = "arm")]
            local: None,
        });
    }
    0
}

/// Advance to the caller frame. Return one for a frame, zero at the end, or a negative
/// libunwind error. The method bitmask selects the enabled DWARF, EXIDX and link-register
/// strategies.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The cursor must be exclusively writable.
pub unsafe fn step(cursor: *mut UnwCursor, method: &AtomicI32) -> c_int {
    // SAFETY: The caller supplies exclusive access to the initialized cursor.
    unsafe {
        RemoteCursor::update(cursor, |state| {
            reunwind_cabi_common::step_trace::traced(
                "arm",
                state,
                |c| c.frame.pc(),
                |c| c.try_step(method),
            )
            .map_or_else(UnwindError::to_c_return, c_int::from)
        })
    }
}

/// Read the requested integer register from the current frame.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. Provide writable storage for the register value.
pub unsafe fn get_reg(cursor: *mut UnwCursor, reg: c_int, value: *mut UnwWord) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies an initialized cursor and writable output.
    match unsafe { RemoteCursor::load(cursor) }.and_then(|state| state.get_reg(reg)) {
        Ok(word) => {
            // SAFETY: The C caller supplies a writable word at this pointer.
            unsafe { value.write(word) };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

/// Write the requested integer register at its saved location.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The cursor and saved register location must allow writes.
pub unsafe fn set_reg(cursor: *mut UnwCursor, reg: c_int, value: UnwWord) -> c_int {
    // SAFETY: The caller supplies exclusive access to the initialized cursor.
    unsafe { RemoteCursor::update(cursor, |state| state.set_reg(reg, value)) }
}

/// Read a floating-point register into its C ABI representation.
/// Live callbacks supply a host long double. For a saved Arm D register
/// only the first eight bytes are defined (AAPCS32 §6.1.2.1). On AMD64
/// read those as raw target bits, not as an x87 long double.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The output must hold one writable C floating-point register.
pub unsafe fn get_fpreg(cursor: *mut UnwCursor, reg: c_int, value: *mut UnwFpreg) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies an initialized cursor and writable long double storage.
    let state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    #[cfg(target_arch = "arm")]
    if let Some(error) = state.unlisted_capture(reg) {
        return error.to_c_return();
    }
    // SAFETY: The caller provides one writable C floating-point register.
    unsafe { state.read_fpreg(reg, state.fpreg_location(reg), value) }
}

/// Write a floating-point register supplied by the native or foreign C ABI trampoline.
///
/// # Safety
/// Null or misaligned values are rejected before accessing the cursor.
/// Otherwise the cursor, address space and callback argument must be live,
/// and the value must point to a C long double passed by value, readable
/// by the write callback. Its ABI padding need not be initialized.
/// The destination must allow writes.
pub unsafe extern "C" fn set_fpreg_by_ptr(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: *mut UnwFpreg,
) -> c_int {
    if value.is_null() || !value.is_aligned() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: Both native and foreign entry points supply an initialized cursor.
    let state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    #[cfg(target_arch = "arm")]
    if let Some(error) = state.unlisted_capture(reg) {
        return error.to_c_return();
    }
    match state.fpreg_location(reg) {
        // SAFETY: The ABI supplies readable long double storage.
        Some(RegisterLocation::Reg(reg)) => unsafe { state.target.fpreg(reg, value, 1) },
        Some(RegisterLocation::Null) => UnwindError::BadReg.to_c_return(),
        #[cfg(target_arch = "arm")]
        Some(RegisterLocation::Mem(address)) if state.local.is_some() => {
            // SAFETY: The native caller passes the address of its by-value C long double.
            let bytes = unsafe { value.read().to_bits().to_ne_bytes() };
            // SAFETY: The caller owns the live save slot and permits this register update.
            if unsafe { reunwind_os::mem_validate::write(address, &bytes) } {
                0
            } else {
                UnwindError::BadReg.to_c_return()
            }
        }
        // A saved D register can span independently writable 32-bit target words.
        // The callback API provides no way to update both words together.
        _ => UnwindError::ReadOnlyReg.to_c_return(),
    }
}

/// Report whether the register is saved in memory, another register, or has no saved location.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. Provide writable storage for one save-location descriptor.
pub unsafe fn get_save_loc(cursor: *mut UnwCursor, reg: c_int, loc: *mut UnwSaveLoc) -> c_int {
    if loc.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies an initialized cursor.
    let state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    let location = if (D0..=D31).contains(&reg) {
        match state.fpreg_location(reg) {
            // An explicit redirect can name an upper-bank source even
            // though a bare capture advertises only the low aliases.
            Some(RegisterLocation::Reg(src)) if src != reg => {
                RegisterLocation::Reg(fp_accessor_reg(src).unwrap_or(src))
            }
            Some(RegisterLocation::Reg(src)) => {
                fp_accessor_reg(src).map_or(RegisterLocation::Null, RegisterLocation::Reg)
            }
            Some(location) => location,
            None => RegisterLocation::Null,
        }
    } else if reg == PC as c_int {
        state.frame.pc_location()
    } else {
        state.frame.location(reg as u64)
    };
    #[cfg(target_arch = "arm")]
    let location = match (state.local, location) {
        // access_reg takes an unw_context_t. A signal ucontext has its registers elsewhere, so
        // their slots stay memory locations even if a later DWARF signal row clears `local.signal`.
        (Some(local), RegisterLocation::Mem(address))
            if local.generic
                && local.captured
                && address >= local.core
                && address - local.core < 16 * 4
                && (address - local.core).is_multiple_of(4) =>
        {
            RegisterLocation::Reg(((address - local.core) / 4) as i32)
        }
        (Some(local), RegisterLocation::Reg(_)) if !local.generic && (D0..=D31).contains(&reg) => {
            match state.fpreg_location(reg) {
                Some(RegisterLocation::Reg(source)) if source != reg => {
                    context::double_slot(local.core, source)
                        .map_or(RegisterLocation::Null, RegisterLocation::Mem)
                }
                _ => RegisterLocation::Null,
            }
        }
        _ => location,
    };
    let max_mem = if (D0..=D31).contains(&reg) {
        u64::from(UnwWord::MAX) - 7
    } else {
        u64::from(UnwWord::MAX) - 3
    };
    let (kind, u) = match location {
        RegisterLocation::Reg(regnum) => (UnwSaveLocType::Reg, UnwSaveLocUnion { regnum }),
        RegisterLocation::Mem(addr) if addr <= max_mem => (
            UnwSaveLocType::Memory,
            UnwSaveLocUnion {
                addr: addr as UnwWord,
            },
        ),
        _ => (UnwSaveLocType::None, UnwSaveLocUnion { addr: 0 }),
    };
    // SAFETY: The non-null descriptor is writable per the caller.
    unsafe {
        loc.write(UnwSaveLoc {
            kind,
            u,
            extra: UnwTdepSaveLoc::default(),
        })
    };
    0
}

/// Query signal-frame status using the current instruction and cursor state.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call.
pub unsafe fn is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // DEVIATION(arm-sigreturn-recognition, unw_is_signal_frame man page): Expose signal
    // status as 0 or 1. The cursor still distinguishes the two layouts for stepping.
    // Intended: only the instructions are examined, as in libunwind's Arm port, and a CIE's
    // `S` augmentation does not count. See docs/intended-behaviour.md.

    // SAFETY: The caller supplies an initialized cursor.
    unsafe { RemoteCursor::load(cursor) }
        .and_then(|state| {
            let memory = state.target.memory()?;
            let watch = reunwind_core::StopWatch::new(&memory);
            let signal = state.frame.is_signal_trampoline(&watch);
            watch.result()?;
            if !signal {
                // An unreadable instruction says nothing about the frame. Thumb
                // instructions are halfword aligned (Arm ARM T1/T2).
                memory.read_u16(state.frame.pc() & !1)?;
            }
            Ok(signal)
        })
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// Query whether the cursor is in a procedure linkage table entry.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call.
pub unsafe fn is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller supplies an initialized cursor.
    let state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    let Ok(memory) = state.target.memory() else {
        return 0;
    };
    let pc = state.frame.pc();
    // Arm ELF ABI PLT sequence emitted by GNU ld: ADD ip,pc; ADD ip,ip; LDR pc,[ip]!
    // Instruction masks omit the linker's immediates (Arm ARM, Arm-state encodings).
    const PLT: [(u32, u32); 3] = [
        (0xffff_f000, 0xe28f_c000),
        (0xffff_f000, 0xe28c_c000),
        (0xff7f_f000, 0xe53c_f000),
    ];
    const INSN_SIZE: u64 = size_of::<u32>() as u64;
    c_int::from(
        pc.is_multiple_of(INSN_SIZE)
            && (0..PLT.len() as u64).any(|i| {
                let Some(start) = pc.checked_sub(i * INSN_SIZE) else {
                    return false;
                };
                PLT.iter().enumerate().all(|(offset, &(mask, opcode))| {
                    memory
                        .read_u32(start + offset as u64 * INSN_SIZE)
                        .is_ok_and(|word| word & mask == opcode)
                })
            }),
    )
}

unsafe fn proc_info_at(target: Target, ip: UnwWord, pi: *mut UnwProcInfo) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // DEVIATION(arm-metadata-storage, unw_create_addr_space man page): Request
    // only metadata and publish neither an unwind pointer nor its size.
    // Why: libunwind (commit 80cf9885) requests and exposes an EXIDX entry
    // even for a cursor metadata query. Its lifetime is provider-specific.
    let registered = match target.registered(ip, 0) {
        Ok(registered) => registered,
        Err(e) => return e.to_c_return(),
    };
    // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Keep
    // the DYNAMIC registration's format and metadata for a cursor too.
    match target.with_proc_info(ip, 0, registered, |info| Ok(*info)) {
        Ok(mut info) => {
            if info.format != EXIDX_FORMAT && info.format != UnwDynInfoFormat::Dynamic as c_int {
                info.format = UnwDynInfoFormat::Table as c_int;
            }
            info.unwind_info = ptr::null_mut();
            info.unwind_info_size = 0;
            // SAFETY: The C caller supplies a writable procedure record.
            unsafe { pi.write(info) };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

/// Look up the procedure descriptor for the current frame.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. Provide writable storage for one procedure descriptor.
pub unsafe fn get_proc_info(cursor: *mut UnwCursor, pi: *mut UnwProcInfo) -> c_int {
    // SAFETY: The caller supplies an initialized cursor.
    match unsafe { RemoteCursor::load(cursor) } {
        // SAFETY: The caller supplies a writable procedure record.
        Ok(state) => unsafe { proc_info_at(state.target, state.lookup_ip(), pi) },
        Err(e) => e.to_c_return(),
    }
}

// SAFETY: The caller owns an initialized cursor and supplies writable
// offset storage if non-null. The lookup borrows the live target.
unsafe fn cursor_name(
    cursor: *mut UnwCursor,
    offset: *mut UnwWord,
    lookup: impl FnOnce(Target, UnwWord, *mut UnwWord) -> c_int,
) -> c_int {
    // SAFETY: The caller supplies an initialized cursor and writable outputs.
    let state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    // DWARF 5 §6.4.4: identify an ordinary caller inside the call, but
    // return the offset of its saved PC. Interrupted PCs are already exact.
    let ip = state.lookup_ip();
    let pc = state.frame.pc() as UnwWord;
    // On truncation an accessor may supply an unadjusted offset or leave
    // it untouched. Pass the caller's storage through for both cases.
    // Intended, as in libunwind: see docs/intended-behaviour.md.
    let mut dummy = 0;
    let out = if offset.is_null() { &mut dummy } else { offset };
    let rc = lookup(state.target, ip, out);
    if rc == 0 && !offset.is_null() && ip != pc {
        // SAFETY: Per unw_create_addr_space(3), a successful accessor
        // initialized the caller's writable offset word.
        unsafe { offset.write(offset.read().wrapping_add(pc.wrapping_sub(ip))) };
    }
    rc
}

/// Copy the procedure name and its instruction offset through the address-space callback.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. Supply a writable buffer of the given length and writable offset storage.
pub unsafe fn get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offset: *mut UnwWord,
) -> c_int {
    // SAFETY: The initialized target is live and the output buffers belong to the caller.
    unsafe {
        cursor_name(cursor, offset, |target, ip, off| {
            addr_space::get_proc_name_by_ip(target.as_ptr, ip, buf, len, off, target.arg)
        })
    }
}

/// Copy the ELF image pathname and instruction offset through the address-space callback.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. Supply a writable buffer of the given length and writable offset storage.
pub unsafe fn get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offset: *mut UnwWord,
) -> c_int {
    // SAFETY: The initialized target is live and the output buffers belong to the caller.
    unsafe {
        cursor_name(cursor, offset, |target, ip, off| {
            addr_space::get_elf_filename_by_ip(target.as_ptr, ip, buf, len, off, target.arg)
        })
    }
}

/// Invoke the callback for each DWARF register-state range in the current procedure.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The callback must accept the supplied token and copy any rows it retains before
/// returning.
pub unsafe fn reg_states_iterate(
    cursor: *mut UnwCursor,
    cb: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    let Some(cb) = cb else {
        return UnwindError::Invalid.to_c_return();
    };
    // SAFETY: The caller supplies an initialized cursor and a valid callback.
    match unsafe { RemoteCursor::load(cursor) } {
        // SAFETY: The initialized target is live and the callback accepts its token.
        Ok(state) => unsafe {
            #[cfg(target_arch = "arm")]
            let need = if state.local.is_some() {
                crate::native::LOCAL_DWARF_ONLY
            } else {
                1
            };
            #[cfg(not(target_arch = "arm"))]
            let need = 1;
            dwarf::reg_states_iterate(
                state.target.as_ptr,
                state.target.arg,
                state.lookup_ip(),
                need,
                Some(cb),
                token,
            )
        },
        Err(e) => e.to_c_return(),
    }
}

/// Apply a row previously obtained from register-state iteration.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The cursor must be exclusively writable. The state must point to a live, unmodified
/// row from this architecture and backend.
pub unsafe fn apply_reg_state(cursor: *mut UnwCursor, state: *mut c_void) -> c_int {
    // SAFETY: The caller owns the initialized cursor and supplies a complete
    // callback payload that stays readable while the cursor is updated.
    unsafe {
        RemoteCursor::update(cursor, |c| {
            dwarf::apply_saved_state(state, |_, row, memory| c.apply_dwarf(row, Some(memory)))
        })
    }
}

// The local-only library supplies this native accessor to both libraries' local spaces.
#[cfg(target_arch = "arm")]
pub mod context;

/// Transfer control to the frame identified by the cursor.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The frame must be a live continuation for which the address space supports resumption.
pub unsafe fn resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller supplies an initialized cursor.
    let mut state = match unsafe { RemoteCursor::load(cursor) } {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    let Some(resume) = state.target.accessors().resume else {
        return UnwindError::Invalid.to_c_return();
    };
    #[cfg(target_arch = "arm")]
    if state.local.is_some() {
        let (as_ptr, arg) = (state.target.as_ptr, state.target.arg);
        // Release the debug claim before the transfer, which need not return.
        state.release_claim();
        // SAFETY: The native accessor restores the registers from this live cursor itself.
        return unsafe { resume(as_ptr, cursor, arg) };
    }
    if let Err(error) = state.install_registers() {
        return error.to_c_return();
    }
    let (as_ptr, arg) = (state.target.as_ptr, state.target.arg);
    state.release_claim();
    // SAFETY: The caller's callback receives its address space, cursor and original argument.
    unsafe { resume(as_ptr, cursor, arg) }
}

#[test]
fn rejects_missing_or_unaligned_fp_arguments_before_access() {
    let mut slot = core::mem::MaybeUninit::<UnwFpreg>::uninit();
    let misaligned = slot.as_mut_ptr().cast::<u8>().wrapping_add(1).cast();
    for value in [ptr::null_mut(), misaligned] {
        // SAFETY: Both argument errors must be rejected before cursor access.
        let rc = unsafe { set_fpreg_by_ptr(ptr::null_mut(), D0, value) };
        assert_eq!(rc, UnwindError::Invalid.to_c_return());
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use reunwind_cabi_common::abi::LocalSpace;

    // `libunwind.so.11` exports this symbol (libunwind-dynamic.h). The unit tests do not
    // link that library. No test here has a native local cursor, so none calls it.
    #[cfg(target_arch = "arm")]
    // SAFETY: No other object in the test binary defines this symbol.
    #[unsafe(no_mangle)]
    extern "C" fn _U_dyn_info_list_addr() -> u32 {
        0
    }

    struct MockTarget {
        mem: [u32; 4],
        unaligned_seen: bool,
        read_zero: bool,
        find_format: c_int,
    }

    unsafe extern "C" fn mock_reg(
        _: UnwAddrSpacePtr,
        reg: c_int,
        val: *mut UnwWord,
        write: c_int,
        _: *mut c_void,
    ) -> c_int {
        if write != 0 {
            return 0;
        }
        // SAFETY: Caller supplies one writable word.
        unsafe {
            *val = match reg {
                13 => 0x1002, // SP (2-byte aligned to exercise unaligned save)
                14 => 0x2000, // LR
                15 => 0x3000, // PC
                _ => 0,
            };
        }
        0
    }

    unsafe extern "C" fn mock_mem(
        _: UnwAddrSpacePtr,
        addr: UnwWord,
        val: *mut UnwWord,
        write: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: Test passes a live `&mut MockTarget`.
        let t = unsafe { &mut *(arg as *mut MockTarget) };
        if !addr.is_multiple_of(4) {
            t.unaligned_seen = true;
            return UnwindError::Invalid.to_c_return();
        }
        if write == 0 && addr == 0 {
            t.read_zero = true;
        }
        if (0x1000..0x1010).contains(&addr) {
            let idx = ((addr - 0x1000) / 4) as usize;
            if write != 0 {
                // SAFETY: Caller supplies readable word.
                t.mem[idx] = unsafe { *val };
            } else {
                // SAFETY: Caller supplies writable word.
                unsafe { *val = t.mem[idx] };
            }
            return 0;
        }
        UnwindError::Invalid.to_c_return()
    }

    unsafe extern "C" fn mock_find(
        _: UnwAddrSpacePtr,
        ip: UnwWord,
        pi: *mut UnwProcInfo,
        _: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: Test passes a live `&mut MockTarget`.
        let t = unsafe { &*(arg as *const MockTarget) };
        // SAFETY: Caller provides writable `pi`.
        unsafe {
            pi.write(UnwProcInfo {
                start_ip: ip,
                end_ip: ip + 0x10,
                format: t.find_format,
                unwind_info: ptr::null_mut(),
                ..UnwProcInfo::default()
            });
        }
        0
    }

    #[test]
    fn set_reg_uses_aligned_write_word_and_preserves_dynamic_and_null_guards() {
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static SPACE: LocalSpace<{ crate::CURSOR_WORDS }, UnwFpreg, UnwWord> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(mock_reg);
            acc.access_mem = Some(mock_mem);
            acc.find_proc_info = Some(mock_find);
            LocalSpace::new(acc, &CACHE)
        };
        let method = AtomicI32::new(METHOD_DWARF | METHOD_EXIDX);
        let target = core::cell::UnsafeCell::new(MockTarget {
            mem: [0x1122_3344, 0x5566_7788, 0, 0],
            unaligned_seen: false,
            read_zero: false,
            find_format: UnwDynInfoFormat::Dynamic as c_int,
        });
        let arg = target.get().cast::<c_void>();
        let mut cursor = UnwCursor::default();
        // SAFETY: Static address space, live target and cursor for this test.
        unsafe {
            assert_eq!(init_remote(&mut cursor, SPACE.as_ptr(), arg), 0);

            // proc_info_at preserves UNW_INFO_FORMAT_DYNAMIC returned by find_proc_info.
            let mut pi = UnwProcInfo::default();
            assert_eq!(get_proc_info(&mut cursor, &mut pi), 0);
            assert_eq!(pi.format, UnwDynInfoFormat::Dynamic as c_int);

            // Null eh_frame_header in get_proc_info_in_range returns -UNW_ENOINFO without reading 0.
            let rc = crate::tables::get_proc_info_in_range(
                &method,
                0x3000,
                0x3010,
                0,
                16,
                0,
                0,
                SPACE.as_ptr(),
                0x3000,
                &mut pi,
                0,
                arg,
            );
            assert_eq!(rc, UnwindError::NoInfo.to_c_return());
            assert!(!(*target.get()).read_zero);

            // EXIDX with null unwind_info does not read target address 0.
            (*target.get()).find_format = EXIDX_FORMAT;
            assert_eq!(step(&mut cursor, &method), 0);
            assert!(!(*target.get()).read_zero);

            // Apply a DWARF row saving R4 at unaligned address 0x1002 (CFA = SP + 0 = 0x1002)
            // and saving D8 (reg 264) at 0xFFFF_FFFC (wraps 8-byte 32-bit slot).
            // Verify set_reg writes through aligned AccessorMemory::write_word and
            // get_save_loc reports UNW_SLT_NONE for the wrapping 8-byte VFP address.
            let mut row = CfiRegState::new(14, 4, false);
            row.cfa = reunwind_dwarf::CfaRule::RegisterOffset { reg: SP, offset: 0 };
            row.set_reg_rule(4, reunwind_dwarf::RegRule::Offset(0))
                .unwrap();
            row.set_reg_rule(264, reunwind_dwarf::RegRule::Offset(0xFFFF_EFFA))
                .unwrap();
            let mut c = RemoteCursor::load(&mut cursor).unwrap();
            assert_eq!(c.apply_dwarf(&row, None), Ok(true));
            let (state, claim) = c.into_parts();
            (&raw mut cursor)
                .cast::<RemoteCursor>()
                .write_unaligned(state);
            drop(claim);

            let mut loc = core::mem::MaybeUninit::<UnwSaveLoc>::uninit();
            assert_eq!(get_save_loc(&mut cursor, 264, loc.as_mut_ptr()), 0);
            assert_eq!(loc.assume_init().kind, UnwSaveLocType::None);

            assert_eq!(set_reg(&mut cursor, 4, 0xdead_beef), 0);
            assert!(!(*target.get()).unaligned_seen);
            let mut got = 0;
            assert_eq!(get_reg(&mut cursor, 4, &mut got), 0);
            assert_eq!(got, 0xdead_beef);
        }
    }

    #[test]
    fn remote_resume_accepts_thumb_halfword_pc_and_save_loc_rejects_wrapping_gpr_addr() {
        static RESUME_CALLS: AtomicI32 = AtomicI32::new(0);
        unsafe extern "C" fn mock_pc_reg(
            _: UnwAddrSpacePtr,
            reg: c_int,
            val: *mut UnwWord,
            write: c_int,
            _: *mut c_void,
        ) -> c_int {
            if write == 0 && !val.is_null() {
                // SAFETY: Caller supplies a writable word.
                unsafe {
                    *val = if reg == PC as c_int { 0x1002 } else { 0x2000 };
                }
            }
            0
        }
        unsafe extern "C" fn mock_resume(
            _: UnwAddrSpacePtr,
            _: *mut UnwCursor,
            _: *mut c_void,
        ) -> c_int {
            RESUME_CALLS.fetch_add(1, Ordering::Relaxed);
            UnwindError::StopUnwind.to_c_return()
        }
        unsafe extern "C" fn mock_pc_mem(
            _: UnwAddrSpacePtr,
            _: UnwWord,
            val: *mut UnwWord,
            _: c_int,
            _: *mut c_void,
        ) -> c_int {
            if !val.is_null() {
                // SAFETY: Caller supplies a writable word.
                unsafe { *val = 0 };
            }
            0
        }
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static SPACE: LocalSpace<{ crate::CURSOR_WORDS }, UnwFpreg, UnwWord> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(mock_pc_reg);
            acc.access_mem = Some(mock_pc_mem);
            acc.resume = Some(mock_resume);
            LocalSpace::new(acc, &CACHE)
        };
        RESUME_CALLS.store(0, Ordering::Relaxed);
        let mut cursor = UnwCursor::default();
        // SAFETY: Static address space and valid cursor storage.
        unsafe {
            assert_eq!(init_remote(&mut cursor, SPACE.as_ptr(), ptr::null_mut()), 0);
            assert_eq!(resume(&mut cursor), UnwindError::StopUnwind.to_c_return());
            assert_eq!(RESUME_CALLS.load(Ordering::Relaxed), 1);

            for bad_pc in [0, 1] {
                assert_eq!(set_reg(&mut cursor, PC as c_int, bad_pc), 0);
                assert_eq!(resume(&mut cursor), UnwindError::InvalidIp.to_c_return());
            }
            assert_eq!(RESUME_CALLS.load(Ordering::Relaxed), 1);

            let mut c = RemoteCursor::load(&mut cursor).unwrap();
            let mut row = CfiRegState::new(14, 4, false);
            row.cfa = reunwind_dwarf::CfaRule::RegisterOffset { reg: SP, offset: 0 };
            // R4 at 0xFFFF_FFFD wraps a 4-byte slot; R5 at 0xFFFF_FFFC fits.
            row.set_reg_rule(4, reunwind_dwarf::RegRule::Offset(0xFFFF_DFFD))
                .unwrap();
            row.set_reg_rule(5, reunwind_dwarf::RegRule::Offset(0xFFFF_DFFC))
                .unwrap();
            row.set_reg_rule(14, reunwind_dwarf::RegRule::ValOffset(0))
                .unwrap();
            assert_eq!(c.apply_dwarf(&row, None), Ok(true));
            let (state, claim) = c.into_parts();
            (&raw mut cursor)
                .cast::<RemoteCursor>()
                .write_unaligned(state);
            drop(claim);

            let mut loc = core::mem::MaybeUninit::<UnwSaveLoc>::uninit();
            assert_eq!(get_save_loc(&mut cursor, 4, loc.as_mut_ptr()), 0);
            assert_eq!(loc.assume_init().kind, UnwSaveLocType::None);
            assert_eq!(get_save_loc(&mut cursor, 5, loc.as_mut_ptr()), 0);
            let r5 = loc.assume_init();
            assert_eq!(r5.kind, UnwSaveLocType::Memory);
            assert_eq!(r5.u.addr, 0xFFFF_FFFC);
        }
    }
}
