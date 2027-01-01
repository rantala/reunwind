// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! i386 cursors backed by the local address space or the caller's accessors.
//!
//! Initialize writable [`UnwCursor`] storage with [`init_remote`] or, on a
//! native target, `init_local`. Subsequent operations require a cursor from
//! this backend and a live address space with its original accessor argument.
//! Libunwind errors are returned as negative C integers.

use core::ffi::{c_char, c_int, c_void};
use core::mem::MaybeUninit;
use core::ptr;

#[cfg(target_arch = "x86")]
pub mod context;
mod saves;
mod signal;
mod simd;

use crate::{
    CFA, CURSOR_WORDS, ST0, ST7, UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo,
    UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord, XMM0, XMM0_LO,
    XMM7, XMM7_HI, is_fpreg,
};
use reunwind_arch_x86::linux::{SignalFrame, greg_offset};
use reunwind_arch_x86::{Cursor, DWARF_TO_UNW, EIP, ESP, dwarf_to_unw, unw_to_dwarf};
use reunwind_cabi_common::addr_space::{self, AccessorMemory};
use reunwind_cabi_common::dwarf;
use reunwind_core::{MemoryAccess, UnwDynInfoFormat, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};
#[cfg(target_arch = "x86")]
use reunwind_os::mem_validate;

// Internal marker to distinguish an initialized i386 cursor in the C buffer.
const CURSOR_MAGIC: u32 = u32::from_le_bytes(*b"RUX8");

#[derive(Clone, Copy)]
struct Target {
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
}

impl Target {
    fn accessors(self) -> UnwAccessors {
        if self.as_ptr.is_null() {
            return UnwAccessors::empty();
        }
        // SAFETY: The address space outlives the cursor.
        unsafe { (*self.as_ptr).accessors }
    }

    fn memory(self) -> Result<AccessorMemory<CURSOR_WORDS, UnwWord, UnwFpreg>, UnwindError> {
        // SAFETY: The initialized target holds a live address space and its accessor argument.
        unsafe { AccessorMemory::from_addr_space(self.as_ptr, self.arg) }
    }

    fn register(self, reg: c_int, value: &mut UnwWord, write: c_int) -> c_int {
        let Some(access) = self.accessors().access_reg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The register accessor receives a valid word pointer and its original argument.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    fn read_register(self, reg: c_int) -> Result<UnwWord, UnwindError> {
        let mut value = 0;
        let rc = self.register(reg, &mut value, 0);
        if rc != 0 {
            Err(reunwind_cabi_common::addr_space::register_error(rc))
        } else {
            Ok(value)
        }
    }

    fn fpreg(self, reg: c_int, value: &mut UnwFpreg, write: c_int) -> c_int {
        let Some(access) = self.accessors().access_fpreg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The caller supplies a readable or writable C floating-point value as required by write.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    fn write_memory(self, address: UnwWord, value: UnwWord) -> c_int {
        self.memory()
            .map_or_else(UnwindError::to_c_return, |memory| {
                memory.write_word(address.into(), value)
            })
    }
}

impl RegisterReader for Target {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        let reg = dwarf_to_unw(reg).ok_or(UnwindError::BadReg)?;
        self.read_register(reg).map(u64::from)
    }
}

/// Register reader for CFI expressions: resolves integer and auxiliary DWARF columns
/// (EFLAGS, FCW, FSW, MXCSR, segment selectors) through the captured or post-signal bank.
struct CapturedRegisters {
    target: Target,
    signal: Option<SignalFrame>,
    #[cfg(target_arch = "x86")]
    local: Option<Local>,
}

impl CapturedRegisters {
    fn read_word(&self, reg: c_int) -> Result<UnwWord, UnwindError> {
        #[cfg(target_arch = "x86")]
        if let Some(local) = self.local {
            if unw_to_dwarf(reg).is_some() {
                return context::read_reg(local.context, reg);
            }
            let (addr, width) = local
                .extra_slot(self.signal, reg)
                .ok_or(UnwindError::BadReg)?;
            let mut value = [0; 4];
            let field = value.get_mut(..width).ok_or(UnwindError::BadReg)?;
            return mem_validate::read(addr, field)
                .then(|| u32::from_ne_bytes(value))
                .ok_or(UnwindError::BadReg);
        }
        if unw_to_dwarf(reg).is_some() {
            return self.target.read_register(reg);
        }
        if let Some(signal) = self.signal {
            let mut value = [0; 4];
            self.target.saved_value(signal, reg, &mut value, false)?;
            return Ok(u32::from_le_bytes(value));
        }
        if extra_register(reg) {
            self.target.read_register(reg)
        } else {
            Err(UnwindError::BadReg)
        }
    }
}

impl RegisterReader for CapturedRegisters {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        let reg = i32::try_from(reg)
            .ok()
            .and_then(saves::public)
            .ok_or(UnwindError::BadReg)?;
        self.read_word(reg).map(u64::from)
    }
}

#[repr(C)]
#[derive(Clone)]
struct RemoteCursor {
    magic: u32,
    frame: Cursor,
    target: Target,
    // libunwind-x86.h: exception arguments EAX and EDX have consecutive API numbers.
    exception_args: [Option<u32>; 2],
    // Retained across subsequent steps: x86 Linux resumes callers above a
    // signal frame via sigreturn (Ltest-sig-first-insn). XMM locations
    // in the interrupted bank are subject to later CFI rules.
    signal: Option<SignalFrame>,
    #[cfg(target_arch = "x86")]
    local: Option<Local>,
}

#[cfg(target_arch = "x86")]
#[derive(Clone, Copy)]
struct Local {
    context: usize,
    generic: bool,
}

#[cfg(target_arch = "x86")]
impl Local {
    fn extra_slot(self, signal: Option<SignalFrame>, reg: c_int) -> Option<(u64, usize)> {
        if let Some(signal) = signal {
            // The pinned local trampoline omits EFLAGS, TRAPNO and ST0.
            // Intended: see docs/intended-behaviour.md.
            if matches!(reg, 9..=11) {
                return None;
            }
            return signal::slot(signal, reg, |addr| {
                mem_validate::read_u32(addr).ok_or(UnwindError::BadReg)
            })
            .ok()
            .flatten();
        }
        // GNU/Linux sys/ucontext.h: uc_mcontext at offset 20.
        signal::greg_slot(self.context as u64 + 20, reg)
    }

    // SAFETY: For writes the caller must exclusively own the saved signal register.
    unsafe fn fpreg(
        self,
        signal: Option<SignalFrame>,
        reg: c_int,
        value: &mut UnwFpreg,
        write: bool,
    ) -> c_int {
        // DEVIATION(x86-signal-fpreg-width, unw_set_fpreg man page): Transfer only
        // the selected i386 register. A 16-byte union write to a packed 10-byte
        // x87 slot or an 8-byte XMM half overwrites the next register in the
        // pinned local library. Its generic library transfers only eight bytes,
        // so it truncates x87 and full XMM registers.
        // Why: Upstream corrected the analogous adjacent-register overwrite
        // in PR #991 (commit 80b1165f). The i386 ABI still needs the 16-byte union
        // for full XMM registers, while Linux sigcontext.h packs shorter saves.
        if let Some((address, len)) = self.extra_slot(signal, reg) {
            if write {
                // SAFETY: The caller permits writes to this register at its saved width.
                if unsafe { mem_validate::write(address, &value.0[..len]) } {
                    return 0;
                }
            } else {
                value.0.fill(0);
                if mem_validate::read(address, &mut value.0[..len]) {
                    return 0;
                }
            }
        }
        if self.generic {
            UnwindError::BadReg
        } else {
            UnwindError::Unspecified
        }
        .to_c_return()
    }
}

#[cfg(target_arch = "x86")]
impl RegisterReader for Local {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        let reg = dwarf_to_unw(reg).ok_or(UnwindError::BadReg)?;
        context::read_reg(self.context, reg).map(u64::from)
    }
}

const _: () = assert!(size_of::<RemoteCursor>() <= size_of::<UnwCursor>());

fn check(rc: c_int) -> Result<(), UnwindError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::BadReg))
    }
}

// libunwind-x86.h x86_regnum_t: EFLAGS through XMM7, except the
// synthetic CFA. Public entry points distinguish FP and word transfers.
fn extra_register(reg: c_int) -> bool {
    (9..=crate::XMM7).contains(&reg) && reg != CFA
}

impl RemoteCursor {
    /// Load a cursor from caller-provided storage.
    ///
    /// # Safety
    ///
    /// Passing null or a misaligned pointer is safe and returns `Err(UnwindError::Invalid)`.
    /// Otherwise `cursor` must be readable for at least its leading `u32` magic word, which must
    /// be initialized (reading uninitialized storage is undefined behavior). When that magic word
    /// matches `CURSOR_MAGIC`, the caller must provide a complete, valid `RemoteCursor` with
    /// exclusive access during the load. Its target and callback argument must remain live
    /// while the returned copy is used.
    unsafe fn load(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::ClaimedOwned<Self>, UnwindError> {
        if cursor.is_null() || !cursor.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        // SAFETY: By this function's contract, non-null aligned pointers have an initialized
        // leading `u32` word (matching `CURSOR_MAGIC` for live cursors, or another value such as
        // zeroed storage which is rejected below).
        if unsafe { cursor.cast::<u32>().read() } != CURSOR_MAGIC {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: On a magic match the caller guarantees a fully initialized local
        // or remote cursor. The C buffer can be only 4-byte aligned.
        let loaded = unsafe { cursor.cast::<Self>().read_unaligned() };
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

    fn location(&self, reg: u64) -> RegisterLocation {
        match reg {
            EIP => self.frame.pc_location(),
            ESP => self.frame.sp_location(),
            _ => self.frame.location(reg),
        }
    }

    fn apply(
        &mut self,
        row: &CfiRegState,
        expressions: Option<&dyn MemoryAccess>,
    ) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        let cfi_memory = expressions.unwrap_or(&memory);
        let registers = self.captured_registers();
        self.frame
            .step_dwarf_remote(row, cfi_memory, &memory, &registers)
    }

    fn try_step(&mut self) -> Result<bool, UnwindError> {
        if self.frame.is_exhausted() {
            return Ok(false);
        }
        let target = self.target;
        let memory = target.memory()?;
        if self.frame.pc() == 0 {
            #[cfg(target_arch = "x86")]
            if let Some(local) = self.local {
                return self.frame.step_null_call(&memory, &local);
            }
            return self.frame.step_null_call(&memory, &target);
        }
        if let Some(signal) = self.frame.try_signal_frame(&memory)? {
            let stepped = self.frame.step_signal_frame(&memory, signal)?;
            self.signal = Some(signal);
            return Ok(stepped);
        }
        #[allow(unused_mut, reason = "only a native local cursor shares the list")]
        let mut skip_registered = false;
        #[cfg(target_arch = "x86")]
        if self.local.is_some() {
            // Both native libraries use the base library's public registry.
            // SAFETY: This accessor returns a process-lifetime registry head.
            unsafe extern "C" {
                fn _U_dyn_info_list_addr() -> u32;
            }
            // SAFETY: The native local space and registry live for the process.
            unsafe {
                let list = _U_dyn_info_list_addr() as *const reunwind_core::UnwDynInfoList<u32>;
                if !list.is_null() {
                    let state = reunwind_cabi_common::registry::DynListState::shared(list);
                    let space = &*target.as_ptr;
                    // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): Invalidate
                    // cached DWARF rows when the shared JIT list changes.
                    crate::UnwAddrSpace::cache(target.as_ptr)
                        .sync_dyn_list(&space.dyn_list_key, state);
                    skip_registered = state.cancels_silently();
                }
            }
        }
        let mut located = false;
        // SAFETY: The cursor keeps the target and its accessor argument live through apply.
        let result = unsafe {
            dwarf::with_located_cfi(
                target.as_ptr,
                target.arg,
                self.frame.lookup_ip(),
                skip_registered,
                &mut located,
                |_, row, expressions| self.apply(row, expressions),
            )
        };
        // DEVIATION(x86-saved-pc-error, unw_step man page): Only a missing
        // recipe permits EBP recovery. Propagate NoInfo while applying a row.
        // Why: libunwind (commit 80cf9885) retries the EBP chain on a failed
        // saved-PC read, potentially reporting an unrelated caller. Even
        // when returning Invalid it advances ESP. Keep the cursor unchanged.
        match result {
            // Outer Err(NoInfo) is missing CFI; inner Ok(Err(..)) propagates apply errors.
            Ok(stepped) => stepped,
            // DEVIATION(x86-fde-read-error, unw_step man page): Return NoInfo from reading an FDE
            // that lookup found, and keep the cursor unchanged. libunwind follows EBP then.
            // Why: The FDE shows that EBP need not hold a frame pointer. In a test with -O2 code
            // the EBP chain of libunwind (commit 7980a47f) found the right caller for 15 of 303
            // frames, and reported the end of the stack for 286.
            Err(UnwindError::NoInfo) if !located => {
                #[cfg(target_arch = "x86")]
                if let Some(local) = self.local {
                    return self.frame.step_frame_pointer(&memory, &local);
                }
                self.frame.step_frame_pointer(&memory, &target)
            }
            Err(error) => Err(error),
        }
    }

    /// Read a word register of the capture or signal frame that the cursor's locations refer to.
    fn captured_registers(&self) -> CapturedRegisters {
        CapturedRegisters {
            target: self.target,
            signal: self.signal,
            #[cfg(target_arch = "x86")]
            local: self.local,
        }
    }

    fn captured_word(&self, reg: c_int) -> Result<UnwWord, UnwindError> {
        self.captured_registers().read_word(reg)
    }

    // SAFETY: The caller must permit writes to the selected register's slot.
    unsafe fn write_captured_word(&self, reg: c_int, mut value: UnwWord) -> c_int {
        #[cfg(target_arch = "x86")]
        if let Some(local) = self.local {
            if unw_to_dwarf(reg).is_some() {
                // SAFETY: The caller permits writes to this register's save slot.
                return unsafe { context::write_reg(local.context, reg, value) }
                    .map_or_else(UnwindError::to_c_return, |()| 0);
            }
            let Some((address, width)) = local.extra_slot(self.signal, reg) else {
                return UnwindError::BadReg.to_c_return();
            };
            let bytes = value.to_ne_bytes();
            let Some(field) = bytes.get(..width) else {
                return UnwindError::BadReg.to_c_return();
            };
            // SAFETY: The caller permits writes to this context or signal slot.
            return if unsafe { mem_validate::write(address, field) } {
                0
            } else {
                UnwindError::BadReg.to_c_return()
            };
        }
        if unw_to_dwarf(reg).is_some() {
            return self.target.register(reg, &mut value, 1);
        }
        if let Some(signal) = self.signal {
            return self
                .target
                .saved_value(signal, reg, &mut value.to_le_bytes(), true)
                .map_or_else(UnwindError::to_c_return, |()| 0);
        }
        if extra_register(reg) {
            self.target.register(reg, &mut value, 1)
        } else {
            UnwindError::BadReg.to_c_return()
        }
    }

    fn get_reg(&self, reg: c_int) -> Result<UnwWord, UnwindError> {
        if let Some(&Some(value)) = self.exception_args.get(reg as usize) {
            return Ok(value);
        }
        if reg == CFA {
            return Ok(self.frame.sp() as UnwWord);
        }
        match self.explicit_word(reg) {
            Some((RegisterLocation::Mem(address), width)) => {
                let mut value = [0; 4];
                self.target.transfer((address, width), &mut value, false)?;
                return Ok(u32::from_le_bytes(value));
            }
            Some((RegisterLocation::Val(value), _)) => {
                return UnwWord::try_from(value).map_err(|_| UnwindError::BadReg);
            }
            Some((RegisterLocation::Reg(source), _)) => return self.captured_word(source),
            Some((RegisterLocation::Null, _)) => return Err(UnwindError::BadReg),
            None => {}
        }
        let Some(column) = unw_to_dwarf(reg) else {
            return self.captured_word(reg);
        };
        match self.frame.location(column) {
            // A corrupt CFI value above the 32-bit target width must not alias a
            // low register value by truncation.
            RegisterLocation::Val(value) => {
                UnwWord::try_from(value).map_err(|_| UnwindError::BadReg)
            }
            RegisterLocation::Reg(reg) => {
                #[cfg(target_arch = "x86")]
                if let Some(local) = self.local {
                    return local.read_dwarf_reg(reg as u64).map(|v| v as UnwWord);
                }
                self.target.read_dwarf_reg(reg as u64).map(|v| v as UnwWord)
            }
            RegisterLocation::Mem(address) => self.target.memory()?.read_u32(address),
            RegisterLocation::Null => Err(UnwindError::BadReg),
        }
    }

    // SAFETY: The caller must permit writes to the selected register's save slot.
    unsafe fn set_reg(&mut self, reg: c_int, value: UnwWord) -> c_int {
        match self.explicit_word(reg) {
            Some((RegisterLocation::Mem(address), width)) => {
                return self
                    .target
                    .transfer((address, width), &mut value.to_le_bytes(), true)
                    .map_or_else(UnwindError::to_c_return, |()| 0);
            }
            Some((RegisterLocation::Val(_), _)) => return UnwindError::ReadOnlyReg.to_c_return(),
            Some((RegisterLocation::Null, _)) => return UnwindError::BadReg.to_c_return(),
            Some((RegisterLocation::Reg(source), _)) => {
                // SAFETY: The caller permits writes to this register's save slot.
                return unsafe { self.write_captured_word(source, value) };
            }
            None => {}
        }
        if let Some(slot) = self.exception_args.get_mut(reg as usize) {
            *slot = Some(value);
            return 0;
        }
        // DEVIATION(x86-readonly-esp, unw_set_reg man page): Reject writes to
        // ESP even when its reported save location is a memory address.
        // Why: The i386 libunwind (commit 80cf9885) accepts ESP writes and can
        // overwrite the first word of the caller's stack at a computed CFA.
        if reg == CFA || unw_to_dwarf(reg) == Some(ESP) {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        let Some(reg) = unw_to_dwarf(reg) else {
            // SAFETY: The caller permits writes to this register's save slot.
            return unsafe { self.write_captured_word(reg, value) };
        };
        let result = match self.location(reg) {
            RegisterLocation::Reg(reg) => {
                dwarf_to_unw(reg as u64).map_or(UnwindError::BadReg.to_c_return(), |reg| {
                    // SAFETY: The caller permits writes to this register's save slot.
                    unsafe { self.write_captured_word(reg, value) }
                })
            }
            RegisterLocation::Mem(address) => match UnwWord::try_from(address) {
                Ok(address) => self.target.write_memory(address, value),
                Err(_) => UnwindError::BadReg.to_c_return(),
            },
            RegisterLocation::Val(_) => UnwindError::ReadOnlyReg.to_c_return(),
            RegisterLocation::Null => UnwindError::BadReg.to_c_return(),
        };
        // DEVIATION(x86-rejected-ip-write, unw_set_reg man page): Update the cached
        // IP only after the save slot accepts the write. A failed access_mem or
        // access_reg leaves the cached IP and its save location unchanged. Pinned
        // libunwind stores the new IP before the write, and unw_get_reg returns
        // that cache, so a rejected write reports the value that was not stored
        // while the slot itself is unchanged. Interop impact: a caller that keeps
        // the cursor after a failed unw_set_reg(UNW_REG_IP) still sees the previous
        // IP here.
        // Why: The cache update has preceded dwarf_put since the initial x86 port
        // (commit 9f32da41). unw_get_reg reads the cache for UNW_REG_IP rather than
        // the save location. unw_set_reg(3) returns the accessor error and sets the
        // register only on success.
        if reg == EIP && result == 0 {
            self.frame.set_pc_preserving_location(value);
        }
        result
    }
}

// SAFETY: All functions taking a C cursor require the caller's initialized, exclusive buffer,
// except init_remote, which accepts uninitialized storage of the same size and alignment.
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
    // SAFETY: Forward the live C storage and callback argument to the initializer.
    unsafe {
        initialize(
            cursor,
            as_ptr,
            arg,
            true,
            #[cfg(target_arch = "x86")]
            None,
        )
    }
}

/// Initialize a native cursor from a captured context or a signal-handler context. The generic
/// DSO sets `generic` to select its register-access semantics.
///
/// # Safety
/// Provide exclusive writable cursor storage and a live native address space. The context must
/// match the flags and outlive all uses of the cursor.
#[cfg(target_arch = "x86")]
pub unsafe fn init_local(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
    flags: c_int,
    generic: bool,
) -> c_int {
    // unw_init_local2(3): zero or UNW_INIT_SIGNAL_FRAME with a Linux ucontext.
    if arg.is_null() || !matches!(flags, 0 | 1) {
        return UnwindError::Invalid.to_c_return();
    }
    let local = Local {
        context: arg as usize,
        generic,
    };
    // SAFETY: The caller keeps the local space and capture live. Supplying
    // Local reads the capture directly instead of passing it to access_reg.
    unsafe { initialize(cursor, as_ptr, arg, flags != 0, Some(local)) }
}

// SAFETY: The caller owns storage for one cursor and keeps its target live.
unsafe fn initialize(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
    exact_pc: bool,
    #[cfg(target_arch = "x86")] local: Option<Local>,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject a
    // foreign space before the first callback. A cursor retains its space
    // for private cache and register access.
    if cursor.is_null()
        || !cursor.is_aligned()
        // SAFETY: The caller keeps a non-null handle live for the cursor.
        || !unsafe { crate::UnwAddrSpace::is_own(as_ptr) }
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
    #[cfg(target_arch = "x86")]
    let frame = match local {
        Some(local) => Cursor::from_capture(&local, exact_pc),
        None => Cursor::from_capture(&target, exact_pc),
    };
    #[cfg(not(target_arch = "x86"))]
    let frame = Cursor::from_capture(&target, exact_pc);
    let frame = match frame {
        Ok(frame) => frame,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: Layout assertions ensure the internal cursor fits the supplied C buffer.
    unsafe {
        cursor.cast::<RemoteCursor>().write_unaligned(RemoteCursor {
            magic: CURSOR_MAGIC,
            frame,
            target,
            signal: None,
            exception_args: [None; 2],
            #[cfg(target_arch = "x86")]
            local,
        });
    }
    0
}

/// Advance to the caller frame. Return one for a frame, zero at the end, or a negative
/// libunwind error.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The cursor must be exclusively writable.
pub unsafe fn step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe {
        RemoteCursor::update(cursor, |state| {
            reunwind_cabi_common::step_trace::traced(
                "x86",
                state,
                |c| c.frame.pc(),
                RemoteCursor::try_step,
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
    if is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    match unsafe { RemoteCursor::load(cursor) }.and_then(|c| c.get_reg(reg)) {
        Ok(reg_value) => {
            // SAFETY: The C caller supplies a writable word at this non-null pointer.
            unsafe { *value = reg_value };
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
    if is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to the cursor and saved register.
    unsafe { RemoteCursor::update(cursor, |c| c.set_reg(reg, value)) }
}

/// Read a floating-point register into its C ABI representation.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The output must hold one writable C floating-point register.
pub unsafe fn get_fpreg(cursor: *mut UnwCursor, reg: c_int, value: *mut UnwFpreg) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    if !is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: The caller supplies an initialized, exclusive cursor and writable FP value.
    match unsafe { RemoteCursor::load(cursor) } {
        Ok(c) => {
            let mut out = UnwFpreg::default();
            // SAFETY: Read mode only writes to out.
            let rc = unsafe { c.transfer_fp(reg, &mut out, false) };
            if rc == 0 {
                // SAFETY: The caller supplies one output FP union.
                unsafe { value.write(out) };
            }
            rc
        }
        Err(e) => e.to_c_return(),
    }
}

/// Write a floating-point register through the cursor’s saved location.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The saved register location must allow writes. A C caller may assign only the union
/// member that holds the register, so `value` is initialized at the width of `reg`: ten bytes
/// for an x87 register, eight for an XMM half and 16 for an XMM register.
pub unsafe fn set_fpreg(cursor: *mut UnwCursor, reg: c_int, union: MaybeUninit<UnwFpreg>) -> c_int {
    let width = match reg {
        ST0..=ST7 => 10,
        XMM0_LO..=XMM7_HI => 8,
        XMM0..=XMM7 => 16,
        _ => return UnwindError::BadReg.to_c_return(),
    };
    let mut value = UnwFpreg::default();
    // SAFETY: The caller initialized the first width bytes, and width is at most 16, the size
    // of both values.
    unsafe {
        ptr::copy_nonoverlapping(union.as_ptr().cast(), value.0.as_mut_ptr(), width);
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::load(cursor) }.map_or_else(UnwindError::to_c_return, |c| {
        // SAFETY: The caller permits writing the saved register.
        unsafe { c.transfer_fp(reg, &mut value, true) }
    })
}

impl RemoteCursor {
    fn backing_location(&self, reg: c_int) -> Result<RegisterLocation, UnwindError> {
        match unw_to_dwarf(reg).map(|dwarf| self.location(dwarf)) {
            Some(RegisterLocation::Reg(dwarf)) => dwarf_to_unw(dwarf as u64)
                .map_or(Ok(RegisterLocation::Null), |reg| {
                    self.captured_location(reg)
                }),
            Some(location) => Ok(location),
            None => self.captured_location(reg),
        }
    }

    /// Location of a register in the capture or signal frame.
    fn captured_location(&self, reg: c_int) -> Result<RegisterLocation, UnwindError> {
        #[cfg(target_arch = "x86")]
        if let Some(local) = self.local {
            let integer = unw_to_dwarf(reg).is_some();
            let slot = if local.generic
                && (integer
                    || (self.signal.is_none() || matches!(reg, 22 | 50 | 51))
                        && (0..=60).contains(&reg)
                        && reg != CFA)
            {
                return Ok(RegisterLocation::Reg(reg));
            } else if integer {
                signal::greg_slot(local.context as u64 + 20, reg)
            } else {
                local.extra_slot(self.signal, reg)
            };
            return Ok(slot.map_or(RegisterLocation::Null, |(addr, _)| {
                RegisterLocation::Mem(addr)
            }));
        }
        if unw_to_dwarf(reg).is_some() {
            return Ok(RegisterLocation::Reg(reg));
        }
        Ok(match self.signal {
            Some(signal) => self
                .target
                .signal_slot(signal, reg)?
                .map_or(RegisterLocation::Null, |(addr, _)| {
                    RegisterLocation::Mem(addr)
                }),
            None if extra_register(reg) => RegisterLocation::Reg(reg),
            None => RegisterLocation::Null,
        })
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
    // SAFETY: The C caller supplies exclusive access to its cursor.
    let cursor = match unsafe { RemoteCursor::load(cursor) } {
        Ok(cursor) => cursor,
        Err(e) => return e.to_c_return(),
    };
    let explicit = cursor
        .simd_save(reg)
        .or_else(|| cursor.explicit_save(reg).map(|(location, _)| location));
    let location = match explicit {
        Some(RegisterLocation::Reg(source)) => cursor.captured_location(source),
        Some(explicit) => Ok(explicit),
        None => cursor.backing_location(reg),
    };
    let location = match location {
        Ok(loc) => loc,
        Err(e) => return e.to_c_return(),
    };
    // Reject multi-byte save locations whose span wraps past the 32-bit address space.
    let width: u64 = match reg {
        ST0..=ST7 => 10,
        XMM0_LO..=XMM7_HI => 8,
        XMM0..=XMM7 => 16,
        44..=49 => 2,
        _ => 4,
    };
    if let RegisterLocation::Mem(addr) = location
        && (UnwWord::try_from(addr).is_err() || addr > u64::from(UnwWord::MAX) - (width - 1))
    {
        return UnwindError::BadReg.to_c_return();
    }
    let (kind, u) = match location {
        RegisterLocation::Reg(regnum) => (UnwSaveLocType::Reg, UnwSaveLocUnion { regnum }),
        RegisterLocation::Mem(addr) => (
            UnwSaveLocType::Memory,
            UnwSaveLocUnion {
                addr: addr as UnwWord,
            },
        ),
        _ => (UnwSaveLocType::None, UnwSaveLocUnion { addr: 0 }),
    };
    // SAFETY: The C caller supplies a writable descriptor at this non-null pointer.
    unsafe {
        *loc = UnwSaveLoc {
            kind,
            u,
            extra: UnwTdepSaveLoc::default(),
        }
    };
    0
}

/// Query signal-frame status using the current instruction and cursor state.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call.
pub unsafe fn is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // Intended: only the instructions are examined, and unreadable ones give 0, as in
    // libunwind's i386 port. See docs/intended-behaviour.md.
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::load(cursor) }
        .and_then(|c| Ok(c.frame.is_linux_signal_trampoline(&c.target.memory()?)))
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// Query whether the cursor is in a procedure linkage table entry.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call.
pub unsafe fn is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // The pinned i386 backend reports zero for this query, including for i386 PLT entries.
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::load(cursor) }.map_or_else(UnwindError::to_c_return, |_| 0)
}

/// Look up the procedure descriptor for the current frame.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. Provide writable storage for one procedure descriptor.
pub unsafe fn get_proc_info(cursor: *mut UnwCursor, pi: *mut UnwProcInfo) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    let c = match unsafe { RemoteCursor::load(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Report
    // a remote DYNAMIC registration's metadata for a cursor too.

    // SAFETY: The initialized target is live and the output pointer belongs to the caller.
    let rc = unsafe {
        addr_space::get_proc_info_by_ip(
            c.target.as_ptr,
            c.frame.lookup_ip() as UnwWord,
            pi,
            c.target.arg,
        )
    };
    if rc == 0 {
        return rc;
    }
    // The pinned i386 ABI reports the exact PC as a one-byte procedure when lookup fails.
    // Intended for every lookup error: see docs/intended-behaviour.md.
    let pc = c.frame.pc() as UnwWord;
    // SAFETY: The C caller supplies writable procedure info storage.
    unsafe {
        pi.write(UnwProcInfo {
            start_ip: pc,
            end_ip: pc.wrapping_add(1),
            lsda: 0,
            handler: 0,
            gp: 0,
            flags: 0,
            format: UnwDynInfoFormat::Dynamic as c_int,
            unwind_info_size: 0,
            unwind_info: ptr::null_mut(),
            extra: Default::default(),
        })
    };
    0
}

// SAFETY: The caller keeps the initialized cursor live and supplies a
// writable offset word when non-null. The lookup must honor that contract.
unsafe fn cursor_name(
    cursor: *mut UnwCursor,
    offset: *mut UnwWord,
    lookup: impl FnOnce(Target, UnwWord, *mut UnwWord) -> c_int,
) -> c_int {
    // SAFETY: The caller supplies exclusive access to an initialized cursor.
    let c = match unsafe { RemoteCursor::load(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // DWARF 5 §6.4.4: resolve the caller at the call site. Both name
    // APIs report the offset of the saved PC, including a return at end.
    let ip = c.frame.lookup_ip() as UnwWord;
    let mut dummy = 0;
    let out = if offset.is_null() { &mut dummy } else { offset };
    let rc = lookup(c.target, ip, out);
    // The pinned i386 cursor adjusts only successful lookups. With a truncated
    // name the output keeps the provider's offset, if it supplied one.
    // Intended: see docs/intended-behaviour.md.
    if rc == 0 && !offset.is_null() {
        // SAFETY: The successful lookup wrote the caller's offset.
        unsafe { *offset = (*offset).wrapping_add(c.frame.pc() as UnwWord - ip) };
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
    // SAFETY: The cursor retains the target and argument, and the
    // caller supplies len writable bytes and an optional offset word.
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
    // SAFETY: The cursor retains the target and argument, and the
    // caller supplies len writable bytes and an optional offset word.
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
    // SAFETY: The caller provides an initialized, exclusively accessible cursor.
    let c = match unsafe { RemoteCursor::load(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The cursor retains its live target and argument. The callback
    // accepts the token and a temporary row for the reported IP range.
    unsafe {
        dwarf::reg_states_iterate(
            c.target.as_ptr,
            c.target.arg,
            c.frame.lookup_ip() as UnwWord,
            1,
            cb,
            token,
        )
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
            dwarf::apply_saved_state(state, |_, row, memory| c.apply(row, Some(memory)))
        })
    }
}

/// Transfer control to the frame identified by the cursor.
///
/// # Safety
/// The cursor and its address space, callbacks and callback argument must remain valid for the
/// call. The frame must be a live continuation for which the address space supports resumption.
pub unsafe fn resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    let mut c = match unsafe { RemoteCursor::load(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    let target = c.target;
    let Some(resume) = target.accessors().resume else {
        return UnwindError::Invalid.to_c_return();
    };

    #[cfg(target_arch = "x86")]
    if c.local.is_some() {
        // Release the debug claim before the transfer, which need not return.
        c.release_claim();
        // SAFETY: The native accessor collects all values before transferring control.
        return unsafe { resume(target.as_ptr, cursor, target.arg) };
    }

    // unw_resume(3) installs the cursor's register values before delegating to the resume
    // accessor. Read them first so writes cannot change a different register's source value.
    let mut registers = [None; DWARF_TO_UNW.len()];
    for (column, reg) in DWARF_TO_UNW.into_iter().enumerate() {
        if c.exception_args
            .get(reg as usize)
            .is_some_and(Option::is_some)
            || c.frame.location(column as u64) != RegisterLocation::Null
            || matches!(column as u64, EIP | ESP)
        {
            match c.get_reg(reg) {
                Ok(value) => registers[column] = Some(value),
                Err(e) => return e.to_c_return(),
            }
        }
    }
    let saves = c
        .simd_snapshot()
        .and_then(|simd| Ok((simd, c.other_snapshot(|reg| target.provides(reg))?)));
    let installed = saves.and_then(|(simd, others)| match c.signal {
        Some(signal) => target.restore_signal(signal, simd, &others),
        None => {
            simd.install(target)?;
            others.install(target)
        }
    });
    if let Err(e) = installed {
        return e.to_c_return();
    }
    // DEVIATION(x86-resume-write-error, unw_resume man page): Leave the
    // process stopped if any recovered register could not be read or installed.
    for (reg, value) in DWARF_TO_UNW.into_iter().zip(registers) {
        if let Some(mut value) = value {
            let rc = target.register(reg, &mut value, 1);
            if rc != 0 {
                return UnwindError::from_c_code(rc)
                    .unwrap_or(UnwindError::BadReg)
                    .to_c_return();
            }
        }
    }

    c.release_claim();
    // SAFETY: The caller's callback receives its address space, cursor and original argument.
    unsafe { resume(target.as_ptr, cursor, target.arg) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};
    use reunwind_cabi_common::abi::{LocalSpace, UnwAccessors};

    // `libunwind.so.11` exports this symbol (libunwind-dynamic.h). The unit tests do not
    // link that library. No test here has a native local cursor, so none calls it.
    #[cfg(target_arch = "x86")]
    // SAFETY: No other object in the test binary defines this symbol.
    #[unsafe(no_mangle)]
    extern "C" fn _U_dyn_info_list_addr() -> u32 {
        0
    }

    static FOREIGN_CALLBACK_CALLED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn foreign_reg(
        _: UnwAddrSpacePtr,
        _: c_int,
        _: *mut UnwWord,
        _: c_int,
        _: *mut c_void,
    ) -> c_int {
        FOREIGN_CALLBACK_CALLED.store(true, Ordering::Relaxed);
        0
    }

    #[test]
    fn init_remote_rejects_foreign_address_space_before_callbacks() {
        #[repr(C)]
        struct ForeignSpace {
            magic: u64,
            pad: [u64; 16],
        }
        let mut foreign = ForeignSpace {
            magic: 0xDEAD_BEEF_CAFE_BABE,
            pad: [0; 16],
        };
        let mut cursor = UnwCursor::default();
        FOREIGN_CALLBACK_CALLED.store(false, Ordering::Relaxed);
        // SAFETY: Both pointers are aligned and live for the duration of the call.
        let rc = unsafe {
            init_remote(
                &mut cursor,
                (&raw mut foreign).cast(),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, UnwindError::Invalid.to_c_return());
        assert!(!FOREIGN_CALLBACK_CALLED.load(Ordering::Relaxed));

        // Also ensure an unowned buffer containing real callbacks is rejected before any callback.
        #[repr(C)]
        struct ForeignWithAccessors {
            accessors: UnwAccessors<{ crate::CURSOR_WORDS }, UnwWord, UnwFpreg>,
            pad: [u64; 32],
        }
        let mut with_cb = ForeignWithAccessors {
            accessors: {
                let mut acc = UnwAccessors::empty();
                acc.access_reg = Some(foreign_reg);
                acc
            },
            pad: [0; 32],
        };
        // SAFETY: Both pointers are aligned and live for the duration of the call.
        let rc = unsafe {
            init_remote(
                &mut cursor,
                (&raw mut with_cb).cast(),
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, UnwindError::Invalid.to_c_return());
        assert!(!FOREIGN_CALLBACK_CALLED.load(Ordering::Relaxed));
    }

    #[test]
    fn remote_resume_respects_undefined_mxcsr_over_signal_frame() {
        struct MockTarget {
            mem: [u8; 0x300],
            mxcsr_written: bool,
            eflags_written: Option<u32>,
            resumed: bool,
        }

        const BASE: u32 = 0x1000;
        const RT_CODE: u32 = BASE;
        const RT_FRAME: u32 = BASE + 0x100;
        const SC: u32 = RT_FRAME + 164;
        const FP: u32 = BASE + 0x200;

        unsafe extern "C" fn mock_reg(
            _: UnwAddrSpacePtr,
            reg: c_int,
            val: *mut UnwWord,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Test passes a live `&mut MockTarget`.
            let t = unsafe { &mut *(arg as *mut MockTarget) };
            if write != 0 {
                // SAFETY: Caller provides readable word.
                let v = unsafe { *val };
                if reg == simd::MXCSR {
                    t.mxcsr_written = true;
                }
                if reg == 9 {
                    t.eflags_written = Some(v);
                }
                return 0;
            }
            let out = match reg {
                7 => RT_FRAME + 4, // ESP at rt_sigreturn entry
                8 => RT_CODE,      // EIP at rt_sigreturn entry
                9 => 0x0202,       // EFLAGS
                43 => 0x1f80,      // MXCSR
                0..=6 => 0,
                _ => return UnwindError::BadReg.to_c_return(),
            };
            // SAFETY: Caller provides writable word.
            unsafe { *val = out };
            0
        }

        unsafe extern "C" fn mock_mem(
            _: UnwAddrSpacePtr,
            addr: UnwWord,
            val: *mut UnwWord,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            if write != 0 || addr < BASE || addr + 4 > BASE + 0x300 {
                return UnwindError::Invalid.to_c_return();
            }
            // SAFETY: Test passes a live `&MockTarget`.
            let t = unsafe { &*(arg as *const MockTarget) };
            let off = (addr - BASE) as usize;
            let bytes: [u8; 4] = t.mem[off..off + 4].try_into().unwrap();
            // SAFETY: Caller provides writable word.
            unsafe { *val = u32::from_le_bytes(bytes) };
            0
        }

        unsafe extern "C" fn mock_resume(
            _: UnwAddrSpacePtr,
            _: *mut UnwCursor,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Test passes a live `&mut MockTarget`.
            let t = unsafe { &mut *(arg as *mut MockTarget) };
            t.resumed = true;
            0
        }

        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static SPACE: LocalSpace<{ crate::CURSOR_WORDS }, UnwFpreg, UnwWord> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(mock_reg);
            acc.access_mem = Some(mock_mem);
            acc.resume = Some(mock_resume);
            LocalSpace::new(acc, &CACHE)
        };

        let mut target = MockTarget {
            mem: [0; 0x300],
            mxcsr_written: false,
            eflags_written: None,
            resumed: false,
        };
        // Write rt_sigreturn trampoline bytes at RT_CODE.
        target.mem[0..7].copy_from_slice(&[0xb8, 0xad, 0, 0, 0, 0xcd, 0x80]);
        // Populate sigcontext_32 at SC: interrupted ESP = BASE + 0x80, EIP = BASE + 0x40,
        // EFLAGS = 0x0246, fpstate = FP.
        let put32 = |mem: &mut [u8], addr: u32, v: u32| {
            let off = (addr - BASE) as usize;
            mem[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put32(&mut target.mem, SC + 28, BASE + 0x80); // ESP
        put32(&mut target.mem, SC + 56, BASE + 0x40); // EIP
        put32(&mut target.mem, SC + 64, 0x0246); // EFLAGS
        put32(&mut target.mem, SC + 76, FP); // fpstate
        // fpstate: magic == X86_FXSR_MAGIC (upper 16 bits == 0), mxcsr at +136 = 0x9fc0.
        put32(&mut target.mem, FP + 108, 0);
        put32(&mut target.mem, FP + 136, 0x9fc0);
        // Caller's return address at interrupted ESP.
        put32(&mut target.mem, BASE + 0x80, BASE + 0x60);

        let arg = (&raw mut target).cast::<c_void>();
        let mut cursor = UnwCursor::default();
        // SAFETY: Static address space, live target and cursor for this test.
        unsafe {
            assert_eq!(init_remote(&mut cursor, SPACE.as_ptr(), arg), 0);
            // Step 1: step out of rt_sigreturn signal frame.
            assert_eq!(step(&mut cursor), 1);

            // Step 2: apply a DWARF row with DW_CFA_undefined 39 (MXCSR).
            let mut row = reunwind_dwarf::CfiRegState::new(EIP, 4, false);
            row.cfa = reunwind_dwarf::CfaRule::RegisterOffset {
                reg: ESP,
                offset: 4,
            };
            row.set_reg_rule(EIP, reunwind_dwarf::RegRule::Offset(-4))
                .unwrap();
            row.set_reg_rule(39, reunwind_dwarf::RegRule::Undefined)
                .unwrap();
            let mut c = RemoteCursor::load(&mut cursor).unwrap();
            assert_eq!(c.apply(&row, None), Ok(true));
            let (state, claim) = c.into_parts();
            (&raw mut cursor)
                .cast::<RemoteCursor>()
                .write_unaligned(state);
            drop(claim);

            // Remote resume must NOT restore MXCSR from the signal frame, while still
            // restoring un-overridden EFLAGS from the signal frame.
            assert_eq!(resume(&mut cursor), 0);
            assert!(target.resumed);
            assert!(!target.mxcsr_written);
            assert_eq!(target.eflags_written, Some(0x0246));
        }
    }

    #[test]
    fn dwarf_expressions_read_fresh_and_post_signal_auxiliary_registers() {
        const BASE: u32 = 0x2_0000;
        const RT_CODE: u32 = BASE;
        const RT_FRAME: u32 = BASE + 0x100;
        const SC: u32 = RT_FRAME + 164;
        const FP: u32 = BASE + 0x200;
        const EXPR_BASE: u32 = BASE + 0x2c0;

        struct MockTarget {
            mem: [u8; 0x300],
        }

        unsafe extern "C" fn mock_reg(
            _: UnwAddrSpacePtr,
            reg: c_int,
            val: *mut UnwWord,
            write: c_int,
            _: *mut c_void,
        ) -> c_int {
            if write != 0 {
                return UnwindError::ReadOnlyReg.to_c_return();
            }
            let out = match reg {
                7 => RT_FRAME + 4, // ESP
                8 => RT_CODE,      // EIP
                9 => 0x0202,       // fresh EFLAGS
                43 => 0x1f80,      // fresh MXCSR
                0..=6 => 0,
                _ => return UnwindError::BadReg.to_c_return(),
            };
            // SAFETY: Caller provides writable word.
            unsafe { *val = out };
            0
        }

        unsafe extern "C" fn mock_mem(
            _: UnwAddrSpacePtr,
            addr: UnwWord,
            val: *mut UnwWord,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            if write != 0 || addr < BASE || addr + 4 > BASE + 0x300 {
                return UnwindError::Invalid.to_c_return();
            }
            // SAFETY: Test passes a live `&MockTarget`.
            let t = unsafe { &*(arg as *const MockTarget) };
            let off = (addr - BASE) as usize;
            let bytes: [u8; 4] = t.mem[off..off + 4].try_into().unwrap();
            // SAFETY: Caller provides writable word.
            unsafe { *val = u32::from_le_bytes(bytes) };
            0
        }

        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static SPACE: LocalSpace<{ crate::CURSOR_WORDS }, UnwFpreg, UnwWord> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(mock_reg);
            acc.access_mem = Some(mock_mem);
            LocalSpace::new(acc, &CACHE)
        };

        let mut target = MockTarget { mem: [0; 0x300] };
        let put32 = |mem: &mut [u8], addr: u32, v: u32| {
            let off = (addr - BASE) as usize;
            mem[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        // rt_sigreturn trampoline bytes at RT_CODE.
        target.mem[0..7].copy_from_slice(&[0xb8, 0xad, 0, 0, 0, 0xcd, 0x80]);
        // Return PC at initial ESP for the fresh-capture DWARF step.
        put32(&mut target.mem, RT_FRAME + 4, BASE + 0x50);
        // Interrupted sigcontext at SC: ESP = BASE+0x80, EIP = BASE+0x40, EFLAGS = 0x0246, FP.
        put32(&mut target.mem, SC + 28, BASE + 0x80);
        put32(&mut target.mem, SC + 56, BASE + 0x40);
        put32(&mut target.mem, SC + 64, 0x0246);
        put32(&mut target.mem, SC + 76, FP);
        put32(&mut target.mem, FP + 108, 0); // X86_FXSR_MAGIC
        put32(&mut target.mem, FP + 136, 0x9fc0); // post-signal MXCSR
        put32(&mut target.mem, BASE + 0x80, BASE + 0x60);
        // DWARF expressions at EXPR_BASE:
        // [0..2]: DW_OP_breg9 0 (0x79 0x00) -> EFLAGS
        // [4..7]: DW_OP_bregx 39 0 (0x92 0x27 0x00) -> MXCSR
        let e_off = (EXPR_BASE - BASE) as usize;
        target.mem[e_off..e_off + 2].copy_from_slice(&[0x79, 0x00]);
        target.mem[e_off + 4..e_off + 7].copy_from_slice(&[0x92, 39, 0x00]);

        let mut row = reunwind_dwarf::CfiRegState::new(EIP, 4, false);
        row.cfa = reunwind_dwarf::CfaRule::RegisterOffset {
            reg: ESP,
            offset: 4,
        };
        row.set_reg_rule(EIP, reunwind_dwarf::RegRule::Offset(-4))
            .unwrap();
        row.set_reg_rule(
            0, // EAX <- EFLAGS
            reunwind_dwarf::RegRule::ValExpression {
                addr: u64::from(EXPR_BASE),
                len: 2,
            },
        )
        .unwrap();
        row.set_reg_rule(
            3, // EBX <- MXCSR
            reunwind_dwarf::RegRule::ValExpression {
                addr: u64::from(EXPR_BASE + 4),
                len: 3,
            },
        )
        .unwrap();

        let arg = (&raw const target).cast::<c_void>().cast_mut();
        // 1. Fresh capture: reads EFLAGS (0x0202) and MXCSR (0x1f80) via access_reg.
        let mut cursor = UnwCursor::default();
        // SAFETY: Static address space, live target and cursor for this test.
        unsafe {
            assert_eq!(init_remote(&mut cursor, SPACE.as_ptr(), arg), 0);
            let mut c = RemoteCursor::load(&mut cursor).unwrap();
            assert_eq!(c.apply(&row, None), Ok(true));
            let (state, claim) = c.into_parts();
            (&raw mut cursor)
                .cast::<RemoteCursor>()
                .write_unaligned(state);
            drop(claim);
            let (mut eax, mut ebx) = (0, 0);
            assert_eq!(get_reg(&mut cursor, 0, &mut eax), 0);
            assert_eq!(get_reg(&mut cursor, 3, &mut ebx), 0);
            assert_eq!(eax, 0x0202);
            assert_eq!(ebx, 0x1f80);
        }

        // 2. Post-signal capture: reads EFLAGS (0x0246) and MXCSR (0x9fc0) from sigcontext/fpstate.
        let mut sig_cursor = UnwCursor::default();
        // SAFETY: Static address space, live target and cursor for this test.
        unsafe {
            assert_eq!(init_remote(&mut sig_cursor, SPACE.as_ptr(), arg), 0);
            assert_eq!(step(&mut sig_cursor), 1);
            let mut c = RemoteCursor::load(&mut sig_cursor).unwrap();
            assert_eq!(c.apply(&row, None), Ok(true));
            let (state, claim) = c.into_parts();
            (&raw mut sig_cursor)
                .cast::<RemoteCursor>()
                .write_unaligned(state);
            drop(claim);
            let (mut eax, mut ebx) = (0, 0);
            assert_eq!(get_reg(&mut sig_cursor, 0, &mut eax), 0);
            assert_eq!(get_reg(&mut sig_cursor, 3, &mut ebx), 0);
            assert_eq!(eax, 0x0246);
            assert_eq!(ebx, 0x9fc0);
        }
    }

    #[test]
    fn get_save_loc_rejects_wrapping_multi_byte_addresses() {
        unsafe extern "C" fn mock_reg(
            _: UnwAddrSpacePtr,
            _: c_int,
            val: *mut UnwWord,
            write: c_int,
            _: *mut c_void,
        ) -> c_int {
            if write == 0 && !val.is_null() {
                // SAFETY: Caller supplies a writable word.
                unsafe { *val = 0x1000 };
            }
            0
        }
        unsafe extern "C" fn mock_mem(
            _: UnwAddrSpacePtr,
            _: UnwWord,
            val: *mut UnwWord,
            _: c_int,
            _: *mut c_void,
        ) -> c_int {
            // SAFETY: Caller supplies a writable word.
            unsafe { *val = 0x2000 };
            0
        }
        static MEM_CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static MEM_SPACE: LocalSpace<{ crate::CURSOR_WORDS }, UnwFpreg, UnwWord> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(mock_reg);
            acc.access_mem = Some(mock_mem);
            LocalSpace::new(acc, &MEM_CACHE)
        };
        let mut cursor = UnwCursor::default();
        // SAFETY: Static address space and valid cursor storage.
        unsafe {
            assert_eq!(
                init_remote(&mut cursor, MEM_SPACE.as_ptr(), ptr::null_mut()),
                0
            );
            let mut c = RemoteCursor::load(&mut cursor).unwrap();
            let mut row = reunwind_dwarf::CfiRegState::new(EIP, 4, false);
            row.cfa = reunwind_dwarf::CfaRule::RegisterOffset {
                reg: ESP,
                offset: 0,
            };
            row.set_reg_rule(EIP, reunwind_dwarf::RegRule::ValOffset(0x1000))
                .unwrap();
            // EAX (column 0): 4-byte GPR at 0xFFFF_FFFD wraps past u32::MAX.
            row.set_reg_rule(0, reunwind_dwarf::RegRule::Offset(0xFFFF_EFFD))
                .unwrap();
            // ECX (column 1): 4-byte GPR at 0xFFFF_FFFC fits inside u32::MAX.
            row.set_reg_rule(1, reunwind_dwarf::RegRule::Offset(0xFFFF_EFFC))
                .unwrap();
            // XMM0 (column 21): 16-byte register at 0xFFFF_FFF5 wraps past u32::MAX.
            row.set_reg_rule(21, reunwind_dwarf::RegRule::Offset(0xFFFF_EFF5))
                .unwrap();
            assert_eq!(c.apply(&row, None), Ok(true));
            let (state, claim) = c.into_parts();
            (&raw mut cursor)
                .cast::<RemoteCursor>()
                .write_unaligned(state);
            drop(claim);

            let mut loc = core::mem::MaybeUninit::<UnwSaveLoc>::uninit();
            assert_eq!(
                get_save_loc(&mut cursor, DWARF_TO_UNW[0], loc.as_mut_ptr()),
                UnwindError::BadReg.to_c_return()
            );
            assert_eq!(
                get_save_loc(&mut cursor, DWARF_TO_UNW[1], loc.as_mut_ptr()),
                0
            );
            let ecx_loc = loc.assume_init();
            assert_eq!(ecx_loc.kind, UnwSaveLocType::Memory);
            assert_eq!(ecx_loc.u.addr, 0xFFFF_FFFC);
            assert_eq!(get_save_loc(&mut cursor, crate::XMM0, loc.as_mut_ptr()), 0);
            assert_eq!(loc.assume_init().kind, UnwSaveLocType::None);
        }
    }
}
