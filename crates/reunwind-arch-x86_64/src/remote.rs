// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Remote x86-64 unwinding engine, register-state cache, and `dwarf_search_unwind_table`.

use core::ffi::{c_char, c_int, c_void};
use core::mem::{align_of, size_of};

use reunwind_cabi_common::x86_64_extended::{COMPANION_RFLAGS, ExtendedRegister, RFLAGS_COLUMN};
use reunwind_core::{MemoryAccess, StopWatch, UnwRegnum, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, FrameRules, RegisterLocation as RegLoc, RegisterReader};
use reunwind_os::maps::with_local_image;

use crate::abi::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo, UnwRegStatesCallback,
    UnwSaveLoc, UnwSaveLocUnion, UnwTdepProcInfo, UnwTdepSaveLoc, UnwWord,
};
use crate::context::{self, REG_OFFSETS};
use crate::fallback;
use crate::regs::X86_64Regnum;

/// Magic sentinel validating an initialized `RemoteCursor` inside `UnwCursor::opaque`.
const CURSOR_MAGIC: u64 = 0x5255_5743_5838_3634;

/// Number of general-purpose + RIP DWARF register slots tracked for x86-64
/// (AMD64 psABI v1.0 §3.6.2, Figure 3.36: DWARF regs 0..=16).
const NUM_REGS: usize = 17;

/// Locations of the opmask and APX registers, which have no public number.
type ExtendedLocs = [RegLoc; ExtendedRegister::COUNT];
/// Slot index of DWARF column 49 (`%rflags`) in [`compute_extended`]'s scratch array.
const RFLAGS_EXTRA_INDEX: usize = ExtendedRegister::COUNT;

pub use reunwind_cabi_common::addr_space::{
    create_addr_space, destroy_addr_space, flush_cache, flush_cache_for_arch, get_accessors,
    get_elf_filename_by_ip, get_proc_info_by_ip, get_proc_name_by_ip, set_cache_size,
    set_caching_policy, set_iterate_phdr_function,
};
pub use reunwind_cabi_common::cache::{
    RS_CACHE_ENTRIES, RS_CACHE_SHARD_ENTRIES, RS_CACHE_SHARDS, RsCache, RsCacheEpoch,
    current_thread_tag,
};
#[cfg(target_arch = "x86_64")]
pub use reunwind_cabi_common::debug_frame::find_debug_frame as dwarf_find_debug_frame;
use reunwind_cabi_common::dwarf;
pub use reunwind_cabi_common::dwarf::{
    UNW_PI_FLAG_SIGNAL_FRAME, dwarf_find_unwind_table, dwarf_search_unwind_table,
    get_proc_info_in_range,
};
#[cfg(target_arch = "x86_64")]
pub use reunwind_cabi_common::x86_64_fpreg_trampoline;

/// No provider reports this offset for a name lookup, so it marks one that wrote nothing.
const UNSET_OFFSET: UnwWord = UnwWord::MAX;

pub type AccessorMemory =
    reunwind_cabi_common::addr_space::AccessorMemory<{ crate::UNW_TDEP_CURSOR_LEN }>;

impl fallback::CodeMemory for AccessorMemory {
    fn byte(&self, addr: u64) -> Option<u8> {
        self.read_u8(addr).ok()
    }
}

/// Lets a decoder treat failed reads as unknown while its caller still sees
/// an explicit stop.
impl fallback::CodeMemory for StopWatch<'_> {
    fn byte(&self, addr: u64) -> Option<u8> {
        // A second candidate (e.g. mold after a lazy PLT probe) must not
        // call the accessor again after it requested a stop.
        self.result().ok()?;
        self.read_u8(addr).ok()
    }
}

/// A heuristic treats a failed read as unknown, except for an explicit stop.
fn probe<T>(result: Result<T, UnwindError>) -> Result<Option<T>, UnwindError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        Err(_) => Ok(None),
    }
}

/// Internal x86-64 cursor layout stored inside `UnwCursor::opaque`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RemoteCursor {
    magic: u64,
    as_ptr: UnwAddrSpacePtr,
    as_arg: *mut c_void,
    ip: u64,
    cfa: u64,
    /// Non-zero when this cursor has stepped out of a signal frame; holds the
    /// address of the signal `ucontext_t` so `unw_resume` can restore `uc_sigmask`.
    sigcontext_addr: u64,
    use_prev_instr: u8,
    /// `1` when this frame was reached by stepping through a signal frame: a frame whose
    /// CIE carries the `S` augmentation (GCC `.eh_frame` extension; LSB Core 5.0 §10.6.1.1
    /// lists the augmentation string) or a signal frame recognized by its trampoline.
    /// The frame's IP is then the interrupted instruction, not a return address.
    after_sigframe: u8,
    /// The zero IP is an indirect call's target: that of a fresh stopped frame or one a
    /// signal interrupted. Any other zero IP ends the walk.
    null_call: bool,
    /// DWARF columns with actual saves, distinct from the initial register
    /// bindings that allow reading scratch registers in a fresh cursor.
    saved_regs: u32,
    locs: [RegLoc; NUM_REGS],
    /// Kept apart, so that ordinary steps do not copy them.
    extended: ExtendedLocs,
    /// Save location for `%rflags` (AMD64 psABI §3.6.2, DWARF column 49), recovered from a
    /// signal frame or explicit CFI rule.
    rflags: RegLoc,
    // libunwind-x86_64.h: RAX and RDX are the first two public numbers.
    // These arguments are for resume only. CFI still reads the original bank.
    exception_args: [Option<UnwWord>; crate::UNW_TDEP_NUM_EH_REGS as usize],
}

// Compile-time ABI invariant: `RemoteCursor` MUST fit inside `UnwCursor` with compatible alignment.
const _: () = assert!(size_of::<RemoteCursor>() <= size_of::<UnwCursor>());
const _: () = assert!(align_of::<RemoteCursor>() <= align_of::<UnwCursor>());

impl RemoteCursor {
    /// SAFETY: A non-null, aligned pointer must have a readable initial word.
    /// The marker identifies the backend. It cannot establish ownership.
    unsafe fn cursor_ptr_valid(cursor: *mut UnwCursor) -> bool {
        if cursor.is_null() || !cursor.cast::<Self>().is_aligned() {
            return false;
        }
        // SAFETY: The caller supplies the initialized first word and we checked
        // its alignment. The repr(C) cursor starts with the u64 magic field.
        unsafe { cursor.cast::<u64>().read() == CURSOR_MAGIC }
    }

    /// SAFETY: The caller keeps the initialized cursor live and read-only
    /// for 'a. Its address space and callback argument must also remain live.
    #[inline]
    unsafe fn from_raw<'a>(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::ClaimedShared<'a, Self>, UnwindError> {
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        // SAFETY: The initialized cursor has a readable first word.
        if !unsafe { Self::cursor_ptr_valid(cursor) } {
            return Err(UnwindError::Invalid);
        }
        let raw = cursor.cast::<Self>();
        // SAFETY: The caller supplies shared access to an initialized cursor.
        // The marker selects this layout and the size assertions ensure it fits.
        let rc = unsafe { &*raw };
        if rc.as_ptr.is_null() {
            return Err(UnwindError::Invalid);
        }
        Ok(reunwind_cabi_common::cursor_claim::ClaimedShared::new(
            rc, claim,
        ))
    }

    /// SAFETY: The caller grants exclusive access to the initialized cursor
    /// for 'a and keeps its address space and callback argument live.
    #[inline]
    unsafe fn from_raw_mut<'a>(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::Claimed<'a, Self>, UnwindError> {
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        // SAFETY: The initialized cursor has a readable first word.
        if !unsafe { Self::cursor_ptr_valid(cursor) } {
            return Err(UnwindError::Invalid);
        }
        let raw = cursor.cast::<Self>();
        // SAFETY: The caller supplies exclusive access to the initialized
        // cursor. The marker selects this layout and it fits the C buffer.
        let rc = unsafe { &mut *raw };
        if rc.as_ptr.is_null() {
            return Err(UnwindError::Invalid);
        }
        Ok(reunwind_cabi_common::cursor_claim::Claimed::new(rc, claim))
    }

    #[inline]
    fn accessors(&self) -> UnwAccessors {
        // SAFETY: The cursor owner keeps this non-null address space live.
        unsafe { (*self.as_ptr).accessors }
    }

    #[inline]
    fn lookup_ip(&self) -> u64 {
        if self.use_prev_instr != 0 {
            self.ip.saturating_sub(1)
        } else {
            self.ip
        }
    }

    /// Report the offset of the cursor's IP from a lookup at [`Self::lookup_ip`]. A lookup
    /// that fails before it finds an offset leaves the caller's word untouched.
    ///
    /// # Safety
    /// A non-null `offp` must point to a writable word.
    unsafe fn write_offset(&self, rc: c_int, off: UnwWord, offp: *mut UnwWord) {
        let found = rc == 0 || (rc == UnwindError::NoMem.to_c_return() && off != UNSET_OFFSET);
        if found && !offp.is_null() {
            // SAFETY: Checked non-null, and the caller supplies a writable word.
            unsafe { *offp = off.wrapping_add(self.ip.wrapping_sub(self.lookup_ip())) };
        }
    }

    /// Location of a DWARF column (AMD64 psABI §3.6.2), or `Null` for a register that the
    /// cursor does not track.
    fn column_loc(&self, column: u64) -> RegLoc {
        if let Some(&loc) = usize::try_from(column).ok().and_then(|i| self.locs.get(i)) {
            loc
        } else if column == RFLAGS_COLUMN {
            if self.rflags != RegLoc::Null {
                self.rflags
            } else {
                // SAFETY: An initialized cursor keeps its address space live.
                let companion =
                    unsafe { crate::companion::is_companion(&(*self.as_ptr).accessors) };
                if companion {
                    RegLoc::Reg(COMPANION_RFLAGS)
                } else {
                    RegLoc::Null
                }
            }
        } else {
            ExtendedRegister::from_column(column).map_or(RegLoc::Null, |r| self.extended[r.index()])
        }
    }

    fn read_loc(&self, loc: RegLoc) -> Result<u64, UnwindError> {
        let acc = self.accessors();
        match loc {
            RegLoc::Null => Err(UnwindError::BadReg),
            RegLoc::Val(v) => Ok(v),
            RegLoc::Reg(regnum) => {
                let f = acc.access_reg.ok_or(UnwindError::Invalid)?;
                let mut val: UnwWord = 0;
                // SAFETY: Valid writable pointer passed to `access_reg`.
                let rc = unsafe { f(self.as_ptr, regnum, &mut val, 0, self.as_arg) };
                // Accessors return 0 on success and a negated `unw_error_t` on failure
                // (`libunwind` man page, `unw_create_addr_space(3)`); any non-zero
                // return leaves `val` undefined.
                if rc != 0 {
                    Err(reunwind_cabi_common::addr_space::register_error(rc))
                } else {
                    Ok(val)
                }
            }
            RegLoc::Mem(addr) => {
                // SAFETY: The initialized cursor keeps its address space and argument live.
                let mem = unsafe { AccessorMemory::from_addr_space(self.as_ptr, self.as_arg) }?;
                mem.read_u64(addr)
            }
        }
    }

    fn write_loc(&self, loc: RegLoc, mut val: u64) -> Result<(), UnwindError> {
        let acc = self.accessors();
        match loc {
            RegLoc::Null => Err(UnwindError::BadReg),
            RegLoc::Val(_) => Err(UnwindError::ReadOnlyReg),
            RegLoc::Reg(regnum) => {
                let f = acc.access_reg.ok_or(UnwindError::Invalid)?;
                // SAFETY: Valid readable pointer passed to `access_reg` with `write = 1`.
                let rc = unsafe { f(self.as_ptr, regnum, &mut val, 1, self.as_arg) };
                // Accessors return 0 on success and a negated `unw_error_t` on failure
                // (`libunwind` man page, `unw_create_addr_space(3)`); any non-zero
                // return leaves `val` undefined.
                if rc != 0 {
                    Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::BadReg))
                } else {
                    Ok(())
                }
            }
            RegLoc::Mem(addr) => {
                // SAFETY: The initialized cursor keeps its address space and argument live.
                let mem = unsafe { AccessorMemory::from_addr_space(self.as_ptr, self.as_arg) }?;
                let rc = mem.write_word(addr, val);
                if rc != 0 {
                    Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::Invalid))
                } else {
                    Ok(())
                }
            }
        }
    }
}

impl RegisterReader for RemoteCursor {
    fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError> {
        self.read_loc(self.column_loc(dwarf_reg))
    }
}

/// Initialize a remote x86-64 unwind cursor (`unw_init_remote`).
///
/// # Safety
///
/// The caller grants exclusive access to writable, aligned `unw_cursor_t`
/// storage. The address space, callbacks and argument must remain valid
/// for as long as the cursor or any copy is used.
pub unsafe fn init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards the caller's storage, address space and argument.
    unsafe { init_cursor(cursor, as_ptr, arg, Capture::Remote) }
}

/// unw_init_local(3): only an ordinary local capture holds a return IP.
/// A copied signal context still has all register saves, even when it
/// lacks the live frame needed for sigreturn.
pub(crate) enum Capture {
    Local,
    Remote,
    Signal { resume_context: u64 },
}

/// Initialize the cursor under one debug claim. Direct signal initialization
/// does not make `unw_is_signal_frame` report a trampoline.
///
/// # Safety
///
/// Same contract as [`init_remote`].
pub(crate) unsafe fn init_cursor(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
    capture: Capture,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject a
    // foreign space before the first callback. A cursor retains its space
    // for private cache and register access.
    //
    // SAFETY: The caller keeps a non-null handle live for the cursor.
    if cursor.is_null() || !unsafe { reunwind_cabi_common::abi::UnwAddrSpace::is_own(as_ptr) } {
        return UnwindError::Invalid.to_c_return();
    }
    // Reinitializing storage that another thread is actively using is
    // overlapping use: in debug builds hold a claim on the storage for the
    // whole initialization. Claiming never reads the storage, which may
    // be uninitialized.
    let _claim = match reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor) {
        Ok(claim) => claim,
        Err(e) => return e.to_c_return(),
    };

    let mut locs = [RegLoc::Null; NUM_REGS];
    for (i, slot) in locs.iter_mut().enumerate() {
        *slot = RegLoc::Reg(i as UnwRegnum);
    }
    let mut extended = [RegLoc::Null; ExtendedRegister::COUNT];
    // DEVIATION(x86-64-companion-extended, AMD64 psABI §3.6.2): Read opmask and APX registers
    // that CFI refers to through the ptrace and coredump companions, by private numbers.
    // Why: libunwind (commit 80cf9885) ends its register set at RIP. A walk stops at a frame
    // with its CFA or return address in such a register. Other accessors are never asked,
    // as they may index a table with the number without checking it.
    //
    // SAFETY: The caller keeps the address space live.
    if unsafe { crate::companion::is_companion(&(*as_ptr).accessors) } {
        for (i, slot) in extended.iter_mut().enumerate() {
            *slot = ExtendedRegister::from_index(i)
                .map_or(RegLoc::Null, |r| RegLoc::Reg(r.companion_number()));
        }
    }

    let mut rc = RemoteCursor {
        magic: CURSOR_MAGIC,
        exception_args: [None; crate::UNW_TDEP_NUM_EH_REGS as usize],
        as_ptr,
        as_arg: arg,
        ip: 0,
        cfa: 0,
        sigcontext_addr: match capture {
            Capture::Signal { resume_context } => resume_context,
            _ => 0,
        },
        use_prev_instr: u8::from(matches!(capture, Capture::Local)),
        after_sigframe: 0,
        null_call: false,
        saved_regs: if matches!(capture, Capture::Signal { .. }) {
            u32::MAX
        } else {
            0
        },
        locs,
        extended,
        rflags: match capture {
            Capture::Signal { resume_context } if resume_context != 0 => resume_context
                .checked_add(context::RFLAGS_OFFSET)
                .map_or(RegLoc::Null, RegLoc::Mem),
            _ => RegLoc::Null,
        },
    };

    let ip = match rc.read_loc(RegLoc::Reg(X86_64Regnum::Rip as UnwRegnum)) {
        Ok(v) => v,
        Err(e) => return e.to_c_return(),
    };
    let rsp = match rc.read_loc(RegLoc::Reg(X86_64Regnum::Rsp as UnwRegnum)) {
        Ok(v) => v,
        Err(e) => return e.to_c_return(),
    };
    rc.ip = ip;
    rc.null_call = ip == 0 && !matches!(capture, Capture::Local);
    rc.cfa = rsp;

    // SAFETY: The caller provides exclusive writable storage. The size
    // and alignment assertions above ensure the initialized cursor fits.
    unsafe {
        core::ptr::write(cursor.cast::<RemoteCursor>(), rc);
    }
    UnwindError::Success.to_c_return()
}

/// Read a general-purpose, IP, or CFA register from `cursor` (`unw_get_reg`).
///
/// # Safety
///
/// The caller supplies an initialized cursor and a writable word at `valp`.
pub unsafe fn get_reg(cursor: *mut UnwCursor, reg: c_int, valp: *mut UnwWord) -> c_int {
    if valp.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };

    let val = if let Some(&Some(value)) = c.exception_args.get(reg as usize) {
        Ok(value)
    } else if reg == X86_64Regnum::Cfa as c_int {
        Ok(c.cfa)
    } else if reg == X86_64Regnum::Rip as c_int {
        Ok(c.ip)
    } else if reg >= 0 && (reg as usize) < NUM_REGS {
        c.read_loc(c.locs[reg as usize])
    } else {
        Err(UnwindError::BadReg)
    };

    match val {
        Ok(v) => {
            // SAFETY: `valp` validated non-null above.
            unsafe { *valp = v };
            UnwindError::Success.to_c_return()
        }
        Err(e) => e.to_c_return(),
    }
}

/// Write a general-purpose or IP register in `cursor` (`unw_set_reg`).
///
/// # Safety
///
/// The caller has exclusive use of an initialized cursor for the call.
pub unsafe fn set_reg(cursor: *mut UnwCursor, reg: c_int, val: UnwWord) -> c_int {
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    let mut c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };

    // DEVIATION(x86-64-readonly-rsp, unw_set_reg man page): Reject writes to
    // the frame's stack pointer on a fresh cursor too, as for the CFA.
    // Why: At commit 80cf9885, writing RSP before the first step changes the
    // target register but not the cursor's CFA, so the frame no longer matches
    // its stack pointer. The same write fails once a step has recovered RSP.
    if reg == X86_64Regnum::Cfa as c_int || reg == X86_64Regnum::Rsp as c_int {
        return UnwindError::ReadOnlyReg.to_c_return();
    }
    if reg == X86_64Regnum::Rip as c_int {
        // DEVIATION(x86-rejected-ip-write, unw_set_reg man page): Keep
        // the cached IP and its backing location intact on a failed write.
        // Why: The i386 port updates the cache first since commit 9f32da41.
        // On both i386 and x86-64 at commit 80cf9885, unw_get_reg can report
        // the requested IP after unw_set_reg returns an accessor error.
        // Updating the cache only on success keeps it consistent with the
        // target after either access_reg or access_mem rejects a write.
        if let Err(error) = c.write_loc(c.locs[X86_64Regnum::Rip as usize], val) {
            return error.to_c_return();
        }
        c.ip = val;
        c.null_call = false;
        return UnwindError::Success.to_c_return();
    }
    if reg >= 0 && (reg as usize) < NUM_REGS {
        let idx = reg as usize;
        if let Some(slot) = c.exception_args.get_mut(idx) {
            *slot = Some(val);
            return UnwindError::Success.to_c_return();
        }
        match c.write_loc(c.locs[idx], val) {
            Ok(()) => UnwindError::Success.to_c_return(),
            Err(e) => e.to_c_return(),
        }
    } else {
        UnwindError::BadReg.to_c_return()
    }
}

/// Return the saved signal frame's `ucontext_t` address recorded if `cursor`
/// stepped out of a signal frame (`0` otherwise).
///
/// # Safety
///
/// `cursor` must be a valid initialized cursor.
pub(crate) unsafe fn cursor_sigcontext_addr(cursor: *mut UnwCursor) -> u64 {
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c.sigcontext_addr,
        Err(_) => 0,
    }
}

/// Snapshot all restorable general-purpose registers, RSP, and RIP from `cursor`.
///
/// Leaves registers whose location is `RegLoc::Null` as `None` (except RIP and RSP,
/// which are always required), and propagates read errors for any non-`Null` location.
///
/// # Safety
///
/// `cursor` must point to an initialized cursor whose address space remains live.
pub(crate) unsafe fn snapshot_regs(
    cursor: *mut UnwCursor,
) -> Result<[Option<UnwWord>; NUM_REGS], UnwindError> {
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = unsafe { RemoteCursor::from_raw(cursor) }?;
    c.snapshot_regs()
}

impl RemoteCursor {
    fn snapshot_regs(&self) -> Result<[Option<UnwWord>; NUM_REGS], UnwindError> {
        let mut registers = [None; NUM_REGS];
        for (index, slot) in registers.iter_mut().enumerate() {
            if let Some(&Some(value)) = self.exception_args.get(index) {
                *slot = Some(value);
            } else if index == X86_64Regnum::Rip as usize {
                *slot = Some(self.ip);
            } else if self.locs[index] != RegLoc::Null || index == X86_64Regnum::Rsp as usize {
                *slot = Some(self.read_loc(self.locs[index])?);
            }
        }
        Ok(registers)
    }
}

/// Resume execution at the state described by `cursor` (`unw_resume(3)`).
///
/// # Safety
///
/// `cursor` must be a valid initialized cursor.
pub unsafe fn resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    let c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    let acc = c.accessors();
    let Some(resume_fn) = acc.resume else {
        return UnwindError::Invalid.to_c_return();
    };

    // The local callback takes its own snapshot. Writing into its ucontext
    // first would change register-to-register saves before it reads them.
    // SAFETY: An initialized cursor keeps its address space live.
    if !unsafe { (*c.as_ptr).is_local } {
        // Snapshot before writing. A register may be another register's source.
        // DEVIATION(x86-resume-write-error, unw_resume man page): On x86-64 and
        // i386, return any failed register recovery or installation to the caller
        // without invoking resume. Earlier writes may already have reached the target.
        // Why: libunwind (commit 80cf9885) ignores non-IP/SP
        // read errors and invokes resume even after a rejected IP or SP write.
        // unw_create_addr_space(3) permits that callback to continue the process
        // immediately with corrupt register state.
        let registers = match c.snapshot_regs() {
            Ok(registers) => registers,
            Err(e) => return e.to_c_return(),
        };
        // DEVIATION(x86-64-signal-rflags, unw_resume man page): Restore the interrupted
        // RFLAGS through the ptrace companion when resuming remotely into a
        // signal-interrupted frame or a frame with a DWARF column-49 save. libunwind
        // leaves the signal handler's flags in place because libunwind-x86_64.h defines
        // no public RFLAGS register.
        // Why: libunwind's x86-64 register enum (commit 80cf9885) stops at RIP, so a
        // resumed conditional branch in the interrupted frame can take the wrong path.
        // Remote unw_resume does not modify the tracee's signal mask (unw_resume(3);
        // see docs/intended-behaviour.md).
        let saved_rflags = if c.rflags != RegLoc::Null && crate::companion::is_companion(&acc) {
            match c.read_loc(RegLoc::Reg(COMPANION_RFLAGS)) {
                Ok(_) => match c.read_loc(c.rflags) {
                    Ok(flags) => Some(flags),
                    Err(e) => return e.to_c_return(),
                },
                Err(UnwindError::BadReg) => None,
                Err(e) => return e.to_c_return(),
            }
        } else {
            None
        };
        for (index, value) in registers.into_iter().enumerate() {
            if let Some(value) = value
                && let Err(e) = c.write_loc(RegLoc::Reg(index as UnwRegnum), value)
            {
                return e.to_c_return();
            }
        }
        if let Some(flags) = saved_rflags
            && let Err(e) = c.write_loc(RegLoc::Reg(COMPANION_RFLAGS), flags)
        {
            return e.to_c_return();
        }
    }

    let (as_ptr, as_arg) = (c.as_ptr, c.as_arg);
    // End both the cursor borrow and debug claim before the transfer: a successful
    // resume does not return through this frame, and the resume accessor may
    // inspect or modify registers through the public API on this cursor.
    drop(c);
    // SAFETY: Invokes address-space `resume` accessor with validated cursor pointer.
    unsafe { resume_fn(as_ptr, cursor, as_arg) }
}

/// Read a floating-point register from `cursor` (`unw_get_fpreg`).
///
/// # Safety
///
/// The caller supplies an initialized cursor and a writable floating-point register at `valp`.
pub unsafe fn get_fpreg(cursor: *mut UnwCursor, reg: c_int, valp: *mut UnwFpreg) -> c_int {
    if valp.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // The configured libunwind-x86_64.h has no FP register numbers.
    // Validate before dispatch, even if the provider accepts every number.
    if crate::is_fpreg(reg) == 0 {
        return UnwindError::BadReg.to_c_return();
    }
    let acc = c.accessors();
    let Some(f) = acc.access_fpreg else {
        return UnwindError::BadReg.to_c_return();
    };
    // SAFETY: Forwards validated pointers to caller-provided `access_fpreg` callback.
    unsafe { f(c.as_ptr, reg, valp, 0, c.as_arg) }
}

// SAFETY: valp must point to the initialized payload of a SysV AMD64 long double.
unsafe fn stack_fpreg(valp: *const UnwFpreg) -> UnwFpreg {
    // AMD64 psABI §3.1.2. The last six bytes of the stack slot are padding.
    const PAYLOAD: usize = 10;
    let mut value = UnwFpreg::default();
    // SAFETY: Only the payload is initialized. The local destination is disjoint.
    unsafe { core::ptr::copy_nonoverlapping(valp.cast::<u8>(), value.0.as_mut_ptr(), PAYLOAD) };
    value
}

/// Write a floating-point register in `cursor` given a pointer to the SysV x86-64
/// stack-passed `long double` argument (called by the `unw_set_fpreg` naked trampoline).
///
/// # Safety
///
/// The caller supplies an initialized cursor and a readable ten-byte payload at `valp`.
pub unsafe extern "C" fn set_fpreg_by_ptr(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *const UnwFpreg,
) -> c_int {
    if valp.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    let c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // The configured libunwind-x86_64.h has no FP register numbers.
    // Validate before dispatch, even if the provider accepts every number.
    if crate::is_fpreg(reg) == 0 {
        return UnwindError::BadReg.to_c_return();
    }
    let acc = c.accessors();
    let Some(f) = acc.access_fpreg else {
        return UnwindError::BadReg.to_c_return();
    };
    // SAFETY: `valp` points to the 16-byte SysV `long double` stack slot at `[rsp + 8]`.
    let mut val = unsafe { stack_fpreg(valp) };
    // SAFETY: Forwards a writable pointer to `val` with `write = 1`.
    unsafe { f(c.as_ptr, reg, &mut val, 1, c.as_arg) }
}

/// Query where a register was saved in the current frame (`unw_get_save_loc`).
///
/// # Safety
///
/// The caller supplies an initialized cursor and writable save location at `locp`.
pub unsafe fn get_save_loc(cursor: *mut UnwCursor, reg: c_int, locp: *mut UnwSaveLoc) -> c_int {
    // SAFETY: The caller guarantees a live cursor and writable output.
    unsafe { get_save_loc_for_namespace(cursor, reg, locp, false) }
}

/// Report a save location using the local-only or generic C ABI convention.
///
/// # Safety
/// Same contract as [`get_save_loc`]. Cursors using the local address
/// space must have been initialized with a live ucontext.
pub unsafe fn get_save_loc_for_namespace(
    cursor: *mut UnwCursor,
    reg: c_int,
    locp: *mut UnwSaveLoc,
    local_only: bool,
) -> c_int {
    if locp.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    let c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };

    // AMD64 psABI §§3.2.1 and 3.6.2: RBX, RBP, RSP, R12-R15 and RIP
    // have locations by default. Signal and explicit CFI saves can
    // supply locations for the other columns too.
    // DEVIATION(x86-64-scratch-saves, DWARF 5 §6.4.2.3): Report scratch
    // locations recovered from explicit register rules or a signal context.
    // Why: libunwind (commit 80cf9885) reports no save even when the cursor
    // reads and writes a real spill or a redirected register. Callers need
    // its actual location to inspect the saved state.
    let location = match reg {
        0..=16 if matches!(reg, 3 | 6 | 7 | 12..=16) || c.saved_regs & (1 << reg) != 0 => {
            c.locs[reg as usize]
        }
        // Intended: other numbers have no location either. See docs/intended-behaviour.md.
        _ => RegLoc::Null,
    };
    // SAFETY: The initialized cursor keeps its address space live. Only
    // the local space takes a ucontext as the accessor argument.
    let use_context = local_only && unsafe { (*c.as_ptr).is_local };
    let location = match location {
        RegLoc::Reg(source) if use_context => {
            let Some(&offset) = REG_OFFSETS.get(source as usize) else {
                return UnwindError::BadReg.to_c_return();
            };
            // Local-only register saves live in the initial ucontext, even
            // when CFI has redirected a different register to this slot.
            RegLoc::Mem(c.as_arg as u64 + offset)
        }
        RegLoc::Val(sp) if reg == X86_64Regnum::Rsp as c_int => RegLoc::Mem(sp),
        other => other,
    };
    let out = match location {
        RegLoc::Reg(r) if (0..NUM_REGS as c_int).contains(&r) => UnwSaveLoc {
            kind: UnwSaveLocType::Reg,
            u: UnwSaveLocUnion { regnum: r },
            extra: UnwTdepSaveLoc::default(),
        },
        RegLoc::Mem(addr) => UnwSaveLoc {
            kind: UnwSaveLocType::Memory,
            u: UnwSaveLocUnion { addr },
            extra: UnwTdepSaveLoc::default(),
        },
        // An opmask or APX register has no public number to report.
        RegLoc::Null | RegLoc::Val(_) | RegLoc::Reg(_) => UnwSaveLoc {
            kind: UnwSaveLocType::None,
            u: UnwSaveLocUnion { addr: 0 },
            extra: UnwTdepSaveLoc::default(),
        },
    };

    // SAFETY: `locp` validated non-null above.
    unsafe { *locp = out };
    UnwindError::Success.to_c_return()
}

/// Fetch procedure info for the current frame (`unw_get_proc_info`).
///
/// # Safety
///
/// The caller grants exclusive access to the initialized cursor and writable `pip`.
pub unsafe fn get_proc_info(cursor: *mut UnwCursor, pip: *mut UnwProcInfo) -> c_int {
    if pip.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    let mut c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };

    match with_frame_cfi(&mut c, |_, pi, row, _| (pi, row.is_signal_frame)) {
        Ok((pi, is_signal_frame)) => {
            // Looking up the current frame's FDE replaces the signal-frame bit with
            // its CIE's `S` flag, as libunwind does on x86-64. Callers observe this
            // through `unw_is_signal_frame` after `unw_get_proc_info`.
            c.after_sigframe = u8::from(is_signal_frame);
            // SAFETY: `pip` validated non-null above.
            unsafe { *pip = pi };
            UnwindError::Success.to_c_return()
        }
        Err(_) => {
            // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Report
            // a remote DYNAMIC registration's metadata for a cursor
            // without CFI too.
            //
            // SAFETY: The initialized cursor keeps its address space and
            // callback argument live.
            let registered = unsafe {
                dwarf::remote_proc_info(
                    c.as_ptr,
                    c.lookup_ip(),
                    0,
                    c.as_arg,
                    dwarf_search_unwind_table,
                )
            }
            .ok()
            .flatten();
            if let Some(pi) = registered
                .filter(|pi| pi.format == reunwind_core::UnwDynInfoFormat::Dynamic as c_int)
            {
                // SAFETY: `pip` validated non-null above.
                unsafe { *pip = pi };
                return UnwindError::Success.to_c_return();
            }
            // x86-64 libunwind succeeds for frames without unwind info (such as
            // `_start`) and describes them as `[ip, ip + 1)` with all other fields
            // zero, since they only end the call chain (`unw_get_proc_info(3)`);
            // the end wraps at the top of the address space, as in C.
            // Intended for every lookup error: see docs/intended-behaviour.md.
            let pi = UnwProcInfo {
                start_ip: c.ip,
                end_ip: c.ip.wrapping_add(1),
                lsda: 0,
                handler: 0,
                gp: 0,
                flags: 0,
                format: 0,
                unwind_info_size: 0,
                unwind_info: core::ptr::null_mut(),
                extra: UnwTdepProcInfo::default(),
            };
            // SAFETY: `pip` validated non-null above.
            unsafe { *pip = pi };
            UnwindError::Success.to_c_return()
        }
    }
}

/// Resolve procedure name for the current frame (`unw_get_proc_name(3)`).
///
/// # Safety
///
/// The caller supplies an initialized cursor, `len` writable bytes at `buf`
/// when `len > 0`, and a writable offset word when `offp` is non-null.
pub unsafe fn get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // DEVIATION(empty-name-buffer, unw_get_proc_name_by_ip man page): Leave the
    // cursor's procedure name and offset outputs untouched for an empty buffer.
    if len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    let mut off = UNSET_OFFSET;
    // SAFETY: Validated `c.as_ptr`, `buf`, and `&mut off`.
    let rc = unsafe { get_proc_name_by_ip(c.as_ptr, c.lookup_ip(), buf, len, &mut off, c.as_arg) };
    // DEVIATION(x86-64-truncated-proc-name-offset, unw_get_proc_name man page): Return the
    // offset of the cursor's IP with a truncated procedure name too.
    // Why: libunwind (commit 80cf9885) looks up a return address at the call, one byte
    // lower, and leaves that offset uncorrected on `-UNW_ENOMEM`.

    // SAFETY: The caller supplies a writable word at a non-null `offp`.
    unsafe { c.write_offset(rc, off, offp) };
    rc
}

/// Resolve ELF filename and offset for the current frame (`unw_get_elf_filename(3)`).
///
/// # Safety
///
/// The caller supplies an initialized cursor, `len` writable bytes at `buf`
/// when `len > 0`, and a writable offset word when `offp` is non-null.
pub unsafe fn get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // DEVIATION(empty-name-buffer, unw_get_proc_name_by_ip man page): Skip the
    // filename lookup and offset adjustment for an empty buffer.
    if len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    let mut off = UNSET_OFFSET;
    // SAFETY: Validated `c.as_ptr`, `buf`, and `&mut off`.
    let rc =
        unsafe { get_elf_filename_by_ip(c.as_ptr, c.lookup_ip(), buf, len, &mut off, c.as_arg) };
    // DEVIATION(x86-64-truncated-filename-offset, unw_get_elf_filename_by_ip man page): Adjust the
    // returned offset for the cursor IP even on truncation.
    // SAFETY: The caller supplies a writable word at a non-null `offp`.
    unsafe { c.write_offset(rc, off, offp) };
    rc
}

/// Return `1` for a local ELF PLT section or a recognized remote PLT
/// stub, and `0` otherwise (`unw_is_plt_entry`).
///
/// # Safety
///
/// `cursor` must be a valid initialized cursor.
pub unsafe fn is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: `c.as_ptr` is validated non-null.
    if unsafe { !(*c.as_ptr).is_local } {
        // SAFETY: The initialized cursor retains its live accessor argument.
        return match unsafe { AccessorMemory::from_addr_space(c.as_ptr, c.as_arg) } {
            // DEVIATION(x86-64-mold-plt, AMD64 psABI §5.2): Include mold stubs.
            Ok(mem) => c_int::from(fallback::is_plt_entry(&StopWatch::new(&mem), c.ip)),
            Err(_) => 0,
        };
    }
    with_local_image(c.ip, |_, image, mapping, mapoff| {
        let elf = image.elf()?;
        let load_off = elf.load_offset(mapping.segbase, mapoff, c.ip)?;
        Some(c_int::from(elf.is_in_plt(c.ip, load_off)))
    })
    .unwrap_or(0)
}

/// Iterate over all CFI register-state intervals for the FDE covering `cursor`'s current IP
/// (`unw_reg_states_iterate(3)`).
///
/// # Safety
///
/// `cursor` must be a valid initialized cursor and `cb` must be a valid C callback.
pub unsafe fn reg_states_iterate(
    cursor: *mut UnwCursor,
    cb: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    let Some(callback) = cb else {
        return UnwindError::Invalid.to_c_return();
    };
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The initialized cursor keeps a valid address space and callback argument.
    unsafe {
        if !(*c.as_ptr).is_local {
            return reunwind_cabi_common::dwarf::reg_states_iterate(
                c.as_ptr,
                c.as_arg,
                c.lookup_ip(),
                1,
                Some(callback),
                token,
            );
        }

        // Local procedure info is borrowed (local_put_unwind_info is a no-op).
        // An ordinary ELF FDE remains valid across unrelated JIT list changes.
        let mut pi = UnwProcInfo::default();
        let (rc, registered) =
            crate::local::find_proc_info_with_source(c.as_ptr, c.lookup_ip(), &mut pi, 1, c.as_arg);
        let current = || {
            registered
                .as_ref()
                .is_none_or(crate::local::DynEntry::is_current)
        };
        if rc != 0 {
            return if current() {
                rc
            } else {
                UnwindError::NoInfo.to_c_return()
            };
        }
        reunwind_cabi_common::dwarf::reg_states_iterate_from_info(
            c.as_ptr,
            c.as_arg,
            &pi,
            Some(callback),
            token,
            current,
        )
    }
}

/// Apply a saved register state previously delivered by [`reg_states_iterate`]
/// to step `cursor` without re-parsing DWARF CFI (`unw_apply_reg_state(3)`).
///
/// # Safety
///
/// The caller grants exclusive access to the initialized cursor. `reg_states_data` points to
/// an intact copy of the complete payload produced by `unw_reg_states_iterate`.
pub unsafe fn apply_reg_state(cursor: *mut UnwCursor, reg_states_data: *mut c_void) -> c_int {
    if reg_states_data.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    let mut c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The caller supplies a complete callback payload, readable
    // until the cursor finishes evaluating its copied expressions.
    unsafe {
        dwarf::apply_saved_state(reg_states_data, |_format, row, memory| {
            let advanced = apply_cfi_step(&mut c, row, Some(memory))?;
            c.null_call &= advanced;
            Ok(advanced)
        })
    }
}

/// Return `1` if the current frame is a signal frame, `0` otherwise (`unw_is_signal_frame`).
///
/// Two kinds of frame count, as in libunwind on x86-64 Linux:
/// - the `rt_sigreturn` trampoline itself, recognized by its instructions, and
/// - the frame the signal interrupted, reached by stepping through a frame whose CIE has
///   the `S` augmentation or through an `rt_sigframe` without CFI.
///
/// Profilers depend on the second kind. Linux `perf` (`util/libunwind-arch/`,
/// commit 1982ad48fc82) decrements the IP of every frame that reports `0` here, mirroring
/// elfutils' `dwfl_frame_pc()` `isactivation`, so an interrupted frame reported as `0`
/// would be attributed to the instruction before the one that was executing.
///
/// # Safety
///
/// The caller has exclusive use of an initialized cursor for the call.
pub unsafe fn is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller keeps the initialized cursor readable for this borrow.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };

    if c.after_sigframe != 0 {
        return 1;
    }
    // SAFETY: The initialized cursor retains its live accessor argument.
    match unsafe { AccessorMemory::from_addr_space(c.as_ptr, c.as_arg) } {
        Ok(mem) => c_int::from(
            context::trampoline_context(&mem, c.ip, || {
                c.read_loc(c.locs[X86_64Regnum::Rsp as usize])
            })
            .ok()
            .flatten()
            .is_some(),
        ),
        Err(_) => 0,
    }
}

/// Advance `cursor` one frame toward the caller (`unw_step`).
///
/// Returns `> 0` on successful step, `0` at end of stack, or negated `UnwindError` on error.
///
/// # Safety
///
/// The caller has exclusive use of a cursor initialized by `unw_init_remote`.
pub unsafe fn step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The caller grants exclusive access to the initialized cursor.
    unsafe { RemoteCursor::from_raw_mut(cursor) }
        .and_then(|mut c| {
            reunwind_cabi_common::step_trace::traced("x86_64", &mut *c, |c| c.ip, advance)
        })
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// Replace the cursor's frame by its caller, or return false at the end of the stack.
fn advance(c: &mut RemoteCursor) -> Result<bool, UnwindError> {
    if c.ip == 0 {
        if c.null_call {
            // AMD64 psABI §3.2.2: CALL already pushed a return address
            // before the instruction fetch at the null target faulted.
            // SAFETY: The initialized cursor retains its live accessor argument.
            let mem = unsafe { AccessorMemory::from_addr_space(c.as_ptr, c.as_arg) }?;
            // An error stays at the null target, so a stopped step can be retried.
            step_bad_call_target(c, &mem)?;
            c.null_call = false;
        }
        return Ok(c.ip != 0);
    }

    match with_frame_cfi(c, |c, _, row, expr| apply_cfi_step(c, row, expr)) {
        Ok(stepped) => stepped,
        Err(UnwindError::NoInfo) => {
            // Commit the frame only once its recovery has completed.
            let mut next = *c;
            let stepped = step_without_unwind_info(&mut next)?;
            *c = next;
            Ok(stepped)
        }
        Err(e) => Err(e),
    }
}

/// Invalidate local dynamic registrations before using shared DWARF lookup.
fn with_frame_cfi<R>(
    c: &mut RemoteCursor,
    consume: impl FnOnce(&mut RemoteCursor, UnwProcInfo, &CfiRegState, Option<&dyn MemoryAccess>) -> R,
) -> Result<R, UnwindError> {
    // SAFETY: `c.as_ptr` is valid; `is_local` is set at creation and never changes.
    let is_local = unsafe { (*c.as_ptr).is_local };
    // DEVIATION(dyn-registration-flushes-cache, _U_dyn_cancel man page): `_U_dyn_cancel`
    // cancels a registration and `_U_dyn_register` adds one, so either can change which unwind
    // info covers an IP. A local address space drops its cached register states when the
    // registration list changed since they were cached. libunwind on x86-64
    // never checks, so its cache keeps unwinding through code that was cancelled or replaced
    // at the same address with the old rules until the caller flushes the cache itself.
    // Interop impact: none for callers that already flush; others get the current rules.
    let skip_registered = is_local && {
        let state = crate::local::dyn_list_state();
        // SAFETY: `c.as_ptr` is valid; these fields are internally synchronized.
        let (seen, cache) = unsafe {
            (
                &(*c.as_ptr).dyn_list_key,
                crate::UnwAddrSpace::cache(c.as_ptr),
            )
        };
        cache.sync_dyn_list(seen, state);
        state.cancels_silently()
    };
    // SAFETY: The initialized cursor keeps a valid address space and callback argument.
    unsafe {
        reunwind_cabi_common::dwarf::with_frame_cfi(
            c.as_ptr,
            c.as_arg,
            c.lookup_ip(),
            skip_registered,
            |pi, row, expressions| consume(c, pi, row, expressions),
        )
    }
}

struct LocalWindowMem<'a>(&'a core::cell::Cell<reunwind_os::mem_validate::PageReadWindow<128>>);

impl MemoryAccess for LocalWindowMem<'_> {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        reunwind_core::ByteOrder::NATIVE
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        let mut buf = [0u8; 1];
        self.read_bytes(addr, &mut buf)?;
        Ok(buf[0])
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        let mut buf = [0u8; 2];
        self.read_bytes(addr, &mut buf)?;
        Ok(u16::from_ne_bytes(buf))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)?;
        Ok(u64::from_ne_bytes(buf))
    }

    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), UnwindError> {
        let mut w = self.0.get();
        let ok = w.read_bytes(addr, out);
        self.0.set(w);
        ok.then_some(()).ok_or(UnwindError::Invalid)
    }
}

struct LocalWindowRegs<'a> {
    cursor: &'a RemoteCursor,
    window: &'a core::cell::Cell<reunwind_os::mem_validate::PageReadWindow<128>>,
}

impl LocalWindowRegs<'_> {
    fn read_loc(&self, loc: RegLoc) -> Result<u64, UnwindError> {
        match loc {
            RegLoc::Null => Err(UnwindError::BadReg),
            RegLoc::Val(v) => Ok(v),
            RegLoc::Mem(addr) => {
                let mut w = self.window.get();
                let val = w.read_u64(addr).ok_or(UnwindError::Invalid);
                self.window.set(w);
                val
            }
            RegLoc::Reg(regnum) => {
                if let Some(&offset) = usize::try_from(regnum)
                    .ok()
                    .and_then(|i| REG_OFFSETS.get(i))
                    && !self.cursor.as_arg.is_null()
                {
                    let addr = (self.cursor.as_arg as usize as u64).wrapping_add(offset);
                    let mut w = self.window.get();
                    let val = w.read_u64(addr).ok_or(UnwindError::Invalid);
                    self.window.set(w);
                    return val;
                }
                self.cursor.read_loc(loc)
            }
        }
    }
}

impl RegisterReader for LocalWindowRegs<'_> {
    fn read_dwarf_reg(&self, dwarf_reg: u64) -> Result<u64, UnwindError> {
        self.read_loc(self.cursor.column_loc(dwarf_reg))
    }
}

fn apply_cfi_step(
    c: &mut RemoteCursor,
    cfi: &CfiRegState,
    expressions: Option<&dyn MemoryAccess>,
) -> Result<bool, UnwindError> {
    // SAFETY: `c.as_ptr` is valid and non-null.
    let use_local_window = unsafe {
        (*c.as_ptr).is_local && crate::local::uses_stock_local_mem_and_reg(&(*c.as_ptr).accessors)
    };
    let (outcome, next_extended) = if use_local_window {
        let window = core::cell::Cell::new(reunwind_os::mem_validate::PageReadWindow::<128>::new());
        let mem = LocalWindowMem(&window);
        let regs = LocalWindowRegs {
            cursor: c,
            window: &window,
        };
        let unwind_data = expressions.unwrap_or(&mem);
        let outcome = compute_cfi_step(c, cfi, unwind_data, &mem, &regs, |loc| regs.read_loc(loc));
        let next_extended = match &outcome {
            Ok(Some(adv)) if adv.need_extended => {
                Some(compute_extended(c, cfi, unwind_data, &mem)?)
            }
            _ => None,
        };
        (outcome, next_extended)
    } else {
        // SAFETY: `c.as_ptr` is valid and non-null.
        let target_mem = unsafe { AccessorMemory::from_addr_space(c.as_ptr, c.as_arg) }?;
        let unwind_data = expressions.unwrap_or(&target_mem);
        let outcome = compute_cfi_step(c, cfi, unwind_data, &target_mem, c, |loc| c.read_loc(loc));
        let next_extended = match &outcome {
            Ok(Some(adv)) if adv.need_extended => {
                Some(compute_extended(c, cfi, unwind_data, &target_mem)?)
            }
            _ => None,
        };
        (outcome, next_extended)
    };
    match outcome? {
        None => {
            c.ip = 0;
            Ok(false)
        }
        Some(adv) => {
            if let Some((ext, rflags)) = next_extended {
                c.extended = ext;
                c.rflags = rflags;
            } else {
                c.rflags = RegLoc::Null;
            }
            if cfi.is_signal_frame {
                c.sigcontext_addr = adv.sigcontext_addr;
                if c.rflags == RegLoc::Null {
                    c.rflags = adv.signal_rflags;
                }
                c.saved_regs = u32::MAX;
            } else if c.saved_regs != u32::MAX {
                // Unspecified columns retain their incoming locations. Record
                // explicit saves, including same_value, only on successful steps.
                // A subsequent undefined rule leaves a Null location. Rules are
                // sorted and R11 is the last scratch GPR (AMD64 psABI §3.6.2).
                for (reg, _) in cfi.reg_rules() {
                    if reg > X86_64Regnum::R11 as u64 {
                        break;
                    }
                    c.saved_regs |= 1 << reg;
                }
            }
            c.locs = adv.locs;
            c.cfa = adv.cfa;
            c.ip = adv.ip;
            c.use_prev_instr = u8::from(!cfi.is_signal_frame);
            c.after_sigframe = u8::from(cfi.is_signal_frame);
            c.null_call = adv.ip == 0;
            Ok(true)
        }
    }
}

struct CfiStepAdvance {
    locs: [RegLoc; NUM_REGS],
    cfa: u64,
    ip: u64,
    need_extended: bool,
    sigcontext_addr: u64,
    signal_rflags: RegLoc,
}

fn compute_cfi_step(
    c: &RemoteCursor,
    cfi: &CfiRegState,
    unwind_data: &dyn MemoryAccess,
    target_mem: &dyn MemoryAccess,
    registers: &dyn RegisterReader,
    read_loc: impl Fn(RegLoc) -> Result<u64, UnwindError>,
) -> Result<Option<CfiStepAdvance>, UnwindError> {
    let rules = FrameRules::new(cfi, unwind_data, target_mem, registers, &c.locs)?
        .with_extra_columns(&c.extended, extended_index);
    let new_cfa = rules.cfa();

    // Apply AMD64 psABI v1.0 §3.6.2 defaults for registers absent from the CFI row.
    let return_column = usize::try_from(cfi.return_addr_reg)
        .ok()
        .filter(|&r| r < NUM_REGS);
    let mut new_locs = c.locs;
    if let Some(r) = return_column {
        new_locs[r] = RegLoc::Null;
    }
    new_locs[X86_64Regnum::Rsp as usize] = RegLoc::Val(new_cfa);
    rules.apply_registers(&mut new_locs)?;
    for slot in &mut new_locs {
        // A register saved at address 0 is unrecoverable: Linux never maps page zero
        // (`vm.mmap_min_addr`), and libunwind's representation of "no location" is the same as
        // memory address 0, so it treats such a register, including the return address, as
        // undefined. Do the same, so a garbage CFA ends the chain instead of failing the step.
        if *slot == RegLoc::Mem(0) {
            *slot = RegLoc::Null;
        }
    }

    // 3. Resolve caller return address from `return_addr_reg`.
    let ra_loc = return_column.map_or(RegLoc::Null, |r| new_locs[r]);

    let new_ip = match ra_loc {
        RegLoc::Null => return Ok(None),
        loc => read_loc(loc)?,
    };

    // The frame-pointer heuristics take the CFA of an interrupted frame for its stack pointer.
    let new_cfa = if cfi.is_signal_frame && !context::SIGNAL_CFA_IS_SP {
        read_loc(new_locs[X86_64Regnum::Rsp as usize])?
    } else {
        new_cfa
    };

    // DEVIATION(null-call-recovery, unw_step man page): Distinguish an interrupted
    // zero RIP from a zero return address ending the walk. Report the frame at address
    // zero, and take its caller from the top of the stack in the next step.
    // Why: The CALL to zero has pushed its return address (AMD64 psABI §3.2.2). libunwind
    // (commit 80cf9885) steps from a cursor that starts at a zero RIP, but ends a walk that
    // reaches it through the signal trampoline, so a crash handler sees no callers.
    if new_ip == 0 && !cfi.is_signal_frame {
        return Ok(None);
    }

    // A row that leaves both the IP and the CFA unchanged would make the caller loop on the
    // same frame forever: report a bad frame, as libunwind's DWARF step does.
    if new_ip == c.ip && new_cfa == c.cfa {
        return Err(UnwindError::BadFrame);
    }

    // If the CIE used a non-16 return address column, mirror it into RIP slot.
    if cfi.return_addr_reg != X86_64Regnum::Rip as u64 {
        new_locs[X86_64Regnum::Rip as usize] = ra_loc;
    }

    let has_rflags_rule = cfi.reg_rules().any(|(r, _)| r == RFLAGS_COLUMN);
    let need_extended = cfi.is_signal_frame
        || has_rflags_rule
        || cfi.reg_rules().any(|(r, _)| extended_index(r).is_some());
    let signal_rflags = if cfi.is_signal_frame && !has_rflags_rule {
        match context::trampoline_context(target_mem, c.ip, || {
            read_loc(c.locs[X86_64Regnum::Rsp as usize])
        })? {
            Some(offset) => read_loc(c.locs[X86_64Regnum::Rsp as usize])
                .ok()
                .and_then(|rsp| rsp.checked_add(offset))
                .and_then(|uc| uc.checked_add(context::RFLAGS_OFFSET))
                .map_or(RegLoc::Null, RegLoc::Mem),
            None => RegLoc::Null,
        }
    } else {
        RegLoc::Null
    };

    // If stepping through a signal trampoline (`'S'` augmentation), record the
    // `ucontext_t` address so `unw_resume` can restore the pre-signal mask.
    // Record the new signal frame's `ucontext_t`, or zero it when its address
    // is unknown, so `local_resume` never uses an older frame's address. Steps through
    // ordinary frames leave the address untouched: resuming into a caller of the
    // interrupted frame still returns through that frame's `sigreturn`, which restores
    // the pre-signal mask together with the target frame's registers.
    let sigcontext_addr = if cfi.is_signal_frame {
        let rip_slot = match new_locs[X86_64Regnum::Rip as usize] {
            RegLoc::Mem(addr) => Some(addr),
            _ => None,
        };
        let rsp = read_loc(c.locs[X86_64Regnum::Rsp as usize]).ok();
        context::unwound_context(rsp, rip_slot)
    } else {
        0
    };

    Ok(Some(CfiStepAdvance {
        locs: new_locs,
        cfa: new_cfa,
        ip: new_ip,
        need_extended,
        sigcontext_addr,
        signal_rflags,
    }))
}

fn extended_index(column: u64) -> Option<usize> {
    ExtendedRegister::from_column(column).map(ExtendedRegister::index)
}

fn extra_index(column: u64) -> Option<usize> {
    if column == RFLAGS_COLUMN {
        Some(RFLAGS_EXTRA_INDEX)
    } else {
        extended_index(column)
    }
}

/// Move the opmask, APX, and `%rflags` registers to the caller, before the other registers.
///
/// Registers without a rule keep their location, like the scratch registers of the public set.
///
/// `#[inline(never)]` keeps the copy off the stack of the steps that do not need it.
#[inline(never)]
fn compute_extended(
    c: &RemoteCursor,
    cfi: &CfiRegState,
    unwind_data: &dyn MemoryAccess,
    target_mem: &dyn MemoryAccess,
) -> Result<(ExtendedLocs, RegLoc), UnwindError> {
    let mut prev = [RegLoc::Null; ExtendedRegister::COUNT + 1];
    prev[..ExtendedRegister::COUNT].copy_from_slice(&c.extended);
    prev[RFLAGS_EXTRA_INDEX] = c.rflags;
    let mut next = if cfi.is_signal_frame {
        // The handler may have changed them, and CFI for the trampoline does not describe the
        // XSAVE image in the signal frame.
        [RegLoc::Null; ExtendedRegister::COUNT + 1]
    } else {
        let mut kept = prev;
        // AMD64 psABI §3.2.1: %rflags is not preserved across calls (and DF must be clear on
        // return), so only an explicit column-49 rule carries it into an outer frame.
        kept[RFLAGS_EXTRA_INDEX] = RegLoc::Null;
        kept
    };
    FrameRules::new(cfi, unwind_data, target_mem, c, &c.locs)?
        .with_extra_columns(&prev, extra_index)
        .apply_extra_registers(&mut next)?;
    for slot in &mut next {
        if *slot == RegLoc::Mem(0) {
            *slot = RegLoc::Null;
        }
    }
    let mut ext = [RegLoc::Null; ExtendedRegister::COUNT];
    ext.copy_from_slice(&next[..ExtendedRegister::COUNT]);
    Ok((ext, next[RFLAGS_EXTRA_INDEX]))
}

/// Unwind through a signal frame (`ucontext_t` at `rsp + offset`) when `.eh_frame` lacks CFI.
fn step_signal_frame(c: &mut RemoteCursor, offset: u64) -> Result<bool, UnwindError> {
    reunwind_core::FrameSource::Signal.note();
    let rsp = c.read_loc(c.locs[X86_64Regnum::Rsp as usize])?;
    let uc = rsp.checked_add(offset).ok_or(UnwindError::BadFrame)?;

    let mut new_locs = [RegLoc::Null; NUM_REGS];
    for (slot, offset) in new_locs.iter_mut().zip(REG_OFFSETS) {
        let addr = uc.checked_add(offset).ok_or(UnwindError::BadFrame)?;
        *slot = RegLoc::Mem(addr);
    }
    let rflags_addr = uc
        .checked_add(context::RFLAGS_OFFSET)
        .ok_or(UnwindError::BadFrame)?;

    let new_ip = c.read_loc(new_locs[X86_64Regnum::Rip as usize])?;
    let new_rsp = c.read_loc(new_locs[X86_64Regnum::Rsp as usize])?;
    // DEVIATION(x86-64-signal-no-progress, unw_step man page): Report a self-referential
    // signal context as UNW_EBADFRAME. The pinned fallback returns end of stack instead.
    // Why: The fallback for trampolines without CFI (issue #1061, commit 8eab953b)
    // must reject a repeated frame just like the DWARF path does.
    if new_ip == c.ip && new_rsp == rsp {
        return Err(UnwindError::BadFrame);
    }

    c.locs = new_locs;
    c.extended.fill(RegLoc::Null);
    c.rflags = RegLoc::Mem(rflags_addr);
    c.cfa = new_rsp;
    c.ip = new_ip;
    c.sigcontext_addr = uc;
    c.saved_regs = u32::MAX;
    c.use_prev_instr = 0; // Interrupted instruction, NOT a post-call return address.
    c.after_sigframe = 1;
    // DEVIATION(null-call-recovery, unw_step man page): Recover the caller of a null call
    // that the signal interrupted. The pinned fallback reports the zero IP and stops.
    c.null_call = new_ip == 0;
    Ok(true)
}

/// Largest distance above the CFA at which the frame-pointer walk accepts the caller's `%rbp`.
/// This is a libunwind heuristic rather than an ABI limit: a frame pointer that leaps further
/// is more likely a general-purpose value in `%rbp` than a frame record.
const FRAME_POINTER_MAX_STRIDE: u64 = 0x4000;

/// Largest offset into its function at which the prologue of an interrupted function is
/// decoded, as in libunwind.
const PROLOGUE_MAX_OFFSET: u64 = 0x10000;

/// Size of the name buffer passed to `get_proc_name` to find the start of that function, as in
/// libunwind: a longer name fails the lookup, which disables the prologue decoder.
const PROLOGUE_NAME_LEN: usize = 128;

/// Registers a decoded prologue or epilogue restores: the callee-saved registers of AMD64 psABI
/// v1.0 §3.2.1 (Figure 3.4) other than `%rsp`. Pushes of the others save scratch values.
const DECODED_CALLEE_SAVED: [X86_64Regnum; 6] = [
    X86_64Regnum::Rbx,
    X86_64Regnum::Rbp,
    X86_64Regnum::R12,
    X86_64Regnum::R13,
    X86_64Regnum::R14,
    X86_64Regnum::R15,
];

/// Step a frame for which `find_proc_info` found no unwind info.
///
/// The heuristics, their order, and what each one leaves in the cursor follow libunwind's
/// x86-64 `unw_step`, since perf's callchains are built from them:
///
/// 0. the legacy vsyscall page ([`step_stack_return`]);
/// 1. the system's signal trampoline, restored from its `ucontext_t`;
/// 2. a recognized PLT entry, whose return address is at the top of the stack;
/// 3. for the first frame or one a signal interrupted, its epilogue or prologue
///    ([`step_decoded_frame`]);
/// 4. an unreadable IP, reached by calling a bad pointer: the return address is at the top of
///    the stack ([`step_bad_call_target`]);
/// 5. otherwise the frame-pointer chain ([`step_frame_pointer`]).
///
/// Heuristics 4 and 5 leave the cursor unchanged when they do not apply, and a step that
/// changes neither the IP nor the CFA ends the chain.
///
/// On an error `c` can hold a partly recovered frame: the caller discards it.
fn step_without_unwind_info(c: &mut RemoteCursor) -> Result<bool, UnwindError> {
    // SAFETY: `c.as_ptr` is valid and non-null.
    let mem = unsafe { AccessorMemory::from_addr_space(c.as_ptr, c.as_arg) }?;
    // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Return
    // -UNW_ESTOPUNWIND from the accessors these heuristics probe with.
    let mem = StopWatch::new(&mem);
    if VSYSCALL_PAGE.contains(&c.ip) {
        return step_stack_return(c, &mem);
    }
    if let Some(offset) = context::trampoline_context(&mem, c.ip, || {
        c.read_loc(c.locs[X86_64Regnum::Rsp as usize])
    })? {
        return step_signal_frame(c, offset);
    }
    // DEVIATION(x86-64-mold-plt, AMD64 psABI §5.2): Step through mold stubs.
    let plt = fallback::is_plt_entry(&mem, c.ip);
    mem.result()?;
    if plt {
        return step_stack_return(c, &mem);
    }
    let (prev_ip, prev_cfa) = (c.ip, c.cfa);
    if step_decoded_frame(c, &mem)? {
        reunwind_core::FrameSource::PrologueScan.note();
    } else {
        // access_mem takes aligned word addresses (unw_create_addr_space(3)),
        // which an instruction address need not be.
        if probe(mem.read_u8(c.ip))?.is_some() {
            step_frame_pointer(c, &mem)?;
        } else {
            step_bad_call_target(c, &mem)?;
        }
        if c.ip == 0 {
            // A zero return address marks the outermost frame (AMD64 psABI v1.0 §3.4.1).
            c.locs = [RegLoc::Null; NUM_REGS];
            return Ok(false);
        }
    }
    Ok(c.ip != prev_ip || c.cfa != prev_cfa)
}

/// The legacy x86-64 vsyscall page: one 4 KiB page at `VSYSCALL_ADDR = -10UL << 20`
/// (Linux `arch/x86/include/uapi/asm/vsyscall.h`, `Documentation/arch/x86/x86_64/mm.rst`).
const VSYSCALL_PAGE: core::ops::Range<u64> = 0xffff_ffff_ff60_0000..0xffff_ffff_ff60_1000;

/// Both a vsyscall leaf and a recognized PLT entry have the return address at the
/// incoming stack pointer (AMD64 psABI v1.0 §3.2.2 and §5.3.1).
fn step_stack_return(c: &mut RemoteCursor, mem: &dyn MemoryAccess) -> Result<bool, UnwindError> {
    reunwind_core::FrameSource::StackTop.note();
    let ra_addr = c.cfa;
    let new_cfa = ra_addr.checked_add(8).ok_or(UnwindError::BadFrame)?;
    let ip = probe(mem.read_u64(ra_addr))?.unwrap_or(0);
    // A missing or zero return address cannot identify a caller (AMD64 psABI §3.4.1).
    if ip == 0 {
        c.ip = 0;
        c.locs = [RegLoc::Null; NUM_REGS];
        return Ok(false);
    }
    c.locs[X86_64Regnum::Rip as usize] = RegLoc::Mem(ra_addr);
    c.locs[X86_64Regnum::Rsp as usize] = RegLoc::Val(new_cfa);
    c.cfa = new_cfa;
    // DEVIATION(vsyscall-step-updates-ip, AMD64 psABI v1.0 §3.2.2): After moving the return
    // address location and the CFA, the step continues from the return address. libunwind
    // moves both but keeps the old IP, so `unw_get_reg(UNW_REG_IP)` still reports the vsyscall
    // address and every later `unw_step` repeats this step one stack word higher. Interop
    // impact: callchains through the vsyscall page continue in the caller here instead of
    // repeating the vsyscall address.
    // Why: libunwind added the vsyscall step in commit 9afaef97, where the common tail of
    // `unw_step` re-read the IP from the moved location; commit 4cabad17 moved the step into
    // `x86_64_os_step`, which returns before that tail, so the IP has not moved since.
    c.ip = ip;
    c.use_prev_instr = 1;
    c.after_sigframe = 0;
    c.rflags = RegLoc::Null;
    Ok(true)
}

/// Step out of a function a signal interrupted (or the first frame) by decoding its code: from
/// the IP forward through an epilogue, or else from the function start through its prologue.
/// The result is only used if the return address it finds follows a `call`.
fn step_decoded_frame(c: &mut RemoteCursor, mem: &StopWatch<'_>) -> Result<bool, UnwindError> {
    // A return address (`use_prev_instr != 0`) is at a call site, not in a prologue or epilogue.
    if c.use_prev_instr != 0 {
        return Ok(false);
    }
    let epilogue = fallback::scan_epilogue(mem, c.ip);
    mem.result()?;
    let frame = match epilogue {
        fallback::Epilogue::Inside(frame) => frame,
        fallback::Epilogue::Unfollowable => return Ok(false),
        fallback::Epilogue::Outside => match decode_prologue_at_ip(c, mem)? {
            Some(frame) => frame,
            None => return Ok(false),
        },
    };
    let Some(rsp) = probe(c.read_loc(c.locs[X86_64Regnum::Rsp as usize]))? else {
        return Ok(false);
    };
    let Some(ra_addr) = rsp.checked_add(frame.ra_offset) else {
        return Ok(false);
    };
    let Some(new_cfa) = ra_addr.checked_add(8) else {
        return Ok(false);
    };
    let Some(ra) = probe(mem.read_u64(ra_addr))? else {
        return Ok(false);
    };
    if ra == 0 {
        return Ok(false);
    }
    let called = fallback::follows_call(mem, ra);
    mem.result()?;
    if !called {
        return Ok(false);
    }
    for reg in DECODED_CALLEE_SAVED {
        if let Some(off) = frame.saved[reg as usize]
            && let Some(slot) = rsp.checked_add(off)
        {
            c.locs[reg as usize] = RegLoc::Mem(slot);
        }
    }
    c.locs[X86_64Regnum::Rip as usize] = RegLoc::Mem(ra_addr);
    c.locs[X86_64Regnum::Rsp as usize] = RegLoc::Val(new_cfa);
    c.cfa = new_cfa;
    c.ip = ra;
    c.use_prev_instr = 1;
    c.after_sigframe = 0;
    c.rflags = RegLoc::Null;
    Ok(true)
}

/// Decode the prologue of the function containing the IP, found with the `get_proc_name`
/// accessor, from its start up to the IP.
fn decode_prologue_at_ip(
    c: &RemoteCursor,
    mem: &StopWatch<'_>,
) -> Result<Option<fallback::DecodedFrame>, UnwindError> {
    let Some(get_proc_name) = c.accessors().get_proc_name else {
        return Ok(None);
    };
    let mut name = [0 as c_char; PROLOGUE_NAME_LEN];
    let mut offset: UnwWord = 0;
    // SAFETY: Invokes the caller-supplied `get_proc_name` accessor with a writable buffer of
    // `name.len()` bytes and a writable offset.
    let rc = unsafe {
        get_proc_name(
            c.as_ptr,
            c.ip,
            name.as_mut_ptr(),
            name.len(),
            &mut offset,
            c.as_arg,
        )
    };
    if UnwindError::from_c_return(rc) == Some(UnwindError::StopUnwind) {
        return Err(UnwindError::StopUnwind);
    }
    if rc != 0 || offset > PROLOGUE_MAX_OFFSET {
        return Ok(None);
    }
    let Some(start) = c.ip.checked_sub(offset) else {
        return Ok(None);
    };
    let frame = fallback::decode_prologue(mem, start, c.ip);
    mem.result()?;
    Ok(frame)
}

/// With an unreadable IP, the last call most likely went through a bad function pointer and
/// the callee never ran: take the return address from the top of the stack.
fn step_bad_call_target(c: &mut RemoteCursor, mem: &dyn MemoryAccess) -> Result<(), UnwindError> {
    reunwind_core::FrameSource::StackTop.note();
    let Some(rsp) = probe(c.read_loc(c.locs[X86_64Regnum::Rsp as usize]))? else {
        return Ok(());
    };
    let Some(ra) = probe(mem.read_u64(rsp))? else {
        return Ok(());
    };
    if ra == 0 {
        c.ip = 0;
        return Ok(());
    }
    // The caller's code must be readable, or this was not a return address either.
    if probe(mem.read_u8(ra))?.is_none() {
        return Ok(());
    }
    let Some(new_cfa) = rsp.checked_add(8) else {
        return Ok(());
    };
    c.locs[X86_64Regnum::Rip as usize] = RegLoc::Mem(rsp);
    c.locs[X86_64Regnum::Rsp as usize] = RegLoc::Val(new_cfa);
    c.cfa = new_cfa;
    c.ip = ra;
    c.use_prev_instr = 1;
    c.after_sigframe = 0;
    c.rflags = RegLoc::Null;
    Ok(())
}

/// Follow the frame-pointer chain: `%rbp` points at the saved caller `%rbp`, with the return
/// address above it (AMD64 psABI v1.0 §3.4.1, Figure 3.3, with `%rbp` as frame pointer).
///
/// The bounds match libunwind's: the frame record must lie at or above the CFA, and the
/// caller's `%rbp` within [`FRAME_POINTER_MAX_STRIDE`] above it, or the chain ends here.
fn step_frame_pointer(c: &mut RemoteCursor, mem: &dyn MemoryAccess) -> Result<(), UnwindError> {
    reunwind_core::FrameSource::FramePointer.note();
    let Some(rbp) = probe(c.read_loc(c.locs[X86_64Regnum::Rbp as usize]))? else {
        return Ok(());
    };
    if rbp < c.cfa {
        return Ok(());
    }
    let Some(caller_rbp) = probe(mem.read_u64(rbp))? else {
        return Ok(());
    };
    if caller_rbp < c.cfa || caller_rbp - c.cfa > FRAME_POINTER_MAX_STRIDE {
        c.ip = 0;
        return Ok(());
    }
    let Some(ra_addr) = rbp.checked_add(8) else {
        return Ok(());
    };
    let Some(new_cfa) = rbp.checked_add(16) else {
        return Ok(());
    };
    let ip = probe(mem.read_u64(ra_addr))?.unwrap_or(0);
    // unw_get_save_loc(3), unw_set_reg(3): the frame record is the register's
    // save slot, so report it and let the caller write to it.
    c.locs[X86_64Regnum::Rbp as usize] = RegLoc::Mem(rbp);
    c.locs[X86_64Regnum::Rip as usize] = RegLoc::Mem(ra_addr);
    c.locs[X86_64Regnum::Rsp as usize] = RegLoc::Val(new_cfa);
    c.cfa = new_cfa;
    c.ip = ip;
    c.use_prev_instr = 1;
    if ip != 0 {
        c.after_sigframe = 0;
        c.rflags = RegLoc::Null;
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::abi::UnwDynInfo;
    use reunwind_core::{
        UNW_PI_FLAG_DEBUG_FRAME, UnwDynInfoFormat, UnwDynInfoUnion, UnwDynTableInfo,
    };

    #[test]
    fn stack_fpreg_ignores_uninitialized_padding() {
        // AMD64 psABI §3.1.2. Only the ten payload bytes are initialized by C.
        let payload = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let mut slot = core::mem::MaybeUninit::<UnwFpreg>::uninit();
        let arg = slot.as_mut_ptr();
        // SAFETY: The aligned slot holds the payload. Its six padding bytes
        // deliberately remain uninitialized so Miri catches a full-slot read.
        let value = unsafe {
            core::ptr::copy_nonoverlapping(payload.as_ptr(), arg.cast::<u8>(), payload.len());
            stack_fpreg(arg)
        };
        assert_eq!(value.0[..10], payload);
        assert_eq!(value.0[10..], [0; 6]);
    }

    /// A raw DWARF 4 `.debug_frame` section: a CIE, then an FDE for `[0x1100, 0x1150)`
    /// whose CIE_pointer is `cie_ptr`.
    fn debug_frame_section(cie_ptr: u32) -> [u64; 6] {
        let mut b = [0u8; 48];
        b[0..4].copy_from_slice(&16u32.to_le_bytes());
        b[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        b[8..15].copy_from_slice(&[4, 0, 8, 0, 1, 0x78, 16]);
        b[20..24].copy_from_slice(&24u32.to_le_bytes());
        b[24..28].copy_from_slice(&cie_ptr.to_le_bytes());
        b[28..36].copy_from_slice(&0x1100u64.to_le_bytes());
        b[36..44].copy_from_slice(&0x50u64.to_le_bytes());
        // Word-aligned storage, as `unw_dyn_table_info_t::table_data` is a `unw_word_t *`.
        let mut words = [0u64; 6];
        for (w, chunk) in words.iter_mut().zip(b.as_chunks::<8>().0) {
            *w = u64::from_ne_bytes(*chunk);
        }
        words
    }

    fn search_debug_frame(section: &mut [u64; 6], ip: u64) -> (c_int, UnwProcInfo) {
        // Model a remote provider that owns its host slice through lookup.
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = crate::abi::UnwAddrSpace::new_local(UnwAccessors::empty(), &CACHE);
        space.is_local = false;
        let mut di = UnwDynInfo {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
            start_ip: 0,
            end_ip: 0,
            gp: 0,
            format: UnwDynInfoFormat::Table as c_int,
            pad: 0,
            u: UnwDynInfoUnion {
                ti: UnwDynTableInfo {
                    name_ptr: 0,
                    segbase: 0,
                    table_len: 48,
                    table_data: section.as_mut_ptr(),
                },
            },
        };
        let mut pi = UnwProcInfo {
            start_ip: 0,
            end_ip: 0,
            lsda: 0,
            handler: 0,
            gp: 0,
            flags: 0,
            format: 0,
            unwind_info_size: 0,
            unwind_info: core::ptr::null_mut(),
            extra: UnwTdepProcInfo::default(),
        };
        // SAFETY: The space, descriptors and table remain live through the call.
        let rc = unsafe {
            dwarf_search_unwind_table(&mut space, ip, &mut di, &mut pi, 1, core::ptr::null_mut())
        };
        (rc, pi)
    }

    #[test]
    fn debug_frame_table_search_stays_inside_the_section() {
        let mut section = debug_frame_section(0);
        let (rc, pi) = search_debug_frame(&mut section, 0x1120);
        assert_eq!(rc, 0);
        assert_eq!((pi.start_ip, pi.end_ip), (0x1100, 0x1150));
        assert_ne!(pi.flags & UNW_PI_FLAG_DEBUG_FRAME, 0);
        assert_eq!(pi.gp, section.as_ptr() as u64);
        assert_eq!(pi.unwind_info_size, 48);

        // A corrupt CIE_pointer must not send the parser 4 GiB past the section.
        let mut section = debug_frame_section(0xffff_fff0);
        let (rc, _) = search_debug_frame(&mut section, 0x1120);
        assert_eq!(rc, UnwindError::NoInfo.to_c_return());
    }

    const RESUME_STACK_BASE: u64 = 0x8000;

    struct ResumeBank {
        regs: [u64; NUM_REGS],
        stack: [u8; 512],
        seen_at_resume: [u64; NUM_REGS],
        resume_calls: usize,
    }

    impl ResumeBank {
        fn put_stack(&mut self, addr: u64, value: u64) {
            let offset = (addr - RESUME_STACK_BASE) as usize;
            self.stack[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }

    // SAFETY: `arg` points to the live `ResumeBank` passed to `init_remote`.
    unsafe extern "C" fn resume_access_mem(
        _as_ptr: UnwAddrSpacePtr,
        addr: UnwWord,
        valp: *mut UnwWord,
        write: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The test keeps its bank live and passes it as `arg`.
        let bank = unsafe { &mut *arg.cast::<ResumeBank>() };
        let Some(offset) = addr
            .checked_sub(RESUME_STACK_BASE)
            .and_then(|off| usize::try_from(off).ok())
        else {
            return UnwindError::Invalid.to_c_return();
        };
        let Some(bytes) = bank.stack.get_mut(offset..offset + 8) else {
            return UnwindError::Invalid.to_c_return();
        };
        if write != 0 {
            // SAFETY: `valp` is a readable word supplied by the caller.
            bytes.copy_from_slice(&unsafe { *valp }.to_le_bytes());
        } else {
            let mut word = [0u8; 8];
            word.copy_from_slice(bytes);
            // SAFETY: `valp` is a writable word supplied by the caller.
            unsafe { *valp = u64::from_le_bytes(word) };
        }
        0
    }

    // SAFETY: `arg` points to the live `ResumeBank` passed to `init_remote`.
    unsafe extern "C" fn resume_access_reg(
        _as_ptr: UnwAddrSpacePtr,
        regnum: UnwRegnum,
        valp: *mut UnwWord,
        write: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The test keeps its bank live and passes it as `arg`.
        let bank = unsafe { &mut *arg.cast::<ResumeBank>() };
        let Ok(index) = usize::try_from(regnum) else {
            return UnwindError::BadReg.to_c_return();
        };
        let Some(reg) = bank.regs.get_mut(index) else {
            return UnwindError::BadReg.to_c_return();
        };
        if write != 0 {
            // SAFETY: `valp` is a readable word supplied by the caller.
            *reg = unsafe { *valp };
        } else {
            // SAFETY: `valp` is a writable word supplied by the caller.
            unsafe { *valp = *reg };
        }
        0
    }

    // SAFETY: `arg` points to the live `ResumeBank` passed to `init_remote`.
    unsafe extern "C" fn resume_callback(
        _as_ptr: UnwAddrSpacePtr,
        _cursor: *mut UnwCursor,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The test keeps its bank live and passes it as `arg`.
        let bank = unsafe { &mut *arg.cast::<ResumeBank>() };
        bank.seen_at_resume = bank.regs;
        bank.resume_calls += 1;
        UnwindError::StopUnwind.to_c_return()
    }

    const fn resume_accessors() -> UnwAccessors {
        let mut accessors = UnwAccessors::empty();
        accessors.access_mem = Some(resume_access_mem);
        accessors.access_reg = Some(resume_access_reg);
        accessors.resume = Some(resume_callback);
        accessors
    }

    #[test]
    fn resume_installs_registers_after_frame_pointer_step() {
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = crate::abi::UnwAddrSpace::new_local(resume_accessors(), &CACHE);
        space.is_local = false;
        let caller_rbp = RESUME_STACK_BASE + 0x180;
        let return_ip = 0x401234;
        let mut bank = ResumeBank {
            regs: [0; NUM_REGS],
            stack: [0; 512],
            seen_at_resume: [0; NUM_REGS],
            resume_calls: 0,
        };
        for (index, reg) in bank.regs.iter_mut().enumerate() {
            *reg = 0x1000 + index as u64;
        }
        bank.regs[X86_64Regnum::Rip as usize] = 0x401000;
        bank.regs[X86_64Regnum::Rsp as usize] = RESUME_STACK_BASE;
        bank.regs[X86_64Regnum::Rbp as usize] = RESUME_STACK_BASE + 0x100;
        bank.put_stack(RESUME_STACK_BASE + 0x100, caller_rbp);
        bank.put_stack(RESUME_STACK_BASE + 0x108, return_ip);

        let mut cursor = UnwCursor::default();
        // SAFETY: The cursor storage, space and bank all live for the calls.
        let rc = unsafe {
            init_remote(
                &raw mut cursor,
                &raw mut space,
                (&raw mut bank).cast::<c_void>(),
            )
        };
        assert_eq!(rc, 0);
        let mut original = cursor;
        // SAFETY: `init_remote` wrote a `RemoteCursor` into the cursor storage.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        // SAFETY: The space and bank live until the end of the test.
        let mem = unsafe { AccessorMemory::from_addr_space(remote.as_ptr, remote.as_arg) }.unwrap();
        step_frame_pointer(remote, &mem).unwrap();
        assert_eq!(
            (remote.ip, remote.cfa),
            (return_ip, RESUME_STACK_BASE + 0x110)
        );

        // SAFETY: Both typed copies retain their own frame and a live bank.
        unsafe {
            let mut ip = 0;
            let rip = X86_64Regnum::Rip as c_int;
            assert_eq!(get_reg(&mut original, rip, &mut ip), 0);
            assert_eq!(ip, 0x401000);
            assert_eq!(get_reg(&mut cursor, rip, &mut ip), 0);
            assert_eq!(ip, return_ip);
        }

        // SAFETY: The cursor, space and bank all live for the call.
        let rc = unsafe { resume(&raw mut cursor) };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        assert_eq!(bank.resume_calls, 1);
        assert_eq!(bank.seen_at_resume[X86_64Regnum::Rip as usize], return_ip);
        assert_eq!(
            bank.seen_at_resume[X86_64Regnum::Rsp as usize],
            RESUME_STACK_BASE + 0x110
        );
        assert_eq!(bank.seen_at_resume[X86_64Regnum::Rbp as usize], caller_rbp);
    }

    #[test]
    fn cursor_ptr_validation_rejects_null_misaligned_and_bad_magic() {
        let mut buf = [0u64; 4];
        let aligned = buf.as_mut_ptr().cast::<UnwCursor>();
        let misaligned = aligned.cast::<u8>().wrapping_add(1).cast();
        // SAFETY: The only aligned, non-null pointer points to the first
        // writable, initialized word of buf. The other cases return before the read.
        unsafe {
            assert!(!RemoteCursor::cursor_ptr_valid(core::ptr::null_mut()));
            assert!(!RemoteCursor::cursor_ptr_valid(aligned));
            assert!(!RemoteCursor::cursor_ptr_valid(misaligned));
            aligned.cast::<u64>().write(CURSOR_MAGIC);
            assert!(RemoteCursor::cursor_ptr_valid(aligned));
        }
        assert_eq!(buf[0], CURSOR_MAGIC);
    }

    #[test]
    fn frame_pointer_and_bad_call_reject_top_of_address_space_wrap() {
        struct TopMem;
        impl MemoryAccess for TopMem {
            fn read_u8(&self, _addr: u64) -> Result<u8, UnwindError> {
                Ok(0xff)
            }
            fn read_u16(&self, _addr: u64) -> Result<u16, UnwindError> {
                Ok(u16::MAX)
            }
            fn read_u32(&self, _addr: u64) -> Result<u32, UnwindError> {
                Ok(u32::MAX)
            }
            fn read_u64(&self, _addr: u64) -> Result<u64, UnwindError> {
                Ok(u64::MAX)
            }
        }
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = crate::abi::UnwAddrSpace::new_local(resume_accessors(), &CACHE);
        space.is_local = false;
        let mut bank = ResumeBank {
            regs: [0; NUM_REGS],
            stack: [0; 512],
            seen_at_resume: [0; NUM_REGS],
            resume_calls: 0,
        };
        bank.regs[X86_64Regnum::Rip as usize] = 0x401000;
        bank.regs[X86_64Regnum::Rsp as usize] = u64::MAX - 15;
        bank.regs[X86_64Regnum::Rbp as usize] = u64::MAX - 15;

        let mut cursor = UnwCursor::default();
        // SAFETY: `cursor`, `space`, and `bank` live through the test.
        let rc = unsafe {
            init_remote(
                &raw mut cursor,
                &raw mut space,
                (&raw mut bank).cast::<c_void>(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `init_remote` wrote a `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        step_frame_pointer(remote, &TopMem).unwrap();
        assert_eq!((remote.ip, remote.cfa), (0x401000, u64::MAX - 15));

        remote.cfa = u64::MAX - 7;
        remote.locs[X86_64Regnum::Rsp as usize] = RegLoc::Val(u64::MAX - 7);
        step_bad_call_target(remote, &TopMem).unwrap();
        assert_eq!((remote.ip, remote.cfa), (0x401000, u64::MAX - 7));
    }

    #[test]
    fn unaligned_mem_loc_uses_aligned_words_and_rolls_back_second_write_failure() {
        const BASE: u64 = 0x1_0000;
        struct AlignedMem {
            bytes: [u8; 24],
            fail_write_addr: Option<u64>,
            unaligned_seen: bool,
        }
        unsafe extern "C" fn access_mem(
            _as_ptr: UnwAddrSpacePtr,
            addr: UnwWord,
            valp: *mut UnwWord,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Test keeps `AlignedMem` live for the call.
            let state = unsafe { &mut *arg.cast::<AlignedMem>() };
            if !addr.is_multiple_of(8) {
                state.unaligned_seen = true;
                return UnwindError::Invalid.to_c_return();
            }
            if write != 0 && state.fail_write_addr == Some(addr) {
                return UnwindError::StopUnwind.to_c_return();
            }
            let Some(off) = addr.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else {
                return UnwindError::Invalid.to_c_return();
            };
            let Some(slice) = state.bytes.get_mut(off..off + 8) else {
                return UnwindError::Invalid.to_c_return();
            };
            if write != 0 {
                // SAFETY: Caller provides readable word.
                slice.copy_from_slice(&unsafe { *valp }.to_le_bytes());
            } else {
                let mut buf = [0u8; 8];
                buf.copy_from_slice(slice);
                // SAFETY: Caller provides writable word.
                unsafe { *valp = u64::from_le_bytes(buf) };
            }
            0
        }
        unsafe extern "C" fn access_reg(
            _as_ptr: UnwAddrSpacePtr,
            _reg: UnwRegnum,
            valp: *mut UnwWord,
            write: c_int,
            _arg: *mut c_void,
        ) -> c_int {
            if write == 0 {
                // SAFETY: Caller provides writable word.
                unsafe { *valp = 0x401000 };
            }
            0
        }

        let mut acc = UnwAccessors::empty();
        acc.access_mem = Some(access_mem);
        acc.access_reg = Some(access_reg);
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = crate::abi::UnwAddrSpace::new_local(acc, &CACHE);
        space.is_local = false;
        let mem = core::cell::UnsafeCell::new(AlignedMem {
            bytes: core::array::from_fn(|i| 0xa0 + i as u8),
            fail_write_addr: None,
            unaligned_seen: false,
        });
        let initial_word: u64 = 0x1122_3344_5566_7788;
        // SAFETY: Exclusive test access before passing `mem.get()` to cursor callbacks.
        let expected_before = unsafe {
            let m = &mut *mem.get();
            m.bytes[3..11].copy_from_slice(&initial_word.to_le_bytes());
            m.bytes
        };

        let mut cursor = UnwCursor::default();
        // SAFETY: `cursor`, `space`, and `mem` live through the test.
        let rc =
            unsafe { init_remote(&raw mut cursor, &raw mut space, mem.get().cast::<c_void>()) };
        assert_eq!(rc, 0);
        // SAFETY: `init_remote` initialized `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        remote.locs[X86_64Regnum::Rbx as usize] = RegLoc::Mem(BASE + 3);

        let mut got = 0;
        // SAFETY: `cursor` and `&mut got` are valid.
        let rc = unsafe { get_reg(&raw mut cursor, X86_64Regnum::Rbx as c_int, &mut got) };
        assert_eq!(rc, 0);
        assert_eq!(got, initial_word);
        // SAFETY: No callback is running.
        assert!(!unsafe { (*mem.get()).unaligned_seen });

        // Unaligned write spanning [BASE, BASE+8) and [BASE+8, BASE+16).
        let updated: u64 = 0x0102_0304_0506_0708;
        // SAFETY: `cursor` is valid.
        let rc = unsafe { set_reg(&raw mut cursor, X86_64Regnum::Rbx as c_int, updated) };
        assert_eq!(rc, 0);
        // SAFETY: No callback is running.
        let snapshot_before_fail = unsafe {
            let m = &mut *mem.get();
            assert!(!m.unaligned_seen);
            assert_eq!(&m.bytes[0..3], &expected_before[0..3]);
            assert_eq!(&m.bytes[3..11], &updated.to_le_bytes());
            assert_eq!(&m.bytes[11..], &expected_before[11..]);
            // Fail the second aligned write: error propagates and first word rolls back.
            m.fail_write_addr = Some(BASE + 8);
            m.bytes
        };
        // SAFETY: `cursor` is valid.
        let rc = unsafe {
            set_reg(
                &raw mut cursor,
                X86_64Regnum::Rbx as c_int,
                0xfedc_ba98_7654_3210,
            )
        };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        // SAFETY: No callback is running.
        unsafe {
            let m = &*mem.get();
            assert!(!m.unaligned_seen);
            assert_eq!(m.bytes, snapshot_before_fail);
        }
    }

    #[test]
    fn after_sigframe_updates_only_when_cursor_advances() {
        const CODE_ADDR: u64 = 0x8020;
        let mut acc = resume_accessors();
        unsafe extern "C" fn no_info(
            _as_ptr: UnwAddrSpacePtr,
            _ip: UnwWord,
            _pi: *mut UnwProcInfo,
            _need: c_int,
            _arg: *mut c_void,
        ) -> c_int {
            UnwindError::NoInfo.to_c_return()
        }
        acc.find_proc_info = Some(no_info);
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = crate::abi::UnwAddrSpace::new_local(acc, &CACHE);
        space.is_local = false;

        // Case 1: signal-interrupted null call advances to caller and clears after_sigframe.
        let mut bank = ResumeBank {
            regs: [0; NUM_REGS],
            stack: [0x90; 512], // readable nop bytes at CODE_ADDR
            seen_at_resume: [0; NUM_REGS],
            resume_calls: 0,
        };
        bank.regs[X86_64Regnum::Rip as usize] = 0;
        bank.regs[X86_64Regnum::Rsp as usize] = RESUME_STACK_BASE;
        bank.put_stack(RESUME_STACK_BASE, CODE_ADDR);

        let mut cursor = UnwCursor::default();
        // SAFETY: `cursor`, `space`, and `bank` live through the test.
        let rc = unsafe {
            init_remote(
                &raw mut cursor,
                &raw mut space,
                (&raw mut bank).cast::<c_void>(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `init_remote` wrote `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        remote.after_sigframe = 1;
        remote.null_call = true;

        // SAFETY: `cursor` is initialized.
        let stepped = unsafe { step(&raw mut cursor) };
        assert_eq!(stepped, 1);
        // SAFETY: `cursor` is initialized.
        let sig = unsafe { is_signal_frame(&raw mut cursor) };
        assert_eq!(sig, 0);
        let mut ip = 0;
        // SAFETY: `cursor` and `&mut ip` are valid.
        let rc = unsafe { get_reg(&raw mut cursor, X86_64Regnum::Rip as c_int, &mut ip) };
        assert_eq!(rc, 0);
        assert_eq!(ip, CODE_ADDR);

        // Case 2: failed fallback without CFI preserves after_sigframe on non-advancing step.
        bank.regs[X86_64Regnum::Rip as usize] = CODE_ADDR;
        bank.regs[X86_64Regnum::Rsp as usize] = RESUME_STACK_BASE + 0x100;
        bank.regs[X86_64Regnum::Rbp as usize] = RESUME_STACK_BASE; // rbp < cfa -> cannot advance
        // SAFETY: `cursor`, `space`, and `bank` live through the test.
        let rc = unsafe {
            init_remote(
                &raw mut cursor,
                &raw mut space,
                (&raw mut bank).cast::<c_void>(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `init_remote` wrote `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        remote.after_sigframe = 1;

        // SAFETY: `cursor` is initialized.
        let stepped = unsafe { step(&raw mut cursor) };
        assert_eq!(stepped, 0);
        // SAFETY: `cursor` is initialized.
        let sig = unsafe { is_signal_frame(&raw mut cursor) };
        assert_eq!(sig, 1);
    }

    #[test]
    fn signal_rflags_tracked_for_s_augmentation_and_explicit_rule() {
        use reunwind_dwarf::{CfaRule, RegRule};

        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        let mut space = crate::abi::UnwAddrSpace::new_local(resume_accessors(), &CACHE);
        space.is_local = false;
        #[cfg(target_os = "freebsd")]
        let (uc, tramp_bytes): (u64, &[u8]) = (
            RESUME_STACK_BASE + 16,
            &[
                0x48, 0x8d, 0x7c, 0x24, 0x10, 0x6a, 0x00, 0x48, 0xc7, 0xc0, 0xa1, 0x01, 0x00, 0x00,
                0x0f, 0x05,
            ],
        );
        #[cfg(not(target_os = "freebsd"))]
        let (uc, tramp_bytes): (u64, &[u8]) = (
            RESUME_STACK_BASE,
            &[0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05],
        );
        let tramp_addr = RESUME_STACK_BASE + 0x1c0;
        let non_tramp_addr = RESUME_STACK_BASE + 0x1e0;
        let mut bank = ResumeBank {
            regs: [0; NUM_REGS],
            stack: [0; 512],
            seen_at_resume: [0; NUM_REGS],
            resume_calls: 0,
        };
        bank.stack[0x1c0..0x1c0 + tramp_bytes.len()].copy_from_slice(tramp_bytes);
        bank.stack[0x1e0..0x1e8].copy_from_slice(&[0x48, 0x83, 0xec, 0x18, 0x90, 0x90, 0x90, 0x90]);
        bank.regs[X86_64Regnum::Rip as usize] = tramp_addr;
        bank.regs[X86_64Regnum::Rsp as usize] = RESUME_STACK_BASE;
        bank.put_stack(uc + REG_OFFSETS[X86_64Regnum::Rip as usize], 0x402000);
        bank.put_stack(uc + REG_OFFSETS[X86_64Regnum::Rsp as usize], uc + 0x180);
        bank.put_stack(uc + context::RFLAGS_OFFSET, 0x203);

        // 1. No-CFI signal frame fallback records ucontext_t + RFLAGS_OFFSET.
        let mut cursor = UnwCursor::default();
        // SAFETY: `cursor`, `space`, and `bank` live through the test.
        let rc = unsafe {
            init_remote(
                &raw mut cursor,
                &raw mut space,
                (&raw mut bank).cast::<c_void>(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `init_remote` wrote `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        assert!(step_signal_frame(remote, uc - RESUME_STACK_BASE).unwrap());
        assert_eq!(remote.rflags, RegLoc::Mem(uc + context::RFLAGS_OFFSET));

        // 2. S-augmented CFI omitting column 49 at the trampoline falls back to RFLAGS_OFFSET.
        let mut cfi = CfiRegState::new(X86_64Regnum::Rip as u64, 8, true);
        cfi.cfa = CfaRule::RegisterOffset {
            reg: X86_64Regnum::Rsp as u64,
            offset: 0x180,
        };
        let rip_offset = (uc - RESUME_STACK_BASE) as i64
            + REG_OFFSETS[X86_64Regnum::Rip as usize] as i64
            - 0x180;
        cfi.set_reg_rule(X86_64Regnum::Rip as u64, RegRule::Offset(rip_offset))
            .unwrap();
        assert_eq!(
            // SAFETY: `cursor`, `space`, and `bank` live through the test.
            unsafe {
                init_remote(
                    &raw mut cursor,
                    &raw mut space,
                    (&raw mut bank).cast::<c_void>(),
                )
            },
            0
        );
        // SAFETY: `init_remote` wrote `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        assert!(apply_cfi_step(remote, &cfi, None).unwrap());
        assert_eq!(remote.rflags, RegLoc::Mem(uc + context::RFLAGS_OFFSET));

        // 3. Stepping into an ordinary frame without column 49 drops saved RFLAGS,
        // both when no extended rules are present and when another extended column is saved.
        let caller_cfa = RESUME_STACK_BASE + 0x190;
        bank.put_stack(caller_cfa - 8, 0x403000);
        let mut ordinary = CfiRegState::new(X86_64Regnum::Rip as u64, 8, false);
        ordinary.cfa = CfaRule::RegisterOffset {
            reg: X86_64Regnum::Rsp as u64,
            offset: 0x10,
        };
        ordinary
            .set_reg_rule(X86_64Regnum::Rip as u64, RegRule::Offset(-8))
            .unwrap();
        let mut ordinary_copy = *remote;
        assert!(apply_cfi_step(&mut ordinary_copy, &ordinary, None).unwrap());
        assert_eq!(ordinary_copy.rflags, RegLoc::Null);
        ordinary.set_reg_rule(118, RegRule::Offset(-16)).unwrap();
        assert!(apply_cfi_step(remote, &ordinary, None).unwrap());
        assert_eq!(remote.rflags, RegLoc::Null);

        // 4. S-augmented CFI omitting column 49 on a non-trampoline frame leaves RFLAGS unset.
        bank.regs[X86_64Regnum::Rip as usize] = non_tramp_addr;
        assert_eq!(
            // SAFETY: `cursor`, `space`, and `bank` live through the test.
            unsafe {
                init_remote(
                    &raw mut cursor,
                    &raw mut space,
                    (&raw mut bank).cast::<c_void>(),
                )
            },
            0
        );
        // SAFETY: `init_remote` wrote `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        assert!(apply_cfi_step(remote, &cfi, None).unwrap());
        assert_eq!(remote.rflags, RegLoc::Null);

        // 5. Explicit column-49 DW_CFA_offset rule overrides even on a non-trampoline frame.
        let explicit_offset = (uc - RESUME_STACK_BASE) as i64 + 0x10 - 0x180;
        cfi.set_reg_rule(RFLAGS_COLUMN, RegRule::Offset(explicit_offset))
            .unwrap();
        assert_eq!(
            // SAFETY: `cursor`, `space`, and `bank` live through the test.
            unsafe {
                init_remote(
                    &raw mut cursor,
                    &raw mut space,
                    (&raw mut bank).cast::<c_void>(),
                )
            },
            0
        );
        // SAFETY: `init_remote` wrote `RemoteCursor`.
        let remote = unsafe { &mut *(&raw mut cursor).cast::<RemoteCursor>() };
        assert!(apply_cfi_step(remote, &cfi, None).unwrap());
        assert_eq!(remote.rflags, RegLoc::Mem(uc + 0x10));
    }
}
