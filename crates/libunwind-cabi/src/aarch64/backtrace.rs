// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};

use reunwind_arch_aarch64::local::LocalCursor;
use reunwind_arch_aarch64::{CONTEXT_GPRS, LR, PC};

use super::UNW_INIT_SIGNAL_FRAME;

const LR_OFFSET: usize = CONTEXT_GPRS + LR as usize * size_of::<u64>();
const PC_OFFSET: usize = CONTEXT_GPRS + PC as usize * size_of::<u64>();
// AAPCS64 §6.4.5: SP must be aligned to 16 bytes at a public interface.
const CAPTURE_BYTES: usize = (PC_OFFSET + size_of::<u64>()).next_multiple_of(16);

// SAFETY: A positive size requires a writable buffer with that many entries.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.aarch64_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // Both names point to the start of this section. Subsection 1 holds
    // their shared code and subsection 2 holds their function end labels,
    // regardless of the order rustc emits the two names.
    naked_asm!(
        ".subsection 1",
        ".cfi_startproc",
        "mov x2, xzr",
        "b {capture}",
        ".cfi_endproc",
        ".subsection 2",
        capture = sym capture_and_walk,
    );
}

// SAFETY: A positive size requires a writable buffer with that many entries.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.aarch64_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // Keep the weak name in rustc's export list alongside unw_backtrace.
    naked_asm!(".weak backtrace", ".subsection 2");
}

// SAFETY: A positive size requires a writable buffer with that many entries.
// A non-null context must describe a live frame in the current thread.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace2(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _context: *mut c_void,
    _flags: c_int,
) -> c_int {
    naked_asm!(
        ".cfi_startproc",
        "cbnz x2, {walk_context}",
        // The native ABI includes a frame in unw_backtrace2 for a null
        // context. The branch preserves the true caller's LR and SP.
        "adr x2, 2f",
        "2: b {capture}",
        ".cfi_endproc",
        walk_context = sym walk_context,
        capture = sym capture_and_walk,
    );
}

// SAFETY: Called by the backtrace entry points with unchanged SP and LR.
// X2 supplies the internal PC to emit before the caller, or zero to omit it.
//
// FreeBSD's <execinfo.h> declares backtrace(3) with a size_t result, so fill the whole return
// register. Callers that expect an int read its low half (AAPCS64 §6.4.2).
#[unsafe(naked)]
unsafe extern "C" fn capture_and_walk(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _entry_pc: u64,
) -> isize {
    // AAPCS64 §6.1.1 and §6.5: the untouched link register holds the
    // return continuation and SP still belongs to the caller. Save both
    // before using a normal Rust function so neither its prologue nor
    // optimization changes where the trace starts.
    naked_asm!(
        ".cfi_startproc",
        "sub sp, sp, #{bytes}",
        ".cfi_def_cfa_offset {bytes}",
        "stp x0, x1, [sp, #{gprs}]",
        "stp x2, x3, [sp, #{gprs} + 16]",
        "stp x4, x5, [sp, #{gprs} + 32]",
        "stp x6, x7, [sp, #{gprs} + 48]",
        "stp x8, x9, [sp, #{gprs} + 64]",
        "stp x10, x11, [sp, #{gprs} + 80]",
        "stp x12, x13, [sp, #{gprs} + 96]",
        "stp x14, x15, [sp, #{gprs} + 112]",
        "stp x16, x17, [sp, #{gprs} + 128]",
        "stp x18, x19, [sp, #{gprs} + 144]",
        "stp x20, x21, [sp, #{gprs} + 160]",
        "stp x22, x23, [sp, #{gprs} + 176]",
        "stp x24, x25, [sp, #{gprs} + 192]",
        "stp x26, x27, [sp, #{gprs} + 208]",
        "stp x28, x29, [sp, #{gprs} + 224]",
        "add x9, sp, #{bytes}",
        "stp x30, x9, [sp, #{lr}]",
        ".cfi_offset x30, {lr} - {bytes}",
        "str x30, [sp, #{pc}]",
        "mov x3, x2",
        "mov x2, sp",
        "bl {walk_caller}",
        "ldr x30, [sp, #{lr}]",
        ".cfi_restore x30",
        "add sp, sp, #{bytes}",
        ".cfi_def_cfa_offset 0",
        "ret",
        ".cfi_endproc",
        bytes = const CAPTURE_BYTES,
        gprs = const CONTEXT_GPRS,
        lr = const LR_OFFSET,
        pc = const PC_OFFSET,
        walk_caller = sym walk_caller,
    );
}

// SAFETY: The assembly caller holds a live compact context at `context`.
// A positive size requires a writable buffer with that many entries.
unsafe extern "C" fn walk_caller(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *const c_void,
    entry_pc: u64,
) -> isize {
    if buffer.is_null() || size <= 0 {
        return 0;
    }

    let mut count = 0;
    if entry_pc != 0 {
        // SAFETY: The caller guarantees at least one writable slot.
        unsafe { buffer.write(entry_pc as usize as *mut c_void) };
        count = 1;
    }
    if count == size {
        return count as isize;
    }

    #[cfg(not(unwind_step_trace))]
    // SAFETY: `buffer` holds `size` writable slots, `count < size`, and `context` is live.
    if let Some(done) = unsafe { fast_walk_caller(buffer, size, count, context) } {
        return done;
    }

    let Ok(mut cursor) = LocalCursor::from_backtrace_capture(context as usize as u64) else {
        return count as isize;
    };
    cursor.set_return_address_lookup();
    // SAFETY: Count is below size, and the caller provides size writable slots.
    unsafe { collect(buffer, size, count, &mut cursor) }
}

#[cfg(not(unwind_step_trace))]
static LOCAL_FAST_TRACE: reunwind_cabi_common::cache::FastTraceCache =
    reunwind_cabi_common::cache::FastTraceCache::new();

#[cfg(not(unwind_step_trace))]
struct CodeWindowMemory {
    slots: [core::cell::Cell<reunwind_os::mem_validate::PageReadWindow<1024>>; 2],
    next: core::cell::Cell<u8>,
}

#[cfg(not(unwind_step_trace))]
impl CodeWindowMemory {
    const fn with_pid(pid: i32) -> Self {
        Self {
            slots: [
                core::cell::Cell::new(reunwind_os::mem_validate::PageReadWindow::with_pid(pid)),
                core::cell::Cell::new(reunwind_os::mem_validate::PageReadWindow::with_pid(pid)),
            ],
            next: core::cell::Cell::new(0),
        }
    }
}

#[cfg(not(unwind_step_trace))]
impl reunwind_core::MemoryAccess for CodeWindowMemory {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        reunwind_core::ByteOrder::NATIVE
    }

    fn read_u8(&self, addr: u64) -> Result<u8, reunwind_core::UnwindError> {
        let mut buf = [0u8; 1];
        self.read_bytes(addr, &mut buf)?;
        Ok(buf[0])
    }

    fn read_u16(&self, addr: u64) -> Result<u16, reunwind_core::UnwindError> {
        let mut buf = [0u8; 2];
        self.read_bytes(addr, &mut buf)?;
        Ok(u16::from_ne_bytes(buf))
    }

    fn read_u32(&self, addr: u64) -> Result<u32, reunwind_core::UnwindError> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_u64(&self, addr: u64) -> Result<u64, reunwind_core::UnwindError> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)?;
        Ok(u64::from_ne_bytes(buf))
    }

    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), reunwind_core::UnwindError> {
        if out.is_empty() {
            return Ok(());
        }
        for slot in &self.slots {
            if slot.get().read_cached(addr, out) {
                return Ok(());
            }
        }
        let idx = usize::from(self.next.get()) & 1;
        let mut w = self.slots[idx].get();
        let ok = w.read_bytes(addr, out);
        self.slots[idx].set(w);
        if ok {
            self.next.set((idx ^ 1) as u8);
            Ok(())
        } else {
            Err(reunwind_core::UnwindError::Invalid)
        }
    }
}

/// Fault-free cached fast path for AArch64 `unw_backtrace`: reads the compact live context
/// directly from `capture_and_walk`'s stack frame, checks packed rules in the lock-free
/// [`LOCAL_FAST_TRACE`] cache, and reads stack/code pages through hoisted-PID
/// `PageReadWindow` buffers. Returns `None` on any miss or edge case so the caller falls back
/// to the full cursor walk.
#[cfg(not(unwind_step_trace))]
#[inline(never)]
// SAFETY: `buffer` has `size` writable slots, `count < size`, and `context` points to
// `capture_and_walk`'s initialized compact stack context.
unsafe fn fast_walk_caller(
    buffer: *mut *mut c_void,
    size: c_int,
    mut count: c_int,
    context: *const c_void,
) -> Option<isize> {
    use reunwind_arch_aarch64::local::{FastFrame, FastLoc};
    use reunwind_cabi_common::abi::{CacheTarget, UnwAddrSpace};
    use reunwind_cabi_common::cache::FastTraceCache;
    use reunwind_cabi_common::registry::DynListState;
    use reunwind_os::mem_validate;

    let space = super::address_space::LOCAL.as_ptr();
    // SAFETY: `LOCAL` lives for the entire process lifetime and exposes synchronized cache fields.
    let (cache, policy, seen) = unsafe {
        (
            UnwAddrSpace::cache(space),
            &(*space).caching_policy,
            &(*space).dyn_list_key,
        )
    };
    cache.sync_dyn_list(seen, DynListState::own());
    let (_, thread_tag) = cache.lookup_context(policy, CacheTarget::UNKEYED)?;
    let (set_mask, ways) = FastTraceCache::geometry(cache.active_slots_raw());

    // Read contiguous x29 (FP), x30 (LR), sp (31), pc (32) = 32 bytes directly from
    // `capture_and_walk`'s live stack frame (no syscall needed for our own frame).
    // SAFETY: `capture_and_walk` initialized `CAPTURE_BYTES` at `context` covering
    // `CONTEXT_GPRS + 29 * 8 .. CONTEXT_GPRS + 33 * 8`.
    let regs_ptr = unsafe {
        context
            .cast::<u8>()
            .add(CONTEXT_GPRS + 29 * 8)
            .cast::<u64>()
    };
    // SAFETY: The four consecutive 64-bit register slots are initialized and live.
    let (fp_val, lr_val, mut sp, mut pc) = unsafe {
        (
            regs_ptr.read_unaligned(),
            regs_ptr.add(1).read_unaligned(),
            regs_ptr.add(2).read_unaligned(),
            regs_ptr.add(3).read_unaligned(),
        )
    };
    let mut fp = Some(FastLoc::Val(fp_val));
    let mut lr = Some(FastLoc::Val(lr_val));

    let pid = mem_validate::current_pid();
    let mut window = mem_validate::PageReadWindow::<4096>::with_pid(pid);
    let code_mem = CodeWindowMemory::with_pid(pid);
    loop {
        // SAFETY: `count < size` and caller guarantees `size` writable slots.
        unsafe {
            buffer.add(count as usize).write(pc as usize as *mut c_void);
        }
        count += 1;
        if count == size || pc == 0 {
            return Some(count as isize);
        }
        // A cached ordinary row does not rule out a signal trampoline at `pc`
        // (lookup_ip can be `pc - 1`, and an inconclusive probe still caches CFI).
        if !reunwind_arch_aarch64::definitely_not_signal_trampoline(pc, &code_mem) {
            return None;
        }
        let lookup_ip = pc.saturating_sub(1);
        let cur_epoch = cache.epoch_value();
        let frame = if let Some(packed) =
            LOCAL_FAST_TRACE.get(cur_epoch, thread_tag, lookup_ip, set_mask, ways)
        {
            FastFrame::unpack(packed)
        } else {
            let (row_epoch, frame) =
                cache.read_fast_with_epoch(lookup_ip, thread_tag, |_pi, cfi| {
                    FastFrame::from_row(cfi)
                })?;
            let frame = frame?;
            if let Some(packed) = frame.pack() {
                LOCAL_FAST_TRACE.insert(row_epoch, thread_tag, lookup_ip, set_mask, ways, packed);
            }
            frame
        };
        match frame.step(&mut pc, &mut sp, &mut fp, &mut lr, &mut window)? {
            true => {}
            false => return Some(count as isize),
        }
    }
}

// SAFETY: The context and buffer meet the requirements of unw_backtrace2.
unsafe extern "C" fn walk_context(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *mut c_void,
    flags: c_int,
) -> isize {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    let signal = match flags {
        0 => false,
        UNW_INIT_SIGNAL_FRAME => true,
        _ => return 0,
    };
    let Ok(mut cursor) = LocalCursor::from_libunwind_context(context as usize as u64, signal)
    else {
        return 0;
    };
    // SAFETY: The caller provides size writable slots.
    unsafe { collect(buffer, size, 0, &mut cursor) }
}

// SAFETY: The buffer has size writable slots, and count is in 0..size.
unsafe fn collect(
    buffer: *mut *mut c_void,
    size: c_int,
    mut count: c_int,
    cursor: &mut LocalCursor,
) -> isize {
    loop {
        // SAFETY: The current count is strictly below size.
        unsafe {
            buffer
                .add(count as usize)
                .write(cursor.pc() as usize as *mut c_void)
        };
        count += 1;
        if count == size
            || !matches!(
                // SAFETY: The initialized cursor uses the process-lifetime local space.
                unsafe { super::address_space::step(cursor, super::address_space::LOCAL.as_ptr()) },
                Ok(true)
            )
        {
            return count as isize;
        }
    }
}
