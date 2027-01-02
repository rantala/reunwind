// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Criterion benchmarks for `reunwind-arch-x86_64` remote and local unwinding.

use core::ffi::{c_int, c_void};
use core::hint::black_box;
use core::sync::atomic::Ordering;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use reunwind_arch_x86_64::{
    UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwCursor, UnwProcInfo, UnwWord, X86_64Regnum,
    remote,
};
use reunwind_cabi_common::cache::RsCache;
use reunwind_core::{UnwCachingPolicy, UnwDynInfoFormat, UnwindError};
use reunwind_dwarf::pe::{DW_EH_PE_PCREL, DW_EH_PE_SDATA4};

fn fail(msg: &str) -> ! {
    eprintln!("benchmark assertion failed: {msg}");
    std::process::exit(1);
}

fn check(cond: bool, msg: &str) {
    if !cond {
        fail(msg);
    }
}

// Wrap static address spaces so they can live in `.bss` without `static mut`.
struct SyncSpace(core::cell::UnsafeCell<UnwAddrSpace>);

// SAFETY: Benchmarks are single-threaded; each space lives for the entire process.
unsafe impl Sync for SyncSpace {}

static REMOTE_CACHE_GLOBAL: RsCache = RsCache::new();
static REMOTE_CACHE_NONE: RsCache = RsCache::new();

static REMOTE_SPACE_GLOBAL: SyncSpace = SyncSpace(core::cell::UnsafeCell::new(
    UnwAddrSpace::new_local(synthetic_accessors(), &REMOTE_CACHE_GLOBAL),
));
static REMOTE_SPACE_NONE: SyncSpace = SyncSpace(core::cell::UnsafeCell::new(
    UnwAddrSpace::new_local(synthetic_accessors(), &REMOTE_CACHE_NONE),
));

// Synthetic `.eh_frame` containing one CIE + one FDE for `[0x40_000, 0x40_100)`.
const EH_BASE: u64 = 0x10_000;
const CODE_IP: u64 = 0x40_020;
const STACK_BASE: u64 = 0x70_000;
const RET_ADDR: u64 = 0x40_040;

const SYNTH_EH_FRAME: [u8; 44] = {
    let mut b = [0u8; 44];
    // CIE at offset 0 (length 16 -> ends at 20).
    b[0] = 16;
    b[8] = 1; // version
    b[9] = b'z';
    b[10] = b'R';
    b[11] = 0;
    b[12] = 1; // code_align
    b[13] = 0x78; // data_align = -8
    b[14] = 16; // return_addr_reg = RIP
    b[15] = 1; // aug len
    b[16] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
    b[17] = 0x0c; // DW_CFA_def_cfa r7, 8
    b[18] = 7;
    b[19] = 8;
    // FDE at offset 20 (length 20 -> ends at 44).
    b[20] = 20;
    b[24] = 24; // CIE pointer = 24 (24 - 24 = 0)
    let pc_rel = (0x40_000i64 - (EH_BASE + 28) as i64) as i32;
    let p = pc_rel.to_le_bytes();
    b[28] = p[0];
    b[29] = p[1];
    b[30] = p[2];
    b[31] = p[3];
    let range = 0x100u32.to_le_bytes();
    b[32] = range[0];
    b[33] = range[1];
    b[34] = range[2];
    b[35] = range[3];
    b[36] = 0; // aug len = 0
    b[37] = 0x0e; // DW_CFA_def_cfa_offset 16
    b[38] = 16;
    b[39] = 0x90; // DW_CFA_offset r16, -8
    b[40] = 1;
    b[41] = 0x86; // DW_CFA_offset r6, -16
    b[42] = 2;
    b[43] = 0; // DW_CFA_nop
    b
};

// Stack holds saved RBP at STACK_BASE and saved RIP at STACK_BASE + 8.
const SYNTH_STACK: [u64; 4] = [0x88_000, RET_ADDR, 0x88_100, 0];

unsafe extern "C" fn synth_find_proc_info(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    need_unwind_info: c_int,
    _arg: *mut c_void,
) -> c_int {
    if !(0x40_000..0x40_100).contains(&ip) {
        return UnwindError::NoInfo.to_c_return();
    }
    // SAFETY: Caller guarantees writable `pip`.
    unsafe {
        pip.write(UnwProcInfo {
            start_ip: 0x40_000,
            end_ip: 0x40_100,
            format: if need_unwind_info != 0 {
                UnwDynInfoFormat::RemoteTable as c_int
            } else {
                0
            },
            unwind_info_size: if need_unwind_info != 0 { 24 } else { 0 },
            unwind_info: if need_unwind_info != 0 {
                (EH_BASE + 20) as usize as *mut c_void
            } else {
                core::ptr::null_mut()
            },
            ..UnwProcInfo::default()
        });
    }
    0
}

unsafe extern "C" fn synth_put_unwind_info(
    _as_ptr: UnwAddrSpacePtr,
    _pip: *mut UnwProcInfo,
    _arg: *mut c_void,
) {
}

unsafe extern "C" fn synth_access_mem(
    _as_ptr: UnwAddrSpacePtr,
    addr: UnwWord,
    valp: *mut UnwWord,
    write: c_int,
    _arg: *mut c_void,
) -> c_int {
    if write != 0 {
        return UnwindError::Invalid.to_c_return();
    }
    let val = if (EH_BASE..EH_BASE + SYNTH_EH_FRAME.len() as u64).contains(&addr) {
        let off = (addr - EH_BASE) as usize;
        let mut word = [0u8; 8];
        let avail = (SYNTH_EH_FRAME.len() - off).min(8);
        word[..avail].copy_from_slice(&SYNTH_EH_FRAME[off..off + avail]);
        u64::from_le_bytes(word)
    } else if (STACK_BASE..STACK_BASE + 32).contains(&addr) {
        let idx = ((addr - STACK_BASE) / 8) as usize;
        SYNTH_STACK[idx]
    } else {
        return UnwindError::BadFrame.to_c_return();
    };
    // SAFETY: Caller guarantees writable `valp`.
    unsafe { valp.write(val) };
    0
}

unsafe extern "C" fn synth_access_reg(
    _as_ptr: UnwAddrSpacePtr,
    reg: c_int,
    valp: *mut UnwWord,
    write: c_int,
    _arg: *mut c_void,
) -> c_int {
    if write != 0 {
        return UnwindError::Invalid.to_c_return();
    }
    let val = match reg {
        r if r == X86_64Regnum::Rip as c_int => CODE_IP,
        r if r == X86_64Regnum::Rsp as c_int => STACK_BASE,
        r if r == X86_64Regnum::Rbp as c_int => 0x88_000,
        _ => 0,
    };
    // SAFETY: Caller guarantees writable `valp`.
    unsafe { valp.write(val) };
    0
}

const fn synthetic_accessors() -> UnwAccessors {
    UnwAccessors {
        find_proc_info: Some(synth_find_proc_info),
        put_unwind_info: Some(synth_put_unwind_info),
        get_dyn_info_list_addr: None,
        access_mem: Some(synth_access_mem),
        access_reg: Some(synth_access_reg),
        access_fpreg: None,
        resume: None,
        get_proc_name: None,
        get_elf_filename: None,
        get_proc_ip_range: None,
        ptrauth_insn_mask: None,
    }
}

fn configure_remote(space: &SyncSpace, policy: UnwCachingPolicy) -> UnwAddrSpacePtr {
    let ptr = space.0.get();
    // SAFETY: Single-threaded benchmark owns the static space storage.
    unsafe {
        (*ptr).is_local = false;
        (*ptr)
            .caching_policy
            .store(policy as c_int, Ordering::Relaxed);
    }
    ptr
}

fn bench_remote(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-arch-x86_64/remote");

    let global_as = configure_remote(&REMOTE_SPACE_GLOBAL, UnwCachingPolicy::Global);
    let none_as = configure_remote(&REMOTE_SPACE_NONE, UnwCachingPolicy::None);

    // Prime the global remote cache so steady-state hits are measured.
    {
        let mut cursor = UnwCursor::default();
        // SAFETY: `cursor` and `global_as` are valid live storage.
        let init_rc = unsafe { remote::init_remote(&mut cursor, global_as, core::ptr::null_mut()) };
        check(init_rc == 0, "init_remote (global prime) failed");
        // SAFETY: `cursor` was initialized above.
        let step_rc = unsafe { remote::step(&mut cursor) };
        check(step_rc > 0, "remote::step (global prime) failed");
    }

    group.bench_function("step_synthetic_dwarf_frame_global", |b| {
        b.iter(|| {
            let mut cursor = UnwCursor::default();
            // SAFETY: `cursor` and `global_as` are valid live storage.
            let init_rc =
                unsafe { remote::init_remote(&mut cursor, global_as, core::ptr::null_mut()) };
            check(init_rc == 0, "init_remote (global) failed");
            // SAFETY: `cursor` was initialized above.
            let step_rc = unsafe { remote::step(&mut cursor) };
            check(step_rc > 0, "remote::step (global) failed");
            black_box(step_rc)
        });
    });

    group.bench_function("step_synthetic_dwarf_frame_none", |b| {
        b.iter(|| {
            let mut cursor = UnwCursor::default();
            // SAFETY: `cursor` and `none_as` are valid live storage.
            let init_rc =
                unsafe { remote::init_remote(&mut cursor, none_as, core::ptr::null_mut()) };
            check(init_rc == 0, "init_remote (none) failed");
            // SAFETY: `cursor` was initialized above.
            let step_rc = unsafe { remote::step(&mut cursor) };
            check(step_rc > 0, "remote::step (none) failed");
            black_box(step_rc)
        });
    });

    group.finish();
}

#[cfg(target_arch = "x86_64")]
mod native {
    use super::*;
    use criterion::Throughput;
    #[cfg(not(unwind_step_trace))]
    use reunwind_arch_x86_64::FastTraceCache;
    use reunwind_arch_x86_64::local;

    static LOCAL_RS_CACHE: RsCache = RsCache::new();
    #[cfg(not(unwind_step_trace))]
    static LOCAL_FAST_TRACE: FastTraceCache = FastTraceCache::new();
    static LOCAL_SPACE: SyncSpace = SyncSpace(core::cell::UnsafeCell::new(
        UnwAddrSpace::new_local(local::local_accessors(), &LOCAL_RS_CACHE),
    ));

    fn local_space(policy: UnwCachingPolicy) -> UnwAddrSpacePtr {
        let ptr = LOCAL_SPACE.0.get();
        // SAFETY: Single-threaded benchmark owns the static local space.
        unsafe {
            (*ptr)
                .caching_policy
                .store(policy as c_int, Ordering::Relaxed);
        }
        ptr
    }

    #[cfg(not(unwind_step_trace))]
    #[unsafe(naked)]
    unsafe extern "C" fn fast_caller_trampoline(_buf: *mut *mut c_void, _size: c_int) -> c_int {
        core::arch::naked_asm!(
            "mov rdx, [rsp]",
            "lea rcx, [rsp + 8]",
            "mov r8, rbp",
            "jmp {target}",
            target = sym fast_caller_inner,
        );
    }

    #[cfg(not(unwind_step_trace))]
    unsafe extern "C" fn fast_caller_inner(
        buf: *mut *mut c_void,
        size: c_int,
        caller_rip: u64,
        caller_rsp: u64,
        caller_rbp: u64,
    ) -> c_int {
        let space = local_space(UnwCachingPolicy::Global);
        // SAFETY: `space` is live and `buf` holds `size` writable slots.
        if let Some(n) = unsafe {
            local::fast_backtrace_from_caller(
                space,
                &LOCAL_FAST_TRACE,
                buf,
                size,
                caller_rip,
                caller_rsp,
                caller_rbp,
            )
        } {
            return n;
        }
        let mut uc = local::LocalUcontextBuf::zeroed();
        // SAFETY: `uc` is 1024-byte aligned storage for `ucontext_t`.
        if unsafe { local::getcontext_x86_64(uc.as_mut_ptr()) } != 0 {
            return 0;
        }
        // SAFETY: `space` and `uc` are valid and `buf` holds `size` writable slots.
        unsafe { local::backtrace_skip_first_slow(space, buf, size, uc.as_mut_ptr()) }
    }

    #[inline(never)]
    fn step_walk(sp: UnwAddrSpacePtr) -> usize {
        let mut uc = local::LocalUcontextBuf::zeroed();
        let mut cursor = UnwCursor::default();
        // SAFETY: `uc`, `cursor`, and `sp` are valid aligned storage for this walk.
        if unsafe { local::getcontext_x86_64(uc.as_mut_ptr()) } != 0 {
            fail("getcontext_x86_64 failed");
        }
        // SAFETY: `cursor` and `uc` remain live throughout the step loop.
        if unsafe { local::init_local(&mut cursor, sp, uc.as_mut_ptr(), 0) } != 0 {
            fail("init_local failed");
        }
        let mut steps = 0usize;
        while steps < 64 {
            // SAFETY: `cursor` was initialized above.
            let rc = unsafe { remote::step(&mut cursor) };
            if rc <= 0 {
                break;
            }
            steps += 1;
        }
        steps
    }

    #[inline(never)]
    fn recurse(depth: usize, f: &mut impl FnMut() -> usize) -> usize {
        if depth == 0 {
            return f();
        }
        let n = recurse(black_box(depth - 1), f);
        // Defeat tail-call optimization so every frame remains live on the stack.
        black_box(depth.wrapping_add(n)) - depth
    }

    pub fn run(c: &mut Criterion) {
        let mut frames = [core::ptr::null_mut::<c_void>(); 64];
        let buf_ptr = frames.as_mut_ptr();

        // Enter the 24-frame stack once so timed iterations measure pure steady-state walks.
        let _ = recurse(24, &mut || {
            {
                let mut group = c.benchmark_group("reunwind-arch-x86_64/backtrace");

                #[cfg(not(unwind_step_trace))]
                {
                    let _ = local_space(UnwCachingPolicy::Global);
                    // Warm L2 RsCache (via fallback) and L1 FastTraceCache at this exact call site.
                    // SAFETY: `buf_ptr` holds 64 writable pointers.
                    let _ = unsafe { fast_caller_trampoline(buf_ptr, 64) };
                    // SAFETY: Same live buffer.
                    let warm = unsafe { fast_caller_trampoline(buf_ptr, 64) };
                    let ops = warm.max(1) as u64;
                    group.throughput(Throughput::Elements(ops));
                    group.bench_function("fast_caller_global_24f", |b| {
                        b.iter(|| {
                            // SAFETY: `buf_ptr` holds 64 writable pointers.
                            let count = unsafe { fast_caller_trampoline(buf_ptr, 64) };
                            check(count > 0, "fast_caller_global_24f returned 0 frames");
                            black_box(count)
                        });
                    });
                }

                let space_global = local_space(UnwCachingPolicy::Global);
                // Warm L2 RsCache at this exact call site before timing.
                // SAFETY: `space_global` is live and `buf_ptr` holds 64 writable pointers.
                let _ = unsafe { local::backtrace_local(space_global, buf_ptr, 64) };
                // SAFETY: Same live space and buffer.
                let warm_bt = unsafe { local::backtrace_local(space_global, buf_ptr, 64) };
                let bt_ops = warm_bt.max(1) as u64;
                group.throughput(Throughput::Elements(bt_ops));

                group.bench_function("local_global_24f", |b| {
                    b.iter(|| {
                        // SAFETY: `space_global` is live and `buf_ptr` holds 64 writable pointers.
                        let count = unsafe { local::backtrace_local(space_global, buf_ptr, 64) };
                        check(count > 0, "local_global_24f returned 0 frames");
                        black_box(count)
                    });
                });

                let space_none = local_space(UnwCachingPolicy::None);
                group.bench_function("local_none_24f", |b| {
                    b.iter(|| {
                        // SAFETY: `space_none` is live and `buf_ptr` holds 64 writable pointers.
                        let count = unsafe { local::backtrace_local(space_none, buf_ptr, 64) };
                        check(count > 0, "local_none_24f returned 0 frames");
                        black_box(count)
                    });
                });

                group.finish();
            }

            let mut group = c.benchmark_group("reunwind-arch-x86_64/local");
            let space_step = local_space(UnwCachingPolicy::Global);
            // Warm L2 RsCache at this exact call site before timing.
            let _ = step_walk(space_step);
            let warm_steps = step_walk(space_step);
            let step_ops = warm_steps.max(1) as u64;
            group.throughput(Throughput::Elements(step_ops));
            group.bench_function("step_global_24f", |b| {
                b.iter(|| {
                    let steps = step_walk(space_step);
                    check(steps > 0, "local step walk produced 0 steps");
                    black_box(steps)
                });
            });
            group.finish();

            warm_steps
        });
    }
}

fn bench_native(c: &mut Criterion) {
    #[cfg(target_arch = "x86_64")]
    native::run(c);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = c;
}

fn bench_config() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(1))
        .sample_size(50)
}

criterion_group! {
    name = benches;
    config = bench_config();
    targets = bench_remote, bench_native
}
criterion_main!(benches);
