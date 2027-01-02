// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Criterion benchmarks for `reunwind-cabi-common`.

use core::ffi::{c_char, c_int};
use core::hint::black_box;
use core::sync::atomic::AtomicI32;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use reunwind_cabi_common::abi::{CacheTarget, UnwProcInfo};

#[cfg(target_pointer_width = "64")]
type NativeWord = u64;
#[cfg(target_pointer_width = "32")]
type NativeWord = u32;
type NativeDynInfo = reunwind_core::UnwDynInfo<NativeWord>;
use reunwind_cabi_common::cache::{FastTraceCache, RsCache};
use reunwind_cabi_common::dwarf::{eh_frame_hdr_table, elf_data_base};
use reunwind_cabi_common::registry;
use reunwind_core::{UnwCachingPolicy, UnwDynInfoFormat};
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_PCREL, DW_EH_PE_SDATA4};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule};
use reunwind_elf::{ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB};

fn fail(msg: &str) -> ! {
    eprintln!("benchmark assertion failed: {msg}");
    std::process::exit(1);
}

fn check(cond: bool, msg: &str) {
    if !cond {
        fail(msg);
    }
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const DT_NULL: u64 = 0;
const DT_PLTGOT: u64 = 3;

static CACHE_READ: RsCache = RsCache::new();
static CACHE_FLUSH: RsCache = RsCache::new();
static FAST_TRACE: FastTraceCache = FastTraceCache::new();

static NAME_32: [u8; 32] = {
    let mut buf = [b'a'; 32];
    buf[31] = 0;
    buf
};

static NAME_128: [u8; 128] = {
    let mut buf = [b'b'; 128];
    buf[127] = 0;
    buf
};

fn sample_row() -> CfiRegState {
    let mut row = CfiRegState::new(16, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: 7, offset: 16 };
    let _ = row.set_reg_rule(16, RegRule::Offset(-8));
    let _ = row.set_reg_rule(6, RegRule::Offset(-16));
    row
}

fn sample_pi(ip: u64) -> UnwProcInfo {
    UnwProcInfo {
        start_ip: ip & !0x3f,
        end_ip: (ip & !0x3f) + 0x40,
        ..UnwProcInfo::default()
    }
}

fn build_elf_with_eh_hdr() -> Vec<u8> {
    let eh_hdr_off = 0x200usize;
    let eh_frame_off = 0x280usize;
    let dyn_off = 0x300usize;
    let total = 0x400usize;
    let mut out = vec![0u8; total];

    let mut push_phdr = |idx: usize, p_type: u32, off: u64, vaddr: u64, sz: u64| {
        let base = ELF64_EHDR_SIZE + idx * ELF64_PHDR_SIZE;
        out[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
        out[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&sz.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&sz.to_le_bytes());
    };
    push_phdr(0, PT_LOAD, 0, 0x10_000, total as u64);
    push_phdr(
        1,
        PT_GNU_EH_FRAME,
        eh_hdr_off as u64,
        0x10_000 + eh_hdr_off as u64,
        28,
    );
    push_phdr(2, PT_DYNAMIC, dyn_off as u64, 0x10_000 + dyn_off as u64, 32);

    out[eh_hdr_off] = 1;
    out[eh_hdr_off + 1] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
    out[eh_hdr_off + 2] = 0x03; // DW_EH_PE_UDATA4
    out[eh_hdr_off + 3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
    let eh_rel = (eh_frame_off as i64 - (eh_hdr_off as i64 + 4)) as i32;
    out[eh_hdr_off + 4..eh_hdr_off + 8].copy_from_slice(&eh_rel.to_le_bytes());
    out[eh_hdr_off + 8..eh_hdr_off + 12].copy_from_slice(&2u32.to_le_bytes());
    // Two sorted (start_ip_rel, fde_rel) entries relative to eh_hdr_off.
    out[eh_hdr_off + 12..eh_hdr_off + 16].copy_from_slice(&0x10i32.to_le_bytes());
    out[eh_hdr_off + 16..eh_hdr_off + 20].copy_from_slice(&0x80i32.to_le_bytes());
    out[eh_hdr_off + 20..eh_hdr_off + 24].copy_from_slice(&0x50i32.to_le_bytes());
    out[eh_hdr_off + 24..eh_hdr_off + 28].copy_from_slice(&0xa0i32.to_le_bytes());

    out[dyn_off..dyn_off + 8].copy_from_slice(&DT_PLTGOT.to_le_bytes());
    out[dyn_off + 8..dyn_off + 16].copy_from_slice(&0x20_000u64.to_le_bytes());
    out[dyn_off + 16..dyn_off + 24].copy_from_slice(&DT_NULL.to_le_bytes());

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes());
    out[18..20].copy_from_slice(&62u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    out[56..58].copy_from_slice(&3u16.to_le_bytes());
    out
}

fn dyn_entry_for_name(name: &'static [u8]) -> NativeDynInfo {
    // SAFETY: `UnwDynInfo` is a plain C-layout struct containing integers, pointers, and a union.
    let mut di: NativeDynInfo = unsafe { core::mem::zeroed() };
    di.start_ip = 0x40_000;
    di.end_ip = 0x40_100;
    di.format = UnwDynInfoFormat::Dynamic as c_int;
    di.u.pi.name_ptr = name.as_ptr() as usize as NativeWord;
    di
}

fn bench_rs_cache(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-cabi-common/rs_cache");

    let row = sample_row();
    let hot_ip = 0x50_040u64;
    let pi = sample_pi(hot_ip);
    let epoch = CACHE_READ.epoch();
    let policy = AtomicI32::new(UnwCachingPolicy::Global as c_int);
    let ctx = CACHE_READ.lookup_context(&policy, CacheTarget::UNKEYED);
    let (_, tag) = match ctx {
        Some(pair) => pair,
        None => fail("lookup_context returned None for global policy"),
    };
    CACHE_READ.insert_for_thread(epoch, hot_ip, tag, &pi, &row);

    group.bench_function("get_hit_global", |b| {
        b.iter(|| {
            let hit = CACHE_READ.get(black_box(hot_ip));
            check(hit.is_some(), "RsCache::get missed hot entry");
            hit
        });
    });

    group.bench_function("read_proc_info_hit", |b| {
        b.iter(|| {
            let hit = CACHE_READ.read_proc_info(black_box(hot_ip), black_box(tag));
            check(hit.is_some(), "RsCache::read_proc_info missed hot entry");
            hit
        });
    });

    group.bench_function("read_fast_with_epoch_hit", |b| {
        b.iter(|| {
            let hit =
                CACHE_READ.read_fast_with_epoch(black_box(hot_ip), black_box(tag), |pi, cfi| {
                    (pi.start_ip, cfi.cfa)
                });
            check(
                hit.is_some(),
                "RsCache::read_fast_with_epoch missed hot entry",
            );
            hit
        });
    });

    group.throughput(Throughput::Elements(32));
    group.bench_function("insert_and_flush_32", |b| {
        b.iter(|| {
            CACHE_FLUSH.flush(0, 0);
            let ep = CACHE_FLUSH.epoch();
            for i in 0..32u64 {
                let ip = 0x80_000 + i * 0x40;
                let entry_pi = sample_pi(ip);
                CACHE_FLUSH.insert(ep, ip, &entry_pi, &row);
            }
        });
    });

    group.finish();
}

fn bench_fast_trace(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-cabi-common/fast_trace");

    let row = sample_row();
    let hot_ip = 0x50_040u64;
    let pi = sample_pi(hot_ip);
    let epoch = CACHE_READ.epoch();
    let policy = AtomicI32::new(UnwCachingPolicy::Global as c_int);
    let ctx = CACHE_READ.lookup_context(&policy, CacheTarget::UNKEYED);
    let (_, tag) = match ctx {
        Some(pair) => pair,
        None => fail("lookup_context returned None for global policy"),
    };
    CACHE_READ.insert_for_thread(epoch, hot_ip, tag, &pi, &row);

    let (set_mask, ways) = FastTraceCache::geometry(CACHE_READ.active_slots_raw());
    let cur_epoch = CACHE_READ.epoch_value();
    FAST_TRACE.insert(
        cur_epoch,
        tag,
        hot_ip,
        set_mask,
        ways,
        0x1234_5678_9abc_def0,
    );

    group.bench_function("get_hit", |b| {
        b.iter(|| {
            let hit = FAST_TRACE.get(
                black_box(cur_epoch),
                black_box(tag),
                black_box(hot_ip),
                set_mask,
                ways,
            );
            check(hit.is_some(), "FastTraceCache::get missed hot entry");
            hit
        });
    });

    group.bench_function("get_miss", |b| {
        b.iter(|| {
            FAST_TRACE.get(
                black_box(cur_epoch),
                black_box(tag),
                black_box(hot_ip + 0x1234),
                set_mask,
                ways,
            )
        });
    });

    let mut ins_ip = 0x90_000u64;
    group.bench_function("insert", |b| {
        b.iter(|| {
            ins_ip = ins_ip.wrapping_add(0x40);
            FAST_TRACE.insert(cur_epoch, tag, ins_ip, set_mask, ways, black_box(ins_ip));
        });
    });

    group.finish();
}

fn bench_dwarf(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-cabi-common/dwarf");
    let elf_bytes = build_elf_with_eh_hdr();
    let elf = match reunwind_elf::Elf64File::parse(&elf_bytes) {
        Some(e) => e,
        None => fail("failed to parse synthetic ELF64"),
    };
    group.bench_function("eh_frame_hdr_table_and_data_base", |b| {
        b.iter(|| {
            let base = elf_data_base(&elf, black_box(0x4000));
            let tbl = eh_frame_hdr_table(&elf, 0x4000, 0x14_000, 0x14_400, base.unwrap_or(0));
            check(base.is_some() && tbl.is_some(), "eh_frame_hdr_table failed");
            black_box((base, tbl))
        });
    });
    group.finish();
}

fn bench_registry(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-cabi-common/registry");
    let di32 = dyn_entry_for_name(&NAME_32);
    let di128 = dyn_entry_for_name(&NAME_128);
    let mut out_buf = [0 as c_char; 256];
    let mut off: NativeWord = 0;
    group.bench_function("copy_name_32b_unpinned", |b| {
        b.iter(|| {
            // SAFETY: `out_buf` and `off` are valid writable outputs; `NAME_32` is static NUL-terminated.
            let rc = unsafe {
                registry::copy_name(
                    &di32,
                    0x40_008,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut off,
                )
            };
            check(rc == Some(0), "copy_name 32B failed");
            black_box((rc, off))
        });
    });
    group.bench_function("copy_name_128b_unpinned", |b| {
        b.iter(|| {
            // SAFETY: `out_buf` and `off` are valid writable outputs; `NAME_128` is static NUL-terminated.
            let rc = unsafe {
                registry::copy_name(
                    &di128,
                    0x40_008,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut off,
                )
            };
            check(rc == Some(0), "copy_name 128B failed");
            black_box((rc, off))
        });
    });
    group.finish();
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
    targets = bench_rs_cache, bench_fast_trace, bench_dwarf, bench_registry
}
criterion_main!(benches);
