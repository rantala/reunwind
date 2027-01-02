// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Criterion benchmarks for `reunwind-os` memory readers and lookups.

use core::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use reunwind_os::MemoryAccess;
use reunwind_os::mem_validate::{BufferedLocalMemory, PageReadWindow, current_pid};
use reunwind_os::{maps, phdr};

fn fail(msg: &str) -> ! {
    eprintln!("benchmark assertion failed: {msg}");
    std::process::exit(1);
}

fn check(cond: bool, msg: &str) {
    if !cond {
        fail(msg);
    }
}

#[inline(never)]
fn self_probe_fn() -> u64 {
    black_box(0x1234_5678u64)
}

fn bench_mem_validate(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-os/mem_validate");

    let mut page_buf = [0xa5u8; 4096];
    let buf_addr = page_buf.as_mut_ptr() as usize as u64;
    let pid = current_pid();

    let mut win_hit = PageReadWindow::<4096>::with_pid(pid);
    check(
        win_hit.read_u64(buf_addr).is_some(),
        "initial window fill failed",
    );
    group.bench_function("page_read_window_hit_u64", |b| {
        b.iter(|| {
            let v = win_hit.read_u64(black_box(buf_addr + 64));
            check(v.is_some(), "window hit failed");
            v
        });
    });

    group.bench_function("page_read_window_cached_u64", |b| {
        b.iter(|| {
            let v = win_hit.read_cached_u64(black_box(buf_addr + 64));
            check(v.is_some(), "window cached hit failed");
            v
        });
    });

    let mut win_refill = PageReadWindow::<4096>::with_pid(pid);
    group.bench_function("page_read_window_refill_4k", |b| {
        b.iter(|| {
            win_refill.invalidate();
            let v = win_refill.read_u64(black_box(buf_addr + 64));
            check(v.is_some(), "window refill failed");
            v
        });
    });

    let region_b = buf_addr + 512;
    let buffered = BufferedLocalMemory::with_pid(pid);
    // Warm both slots so the benchmark measures alternating cached lookups.
    check(buffered.read_u64(buf_addr).is_ok(), "warm slot 0 failed");
    check(buffered.read_u64(region_b).is_ok(), "warm slot 1 failed");
    group.bench_function("buffered_local_memory_two_regions", |b| {
        b.iter(|| {
            let a = buffered.read_u64(black_box(buf_addr + 16));
            let b = buffered.read_u64(black_box(region_b + 16));
            check(a.is_ok() && b.is_ok(), "buffered read failed");
            black_box((a, b))
        });
    });

    group.finish();
}

fn bench_lookups(c: &mut Criterion) {
    let self_ip = self_probe_fn as *const () as usize as u64;
    let _ = black_box(self_probe_fn());

    {
        let mut group = c.benchmark_group("reunwind-os/phdr");
        group.bench_function("find_eh_frame_hdr_self", |b| {
            b.iter(|| {
                let res = phdr::find_eh_frame_hdr_for_ip(black_box(self_ip));
                check(res.is_some(), "find_eh_frame_hdr_for_ip missed self");
                res
            });
        });
        group.finish();
    }

    #[cfg(target_pointer_width = "64")]
    {
        let mut group = c.benchmark_group("reunwind-os/local_dwarf");
        group.bench_function("dwarf_row_self", |b| {
            b.iter(|| {
                // SAFETY: Passing `None` uses the default loader lookup without any custom callback.
                let res = unsafe { reunwind_os::local_dwarf::dwarf_row(black_box(self_ip), None) };
                check(res.is_ok(), "dwarf_row missed self");
                res
            });
        });
        group.finish();
    }

    {
        let mut group = c.benchmark_group("reunwind-os/maps");
        group.bench_function("with_local_image_self", |b| {
            b.iter(|| {
                let res = maps::with_local_image(black_box(self_ip), |_, _, _, _| Some(()));
                check(res.is_ok(), "with_local_image missed self");
                res
            });
        });
        group.finish();
    }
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
    targets = bench_mem_validate, bench_lookups
}
criterion_main!(benches);
