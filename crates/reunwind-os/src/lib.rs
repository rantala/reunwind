// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

mod errno;
#[cfg(target_os = "linux")]
pub mod foreign_dso;
#[cfg(target_pointer_width = "64")]
pub mod local_dwarf;
pub mod maps;
pub mod mem_validate;
pub mod mmap_pool;
pub mod phdr;
pub mod sigtramp;
mod sys;
pub mod vmmap;

pub use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};

/// The kernel's ID of the calling thread, which is never 0. Async-signal-safe.
#[cfg(target_os = "linux")]
#[must_use]
pub fn thread_id() -> usize {
    // SAFETY: gettid(2) has no arguments and always succeeds.
    unsafe { libc::syscall(libc::SYS_gettid) as usize }
}
