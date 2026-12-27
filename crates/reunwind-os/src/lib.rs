// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

mod errno;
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
