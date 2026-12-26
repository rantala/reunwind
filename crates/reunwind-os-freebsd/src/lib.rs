// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
mod errno;
#[cfg(any(target_os = "freebsd", target_os = "linux"))]
pub mod mem_validate;
pub mod sigtramp;
pub mod vmmap;

pub use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};
