// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

#[cfg_attr(target_arch = "x86_64", unsafe(export_name = "_UIx86_64_debug_level"))]
#[cfg_attr(
    target_arch = "aarch64",
    unsafe(export_name = "_UIaarch64_debug_level")
)]
#[cfg_attr(target_arch = "riscv64", unsafe(export_name = "_UIriscv_debug_level"))]
#[cfg_attr(target_arch = "arm", unsafe(export_name = "_UIarm_debug_level"))]
#[cfg_attr(target_arch = "x86", unsafe(export_name = "_UIx86_debug_level"))]
#[cfg_attr(target_arch = "s390x", unsafe(export_name = "_UIs390x_debug_level"))]
#[cfg_attr(
    target_arch = "loongarch64",
    unsafe(export_name = "_UIloongarch64_debug_level")
)]
pub static mut DEBUG_LEVEL: core::ffi::c_long = 0;
