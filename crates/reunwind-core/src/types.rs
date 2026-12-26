// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! C-ABI-compatible `libunwind` data types shared across targets.

use core::ffi::{c_int, c_void};

/// Register identifier (`unw_regnum_t`, `libunwind(3)`).
pub type UnwRegnum = c_int;

/// First target-dependent flag bit in `unw_proc_info_t::flags` (`libunwind` C ABI, bits 0–15 reserved).
pub const UNW_PI_FLAG_FIRST_TDEP_BIT: u64 = 16;

/// Indicates unwind info came from a `.debug_frame` section (`libunwind` C ABI `UNW_PI_FLAG_DEBUG_FRAME`).
pub const UNW_PI_FLAG_DEBUG_FRAME: u64 = 32;

/// Caching policy (`unw_caching_policy_t`, `unw_set_caching_policy(3)`).
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwCachingPolicy {
    /// `UNW_CACHE_NONE = 0` (`unw_set_caching_policy(3)`).
    None = 0,
    /// `UNW_CACHE_GLOBAL = 1` (`unw_set_caching_policy(3)`).
    Global = 1,
    /// `UNW_CACHE_PER_THREAD = 2` (`unw_set_caching_policy(3)`).
    PerThread = 2,
}

impl UnwCachingPolicy {
    /// Convert a C integer, rejecting values outside the defined set.
    ///
    /// FFI entry points must take `c_int` and convert with this helper
    /// instead of casting, since C callers may pass unnamed integers.
    pub const fn from_c_int(value: c_int) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Global),
            2 => Some(Self::PerThread),
            _ => None,
        }
    }
}

/// Flags for `unw_init_local2` (`unw_init_local2_flags_t`, `unw_init_local2(3)`).
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwInitLocal2Flags {
    /// No flags (`unw_init_local2(3)` with `flags = 0`).
    None = 0,
    /// `UNW_INIT_SIGNAL_FRAME = 1` (`unw_init_local2(3)`).
    SignalFrame = 1,
}

impl UnwInitLocal2Flags {
    /// Convert a C `flags` word, rejecting values outside the defined set.
    ///
    /// FFI entry points must take `c_int` and convert with this helper; C
    /// callers may pass `0` or undefined values, which must never be cast
    /// directly to this `#[repr(i32)]` enum.
    pub const fn from_c_int(flags: c_int) -> Option<Self> {
        match flags {
            0 => Some(Self::None),
            1 => Some(Self::SignalFrame),
            _ => None,
        }
    }
}

/// Save-location kind (`unw_save_loc_type_t`, `unw_get_save_loc(3)`). The
/// numbers follow the order of the enumerators in `libunwind-common.h`.
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwSaveLocType {
    /// `UNW_SLT_NONE = 0` (`unw_get_save_loc(3)`).
    None = 0,
    /// `UNW_SLT_MEMORY = 1` (`unw_get_save_loc(3)`).
    Memory = 1,
    /// `UNW_SLT_REG = 2` (`unw_get_save_loc(3)`).
    Reg = 2,
}

impl UnwSaveLocType {
    /// Convert a C integer, rejecting values outside the defined set.
    ///
    /// FFI entry points must take `c_int` and convert with this helper
    /// instead of casting, since C callers may pass unnamed integers.
    pub const fn from_c_int(value: c_int) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Memory),
            2 => Some(Self::Reg),
            _ => None,
        }
    }
}

/// Dynamic unwind operation kind (`unw_dyn_operation_t`, `libunwind-dynamic(3)`).
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwDynOperation {
    /// `UNW_DYN_STOP = 0` (`libunwind-dynamic(3)`).
    Stop = 0,
    /// `UNW_DYN_SAVE_REG = 1` (`libunwind-dynamic(3)`).
    SaveReg = 1,
    /// `UNW_DYN_SPILL_FP_REL = 2` (`libunwind-dynamic(3)`).
    SpillFpRel = 2,
    /// `UNW_DYN_SPILL_SP_REL = 3` (`libunwind-dynamic(3)`).
    SpillSpRel = 3,
    /// `UNW_DYN_ADD = 4` (`libunwind-dynamic(3)`).
    Add = 4,
    /// `UNW_DYN_POP_FRAMES = 5` (`libunwind-dynamic(3)`).
    PopFrames = 5,
    /// `UNW_DYN_LABEL_STATE = 6` (`libunwind-dynamic(3)`).
    LabelState = 6,
    /// `UNW_DYN_COPY_STATE = 7` (`libunwind-dynamic(3)`).
    CopyState = 7,
    /// `UNW_DYN_ALIAS = 8` (`libunwind-dynamic(3)`).
    Alias = 8,
}

impl UnwDynOperation {
    /// Convert a C integer, rejecting values outside the defined set.
    ///
    /// FFI entry points must take `c_int` and convert with this helper
    /// instead of casting, since C callers may pass unnamed integers.
    pub const fn from_c_int(value: c_int) -> Option<Self> {
        match value {
            0 => Some(Self::Stop),
            1 => Some(Self::SaveReg),
            2 => Some(Self::SpillFpRel),
            3 => Some(Self::SpillSpRel),
            4 => Some(Self::Add),
            5 => Some(Self::PopFrames),
            6 => Some(Self::LabelState),
            7 => Some(Self::CopyState),
            8 => Some(Self::Alias),
            _ => None,
        }
    }
}

/// Dynamic unwind info format (`unw_dyn_info_format_t`, `libunwind-dynamic(3)` & `libunwind` 1.11 ABI).
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwDynInfoFormat {
    /// `UNW_INFO_FORMAT_DYNAMIC = 0` (`libunwind-dynamic(3)`).
    Dynamic = 0,
    /// `UNW_INFO_FORMAT_TABLE = 1` (`libunwind-dynamic(3)`).
    Table = 1,
    /// `UNW_INFO_FORMAT_REMOTE_TABLE = 2` (`libunwind-dynamic(3)`).
    RemoteTable = 2,
    /// `UNW_INFO_FORMAT_ARM_EXIDX = 3` (ARM EHABI32 `.ARM.exidx`).
    ArmExidx = 3,
    /// `UNW_INFO_FORMAT_IP_OFFSET = 4` (`libunwind` C ABI, offsets relative to `start_ip`).
    IpOffset = 4,
    /// `UNW_INFO_FORMAT_REMOTE_TABLE_64 = 5` (`libunwind` 1.11 C ABI, 64-bit `sdata8` offsets).
    RemoteTable64 = 5,
}

impl UnwDynInfoFormat {
    /// Convert a C integer, rejecting values outside the defined set.
    ///
    /// FFI entry points must take `c_int` and convert with this helper
    /// instead of casting, since C callers may pass unnamed integers.
    pub const fn from_c_int(value: c_int) -> Option<Self> {
        match value {
            0 => Some(Self::Dynamic),
            1 => Some(Self::Table),
            2 => Some(Self::RemoteTable),
            3 => Some(Self::ArmExidx),
            4 => Some(Self::IpOffset),
            5 => Some(Self::RemoteTable64),
            _ => None,
        }
    }
}

/// Dynamic unwind instruction (`unw_dyn_op_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwDynOp<W> {
    pub tag: i8,
    pub qp: i8,
    pub reg: i16,
    pub when: i32,
    pub val: W,
}

/// Dynamic unwind region (`unw_dyn_region_info_t`).
#[repr(C)]
#[derive(Debug)]
pub struct UnwDynRegionInfo<W> {
    pub next: *mut UnwDynRegionInfo<W>,
    pub insn_count: i32,
    pub op_count: u32,
    pub op: [UnwDynOp<W>; 1],
}

/// Byte size of an `unw_dyn_region_info_t` carrying `op_count` operations
/// (`_U_dyn_region_info_size`, `libunwind-dynamic(3)`): the offset of `op`
/// plus one `unw_dyn_op_t` per operation.
pub const fn region_info_size<W>(op_count: usize) -> Option<usize> {
    let op_offset = core::mem::offset_of!(UnwDynRegionInfo<W>, op);
    match op_count.checked_mul(core::mem::size_of::<UnwDynOp<W>>()) {
        Some(ops) => op_offset.checked_add(ops),
        None => None,
    }
}

/// Dynamic procedure info (`unw_dyn_proc_info_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwDynProcInfo<W> {
    pub name_ptr: W,
    pub handler: W,
    pub flags: u32,
    pub pad0: i32,
    pub regions: *mut UnwDynRegionInfo<W>,
}

/// Local table descriptor (`unw_dyn_table_info_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwDynTableInfo<W> {
    pub name_ptr: W,
    pub segbase: W,
    pub table_len: W,
    pub table_data: *mut W,
}

/// Remote table descriptor (`unw_dyn_remote_table_info_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwDynRemoteTableInfo<W> {
    pub name_ptr: W,
    pub segbase: W,
    pub table_len: W,
    pub table_data: W,
}

/// Union payload of `unw_dyn_info_t`.
#[repr(C)]
#[derive(Copy, Clone)]
pub union UnwDynInfoUnion<W: Copy> {
    pub pi: UnwDynProcInfo<W>,
    pub ti: UnwDynTableInfo<W>,
    pub rti: UnwDynRemoteTableInfo<W>,
}

impl<W: Copy> core::fmt::Debug for UnwDynInfoUnion<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnwDynInfoUnion(..)")
    }
}

/// Dynamic unwind registration record (`unw_dyn_info_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwDynInfo<W: Copy> {
    pub next: *mut UnwDynInfo<W>,
    pub prev: *mut UnwDynInfo<W>,
    pub start_ip: W,
    pub end_ip: W,
    pub gp: W,
    pub format: i32,
    pub pad: i32,
    pub u: UnwDynInfoUnion<W>,
}

/// Head of dynamically registered unwind list (`unw_dyn_info_list_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwDynInfoList<W: Copy> {
    pub version: u32,
    pub generation: u32,
    pub first: *mut UnwDynInfo<W>,
}

/// Mapped ELF image descriptor (`struct elf_image`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ElfImage {
    pub image: *mut c_void,
    pub size: usize,
}

/// ELF dynamic unwind info cache (`struct elf_dyn_info`).
///
/// Arm's structure has a third table, for EHABI. The native Arm functions
/// take `reunwind_common_arm::UnwElfDynInfo` instead, and a pointer to this
/// type must never reach them.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ElfDynInfo<W: Copy> {
    pub ei: ElfImage,
    pub di_cache: UnwDynInfo<W>,
    pub di_debug: UnwDynInfo<W>,
}

// C ABI layout pins (System V gABI §2.1, `libunwind-dynamic(3)`): field
// offsets and sizes for both word widths must not drift silently. The
// pointer width follows the host, so each width is pinned on its own host.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::offset_of!(UnwDynOp<u64>, val) == 8);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<UnwDynOp<u64>>() == 16);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::size_of::<UnwDynOp<u32>>() == 12);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::offset_of!(UnwDynRegionInfo<u64>, op) == 16);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::offset_of!(UnwDynRegionInfo<u32>, op) == 12);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<UnwDynRegionInfo<u64>>() == 32);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::offset_of!(UnwDynInfo<u64>, format) == 40);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::offset_of!(UnwDynInfo<u64>, u) == 48);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<UnwDynInfo<u64>>() == 80);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::offset_of!(UnwDynInfo<u32>, format) == 20);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::offset_of!(UnwDynInfo<u32>, u) == 28);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::size_of::<UnwDynInfo<u32>>() == 48);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::offset_of!(UnwDynInfoList<u64>, first) == 8);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<UnwDynInfoList<u64>>() == 16);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::size_of::<UnwDynInfoList<u32>>() == 12);
