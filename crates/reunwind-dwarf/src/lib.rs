// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

pub mod cfi;
pub mod eh_frame;
pub mod expr;
pub mod frame;
pub mod leb128;
pub mod pe;

pub use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};

pub use cfi::{CfaRule, CfiRegState, RaSignState, RegRule, evaluate_cfi, evaluate_cfi_ranges};
pub use eh_frame::{
    CieInfo, DebugFrameSection, EhFrameHdr, EhFrameSearchTable, FdeInfo, TableFormat,
    find_fde_in_eh_frame_hdr, parse_cie, parse_eh_frame_hdr, parse_fde, scan_section_for_fde,
    search_eh_frame_table, search_remote_fde, search_remote_unwind_table, search_unwind_table,
    search_unwind_table_sized, search_unwind_table_sized_with,
};
pub use expr::{AArch64SignKey, ExprResult, RegisterReader, address_mask, eval_expression};
pub use frame::{FrameRules, RegisterLocation};
pub use leb128::{read_sleb128, read_uleb128};
pub use pe::{PointerBases, read_encoded_pointer, read_encoded_scalar};
