// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Self-contained callback data for unw_reg_states_iterate(3).
//! The caller can copy the reported bytes to an unaligned buffer and
//! apply them after put_unwind_info has released the original CIE and FDE.

use core::ffi::{c_int, c_void};
use core::mem::offset_of;

use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::{CfiRegState, RaSignState};
use reunwind_os_linux::mmap_pool;

#[repr(C)]
struct Header {
    row: CfiRegState,
    format: c_int,
    big_endian: u8,
}

// Keep common rows on the stack. A temporary mapping bounds stack use for
// larger rows during unw_reg_states_iterate(3). See docs/intended-behaviour.md.
#[repr(C)]
struct Inline {
    header: Header,
    bytes: [u8; 256],
}

/// Pass a relocatable row to the callback, propagating its stop code unchanged.
/// The callback may only use the pointer during the call.
pub fn emit_saved_state(
    memory: &dyn MemoryAccess,
    format: c_int,
    row: &CfiRegState,
    callback: impl FnOnce(*mut c_void, usize) -> c_int,
) -> c_int {
    let mut inline = Inline {
        header: Header {
            row: *row,
            format,
            big_endian: u8::from(memory.byte_order() == ByteOrder::Big),
        },
        bytes: [0; 256],
    };
    let mut size = size_of::<Header>();
    let sized = inline.header.row.relocate_expressions(|addr, len| {
        let len = usize::try_from(len).map_err(|_| UnwindError::NoMem)?;
        size = size
            .checked_add(len)
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or(UnwindError::NoMem)?;
        Ok(addr)
    });
    if let Err(e) = sized {
        return e.to_c_return();
    }
    let copy = |row: &mut CfiRegState, bytes: &mut [u8]| {
        let mut offset = 0usize;
        row.relocate_expressions(|addr, len| {
            let start = offset;
            offset = start
                .checked_add(usize::try_from(len).map_err(|_| UnwindError::NoMem)?)
                .ok_or(UnwindError::NoMem)?;
            let dst = bytes.get_mut(start..offset).ok_or(UnwindError::NoMem)?;
            memory.read_bytes(addr, dst)?;
            Ok(start as u64)
        })
    };
    if size - size_of::<Header>() <= inline.bytes.len() {
        if let Err(e) = copy(&mut inline.header.row, &mut inline.bytes) {
            return e.to_c_return();
        }
        return callback((&raw mut inline).cast(), size);
    }
    let Some(ptr) = mmap_pool::alloc_bytes(size) else {
        return UnwindError::NoMem.to_c_return();
    };
    // SAFETY: The fresh mapping has room for the header and exactly this
    // many initialized trailing bytes. The total size fits in isize.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(ptr.add(size_of::<Header>()), size - size_of::<Header>())
    };
    let result = match copy(&mut inline.header.row, bytes) {
        Ok(()) => {
            // SAFETY: The mapping starts at a page boundary and the header fits.
            unsafe { ptr.cast::<Header>().write(inline.header) };
            callback(ptr.cast(), size)
        }
        Err(e) => e.to_c_return(),
    };
    // SAFETY: The callback has returned and no references to the mapping remain.
    unsafe { mmap_pool::free_bytes(ptr, size) };
    result
}

/// Supply a saved row and its expression reader for one unw_apply_reg_state(3) call.
///
/// # Safety
/// The caller supplies an intact callback payload (or a full byte copy)
/// that stays readable and immutable through `apply`. The C ABI has no
/// separate size parameter at application time. The signal flag, signing
/// state and address size may contain invalid bytes, which are checked first.
pub unsafe fn apply_saved_state(
    data: *mut c_void,
    apply: impl FnOnce(c_int, &CfiRegState, &dyn MemoryAccess) -> Result<bool, UnwindError>,
) -> c_int {
    if data.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The row is the first field of the complete header. Check flag
    // and enum representations and DWARF address size before forming a typed copy.
    let (signal, signed, width) = unsafe {
        let base = data.cast::<u8>();
        (
            base.add(offset_of!(CfiRegState, is_signal_frame)).read(),
            base.add(offset_of!(CfiRegState, ra_sign_state)).read(),
            base.add(offset_of!(CfiRegState, addr_size)).read(),
        )
    };
    if signal > 1 || signed > RaSignState::MAX || !matches!(width, 4 | 8) {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies a byte copy of the complete header. It may be unaligned.
    let mut header = unsafe { data.cast::<Header>().read_unaligned() };
    let order = match header.big_endian {
        0 => ByteOrder::Little,
        1 => ByteOrder::Big,
        _ => return UnwindError::Invalid.to_c_return(),
    };
    // Native cursors use local memory directly. Rebase the same row for them
    // and for remote cursors, whose target memory remains a separate reader.
    let bytes = data.cast::<u8>().wrapping_add(size_of::<Header>());
    let base = bytes as usize as u64;
    let mut size = 0u64;
    let result = header.row.relocate_expressions(|offset, len| {
        if offset != size {
            return Err(UnwindError::Invalid);
        }
        size = offset.checked_add(len).ok_or(UnwindError::Invalid)?;
        base.checked_add(offset).ok_or(UnwindError::Invalid)
    });
    if result.is_err() || size > (isize::MAX as usize - size_of::<Header>()) as u64 {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: emit_saved_state appended exactly the sum of the expression lengths.
    // The full copy is live through apply, including its trailing bytecode.
    // Only the caller knows the copy's capacity. See docs/intended-behaviour.md.
    let expressions = unsafe { core::slice::from_raw_parts(bytes, size as usize) };
    let memory = SliceMemory::with_byte_order(base, expressions, order);
    // Intended: success is unw_step's 1 (or 0 at the end), as in libunwind, although
    // unw_apply_reg_state(3) says 0. See docs/intended-behaviour.md.
    apply(header.format, &header.row, &memory).map_or_else(UnwindError::to_c_return, c_int::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;
    use reunwind_core::UnwDynInfoFormat;
    use reunwind_dwarf::{CfaRule, RegRule};

    #[test]
    fn copied_rows_keep_all_expression_kinds_and_target_byte_order() {
        let format = UnwDynInfoFormat::Table as c_int;
        // Exercise both the inline buffer and temporary mapping.
        for len in [2, 300] {
            let mut source = [0u8; 304];
            source[..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
            let memory = SliceMemory::with_byte_order(0, &source, ByteOrder::Big);
            let mut row = CfiRegState::new(16, 8, false);
            row.cfa = CfaRule::Expression { addr: 4, len };
            row.set_reg_rule(16, RegRule::ValExpression { addr: 2, len: 2 })
                .unwrap();
            row.set_reg_rule(64, RegRule::Expression { addr: 0, len: 2 })
                .unwrap();

            let mut saved = [MaybeUninit::<u8>::uninit(); size_of::<Header>() + 305];
            let data = saved[1..].as_mut_ptr();
            let rc = emit_saved_state(&memory, format, &row, |ptr, size| {
                assert_eq!(size, size_of::<Header>() + len as usize + 4);
                // SAFETY: The payload is live for size bytes and the distinct
                // destination has room for the full copy including padding.
                unsafe { core::ptr::copy_nonoverlapping(ptr.cast(), data, size) };
                7
            });
            assert_eq!(rc, 7);
            source.fill(0);
            let check = |saved_format, row: &CfiRegState, memory: &dyn MemoryAccess| {
                assert_eq!(saved_format, format);
                let CfaRule::Expression { addr, .. } = row.cfa else {
                    panic!()
                };
                assert_eq!(memory.read_u16(addr), Ok(0x0506));
                let RegRule::ValExpression { addr, .. } = row.reg_rule(16) else {
                    panic!()
                };
                assert_eq!(memory.read_u16(addr), Ok(0x0304));
                let RegRule::Expression { addr, .. } = row.reg_rule(64) else {
                    panic!()
                };
                assert_eq!(memory.read_u16(addr), Ok(0x0102));
                Ok(true)
            };
            // SAFETY: The full callback payload is still live in saved.
            assert_eq!(unsafe { apply_saved_state(data.cast(), check) }, 1);
        }
    }

    #[test]
    fn unreadable_and_oversized_expressions_skip_the_callback() {
        let memory = SliceMemory::new(0, &[1]);
        for (len, error) in [
            (2, UnwindError::Invalid),
            (300, UnwindError::Invalid),
            (u64::MAX, UnwindError::NoMem),
        ] {
            let mut row = CfiRegState::new(16, 8, false);
            row.cfa = CfaRule::Expression { addr: 0, len };
            let rc = emit_saved_state(
                &memory,
                UnwDynInfoFormat::Table as c_int,
                &row,
                |_, _| unreachable!(),
            );
            assert_eq!(rc, error.to_c_return());
        }
    }

    #[test]
    fn rejects_invalid_bytes_before_reading_typed_row() {
        for (offset, value) in [
            (offset_of!(CfiRegState, addr_size), 0),
            (offset_of!(CfiRegState, is_signal_frame), 2),
            (offset_of!(CfiRegState, ra_sign_state), RaSignState::MAX + 1),
            (offset_of!(Header, big_endian), 2),
        ] {
            let mut data = MaybeUninit::new(Header {
                row: CfiRegState::new(16, 8, false),
                format: UnwDynInfoFormat::Table as c_int,
                big_endian: 0,
            });
            let ptr = data.as_mut_ptr().cast::<u8>();
            // SAFETY: The row starts at offset zero. Storage permits invalid
            // bytes and only the field checked before the typed read changes.
            let rc = unsafe {
                ptr.add(offset).write(value);
                apply_saved_state(ptr.cast(), |_, _, _| unreachable!())
            };
            assert_eq!(rc, UnwindError::Invalid.to_c_return());
        }
    }
}
