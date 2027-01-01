// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Self-contained callback data for unw_reg_states_iterate(3).
//! The caller can copy the reported bytes to an unaligned buffer and
//! apply them after put_unwind_info has released the original CIE and FDE.

use core::ffi::{c_int, c_void};
use core::mem::offset_of;

use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};
use reunwind_dwarf::CfiRegState;
use reunwind_os::mmap_pool;

#[repr(C)]
struct Header {
    row: CfiRegState,
    format: c_int,
    big_endian: u8,
}

const _: () = assert!(offset_of!(Header, row) == 0);
const _: () = assert!(align_of::<Header>() <= 8);

// Keep common rows on the stack. A temporary mapping bounds stack use for
// larger rows during unw_reg_states_iterate(3). See docs/intended-behaviour.md.
// Store raw bytes for the header so struct and enum padding stay zero-initialized.
#[repr(C, align(8))]
struct Inline {
    header: [u8; size_of::<Header>()],
    bytes: [u8; 256],
}

fn write_header(
    dst: &mut [u8; size_of::<Header>()],
    row: &CfiRegState,
    format: c_int,
    big_endian: u8,
) {
    // SAFETY: `Header` starts with `row: CfiRegState` (asserted above) and `dst` has
    // `size_of::<Header>() >= size_of::<CfiRegState>()` exclusive writable bytes.
    let row_dst = unsafe { &mut *dst.as_mut_ptr().cast::<[u8; size_of::<CfiRegState>()]>() };
    row.write_raw_initialized(row_dst);
    dst[size_of::<CfiRegState>()..].fill(0);
    let fmt_off = offset_of!(Header, format);
    dst[fmt_off..fmt_off + size_of::<c_int>()].copy_from_slice(&format.to_ne_bytes());
    dst[offset_of!(Header, big_endian)] = big_endian;
}

/// The expression bytes appended to a saved row, at the addresses they were copied from.
/// A PC-relative `DW_OP_GNU_encoded_addr` operand keeps its value this way.
struct SavedExpressions<'a> {
    row: &'a CfiRegState,
    bytes: &'a [u8],
    order: ByteOrder,
}

impl SavedExpressions<'_> {
    fn unsigned<const N: usize>(&self, addr: u64) -> Result<u64, UnwindError> {
        let mut bytes = [0; N];
        self.read_bytes(addr, &mut bytes)?;
        self.order.unsigned(&bytes).ok_or(UnwindError::Invalid)
    }
}

impl MemoryAccess for SavedExpressions<'_> {
    fn byte_order(&self) -> ByteOrder {
        self.order
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.unsigned::<1>(addr).map(|value| value as u8)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.unsigned::<2>(addr).map(|value| value as u16)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.unsigned::<4>(addr).map(|value| value as u32)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.unsigned::<8>(addr)
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        let mut rest = self.bytes;
        for (start, len) in self.row.expressions() {
            let (expression, next) = usize::try_from(len)
                .ok()
                .and_then(|len| rest.split_at_checked(len))
                .ok_or(UnwindError::Invalid)?;
            rest = next;
            if let Some(found) = addr
                .checked_sub(start)
                .and_then(|at| usize::try_from(at).ok())
                .and_then(|at| expression.get(at..at.checked_add(buf.len())?))
            {
                buf.copy_from_slice(found);
                return Ok(());
            }
        }
        Err(UnwindError::Invalid)
    }
}

/// Add up the expression lengths of a row.
fn expression_bytes(row: &CfiRegState) -> Option<usize> {
    row.expressions()
        .try_fold(0usize, |size, (_, len)| {
            size.checked_add(usize::try_from(len).ok()?)
        })
        .filter(|&size| size <= isize::MAX as usize - size_of::<Header>())
}

/// Pass a relocatable row to the callback, propagating its stop code unchanged.
/// The callback may only use the pointer during the call.
pub fn emit_saved_state(
    memory: &dyn MemoryAccess,
    format: c_int,
    row: &CfiRegState,
    callback: impl FnOnce(*mut c_void, usize) -> c_int,
) -> c_int {
    let big_endian = u8::from(memory.byte_order() == ByteOrder::Big);
    let Some(expressions) = expression_bytes(row) else {
        return UnwindError::NoMem.to_c_return();
    };
    let size = size_of::<Header>() + expressions;
    let copy = |bytes: &mut [u8]| {
        let mut rest = bytes;
        for (addr, len) in row.expressions() {
            let (dst, next) = usize::try_from(len)
                .ok()
                .and_then(|len| rest.split_at_mut_checked(len))
                .ok_or(UnwindError::NoMem)?;
            memory.read_bytes(addr, dst)?;
            rest = next;
        }
        Ok::<(), UnwindError>(())
    };
    if expressions <= 256 {
        let mut inline = Inline {
            header: [0; size_of::<Header>()],
            bytes: [0; 256],
        };
        if let Err(e) = copy(&mut inline.bytes[..expressions]) {
            return e.to_c_return();
        }
        write_header(&mut inline.header, row, format, big_endian);
        return callback((&raw mut inline).cast(), size);
    }
    let Some(ptr) = mmap_pool::alloc_bytes(size) else {
        return UnwindError::NoMem.to_c_return();
    };
    // SAFETY: The fresh mapping has room for the header and exactly this
    // many initialized trailing bytes. The total size fits in isize.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(ptr.add(size_of::<Header>()), expressions) };
    let result = match copy(bytes) {
        Ok(()) => {
            // SAFETY: The mapping starts at a page boundary and has exclusive room for Header.
            let header = unsafe { &mut *ptr.cast::<[u8; size_of::<Header>()]>() };
            write_header(header, row, format, big_endian);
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
    // SAFETY: The row is the first field of the complete header. Check every bool,
    // enum discriminant (`CfaRule`, `RuleKind`, `RaSignState`), and `addr_size` before
    // forming a typed copy.
    if !unsafe { CfiRegState::has_valid_raw_fields(data.cast::<u8>()) } {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller supplies a byte copy of the complete header. It may be unaligned.
    let header = unsafe { data.cast::<Header>().read_unaligned() };
    let order = match header.big_endian {
        0 => ByteOrder::Little,
        1 => ByteOrder::Big,
        _ => return UnwindError::Invalid.to_c_return(),
    };
    let bytes = data.cast::<u8>().wrapping_add(size_of::<Header>());
    let Some(size) = expression_bytes(&header.row) else {
        return UnwindError::Invalid.to_c_return();
    };
    // SAFETY: emit_saved_state appended exactly the sum of the expression lengths.
    // The full copy is live through apply, including its trailing bytecode.
    // Only the caller knows the copy's capacity. See docs/intended-behaviour.md.
    let expressions = unsafe { core::slice::from_raw_parts(bytes, size) };
    // Native and remote cursors read target memory through a separate reader.
    let memory = SavedExpressions {
        row: &header.row,
        bytes: expressions,
        order,
    };
    // Intended: success is unw_step's 1 (or 0 at the end), as in libunwind, although
    // unw_apply_reg_state(3) says 0. See docs/intended-behaviour.md.
    apply(header.format, &header.row, &memory).map_or_else(UnwindError::to_c_return, c_int::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{MaybeUninit, offset_of};
    use reunwind_core::{SliceMemory, UnwDynInfoFormat};
    use reunwind_dwarf::{CfaRule, RaSignState, RegRule};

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
                assert_eq!(addr, 4);
                assert_eq!(memory.read_u16(addr), Ok(0x0506));
                let RegRule::ValExpression { addr, .. } = row.reg_rule(16) else {
                    panic!()
                };
                assert_eq!(memory.read_u16(addr), Ok(0x0304));
                let RegRule::Expression { addr, .. } = row.reg_rule(64) else {
                    panic!()
                };
                assert_eq!(memory.read_u16(addr), Ok(0x0102));
                assert_eq!(memory.read_u16(1), Err(UnwindError::Invalid));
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
    fn emitted_state_bytes_are_fully_initialized_and_deterministic() {
        let format = UnwDynInfoFormat::Table as c_int;
        let source = [0x42u8; 300];
        let memory = SliceMemory::with_byte_order(0, &source, ByteOrder::Little);
        for cfa in [
            CfaRule::Undefined,
            CfaRule::RegisterOffset { reg: 7, offset: 8 },
            CfaRule::Expression { addr: 0, len: 2 },
            CfaRule::Expression { addr: 0, len: 300 },
        ] {
            let mut row = CfiRegState::new(16, 8, false);
            row.cfa = cfa;
            row.set_reg_rule(16, RegRule::Offset(-8)).unwrap();
            let mut first = [0u8; size_of::<Header>() + 300];
            let mut second = [0u8; size_of::<Header>() + 300];
            let mut out_len = 0usize;
            for dst in [&mut first, &mut second] {
                let rc = emit_saved_state(&memory, format, &row, |ptr, size| {
                    out_len = size;
                    // SAFETY: Callback payload covers `size` bytes; reading every byte checks
                    // that no struct or enum padding remains uninitialized under Miri/Memcheck.
                    let slice = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), size) };
                    dst[..size].copy_from_slice(slice);
                    0
                });
                assert_eq!(rc, 0);
            }
            assert_eq!(&first[..out_len], &second[..out_len]);
            // Verify trailing Header padding after `big_endian` is explicitly zeroed.
            let pad_start = offset_of!(Header, big_endian) + 1;
            assert!(
                first[pad_start..size_of::<Header>()]
                    .iter()
                    .all(|&b| b == 0)
            );
            // SAFETY: `first` holds the full deterministic payload.
            let rc = unsafe {
                apply_saved_state(first.as_mut_ptr().cast(), |saved_fmt, decoded, _| {
                    assert_eq!(saved_fmt, format);
                    assert_eq!(*decoded, row);
                    Ok(true)
                })
            };
            assert_eq!(rc, 1);
        }
    }

    #[test]
    fn rejects_invalid_bytes_before_reading_typed_row() {
        for (offset, value) in [
            (offset_of!(CfiRegState, cfa), 3),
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
            assert_eq!(rc, UnwindError::Invalid.to_c_return(), "offset={offset}");
        }
    }

    #[test]
    fn rejects_malformed_register_rule_ordering_in_saved_state() {
        let mut empty = CfiRegState::new(16, 8, false);
        let mut empty_bytes = [0u8; size_of::<Header>()];
        write_header(
            &mut empty_bytes,
            &empty,
            UnwDynInfoFormat::Table as c_int,
            0,
        );

        empty.set_reg_rule(10, RegRule::Offset(-8)).unwrap();
        empty.set_reg_rule(20, RegRule::Offset(-16)).unwrap();
        let mut pair_bytes = [0u8; size_of::<Header>()];
        write_header(&mut pair_bytes, &empty, UnwDynInfoFormat::Table as c_int, 0);

        // Compare two 2-rule rows with the same `len` to locate the two 16-byte RuleEntry slots
        // without relying on private field offsets.
        let mut alt = CfiRegState::new(16, 8, false);
        alt.set_reg_rule(11, RegRule::Offset(-8)).unwrap();
        alt.set_reg_rule(21, RegRule::Offset(-16)).unwrap();
        let mut alt_bytes = [0u8; size_of::<Header>()];
        write_header(&mut alt_bytes, &alt, UnwDynInfoFormat::Table as c_int, 0);

        let diffs: [usize; 2] = core::array::from_fn(|k| {
            pair_bytes[..size_of::<CfiRegState>()]
                .as_chunks::<16>()
                .0
                .iter()
                .zip(
                    alt_bytes[..size_of::<CfiRegState>()]
                        .as_chunks::<16>()
                        .0
                        .iter(),
                )
                .enumerate()
                .filter(|(_, (a, b))| a != b)
                .nth(k)
                .unwrap()
                .0
                * 16
        });
        let [e0, e1] = diffs;

        // Vacant entry before an active entry.
        let mut vacant_before = empty_bytes;
        vacant_before[e1..e1 + 16].copy_from_slice(&pair_bytes[e0..e0 + 16]);
        // Unsorted columns (20 before 10).
        let mut unsorted = pair_bytes;
        for i in 0..16 {
            unsorted.swap(e0 + i, e1 + i);
        }
        // Duplicate columns (10 then 10).
        let mut duplicate = pair_bytes;
        duplicate[e1..e1 + 16].copy_from_slice(&pair_bytes[e0..e0 + 16]);

        for mut payload in [vacant_before, unsorted, duplicate] {
            // SAFETY: `payload` is a complete initialized header buffer with corrupted rules.
            let rc =
                unsafe { apply_saved_state(payload.as_mut_ptr().cast(), |_, _, _| unreachable!()) };
            assert_eq!(rc, UnwindError::Invalid.to_c_return());
        }
    }
}
