// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux arm64 sve.rst §7 and UAPI asm/ptrace.h, user_sve_header and SVE_PT_*. FreeBSD has the
//! same header, `struct svereg_header` in `<machine/reg.h>`.

use reunwind_core::ByteOrder;

use super::{Slot, UnwindError};

const HEADER: usize = 16;
// Linux arm64 ptrace.c, sve_init_header_from_task: the size of an inactive bank
// was that of a pointer from b93e685ecff7 to c3f83d021162, with a complete header.
const OLD_INACTIVE: usize = 8;
const QUAD: usize = 16;
const Z_REGS: usize = 32;
const P_REGS: usize = 16;
const REGS_SVE: u16 = 1;
const VL_INHERIT: u16 = 2;

// Arm ARM ZCR_ELx.LEN and SMCR_ELx.LEN encode up to 16 vector quadwords.
// Reject future layouts that exceed this bound before issuing SETREGSET.
const MAX_VL: usize = 16 * QUAD;
pub const CAPACITY: usize = fpsr_offset(MAX_VL) + QUAD;

const fn after_ffr(vl: usize) -> usize {
    HEADER + Z_REGS * vl + (P_REGS + 1) * (vl / 8)
}

const fn fpsr_offset(vl: usize) -> usize {
    // SVE_PT_SVE_FPSR_OFFSET follows Z0..31, P0..15 and FFR, rounded up. FreeBSD does not
    // round it (sys/arm64/arm64/vfp.c, sve_store).
    if cfg!(target_os = "freebsd") {
        after_ffr(vl)
    } else {
        after_ffr(vl).next_multiple_of(QUAD)
    }
}

struct SveHeader {
    size: usize,
    vl: usize,
    scalable: bool,
}

fn sve_header(order: ByteOrder, bytes: &[u8], core: bool) -> Option<SveHeader> {
    // Linux UAPI asm/ptrace.h user_sve_header and SVE_PT_SIZE.
    // Intended: Linux arch/arm64/kernel/ptrace.c (sve_init_header_from_task) always sets
    // max_size = SVE_PT_SIZE(max_vq, SVE_PT_REGS_SVE) even for FPSIMD-mode and inactive
    // banks, and only emits SVE_PT_REGS_SVE and SVE_PT_VL_INHERIT on read (SVE_PT_VL_ONEXEC
    // is write-only on SETREGSET). See docs/intended-behaviour.md.
    let header = bytes.get(..HEADER)?;
    let size = order.u32(header, 0)? as usize;
    let max_size = order.u32(header, 4)? as usize;
    let vl = usize::from(order.u16(header, 8)?);
    let max_vl = usize::from(order.u16(header, 10)?);
    let flags = order.u16(header, 12)?;
    if vl == 0
        || vl > max_vl
        || max_vl > MAX_VL
        || !vl.is_multiple_of(QUAD)
        || !max_vl.is_multiple_of(QUAD)
        || flags & !(REGS_SVE | VL_INHERIT) != 0
        || order.u16(header, 14)? != 0
        || size > max_size
        || max_size != fpsr_offset(max_vl) + QUAD
    {
        return None;
    }
    let scalable = flags & REGS_SVE != 0;
    let valid = if scalable {
        // GDB aarch64-linux-tdep.c sve_regmap packs the two 32-bit
        // controls directly after FFR. Only accept that layout in cores.
        size == fpsr_offset(vl) + QUAD || (core && size == after_ffr(vl) + 8)
    } else {
        matches!(size, OLD_INACTIVE | HEADER) || size == HEADER + 528
    };
    valid.then_some(SveHeader { size, vl, scalable })
}

fn active<'a>(
    order: ByteOrder,
    sve: &'a [u8],
    ssve: &'a [u8],
    core: bool,
) -> Option<(SveHeader, &'a [u8])> {
    // Linux arm64 sve.rst §7 and sme.rst: inactive banks have a
    // header only. GDB can also emit a dummy FPSIMD bank opposite a
    // full streaming bank. Only full SSVE identifies streaming mode.
    if let Some(h) = sve_header(order, ssve, core).filter(|h| h.scalable) {
        return Some((h, ssve));
    }
    let h = sve_header(order, sve, core).filter(|h| h.size > HEADER)?;
    Some((h, sve))
}

/// AAPCS64 VG in 64-bit granules. GETREGSET may have fetched just
/// user_sve_header, with the payload size reported in the header.
pub fn vector_granules(order: ByteOrder, sve: &[u8], ssve: &[u8]) -> Option<u64> {
    let (h, _) = active(order, sve, ssve, false)?;
    Some((h.vl / 8) as u64)
}

/// VG from native Linux or GDB core headers.
pub fn core_vector_granules(order: ByteOrder, sve: &[u8], ssve: &[u8]) -> Option<u64> {
    let (h, _) = active(order, sve, ssve, true)?;
    Some((h.vl / 8) as u64)
}

// Linux UAPI asm/ptrace.h, user_fpsimd_state and SVE_PT_SVE_*.
// Validate the FPSIMD slot before either a direct fallback or translation.
fn field_offset(slot: &Slot, vl: usize, status: usize) -> Option<usize> {
    if slot.note != super::NT_PRFPREG {
        return None;
    }
    const STATUS: usize = Z_REGS * QUAD;
    match (slot.offset, slot.size) {
        (n, QUAD) if n < STATUS && n.is_multiple_of(QUAD) => Some(HEADER + n / QUAD * vl),
        (n, 4) if n == STATUS || n == STATUS + 4 => Some(status + (n - STATUS)),
        _ => None,
    }
}

/// Recover a native FPSIMD field from a complete core note. Linux
/// sve.rst §7 stores Z bytes in invariant order, but FPSIMD vectors
/// and 32-bit controls are in the target's byte order.
pub fn core_fpsimd(order: ByteOrder, sve: &[u8], ssve: &[u8], slot: &Slot) -> Option<[u8; QUAD]> {
    let (h, data) = active(order, sve, ssve, true)?;
    let data = data.get(..h.size)?;
    let (stride, status) = if !h.scalable {
        (QUAD, HEADER + Z_REGS * QUAD)
    } else if h.size == after_ffr(h.vl) + 8 {
        (h.vl, after_ffr(h.vl))
    } else {
        (h.vl, fpsr_offset(h.vl))
    };
    let offset = field_offset(slot, stride, status)?;
    let mut field = [0; QUAD];
    field[..slot.size].copy_from_slice(data.get(offset..offset + slot.size)?);
    if h.scalable && slot.size == QUAD && order == ByteOrder::Big {
        field.reverse();
    }
    Some(field)
}

/// Map an FPSIMD slot into a complete active regset. Return its meaningful
/// length for SETREGSET, or None for inactive SSVE or FPSIMD-only SVE.
/// A header-only SVE response indicates streaming mode, so it is an error
/// if the caller could not already update SSVE.
pub fn update(
    bytes: &mut [u8],
    streaming: bool,
    slot: &Slot,
    value: &[u8],
) -> Result<Option<usize>, UnwindError> {
    update_from_fpsimd(bytes, streaming, slot, value, cfg!(target_endian = "big"))
}

fn update_from_fpsimd(
    bytes: &mut [u8],
    streaming: bool,
    slot: &Slot,
    value: &[u8],
    fpsimd_big_endian: bool,
) -> Result<Option<usize>, UnwindError> {
    let bad = UnwindError::BadReg;
    let SveHeader { size, vl, scalable } =
        sve_header(ByteOrder::NATIVE, bytes, false).ok_or(bad)?;
    if size > bytes.len() || value.len() != slot.size {
        return Err(bad);
    }
    let offset = field_offset(slot, vl, fpsr_offset(vl)).ok_or(bad)?;
    if !scalable {
        // Before Linux b93e685ecff7 an inactive bank was reported as FPSIMD state.
        // An active one is always scalable (sme.rst).
        return if streaming || size > HEADER {
            Ok(None)
        } else {
            Err(bad)
        };
    }
    // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Translate the FPSIMD
    // slot to just the requested field at the live VL.
    let field = bytes.get_mut(offset..offset + slot.size).ok_or(bad)?;
    field.copy_from_slice(value);
    // Linux sve.rst §7 stores Z registers in endian-invariant byte order.
    if fpsimd_big_endian && slot.size == QUAD {
        field.reverse();
    }
    Ok(Some(size))
}

#[cfg(test)]
mod tests {
    use reunwind_core::ByteOrder;

    use super::*;
    use crate::NT_PRFPREG;

    /// Offset of FPSR and size of the regset with 128-bit vectors: 576 and 592 on Linux.
    const STATUS: usize = fpsr_offset(16);
    const SHORT: usize = STATUS + QUAD;

    const V0: Slot = Slot {
        note: NT_PRFPREG,
        offset: 0,
        size: QUAD,
    };

    fn regset(size: u32, vl: u16, flags: u16) -> [u8; CAPACITY] {
        let mut bytes = [0; CAPACITY];
        bytes[..4].copy_from_slice(&size.to_ne_bytes());
        bytes[4..8].copy_from_slice(&(CAPACITY as u32).to_ne_bytes());
        bytes[8..10].copy_from_slice(&vl.to_ne_bytes());
        bytes[10..12].copy_from_slice(&(MAX_VL as u16).to_ne_bytes());
        bytes[12..14].copy_from_slice(&flags.to_ne_bytes());
        bytes
    }

    #[test]
    fn vector_granules_follow_the_active_sve_header() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let header = |size: u32, vl: u16, flags: u16| {
                let mut h = [0; HEADER];
                h.copy_from_slice(&regset(size, vl, flags)[..HEADER]);
                if order != ByteOrder::NATIVE {
                    for range in [0..4, 4..8, 8..10, 10..12, 12..14] {
                        h[range].reverse();
                    }
                }
                h
            };
            let vg = |s: &[u8], ss: &[u8]| vector_granules(order, s, ss);
            let inactive = header(16, 16, VL_INHERIT);
            let ssve = header(SHORT as u32, 16, REGS_SVE);
            for vl in [16, 32, 64, 256] {
                let sve = header((fpsr_offset(vl) + QUAD) as u32, vl as u16, REGS_SVE);
                assert_eq!(vg(&sve, &inactive), Some((vl / 8) as u64));
            }
            assert_eq!(vg(&[], &inactive), None);
            assert_eq!(vg(&inactive, &inactive), None);
            assert_eq!(vg(&inactive, &ssve), Some(2));
            assert_eq!(vg(&[], &ssve), Some(2));
            assert_eq!(vg(&header(544, 64, 0), &inactive), Some(8));
            for bad in [
                header(16, 16, 1),
                header(17, 16, 0),
                header(SHORT as u32, 32, 1),
                header(544, 0, 0),
                header(544, 24, 0),
                header(544, 272, 0),
                header(544, 16, 4),
            ] {
                assert_eq!(vg(&bad, &[]), None);
                assert_eq!(vg(&bad, &ssve), Some(2));
            }
            for i in [4, 5, 6, 7, 10, 11, 14] {
                let mut bad = ssve;
                bad[i] ^= 1;
                assert_eq!(vg(&[], &bad), None);
            }
            assert_eq!(vg(&ssve[..15], &[]), None);
        }
    }

    #[test]
    fn only_inactive_ssve_and_fpsimd_allow_fallback() {
        let mut fixed = regset(HEADER as u32 + 528, 16, 0);
        let change = |b: &mut [u8], streaming| update(b, streaming, &V0, &[1; QUAD]);
        for size in [OLD_INACTIVE, HEADER] {
            let mut inactive = regset(size as u32, 16, VL_INHERIT);
            assert_eq!(change(&mut inactive, true), Ok(None));
            assert_eq!(change(&mut inactive, false), Err(UnwindError::BadReg));
        }
        assert_eq!(change(&mut fixed, false), Ok(None));
        assert_eq!(change(&mut fixed, true), Ok(None));
        for size in [0, OLD_INACTIVE - 1, HEADER - 1, HEADER + 527] {
            let mut unknown = regset(size as u32, 16, 0);
            assert_eq!(change(&mut unknown, true), Err(UnwindError::BadReg));
        }
    }

    #[test]
    fn reject_incomplete_or_unknown_layouts_without_modifying_them() {
        let mut bytes = regset(CAPACITY as u32, MAX_VL as u16, REGS_SVE);
        let original = bytes;
        for len in [0, HEADER - 1, HEADER, CAPACITY - 1] {
            assert_eq!(
                update(&mut bytes[..len], false, &V0, &[1; QUAD]),
                Err(UnwindError::BadReg)
            );
        }
        assert_eq!(bytes, original);
        for (size, vl, flags) in [
            (HEADER as u32, 16, REGS_SVE),
            (CAPACITY as u32, 0, REGS_SVE),
            (CAPACITY as u32, 17, REGS_SVE),
            (CAPACITY as u32, 16, REGS_SVE),
            (CAPACITY as u32, MAX_VL as u16, u16::MAX),
        ] {
            let mut bytes = regset(size, vl, flags);
            let original = bytes;
            assert_eq!(
                update(&mut bytes, true, &V0, &[1; QUAD]),
                Err(UnwindError::BadReg)
            );
            assert_eq!(bytes, original);
        }
    }

    #[test]
    fn rejects_non_fpsimd_slots_and_incorrect_widths() {
        let mut bytes = regset(SHORT as u32, 16, REGS_SVE);
        let before = bytes;
        for (note, offset, size, len) in [
            (1, 0, 16, 16),
            (2, 0, 8, 8),
            (2, 1, 16, 16),
            (2, 0, 16, 8),
            (2, 512, 8, 8),
            (2, 520, 4, 4),
            (1, 512, 4, 4),
        ] {
            let slot = Slot { note, offset, size };
            assert_eq!(
                update(&mut bytes, false, &slot, &[0x55; 16][..len]),
                Err(UnwindError::BadReg)
            );
            assert_eq!(bytes, before);
        }
    }

    #[test]
    fn core_fields_and_word_slots_follow_target_order() {
        let slot = Slot {
            note: NT_PRFPREG,
            offset: 512,
            size: 4,
        };
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut data = regset(SHORT as u32, 16, REGS_SVE);
            if order != ByteOrder::NATIVE {
                for range in [0..4, 4..8, 8..10, 10..12, 12..14] {
                    data[range].reverse();
                }
            }
            let word = 0xdead_beef_0123_4567u64;
            let source = if order == ByteOrder::Big {
                word.to_be_bytes()
            } else {
                word.to_le_bytes()
            };
            let start = slot.value_offset(order, 8).unwrap();
            data[STATUS..STATUS + 4].copy_from_slice(&source[start..start + 4]);
            let field = core_fpsimd(order, &data, &[], &slot).unwrap();
            assert_eq!(order.unsigned(&field[..4]), Some(0x0123_4567));
            let mut out = [0u8; 8];
            out[start..start + 4].copy_from_slice(&field[..4]);
            assert_eq!(order.unsigned(&out), Some(0x0123_4567));
            data[16] = 1;
            let v = core_fpsimd(order, &data, &[], &V0).unwrap();
            assert_eq!(
                if order == ByteOrder::Big {
                    u128::from_be_bytes(v)
                } else {
                    u128::from_le_bytes(v)
                },
                1
            );
            assert_eq!(core_fpsimd(order, &data[..SHORT - 1], &[], &V0), None);
        }
    }

    #[test]
    fn z_register_bytes_are_independent_of_fpsimd_byte_order() {
        // Linux arm64 sve.rst §7: Z byte i holds bits 8*i through 8*i+7.
        // FPSIMD represents V0 as a single native-endian 128-bit integer.
        let bits = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100_u128;
        let mut original = regset(CAPACITY as u32, MAX_VL as u16, REGS_SVE);
        original[HEADER..].fill(0xa5);
        let mut expected = original;
        expected[HEADER..HEADER + QUAD].copy_from_slice(&bits.to_le_bytes());
        for (big, value) in [(false, bits.to_le_bytes()), (true, bits.to_be_bytes())] {
            let mut bytes = original;
            assert_eq!(
                update_from_fpsimd(&mut bytes, false, &V0, &value, big),
                Ok(Some(CAPACITY))
            );
            assert_eq!(bytes, expected);
        }
    }

    #[test]
    fn short_vectors_align_status_after_ffr_and_keep_vl_inherit() {
        // Linux SVE_PT_SIZE(1, SVE_PT_REGS_SVE) and SVE_PT_SVE_FPCR_OFFSET(1).
        let mut bytes = regset(SHORT as u32, 16, REGS_SVE | VL_INHERIT);
        let fpcr = Slot {
            note: NT_PRFPREG,
            offset: 516,
            size: 4,
        };
        let mut expected = bytes;
        let value = [1, 2, 3, 4];
        expected[STATUS + 4..STATUS + 8].copy_from_slice(&value);
        assert_eq!(
            update_from_fpsimd(&mut bytes, false, &fpcr, &value, true),
            Ok(Some(SHORT))
        );
        assert_eq!(bytes, expected);
    }
}
