// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF exception-header pointer encodings (LSB Core 5.0 §10.5.1 and GNU extensions).

use reunwind_core::{MemoryAccess, UnwindError};

use crate::expr::address_mask;
use crate::leb128::{read_sleb128, read_uleb128};

/// Value format mask (bits 0..=3, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_FORMAT_MASK: u8 = 0x0f;

/// Application mask after excluding the GNU indirect bit (LSB Core 5.0 §10.5.1,
/// Table 10-6, and GCC `include/dwarf2.h`).
pub const DW_EH_PE_APPL_MASK: u8 = 0x70;

/// GNU indirect dereference modifier bit (GCC `include/dwarf2.h`, `DW_EH_PE_indirect`).
pub const DW_EH_PE_INDIRECT: u8 = 0x80;

/// No value is present (`DW_EH_PE_omit = 0xff`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_OMIT: u8 = 0xff;

/// Native pointer-sized value (`DW_EH_PE_absptr = 0x00`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_ABSPTR: u8 = 0x00;

/// Unsigned LEB128 (`DW_EH_PE_uleb128 = 0x01`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_ULEB128: u8 = 0x01;

/// Unsigned 2-byte value (`DW_EH_PE_udata2 = 0x02`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_UDATA2: u8 = 0x02;

/// Unsigned 4-byte value (`DW_EH_PE_udata4 = 0x03`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_UDATA4: u8 = 0x03;

/// Unsigned 8-byte value (`DW_EH_PE_udata8 = 0x04`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_UDATA8: u8 = 0x04;

/// GNU signed encoding value (GCC `include/dwarf2.h`, `DW_EH_PE_signed`).
pub const DW_EH_PE_SIGNED: u8 = 0x08;

/// Signed LEB128 (`DW_EH_PE_sleb128 = 0x09`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_SLEB128: u8 = 0x09;

/// Signed 2-byte value (`DW_EH_PE_sdata2 = 0x0a`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_SDATA2: u8 = 0x0a;

/// Signed 4-byte value (`DW_EH_PE_sdata4 = 0x0b`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_SDATA4: u8 = 0x0b;

/// Signed 8-byte value (`DW_EH_PE_sdata8 = 0x0c`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_SDATA8: u8 = 0x0c;

/// Relative to the current program counter / encoded pointer address (`DW_EH_PE_pcrel = 0x10`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_PCREL: u8 = 0x10;

/// Relative to the `.text` base (`DW_EH_PE_textrel = 0x20`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_TEXTREL: u8 = 0x20;

/// Relative to the `.eh_frame_hdr` / `.got` data base (`DW_EH_PE_datarel = 0x30`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_DATAREL: u8 = 0x30;

/// Relative to the start of the enclosing function (`DW_EH_PE_funcrel = 0x40`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_FUNCREL: u8 = 0x40;

/// Aligned to a pointer-size boundary (`DW_EH_PE_aligned = 0x50`, LSB Core 5.0 §10.5.1).
pub const DW_EH_PE_ALIGNED: u8 = 0x50;

/// Base addresses available when resolving relative `DW_EH_PE_*` pointer encodings.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PointerBases {
    /// Target pointer size in bytes (4 or 8).
    pub addr_size: u8,
    /// Base for `DW_EH_PE_textrel`.
    pub text_base: Option<u64>,
    /// Base for `DW_EH_PE_datarel` (GOT in records, header start in `.eh_frame_hdr`).
    pub data_base: Option<u64>,
    /// Base for `DW_EH_PE_funcrel` (FDE `start_ip`).
    pub func_base: Option<u64>,
}

impl PointerBases {
    /// Construct pointer bases for a 64-bit target with optional `data_base`.
    #[inline]
    pub const fn new_64(data_base: Option<u64>) -> Self {
        Self {
            addr_size: 8,
            text_base: None,
            data_base,
            func_base: None,
        }
    }
}

/// Decode a nonnegative scalar operand (LSB Core 5.0 §§10.5.1, 10.6.1.2, and 10.6.2).
///
/// Counts and lengths forbid `DW_EH_PE_INDIRECT` and nonzero application nibbles, and signed
/// encodings reject negative values. Returns `Ok(None)` for `DW_EH_PE_OMIT`, and keeps the full
/// value for bounds checks, including when an ELF32 object uses an eight-byte or LEB128 field.
pub fn read_encoded_scalar<M: MemoryAccess + ?Sized>(
    mem: &M,
    addr: &mut u64,
    end: Option<u64>,
    encoding: u8,
    addr_size: u8,
) -> Result<Option<u64>, UnwindError> {
    if encoding == DW_EH_PE_OMIT {
        return Ok(None);
    }
    if !matches!(addr_size, 4 | 8) {
        return Err(UnwindError::Invalid);
    }
    let raw = read_format(mem, addr, end, encoding, u64::from(addr_size))?;
    if encoding & DW_EH_PE_SIGNED != 0 && (raw as i64) < 0 {
        return Err(UnwindError::BadFrame);
    }
    Ok(Some(raw))
}

fn read_format<M: MemoryAccess + ?Sized>(
    mem: &M,
    addr: &mut u64,
    end: Option<u64>,
    format: u8,
    addr_size: u64,
) -> Result<u64, UnwindError> {
    let check_range = |cur: u64, size: u64| -> Result<(), UnwindError> {
        let next = cur.checked_add(size).ok_or(UnwindError::BadFrame)?;
        if let Some(limit) = end
            && next > limit
        {
            return Err(UnwindError::BadFrame);
        }
        Ok(())
    };

    let raw: u64 = match format {
        DW_EH_PE_ABSPTR => {
            check_range(*addr, addr_size)?;
            let v = if addr_size == 8 {
                mem.read_u64(*addr)?
            } else {
                u64::from(mem.read_u32(*addr)?)
            };
            *addr += addr_size;
            v
        }
        DW_EH_PE_ULEB128 => read_uleb128(mem, addr, end)?,
        DW_EH_PE_UDATA2 => {
            check_range(*addr, 2)?;
            let v = u64::from(mem.read_u16(*addr)?);
            *addr += 2;
            v
        }
        DW_EH_PE_UDATA4 => {
            check_range(*addr, 4)?;
            let v = u64::from(mem.read_u32(*addr)?);
            *addr += 4;
            v
        }
        DW_EH_PE_UDATA8 => {
            check_range(*addr, 8)?;
            let v = mem.read_u64(*addr)?;
            *addr += 8;
            v
        }
        DW_EH_PE_SLEB128 => read_sleb128(mem, addr, end)? as u64,
        DW_EH_PE_SDATA2 => {
            check_range(*addr, 2)?;
            let v = i64::from(mem.read_i16(*addr)?) as u64;
            *addr += 2;
            v
        }
        DW_EH_PE_SDATA4 => {
            check_range(*addr, 4)?;
            let v = i64::from(mem.read_i32(*addr)?) as u64;
            *addr += 4;
            v
        }
        DW_EH_PE_SDATA8 => {
            check_range(*addr, 8)?;
            let v = mem.read_i64(*addr)? as u64;
            *addr += 8;
            v
        }
        _ => return Err(UnwindError::BadVersion),
    };
    Ok(raw)
}

/// Read an encoded pointer from `mem` at `*addr`, advancing `*addr` past the encoded value
/// (LSB Core 5.0 §10.5.1).
///
/// Returns `Ok(None)` for [`DW_EH_PE_OMIT`]. A zero relative displacement
/// represents a null pointer and returns `Ok(Some(0))`.
pub fn read_encoded_pointer<M: MemoryAccess + ?Sized>(
    mem: &M,
    addr: &mut u64,
    end: Option<u64>,
    encoding: u8,
    bases: &PointerBases,
) -> Result<Option<u64>, UnwindError> {
    if encoding == DW_EH_PE_OMIT {
        return Ok(None);
    }

    let addr_size = match bases.addr_size {
        4 | 8 => u64::from(bases.addr_size),
        _ => return Err(UnwindError::Invalid),
    };

    let appl = encoding & DW_EH_PE_APPL_MASK;
    let format = encoding & DW_EH_PE_FORMAT_MASK;

    if !matches!(
        appl,
        DW_EH_PE_ABSPTR
            | DW_EH_PE_PCREL
            | DW_EH_PE_TEXTREL
            | DW_EH_PE_DATAREL
            | DW_EH_PE_FUNCREL
            | DW_EH_PE_ALIGNED
    ) {
        return Err(UnwindError::BadVersion);
    }

    let mut cur = *addr;
    if appl == DW_EH_PE_ALIGNED {
        let rem = cur % addr_size;
        if rem != 0 {
            let pad = addr_size - rem;
            cur = cur.checked_add(pad).ok_or(UnwindError::BadFrame)?;
            if let Some(limit) = end
                && cur > limit
            {
                return Err(UnwindError::BadFrame);
            }
        }
    }

    let pcrel_base = cur;
    let raw = read_format(mem, &mut cur, end, format, addr_size)?;
    *addr = cur;

    // An encoded zero offset in a non-absolute encoding represents a null/absent pointer.
    if raw == 0 && appl != DW_EH_PE_ABSPTR && appl != DW_EH_PE_ALIGNED {
        return Ok(Some(0));
    }

    let mut value = match appl {
        DW_EH_PE_ABSPTR | DW_EH_PE_ALIGNED => raw,
        DW_EH_PE_PCREL => pcrel_base.wrapping_add(raw),
        DW_EH_PE_TEXTREL => bases
            .text_base
            .ok_or(UnwindError::Invalid)?
            .wrapping_add(raw),
        DW_EH_PE_DATAREL => bases
            .data_base
            .ok_or(UnwindError::Invalid)?
            .wrapping_add(raw),
        DW_EH_PE_FUNCREL => bases
            .func_base
            .ok_or(UnwindError::Invalid)?
            .wrapping_add(raw),
        _ => return Err(UnwindError::BadVersion),
    };
    // Pointers are target addresses, so with 4-byte addresses the sum wraps around the 32-bit
    // address space and a signed absolute value is not sign-extended beyond it (DWARF 5
    // §2.5.1, §7.24: values have the size of an address).
    value &= address_mask(bases.addr_size);

    if (encoding & DW_EH_PE_INDIRECT) != 0 {
        value = if addr_size == 8 {
            mem.read_u64(value)?
        } else {
            u64::from(mem.read_u32(value)?)
        };
    }

    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    #[test]
    fn omit_returns_none() {
        let mem = SliceMemory::new(0x1000, &[0u8; 8]);
        let mut addr = 0x1000;
        let bases = PointerBases::new_64(None);
        assert_eq!(
            read_encoded_pointer(&mem, &mut addr, None, DW_EH_PE_OMIT, &bases),
            Ok(None)
        );
        assert_eq!(addr, 0x1000);
    }

    #[test]
    fn pcrel_sdata4_positive_and_negative() {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&0x120i32.to_le_bytes());
        buf[4..8].copy_from_slice(&(-0x40i32).to_le_bytes());

        let mem = SliceMemory::new(0x4000, &buf);
        let bases = PointerBases::new_64(None);
        let mut addr = 0x4000;

        let p1 = read_encoded_pointer(
            &mem,
            &mut addr,
            Some(0x4008),
            DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
            &bases,
        )
        .unwrap();
        assert_eq!(p1, Some(0x4120));
        assert_eq!(addr, 0x4004);

        let p2 = read_encoded_pointer(
            &mem,
            &mut addr,
            Some(0x4008),
            DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
            &bases,
        )
        .unwrap();
        assert_eq!(p2, Some(0x3fc4));
        assert_eq!(addr, 0x4008);
    }

    #[test]
    fn pcrel_sleb128_negative_and_positive() {
        // 0x7f as uleb128 is 127; as sleb128 it is -1.
        // 0x78 is -8; [0x80, 0x7f] is -128; 0x28 is +40; [0x80, 0x01] is +128.
        let buf = [0x7f, 0x78, 0x80, 0x7f, 0x28, 0x80, 0x01];
        let mem = SliceMemory::new(0x2000, &buf);
        let bases = PointerBases::new_64(None);
        let end = Some(0x2000 + buf.len() as u64);

        let mut addr = 0x2000;
        assert_eq!(
            read_encoded_pointer(&mem, &mut addr, end, DW_EH_PE_ULEB128, &bases),
            Ok(Some(0x7f))
        );
        assert_eq!(addr, 0x2001);

        let mut addr = 0x2000;
        assert_eq!(
            read_encoded_pointer(&mem, &mut addr, end, DW_EH_PE_SLEB128, &bases),
            Ok(Some(u64::MAX))
        );
        assert_eq!(addr, 0x2001);

        let mut addr = 0x2001;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                end,
                DW_EH_PE_PCREL | DW_EH_PE_SLEB128,
                &bases
            ),
            Ok(Some(0x2001 - 8))
        );
        assert_eq!(addr, 0x2002);

        let mut addr = 0x2002;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                end,
                DW_EH_PE_PCREL | DW_EH_PE_SLEB128,
                &bases
            ),
            Ok(Some(0x2002 - 128))
        );
        assert_eq!(addr, 0x2004);

        let mut addr = 0x2004;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                end,
                DW_EH_PE_PCREL | DW_EH_PE_SLEB128,
                &bases
            ),
            Ok(Some(0x2004 + 40))
        );
        assert_eq!(addr, 0x2005);

        let mut addr = 0x2005;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                end,
                DW_EH_PE_PCREL | DW_EH_PE_SLEB128,
                &bases
            ),
            Ok(Some(0x2005 + 128))
        );
        assert_eq!(addr, 0x2007);
    }

    #[test]
    fn datarel_and_indirect() {
        // At 0x5000: sdata4 = +0x10 relative to data_base 0x5000 -> points to 0x5010
        // At 0x5010: target pointer 0xdead_beef_cafe_babe
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&0x10i32.to_le_bytes());
        buf[16..24].copy_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());

        let mem = SliceMemory::new(0x5000, &buf);
        let bases = PointerBases::new_64(Some(0x5000));
        let mut addr = 0x5000;

        let enc = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 | DW_EH_PE_INDIRECT;
        let got = read_encoded_pointer(&mem, &mut addr, Some(0x5004), enc, &bases).unwrap();
        assert_eq!(got, Some(0xdead_beef_cafe_babe));
        assert_eq!(addr, 0x5004);
    }

    /// An absolute `DW_EH_PE_sdata4` initial location of 0xc0016648 in a
    /// four-byte address space must retain its low 32 bits. Likewise a
    /// PC-relative value wraps around the 32-bit address space.
    #[test]
    fn four_byte_addresses_wrap_to_32_bits() {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&0xc001_6648u32.to_le_bytes());
        buf[4..8].copy_from_slice(&(-0x20i32).to_le_bytes());
        let mem = SliceMemory::new(0x10, &buf);
        let bases = PointerBases {
            addr_size: 4,
            ..PointerBases::default()
        };
        let mut addr = 0x10;
        assert_eq!(
            read_encoded_pointer(&mem, &mut addr, Some(0x18), DW_EH_PE_SDATA4, &bases),
            Ok(Some(0xc001_6648))
        );
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                Some(0x18),
                DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                &bases
            ),
            Ok(Some(0xffff_fff4))
        );
    }

    #[test]
    fn reserved_application_nibbles_and_truncated_aligned_padding_fail() {
        let buf = [0u8; 8];
        let mem = SliceMemory::new(0x1001, &buf);
        let bases = PointerBases::new_64(Some(0x1000));

        // Reserved application nibbles 0x60 and 0x70 must fail even when the encoded value is 0.
        for enc in [0x60 | DW_EH_PE_UDATA4, 0x70 | DW_EH_PE_SDATA4] {
            let mut addr = 0x1001;
            assert_eq!(
                read_encoded_pointer(&mem, &mut addr, Some(0x1009), enc, &bases),
                Err(UnwindError::BadVersion)
            );
            assert_eq!(addr, 0x1001);
        }

        // Aligned padding past `end` fails without advancing `addr` past `end`.
        let mut addr = 0x1001;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                Some(0x1004),
                DW_EH_PE_ALIGNED | DW_EH_PE_ABSPTR,
                &bases
            ),
            Err(UnwindError::BadFrame)
        );
        assert_eq!(addr, 0x1001);
    }

    #[test]
    fn scalar_and_pointer_edge_encodings_and_bases() {
        let mut buf = [0u8; 32];
        buf[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
        buf[2..4].copy_from_slice(&(-16i16).to_le_bytes());
        buf[4] = 0x00; // zero sleb128 (null relative displacement)
        buf[5] = 0x7f; // -1 sleb128
        buf[8..12].copy_from_slice(&0x10u32.to_le_bytes());
        buf[16..20].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        // Non-zero high word ensures a 32-bit indirect read only consumes 4 bytes.
        buf[20..24].copy_from_slice(&0xcafe_babeu32.to_le_bytes());
        let mem = SliceMemory::new(0x3000, &buf);

        // read_encoded_scalar: omit, invalid addr_size, udata2, negative signed rejection, unknown format.
        let mut addr = 0x3000;
        assert_eq!(
            read_encoded_scalar(&mem, &mut addr, Some(0x3020), DW_EH_PE_OMIT, 8),
            Ok(None)
        );
        assert_eq!(
            read_encoded_scalar(&mem, &mut addr, Some(0x3020), DW_EH_PE_UDATA2, 2),
            Err(UnwindError::Invalid)
        );
        assert_eq!(
            read_encoded_scalar(&mem, &mut addr, Some(0x3020), DW_EH_PE_UDATA2, 8),
            Ok(Some(0x1234))
        );
        assert_eq!(addr, 0x3002);
        assert_eq!(
            read_encoded_scalar(&mem, &mut addr, Some(0x3020), DW_EH_PE_SDATA2, 8),
            Err(UnwindError::BadFrame)
        );
        let mut addr = 0x3005;
        assert_eq!(
            read_encoded_scalar(&mem, &mut addr, Some(0x3020), DW_EH_PE_SLEB128, 8),
            Err(UnwindError::BadFrame)
        );
        let mut addr = 0x3000;
        assert_eq!(
            read_encoded_scalar(&mem, &mut addr, Some(0x3020), 0x07, 8),
            Err(UnwindError::BadVersion)
        );

        // read_encoded_pointer: invalid addr_size, zero relative displacement, textrel/funcrel, 32-bit indirect.
        let bad_bases = PointerBases {
            addr_size: 2,
            ..PointerBases::default()
        };
        let mut addr = 0x3000;
        assert_eq!(
            read_encoded_pointer(&mem, &mut addr, Some(0x3020), DW_EH_PE_UDATA4, &bad_bases),
            Err(UnwindError::Invalid)
        );

        let bases = PointerBases {
            addr_size: 8,
            text_base: Some(0x4000),
            data_base: None,
            func_base: Some(0x5000),
        };
        let mut addr = 0x3000;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                Some(0x3020),
                DW_EH_PE_TEXTREL | DW_EH_PE_UDATA2,
                &bases
            ),
            Ok(Some(0x5234))
        );
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                Some(0x3020),
                DW_EH_PE_FUNCREL | DW_EH_PE_SDATA2,
                &bases
            ),
            Ok(Some(0x5000 - 16))
        );
        // Encoded zero displacement in a relative encoding represents a null pointer.
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                Some(0x3020),
                DW_EH_PE_PCREL | DW_EH_PE_SLEB128,
                &bases
            ),
            Ok(Some(0))
        );
        // Missing base yields Invalid.
        let no_bases = PointerBases::new_64(None);
        for enc in [
            DW_EH_PE_TEXTREL | DW_EH_PE_UDATA2,
            DW_EH_PE_DATAREL | DW_EH_PE_UDATA2,
            DW_EH_PE_FUNCREL | DW_EH_PE_UDATA2,
        ] {
            let mut addr = 0x3000;
            assert_eq!(
                read_encoded_pointer(&mem, &mut addr, Some(0x3020), enc, &no_bases),
                Err(UnwindError::Invalid)
            );
        }

        // 32-bit indirect dereference reads a 4-byte target pointer.
        let bases32 = PointerBases {
            addr_size: 4,
            data_base: Some(0x3000),
            ..PointerBases::default()
        };
        let mut addr = 0x3008;
        assert_eq!(
            read_encoded_pointer(
                &mem,
                &mut addr,
                Some(0x3020),
                DW_EH_PE_DATAREL | DW_EH_PE_UDATA4 | DW_EH_PE_INDIRECT,
                &bases32
            ),
            Ok(Some(0xdead_beef))
        );
    }
}
