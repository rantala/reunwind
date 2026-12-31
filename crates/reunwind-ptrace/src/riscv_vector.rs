// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux RV64 vector state for DWARF expressions.

use reunwind_core::ByteOrder;

/// RISC-V psABI, DWARF Register Numbers, DWARF column for the vlenb CSR (ISA 20260120 §31.3.6).
pub const VLENB: i32 = 4096 + 0xc22;
/// Linux UAPI linux/elf.h, vector regset and per-thread ELF note.
pub const NT_RISCV_VECTOR: u32 = 0x901;
/// Linux UAPI riscv asm/ptrace.h, __riscv_v_regset_state has five
/// unsigned longs before vreg[]. The fifth is vlenb, not the current vl.
pub const HEADER_SIZE: usize = 5 * size_of::<u64>();

/// GETREGSET can return just the requested prefix of the vector state.
pub fn vlenb(order: ByteOrder, header: &[u8]) -> Option<u64> {
    let len = order.u64(header, HEADER_SIZE - size_of::<u64>())?;
    // RISC-V ISA 20260120 §§31.1 and 31.18.2 and Linux UAPI RISCV_MAX_VLENB.
    // Linux supports Zve32x as well as the full V extension.
    ((4..=8192).contains(&len) && len.is_power_of_two()).then_some(len)
}

/// A core note, unlike a short GETREGSET request, must include the
/// advertised bank of 32 vector registers (RISC-V ISA 20260120 §31.3).
pub fn core_vlenb(order: ByteOrder, note: &[u8]) -> Option<u64> {
    let len = vlenb(order, note)?;
    (note.len() >= HEADER_SIZE + 32 * len as usize).then_some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_distinct_from_complete_bank() {
        let mut bytes = [0xff; HEADER_SIZE + 32 * 16];
        for n in [0u64, 1, 2, 4, 8, 16, 24, 32, 8192, 16384, u64::MAX] {
            bytes[HEADER_SIZE - 8..HEADER_SIZE].copy_from_slice(&n.to_le_bytes());
            let expected = matches!(n, 4 | 8 | 16 | 32 | 8192).then_some(n);
            assert_eq!(vlenb(ByteOrder::Little, &bytes[..HEADER_SIZE]), expected);
            assert_eq!(vlenb(ByteOrder::Little, &bytes[..HEADER_SIZE - 1]), None);
            assert_eq!(
                core_vlenb(ByteOrder::Little, &bytes),
                expected.filter(|&n| n <= 16)
            );
            assert_eq!(
                core_vlenb(ByteOrder::Little, &bytes[..bytes.len() - 1]),
                expected.filter(|&n| n < 16)
            );
        }
    }
}
