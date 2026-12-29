// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Extended components of an x86 XSAVE image from Linux or FreeBSD.
//!
//! The kernel reports the standard format, in which the offset of each component is a
//! property of the CPU (Intel SDM Vol. 1 §13.4.3). A core file describes the offsets of the
//! machine that wrote it in one note for all threads.

use reunwind_core::ByteOrder;

/// Linux UAPI linux/elf.h and FreeBSD `<sys/elf_common.h>`, extended state of one thread.
pub const NT_X86_XSTATE: u32 = 0x202;
/// Linux UAPI linux/elf.h, component layout for the whole core (Linux 6.12).
pub const NT_X86_XSAVE_LAYOUT: u32 = 0x205;

/// Intel SDM Vol. 1 §§13.4.1–13.4.2: the legacy region and the XSAVE header precede every
/// extended component.
const EXTENDED_REGION: usize = 512 + 64;
/// Linux arch/x86/include/asm/user.h, `struct user_xstateregs`, and `X86_XSTATE_XCR0_OFFSET`
/// in FreeBSD's `<x86/fpu.h>`: the first software word of the legacy region holds the
/// enabled components.
const ENABLED: usize = 464;
/// Intel SDM Vol. 1 §13.4.2: components that are not in their initial state.
const XSTATE_BV: usize = 512;
/// Intel SDM Vol. 1 §13.4.2. Bit 63 marks the compacted format.
const XCOMP_BV: usize = 520;

/// Byte range of a state component in the standard format.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Component {
    /// Component number, a bit position in XCR0.
    pub number: u32,
    pub offset: usize,
    pub size: usize,
}

impl Component {
    /// Find an extended user component (`number` in `2..63`) in an `NT_X86_XSAVE_LAYOUT` note.
    /// Linux UAPI x86 asm/elf.h, `struct x86_xfeat_component`: type, size, offset and flags of
    /// 32 bits each.
    pub fn from_core(order: ByteOrder, layout: &[u8], number: u32) -> Option<Self> {
        if !(2..63).contains(&number) {
            return None;
        }
        let record = layout
            .as_chunks::<16>()
            .0
            .iter()
            .find(|record| order.u32(&record[..], 0) == Some(number))?;
        Some(Self {
            number,
            size: order.u32(record, 4)? as usize,
            offset: order.u32(record, 8)? as usize,
        })
    }

    #[cfg(any(target_arch = "x86_64", test))]
    fn from_cpuid_leaf(number: u32, eax: u32, ebx: u32, ecx: u32) -> Option<Self> {
        // Intel SDM Vol. 1 §13.2 & Vol. 2A CPUID Table 3-8 (Leaf 0DH):
        // Sub-leaves 0 and 1 describe XCR0/XSAVE totals rather than individual components;
        // sub-leaf i >= 2 gives size in EAX, standard-format offset in EBX, and ECX[0] == 1
        // for supervisor (IA32_XSS) components rather than user (XCR0) components.
        if !(2..63).contains(&number) || eax == 0 || ecx & 1 != 0 {
            return None;
        }
        let component = Self {
            number,
            offset: ebx as usize,
            size: eax as usize,
        };
        component.end()?;
        Some(component)
    }

    /// Find an extended user component (`number` in `2..63`) of this machine.
    /// A traced process has the same layout.
    #[cfg(target_arch = "x86_64")]
    pub fn from_cpu(number: u32) -> Option<Self> {
        use core::arch::x86_64::__cpuid_count;

        const XSAVE_LEAF: u32 = 0xd;
        const CPUID_01H_ECX_XSAVE: u32 = 1 << 26;
        if !(2..63).contains(&number) {
            return None;
        }
        // Intel SDM Vol. 1 §13.2: leaf 0DH is valid only when CPUID.01H:ECX.XSAVE[bit 26] == 1.
        #[allow(unused_unsafe)] // The intrinsic is unsafe in Rust 1.88 and safe in newer releases.
        // SAFETY: Every x86-64 processor has CPUID.
        unsafe {
            if __cpuid_count(0, 0).eax < XSAVE_LEAF
                || __cpuid_count(1, 0).ecx & CPUID_01H_ECX_XSAVE == 0
            {
                return None;
            }
            let leaf = __cpuid_count(XSAVE_LEAF, number);
            Self::from_cpuid_leaf(number, leaf.eax, leaf.ebx, leaf.ecx)
        }
    }

    /// End of the component, if it lies in the extended region.
    pub fn end(&self) -> Option<usize> {
        self.offset
            .checked_add(self.size)
            .filter(|_| self.offset >= EXTENDED_REGION)
    }

    /// Read a 64-bit register of the component from a thread's `NT_X86_XSTATE` bytes.
    ///
    /// Returns `None` if the thread has no such component or the image does not hold all of it.
    pub fn read(&self, order: ByteOrder, state: &[u8], index: usize) -> Option<u64> {
        if !(2..63).contains(&self.number) {
            return None;
        }
        let bit = 1u64.checked_shl(self.number)?;
        if order.u64(state, ENABLED)? & bit == 0 || order.u64(state, XCOMP_BV)? >> 63 != 0 {
            return None;
        }
        let bytes = state.get(self.offset..self.end()?)?;
        let value = order.u64(bytes, index.checked_mul(8)?)?;
        // Intel SDM Vol. 1 §13.6: an omitted component is in its initial state, which is zero
        // for the opmasks and the APX registers. Its bytes are undefined.
        Some(if order.u64(state, XSTATE_BV)? & bit == 0 {
            0
        } else {
            value
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LE: ByteOrder = ByteOrder::Little;
    const OPMASK: u32 = 5;
    const APX: u32 = 19;

    fn layout(records: &[[u32; 4]]) -> ([u8; 64], usize) {
        let mut bytes = [0; 64];
        for (slot, word) in bytes
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(records.as_flattened())
        {
            *slot = word.to_le_bytes();
        }
        (bytes, records.len() * 16)
    }

    /// An image with opmasks at 1088 and APX registers at 960, as Intel CPUs place them.
    fn image(enabled: u64, present: u64) -> [u8; 1152] {
        let mut bytes = [0xaa; 1152];
        bytes[ENABLED..][..8].copy_from_slice(&enabled.to_le_bytes());
        bytes[XSTATE_BV..][..8].copy_from_slice(&present.to_le_bytes());
        bytes[XCOMP_BV..][..8].fill(0);
        for i in 0..8u64 {
            bytes[1088 + 8 * i as usize..][..8].copy_from_slice(&(0x100 + i).to_le_bytes());
        }
        for i in 0..16u64 {
            bytes[960 + 8 * i as usize..][..8].copy_from_slice(&(0x200 + i).to_le_bytes());
        }
        bytes
    }

    #[test]
    fn layout_records_are_found_by_type() {
        // type, size, offset, flags
        let (bytes, len) = layout(&[[2, 256, 576, 0], [APX, 128, 960, 0], [OPMASK, 64, 1088, 0]]);
        let find = |len, number| Component::from_core(LE, &bytes[..len], number);
        assert_eq!(
            find(len, APX),
            Some(Component {
                number: APX,
                offset: 960,
                size: 128
            })
        );
        assert_eq!(find(len, OPMASK).unwrap().offset, 1088);
        assert_eq!(find(len, 9), None);
        // A cut record is no record. Complete ones before it remain.
        assert_eq!(find(len - 1, OPMASK), None);
        assert!(find(len - 1, APX).is_some());
        assert_eq!(find(0, APX), None);
    }

    #[test]
    fn values_need_an_enabled_and_complete_component() {
        let both = 1 << OPMASK | 1 << APX;
        let mask = Component {
            number: OPMASK,
            offset: 1088,
            size: 64,
        };
        let apx = Component {
            number: APX,
            offset: 960,
            size: 128,
        };
        let live = image(both, both);
        assert_eq!(mask.read(LE, &live, 7), Some(0x107));
        assert_eq!(apx.read(LE, &live, 15), Some(0x20f));
        assert_eq!(mask.read(LE, &live, 8), None);
        // The initial state hides stale bytes, and a disabled component has no state.
        let initial = image(both, 1 << APX);
        assert_eq!(mask.read(LE, &initial, 7), Some(0));
        assert_eq!(apx.read(LE, &initial, 0), Some(0x200));
        assert_eq!(apx.read(LE, &image(1 << OPMASK, both), 0), None);
        // The opmasks end the image, so one missing byte loses them alone.
        assert_eq!(mask.read(LE, &live[..1151], 0), None);
        assert_eq!(apx.read(LE, &live[..1151], 0), Some(0x200));
        for len in [0, 471, 519, 527, 960] {
            assert_eq!(apx.read(LE, &live[..len], 0), None);
        }
        let mut compacted = live;
        compacted[XCOMP_BV + 7] = 0x80;
        assert_eq!(apx.read(LE, &compacted, 0), None);
    }

    #[test]
    fn invalid_layouts_are_rejected() {
        let live = image(u64::MAX, u64::MAX);
        for (number, offset, size) in [
            (0, 960, 128),
            (1, 960, 128),
            (63, 960, 128),
            (APX, 0, 128),
            (APX, 568, 128),
            (APX, 1088, 128),
            (APX, usize::MAX, 128),
            (APX, 960, usize::MAX),
            (APX, 960, 0),
            (64, 960, 128),
            (u32::MAX, 960, 128),
        ] {
            let component = Component {
                number,
                offset,
                size,
            };
            assert_eq!(component.read(LE, &live, 0), None, "{component:?}");
        }
    }

    #[test]
    fn legacy_supervisor_and_unsupported_components_are_rejected() {
        let (bytes, len) = layout(&[[0, 512, 0, 0], [1, 256, 576, 0], [63, 64, 960, 0]]);
        for number in [0, 1, 63, 64] {
            assert_eq!(Component::from_core(LE, &bytes[..len], number), None);
        }
        // CPUID leaf 0DH validation: reject legacy (0, 1), reserved (63), empty (eax == 0),
        // supervisor (ecx & 1 != 0), and legacy-region offset (< 576).
        assert_eq!(Component::from_cpuid_leaf(0, 0x1ff, 2688, 0), None);
        assert_eq!(Component::from_cpuid_leaf(1, 0xf, 2688, 0), None);
        assert_eq!(Component::from_cpuid_leaf(63, 64, 960, 0), None);
        assert_eq!(Component::from_cpuid_leaf(OPMASK, 0, 0, 0), None);
        assert_eq!(Component::from_cpuid_leaf(11, 16, 0, 1), None);
        assert_eq!(Component::from_cpuid_leaf(OPMASK, 64, 512, 0), None);
        assert_eq!(
            Component::from_cpuid_leaf(OPMASK, 64, 1088, 0),
            Some(Component {
                number: OPMASK,
                offset: 1088,
                size: 64,
            })
        );
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(Component::from_cpu(0), None);
            assert_eq!(Component::from_cpu(1), None);
            assert_eq!(Component::from_cpu(63), None);
            assert_eq!(Component::from_cpu(64), None);
        }
    }
}
