// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Carry the ELF64 text origin from a companion lookup to the matching CFI
//! evaluation. The public table has only one gp, already used for the GOT.

use super::*;
use core::cell::Cell;

// libunwind-common.h reserves the target-specific flag bits. This flag
// describes the opaque unwind_info payload only, never cached metadata.
pub(super) const TEXT_FRAME: u64 = 1 << (UNW_PI_FLAG_FIRST_TDEP_BIT + 1);
type Payload = [u64; 2];

#[derive(Debug, Default)]
struct Slot {
    owner: Cell<*const UnwProcInfo>,
    payload: Cell<Payload>,
}

/// A normal walk holds one result between find and put. Allow simultaneous
/// lookups without allocating or overwriting outstanding results.
#[derive(Debug, Default)]
pub struct TextFrames([Slot; 8]);

impl TextFrames {
    /// Retry an ELF64 companion search with a known text origin. A foreign
    /// architecture library must retain its own unwind_info representation.
    ///
    /// # Safety
    /// SAFETY: As for dwarf_search_unwind_table. The handle must stay at a
    /// stable address until put_unwind_info or destruction.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn retry<const N: usize, F: Copy>(
        &self,
        space: UnwAddrSpacePtr<N, u64, F>,
        ip: u64,
        table: &UnwDynInfo,
        pi: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
        text: u64,
    ) -> c_int {
        // SAFETY: The caller guarantees a live space and accessor argument.
        if !unsafe { UnwAddrSpace::is_own(space) } {
            return UnwindError::Invalid.to_c_return();
        }
        // SAFETY: This implementation owns the live space. The companion
        // supplies a target-memory index from its ELF descriptor.
        let result = unsafe {
            lookup_table_fde_ordered(ip, table, (*space).byte_order, false, Some(text), || {
                AccessorMemory::from_addr_space(space, arg)
            })
        };
        // SAFETY: The callback supplies writable output.
        let rc = unsafe { write_table_proc_info(pi, table.format, need, result) };
        if rc != 0 {
            return rc;
        }
        // SAFETY: Success initialized the procedure record.
        self.retain(unsafe { &mut *pi }, text)
    }

    /// Keep a target FDE address together with the text base until put.
    pub fn retain(&self, pi: &mut UnwProcInfo, text: u64) -> c_int {
        if pi.unwind_info.is_null() {
            return 0;
        }
        let Some(slot) = self.0.iter().find(|s| s.owner.get().is_null()) else {
            return UnwindError::NoMem.to_c_return();
        };
        slot.owner.set(pi);
        slot.payload.set([pi.unwind_info as u64, text]);
        pi.unwind_info = slot.payload.as_ptr().cast();
        pi.unwind_info_size = size_of::<Payload>() as c_int;
        pi.flags |= TEXT_FRAME;
        0
    }

    /// unw_create_addr_space(3) pairs callbacks by the original pip.
    pub fn release(&self, pi: *const UnwProcInfo) {
        if let Some(slot) = self.0.iter().find(|s| s.owner.get() == pi) {
            slot.owner.set(core::ptr::null());
        }
    }
}

pub(super) fn resolve<W: CAbiWord>(
    pi: &UnwProcInfo<W>,
    addr: u64,
    mut bases: PointerBases,
) -> Result<(u64, PointerBases), UnwindError> {
    if pi.flags.into() & TEXT_FRAME == 0 {
        return Ok((addr, bases));
    }
    // Probe the provider's host descriptor. The FDE itself is always
    // read through the target accessor, including for a cross-endian ELF.
    if pi.unwind_info_size != size_of::<Payload>() as c_int || size_of::<W>() != 8 {
        return Err(UnwindError::Invalid);
    }
    let mem = reunwind_os::mem_validate::LocalMemory;
    let fde = mem.read_u64(addr)?;
    bases.text_base = Some(mem.read_u64(addr.checked_add(8).ok_or(UnwindError::Invalid)?)?);
    Ok((fde, bases))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_matching_put_releases_a_text_frame() {
        let frames = TextFrames::default();
        let mut records = [UnwProcInfo::default(); 8];
        for (i, record) in records.iter_mut().enumerate() {
            record.unwind_info = core::ptr::without_provenance_mut(0x1000 + i);
            assert_eq!(frames.retain(record, 0x2000 + i as u64), 0);
        }
        let copy = records[0];
        frames.release(&copy);
        let mut next = UnwProcInfo {
            unwind_info: core::ptr::without_provenance_mut(0x3000),
            ..Default::default()
        };
        assert_eq!(
            frames.retain(&mut next, 0x4000),
            UnwindError::NoMem.to_c_return()
        );
        frames.release(&records[1]);
        assert_eq!(frames.retain(&mut next, 0x4000), 0);
        assert_eq!(frames.0[0].payload.get(), [0x1000, 0x2000]);
        assert_eq!(frames.0[1].payload.get(), [0x3000, 0x4000]);
    }

    #[test]
    fn truncated_text_descriptor_is_not_a_target_fde() {
        let pi = UnwProcInfo {
            flags: TEXT_FRAME,
            unwind_info_size: size_of::<u64>() as c_int,
            ..Default::default()
        };
        assert_eq!(
            resolve(&pi, 1, PointerBases::new_64(None)),
            Err(UnwindError::Invalid)
        );
    }
}
