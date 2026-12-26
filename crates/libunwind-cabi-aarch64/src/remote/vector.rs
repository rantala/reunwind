// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Remote AArch64 vector access through the selected frame's saves.

use super::{
    MemoryAccess, RegisterLocation, RemoteCursor, Target, UnwFpreg, UnwindError, V0, V31,
    accessor_result, c_int,
};

impl Target {
    pub(super) fn live_vector(self, reg: c_int) -> Result<UnwFpreg, UnwindError> {
        let mut value = UnwFpreg::default();
        // SAFETY: The accessor has a writable, aligned unw_fpreg_t.
        accessor_result(unsafe { self.fpreg(reg, &mut value, 0) })?;
        Ok(value)
    }

    // unw_create_addr_space(3) requires aligned word transfers. Preserve
    // adjacent bytes at either end of a partial or unaligned spill.
    fn write_bytes(self, addr: u64, bytes: &[u8]) -> Result<(), UnwindError> {
        let access = self.accessors().access_mem.ok_or(UnwindError::Invalid)?;
        let memory = self.memory()?;
        addr.checked_add(bytes.len().saturating_sub(1) as u64)
            .ok_or(UnwindError::BadFrame)?;
        let mut done = 0;
        while done < bytes.len() {
            let at = addr + done as u64;
            let base = at & !7;
            let skip = (at - base) as usize;
            let len = (8 - skip).min(bytes.len() - done);
            let mut word = if len == 8 {
                [0; 8]
            } else {
                memory.read_u64(base)?.to_le_bytes()
            };
            word[skip..skip + len].copy_from_slice(&bytes[done..done + len]);
            let mut value = u64::from_le_bytes(word);
            // SAFETY: The accessor receives an aligned address and a live word.
            accessor_result(unsafe { access(self.as_ptr, base, &mut value, 1, self.arg) })?;
            done += len;
        }
        Ok(())
    }
}

impl RemoteCursor {
    // DEVIATION(aarch64-fpreg-width, AADWARF64 §4.1): Use the selected
    // frame's D spill or full Linux FPSIMD slot instead of the live bank.
    // Why: libunwind (commit 9bec6eea) transfers more than the
    // saved D width and can overwrite an adjacent spill.
    pub(super) fn read_vector(&self, reg: c_int) -> Result<UnwFpreg, UnwindError> {
        let (location, width) = self.frame.fpreg_location(reg as u64)?;
        let mut value = UnwFpreg::default();
        match location {
            RegisterLocation::Reg(src @ V0..=V31) => return self.target.live_vector(src),
            RegisterLocation::Mem(addr) => self
                .target
                .memory()?
                .read_bytes(addr, &mut value.0[..width])?,
            _ => value.0[..8].copy_from_slice(&self.read_location(location)?.to_le_bytes()),
        }
        Ok(value)
    }

    // SAFETY: value points to the live C long double argument for this call.
    pub(super) unsafe fn write_vector(
        &self,
        reg: c_int,
        value: *mut UnwFpreg,
    ) -> Result<(), UnwindError> {
        let (location, width) = self.frame.fpreg_location(reg as u64)?;
        if let RegisterLocation::Reg(src @ V0..=V31) = location {
            // SAFETY: Forward the original C argument without reading host padding.
            return accessor_result(unsafe { self.target.fpreg(src, value, 1) });
        }
        // AMD64 psABI §3.1.2: only ten bytes of a by-value long double
        // carry data. Leave the remaining target bytes intact on this host.
        #[cfg(target_arch = "x86_64")]
        let width = width.min(10);
        // SAFETY: The source contains at least width initialized payload bytes.
        let bytes = unsafe { core::slice::from_raw_parts(value.cast::<u8>(), width) };
        match location {
            RegisterLocation::Mem(addr) => self.target.write_bytes(addr, bytes),
            RegisterLocation::Reg(src) => {
                let mut word =
                    u64::from_le_bytes(bytes.try_into().map_err(|_| UnwindError::BadReg)?);
                accessor_result(self.target.register(src, &mut word, 1))
            }
            RegisterLocation::Val(_) => Err(UnwindError::ReadOnlyReg),
            RegisterLocation::Null => Err(UnwindError::BadReg),
        }
    }

    pub(super) fn restore_vectors(&self) -> Result<(), UnwindError> {
        // Snapshot all the sources first, including register-to-register saves.
        let mut values = [None; (V31 - V0 + 1) as usize];
        for reg in V0..=V31 {
            let (location, width) = self.frame.fpreg_location(reg as u64)?;
            if location == RegisterLocation::Null || location == RegisterLocation::Reg(reg) {
                continue;
            }
            let mut value = self.read_vector(reg)?;
            if width == 8 {
                // AAPCS64 §6.1.2 only preserves the low half for D saves.
                value.0[8..].copy_from_slice(&self.target.live_vector(reg)?.0[8..]);
            }
            values[(reg - V0) as usize] = Some(value);
        }
        for (index, value) in values.into_iter().enumerate() {
            if let Some(mut value) = value {
                // SAFETY: The snapshot holds a complete initialized unw_fpreg_t.
                accessor_result(unsafe { self.target.fpreg(V0 + index as c_int, &mut value, 1) })?;
            }
        }
        Ok(())
    }
}
