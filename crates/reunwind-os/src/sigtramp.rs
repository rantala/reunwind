// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Address range of the kernel's signal return code.

/// The code a signal handler returns to, which calls `sigreturn(2)`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SignalTrampoline {
    pub start: u64,
    /// First address after the code.
    pub end: u64,
}

impl SignalTrampoline {
    pub const fn contains(&self, ip: u64) -> bool {
        self.start <= ip && ip < self.end
    }
}

#[cfg(target_os = "freebsd")]
impl SignalTrampoline {
    /// Ask the kernel for the trampoline of process `pid`.
    ///
    /// Returns `None` if the query fails or the process has no trampoline.
    pub fn query(pid: libc::pid_t) -> Option<Self> {
        /// `struct kinfo_sigtramp` (FreeBSD `<sys/user.h>`).
        #[repr(C)]
        struct KinfoSigtramp {
            start: *mut core::ffi::c_void,
            end: *mut core::ffi::c_void,
            spare: [*mut core::ffi::c_void; 4],
        }

        let _errno = crate::errno::ErrnoGuard::save();
        let mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_SIGTRAMP,
            pid,
        ];
        let mut info = KinfoSigtramp {
            start: core::ptr::null_mut(),
            end: core::ptr::null_mut(),
            spare: [core::ptr::null_mut(); 4],
        };
        let mut len = size_of::<KinfoSigtramp>();
        // SAFETY: `mib` has four elements, and `info` is writable for `len` bytes.
        let status = unsafe {
            libc::sysctl(
                mib.as_ptr(),
                mib.len() as libc::c_uint,
                (&raw mut info).cast(),
                &mut len,
                core::ptr::null(),
                0,
            )
        };
        let range = Self {
            start: info.start as u64,
            end: info.end as u64,
        };
        (status == 0
            && len >= core::mem::offset_of!(KinfoSigtramp, spare)
            && range.start != 0
            && range.start < range.end)
            .then_some(range)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_excludes_its_end() {
        let range = SignalTrampoline {
            start: 0x1000,
            end: 0x1020,
        };
        assert!(range.contains(0x1000) && range.contains(0x101f));
        assert!(!range.contains(0xfff) && !range.contains(0x1020));
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn finds_the_trampoline_in_an_executable_mapping() {
        // SAFETY: `getpid` has no preconditions.
        let pid = unsafe { libc::getpid() };
        let range = SignalTrampoline::query(pid).unwrap();
        let found = crate::vmmap::with_process_mappings(pid, |maps| {
            let entry = maps.find(range.start).unwrap().unwrap();
            entry.executable && range.end <= entry.end
        });
        assert_eq!(found, Some(true));
    }
}
