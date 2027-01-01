// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `openat2(2)` lookups and the files of a pidfd.

use core::ffi::{CStr, c_int};
use core::sync::atomic::{AtomicBool, Ordering};

use super::{FLAGS, Fd};
use crate::sys;

// Linux UAPI linux/openat2.h: the first openat2-only flag lives above
// the int-sized flags accepted by open(2).
const OPENAT2_REGULAR: u64 = 1 << 32;

/// Remember a confirmed kernel-wide rejection of `OPENAT2_REGULAR` so subsequent opens skip the
/// unsupported flag. Only set after a plain `openat2` retry proves `SYS_openat2` reached the
/// kernel; never cache `ENOSYS`, `EPERM`, or an unconfirmed `EINVAL` from seccomp filters.
static OPENAT2_REGULAR_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

fn openat2_plain_proves_flag_unsupported(plain_res: Result<(), c_int>) -> bool {
    match plain_res {
        Ok(()) => true,
        Err(err) => !matches!(err, libc::ENOSYS | libc::EINVAL | libc::EPERM),
    }
}

impl Fd {
    fn openat2(dir: c_int, path: &CStr, flags: u64, resolve: u64) -> Result<Self, c_int> {
        // open(2): 32-bit musl sets O_LARGEFILE in its wrapper; match crate::sys::open.
        let flags = flags | u64::from(libc::O_LARGEFILE as u32);
        // Linux UAPI linux/openat2.h, struct open_how: flags, mode, resolve.
        // No O_CREAT or O_TMPFILE, so mode must be zero.
        let how = [flags, 0, resolve];
        // SAFETY: The pathname is terminated. The kernel reads exactly
        // the size of the live open_how supplied here (openat2(2)).
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir,
                path.as_ptr(),
                how.as_ptr(),
                size_of_val(&how),
            )
        };
        Self::from_result(fd as c_int)
    }

    pub(super) fn regular(dir: c_int, path: &CStr, resolve: u64, fallback: &CStr) -> Option<Self> {
        let base_flags = u64::from(FLAGS as u32);
        if OPENAT2_REGULAR_UNSUPPORTED.load(Ordering::Relaxed) {
            if resolve == 0 {
                return Self::from_result(sys::open(fallback, FLAGS)).ok();
            }
            return match Self::openat2(dir, path, base_flags, resolve) {
                Ok(fd) => Some(fd),
                Err(libc::ENOSYS | libc::EINVAL | libc::EPERM) => {
                    Self::from_result(sys::open(fallback, FLAGS)).ok()
                }
                Err(_) => None,
            };
        }
        match Self::openat2(dir, path, base_flags | OPENAT2_REGULAR, resolve) {
            Ok(fd) => Some(fd),
            // openat2(2), seccomp(2): unknown flag, missing syscall or filtered
            // syscall. Probe plain `openat2` on `EINVAL` so we only cache the
            // flag rejection when `SYS_openat2` actually reached the kernel.
            // Never retry EFTYPE (Linux fs/namei.c, do_open), ELOOP or a missing
            // file through a different path.
            Err(libc::EINVAL) => {
                let plain = Self::openat2(dir, path, base_flags, resolve);
                let proves = openat2_plain_proves_flag_unsupported(
                    plain.as_ref().map(|_| ()).map_err(|&e| e),
                );
                if proves {
                    OPENAT2_REGULAR_UNSUPPORTED.store(true, Ordering::Relaxed);
                    return plain.ok();
                }
                Self::from_result(sys::open(fallback, FLAGS)).ok()
            }
            Err(libc::ENOSYS | libc::EPERM) => Self::from_result(sys::open(fallback, FLAGS)).ok(),
            Err(_) => None,
        }
    }
}

// Linux UAPI linux/pidfd.h and asm-generic/ioctl.h:
// _IO(PIDFS_IOCTL_MAGIC, 12) and _IO(PIDFS_IOCTL_MAGIC, 14).
const PIDFD_GET_EXE: u32 = 0xff0c;
const PIDFD_GET_ROOT: u32 = 0xff0e;

/// The task and root belong to one lookup. A tracee can exec or change
/// root before the next stop even if its pidfd remains live.
pub(in crate::maps) struct TaskFiles {
    pidfd: Fd,
    root: Fd,
}

impl TaskFiles {
    fn path(pidfd: &Fd, request: u32) -> Option<Fd> {
        // SAFETY: Both pidfd path ioctls take a zero argument and return
        // a new O_PATH descriptor with close-on-exec (Linux fs/pidfs.c).
        let fd = unsafe { libc::ioctl(pidfd.raw(), request as _, 0 as libc::c_ulong) };
        Fd::from_result(fd).ok()
    }

    pub(in crate::maps) fn for_tid(tid: c_int) -> Option<Self> {
        // Linux UAPI linux/pidfd.h: PIDFD_THREAD accepts nonleaders, as
        // required by ptrace(2), which identifies a single thread by TID.
        const PIDFD_THREAD: c_int = libc::O_EXCL;
        // SAFETY: pidfd_open(2) takes only integer arguments.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, PIDFD_THREAD) };
        let pidfd = Fd::from_result(fd as c_int).ok()?;
        let root = Self::path(&pidfd, PIDFD_GET_ROOT)?;
        Some(Self { pidfd, root })
    }

    pub(in crate::maps) fn open(&self, proc_path: &CStr, prefix: usize) -> Option<Fd> {
        // openat2(2): absolute symlinks must restart at the tracee root.
        // Strip /proc/<tid>/root only for the descriptor-relative lookup.
        // An unavailable syscall must never expose the bare name to open.
        let name = CStr::from_bytes_with_nul(proc_path.to_bytes_with_nul().get(prefix..)?).ok()?;
        Fd::regular(
            self.root.raw(),
            name,
            libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS,
            proc_path,
        )
    }

    pub(in crate::maps) fn executable(&self) -> Option<Fd> {
        let exe = Self::path(&self.pidfd, PIDFD_GET_EXE)?;
        // Linux UAPI asm-generic/fcntl.h: reopen the O_PATH descriptor
        // itself, even when the executable's directory entry is gone.
        const O_EMPTYPATH: u64 = 1 << 26;
        let base_flags = u64::from(FLAGS as u32) | O_EMPTYPATH;
        if OPENAT2_REGULAR_UNSUPPORTED.load(Ordering::Relaxed) {
            return Fd::openat2(exe.raw(), c"", base_flags, 0).ok();
        }
        match Fd::openat2(exe.raw(), c"", base_flags | OPENAT2_REGULAR, 0) {
            Ok(fd) => Some(fd),
            Err(libc::EINVAL) => {
                let plain = Fd::openat2(exe.raw(), c"", base_flags, 0);
                if openat2_plain_proves_flag_unsupported(plain.as_ref().map(|_| ()).map_err(|&e| e))
                {
                    OPENAT2_REGULAR_UNSUPPORTED.store(true, Ordering::Relaxed);
                }
                plain.ok()
            }
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonleader_executable_and_rooted_symlinks() {
        extern crate std;
        use crate::maps::{MappedElf, PATH_MAX, matching_file, open_remote_file, remote_mapping};
        use std::{fs, os::fd::IntoRawFd, os::unix::fs::symlink};

        std::thread::spawn(|| {
            // SAFETY: gettid(2) has no arguments.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as c_int;
            assert_ne!(tid, std::process::id() as c_int);
            let ip = nonleader_executable_and_rooted_symlinks as *const () as u64;
            let mut path = [0; PATH_MAX];
            let m = remote_mapping(tid, ip, &mut path).unwrap();
            let image = open_remote_file(tid, &m, &path[..m.path_len]).unwrap();
            let Some(task) = TaskFiles::for_tid(tid) else {
                std::eprintln!("SKIP: pidfd path ioctls unavailable, verified procfs lookup");
                return;
            };
            let exe = matching_file(task.executable().unwrap(), m.file).unwrap();
            assert_eq!(exe.as_slice(), image.as_slice());

            // Substitute a private directory for the task root to test
            // absolute symlinks without chroot or namespace privileges.
            let dir = std::env::temp_dir().join(std::format!("unwind-root-{tid}"));
            fs::create_dir(&dir).unwrap();
            let result = std::panic::catch_unwind(|| {
                let mut task = task;
                fs::create_dir(dir.join("bin")).unwrap();
                fs::write(dir.join("bin/guest"), b"guest").unwrap();
                symlink("/bin/guest", dir.join("bin/sh")).unwrap();
                task.root = Fd(fs::File::open(&dir).unwrap().into_raw_fd());
                // A failed lookup must not try the tracer's /bin/sh.
                let path = c"/proc/self/root/bin/sh";
                let prefix = b"/proc/self/root".len();
                let fd = task.open(path, prefix).unwrap();
                assert_eq!(MappedElf::map_file(fd).unwrap().as_slice(), b"guest");
                assert!(matching_file(task.open(path, prefix).unwrap(), m.file).is_none());
                fs::remove_file(dir.join("bin/guest")).unwrap();
                assert!(task.open(path, prefix).is_none());
            });
            fs::remove_dir_all(dir).unwrap();
            if let Err(e) = result {
                std::panic::resume_unwind(e);
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn regular_flag_rejects_devices_before_open() {
        extern crate std;
        let flags = FLAGS as u64 | OPENAT2_REGULAR;
        match Fd::openat2(libc::AT_FDCWD, c"/proc/self/exe", flags, 0) {
            Ok(_) => {
                if Fd::open(c"/dev/null").is_some() {
                    // qemu-user can leave OPENAT2_REGULAR in place while still
                    // accepting device nodes, so the contract cannot be checked.
                    std::eprintln!("SKIP: OPENAT2_REGULAR device rejection not emulated");
                }
            }
            Err(libc::ENOSYS | libc::EINVAL | libc::EPERM) => {
                assert!(Fd::open(c"/proc/self/exe").is_some())
            }
            Err(code) => panic!("unexpected openat2 error {code}"),
        }
    }

    #[test]
    fn openat2_flag_unsupported_requires_kernel_reachability() {
        assert!(openat2_plain_proves_flag_unsupported(Ok(())));
        assert!(openat2_plain_proves_flag_unsupported(Err(libc::ENOENT)));
        assert!(openat2_plain_proves_flag_unsupported(Err(libc::EACCES)));
        assert!(!openat2_plain_proves_flag_unsupported(Err(libc::ENOSYS)));
        assert!(!openat2_plain_proves_flag_unsupported(Err(libc::EINVAL)));
        assert!(!openat2_plain_proves_flag_unsupported(Err(libc::EPERM)));
    }
}
