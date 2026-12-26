// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]
#![cfg(target_os = "linux")]

use reunwind_os_linux::maps::{
    PATH_MAX, SELF_EXE_PATH, find_mapping_for_ip, open_mapping_file, parse_maps_line,
};
use std::fs;

#[test]
fn file_identity_includes_both_device_components_and_inode() {
    let path = SELF_EXE_PATH.to_bytes_with_nul();
    let ip = file_identity_includes_both_device_components_and_inode as *const () as u64;
    let mut mapping = find_mapping_for_ip(-1, ip, &mut [0; PATH_MAX]).unwrap();
    // Use an absent pid to rule out retries via map_files.
    assert!(open_mapping_file(i32::MAX, &mapping, path).is_some());

    // proc_pid_maps(5): change one digit of the major, minor or inode
    // field at a time. Take the identity from maps, since stat(2) can
    // report a different device for the same file on Btrfs.
    let maps = fs::read("/proc/self/maps").unwrap();
    let line = maps
        .split(|&b| b == b'\n')
        .find(|line| parse_maps_line(line).is_some_and(|m| m.start == mapping.segbase))
        .unwrap();
    let mut fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .skip(3);
    let device = fields.next().unwrap();
    let inode = fields.next().unwrap();
    let colon = device.iter().position(|&b| b == b':').unwrap();
    let original = [device, b" ", inode].concat();
    for index in [colon - 1, device.len() - 1, original.len() - 1] {
        let mut changed = original.clone();
        changed[index] = if changed[index] == b'1' { b'2' } else { b'1' };
        let row = [b"1-2 r-xp 0 ".as_slice(), &changed].concat();
        mapping.file = parse_maps_line(&row).unwrap().file;
        assert!(open_mapping_file(i32::MAX, &mapping, path).is_none());
    }
}

#[cfg(target_arch = "x86_64")]
use reunwind_elf::{GnuDebugLink, gnu_debuglink_crc32};
#[cfg(target_arch = "x86_64")]
use reunwind_os_linux::maps::{
    MappedElf, RemoteImageCache, open_debuglink_elf, open_remote_file, remote_image,
    remote_mapping, with_local_image,
};
#[cfg(target_arch = "x86_64")]
use std::{
    ffi::{CString, OsStr},
    fs::File,
    os::unix::{ffi::OsStrExt, fs::FileExt, process::ExitStatusExt},
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}

#[cfg(target_arch = "x86_64")]
fn image_dir() -> std::path::PathBuf {
    // mktemp creates a unique directory even if an earlier run died before cleanup.
    let tmp = Command::new("mktemp")
        .args(["-d", "-t", "unwind-image.XXXXXXXX"])
        .output()
        .unwrap();
    assert!(tmp.status.success());
    std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
        tmp.stdout.strip_suffix(b"\n").unwrap(),
    ))
}

#[cfg(target_arch = "x86_64")]
#[test]
fn skip_fifo_without_a_writer_for_images_and_debug_links() {
    let dir = image_dir();
    let fifo = dir.join("sample.debug");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    // GDB Manual §18.3: skip the FIFO next to the executable and try .debug/.
    fs::create_dir(dir.join(".debug")).unwrap();
    let contents = fs::read("/bin/sh").unwrap();
    fs::write(dir.join(".debug/sample.debug"), &contents).unwrap();
    let binary = dir.join("sample");
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is a live NUL-terminated filename.
        assert!(unsafe { MappedElf::open_cstr(path.as_ptr()) }.is_none());
        let link = GnuDebugLink {
            filename: b"sample.debug",
            crc32: gnu_debuglink_crc32(&contents),
        };
        let debug = open_debuglink_elf(binary.as_os_str().as_bytes(), link).unwrap();
        assert_eq!(debug.as_slice(), contents);
        tx.send(()).unwrap();
    });
    let result = rx.recv_timeout(Duration::from_secs(5));
    fs::remove_dir_all(dir).unwrap();
    result.expect("image or debuginfo lookup stalled on a FIFO");
    worker.join().unwrap();
}

#[cfg(target_arch = "x86_64")]
#[test]
fn rooted_miss_preserves_a_literal_escape_for_the_unrooted_retry() {
    let dir = image_dir();
    let literal = dir.join(r"sample\012.so");
    fs::copy("/bin/sh", &literal).unwrap();
    fs::copy("/bin/ls", dir.join("sample\n.so")).unwrap();
    let path = CString::new(literal.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is a NUL-terminated filename.
    let original = unsafe { MappedElf::open_cstr(path.as_ptr()) }.unwrap();
    let ip = original.as_slice().as_ptr() as u64;
    let mapping = find_mapping_for_ip(-1, ip, &mut [0; PATH_MAX]).unwrap();
    let prefix = b"/proc/2147483647/root";
    let rooted = [prefix.as_slice(), path.as_bytes_with_nul()].concat();
    // An absent process also rules out a map_files fallback.
    assert!(open_mapping_file(i32::MAX, &mapping, &rooted).is_none());
    let file = open_mapping_file(i32::MAX, &mapping, &rooted[prefix.len()..]).unwrap();
    assert_eq!(file.as_slice(), original.as_slice());
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_arch = "x86_64")]
#[test]
fn newline_names_from_the_ioctl_and_the_text_agree() {
    let dir = image_dir();
    let raw = dir.join("a\nb\n.so").into_os_string().into_encoded_bytes();
    let escaped = dir
        .join(r"a\012b\012.so")
        .into_os_string()
        .into_encoded_bytes();
    let name = std::path::Path::new(OsStr::from_bytes(&raw));
    fs::copy("/bin/sh", name).unwrap();
    // A different file at the displayed spelling must never be opened.
    fs::copy("/bin/ls", OsStr::from_bytes(&escaped)).unwrap();
    let path = CString::new(raw.as_slice()).unwrap();
    // SAFETY: path is a NUL-terminated filename.
    let original = unsafe { MappedElf::open_cstr(path.as_ptr()) }.unwrap();
    let ip = original.as_slice().as_ptr() as u64;
    let pid = i32::try_from(std::process::id()).unwrap();
    let expected = find_mapping_for_ip(pid, ip, &mut []).unwrap();
    let mut raw_names = 0;
    // Cover no buffer, a prefix, the raw name and the escaped name, each with and without
    // room for the terminator. proc_pid_maps(5) escapes a newline, PROCMAP_QUERY
    // (Linux UAPI linux/fs.h) does not and fails with ENAMETOOLONG.
    let sizes = [raw.len(), escaped.len()].map(|len| [len, len + 1]);
    for size in [0, 1, 8]
        .into_iter()
        .chain(sizes.into_iter().flatten())
        .chain([PATH_MAX])
    {
        let mut buffers = [vec![0xff; size], vec![0xff; size]];
        let [query, text] = &mut buffers;
        let maps = [
            remote_mapping(pid, ip, query).unwrap(),
            find_mapping_for_ip(pid, ip, text).unwrap(),
        ];
        for (i, (m, path)) in maps.iter().zip(&buffers).enumerate() {
            assert_eq!(
                (m.file, m.segbase, m.end, m.mapoff, m.executable),
                (
                    expected.file,
                    expected.segbase,
                    expected.end,
                    expected.mapoff,
                    expected.executable
                )
            );
            if m.path_truncated {
                assert!(size <= escaped.len());
                assert_eq!(path[..m.path_len], escaped[..m.path_len]);
                assert!(open_remote_file(pid, m, &path[..m.path_len]).is_none());
                continue;
            }
            let spelling = &path[..m.path_len];
            if spelling == raw {
                assert_eq!(i, 0);
                raw_names += 1;
            } else {
                assert_eq!(spelling, escaped);
            }
            assert_eq!(path[m.path_len], 0);
            for file in [
                open_mapping_file(pid, m, path),
                open_remote_file(pid, m, spelling),
            ] {
                assert_eq!(file.unwrap().as_slice(), original.as_slice());
            }
        }
    }
    // Without the ioctl both lookups read the text.
    assert!(matches!(raw_names, 0 | 4), "{raw_names}");
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_arch = "x86_64")]
#[test]
fn local_lookup_rejects_replacements_even_at_the_deleted_spelling() {
    let dir = image_dir();
    let name = dir.join("sample");
    fs::copy("/bin/sh", &name).unwrap();
    let path = CString::new(name.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is a NUL-terminated string, and the original stays mapped below.
    let original = unsafe { MappedElf::open_cstr(path.as_ptr()) }.unwrap();
    let ip = original.as_slice().as_ptr() as u64;
    let lookup = || {
        with_local_image(ip, |path, image, mapping, _| {
            assert_eq!(path.len(), mapping.path_len);
            assert_eq!(image.as_slice(), original.as_slice());
            Some((mapping.segbase, mapping.end))
        })
    };
    let (start, end) = lookup().unwrap();
    fs::remove_file(&name).unwrap();
    fs::copy("/bin/ls", &name).unwrap();
    fs::copy("/bin/ls", dir.join("sample (deleted)")).unwrap();
    // proc_pid_map_files(5) may require privileges to reopen an unlinked file.
    let result = lookup();
    if File::open(format!("/proc/self/map_files/{start:x}-{end:x}")).is_ok() {
        assert_eq!(result, Ok((start, end)));
    } else if let Err(error) = result {
        // A small original can still be recovered from memory. The lookup
        // closure checks its bytes on every success.
        assert_eq!(error, reunwind_core::UnwindError::NoInfo);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_arch = "x86_64")]
#[test]
fn stopped_child_images() {
    let dir = image_dir();
    let exe = dir.join("sh \t\n\\ell");
    let so = dir.join("sample.so");
    let source = dir.join("sample.c");
    fs::write(&source, "int sample(void) { return 42; }").unwrap();
    assert!(
        Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(source)
            .arg("-o")
            .arg(&so)
            .status()
            .unwrap()
            .success()
    );
    fs::copy("/bin/sh", &exe).unwrap();
    let mut child = Command::new(&exe)
        .env("LD_PRELOAD", &so)
        .args(["-c", "kill -STOP $$"])
        .spawn()
        .unwrap();
    let pid = child.id() as i32;
    let result = std::panic::catch_unwind(|| {
        let mut status = 0;
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            // SAFETY: waitpid(2) writes status for this child. WNOHANG | WUNTRACED
            // reports a stopped child without blocking the test's cleanup.
            match unsafe { waitpid(pid, &mut status, 1 | 2) } {
                n if n == pid => break,
                -1 if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                0 => {
                    assert!(Instant::now() < until, "child did not stop");
                    std::thread::sleep(Duration::from_millis(5));
                }
                n => panic!("waitpid returned {n}"),
            }
        }
        assert!(ExitStatus::from_raw(status).stopped_signal().is_some());
        let maps = fs::read(format!("/proc/{pid}/maps")).unwrap();
        let executable = |path: &[u8]| {
            maps.split(|&b| b == b'\n')
                .filter_map(parse_maps_line)
                .find(|m| m.executable && m.path == path)
                .unwrap()
                .start
        };
        let displayed = exe.to_str().unwrap().replace('\n', r"\012");
        let ip = executable(displayed.as_bytes());
        let unnamed = remote_mapping(pid, ip, &mut []).unwrap();
        assert!(unnamed.path_truncated && unnamed.path_len == 0);
        let mut prefix = [0; 8];
        let short = remote_mapping(pid, ip, &mut prefix).unwrap();
        assert!(short.path_truncated);
        assert_eq!(
            &prefix[..short.path_len],
            &displayed.as_bytes()[..short.path_len]
        );
        let mut path = [0; PATH_MAX];
        let (original, exe_map) = remote_image(pid, ip, &mut path, |_, _| false).unwrap();
        assert!(open_remote_file(pid, &exe_map, displayed.as_bytes()).is_some());
        let dso_ip = executable(so.as_os_str().as_encoded_bytes());
        let (dso, m) = remote_image(pid, dso_ip, &mut path, |_, _| false).unwrap();
        let original_dso = fs::read(&so).unwrap();
        fs::remove_file(&so).unwrap();
        fs::copy("/bin/ls", &so).unwrap();
        // map_files can be denied on an unprivileged kernel. Never accept the replacement.
        let map_file = format!("/proc/{pid}/map_files/{:x}-{:x}", m.segbase, m.end);
        let fresh = remote_image(pid, dso_ip, &mut path, |_, _| false);
        if File::open(map_file).is_ok() {
            assert_eq!(fresh.unwrap().0.as_slice(), original_dso);
        } else {
            assert!(matches!(fresh, Err(reunwind_core::UnwindError::NoInfo)));
        }

        let cache = RemoteImageCache::default();
        let pointers = [original.as_slice().as_ptr(), dso.as_slice().as_ptr()];
        cache.remember(exe_map.file, original);
        cache.remember(m.file, dso);
        for (i, addr) in [ip, dso_ip, ip, dso_ip].into_iter().enumerate() {
            let (image, mapping, reusable) =
                cache.image(pid, addr, &mut path, |_, _| false).unwrap();
            assert!(reusable);
            assert_eq!(image.as_slice().as_ptr(), pointers[i % 2]);
            if addr == dso_ip {
                assert_eq!(image.as_slice(), original_dso);
            }
            cache.remember(mapping.file, image);
        }
        fs::remove_file(&exe).unwrap();
        fs::copy("/bin/ls", &exe).unwrap();
        let (deleted, m) = remote_image(pid, ip, &mut path, |_, _| false).unwrap();
        assert!(path[..m.path_len].ends_with(b" (deleted)"));
        assert_eq!(fs::read("/bin/sh").unwrap(), deleted.as_slice());
        let vdso = executable(b"[vdso]");
        let mem = File::open(format!("/proc/{pid}/mem")).unwrap();
        let (image, m) =
            remote_image(pid, vdso, &mut path, |a, b| mem.read_exact_at(b, a).is_ok()).unwrap();
        let mut expected = vec![0; usize::try_from(m.end - vdso).unwrap()];
        mem.read_exact_at(&mut expected, vdso).unwrap();
        assert_eq!(image.as_slice(), expected);
        assert_eq!(&path[..m.path_len], b"[vdso]");
        assert_eq!(m.mapoff, 0);
        // Anonymous mappings share a zero inode, so an unavailable accessor
        // still fails after an attempted insertion of the earlier snapshot.
        cache.remember(m.file, image);
        assert!(cache.image(pid, vdso, &mut path, |_, _| false).is_err());
        assert!(
            remote_image(pid, vdso, &mut path, |_, b| {
                b.fill(0);
                true
            })
            .is_err()
        );
    });
    let _ = child.kill();
    child.wait().unwrap();
    fs::remove_dir_all(dir).unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn remapping_the_same_address_invalidates_a_cached_image() {
    use std::os::fd::AsRawFd;

    let cache = RemoteImageCache::<MappedElf>::default();
    let mut path = [0; PATH_MAX];
    let mut addr = std::ptr::null_mut::<std::ffi::c_void>();
    let mut previous = None;
    // SAFETY: sysconf(3) with the process page size selector takes no pointers.
    let len = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    for filename in ["/bin/sh", "/proc/self/exe"] {
        let file = File::open(filename).unwrap();
        let flags = if addr.is_null() { 0 } else { libc::MAP_FIXED };
        // SAFETY: The first mmap allocates a page. Only that page, owned
        // exclusively by this test, is replaced on the second iteration.
        addr = unsafe {
            libc::mmap(
                addr,
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE | flags,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED);
        let (image, mapping, reusable) = cache
            .image(std::process::id() as i32, addr as u64, &mut path, |_, _| {
                false
            })
            .unwrap();
        assert!(reusable);
        assert_ne!(Some(mapping.file), previous);
        assert_eq!(image.as_slice(), fs::read(filename).unwrap());
        previous = Some(mapping.file);
        cache.remember(mapping.file, image);
    }
    // SAFETY: Release the one remaining page allocated above.
    assert_eq!(unsafe { libc::munmap(addr, len) }, 0);
}
