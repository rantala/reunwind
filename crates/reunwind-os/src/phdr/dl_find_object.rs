// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Local lookup without the loader lock or a pathname to the original file.

use super::{ObjectSegment, live};

pub(super) fn find_segment(ip: u64) -> Option<ObjectSegment> {
    #[cfg(target_env = "gnu")]
    if let Some(found) = glibc_lookup(ip) {
        return Some(found);
    }
    live::find(ip)
}

#[cfg(target_env = "gnu")]
fn glibc_lookup(ip: u64) -> Option<ObjectSegment> {
    // glibc <dlfcn.h>, struct dl_find_object and x86-64/aarch64 <bits/dl_find_object.h>.
    // Neither EH_DBASE nor EH_COUNT is present. Newer glibc uses one reserved
    // slot for SFrame. Only read the fields documented for DWARF.
    #[repr(C)]
    #[derive(Default)]
    struct Object {
        flags: u64,
        start: u64,
        end: u64,
        link_map: u64,
        eh_frame: u64,
        reserved: [u64; 7],
    }
    type Lookup = unsafe extern "C" fn(*const core::ffi::c_void, *mut Object) -> core::ffi::c_int;
    let addr: usize;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Load the GOT slot without dlsym or lazy binding (AMD64 psABI
    // §3.5.2). An unresolved STB_WEAK reference is zero (gABI Ch. 4).
    // `@GOTPCREL` emits `R_X86_64_GLOB_DAT`, which is resolved eagerly in shared
    // objects and PIEs, and `libunwind.so.11` enforces `-z now`. Static non-PIE
    // consumers linking `libunwind.a` without `-z now` must not introduce a
    // lazy canonical PLT stub for `_dl_find_object`.
    unsafe {
        core::arch::asm!(
            ".weak _dl_find_object",
            ".type _dl_find_object, @function",
            "mov {addr}, qword ptr [rip + _dl_find_object@GOTPCREL]",
            addr = out(reg) addr,
            options(nostack, preserves_flags, pure, readonly),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Load the GOT slot without dlsym or lazy binding (AAELF64 §4.6.6).
    // An unresolved STB_WEAK reference is zero (System V gABI Ch. 4).
    // `:got:`/`:got_lo12:` emits `R_AARCH64_GLOB_DAT`, resolved eagerly in
    // shared objects and PIEs (avoiding lazy PLT stubs for static non-PIE
    // consumers linking `libunwind.a` without `-z now`).
    unsafe {
        core::arch::asm!(
            ".weak _dl_find_object",
            ".type _dl_find_object, @function",
            "adrp {addr}, :got:_dl_find_object",
            "ldr {addr}, [{addr}, :got_lo12:_dl_find_object]",
            addr = out(reg) addr,
            options(nostack, preserves_flags, pure, readonly),
        );
    }
    if addr == 0 {
        return None;
    }
    // SAFETY: The resolved function has the <dlfcn.h> signature above.
    let lookup = unsafe { core::mem::transmute::<usize, Lookup>(addr) };
    let mut object = Object::default();
    // SAFETY: The GNU C Library manual, Dynamic Linker Introspection, marks
    // _dl_find_object AS-Safe. It accepts arbitrary addresses and an output
    // object. Concurrent dlclose is possible, so probe all returned addresses.
    if unsafe { lookup(ip as *const _, &mut object) } != 0
        || !(object.start..object.end).contains(&object.eh_frame)
        || object.eh_frame == 0
    {
        return None;
    }
    // dlfo_map_end bounds the object, including sections after the
    // search table. LSB Core 5.0 §10.6.2 limits the index to the actual
    // PT_GNU_EH_FRAME segment. Check the loader's header address too.
    let segment = live::from_headers(ip, object.start, object.end, None)?;
    if segment.vaddr != object.eh_frame || segment.end_ip > object.end {
        return None;
    }
    Some(segment)
}

#[cfg(all(test, target_env = "gnu"))]
mod tests {
    extern crate std;
    use super::*;
    use crate::phdr::{DlPhdrInfo, find_eh_frame_hdr_for_ip_with};
    use core::ffi::{c_int, c_void};
    use std::{ffi::CString, fs, os::unix::ffi::OsStrExt, path::PathBuf, process::Command};

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type Callback = unsafe extern "C" fn(*mut c_void, usize, *mut c_void) -> c_int;

    // SAFETY: The hook receives the synchronous iterator callback and its context.
    unsafe extern "C" fn custom(cb: Option<Callback>, data: *mut c_void) -> c_int {
        // SAFETY: dl_iterate_phdr(3) supplies a live record and our tuple.
        unsafe extern "C" fn forward(info: *mut DlPhdrInfo, len: usize, ctx: *mut c_void) -> c_int {
            // SAFETY: The tuple stays live until the iterator returns.
            let (cb, data) = unsafe { *ctx.cast::<(Callback, *mut c_void)>() };
            // SAFETY: Forward the unmodified record, size and original context.
            unsafe { cb(info.cast(), len, data) }
        }
        let Some(cb) = cb else {
            return 0;
        };
        let mut ctx = (cb, data);
        // SAFETY: forward uses the context only during this call.
        unsafe { libc::dl_iterate_phdr(Some(forward), (&raw mut ctx).cast()) }
    }

    #[test]
    fn eh_hdr_long_stops_at_the_same_entry_on_all_paths() {
        let temp = Command::new("mktemp").arg("-d").output().unwrap();
        assert!(temp.status.success());
        let temp = TempDir(PathBuf::from(std::ffi::OsStr::from_bytes(
            temp.stdout.strip_suffix(b"\n").unwrap(),
        )));
        let dir = &temp.0;
        let path = dir.join("long.so");
        fs::write(
            dir.join("sample.c"),
            concat!(
                "/* SPDX-License-Identifier: MIT OR Apache-2.0 */\n",
                "/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */\n",
                "int sample(void) { return 7; }\n"
            ),
        )
        .unwrap();
        assert!(
            Command::new("cc")
                .current_dir(dir)
                .args([
                    "-shared",
                    "-fPIC",
                    "-fasynchronous-unwind-tables",
                    "-Wl,--eh-frame-hdr,-z,separate-code",
                    "sample.c",
                    "-o",
                    "long.so"
                ])
                .status()
                .unwrap()
                .success()
        );
        let mut bytes = fs::read(&path).unwrap();
        let elf = reunwind_elf::Elf64File::parse(&bytes).unwrap();
        let range = elf.eh_frame_hdr_range().unwrap();
        // gABI Ch. 5, Elf64_Phdr. Even a p_memsz that overflows the
        // object cannot extend or hide the file-backed search table.
        let ph = elf
            .program_headers()
            .position(|ph| ph.p_type == reunwind_elf::PT_GNU_EH_FRAME)
            .unwrap();
        let memsz = elf.header().e_phoff as usize + ph * reunwind_elf::ELF64_PHDR_SIZE + 40;
        bytes[memsz..memsz + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        // eh-hdr-long: LSB Core 5.0 §10.6.2, pcrel sdata4, udata4 count,
        // datarel sdata4 pairs. Leave the records after the header intact.
        let at = range.file_offset as usize;
        assert_eq!(&bytes[at..at + 4], &[1, 0x1b, 3, 0x3b]);
        let count = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        assert_eq!(12 + 8 * u64::from(count), range.size);
        bytes[at + 8..at + 12].copy_from_slice(&(count + 4).to_le_bytes());
        fs::write(&path, bytes).unwrap();
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: The fixture is our own DSO with a terminated pathname.
        let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW) };
        assert!(!handle.is_null());
        // SAFETY: handle stays open for all the lookups below.
        let ip = unsafe { libc::dlsym(handle, c"sample".as_ptr()) } as u64;
        assert_ne!(ip, 0);
        let before = crate::local_dwarf::find_proc_fde(ip).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(crate::local_dwarf::find_proc_fde(ip).unwrap(), before);
        // SAFETY: custom forwards to dl_iterate_phdr.
        let expected = unsafe { find_eh_frame_hdr_for_ip_with(ip, Some(custom)) }.unwrap();
        assert_eq!(expected.fde_count, u64::from(count));
        assert_eq!(
            live::find(ip).and_then(crate::phdr::parse_eh_frame_segment),
            Some(expected)
        );
        // SAFETY: Probe the optional glibc symbol with a static C string.
        if !unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"_dl_find_object".as_ptr()) }.is_null() {
            assert_eq!(
                glibc_lookup(ip).and_then(crate::phdr::parse_eh_frame_segment),
                Some(expected)
            );
        }
        // SAFETY: No remaining lookup uses the fixture.
        unsafe { libc::dlclose(handle) };
    }
}
