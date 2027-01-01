// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::*;
use crate::abi::{UnwAccessors, UnwAddrSpace};
use reunwind_core::UnwDynRemoteTableInfo;

unsafe extern "C" fn read_elf32_word(
    _space: UnwAddrSpacePtr<1, u32>,
    addr: u32,
    word: *mut u32,
    _write: c_int,
    _arg: *mut c_void,
) -> c_int {
    let memory = match addr {
        0x1000..0x1008 => SliceMemory::new(0x1000, &[0, 0x30, 0, 0, 0x20, 0x30, 0, 0]),
        // DWARF 5 §6.4 and LSB Core 5.0 §10.5, 32-bit CIE and pcrel/sdata4 FDE.
        0x2000..0x2034 => SliceMemory::new(
            0x2000,
            &[
                16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 8, 1, 0x1b, 0x0c, 4, 4, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0x24, 0, 0, 0, 0xd8, 0xff, 0xff, 0xff,
                0x40, 0, 0, 0, 0, 0x88, 1, 0,
            ],
        ),
        _ => return UnwindError::Invalid.to_c_return(),
    };
    match memory.read_u32(u64::from(addr)) {
        Ok(value) => {
            // SAFETY: AccessorMemory supplies a valid writable target word.
            unsafe { word.write(value) };
            0
        }
        Err(error) => error.to_c_return(),
    }
}

#[test]
fn remote_elf32_table_wraps_the_relative_ip_and_fde_address() {
    // LSB Core 5.0 §10.6.2: a data-relative table entry. Both addresses
    // wrap when the signed offsets are added to the 32-bit segment base.
    let mut accessors = UnwAccessors::empty();
    accessors.access_mem = Some(read_elf32_word);
    static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
    let mut space = UnwAddrSpace::new_remote(accessors, reunwind_core::ByteOrder::Little, &CACHE);
    let mut di = reunwind_core::UnwDynInfo {
        next: core::ptr::null_mut(),
        prev: core::ptr::null_mut(),
        start_ip: 0x2000,
        end_ip: 0x2040,
        gp: 0,
        format: UnwDynInfoFormat::RemoteTable as c_int,
        pad: 0,
        u: UnwDynInfoUnion {
            rti: UnwDynRemoteTableInfo {
                name_ptr: 0,
                segbase: 0xffff_f000,
                table_len: 2,
                table_data: 0x1000,
            },
        },
    };
    let mut result = core::mem::MaybeUninit::uninit();
    // SAFETY: The address space, table, and output slot remain valid for the call.
    let status = unsafe {
        dwarf_search_unwind_table(
            &mut space,
            0x2010,
            &mut di,
            result.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, 0);
    // SAFETY: The lookup succeeded and initialized the whole descriptor.
    let pi = unsafe { result.assume_init() };
    assert_eq!(
        (pi.start_ip, pi.end_ip, pi.unwind_info as usize),
        (0x2000, 0x2040, 0x2020)
    );
}

#[test]
fn host_mapped_debug_frame_keeps_target_byte_order_on_reparse() {
    // DWARF 5 §6.4 and §7.3.1: DWARF32 records with eight-byte target addresses.
    // The FDE's CIE pointer is a section offset. Both records occupy host memory.
    let section: [u8; 40] = [
        0, 0, 0, 12, 0xff, 0xff, 0xff, 0xff, 1, 0, 1, 0x78, 14, 0x0c, 15, 32, 0, 0, 0, 20, 0, 0, 0,
        0, 0, 0, 0, 1, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 16,
    ];
    let start = 0x1_0000_1000;
    static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
    let mut space = UnwAddrSpace::<1>::new_remote(UnwAccessors::empty(), ByteOrder::Big, &CACHE);
    let mut di = UnwDynInfo {
        next: core::ptr::null_mut(),
        prev: core::ptr::null_mut(),
        start_ip: start,
        end_ip: start + 16,
        gp: 0,
        format: UnwDynInfoFormat::Table as c_int,
        pad: 0,
        u: UnwDynInfoUnion {
            ti: UnwDynTableInfo {
                name_ptr: 0,
                segbase: 0,
                table_len: section.len() as u64,
                table_data: section.as_ptr().cast_mut().cast(),
            },
        },
    };
    let mut result = core::mem::MaybeUninit::uninit();
    // SAFETY: The host image remains readable and unmodified for both lookups.
    unsafe {
        let rc = dwarf_search_unwind_table(
            &mut space,
            start,
            &mut di,
            result.as_mut_ptr(),
            1,
            core::ptr::null_mut(),
        );
        assert_eq!(rc, 0);
        let pi = result.assume_init();
        assert_eq!((pi.start_ip, pi.end_ip), (start, start + 16));
        assert_eq!(pi.unwind_info_size as usize, section.len());
        let range = eval_proc_info_fde(&mut space, core::ptr::null_mut(), &pi, |mem, fde, _| {
            assert_eq!(mem.byte_order(), ByteOrder::Big);
            Ok((fde.start_ip, fde.end_ip))
        });
        assert_eq!(range, Ok((start, start + 16)));
    }
}

#[cfg(not(miri))]
#[test]
fn host_memory_local_cache_clamps_to_page_boundary() {
    use core::ffi::{c_int, c_long, c_void};
    use reunwind_core::MemoryAccess;

    use reunwind_os::mmap_pool;

    // PROT_NONE is 0 on Linux and FreeBSD. <unistd.h> gives _SC_PAGESIZE.
    const PROT_NONE: c_int = 0;
    const SC_PAGESIZE: c_int = if cfg!(target_os = "freebsd") { 47 } else { 30 };
    unsafe extern "C" {
        fn sysconf(name: c_int) -> c_long;
        fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    }

    // SAFETY: sysconf accepts the page size selector.
    let page = usize::try_from(unsafe { sysconf(SC_PAGESIZE) }).expect("positive page size");
    // Use the OS layer's libc::mmap so off_t has the target ABI's width.
    let base = mmap_pool::alloc_bytes(page * 2).expect("two anonymous pages");
    // SAFETY: The second page belongs exclusively to this mapping.
    unsafe { assert_eq!(mprotect(base.add(page).cast(), page, PROT_NONE), 0) };

    let tail_len = 96usize;
    let tail_start = base as usize + page - tail_len;
    // SAFETY: The first page is mapped read/write.
    unsafe {
        for i in 0..tail_len {
            base.add(page - tail_len + i)
                .write((i as u8).wrapping_mul(7).wrapping_add(3));
        }
    }

    let mem = HostMemory::new(ByteOrder::Little);
    // Sequential byte reads cross a 64-byte cache line and stop cleanly at the
    // end of the readable page without faulting on the adjacent guard page.
    for i in 0..tail_len {
        let expected = (i as u8).wrapping_mul(7).wrapping_add(3);
        assert_eq!(mem.read_u8((tail_start + i) as u64), Ok(expected));
    }
    // Larger reads straddling the 64-byte threshold succeed inside the page.
    let mut wide = [0u8; 80];
    assert_eq!(mem.read_bytes(tail_start as u64, &mut wide), Ok(()));
    for (i, &byte) in wide.iter().enumerate() {
        assert_eq!(byte, (i as u8).wrapping_mul(7).wrapping_add(3));
    }
    // Reads reaching into the PROT_NONE guard page fail cleanly.
    let guard = (base as usize + page) as u64;
    assert_eq!(mem.read_u8(guard), Err(UnwindError::Invalid));
    assert_eq!(mem.read_u64(guard - 4), Err(UnwindError::Invalid));

    // SAFETY: Unmaps the exact two-page range created above.
    unsafe { mmap_pool::free_bytes(base, page * 2) };
}

// Simulate the other local DSO's registry. Its address and generation are
// read through the kernel, so this fixture requires a native Linux process.
#[cfg(not(miri))]
mod iteration {
    use super::*;
    use reunwind_core::UnwDynInfoList;

    #[cfg(target_pointer_width = "32")]
    type Word = u32;
    #[cfg(target_pointer_width = "64")]
    type Word = u64;
    type Space = UnwAddrSpacePtr<1, Word>;

    #[derive(Clone, Copy)]
    enum Change {
        RegisterDuringLookup,
        ReadError(Word, bool),
        CancelInRow(usize, c_int),
        // libunwind's writer (version 0) advances the generation, then
        // changes a link. Each lookup starts between the two steps. The
        // first registration is complete when the provider runs, and is
        // cancelled in row one. The second is unlinked in row one.
        LinkDuringLookup,
        UnlinkInRow,
    }

    struct Fixture {
        list: UnwDynInfoList<Word>,
        entry: reunwind_core::UnwDynInfo<Word>,
        change: Change,
        calls: usize,
        releases: usize,
    }

    // SAFETY: All accessors receive the live fixture as their argument.
    unsafe extern "C" fn list(_: Space, out: *mut Word, arg: *mut c_void) -> c_int {
        // SAFETY: The caller provides a writable target word.
        unsafe { out.write((&raw mut (*arg.cast::<Fixture>()).list).addr() as Word) };
        0
    }

    // SAFETY: The fixture is exclusive and pi is writable for this callback.
    unsafe extern "C" fn find(
        _: Space,
        _: Word,
        pi: *mut UnwProcInfo<Word>,
        _: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The test passes a live fixture and procedure descriptor.
        unsafe {
            let f = &mut *arg.cast::<Fixture>();
            if matches!(f.change, Change::RegisterDuringLookup) {
                f.list.first = &raw mut f.entry;
                f.list.generation += 2;
            }
            if matches!(f.change, Change::LinkDuringLookup) {
                f.list.first = &raw mut f.entry;
            }
            (*pi).format = UnwDynInfoFormat::RemoteTable as c_int;
            (*pi).unwind_info = 0x2020 as *mut c_void;
        }
        0
    }

    // SAFETY: arg points to the fixture until iteration has returned.
    unsafe extern "C" fn put(_: Space, _: *mut UnwProcInfo<Word>, arg: *mut c_void) {
        // SAFETY: The test grants the callback exclusive access.
        unsafe { (*arg.cast::<Fixture>()).releases += 1 };
    }

    // SAFETY: The test supplies the fixture and a writable target word.
    unsafe extern "C" fn read(
        _: Space,
        addr: Word,
        out: *mut Word,
        _: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The callback has exclusive access to the fixture.
        let f = unsafe { &mut *arg.cast::<Fixture>() };
        if let Change::ReadError(at, cancel) = f.change
            && addr == at
        {
            if cancel {
                f.list.first = core::ptr::null_mut();
                f.list.generation += 2;
            }
            return UnwindError::Invalid.to_c_return();
        }
        // LSB Core 5.0 §10.6.1 and DWARF 5 §6.4.2. The first advance
        // ends row one. The second row's expression payload starts on a
        // separate word so only the saved-state copy reads it.
        const FRAME: [u8; 72] = [
            16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 8, 1, 0x1b, 0x0c, 4, 4, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 36, 0, 0, 0, 0x24, 0, 0, 0, 0xd8, 0xff, 0xff, 0xff, 0x40, 0, 0,
            0, 0, 0x44, 0, 0, 0, 0, 0, 0, 0x0e, 8, 0, 0, 0, 0x10, 8, 8, 0x30, 0x96, 0x96, 0x96,
            0x96, 0x96, 0x96, 0x96,
        ];
        let mut bytes = [0; size_of::<Word>()];
        #[cfg(target_pointer_width = "32")]
        let addr = u64::from(addr);
        if SliceMemory::new(0x2000, &FRAME)
            .read_bytes(addr, &mut bytes)
            .is_err()
        {
            return UnwindError::Invalid.to_c_return();
        }
        // SAFETY: AccessorMemory provided one writable target word.
        unsafe { out.write(Word::from_le_bytes(bytes)) };
        0
    }

    // SAFETY: The test passes the exclusive fixture as its token.
    unsafe extern "C" fn visit(
        token: *mut c_void,
        _: *mut c_void,
        _: usize,
        _: Word,
        _: Word,
    ) -> c_int {
        // SAFETY: No other callback runs during this mutation.
        let f = unsafe { &mut *token.cast::<Fixture>() };
        f.calls += 1;
        if let Change::CancelInRow(row, stop) = f.change
            && row == f.calls
        {
            f.list.first = core::ptr::null_mut();
            f.list.generation += 2;
            return stop;
        }
        if matches!(f.change, Change::LinkDuringLookup | Change::UnlinkInRow) && f.calls == 1 {
            f.list.first = core::ptr::null_mut();
            f.list.generation += u32::from(matches!(f.change, Change::LinkDuringLookup));
        }
        0
    }

    fn run(registered: bool, change: Change) -> (c_int, usize) {
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::new_local(
            UnwAccessors {
                get_dyn_info_list_addr: Some(list),
                find_proc_info: Some(find),
                put_unwind_info: Some(put),
                access_mem: Some(read),
                ..UnwAccessors::empty()
            },
            &CACHE,
        );
        space.byte_order = ByteOrder::Little;
        let mut f = Fixture {
            list: UnwDynInfoList {
                version: u32::from(!matches!(
                    change,
                    Change::LinkDuringLookup | Change::UnlinkInRow
                )),
                generation: 0,
                first: core::ptr::null_mut(),
            },
            // SAFETY: The descriptor only contains integers, raw pointers and a
            // union of C descriptors. Only the links and IP range are inspected.
            entry: unsafe { core::mem::zeroed() },
            change,
            calls: 0,
            releases: 0,
        };
        f.entry.start_ip = 0x2000;
        f.entry.end_ip = 0x2040;
        if registered {
            f.list.first = &raw mut f.entry;
        }
        let arg = (&raw mut f).cast();
        // SAFETY: All callbacks are synchronous and use this fixture.
        let rc = unsafe { reg_states_iterate(&mut space, arg, 0x2000, 1, Some(visit), arg) };
        assert_eq!(f.releases, 1);
        (rc, f.calls)
    }

    #[test]
    fn membership_miss_must_be_stable_through_lookup() {
        assert_eq!(
            run(false, Change::RegisterDuringLookup),
            (UnwindError::NoInfo.to_c_return(), 0)
        );
        // Once a static lookup is confirmed, unrelated list changes are harmless.
        assert_eq!(run(false, Change::CancelInRow(1, 0)), (0, 2));
    }

    #[test]
    fn unversioned_writer_paused_between_generation_and_link() {
        let retired = (UnwindError::NoInfo.to_c_return(), 1);
        assert_eq!(run(false, Change::LinkDuringLookup), retired);
        assert_eq!(run(true, Change::UnlinkInRow), retired);
    }

    #[test]
    fn retirement_during_fde_cfi_and_expression_reads() {
        for (addr, rows) in [(0x2020, 0), (0x2038, 1), (0x2040, 1)] {
            assert_eq!(
                run(true, Change::ReadError(addr, false)),
                (UnwindError::Invalid.to_c_return(), rows)
            );
            assert_eq!(
                run(true, Change::ReadError(addr, true)),
                (UnwindError::NoInfo.to_c_return(), rows)
            );
        }
    }

    #[test]
    fn callback_stop_and_completed_walk_survive_retirement() {
        assert_eq!(
            run(true, Change::CancelInRow(1, 0)),
            (UnwindError::NoInfo.to_c_return(), 1)
        );
        assert_eq!(run(true, Change::CancelInRow(2, 0)), (0, 2));
        for stop in [42, UnwindError::StopUnwind.to_c_return()] {
            assert_eq!(run(true, Change::CancelInRow(1, stop)), (stop, 1));
        }
    }
}

mod remote_dyn_name_stop {
    use super::*;
    use crate::abi::{UnwAccessors, UnwAddrSpace};
    use crate::addr_space;
    use core::ffi::c_char;

    const LIST_ADDR: u64 = 0x1000;
    const NODE_ADDR: u64 = 0x2000;
    const CODE_START: u64 = 0x3000;
    const CODE_END: u64 = 0x3100;
    const NAME_ADDR: u64 = 0x5000;
    const NAME: &[u8; 7] = b"jit_fn\0";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StopAt {
        None,
        ListAddr,
        ListHeader,
        NameByte(usize),
        GuardRead,
    }

    struct Target {
        stop: StopAt,
        saw_name: bool,
    }

    unsafe extern "C" fn list_addr(
        _as: UnwAddrSpacePtr<1, u64>,
        out: *mut u64,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The test passes a live Target as callback argument.
        let target = unsafe { &*arg.cast::<Target>() };
        if target.stop == StopAt::ListAddr {
            return UnwindError::StopUnwind.to_c_return();
        }
        // SAFETY: `out` is writable per the callback contract.
        unsafe { out.write(LIST_ADDR) };
        0
    }

    unsafe extern "C" fn static_find_proc_info(
        _as: UnwAddrSpacePtr<1, u64>,
        ip: u64,
        pip: *mut UnwProcInfo<u64>,
        _need: c_int,
        _arg: *mut c_void,
    ) -> c_int {
        // SAFETY: `pip` is writable per the callback contract.
        unsafe {
            pip.write(UnwProcInfo {
                start_ip: ip,
                end_ip: ip + 16,
                ..UnwProcInfo::default()
            });
        }
        0
    }

    unsafe extern "C" fn static_proc_name(
        _as: UnwAddrSpacePtr<1, u64>,
        _ip: u64,
        buf: *mut c_char,
        len: usize,
        offp: *mut u64,
        _arg: *mut c_void,
    ) -> c_int {
        let fallback = b"static\0";
        assert!(len >= fallback.len());
        // SAFETY: `buf` has at least `len` writable bytes and `offp` is non-null.
        unsafe {
            core::ptr::copy_nonoverlapping(fallback.as_ptr().cast::<c_char>(), buf, fallback.len());
            if !offp.is_null() {
                offp.write(7);
            }
        }
        0
    }

    unsafe extern "C" fn read_mem(
        _as: UnwAddrSpacePtr<1, u64>,
        addr: u64,
        out: *mut u64,
        _write: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: The test passes a live Target as callback argument.
        let target = unsafe { &mut *arg.cast::<Target>() };
        match target.stop {
            StopAt::ListHeader if addr == LIST_ADDR => {
                return UnwindError::StopUnwind.to_c_return();
            }
            StopAt::GuardRead
                if target.saw_name && (addr == LIST_ADDR || addr == LIST_ADDR + 8) =>
            {
                return UnwindError::StopUnwind.to_c_return();
            }
            StopAt::NameByte(offset) if addr == NAME_ADDR + offset as u64 => {
                return UnwindError::StopUnwind.to_c_return();
            }
            _ => {}
        }
        let word = match addr {
            LIST_ADDR => (2u64 << 32) | 1,
            a if a == LIST_ADDR + 8 => NODE_ADDR,
            NODE_ADDR => 0,
            a if a == NODE_ADDR + 8 => 0,
            a if a == NODE_ADDR + 16 => CODE_START,
            a if a == NODE_ADDR + 24 => CODE_END,
            a if a == NODE_ADDR + 32 => 0x4000,
            a if a == NODE_ADDR + 40 => UnwDynInfoFormat::Dynamic as u64,
            a if a == NODE_ADDR + 48 => NAME_ADDR,
            a if a == NODE_ADDR + 56 => 0x777,
            a if a == NODE_ADDR + 64 => 2,
            a if a == NODE_ADDR + 72 => 0,
            NAME_ADDR => {
                target.saw_name = true;
                let mut bytes = [0u8; 8];
                bytes[..NAME.len()].copy_from_slice(NAME);
                u64::from_le_bytes(bytes)
            }
            _ => return UnwindError::Invalid.to_c_return(),
        };
        // SAFETY: `out` is writable per the callback contract.
        unsafe { out.write(word) };
        0
    }

    #[test]
    fn remote_dyn_proc_name_propagates_stop_unwind_without_fallback() {
        // Test byte-0 and mid-copy stops via an uncached second word spanning
        // `NAME_ADDR + 8` so AccessorMemory reads a fresh word after copying bytes.
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::<1>::new_remote(
            UnwAccessors {
                get_dyn_info_list_addr: Some(list_addr),
                find_proc_info: Some(static_find_proc_info),
                get_proc_name: Some(static_proc_name),
                access_mem: Some(read_mem),
                ..UnwAccessors::empty()
            },
            ByteOrder::Little,
            &CACHE,
        );
        for stop in [
            StopAt::ListAddr,
            StopAt::ListHeader,
            StopAt::NameByte(0),
            StopAt::GuardRead,
        ] {
            let mut target = Target {
                stop,
                saw_name: false,
            };
            let mut buf = [b'x' as c_char; 32];
            let mut off = 99u64;
            // SAFETY: Synchronous call with live space, target, and writable buffers.
            let rc = unsafe {
                addr_space::get_proc_name_by_ip(
                    &mut space,
                    CODE_START + 4,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut off,
                    (&raw mut target).cast(),
                )
            };
            assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
            assert_eq!(buf[0], 0);
            assert_eq!(off, 99);
            if matches!(stop, StopAt::ListAddr | StopAt::ListHeader) {
                let mut pi = UnwProcInfo::default();
                // SAFETY: Synchronous call with live space, target, and writable `pi`.
                let pi_rc = unsafe {
                    addr_space::get_proc_info_by_ip(
                        &mut space,
                        CODE_START + 4,
                        &mut pi,
                        (&raw mut target).cast(),
                    )
                };
                assert_eq!(pi_rc, UnwindError::StopUnwind.to_c_return());
            }
        }
        let mut target = Target {
            stop: StopAt::None,
            saw_name: false,
        };
        let mut buf = [0 as c_char; 32];
        let mut off = 99u64;
        // SAFETY: Synchronous call with live space, target, and writable buffers.
        let rc = unsafe {
            addr_space::get_proc_name_by_ip(
                &mut space,
                CODE_START + 4,
                buf.as_mut_ptr(),
                buf.len(),
                &mut off,
                (&raw mut target).cast(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(&buf[..NAME.len()], &NAME.map(|b| b as c_char));
        assert_eq!(off, 4);
    }

    #[test]
    fn remote_dyn_proc_name_mid_copy_stop_restores_empty_buffer() {
        const LONG_NAME: &[u8] = b"jit_long_symbol\0";
        unsafe extern "C" fn read_long_name(
            _as: UnwAddrSpacePtr<1, u64>,
            addr: u64,
            out: *mut u64,
            _write: c_int,
            _arg: *mut c_void,
        ) -> c_int {
            let word = match addr {
                LIST_ADDR => (2u64 << 32) | 1,
                a if a == LIST_ADDR + 8 => NODE_ADDR,
                NODE_ADDR => 0,
                a if a == NODE_ADDR + 8 => 0,
                a if a == NODE_ADDR + 16 => CODE_START,
                a if a == NODE_ADDR + 24 => CODE_END,
                a if a == NODE_ADDR + 32 => 0x4000,
                a if a == NODE_ADDR + 40 => UnwDynInfoFormat::Dynamic as u64,
                a if a == NODE_ADDR + 48 => NAME_ADDR,
                a if a == NODE_ADDR + 56 => 0x777,
                a if a == NODE_ADDR + 64 => 2,
                a if a == NODE_ADDR + 72 => 0,
                NAME_ADDR => u64::from_le_bytes(LONG_NAME[..8].try_into().unwrap()),
                a if a == NAME_ADDR + 8 => return UnwindError::StopUnwind.to_c_return(),
                _ => return UnwindError::Invalid.to_c_return(),
            };
            // SAFETY: `out` is writable per the callback contract.
            unsafe { out.write(word) };
            0
        }
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::<1>::new_remote(
            UnwAccessors {
                get_dyn_info_list_addr: Some(list_addr),
                find_proc_info: Some(static_find_proc_info),
                get_proc_name: Some(static_proc_name),
                access_mem: Some(read_long_name),
                ..UnwAccessors::empty()
            },
            ByteOrder::Little,
            &CACHE,
        );
        let mut target = Target {
            stop: StopAt::None,
            saw_name: false,
        };
        let mut buf = [b'x' as c_char; 32];
        let mut off = 99u64;
        // SAFETY: Synchronous call with live space, target, and writable buffers.
        let rc = unsafe {
            addr_space::get_proc_name_by_ip(
                &mut space,
                CODE_START + 4,
                buf.as_mut_ptr(),
                buf.len(),
                &mut off,
                (&raw mut target).cast(),
            )
        };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        assert_eq!(buf[0], 0);
        assert_eq!(off, 99);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls process_vm_readv via HostMemory")]
    fn local_dyn_guard_distinguishes_absent_list_from_stop_unwind() {
        const IP: u64 = 0x2000;
        // Minimal `.eh_frame`: CIE (20 bytes) + FDE (28 bytes) covering [IP, IP + 0x10).
        let mut frame = [0u8; 48];
        frame[0..4].copy_from_slice(&16u32.to_le_bytes());
        frame[8..15].copy_from_slice(&[1, 0, 1, 0x78, 16, 0x0c, 7]);
        frame[15] = 8;
        frame[20..24].copy_from_slice(&24u32.to_le_bytes());
        frame[24..28].copy_from_slice(&24u32.to_le_bytes());
        frame[28..36].copy_from_slice(&IP.to_le_bytes());
        frame[36..44].copy_from_slice(&0x10u64.to_le_bytes());

        struct LocalState {
            list_rc: c_int,
            fde_addr: u64,
            rows: usize,
        }
        unsafe extern "C" fn local_list_addr(
            _as: UnwAddrSpacePtr<1, u64>,
            dilap: *mut u64,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Test keeps `LocalState` live.
            let state = unsafe { &*arg.cast::<LocalState>() };
            // SAFETY: `dilap` is writable.
            unsafe { dilap.write(0) };
            state.list_rc
        }
        unsafe extern "C" fn local_find_pi(
            _as: UnwAddrSpacePtr<1, u64>,
            _ip: u64,
            pi: *mut UnwProcInfo<u64>,
            _need: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Test keeps `LocalState` live.
            let state = unsafe { &*arg.cast::<LocalState>() };
            // SAFETY: `pi` is writable.
            unsafe {
                pi.write(UnwProcInfo {
                    start_ip: IP,
                    end_ip: IP + 0x10,
                    format: UnwDynInfoFormat::Table as c_int,
                    unwind_info_size: 28,
                    unwind_info: state.fde_addr as *mut c_void,
                    ..UnwProcInfo::default()
                });
            }
            0
        }
        unsafe extern "C" fn local_mem(
            _as: UnwAddrSpacePtr<1, u64>,
            addr: u64,
            out: *mut u64,
            write: c_int,
            _arg: *mut c_void,
        ) -> c_int {
            if write != 0 {
                return UnwindError::Invalid.to_c_return();
            }
            // SAFETY: `addr` points inside the test's `frame` array on the stack.
            let word = unsafe { (addr as *const u64).read_unaligned() };
            // SAFETY: `out` is writable.
            unsafe { out.write(word) };
            0
        }
        unsafe extern "C" fn on_row(
            token: *mut c_void,
            _data: *mut c_void,
            _size: usize,
            _start: u64,
            _end: u64,
        ) -> c_int {
            // SAFETY: Test passes `&mut state`.
            unsafe { (*token.cast::<LocalState>()).rows += 1 };
            0
        }

        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::<1>::new_local(
            UnwAccessors {
                get_dyn_info_list_addr: Some(local_list_addr),
                find_proc_info: Some(local_find_pi),
                access_mem: Some(local_mem),
                ..UnwAccessors::empty()
            },
            &CACHE,
        );
        let fde_addr = frame.as_ptr() as u64 + 20;

        // 1. Both `*dilap = 0` with rc = 0 and rc = -UNW_ENOINFO mean "no dynamic list":
        //    ordinary procedure lookup succeeds and `local_list_covers` returns false.
        for list_rc in [0, UnwindError::NoInfo.to_c_return()] {
            let mut state = LocalState {
                list_rc,
                fde_addr,
                rows: 0,
            };
            // SAFETY: Space, state and frame stay live through the call.
            let covered =
                unsafe { registration::local_list_covers(&mut space, (&raw mut state).cast(), IP) };
            assert_eq!(covered, Ok(false), "list_rc={list_rc}");
            // SAFETY: Space, state and frame stay live through the call.
            let rc = unsafe {
                reg_states_iterate(
                    &mut space,
                    (&raw mut state).cast(),
                    IP,
                    1,
                    Some(on_row),
                    (&raw mut state).cast(),
                )
            };
            assert_eq!(rc, 0, "list_rc={list_rc}");
            assert_eq!(state.rows, 1);
        }

        // 2. `-UNW_ESTOPUNWIND` from `get_dyn_info_list_addr` propagates instead of NoInfo.
        let mut state = LocalState {
            list_rc: UnwindError::StopUnwind.to_c_return(),
            fde_addr,
            rows: 0,
        };
        // SAFETY: Space, state and frame stay live through the call.
        let rc = unsafe {
            reg_states_iterate(
                &mut space,
                (&raw mut state).cast(),
                IP,
                1,
                Some(on_row),
                (&raw mut state).cast(),
            )
        };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        assert_eq!(state.rows, 0);

        // `local_list_covers` and `with_frame_cfi` (step path with `skip_registered = true`)
        // must also propagate `-UNW_ESTOPUNWIND` rather than swallowing it.
        // SAFETY: Space and state stay live through the call.
        let stop_covered =
            unsafe { registration::local_list_covers(&mut space, (&raw mut state).cast(), IP) };
        assert_eq!(stop_covered, Err(UnwindError::StopUnwind));
        // SAFETY: Space and state stay live through the call.
        let step_result: Result<Result<(), UnwindError>, UnwindError> = unsafe {
            with_frame_cfi(
                &mut space,
                (&raw mut state).cast(),
                IP,
                true,
                |_info, _row, _expr| Ok(()),
            )
        };
        assert_eq!(step_result, Err(UnwindError::StopUnwind));
    }

    #[test]
    fn get_proc_info_in_range_preserves_datarel_base_and_checks_widths() {
        use reunwind_dwarf::pe::{
            DW_EH_PE_DATAREL, DW_EH_PE_INDIRECT, DW_EH_PE_PCREL, DW_EH_PE_SDATA4, DW_EH_PE_UDATA4,
        };

        // Memory image at BASE = 0x4000:
        //   0x4000..0x4014: .eh_frame_hdr (version 1, eh_frame_ptr at +0x18, 1 entry)
        //   0x4018..0x404c: .eh_frame: CIE ("zPR" with datarel|indirect personality at +0x50)
        //                   + FDE for [0x9000, 0x9020)
        //   0x4050..0x4058: indirect personality target word 0x1234_5678
        const BASE: u64 = 0x4000;
        const EH_FRAME: u64 = BASE + 0x18;
        const FDE_ADDR: u64 = EH_FRAME + 24;
        const PERS_SLOT: u64 = BASE + 0x50;
        const PERS_TARGET: u64 = 0x1234_5678;

        let mut mem_bytes = [0u8; 0x60];
        // .eh_frame_hdr
        mem_bytes[0] = 1;
        mem_bytes[1] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
        mem_bytes[2] = DW_EH_PE_UDATA4;
        mem_bytes[3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
        mem_bytes[4..8].copy_from_slice(&((EH_FRAME - (BASE + 4)) as i32).to_le_bytes());
        mem_bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        mem_bytes[12..16].copy_from_slice(&((0x9000i64 - BASE as i64) as i32).to_le_bytes());
        mem_bytes[16..20].copy_from_slice(&((FDE_ADDR as i64 - BASE as i64) as i32).to_le_bytes());
        // CIE at +0x18 (length = 20 -> total 24 bytes: 0x18..0x30)
        let cie = &mut mem_bytes[0x18..0x30];
        cie[0..4].copy_from_slice(&20u32.to_le_bytes());
        cie[4..8].copy_from_slice(&0u32.to_le_bytes()); // CIE_id = 0
        cie[8] = 1; // version
        cie[9..13].copy_from_slice(b"zPR\0");
        cie[13] = 1; // caf
        cie[14] = 0x78; // daf = -8
        cie[15] = 16; // ra
        cie[16] = 6; // aug_len: P(1+4) + R(1)
        cie[17] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 | DW_EH_PE_INDIRECT;
        cie[18..22].copy_from_slice(&((PERS_SLOT - BASE) as i32).to_le_bytes());
        cie[22] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
        cie[23] = 0; // DW_CFA_nop
        // FDE at +0x30 (length = 20 -> total 24 bytes: 0x30..0x48)
        let fde = &mut mem_bytes[0x30..0x48];
        fde[0..4].copy_from_slice(&20u32.to_le_bytes());
        fde[4..8].copy_from_slice(&((FDE_ADDR + 4 - EH_FRAME) as u32).to_le_bytes());
        fde[8..12].copy_from_slice(&((0x9000i64 - BASE as i64) as i32).to_le_bytes());
        fde[12..16].copy_from_slice(&0x20u32.to_le_bytes());
        fde[16] = 0; // aug_len = 0
        fde[17..20].copy_from_slice(&[0x0c, 7, 8]); // DW_CFA_def_cfa r7, 8
        // Indirect personality pointer at +0x50
        mem_bytes[0x50..0x58].copy_from_slice(&PERS_TARGET.to_le_bytes());

        unsafe extern "C" fn read_image(
            _as: UnwAddrSpacePtr<1, u64>,
            addr: u64,
            out: *mut u64,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            if write != 0 {
                return UnwindError::Invalid.to_c_return();
            }
            // SAFETY: Test passes `&mem_bytes`.
            let bytes = unsafe { &*arg.cast::<[u8; 0x60]>() };
            let Some(off) = addr.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else {
                return UnwindError::Invalid.to_c_return();
            };
            let Some(slice) = bytes.get(off..off + 8) else {
                return UnwindError::Invalid.to_c_return();
            };
            // SAFETY: `out` is writable.
            unsafe { out.write(u64::from_le_bytes(slice.try_into().unwrap())) };
            0
        }

        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::<1>::new_remote(
            UnwAccessors {
                access_mem: Some(read_image),
                ..UnwAccessors::empty()
            },
            ByteOrder::Little,
            &CACHE,
        );
        let mut pi = UnwProcInfo::default();
        // SAFETY: `space`, `pi`, and `mem_bytes` live through the call.
        let rc = unsafe {
            get_proc_info_in_range(
                0x9000,
                0x9020,
                BASE,
                20,
                0,
                0,
                &mut space,
                0x9004,
                &mut pi,
                1,
                (&raw const mem_bytes).cast_mut().cast(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(pi.gp, BASE);
        assert_eq!(pi.handler, PERS_TARGET);

        // Subsequent evaluation through `eval_proc_info_fde` must succeed using `pi.gp`.
        // SAFETY: `space`, `pi`, and `mem_bytes` remain live.
        let evaluated = unsafe {
            eval_proc_info_fde(
                &mut space,
                (&raw const mem_bytes).cast_mut().cast(),
                &pi,
                |mem, fde, bases| {
                    reunwind_dwarf::evaluate_cfi(mem, fde, 0x9004, bases).map(|r| r.cfa)
                },
            )
        };
        assert_eq!(
            evaluated,
            Ok(reunwind_dwarf::CfaRule::RegisterOffset { reg: 7, offset: 8 })
        );
    }

    #[test]
    fn get_proc_info_in_range_propagates_stop_unwind_without_retry() {
        use core::cell::Cell;
        use reunwind_dwarf::pe::{
            DW_EH_PE_DATAREL, DW_EH_PE_PCREL, DW_EH_PE_SDATA4, DW_EH_PE_UDATA4,
        };

        const BASE: u64 = 0x5000;
        const EH_FRAME: u64 = BASE + 0x18;
        const FDE_ADDR: u64 = EH_FRAME + 20;

        struct StopState {
            bytes: [u8; 0x50],
            stop_on_call: usize,
            reads: Cell<usize>,
        }

        unsafe extern "C" fn read_stop(
            _as: UnwAddrSpacePtr<1, u64>,
            addr: u64,
            out: *mut u64,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int {
            if write != 0 {
                return UnwindError::Invalid.to_c_return();
            }
            // SAFETY: Test keeps `StopState` live through the call.
            let state = unsafe { &*arg.cast::<StopState>() };
            let n = state.reads.get() + 1;
            state.reads.set(n);
            if n == state.stop_on_call {
                return UnwindError::StopUnwind.to_c_return();
            }
            let Some(off) = addr.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else {
                return UnwindError::Invalid.to_c_return();
            };
            let Some(slice) = state.bytes.get(off..off + 8) else {
                return UnwindError::Invalid.to_c_return();
            };
            // SAFETY: `out` is writable.
            unsafe { out.write(u64::from_le_bytes(slice.try_into().unwrap())) };
            0
        }

        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::<1>::new_remote(
            UnwAccessors {
                access_mem: Some(read_stop),
                ..UnwAccessors::empty()
            },
            ByteOrder::Little,
            &CACHE,
        );

        // 1. Stop on first header read: must return -UNW_ESTOPUNWIND immediately without raw retry.
        let mut raw_fde = [0u8; 0x50];
        raw_fde[0..4].copy_from_slice(&16u32.to_le_bytes());
        raw_fde[8..15].copy_from_slice(&[1, 0, 1, 0x78, 16, 0x0c, 7]);
        raw_fde[15] = 8;
        raw_fde[20..24].copy_from_slice(&24u32.to_le_bytes());
        raw_fde[24..28].copy_from_slice(&24u32.to_le_bytes());
        raw_fde[28..36].copy_from_slice(&0x9000u64.to_le_bytes());
        raw_fde[36..44].copy_from_slice(&0x20u64.to_le_bytes());

        let state = StopState {
            bytes: raw_fde,
            stop_on_call: 1,
            reads: Cell::new(0),
        };
        let mut pi = UnwProcInfo::default();
        // SAFETY: `space`, `pi`, and `state` live through the call.
        let rc = unsafe {
            get_proc_info_in_range(
                0x9000,
                0x9020,
                BASE,
                48,
                0,
                0,
                &mut space,
                0x9004,
                &mut pi,
                1,
                (&raw const state).cast_mut().cast(),
            )
        };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        assert_eq!(state.reads.get(), 1);

        // 2. Stop during indexed lookup (valid .eh_frame_hdr, stop when reading FDE table/record).
        let mut hdr_bytes = [0u8; 0x50];
        hdr_bytes[0] = 1;
        hdr_bytes[1] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
        hdr_bytes[2] = DW_EH_PE_UDATA4;
        hdr_bytes[3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
        hdr_bytes[4..8].copy_from_slice(&((EH_FRAME - (BASE + 4)) as i32).to_le_bytes());
        hdr_bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        hdr_bytes[12..16].copy_from_slice(&((0x9000i64 - BASE as i64) as i32).to_le_bytes());
        hdr_bytes[16..20].copy_from_slice(&((FDE_ADDR as i64 - BASE as i64) as i32).to_le_bytes());
        // Stop on the 3rd word read (table/FDE phase after the 2-word header).
        let state = StopState {
            bytes: hdr_bytes,
            stop_on_call: 3,
            reads: Cell::new(0),
        };
        // SAFETY: `space`, `pi`, and `state` live through the call.
        let rc = unsafe {
            get_proc_info_in_range(
                0x9000,
                0x9020,
                BASE,
                20,
                0,
                0,
                &mut space,
                0x9004,
                &mut pi,
                1,
                (&raw const state).cast_mut().cast(),
            )
        };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        assert_eq!(state.reads.get(), 3);

        // 3. Stop during raw fallback after header interpretation yields an error
        // (valid version 1 header with eh_frame_ptr == 0, then stop on the raw scan).
        let mut zero_ptr = [0u8; 0x50];
        zero_ptr[0] = 1;
        zero_ptr[1] = DW_EH_PE_UDATA4; // absolute 0 -> eh_frame_ptr == 0 -> NoInfo
        zero_ptr[2] = DW_EH_PE_UDATA4;
        zero_ptr[3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
        // Header reads 2 words (0..8 and 8..16); raw_scan starts at read #3.
        let state = StopState {
            bytes: zero_ptr,
            stop_on_call: 3,
            reads: Cell::new(0),
        };
        // SAFETY: `space`, `pi`, and `state` live through the call.
        let rc = unsafe {
            get_proc_info_in_range(
                0x9000,
                0x9020,
                BASE,
                20,
                0,
                0,
                &mut space,
                0x9004,
                &mut pi,
                1,
                (&raw const state).cast_mut().cast(),
            )
        };
        assert_eq!(rc, UnwindError::StopUnwind.to_c_return());
        assert_eq!(state.reads.get(), 3);
    }
}

#[test]
fn dwarf_find_unwind_table_rejects_image_larger_than_isize_max() {
    static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
    let mut space = UnwAddrSpace::<1>::new_remote(UnwAccessors::empty(), ByteOrder::Little, &CACHE);
    let mut byte = 0u8;
    // SAFETY: `UnwElfDynInfo` holds only integers, raw pointers, and a C union.
    let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
    edi.ei.image = (&raw mut byte).cast();
    edi.ei.size = (isize::MAX as usize) + 1;
    // SAFETY: `edi` and `space` are valid live pointers; the size guard rejects before slicing.
    let rc = unsafe {
        dwarf_find_unwind_table(&mut edi, &mut space, core::ptr::null(), 0x1000, 0, 0x1000)
    };
    assert_eq!(rc, UnwindError::Invalid.to_c_return());
}

#[test]
fn elf_data_base_and_eh_frame_hdr_table_match_textrel_retry() {
    extern crate std;
    use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_TEXTREL};

    // Build a minimal ELF64 LE image with .text (0x1000), .got (0x2000),
    // and PT_GNU_EH_FRAME whose eh_frame_ptr uses DW_EH_PE_textrel | sdata4.
    let mut img = std::vec![0u8; 0x400];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&0x200u64.to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    img[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    // PHDR 0: PT_LOAD [0x1000, 0x2400) file [0, 0x400)
    let p0 = 64;
    img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[p0 + 16..p0 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    img[p0 + 32..p0 + 40].copy_from_slice(&0x400u64.to_le_bytes());
    img[p0 + 40..p0 + 48].copy_from_slice(&0x400u64.to_le_bytes());
    // PHDR 1: PT_GNU_EH_FRAME at file 0x100, vaddr 0x1100, size 20
    let p1 = 64 + 56;
    img[p1..p1 + 4].copy_from_slice(&0x6474_e550u32.to_le_bytes());
    img[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
    img[p1 + 8..p1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
    img[p1 + 16..p1 + 24].copy_from_slice(&0x1100u64.to_le_bytes());
    img[p1 + 32..p1 + 40].copy_from_slice(&20u64.to_le_bytes());
    img[p1 + 40..p1 + 48].copy_from_slice(&20u64.to_le_bytes());

    // .eh_frame_hdr at 0x100: version 1, textrel|sdata4, udata4 count=1, datarel|sdata4.
    let hdr = 0x100;
    img[hdr] = 1;
    img[hdr + 1] = DW_EH_PE_TEXTREL | DW_EH_PE_SDATA4;
    img[hdr + 2] = 0x03; // DW_EH_PE_udata4
    img[hdr + 3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
    img[hdr + 4..hdr + 8].copy_from_slice(&0x40i32.to_le_bytes()); // eh_frame = text_base + 0x40
    img[hdr + 8..hdr + 12].copy_from_slice(&1u32.to_le_bytes()); // fde_count = 1
    img[hdr + 12..hdr + 16].copy_from_slice(&0x10i32.to_le_bytes()); // start = hdr + 0x10
    img[hdr + 16..hdr + 20].copy_from_slice(&0x80i32.to_le_bytes()); // fde = hdr + 0x80

    // Shstrtab at 0x180: "\0.text\0.got\0.shstrtab\0"
    let shstr = b"\0.text\0.got\0.shstrtab\0";
    img[0x180..0x180 + shstr.len()].copy_from_slice(shstr);
    let sh = 0x200;
    // Section 1: .text at vaddr 0x1040, file 0x40, size 0x40 (matches PT_LOAD)
    let s1 = sh + 64;
    img[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    img[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
    img[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes());
    img[s1 + 16..s1 + 24].copy_from_slice(&0x1040u64.to_le_bytes());
    img[s1 + 24..s1 + 32].copy_from_slice(&0x40u64.to_le_bytes());
    img[s1 + 32..s1 + 40].copy_from_slice(&0x40u64.to_le_bytes());
    // Section 2: .got at vaddr 0x1140, file 0x140, size 0x10 (no DT_PLTGOT -> .got fallback)
    let s2 = sh + 128;
    img[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes());
    img[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
    img[s2 + 8..s2 + 16].copy_from_slice(&3u64.to_le_bytes());
    img[s2 + 16..s2 + 24].copy_from_slice(&0x1140u64.to_le_bytes());
    img[s2 + 24..s2 + 32].copy_from_slice(&0x140u64.to_le_bytes());
    img[s2 + 32..s2 + 40].copy_from_slice(&0x10u64.to_le_bytes());
    // Section 3: .shstrtab
    let s3 = sh + 192;
    img[s3..s3 + 4].copy_from_slice(&12u32.to_le_bytes());
    img[s3 + 4..s3 + 8].copy_from_slice(&3u32.to_le_bytes());
    img[s3 + 24..s3 + 32].copy_from_slice(&0x180u64.to_le_bytes());
    img[s3 + 32..s3 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

    let elf = reunwind_elf::Elf64File::parse(&img).unwrap();
    // Without DT_PLTGOT, elf_data_base falls back to .got + bias.
    assert_eq!(elf_data_base(&elf, 0x4000), Some(0x5140));
    // Negative signed bias underflowing past 0 returns None.
    assert_eq!(elf_data_base(&elf, i64::MIN as u64), None);

    // On 64-bit targets, eh_frame_hdr_table retries textrel Invalid with .text base.
    #[cfg(target_pointer_width = "64")]
    {
        let fast = eh_frame_hdr_table(&elf, 0x4000, 0x5000, 0x5400, 0x5140).expect("textrel table");
        assert_eq!(fast.gp, 0x5140);
        assert_eq!(fast.format, UnwDynInfoFormat::RemoteTable as i32);
        // SAFETY: `fast.u.rti` is active because `format == RemoteTable`.
        let rti = unsafe { fast.u.rti };
        assert_eq!(rti.segbase, 0x5100);
        assert_eq!(rti.table_len, 1);
        assert_eq!(rti.table_data, 0x510c);

        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space =
            UnwAddrSpace::<1>::new_remote(UnwAccessors::empty(), ByteOrder::Little, &CACHE);
        // SAFETY: `UnwElfDynInfo` contains only integers, pointers, and a C union.
        let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
        edi.ei.image = img.as_mut_ptr().cast();
        edi.ei.size = img.len();
        edi.di_cache.format = -1;
        edi.di_debug.format = -1;
        // SAFETY: `edi` and `space` live throughout discovery.
        let rc = unsafe {
            dwarf_find_unwind_table(&mut edi, &mut space, core::ptr::null(), 0x5000, 0, 0x5010)
        };
        assert_eq!(rc, 1);
        assert_eq!(edi.di_cache.format, fast.format);
        // SAFETY: `edi.di_cache.u.rti` is active because `format == RemoteTable`.
        let slow_rti = unsafe { edi.di_cache.u.rti };
        assert_eq!(slow_rti.segbase, rti.segbase);
        assert_eq!(slow_rti.table_len, rti.table_len);
        assert_eq!(slow_rti.table_data, rti.table_data);
    }
}
