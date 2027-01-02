// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Generate the architecture-specific exports in the generic DSO that owns them.

#[cfg(any(target_arch = "arm", target_arch = "x86"))]
use crate::abi::{CAbiWord, UnwAddrSpacePtr, UnwProcInfo};
use core::ffi::{c_int, c_void};
#[cfg(any(target_arch = "arm", target_arch = "x86"))]
use reunwind_core::{UnwDynInfoFormat, UnwindError};

/// Scratch storage for initializing a foreign base library without placing a
/// large cursor (up to 32 KiB on RV64/LoongArch64) and 8 KiB context on a signal stack.
#[repr(C)]
struct InitScratch<C> {
    cursor: core::mem::MaybeUninit<C>,
    context: [u128; 512],
}

/// Allocate zeroed cursor and context scratch via `mmap(2)`, invoke `init`, and release it.
///
/// # Safety
/// `init` must only read/write within the provided cursor and 8 KiB context pointers
/// and must not retain either pointer after returning.
#[cold]
pub unsafe fn with_init_scratch<C>(
    init: unsafe extern "C" fn(*mut C, *mut c_void, c_int) -> c_int,
) -> bool {
    let Some(scratch) = reunwind_os::mmap_pool::alloc_zeroed::<InitScratch<C>>() else {
        return false;
    };
    // SAFETY: `scratch` is freshly zero-mapped, page-aligned, and sized for `InitScratch<C>`.
    unsafe {
        let cursor = core::ptr::addr_of_mut!((*scratch).cursor).cast::<C>();
        let context = core::ptr::addr_of_mut!((*scratch).context).cast::<c_void>();
        let ok = init(cursor, context, 0) == 0;
        reunwind_os::mmap_pool::free_mapped(scratch);
        ok
    }
}

/// Look up a registered procedure (libunwind-dynamic(3)). The Arm and i386 `find_proc_info`
/// accessors of libunwind's local library do not consult the list.
///
/// # Safety
/// `space` is this library's local space and accepts `arg`. `pi` is null or writable.
#[cfg(any(target_arch = "arm", target_arch = "x86"))]
pub unsafe fn find_registered<const N: usize, W: CAbiWord, F: Copy>(
    space: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    pi: *mut UnwProcInfo<W>,
    need: c_int,
    arg: *mut c_void,
    search: crate::dwarf::TableSearch<N, W, F>,
) -> bool {
    // SAFETY: Forward the caller's arguments.
    let found = unsafe { crate::dwarf::local_list_proc_info(space, ip, need, arg, search) };
    let Ok(Some(info)) = found else {
        return false;
    };
    if pi.is_null() {
        return false;
    }
    // SAFETY: The caller supplied writable output.
    unsafe { pi.write(info) };
    true
}

/// The loaded tables of one object, for [`replace_foreign_fde`].
#[cfg(any(target_arch = "arm", target_arch = "x86"))]
#[derive(Debug)]
pub struct LoadedTables<W> {
    /// Address range of the object.
    pub range: (W, W),
    /// Address and size of `.eh_frame_hdr`, or zeros.
    pub eh_frame_hdr: (W, W),
    /// Address and size of `.ARM.exidx`, or zeros.
    pub exidx: (W, W),
}

/// Point a foreign base's DWARF result at an entry in the loaded object.
///
/// unw_create_addr_space(3) lets each library choose what `unwind_info` holds. libunwind
/// stores a private CIE summary for DWARF, while an EXIDX result points at the table entry.
///
/// # Safety
/// `base` is the foreign local space that filled in `pi` for `arg`. On success `search` must
/// initialize its output.
#[cfg(any(target_arch = "arm", target_arch = "x86"))]
pub unsafe fn replace_foreign_fde<const N: usize, W: CAbiWord, F: Copy>(
    base: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    pi: *mut UnwProcInfo<W>,
    arg: *mut c_void,
    search: impl FnOnce(&LoadedTables<W>, *mut UnwProcInfo<W>) -> c_int,
) -> c_int {
    // SAFETY: The base initialized the result.
    let format = unsafe { (*pi).format };
    if format != UnwDynInfoFormat::Table as c_int {
        return 0;
    }
    // SAFETY: The base allocated the summary and its accessor table is live.
    unsafe {
        if let Some(put) = (*base).accessors.put_unwind_info {
            put(base, pi, arg);
        }
        (*pi).unwind_info = core::ptr::null_mut();
        (*pi).unwind_info_size = 0;
    }
    let object = reunwind_os::phdr::find_segment_for_ip(ip.into(), reunwind_elf::PT_LOAD);
    let Some(object) = object else {
        return UnwindError::NoInfo.to_c_return();
    };
    let words = |(first, second)| (W::from_u64(first), W::from_u64(second));
    let tables = LoadedTables {
        range: words((object.start_ip, object.end_ip)),
        eh_frame_hdr: words(object.eh_frame_hdr.unwrap_or_default()),
        #[cfg(target_arch = "arm")]
        exidx: words(object.arm_exidx.unwrap_or_default()),
        #[cfg(not(target_arch = "arm"))]
        exidx: words((0, 0)),
    };
    // SAFETY: Procedure records have no invalid bit patterns.
    let mut found: UnwProcInfo<W> = unsafe { core::mem::zeroed() };
    let rc = search(&tables, &mut found);
    if rc != 0 {
        return rc;
    }
    // SAFETY: The caller supplied writable output. The base's GP is the data base of the FDE.
    unsafe {
        found.gp = (*pi).gp;
        *pi = found;
    }
    0
}

/// Define a native generic DSO's local address space, forwarding memory and
/// metadata callbacks to the local libunwind DSO. Supply the architecture ABI
/// crate and the spelling of its libunwind namespace (for example, `"riscv"`).
/// On Arm, pass the path to the DSO's exported method bitmask as the third argument.
/// On i386, the caller's `context` module supplies the register and resume accessors.
#[macro_export]
macro_rules! native_generic_space {
    ($arch:ident, $namespace:literal $(, $method:path)?) => {
        mod space {
            use $arch::native::LocalSpace;
            use $arch::{UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwProcInfo, UnwWord};
            use $arch::UnwCursor;
            #[cfg(not(any(target_arch = "arm", target_arch = "x86")))]
            use $arch::UnwFpreg;
            #[cfg(target_arch = "arm")]
            use $arch::remote::context::{access_fpreg, access_reg, resume};
            #[cfg(target_arch = "x86")]
            use super::context::{access_fpreg, access_reg, resume};
            use core::ffi::{c_char, c_int, c_void};
            use core::sync::atomic::AtomicPtr;
            use $crate::UnwindError;

            unsafe extern "C" {
                #[link_name = concat!("_UL", $namespace, "_local_addr_space")]
                static BASE_LOCAL_SPACE: *mut c_void;
                #[link_name = concat!("_UL", $namespace, "_init_local2")]
                fn base_init_local2(cursor: *mut UnwCursor, context: *mut c_void, flags: c_int) -> c_int;
            }

            #[cfg(not(any(target_arch = "arm", target_arch = "x86")))]
            $crate::native_generic_space!(@accessor find_proc_info, ip: UnwWord, pi: *mut UnwProcInfo, need: c_int, arg: *mut c_void);
            #[cfg(any(target_arch = "arm", target_arch = "x86"))]
            $crate::native_generic_space!(@accessor base_find_proc_info = find_proc_info, ip: UnwWord, pi: *mut UnwProcInfo, need: c_int, arg: *mut c_void);

            // These targets evaluate a local cursor's CFI in this library.
            // SAFETY: The caller satisfies this unw_accessors_t entry's C contract.
            #[cfg(any(target_arch = "arm", target_arch = "x86"))]
            unsafe extern "C" fn find_proc_info(
                space: UnwAddrSpacePtr,
                ip: UnwWord,
                pi: *mut UnwProcInfo,
                need: c_int,
                arg: *mut c_void,
            ) -> c_int {
                #[cfg(target_arch = "arm")]
                use $arch::tables::search_unwind_table as search;
                #[cfg(target_arch = "x86")]
                use $crate::dwarf::dwarf_search_unwind_table as search;
                if !base_is_own_space()
                    && is_local_space(space)
                    // SAFETY: This is the live local space and the caller's own output.
                    && unsafe {
                        $crate::native_generic::find_registered(space, ip, pi, need, arg, search)
                    }
                {
                    return 0;
                }
                // SAFETY: Forward the caller's arguments.
                let rc = unsafe { base_find_proc_info(space, ip, pi, need, arg) };
                if rc != 0 || need == 0 || base_is_own_space() {
                    return rc;
                }
                // SAFETY: The foreign base filled in the caller's output for its own space. The
                // search reads the loaded tables through this library's accessors.
                unsafe {
                    $crate::native_generic::replace_foreign_fde(
                        BASE_LOCAL_SPACE.cast::<UnwAddrSpace>(),
                        ip,
                        pi,
                        arg,
                        |tables, out| {
                            #[cfg(target_arch = "arm")]
                            use $arch::tables::get_proc_info_in_range;
                            #[cfg(target_arch = "x86")]
                            use $crate::dwarf::get_proc_info_in_range;
                            get_proc_info_in_range(
                                $( &$method, )?
                                tables.range.0,
                                tables.range.1,
                                tables.eh_frame_hdr.0,
                                tables.eh_frame_hdr.1,
                                tables.exidx.0,
                                tables.exidx.1,
                                LOCAL.as_ptr(),
                                ip,
                                out,
                                1,
                                arg,
                            )
                        },
                    )
                }
            }
            $crate::native_generic_space!(@accessor get_dyn_info_list_addr, out: *mut UnwWord, arg: *mut c_void);
            $crate::native_generic_space!(@accessor access_mem, addr: UnwWord, out: *mut UnwWord, write: c_int, arg: *mut c_void);
            #[cfg(not(any(target_arch = "arm", target_arch = "x86")))]
            $crate::native_generic_space!(@accessor access_reg, reg: c_int, out: *mut UnwWord, write: c_int, arg: *mut c_void);
            #[cfg(not(any(target_arch = "arm", target_arch = "x86")))]
            $crate::native_generic_space!(@accessor access_fpreg, reg: c_int, out: *mut UnwFpreg, write: c_int, arg: *mut c_void);
            #[cfg(not(any(target_arch = "arm", target_arch = "x86")))]
            $crate::native_generic_space!(@accessor resume, cursor: *mut UnwCursor, arg: *mut c_void);
            $crate::native_generic_space!(@accessor get_proc_name, ip: UnwWord, buf: *mut c_char, len: usize, offset: *mut UnwWord, arg: *mut c_void);
            $crate::native_generic_space!(@accessor get_elf_filename, ip: UnwWord, buf: *mut c_char, len: usize, offset: *mut UnwWord, arg: *mut c_void);

            // SAFETY: The base find_proc_info returns a borrowed FDE in the local image.
            unsafe extern "C" fn put_unwind_info(_: UnwAddrSpacePtr, _: *mut UnwProcInfo, _: *mut c_void) {}

            const ACCESSORS: UnwAccessors = UnwAccessors {
                find_proc_info: Some(find_proc_info),
                put_unwind_info: Some(put_unwind_info),
                get_dyn_info_list_addr: Some(get_dyn_info_list_addr),
                access_mem: Some(access_mem),
                access_reg: Some(access_reg),
                access_fpreg: Some(access_fpreg),
                resume: Some(resume),
                get_proc_name: Some(get_proc_name),
                get_elf_filename: Some(get_elf_filename),
                ..UnwAccessors::empty()
            };

            static LOCAL_RS_CACHE: $crate::cache::RsCache = $crate::cache::RsCache::new();

            #[cfg(target_arch = "arm")]
            pub(super) static LOCAL: LocalSpace = LocalSpace::new_arm(ACCESSORS, &LOCAL_RS_CACHE, $( &$method )?);
            #[cfg(not(target_arch = "arm"))]
            pub(super) static LOCAL: LocalSpace = LocalSpace::new(ACCESSORS, &LOCAL_RS_CACHE);

            // A data relocation makes the handle available even in executable preinit.
            #[unsafe(export_name = concat!("_U", $namespace, "_local_addr_space"))]
            pub(super) static LOCAL_HANDLE: AtomicPtr<UnwAddrSpace> = AtomicPtr::new(LOCAL.as_ptr());

            pub(crate) fn is_local_space(as_ptr: UnwAddrSpacePtr) -> bool {
                as_ptr == LOCAL.as_ptr()
            }

            fn base_local_space() -> *mut c_void {
                // SAFETY: BASE_LOCAL_SPACE is a relocated, process-lifetime handle.
                unsafe { BASE_LOCAL_SPACE }
            }

            /// Whether the base library's local space uses this
            /// implementation's private layout. In a mixed install the base
            /// can be a foreign libunwind, whose entry points must only ever
            /// receive spaces it created, never one of this library's.
            pub(crate) fn base_is_own_space() -> bool {
                // SAFETY: The base handle is a live local address space.
                unsafe { UnwAddrSpace::is_own(base_local_space().cast()) }
            }

            /// Make a foreign base fill in its local accessor table.
            ///
            /// libunwind does so on first use. unw_init_local(3) is a use that has no other
            /// lasting effect and is async-signal-safe. Allocate the dummy cursor and zeroed
            /// context via `mmap_pool` so large cursors (32 KiB on RV64/LoongArch64) cannot
            /// overflow a small signal alternate stack. Return whether to read the table again.
            #[cold]
            fn initialize_base() -> bool {
                if base_is_own_space() {
                    return false;
                }
                // SAFETY: `base_init_local2` initializes the cursor from the zeroed 8 KiB
                // context buffer and does not retain either pointer after returning.
                unsafe { $crate::native_generic::with_init_scratch::<UnwCursor>(base_init_local2) }
            }

            /// The local space to hand the base library in place of this
            /// generic library's local space.
            pub(crate) fn local_space_for_base() -> *mut c_void {
                // DEVIATION(foreign-addr-space, unw_create_addr_space man page): A
                // foreign base receives its own local space instead.
                // Why: Only the accessor table has a public layout, and a
                // mixed install pairs libunwind with this library.
                if base_is_own_space() {
                    LOCAL.as_ptr().cast()
                } else {
                    base_local_space()
                }
            }

            /// A matched pair shares the base's retained debug descriptors.
            /// With a foreign base only its local handle can be forwarded.
            /// On `None`, search through the generic library's own accessors.
            pub(crate) fn space_for_base(as_ptr: UnwAddrSpacePtr) -> Option<*mut c_void> {
                if is_local_space(as_ptr) {
                    return Some(local_space_for_base());
                }
                // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Refuse
                // to hand a foreign base this library's other spaces.
                // Why: Only the accessor table has a public layout, and a
                // mixed install pairs libunwind with this library.
                (base_is_own_space() || as_ptr.cast() == base_local_space())
                    .then_some(as_ptr.cast())
            }
        }
    };
    (@accessor $name:ident $(, $arg:ident: $ty:ty)*) => {
        $crate::native_generic_space!(@accessor $name = $name $(, $arg: $ty)*);
    };
    (@accessor $name:ident = $entry:ident $(, $arg:ident: $ty:ty)*) => {
        // SAFETY: The caller satisfies this unw_accessors_t entry's C contract.
        unsafe extern "C" fn $name(space: UnwAddrSpacePtr, $($arg: $ty),*) -> c_int {
            // SAFETY: BASE_LOCAL_SPACE is a relocated, process-lifetime handle.
            let table: *mut UnwAccessors =
                unsafe { $crate::addr_space::get_accessors(BASE_LOCAL_SPACE.cast()) };
            if table.is_null() {
                return UnwindError::NoInfo.to_c_return();
            }
            // A remote space can reuse these accessors too. They still mean this process.
            let space = space_for_base(space).unwrap_or_else(base_local_space);
            // SAFETY: The table belongs to the live local library.
            let mut access = unsafe { (*table).$entry };
            if access.is_none() && initialize_base() {
                // SAFETY: As above.
                access = unsafe { (*table).$entry };
            }
            match access {
                // SAFETY: Forward the original callback arguments, with a
                // space the base library can interpret.
                Some(access) => unsafe { access(space.cast(), $($arg),*) },
                None => UnwindError::NoInfo.to_c_return(),
            }
        }
    };
}

/// Define native local-cursor initialization and DWARF dispatch in a 64-bit
/// generic libunwind DSO. The architecture crate supplies the native cursor
/// header and ABI types. The caller's `remote` module supplies `CURSOR_MAGIC`.
#[macro_export]
macro_rules! native_generic {
    ($arch:ident, $namespace:literal) => {
        mod generic {
            use $arch::native::CursorHeader;
            use $arch::{
                GENERIC_LOCAL_CURSOR_MAGIC, LOCAL_CURSOR_MAGIC, UnwAddrSpacePtr, UnwCursor,
                UnwDynInfo, UnwIteratePhdrFunc, UnwProcInfo, UnwWord,
            };
            use core::ffi::{c_int, c_void};

            $crate::native_generic_space!($arch, $namespace);
            pub(super) use space::{is_local_space, local_space_for_base, space_for_base};

            unsafe extern "C" {
                #[link_name = concat!("_UL", $namespace, "_init_local2")]
                fn base_init_local2(cursor: *mut UnwCursor, context: *mut c_void, flags: c_int) -> c_int;
                #[link_name = concat!("_UL", $namespace, "_set_caching_policy")]
                pub(super) fn base_set_caching_policy(as_ptr: *mut c_void, policy: c_int) -> c_int;
                #[link_name = concat!("_UL", $namespace, "_set_cache_size")]
                pub(super) fn base_set_cache_size(as_ptr: *mut c_void, size: usize, flag: c_int) -> c_int;
                #[link_name = concat!("_UL", $namespace, "_set_iterate_phdr_function")]
                pub(super) fn base_set_iterate_phdr_function(
                    as_ptr: *mut c_void,
                    func: UnwIteratePhdrFunc,
                );
                #[link_name = concat!("_UL", $namespace, "_get_proc_info_in_range")]
                fn base_get_proc_info_in_range(
                    start_ip: UnwWord,
                    end_ip: UnwWord,
                    eh_frame_table: UnwWord,
                    eh_frame_table_len: UnwWord,
                    exidx_frame_table: UnwWord,
                    exidx_frame_table_len: UnwWord,
                    as_ptr: *mut c_void,
                    ip: UnwWord,
                    pi: *mut UnwProcInfo,
                    need_unwind_info: c_int,
                    arg: *mut c_void,
                ) -> c_int;
                #[link_name = concat!("_UL", $namespace, "_dwarf_search_unwind_table")]
                pub(super) fn base_dwarf_search_unwind_table(
                    space: *mut c_void,
                    ip: u64,
                    di: *mut UnwDynInfo,
                    pi: *mut UnwProcInfo,
                    need: c_int,
                    arg: *mut c_void,
                ) -> c_int;
            }

            // SAFETY: The C caller supplies an initialized, readable cursor. Inspect only
            // the leading word and leave interpretation of a local cursor to the base DSO.
            pub(super) unsafe fn is_local_cursor(cursor: *mut UnwCursor) -> bool {
                !cursor.is_null() && cursor.is_aligned()
                    // SAFETY: Both initializers write the first word of the cursor.
                    && unsafe { cursor.cast::<u64>().read() } != super::remote::CURSOR_MAGIC
            }

            // SAFETY: Caller provides aligned cursor storage and a live native context.
            #[unsafe(export_name = concat!("_U", $namespace, "_init_local"))]
            pub(super) unsafe extern "C" fn init_local(cursor: *mut UnwCursor, context: *mut c_void) -> c_int {
                // SAFETY: Forward both original pointers with the same ABI contract.
                unsafe { init_local2(cursor, context, 0) }
            }

            // SAFETY: Caller provides aligned cursor storage and a live native context.
            #[unsafe(export_name = concat!("_U", $namespace, "_init_local2"))]
            pub(super) unsafe extern "C" fn init_local2(
                cursor: *mut UnwCursor,
                context: *mut c_void,
                flags: c_int,
            ) -> c_int {
                // Hold one debug claim across the base initialization and
                // the header rewrite below; the base initializer nests.
                let _claim = match $crate::cursor_claim::CursorClaim::enter(cursor) {
                    Ok(claim) => claim,
                    Err(e) => return e.to_c_return(),
                };
                // SAFETY: The base implementation validates the original flags.
                let rc = unsafe { base_init_local2(cursor, context, flags) };
                // SAFETY: On success the base initializer wrote the complete cursor. Tag
                // this implementation's native layout only when the base shares our
                // address-space layout, leaving other opaque layouts alone.
                if rc == 0
                    && unsafe { cursor.cast::<u64>().read() } == LOCAL_CURSOR_MAGIC
                    && space::base_is_own_space()
                {
                    // SAFETY: The caller owns the initialized storage until this call returns.
                    unsafe {
                        cursor.cast::<CursorHeader>().write(CursorHeader {
                            magic: GENERIC_LOCAL_CURSOR_MAGIC,
                            space: space::LOCAL.as_ptr(),
                        })
                    };
                }
                rc
            }

            // SAFETY: Both libraries use the native range ABI and receive the same live accessor argument.
            #[unsafe(export_name = concat!("_U", $namespace, "_get_proc_info_in_range"))]
            pub(super) unsafe extern "C" fn get_proc_info_in_range(
                start_ip: UnwWord,
                end_ip: UnwWord,
                eh_frame_table: UnwWord,
                eh_frame_table_len: UnwWord,
                exidx_frame_table: UnwWord,
                exidx_frame_table_len: UnwWord,
                as_ptr: UnwAddrSpacePtr,
                ip: UnwWord,
                pi: *mut UnwProcInfo,
                need_unwind_info: c_int,
                arg: *mut c_void,
            ) -> c_int {
                let Some(space) = space::space_for_base(as_ptr) else {
                    // SAFETY: Search the caller's range with this space's target accessors.
                    return unsafe {
                        $crate::dwarf::get_proc_info_in_range(
                            start_ip, end_ip, eh_frame_table, eh_frame_table_len,
                            exidx_frame_table, exidx_frame_table_len, as_ptr,
                            ip, pi, need_unwind_info, arg,
                        )
                    };
                };
                // SAFETY: The native entry reads the EH frame header using the supplied address space.
                unsafe {
                    base_get_proc_info_in_range(
                        start_ip,
                        end_ip,
                        eh_frame_table,
                        eh_frame_table_len,
                        exidx_frame_table,
                        exidx_frame_table_len,
                        space,
                        ip,
                        pi,
                        need_unwind_info,
                        arg,
                    )
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    type LargeCursor = [u64; 4096];

    unsafe extern "C" fn fake_init_ok(
        cursor: *mut LargeCursor,
        context: *mut c_void,
        flag: c_int,
    ) -> c_int {
        assert_eq!(flag, 0);
        // SAFETY: `with_init_scratch` provides writable 32 KiB cursor and zeroed 8 KiB context.
        unsafe {
            let ctx = core::slice::from_raw_parts(context.cast::<u8>(), 512 * 16);
            assert!(ctx.iter().all(|&b| b == 0));
            (*cursor)[0] = 0x55aa;
            (*cursor)[4095] = 0xaa55;
        }
        0
    }

    unsafe extern "C" fn fake_init_err(_: *mut LargeCursor, _: *mut c_void, _: c_int) -> c_int {
        -1
    }

    #[test]
    fn with_init_scratch_maps_large_cursor_and_zeroed_context() {
        // SAFETY: Both fake initializers respect the scratch buffer bounds.
        unsafe {
            assert!(with_init_scratch::<LargeCursor>(fake_init_ok));
            assert!(!with_init_scratch::<LargeCursor>(fake_init_err));
        }
    }
}
