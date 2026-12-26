// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Generate the architecture-specific exports in the generic DSO that owns them.

/// Define a native generic DSO's local address space, forwarding memory and
/// metadata callbacks to the local libunwind DSO. Supply the architecture ABI
/// crate and the spelling of its libunwind namespace (for example, `"riscv"`).
/// On Arm, pass the path to the DSO's exported method bitmask as the third argument.
#[macro_export]
macro_rules! native_generic_space {
    ($arch:ident, $namespace:literal $(, $method:path)?) => {
        mod space {
            use $arch::native::LocalSpace;
            use $arch::{UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwProcInfo, UnwWord};
            #[cfg(not(target_arch = "arm"))]
            use $arch::{UnwCursor, UnwFpreg};
            #[cfg(target_arch = "arm")]
            use $arch::remote::context::{access_fpreg, access_reg, resume};
            use core::ffi::{c_char, c_int, c_void};
            use core::sync::atomic::AtomicPtr;
            use $crate::UnwindError;

            unsafe extern "C" {
                #[link_name = concat!("_UL", $namespace, "_local_addr_space")]
                static BASE_LOCAL_SPACE: *mut c_void;
            }

            $crate::native_generic_space!(@accessor find_proc_info, ip: UnwWord, pi: *mut UnwProcInfo, need: c_int, arg: *mut c_void);
            $crate::native_generic_space!(@accessor get_dyn_info_list_addr, out: *mut UnwWord, arg: *mut c_void);
            $crate::native_generic_space!(@accessor access_mem, addr: UnwWord, out: *mut UnwWord, write: c_int, arg: *mut c_void);
            #[cfg(not(target_arch = "arm"))]
            $crate::native_generic_space!(@accessor access_reg, reg: c_int, out: *mut UnwWord, write: c_int, arg: *mut c_void);
            #[cfg(not(target_arch = "arm"))]
            $crate::native_generic_space!(@accessor access_fpreg, reg: c_int, out: *mut UnwFpreg, write: c_int, arg: *mut c_void);
            #[cfg(not(target_arch = "arm"))]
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

            #[cfg(target_arch = "arm")]
            pub(super) static LOCAL: LocalSpace = LocalSpace::new_arm(ACCESSORS, $( &$method )?);
            #[cfg(not(target_arch = "arm"))]
            pub(super) static LOCAL: LocalSpace = LocalSpace::new(ACCESSORS);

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
            fn base_is_own_space() -> bool {
                // SAFETY: The base handle is a live local address space.
                unsafe { UnwAddrSpace::is_own(base_local_space().cast()) }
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
        // SAFETY: The caller satisfies this unw_accessors_t entry's C contract.
        unsafe extern "C" fn $name(space: UnwAddrSpacePtr, $($arg: $ty),*) -> c_int {
            // SAFETY: BASE_LOCAL_SPACE is a relocated, process-lifetime handle.
            let table: *mut UnwAccessors =
                unsafe { $crate::addr_space::get_accessors(BASE_LOCAL_SPACE.cast()) };
            if table.is_null() {
                return UnwindError::NoInfo.to_c_return();
            }
            let Some(space) = space_for_base(space) else {
                return UnwindError::Invalid.to_c_return();
            };
            // SAFETY: The table belongs to the live local library.
            match unsafe { (*table).$name } {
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
                GENERIC_LOCAL_CURSOR_MAGIC, LOCAL_CURSOR_MAGIC, UnwAddrSpacePtr, UnwCursor, UnwDynInfo,
                UnwProcInfo, UnwWord,
            };
            use core::ffi::{c_int, c_void};

            $crate::native_generic_space!($arch, $namespace);
            pub(super) use space::{is_local_space, local_space_for_base, space_for_base};

            unsafe extern "C" {
                #[link_name = concat!("_UL", $namespace, "_init_local2")]
                fn base_init_local2(cursor: *mut UnwCursor, context: *mut c_void, flags: c_int) -> c_int;
                #[link_name = concat!("_UL", $namespace, "_set_cache_size")]
                pub(super) fn base_set_cache_size(as_ptr: *mut c_void, size: usize, flag: c_int) -> c_int;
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
                // this implementation's native layout, leaving other opaque layouts alone.
                if rc == 0 && unsafe { cursor.cast::<u64>().read() } == LOCAL_CURSOR_MAGIC {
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
