// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Common libunwind layouts parameterized by the target word and cursor length.

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering, fence};

use reunwind_core::{
    ByteOrder, ElfDynInfo, UnwCachingPolicy, UnwDynInfo as CoreDynInfo,
    UnwDynInfoList as CoreDynInfoList, UnwRegnum, UnwSaveLocType,
};

use crate::cache::RsCache;

/// Machine word (`unw_word_t` on x86-64 and AArch64).
pub type UnwWord = u64;

/// Signed machine word (`unw_sword_t` on x86-64 and AArch64).
pub type UnwSword = i64;

/// Floating-point register representation (`unw_fpreg_t`, C `long double` on the supported hosts).
///
/// Size (16 bytes) and alignment (16 bytes) match AMD64 System V psABI v1.0 §3.1.2 (Table 3.1).
/// Note: AMD64 psABI §3.2.3 classifies `long double` as `X87`/`X87UP` (passed on the stack
/// in `MEMORY` class); `unw_set_fpreg` must respect that calling convention when implemented.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct UnwFpreg(pub [u8; 16]);

/// Forward the third, by-value `long double` argument of an x86-64
/// `unw_set_fpreg` entry point to its pointer-taking implementation.
/// AMD64 System V psABI v1.0 §3.2.3 passes X87/X87UP in memory. The
/// return address occupies the first eight bytes at entry.
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! x86_64_fpreg_trampoline {
    ($target:path) => {
        core::arch::naked_asm!(
            "lea rdx, [rsp + 8]",
            "jmp {target}",
            target = sym $target,
        )
    };
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for u32 {}
    impl Sealed for u64 {}
}

/// A target's C `unw_word_t`. The host's pointer width is independent of this type.
pub trait CAbiWord: sealed::Sealed + Copy + Default + Into<u64> + core::fmt::Debug {
    /// Largest address representable by the target word.
    const MAX_ADDRESS: u64;

    /// Convert a value modulo the target word size. Check address bounds before narrowing.
    fn from_u64(value: u64) -> Self;
}

impl CAbiWord for u32 {
    const MAX_ADDRESS: u64 = u32::MAX as u64;

    fn from_u64(value: u64) -> Self {
        value as Self
    }
}

impl CAbiWord for u64 {
    const MAX_ADDRESS: u64 = u64::MAX;

    fn from_u64(value: u64) -> Self {
        value
    }
}

/// Ownership tag stored in every address space this implementation creates,
/// after the public accessor table and any padding that aligns a `u64` (four
/// bytes on Arm, none elsewhere). `"RUASPC02"` in ASCII. The companion
/// libraries use the private fields too, so change the tag with the layout.
pub const ADDR_SPACE_MAGIC: u64 = u64::from_le_bytes(*b"RUASPC02");

/// Bytes after the accessor table and the tag of an address space that this
/// library leaves to a foreign `unw_flush_cache(3)`.
///
/// The local and the generic library both export `unw_flush_cache`, so in a mixed
/// install libunwind's copy can receive a space that this library created. It
/// increments a counter shortly after the accessor table, clears the word or
/// two behind that, then frees and clears a list whose head follows its cache.
/// The head is at most 118,488 bytes in, on AArch64
/// ([commit 80cf9885](https://github.com/libunwind/libunwind/commit/80cf9885)).
/// `scripts/verify-mixed-flush.sh` tests this against real libraries.
pub const FOREIGN_FLUSH_BYTES: usize = 128 * 1024;

/// Words after [`UnwAddrSpace::owner_magic`] that can hold the foreign counter.
const FOREIGN_COUNTER_WORDS: usize = 8;

/// Storage that only a foreign `unw_flush_cache(3)` writes ([`FOREIGN_FLUSH_BYTES`]).
///
/// It starts out zeroed, so that a foreign flush finds an empty list. The
/// counter lands in `counters`, whose sum therefore changes with every flush.
#[repr(C)]
#[derive(Debug)]
struct ForeignFlush {
    counters: [AtomicU32; FOREIGN_COUNTER_WORDS],
    rest: UnsafeCell<[u8; FOREIGN_FLUSH_BYTES]>,
}

impl ForeignFlush {
    /// Return a value that differs after each foreign flush.
    #[inline]
    fn count(&self) -> u64 {
        let words = self.counters.iter();
        let count = words.fold(0, |sum, word| sum + u64::from(word.load(Ordering::Relaxed)));
        // What the flushing thread changed before its flush is visible to a
        // lookup that sees the new count.
        fence(Ordering::Acquire);
        count
    }
}

/// Opaque address space object (`struct unw_addr_space`).
#[repr(C)]
#[derive(Debug)]
pub struct UnwAddrSpace<const N: usize, W: CAbiWord = UnwWord, F: Copy = UnwFpreg> {
    pub accessors: UnwAccessors<N, W, F>,
    /// [`ADDR_SPACE_MAGIC`] when this implementation created the space. A
    /// mixed install (for example libunwind's generic library beside this
    /// local library) can bind another implementation's
    /// `unw_local_addr_space` to these entry points; only the accessor
    /// table above has a public layout (`unw_accessors_t`,
    /// `unw_create_addr_space(3)`), so ownership must be established here
    /// before any later, private field is interpreted.
    pub owner_magic: u64,
    foreign_flush: ForeignFlush,
    /// [`ForeignFlush::count`] when `rs_cache` was last flushed for it.
    foreign_flush_seen: AtomicU64,
    /// Raw `unw_caching_policy_t` (`c_int`); atomic because `unw_set_caching_policy` may run
    /// while other threads unwind through the same address space.
    pub caching_policy: AtomicI32,
    pub byte_order: ByteOrder,
    pub is_local: bool,
    /// The local and generic Arm libraries export independently writable unwind method flags.
    #[cfg(target_arch = "arm")]
    pub arm_unwind_method: Option<&'static AtomicI32>,
    pub(crate) iterate_phdr_func: AtomicPtr<()>,
    /// Use [`Self::cache`] to reach the cache of a live space.
    pub(crate) rs_cache: RsCache,
    /// Key of the process's dynamic unwind info list ([`crate::registry::DynListState`]) when
    /// `rs_cache` was last known to match it. Local address spaces flush their cache when the
    /// key changes, since `_U_dyn_register(3)` and `_U_dyn_cancel(3)` change which unwind info
    /// applies to an IP.
    pub dyn_list_key: AtomicU64,
    /// Whether each callback argument is a target of its own, so that
    /// `rs_cache` keeps their rows apart. Set by [`TargetHandle::claim`].
    keyed_by_arg: AtomicBool,
}

impl<const N: usize, W: CAbiWord, F: Copy> UnwAddrSpace<N, W, F> {
    /// Construct a static local address space instance with default Linux local accessors.
    // The libraries evaluate this at compile time. Only tests build the cache on the stack.
    #[allow(unknown_lints, clippy::large_unopt_stack_frames)]
    pub const fn new_local(accessors: UnwAccessors<N, W, F>) -> Self {
        Self {
            accessors,
            owner_magic: ADDR_SPACE_MAGIC,
            foreign_flush: ForeignFlush {
                counters: [const { AtomicU32::new(0) }; FOREIGN_COUNTER_WORDS],
                rest: UnsafeCell::new([0; FOREIGN_FLUSH_BYTES]),
            },
            foreign_flush_seen: AtomicU64::new(0),
            caching_policy: AtomicI32::new(UnwCachingPolicy::Global as c_int),
            byte_order: ByteOrder::NATIVE,
            is_local: true,
            #[cfg(target_arch = "arm")]
            arm_unwind_method: None,
            iterate_phdr_func: AtomicPtr::new(core::ptr::null_mut()),
            rs_cache: RsCache::new(),
            dyn_list_key: AtomicU64::new(0),
            keyed_by_arg: AtomicBool::new(false),
        }
    }

    /// Construct a remote address space by value for crate-internal static
    /// initialization and tests. Runtime creation uses
    /// [`crate::addr_space::create_addr_space_ordered`], which initializes
    /// the embedded cache in place and never puts it on the caller's stack.
    #[cfg(test)]
    #[allow(unknown_lints, clippy::large_unopt_stack_frames)]
    pub(crate) const fn new_remote(
        accessors: UnwAccessors<N, W, F>,
        byte_order: ByteOrder,
    ) -> Self {
        let mut space = core::mem::MaybeUninit::zeroed();
        // SAFETY: The slot is exclusive and zeroed. init_remote_at initializes the rest.
        unsafe {
            Self::init_remote_at(space.as_mut_ptr(), accessors, byte_order);
            space.assume_init()
        }
    }

    // SAFETY: dst must be exclusive, aligned and zeroed storage for one address space.
    pub(crate) const unsafe fn init_remote_at(
        dst: *mut Self,
        accessors: UnwAccessors<N, W, F>,
        byte_order: ByteOrder,
    ) {
        // SAFETY: Initialize the fields of the unpublished address space through raw
        // pointers. The cache gets its own disjoint, correctly aligned storage. The
        // foreign flush fields stay zeroed, which leaves their pages unused.
        unsafe {
            (&raw mut (*dst).accessors).write(accessors);
            (&raw mut (*dst).owner_magic).write(ADDR_SPACE_MAGIC);
            (&raw mut (*dst).caching_policy).write(AtomicI32::new(UnwCachingPolicy::None as c_int));
            (&raw mut (*dst).byte_order).write(byte_order);
            (&raw mut (*dst).is_local).write(false);
            #[cfg(target_arch = "arm")]
            (&raw mut (*dst).arm_unwind_method).write(None);
            (&raw mut (*dst).iterate_phdr_func).write(AtomicPtr::new(core::ptr::null_mut()));
            RsCache::init_at(&raw mut (*dst).rs_cache);
            (&raw mut (*dst).dyn_list_key).write(AtomicU64::new(0));
            (&raw mut (*dst).keyed_by_arg).write(AtomicBool::new(false));
        }
    }

    /// Borrow the register-state cache, flushed if a foreign `unw_flush_cache(3)`
    /// ran on this space since the last call. This never blocks.
    ///
    /// Call it once per lookup, before reading unwind info: a later foreign flush
    /// invalidates what the lookup caches when the next lookup calls this.
    ///
    /// # Safety
    /// `as_ptr` must point to a live space that this implementation created.
    #[inline]
    pub unsafe fn cache<'a>(as_ptr: *const Self) -> &'a RsCache {
        // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Keep
        // zeroed storage where libunwind's unw_flush_cache writes, and treat a
        // write there as a flush.
        // Why: Both the local and the generic library export the function, so
        // link order can hand libunwind a space that this library created.
        //
        // SAFETY: The caller guarantees a live space of this layout. Borrow only
        // synchronized fields.
        let (foreign, seen, cache) = unsafe {
            (
                &(*as_ptr).foreign_flush,
                &(*as_ptr).foreign_flush_seen,
                &(*as_ptr).rs_cache,
            )
        };
        cache.sync_foreign_flush(seen, foreign.count());
        cache
    }

    /// The target whose rows a lookup with `arg` may use ([`crate::cache::RsCache`]).
    ///
    /// Pass the returned token to [`crate::cache::RsCache::lookup_context`] so `keyed_by_arg`
    /// is read with `Acquire` ordering after the cache epoch.
    pub fn cache_target(&self, arg: *mut c_void) -> CacheTarget<'_> {
        if self.is_local {
            CacheTarget::UNKEYED
        } else {
            CacheTarget {
                keyed: Some(&self.keyed_by_arg),
                arg: arg as usize as u64,
            }
        }
    }

    /// Whether `as_ptr` names a space this implementation created.
    ///
    /// # Safety
    /// `as_ptr` must be null or point to a live `unw_addr_space_t` of some
    /// libunwind implementation. Every such space extends past this
    /// layout's tag offset. The tag is read unaligned, because another
    /// implementation's space need only be aligned for its accessor table
    /// (four bytes on Arm, where this layout pads to eight). Every bit
    /// pattern is a valid `u64`, and no other field is interpreted.
    pub unsafe fn is_own(as_ptr: *const Self) -> bool {
        if as_ptr.is_null() {
            return false;
        }
        // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Tell
        // our spaces apart by a tag after the public accessor table.
        //
        // SAFETY: The caller guarantees a live address space that covers
        // the tag offset. The projection needs no alignment, and the tag
        // is read unaligned.
        unsafe { (&raw const (*as_ptr).owner_magic).read_unaligned() == ADDR_SPACE_MAGIC }
    }

    /// Classify a handle for native dispatch without interpreting a foreign
    /// implementation's private bytes as a Rust bool.
    ///
    /// # Safety
    /// Same as [`Self::is_own`].
    pub unsafe fn locality(as_ptr: *const Self) -> Option<bool> {
        // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject
        // unknown layouts before selecting local cursor or table semantics.
        //
        // SAFETY: The caller guarantees a live handle or null. Only the
        // tagged layout contains an initialized is_local field here.
        unsafe { Self::is_own(as_ptr).then(|| (*as_ptr).is_local) }
    }
}

/// Part of a companion library's handle, the callback argument that stands
/// for one process or core file.
#[derive(Debug, Default)]
pub struct TargetHandle {
    /// The space that this handle was last used with, only for comparison.
    space: AtomicPtr<()>,
    /// Private unwind information for ELF64 text-relative FDEs.
    #[cfg(target_pointer_width = "64")]
    pub text_frames: crate::dwarf::TextFrames,
}

impl TargetHandle {
    /// Keep the cached rows of this handle's target apart from the rows of
    /// other handles used with the same remote space. Call it from
    /// `access_reg`, which `unw_init_remote(3)` invokes before any lookup.
    ///
    /// A handle can get the address of a destroyed one, so its first use
    /// with a space discards the cached rows.
    ///
    /// # Safety
    /// `as_ptr` must be null or name a live address space of any
    /// implementation, as for [`UnwAddrSpace::is_own`].
    #[inline]
    pub unsafe fn claim<const N: usize, W: CAbiWord, F: Copy>(
        &self,
        as_ptr: UnwAddrSpacePtr<N, W, F>,
    ) {
        // SAFETY: The caller passes null or a live space.
        if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
            return;
        }
        // SAFETY: This is a live space of this implementation. The fields
        // are constant or atomic, and the cache synchronizes itself.
        let (is_local, keyed, cache) = unsafe {
            (
                (*as_ptr).is_local,
                &(*as_ptr).keyed_by_arg,
                &(*as_ptr).rs_cache,
            )
        };
        if is_local {
            return;
        }
        // DEVIATION(companion-cache-per-handle, unw_init_remote man page): Keep
        // the cached rows of each _UPT_create or _UCD_create handle apart. The
        // pinned library applies the rows of one process to another that has
        // different code at the same address, which ends the walk early or
        // gives wrong callers. Programs that use one address space for several
        // processes, such as strace -f -k, get the right stacks without
        // flushing at each switch. Each handle fills its own rows, so threads
        // traced through separate handles look up more procedures.
        // Why: The argument selects the entity to unwind, but at commit
        // 80cf9885 the cache of an address space is shared by all arguments.
        // Other callback tables keep that behaviour, because perf passes a new
        // argument for every sample of the same process.
        let space = as_ptr.cast::<()>();
        if !keyed.load(Ordering::Acquire) || self.space.load(Ordering::Acquire) != space {
            // Release-store `keyed` before flushing so any lookup that observes the new epoch
            // in `lookup_context` also observes `keyed == true` via its Acquire load.
            keyed.store(true, Ordering::Release);
            cache.flush(0, 0);
            self.space.store(space, Ordering::Release);
        }
    }
}

/// Identifies whether a cache lookup is partitioned by callback argument.
#[derive(Copy, Clone, Debug)]
pub struct CacheTarget<'a> {
    keyed: Option<&'a AtomicBool>,
    arg: u64,
}

impl CacheTarget<'_> {
    /// A space whose lookups share rows without per-handle keying.
    pub const UNKEYED: Self = Self {
        keyed: None,
        arg: 0,
    };

    /// Whether this space keeps cached rows partitioned by callback argument.
    /// Call after reading [`crate::cache::RsCache::epoch`].
    #[inline]
    pub(crate) fn is_keyed(self) -> bool {
        self.keyed.is_some_and(|k| k.load(Ordering::Acquire))
    }

    /// Raw callback argument identifying the target process or core file.
    #[inline]
    pub(crate) fn arg(self) -> u64 {
        self.arg
    }
}

/// Pointer handle to an address space (`unw_addr_space_t`).
pub type UnwAddrSpacePtr<const N: usize, W = UnwWord, F = UnwFpreg> = *mut UnwAddrSpace<N, W, F>;

/// Shared prefix of local cursors initialized by either native library.
#[repr(C)]
#[derive(Debug)]
pub struct CursorHeader<const N: usize, F: Copy> {
    pub magic: u64,
    pub space: UnwAddrSpacePtr<N, UnwWord, F>,
}

/// Each native library publishes its own statically initialized local address space.
#[derive(Debug)]
pub struct LocalSpace<const N: usize, F: Copy, W: CAbiWord = UnwWord>(
    core::cell::UnsafeCell<UnwAddrSpace<N, W, F>>,
);

// SAFETY: Accessors are initialized before publication. Shared cache and
// iterator configuration use the address space's synchronized fields.
unsafe impl<const N: usize, F: Copy, W: CAbiWord> Sync for LocalSpace<N, F, W> {}

impl<const N: usize, F: Copy, W: CAbiWord> LocalSpace<N, F, W> {
    // Like new_local, this wraps the embedded cache in a static initializer.
    #[allow(unknown_lints, clippy::large_unopt_stack_frames)]
    pub const fn new(accessors: UnwAccessors<N, W, F>) -> Self {
        Self(core::cell::UnsafeCell::new(UnwAddrSpace::new_local(
            accessors,
        )))
    }

    #[cfg(target_arch = "arm")]
    #[allow(unknown_lints, clippy::large_unopt_stack_frames)]
    pub const fn new_arm(accessors: UnwAccessors<N, W, F>, method: &'static AtomicI32) -> Self {
        let mut local = Self::new(accessors);
        local.0.get_mut().arm_unwind_method = Some(method);
        local
    }

    pub const fn as_ptr(&self) -> UnwAddrSpacePtr<N, W, F> {
        self.0.get()
    }
}

/// Public unwind cursor buffer (`unw_cursor_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwCursor<const N: usize, W: CAbiWord = UnwWord> {
    /// Private cursor overlays can contain padding and leave trailing words
    /// untouched. Rust assignment must preserve their initialization state.
    pub opaque: [core::mem::MaybeUninit<W>; N],
}

impl<const N: usize, W: CAbiWord> Default for UnwCursor<N, W> {
    /// Storage for an initializer such as `unw_init_remote`.
    fn default() -> Self {
        Self {
            opaque: [core::mem::MaybeUninit::uninit(); N],
        }
    }
}

/// Empty target-dependent placeholder matching `UNW_EMPTY_STRUCT` (`uint8_t unused`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct UnwTdepSaveLoc {
    pub unused: u8,
}

/// Empty target-dependent auxiliary proc-info (`unw_tdep_proc_info_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct UnwTdepProcInfo {
    pub unused: u8,
}

/// Procedure metadata (`unw_proc_info_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UnwProcInfo<W: CAbiWord = UnwWord> {
    pub start_ip: W,
    pub end_ip: W,
    pub lsda: W,
    pub handler: W,
    pub gp: W,
    pub flags: W,
    pub format: c_int,
    pub unwind_info_size: c_int,
    pub unwind_info: *mut c_void,
    pub extra: UnwTdepProcInfo,
}

/// Save-location payload union inside `unw_save_loc_t`.
#[repr(C)]
#[derive(Copy, Clone)]
pub union UnwSaveLocUnion<W: CAbiWord = UnwWord> {
    pub addr: W,
    pub regnum: UnwRegnum,
}

impl<W: CAbiWord> core::fmt::Debug for UnwSaveLocUnion<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnwSaveLocUnion(..)")
    }
}

/// Register save-location descriptor (`unw_save_loc_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UnwSaveLoc<W: CAbiWord = UnwWord> {
    pub kind: UnwSaveLocType,
    pub u: UnwSaveLocUnion<W>,
    pub extra: UnwTdepSaveLoc,
}

/// Callback signature for `unw_reg_states_iterate`.
pub type UnwRegStatesCallback<W = UnwWord> = Option<
    unsafe extern "C" fn(
        token: *mut c_void,
        reg_states_data: *mut c_void,
        reg_states_data_size: usize,
        start_ip: W,
        end_ip: W,
    ) -> c_int,
>;

/// Opaque `struct dl_phdr_info` forward declaration.
#[repr(C)]
#[derive(Debug)]
pub struct DlPhdrInfo {
    _private: [u8; 0],
}

/// Callback type passed to `dl_iterate_phdr`-compatible hooks (`unw_iterate_phdr_callback_t`).
pub type UnwIteratePhdrCallback =
    Option<unsafe extern "C" fn(info: *mut DlPhdrInfo, size: usize, data: *mut c_void) -> c_int>;

/// Custom `dl_iterate_phdr` replacement hook (`unw_iterate_phdr_func_t`).
pub type UnwIteratePhdrFunc =
    Option<unsafe extern "C" fn(cb: UnwIteratePhdrCallback, data: *mut c_void) -> c_int>;

/// Address-space callback table (`unw_accessors_t`). `F` is the target's `unw_fpreg_t`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct UnwAccessors<const N: usize, W: CAbiWord = UnwWord, F: Copy = UnwFpreg> {
    pub find_proc_info: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            ip: W,
            pi: *mut UnwProcInfo<W>,
            need_unwind_info: c_int,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub put_unwind_info: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            pi: *mut UnwProcInfo<W>,
            arg: *mut c_void,
        ),
    >,
    pub get_dyn_info_list_addr: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            dilap: *mut W,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub access_mem: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            addr: W,
            valp: *mut W,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub access_reg: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            regnum: UnwRegnum,
            valp: *mut W,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub access_fpreg: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            regnum: UnwRegnum,
            valp: *mut F,
            write: c_int,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub resume: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            cursor: *mut UnwCursor<N, W>,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub get_proc_name: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            ip: W,
            buf: *mut c_char,
            buf_len: usize,
            offp: *mut W,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub get_elf_filename: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            ip: W,
            buf: *mut c_char,
            buf_len: usize,
            offp: *mut W,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub get_proc_ip_range: Option<
        unsafe extern "C" fn(
            as_ptr: UnwAddrSpacePtr<N, W, F>,
            ip: W,
            start: *mut W,
            end: *mut W,
            arg: *mut c_void,
        ) -> c_int,
    >,
    pub ptrauth_insn_mask:
        Option<unsafe extern "C" fn(as_ptr: UnwAddrSpacePtr<N, W, F>, arg: *mut c_void) -> W>,
}

impl<const N: usize, W: CAbiWord, F: Copy> UnwAccessors<N, W, F> {
    /// Construct an all-`None` accessor table.
    pub const fn empty() -> Self {
        Self {
            find_proc_info: None,
            put_unwind_info: None,
            get_dyn_info_list_addr: None,
            access_mem: None,
            access_reg: None,
            access_fpreg: None,
            resume: None,
            get_proc_name: None,
            get_elf_filename: None,
            get_proc_ip_range: None,
            ptrauth_insn_mask: None,
        }
    }
}

impl<const N: usize, W: CAbiWord, F: Copy> core::fmt::Debug for UnwAccessors<N, W, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnwAccessors { .. }")
    }
}

/// Concrete 64-bit `unw_dyn_info_t`.
pub type UnwDynInfo = CoreDynInfo<UnwWord>;

/// Concrete 64-bit `unw_dyn_info_list_t`.
pub type UnwDynInfoList = CoreDynInfoList<UnwWord>;

/// Concrete 64-bit `struct elf_dyn_info`.
pub type UnwElfDynInfo = ElfDynInfo<UnwWord>;
