// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Fixed-capacity, nonblocking cache for evaluated DWARF rows.

use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};

use reunwind_core::{UnwCachingPolicy, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule};

use crate::abi::{CacheTarget, UnwProcInfo, UnwTdepProcInfo};
use crate::registry::DynListState;

/// Number of independently locked shards in the register-state cache (power of two).
pub const RS_CACHE_SHARDS: usize = 16;

/// Entries per shard (`RS_CACHE_SHARDS * RS_CACHE_SHARD_ENTRIES = 128` total slots).
pub const RS_CACHE_SHARD_ENTRIES: usize = 8;

/// Total entries in the fixed-size register-state cache (power of two).
pub const RS_CACHE_ENTRIES: usize = RS_CACHE_SHARDS * RS_CACHE_SHARD_ENTRIES;

/// Compact lookup tag stored contiguously so shard probes scan 3 cache lines without touching
/// the ~1 KiB [`RsCacheEntry`] rows.
#[derive(Copy, Clone, Debug)]
struct CacheKey {
    /// [`RsCache`] epoch whose lookup filled this slot (`0` marks an empty slot; live epochs
    /// start at `1`).
    epoch: u64,
    /// `0` for `UNW_CACHE_GLOBAL`, or the host thread pointer for `UNW_CACHE_PER_THREAD`.
    /// The callback argument in a space whose arguments are separate targets.
    thread_tag: u64,
    lookup_ip: u64,
}

impl CacheKey {
    const fn empty() -> Self {
        Self {
            epoch: 0,
            thread_tag: 0,
            lookup_ip: 0,
        }
    }
}

/// Cached register-state payload for a single lookup PC.
#[derive(Copy, Clone, Debug)]
struct RsCacheEntry {
    start_ip: u64,
    end_ip: u64,
    lsda: u64,
    handler: u64,
    gp: u64,
    flags: u64,
    format: c_int,
    cfi: CfiRegState,
}

impl RsCacheEntry {
    const fn empty() -> Self {
        Self {
            start_ip: 0,
            end_ip: 0,
            lsda: 0,
            handler: 0,
            gp: 0,
            flags: 0,
            format: 0,
            cfi: CfiRegState::new(0, 0, false),
        }
    }

    #[inline]
    fn proc_info(&self) -> UnwProcInfo {
        UnwProcInfo {
            start_ip: self.start_ip,
            end_ip: self.end_ip,
            lsda: self.lsda,
            handler: self.handler,
            gp: self.gp,
            flags: self.flags,
            format: self.format,
            unwind_info_size: 0,
            unwind_info: core::ptr::null_mut(),
            extra: UnwTdepProcInfo::default(),
        }
    }
}

/// Independently locked 8-way set-associative shard of [`RsCache`] entries so threads avoid lock
/// contention and signal-handler re-entrancy stays non-blocking (`try_lock`). Intentionally not
/// reset across `fork()`; see `docs/intended-behaviour.md`.
#[derive(Debug)]
struct RsCacheShard {
    locked: AtomicBool,
    /// 7-bit binary Tree-PLRU state (bit 0 = root, bits 1..3 = inner nodes, bits 3..7 = leaves).
    plru: UnsafeCell<u8>,
    /// Only reached through an [`RsCacheShardGuard`], i.e. while `locked` is held.
    keys: UnsafeCell<[CacheKey; RS_CACHE_SHARD_ENTRIES]>,
    entries: UnsafeCell<[RsCacheEntry; RS_CACHE_SHARD_ENTRIES]>,
    dyn_list: UnsafeCell<DynListAddress>,
}

/// Update 7-bit binary Tree-PLRU so every ancestor of `way` points away from it.
#[inline]
fn plru_touch(bits: &mut u8, way: usize) {
    let w = way as u8;
    let b0 = ((w >> 2) & 1) ^ 1;
    let n1 = 1 + ((w >> 2) & 1);
    let b1 = ((w >> 1) & 1) ^ 1;
    let n2 = 3 + ((w >> 1) & 3);
    let b2 = (w & 1) ^ 1;
    *bits = (*bits & !(1 | (1 << n1) | (1 << n2))) | b0 | (b1 << n1) | (b2 << n2);
}

/// Choose the pseudo-LRU victim way in `0..ways` (where `ways` is a power of two in `1..=8`).
#[inline]
fn plru_victim(bits: u8, ways: usize) -> usize {
    match ways {
        1 => 0,
        2 => usize::from((bits >> 3) & 1),
        4 => {
            let b1 = (bits >> 1) & 1;
            let b2 = (bits >> (3 + b1)) & 1;
            usize::from((b1 << 1) | b2)
        }
        _ => {
            let b0 = bits & 1;
            let b1 = (bits >> (1 + b0)) & 1;
            let b2 = (bits >> (3 + (b0 << 1) + b1)) & 1;
            usize::from((b0 << 2) | (b1 << 1) | b2)
        }
    }
}

#[derive(Debug, Copy, Clone)]
struct DynListAddress {
    /// Live epoch (`0` marks an empty slot).
    epoch: u64,
    thread_tag: u64,
    address: u64,
}

impl DynListAddress {
    const fn empty() -> Self {
        Self {
            epoch: 0,
            thread_tag: 0,
            address: 0,
        }
    }
}

// SAFETY: All cells are only accessed through `RsCacheShardGuard`, which exists only while its
// creator owns `locked` (taken by a successful compare-exchange, never by waiting). A second
// thread or a signal handler interrupting the owner fails `try_lock` and never touches
// any cell. All cells hold plain Copy data.
unsafe impl Sync for RsCacheShard {}

impl RsCacheShard {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            plru: UnsafeCell::new(0),
            keys: UnsafeCell::new([CacheKey::empty(); RS_CACHE_SHARD_ENTRIES]),
            entries: UnsafeCell::new([RsCacheEntry::empty(); RS_CACHE_SHARD_ENTRIES]),
            dyn_list: UnsafeCell::new(DynListAddress::empty()),
        }
    }

    /// Take the shard lock without waiting; `None` if it is held (by another thread, or by
    /// the code a signal handler interrupted on this thread).
    #[inline]
    fn try_lock(&self) -> Option<RsCacheShardGuard<'_>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| RsCacheShardGuard { shard: self })
    }
}

/// Exclusive access to one [`RsCacheShard`]'s entries; releases the lock on drop.
struct RsCacheShardGuard<'a> {
    shard: &'a RsCacheShard,
}

impl RsCacheShardGuard<'_> {
    #[inline]
    fn dyn_list(&mut self) -> &mut DynListAddress {
        // SAFETY: Only this guard holds the shard lock. The borrow cannot outlive it.
        unsafe { &mut *self.shard.dyn_list.get() }
    }

    #[inline]
    fn find_way(
        &self,
        ways: usize,
        cur_epoch: u64,
        thread_tag: u64,
        lookup_ip: u64,
    ) -> Option<usize> {
        // SAFETY: This guard owns `shard.locked` until drop, so no concurrent writer exists.
        let keys = unsafe { &*self.shard.keys.get() };
        for (way, key) in keys[..ways].iter().enumerate() {
            if key.epoch == cur_epoch && key.thread_tag == thread_tag && key.lookup_ip == lookup_ip
            {
                // SAFETY: This guard owns `shard.locked` exclusively until drop.
                plru_touch(unsafe { &mut *self.shard.plru.get() }, way);
                return Some(way);
            }
        }
        None
    }

    #[inline]
    fn entry(&self, idx: usize) -> &RsCacheEntry {
        // SAFETY: This guard owns `shard.locked` until drop, so no concurrent writer exists.
        let entries = unsafe { &*self.shard.entries.get() };
        &entries[idx]
    }

    #[inline]
    fn store(
        &mut self,
        ways: usize,
        cur_epoch: u64,
        thread_tag: u64,
        lookup_ip: u64,
        entry: RsCacheEntry,
    ) {
        // SAFETY: This guard owns `shard.locked` exclusively until drop.
        let (keys, entries, plru) = unsafe {
            (
                &mut *self.shard.keys.get(),
                &mut *self.shard.entries.get(),
                &mut *self.shard.plru.get(),
            )
        };
        let mut stale = None;
        let mut target = None;
        for (way, key) in keys[..ways].iter().enumerate() {
            if key.epoch == cur_epoch && key.thread_tag == thread_tag && key.lookup_ip == lookup_ip
            {
                target = Some(way);
                break;
            }
            if stale.is_none() && key.epoch != cur_epoch {
                stale = Some(way);
            }
        }
        let way = if let Some(way) = target {
            way
        } else if let Some(way) = stale {
            if way == 0 {
                // Start Tree-PLRU state deterministically after a flush invalidates slot 0.
                *plru = 0;
            }
            way
        } else {
            plru_victim(*plru, ways)
        };
        plru_touch(plru, way);
        keys[way] = CacheKey {
            epoch: cur_epoch,
            thread_tag,
            lookup_ip,
        };
        entries[way] = entry;
    }
}

impl Drop for RsCacheShardGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.shard.locked.store(false, Ordering::Release);
    }
}

/// Cache epoch observed before a lookup that may be inserted into [`RsCache`].
///
/// Obtain it with [`RsCache::epoch`] *before* calling `find_proc_info`, and hand it to
/// [`RsCache::insert_for_thread`]: if any flush happened in between, the result is discarded.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RsCacheEpoch(u64);

/// Read the current thread's unique x86-64 ELF TLS Variant II thread pointer (`%fs:0`)
/// (Ulrich Drepper, *ELF Handling For Thread-Local Storage* §3.4.2; Linux `arch_prctl(ARCH_SET_FS)`).
///
/// Single instruction, zero syscalls, zero heap allocations, async-signal-safe on glibc and musl.
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u64;
    // SAFETY: Linux x86-64 places the self-pointer of the active TCB at `%fs:0`.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr fs:[0]",
            out(reg) tp,
            options(nostack, pure, readonly, preserves_flags),
        );
    }
    if tp == 0 { 1 } else { tp }
}

/// Read the i386 TLS self pointer (Intel386 psABI v1.2, Table 6.3).
#[cfg(target_arch = "x86")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u32;
    // SAFETY: Linux i386 initializes the thread's GS segment with its TCB self pointer at offset 0.
    unsafe {
        core::arch::asm!("mov {}, dword ptr gs:[0]", out(reg) tp, options(nostack, pure, readonly, preserves_flags));
    }
    u64::from(tp.max(1))
}

/// Read the Armv7-A userspace TLS pointer (Arm ARM, TPIDRURO).
#[cfg(target_arch = "arm")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u32;
    // SAFETY: Linux sets the user-readable thread ID register for each thread.
    unsafe {
        core::arch::asm!("mrc p15, 0, {}, c13, c0, 3", out(reg) tp, options(nostack, nomem, preserves_flags))
    };
    u64::from(tp.max(1))
}

/// Read the AArch64 userspace thread pointer (Arm ARM, TPIDR_EL0).
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u64;
    // SAFETY: TPIDR_EL0 is the user-readable TLS thread pointer and has no read side effects.
    unsafe {
        core::arch::asm!("mrs {tp}, tpidr_el0", tp = out(reg) tp, options(nostack, nomem, preserves_flags));
    }
    if tp == 0 { 1 } else { tp }
}

/// LoongArch Procedure Call Standard, "General-purpose registers": r2 is the thread pointer.
#[cfg(target_arch = "loongarch64")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u64;
    // SAFETY: Reading the calling thread's reserved TLS register does not modify it.
    unsafe { core::arch::asm!("move {}, $tp", out(reg) tp, options(nostack, nomem)) };
    tp.max(1)
}

/// Read the RV64 TLS thread pointer (RISC-V psABI, Integer Register Convention, x4).
#[cfg(target_arch = "riscv64")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u64;
    // SAFETY: Reading the unallocatable tp register does not modify it or touch memory.
    unsafe { core::arch::asm!("mv {}, tp", out(reg) tp, options(nostack, nomem)) };
    tp.max(1)
}

/// Linux s390x uses access registers 0 and 1 for the high and low halves of the TCB
/// pointer (ELF Handling for Thread-Local Storage, s390x ABI).
#[cfg(target_arch = "s390x")]
#[inline]
pub fn current_thread_tag() -> u64 {
    let tp: u64;
    // SAFETY: EAR reads the calling thread's access registers without modifying them.
    unsafe {
        core::arch::asm!(
            "ear {tp}, %a0",
            "sllg {tp}, {tp}, 32",
            "ear {tp}, %a1",
            tp = out(reg) tp,
            options(nostack, nomem, preserves_flags),
        );
    }
    tp.max(1)
}

/// Lock-sharded, fixed-size `#![no_std]` DWARF register-state cache referenced by an address space.
///
/// Supports both `UNW_CACHE_GLOBAL` (shared across threads, `thread_tag = 0`) and
/// `UNW_CACHE_PER_THREAD` (entries keyed by thread pointer with zero `malloc` or TSD keys).
///
/// All methods take `&self`, so threads sharing an address space never hold aliasing `&mut`
/// references. Nothing here waits:
/// - lookups and inserts `try_lock` one shard and treat a held lock as a miss or a skipped
///   insert, so a signal handler re-entering the cache on the same thread cannot deadlock;
/// - flushes only advance an atomic epoch, which invalidates every entry filled under an
///   older epoch without touching any shard;
/// - an insert carries the epoch its lookup started under and is dropped if a flush happened
///   in between, so a lookup racing `dlclose` + `unw_flush_cache` cannot cache a stale row.
///
/// All fields start at zero so static caches live in `.bss` rather than `.data`.
#[derive(Debug)]
pub struct RsCache {
    /// Flush counter starting at `0`; live epoch is `epoch.wrapping_add(1)` so empty slots
    /// keep `epoch == 0`. A `u64` cannot wrap back to `0` in practice (2^64 flushes).
    epoch: AtomicU64,
    /// Active power-of-two slot count (`unw_set_cache_size(3)`), with `0` representing the
    /// default [`RS_CACHE_ENTRIES`].
    active_slots: AtomicU32,
    shards: [RsCacheShard; RS_CACHE_SHARDS],
}

// SplitMix64 finalizer (Steele, Lea, Flood, OOPSLA 2014).
#[inline]
const fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

// Publish the list state only after the epoch change. A signal interrupting
// before the flush must still see a mismatch and perform its own flush.
// Losing a race with another publisher costs at most an extra invalidation.
fn publish_state(seen: &AtomicU64, key: u64, invalidate: impl FnOnce()) {
    let previous = seen.load(Ordering::Acquire);
    if previous != key {
        invalidate();
        let _ = seen.compare_exchange(previous, key, Ordering::Release, Ordering::Relaxed);
    }
}

impl RsCache {
    /// Discard rows invalidated by _U_dyn_register(3) or _U_dyn_cancel(3)
    /// before making the captured list state visible to other readers.
    /// Callers must not cache the row of a registered procedure while
    /// [`DynListState::cancels_silently`].
    pub fn sync_dyn_list(&self, seen: &AtomicU64, state: DynListState) {
        publish_state(seen, state.key(), || self.flush(0, 0));
    }

    /// Flush once `count`, the number of flushes by a foreign library, moves on.
    pub(crate) fn sync_foreign_flush(&self, seen: &AtomicU64, count: u64) {
        publish_state(seen, count, || self.flush(0, 0));
    }

    /// Create an empty, all-zero register-state cache so static instances live in `.bss`.
    pub const fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            active_slots: AtomicU32::new(0),
            shards: [const { RsCacheShard::new() }; RS_CACHE_SHARDS],
        }
    }

    #[inline]
    fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire).wrapping_add(1)
    }

    /// First shard of a thread's window. Global entries (tag zero) start at shard zero.
    #[inline]
    fn first_shard(thread_tag: u64) -> usize {
        if thread_tag == 0 {
            0
        } else {
            (mix64(thread_tag) >> 60) as usize
        }
    }

    /// Map a key to its 8-way set-associative shard and active way count. Windows of threads
    /// with distinct first shards stay disjoint up to eight slots; larger ones spread across
    /// multiple shards so a single thread can use the full pool.
    #[inline]
    fn locate(&self, lookup_ip: u64, thread_tag: u64) -> (usize, usize) {
        const {
            assert!(RS_CACHE_SHARD_ENTRIES.is_power_of_two());
        }
        let raw = self.active_slots.load(Ordering::Relaxed);
        let active = if raw == 0 {
            RS_CACHE_ENTRIES
        } else {
            (raw as usize).min(RS_CACHE_ENTRIES)
        };
        let (ways, shard_mask) = if active <= RS_CACHE_SHARD_ENTRIES {
            (active, 0)
        } else {
            (
                RS_CACHE_SHARD_ENTRIES,
                (active >> RS_CACHE_SHARD_ENTRIES.trailing_zeros()) - 1,
            )
        };
        let shard_off = (mix64(lookup_ip) >> 60) as usize & shard_mask;
        let shard_idx = (Self::first_shard(thread_tag) + shard_off) & (RS_CACHE_SHARDS - 1);
        (shard_idx, ways)
    }

    /// Snapshot the current live epoch value for validating [`FastTraceCache`] hits.
    #[inline]
    pub fn epoch_value(&self) -> u64 {
        self.current_epoch()
    }

    /// Read the raw configured active-slot count (`0` means default [`RS_CACHE_ENTRIES`]).
    #[inline]
    pub fn active_slots_raw(&self) -> u32 {
        self.active_slots.load(Ordering::Relaxed)
    }

    /// Snapshot the current epoch; take it before the lookup whose result will be inserted.
    #[inline]
    pub fn epoch(&self) -> RsCacheEpoch {
        RsCacheEpoch(self.current_epoch())
    }

    /// The epoch and tag for a lookup, or `None` if caching is off. `target` is
    /// [`crate::abi::UnwAddrSpace::cache_target`]. unw_set_caching_policy(3) lets
    /// per-thread caching fall back on a shared cache, so its rows need no thread tag.
    pub fn lookup_context(
        &self,
        policy: &AtomicI32,
        target: CacheTarget<'_>,
    ) -> Option<(RsCacheEpoch, u64)> {
        let epoch = self.epoch();
        let policy = policy.load(Ordering::Relaxed);
        if policy == UnwCachingPolicy::None as c_int {
            return None;
        }
        let tag = if target.is_keyed() {
            // Avoid colliding a null callback argument with the global tag `0`.
            if target.arg() == 0 {
                return None;
            }
            target.arg()
        } else if policy == UnwCachingPolicy::PerThread as c_int {
            current_thread_tag()
        } else {
            0
        };
        Some((epoch, tag))
    }

    /// unw_create_addr_space(3), GET_DYN_INFO_LIST_ADDR. Cache successful
    /// addresses (including zero) under the same policy and flush epoch as
    /// the rows. Never hold the shard across a user callback.
    pub(crate) fn dyn_list_address(
        &self,
        policy: &AtomicI32,
        target: CacheTarget<'_>,
        fetch: impl FnOnce() -> Result<Option<u64>, UnwindError>,
    ) -> Result<Option<u64>, UnwindError> {
        let Some((epoch, thread_tag)) = self.lookup_context(policy, target) else {
            return fetch();
        };
        let shard = &self.shards[Self::first_shard(thread_tag)];
        if let Some(mut guard) = shard.try_lock() {
            let hit = *guard.dyn_list();
            if hit.epoch == epoch.0 && hit.thread_tag == thread_tag {
                return Ok(Some(hit.address));
            }
        }
        let Some(address) = fetch()? else {
            return Ok(None);
        };
        if let Some(mut guard) = shard.try_lock()
            && self.epoch() == epoch
        {
            *guard.dyn_list() = DynListAddress {
                epoch: epoch.0,
                thread_tag,
                address,
            };
        }
        Ok(Some(address))
    }

    /// Configure the active power-of-two cache slot count (`1..=RS_CACHE_ENTRIES`)
    /// and flush existing entries if it changed (`unw_set_cache_size(3)`).
    ///
    /// Requests above `RS_CACHE_ENTRIES` return `Err(UnwindError::NoMem)` without
    /// changing the active slot count or flushing existing entries.
    pub fn set_size(&self, requested: usize) -> Result<(), UnwindError> {
        // DEVIATION(fixed-rs-cache-capacity, unw_set_cache_size man page): Reject
        // cache size requests above the fixed 128-slot pool with `-UNW_ENOMEM`
        // without changing the active slot count or flushing existing entries.
        // libunwind grows its heap-backed cache on demand (for example,
        // `test-flush-cache.c` requests 1023 slots).
        // Why: Upstream added configurable heap-backed cache sizing in commit
        // a51cf490. reunwind keeps a fixed-capacity, allocation-free inline
        // register-state cache so unwinding never allocates from the system heap;
        // `unw_set_cache_size(3)` requires holding at least `size` items and
        // specifies `UNW_ENOMEM` when the requested size cannot be established.
        if requested > RS_CACHE_ENTRIES {
            return Err(UnwindError::NoMem);
        }
        let pow2 = requested.max(1).next_power_of_two() as u32;
        let prev = self.active_slots.swap(pow2, Ordering::Relaxed);
        let effective_prev = if prev == 0 {
            RS_CACHE_ENTRIES as u32
        } else {
            prev
        };
        if effective_prev != pow2 {
            self.flush(0, 0);
        }
        Ok(())
    }

    /// Fetch on a miss with no shard lock held while reading unwind data or
    /// invoking user callbacks. The fetched flag says whether to keep the
    /// row. A concurrent policy change, resize, or flush discards any
    /// insert whose lookup began under the previous epoch.
    ///
    /// `consume` borrows the row, because a row is about 1 KiB and moving it out
    /// would copy it again. No shard lock is held during the call.
    pub fn lookup_or_fetch<R>(
        &self,
        policy: &AtomicI32,
        target: CacheTarget<'_>,
        ip: u64,
        fetch: impl FnOnce() -> Result<(UnwProcInfo, CfiRegState, bool), UnwindError>,
        consume: impl FnOnce(UnwProcInfo, &CfiRegState) -> R,
    ) -> Result<R, UnwindError> {
        let context = self.lookup_context(policy, target);
        if let Some((_, tag)) = context {
            let mut row = MaybeUninit::uninit();
            if let Some(pi) = self.read_into(ip, tag, &mut row) {
                // SAFETY: read_into initializes the row for a hit.
                return Ok(consume(pi, unsafe { row.assume_init_ref() }));
            }
        }
        let (pi, row, keep) = fetch()?;
        if keep && let Some((epoch, tag)) = context {
            self.insert_for_thread(epoch, ip, tag, &pi, &row);
        }
        Ok(consume(pi, &row))
    }

    /// Look up a cached `(UnwProcInfo, CfiRegState)` for `lookup_ip` in global mode (`thread_tag = 0`).
    #[inline]
    pub fn get(&self, lookup_ip: u64) -> Option<(UnwProcInfo, CfiRegState)> {
        self.get_for_thread(lookup_ip, 0)
    }

    /// Look up a cached `(UnwProcInfo, CfiRegState)` for `(lookup_ip, thread_tag)`.
    ///
    /// A shard whose lock is held reports a miss, so signal-handler re-entrancy never blocks.
    pub fn get_for_thread(
        &self,
        lookup_ip: u64,
        thread_tag: u64,
    ) -> Option<(UnwProcInfo, CfiRegState)> {
        let mut row = MaybeUninit::uninit();
        let pi = self.read_into(lookup_ip, thread_tag, &mut row)?;
        // SAFETY: read_into initializes the row for a hit.
        Some((pi, unsafe { row.assume_init() }))
    }

    /// Read only the cached [`UnwProcInfo`] without copying the ~1 KiB [`CfiRegState`].
    pub fn read_proc_info(&self, lookup_ip: u64, thread_tag: u64) -> Option<UnwProcInfo> {
        let (shard_idx, ways) = self.locate(lookup_ip, thread_tag);
        let guard = self.shards[shard_idx].try_lock()?;
        let cur_epoch = self.current_epoch();
        let way = guard.find_way(ways, cur_epoch, thread_tag, lookup_ip)?;
        Some(guard.entry(way).proc_info())
    }

    /// Inspect a cached row under the shard lock without copying the ~1 KiB [`CfiRegState`].
    ///
    /// `extract` must only read its arguments and return a small value (no callbacks, I/O, or
    /// re-entrant cache accesses).
    pub fn read_fast<R>(
        &self,
        lookup_ip: u64,
        thread_tag: u64,
        extract: impl FnOnce(&UnwProcInfo, &CfiRegState) -> R,
    ) -> Option<R> {
        self.read_fast_with_epoch(lookup_ip, thread_tag, extract)
            .map(|(_, value)| value)
    }

    /// Like [`Self::read_fast`], also returning the exact live epoch verified under the shard lock
    /// so callers can populate [`FastTraceCache`] without racing a concurrent flush.
    pub fn read_fast_with_epoch<R>(
        &self,
        lookup_ip: u64,
        thread_tag: u64,
        extract: impl FnOnce(&UnwProcInfo, &CfiRegState) -> R,
    ) -> Option<(u64, R)> {
        let (shard_idx, ways) = self.locate(lookup_ip, thread_tag);
        let guard = self.shards[shard_idx].try_lock()?;
        let cur_epoch = self.current_epoch();
        let way = guard.find_way(ways, cur_epoch, thread_tag, lookup_ip)?;
        let entry = guard.entry(way);
        let pi = entry.proc_info();
        Some((cur_epoch, extract(&pi, &entry.cfi)))
    }

    /// Copy a cached row straight from its slot to `row`. Initialize `row` and return
    /// the procedure only for a hit.
    fn read_into(
        &self,
        lookup_ip: u64,
        thread_tag: u64,
        row: &mut MaybeUninit<CfiRegState>,
    ) -> Option<UnwProcInfo> {
        let (shard_idx, ways) = self.locate(lookup_ip, thread_tag);
        let guard = self.shards[shard_idx].try_lock()?;
        let cur_epoch = self.current_epoch();
        let way = guard.find_way(ways, cur_epoch, thread_tag, lookup_ip)?;
        let entry = guard.entry(way);
        let pi = entry.proc_info();
        row.write(entry.cfi);
        Some(pi)
    }

    /// Insert a successful lookup into the cache in global mode (`thread_tag = 0`).
    #[inline]
    pub fn insert(
        &self,
        snapshot: RsCacheEpoch,
        lookup_ip: u64,
        pi: &UnwProcInfo,
        cfi: &CfiRegState,
    ) {
        self.insert_for_thread(snapshot, lookup_ip, 0, pi, cfi);
    }

    /// Insert a successful lookup for `(lookup_ip, thread_tag)` (never call for failed lookups).
    ///
    /// `snapshot` is the [`RsCache::epoch`] taken before the lookup started. If a flush has
    /// happened since, the lookup may have read unwind info that is now gone (e.g. after
    /// `dlclose`), so it is dropped rather than cached. The check runs under the shard lock so
    /// that a dead row never overwrites a live one; a flush landing after the check still
    /// invalidates the row, because it is tagged with `snapshot` rather than a re-read epoch.
    /// A held shard lock skips the insert.
    pub fn insert_for_thread(
        &self,
        snapshot: RsCacheEpoch,
        lookup_ip: u64,
        thread_tag: u64,
        pi: &UnwProcInfo,
        cfi: &CfiRegState,
    ) {
        // DWARF 5 §6.4.1 expression rules borrow bytecode from the CIE or FDE.
        // A cache hit has no live provider to keep those bytes readable.
        if matches!(cfi.cfa, CfaRule::Expression { .. })
            || cfi.reg_rules().any(|(_, rule)| {
                matches!(
                    rule,
                    RegRule::Expression { .. } | RegRule::ValExpression { .. }
                )
            })
        {
            return;
        }
        let (shard_idx, ways) = self.locate(lookup_ip, thread_tag);
        let Some(mut guard) = self.shards[shard_idx].try_lock() else {
            return;
        };
        if self.current_epoch() != snapshot.0 {
            return;
        }
        guard.store(
            ways,
            snapshot.0,
            thread_tag,
            lookup_ip,
            RsCacheEntry {
                start_ip: pi.start_ip,
                end_ip: pi.end_ip,
                lsda: pi.lsda,
                handler: pi.handler,
                gp: pi.gp,
                flags: pi.flags,
                format: pi.format,
                cfi: *cfi,
            },
        );
    }

    /// Flush cached entries for `[lo, hi)`, or everything when `lo == 0 && hi == 0`
    /// (`unw_flush_cache(3)`).
    ///
    /// Always flushes everything. `unw_flush_cache(3)` treats the range as a hint that may be
    /// overflushed but never underflushed, and libunwind ignores it the same way. Advancing the
    /// epoch takes no lock, so this is safe from a signal handler that interrupted a lookup or
    /// insert holding a shard lock (the man page requires signal safety), and it also cancels
    /// in-flight inserts whatever their range.
    pub fn flush(&self, _lo: u64, _hi: u64) {
        // Release: a lookup that observes the new epoch also observes what the flushing thread
        // changed before it (e.g. the policy stored by `unw_set_caching_policy`).
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

impl Default for RsCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of sets in [`FastTraceCache`] (power of two).
pub const FAST_TRACE_SETS: usize = 256;

/// Associativity of [`FastTraceCache`].
pub const FAST_TRACE_WAYS: usize = 2;

/// One seqlock-protected entry in [`FastTraceCache`].
#[derive(Debug)]
struct FastTraceSlot {
    /// `0` = empty, odd = writer active, even > 0 = published snapshot.
    seq: AtomicU64,
    lookup_ip: AtomicU64,
    epoch: AtomicU64,
    thread_tag: AtomicU64,
    payload: AtomicU64,
}

impl FastTraceSlot {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            lookup_ip: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            thread_tag: AtomicU64::new(0),
            payload: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    fn get(&self, cur_epoch: u64, thread_tag: u64, lookup_ip: u64) -> Option<u64> {
        let s1 = self.seq.load(Ordering::Acquire);
        if s1 == 0 || (s1 & 1) != 0 {
            return None;
        }
        if self.lookup_ip.load(Ordering::Relaxed) != lookup_ip {
            return None;
        }
        let ep = self.epoch.load(Ordering::Relaxed);
        let tag = self.thread_tag.load(Ordering::Relaxed);
        let payload = self.payload.load(Ordering::Relaxed);
        // ISO C++11 §29.8 [atomics.fences] p3: pairs with the writer's Release fence
        // between marking `seq` odd and writing payload atomics.
        core::sync::atomic::fence(Ordering::Acquire);
        if self.seq.load(Ordering::Relaxed) == s1 && ep == cur_epoch && tag == thread_tag {
            Some(payload)
        } else {
            None
        }
    }

    #[inline]
    fn store(&self, cur_epoch: u64, thread_tag: u64, lookup_ip: u64, payload: u64) {
        let s = self.seq.load(Ordering::Relaxed);
        if (s & 1) != 0 {
            return;
        }
        if self
            .seq
            .compare_exchange(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        // ISO C++11 §29.8 [atomics.fences] p3: orders the odd `seq` store before payload writes.
        core::sync::atomic::fence(Ordering::Release);
        self.lookup_ip.store(lookup_ip, Ordering::Relaxed);
        self.epoch.store(cur_epoch, Ordering::Relaxed);
        self.thread_tag.store(thread_tag, Ordering::Relaxed);
        self.payload.store(payload, Ordering::Relaxed);
        let next = s.wrapping_add(2);
        self.seq
            .store(if next == 0 { 2 } else { next }, Ordering::Release);
    }
}

/// Lock-free, epoch-validated 2-way set-associative cache of packed 64-bit backtrace rules.
///
/// Sits in front of [`RsCache`] for `unw_backtrace`: lookups take no shard lock or atomic RMW
/// and validate against [`RsCache::epoch_value`], so `unw_flush_cache`, `UNW_CACHE_NONE`,
/// `unw_set_cache_size`, and `_U_dyn_*` updates remain exact. Writes are nonblocking (a slot
/// with an odd seqlock count is skipped), keeping signal-handler re-entrancy deadlock-free.
/// All fields start at zero so static instances live in `.bss` (`20,736` bytes).
/// Intentionally not reset across `fork()`; see `docs/intended-behaviour.md`.
#[derive(Debug)]
pub struct FastTraceCache {
    sets: [[FastTraceSlot; FAST_TRACE_WAYS]; FAST_TRACE_SETS],
    victims: [AtomicU8; FAST_TRACE_SETS],
}

impl FastTraceCache {
    /// Create an empty, all-zero fast trace cache suitable for `.bss`.
    pub const fn new() -> Self {
        Self {
            sets: [const { [const { FastTraceSlot::new() }; FAST_TRACE_WAYS] }; FAST_TRACE_SETS],
            victims: [const { AtomicU8::new(0) }; FAST_TRACE_SETS],
        }
    }

    // Knuth, TAOCP Vol. 3 §6.4: Fibonacci hashing with 64-bit golden-ratio odd multiplier.
    #[inline(always)]
    fn set_index(lookup_ip: u64, thread_tag: u64, set_mask: usize) -> usize {
        (((lookup_ip ^ thread_tag).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 56) as usize & set_mask
    }

    /// Compute `(set_mask, ways)` honoring [`RsCache::active_slots_raw`].
    #[inline(always)]
    pub fn geometry(active_slots_raw: u32) -> (usize, usize) {
        if active_slots_raw == 0 {
            (FAST_TRACE_SETS - 1, FAST_TRACE_WAYS)
        } else if active_slots_raw == 1 {
            (0, 1)
        } else {
            let sets = (active_slots_raw as usize >> 1)
                .clamp(1, FAST_TRACE_SETS)
                .next_power_of_two()
                .min(FAST_TRACE_SETS);
            (sets - 1, FAST_TRACE_WAYS)
        }
    }

    /// Look up a packed 64-bit rule matching `(cur_epoch, thread_tag, lookup_ip)` without locking.
    #[inline(always)]
    pub fn get(
        &self,
        cur_epoch: u64,
        thread_tag: u64,
        lookup_ip: u64,
        set_mask: usize,
        ways: usize,
    ) -> Option<u64> {
        let idx = Self::set_index(lookup_ip, thread_tag, set_mask);
        let set = &self.sets[idx];
        if let Some(payload) = set[0].get(cur_epoch, thread_tag, lookup_ip) {
            return Some(payload);
        }
        if ways > 1 {
            return set[1].get(cur_epoch, thread_tag, lookup_ip);
        }
        None
    }

    /// Publish a packed 64-bit rule extracted under the [`RsCache`] epoch `cur_epoch`.
    #[inline]
    pub fn insert(
        &self,
        cur_epoch: u64,
        thread_tag: u64,
        lookup_ip: u64,
        set_mask: usize,
        ways: usize,
        payload: u64,
    ) {
        let idx = Self::set_index(lookup_ip, thread_tag, set_mask);
        let set = &self.sets[idx];
        let way = if ways <= 1 {
            0
        } else {
            let mut stale = None;
            let mut target = None;
            for (w, slot) in set.iter().enumerate() {
                let s = slot.seq.load(Ordering::Relaxed);
                if (s & 1) != 0 {
                    continue;
                }
                let ep = slot.epoch.load(Ordering::Relaxed);
                if ep == cur_epoch
                    && slot.thread_tag.load(Ordering::Relaxed) == thread_tag
                    && slot.lookup_ip.load(Ordering::Relaxed) == lookup_ip
                {
                    target = Some(w);
                    break;
                }
                if stale.is_none() && ep != cur_epoch {
                    stale = Some(w);
                }
            }
            if let Some(w) = target.or(stale) {
                w
            } else {
                usize::from(self.victims[idx].fetch_add(1, Ordering::Relaxed) & 1)
            }
        };
        set[way].store(cur_epoch, thread_tag, lookup_ip, payload);
    }
}

impl Default for FastTraceCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::sync::{Barrier, mpsc};
    use self::std::time::Duration;
    use super::*;
    use reunwind_core::UnwDynInfoFormat;

    fn test_pi(start_ip: u64, end_ip: u64) -> UnwProcInfo {
        UnwProcInfo {
            start_ip,
            end_ip,
            lsda: 0,
            handler: 0,
            gp: 0x2000,
            flags: 0,
            format: UnwDynInfoFormat::RemoteTable as c_int,
            unwind_info_size: 0,
            unwind_info: core::ptr::null_mut(),
            extra: UnwTdepProcInfo::default(),
        }
    }

    #[test]
    fn generation_change_is_safe_to_reenter_before_flush() {
        static CACHE: RsCache = RsCache::new();
        let seen = AtomicU64::new(0);
        let ip = 0x1010;
        let pi = test_pi(0x1000, 0x1040);
        let old = CACHE.epoch();
        let row = CfiRegState::new(16, 8, false);
        CACHE.insert(old, ip, &pi, &row);
        assert!(CACHE.get(ip).is_some());
        publish_state(&seen, 2, || {
            // Simulate a signal handler entering at the exact pre-flush
            // boundary after a same-address JIT replacement.
            publish_state(&seen, 2, || CACHE.flush(0, 0));
            assert!(CACHE.get(ip).is_none());
            CACHE.flush(0, 0);
        });
        CACHE.insert(old, ip, &pi, &row);
        assert!(CACHE.get(ip).is_none());
        CACHE.insert(CACHE.epoch(), ip, &pi, &row);
        publish_state(&seen, 2, || CACHE.flush(0, 0));
        assert!(CACHE.get(ip).is_some());
    }

    #[test]
    fn list_state_discards_rows_of_a_changed_list() {
        static CACHE: RsCache = RsCache::new();
        let seen = AtomicU64::new(0);
        let pi = test_pi(0x1000, 0x1040);
        let row = CfiRegState::new(16, 8, false);
        let keeps = |old: (u32, u32, u64), new: (u32, u32, u64)| {
            let state =
                |(version, generation, first)| DynListState::new(version, generation, first);
            CACHE.sync_dyn_list(&seen, state(old));
            CACHE.insert(CACHE.epoch(), 0x1010, &pi, &row);
            CACHE.sync_dyn_list(&seen, state(new));
            CACHE.get(0x1010).is_some()
        };
        // Our writer changes the generation after it changes a link, and
        // its head must not be read while it does.
        assert!(keeps((1, 2, 0x1000), (1, 2, 0x2000)));
        assert!(!keeps((1, 2, 0x1000), (1, 3, 0x1000)));
        // libunwind's writer changes the head after the generation.
        for version in [0, 2] {
            assert!(keeps((version, 4, 0x1000), (version, 4, 0x1000)));
            assert!(!keeps((version, 4, 0x1000), (version, 5, 0x1000)));
            assert!(!keeps((version, 4, 0), (version, 4, 0x1000)));
            assert!(!keeps((version, 4, 0x1000), (version, 4, 0x2000)));
            // Heads that differ in the bits of a shifted generation.
            assert!(!keeps((version, 4, 0x1_0000_1000), (version, 5, 0x1000)));
        }
        let silent = |version, first| DynListState::new(version, 4, first).cancels_silently();
        assert!(silent(0, 0x1000) && !silent(0, 0) && !silent(1, 0x1000));
    }

    #[test]
    fn rs_cache_insert_lookup_and_flush() {
        static CACHE: RsCache = RsCache::new();
        let cache = &CACHE;
        let pi = test_pi(0x1000, 0x1040);
        let cfi = CfiRegState::new(16, 8, false);

        assert!(cache.get(0x1010).is_none());
        cache.insert(cache.epoch(), 0x1010, &pi, &cfi);
        let (hit_pi, hit_cfi) = cache.get(0x1010).expect("expected cache hit");
        assert_eq!(hit_pi.start_ip, 0x1000);
        assert_eq!(hit_cfi.return_addr_reg, 16);

        // A range flush may overflush (`unw_flush_cache(3)`): even a range outside
        // [0x1000, 0x1040) evicts the entry.
        cache.flush(0x2000, 0x3000);
        assert!(cache.get(0x1010).is_none());

        // Full flush via (0, 0)
        cache.insert(cache.epoch(), 0x1010, &pi, &cfi);
        assert!(cache.get(0x1010).is_some());
        cache.flush(0, 0);
        assert!(cache.get(0x1010).is_none());

        // Resizing flushes; setting the same size again does not.
        cache.insert(cache.epoch(), 0x1010, &pi, &cfi);
        cache.set_size(16).unwrap();
        assert!(cache.get(0x1010).is_none());
        cache.insert(cache.epoch(), 0x1010, &pi, &cfi);
        cache.set_size(16).unwrap();
        assert!(cache.get(0x1010).is_some());

        // Per-thread cache isolation across thread tags
        let tid_a = current_thread_tag();
        assert_ne!(tid_a, 0);
        let tid_b = tid_a.wrapping_add(0x1000);
        cache.insert_for_thread(cache.epoch(), 0x1010, tid_a, &pi, &cfi);
        assert!(cache.get_for_thread(0x1010, tid_a).is_some());
        assert!(cache.get_for_thread(0x1010, tid_b).is_none());
        cache.flush(0, 0);
        assert!(cache.get_for_thread(0x1010, tid_a).is_none());
    }

    #[test]
    fn rs_cache_skips_rows_that_borrow_expression_bytes() {
        static CACHE: RsCache = RsCache::new();
        let cache = &CACHE;
        let pi = test_pi(0x1000, 0x1040);
        let mut row = CfiRegState::new(16, 8, false);
        row.cfa = CfaRule::Expression {
            addr: 0x2000,
            len: 3,
        };
        cache.insert(cache.epoch(), 0x1010, &pi, &row);
        assert!(cache.get(0x1010).is_none());

        row.cfa = CfaRule::RegisterOffset { reg: 7, offset: 8 };
        for rule in [
            RegRule::Expression {
                addr: 0x2000,
                len: 3,
            },
            RegRule::ValExpression {
                addr: 0x2000,
                len: 3,
            },
        ] {
            row.set_reg_rule(16, rule).unwrap();
            cache.insert(cache.epoch(), 0x1010, &pi, &row);
            assert!(cache.get(0x1010).is_none());
        }

        row.set_reg_rule(16, RegRule::Offset(-8)).unwrap();
        cache.insert(cache.epoch(), 0x1010, &pi, &row);
        assert_eq!(cache.get(0x1010).unwrap().1, row);
    }

    #[test]
    fn rs_cache_drops_insert_that_crossed_a_flush() {
        static CACHE: RsCache = RsCache::new();
        let cache = &CACHE;
        let cfi = CfiRegState::new(16, 8, false);
        let tag = current_thread_tag();

        // Snapshot, then a flush (e.g. `dlclose` + `unw_flush_cache`) while the lookup runs.
        let stale = cache.epoch();
        cache.flush(0, 0);
        cache.insert(stale, 0x1010, &test_pi(0x1000, 0x1040), &cfi);
        assert!(cache.get(0x1010).is_none());
        cache.insert_for_thread(stale, 0x1010, tag, &test_pi(0x1000, 0x1040), &cfi);
        assert!(cache.get_for_thread(0x1010, tag).is_none());

        // A resize also voids lookups that started before it.
        let stale = cache.epoch();
        cache.set_size(4).unwrap();
        cache.insert(stale, 0x1010, &test_pi(0x1000, 0x1040), &cfi);
        assert!(cache.get(0x1010).is_none());

        // A dropped insert leaves a live entry for the same key in place.
        let stale = cache.epoch();
        cache.flush(0, 0);
        cache.insert(cache.epoch(), 0x1010, &test_pi(0x1000, 0x1040), &cfi);
        cache.insert(stale, 0x1010, &test_pi(0x0bad, 0x0bad), &cfi);
        let (hit, _) = cache.get(0x1010).expect("live entry must survive");
        assert_eq!(hit.start_ip, 0x1000);
    }

    #[test]
    fn rs_cache_flush_never_waits_for_a_held_shard_lock() {
        static CACHE: RsCache = RsCache::new();
        let pi = test_pi(0x1000, 0x1040);
        let cfi = CfiRegState::new(16, 8, false);
        CACHE.insert(CACHE.epoch(), 0x1010, &pi, &cfi);
        assert!(CACHE.get(0x1010).is_some());

        // Hold the entry's shard lock, as a lookup interrupted by a signal handler would.
        let (shard_idx, _) = CACHE.locate(0x1010, 0);
        let guard = CACHE.shards[shard_idx]
            .try_lock()
            .expect("shard lock is free");

        // Same thread (the signal-handler case): lookups miss and inserts are skipped.
        assert!(CACHE.get(0x1010).is_none());
        CACHE.insert(CACHE.epoch(), 0x1010, &pi, &cfi);

        // Flushes must return while the lock is held. Run them on another thread so that a
        // regression fails the test instead of hanging it.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            CACHE.flush(0, 0);
            CACHE.flush(0x1000, 0x1040);
            CACHE.set_size(32).unwrap();
            CACHE.set_size(RS_CACHE_ENTRIES).unwrap();
            tx.send(()).expect("test thread is waiting");
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("flush blocked on a held shard lock");
        CACHE.flush(0, 0);

        drop(guard);
        assert!(
            CACHE.get(0x1010).is_none(),
            "flush while the shard was locked must still invalidate its entries"
        );
        CACHE.insert(CACHE.epoch(), 0x1010, &pi, &cfi);
        assert!(CACHE.get(0x1010).is_some());
    }

    #[test]
    fn rs_cache_per_thread_entries_stay_isolated() {
        static CACHE: RsCache = RsCache::new();
        const IP: u64 = 0x1010;
        let cfi = CfiRegState::new(16, 8, false);
        let barrier = Barrier::new(2);

        let tags: [u64; 2] = std::thread::scope(|s| {
            let run = |turn: usize| {
                let barrier = &barrier;
                move || {
                    let tag = current_thread_tag();
                    let pi = test_pi(tag, tag);
                    for phase in 0..2 {
                        if phase == turn {
                            CACHE.insert_for_thread(CACHE.epoch(), IP, tag, &pi, &cfi);
                            let (hit, _) = CACHE.get_for_thread(IP, tag).expect("own entry");
                            assert_eq!(hit.start_ip, tag);
                        }
                        barrier.wait();
                    }
                    // Whatever is left must never be another thread's (or the global) row.
                    if let Some((hit, _)) = CACHE.get_for_thread(IP, tag) {
                        assert_eq!(hit.start_ip, tag);
                    }
                    assert!(CACHE.get(IP).is_none());
                    tag
                }
            };
            let a = s.spawn(run(0));
            let b = s.spawn(run(1));
            [a.join().expect("thread a"), b.join().expect("thread b")]
        });
        assert_ne!(tags[0], tags[1], "live threads must have distinct TLS tags");
    }

    #[test]
    fn rs_cache_per_thread_capacity_matches_global_mode() {
        let cache = RsCache::new();
        let cfi = CfiRegState::new(16, 8, false);
        // Eight distinct keys per shard so every set-associative way is exercisable.
        let mut buckets = [[0u64; RS_CACHE_SHARD_ENTRIES]; RS_CACHE_SHARDS];
        let mut counts = [0usize; RS_CACHE_SHARDS];
        for ip in 1..100_000u64 {
            let shard = (mix64(ip) >> 60) as usize;
            if counts[shard] < RS_CACHE_SHARD_ENTRIES {
                buckets[shard][counts[shard]] = ip;
                counts[shard] += 1;
                if counts.iter().all(|&c| c == RS_CACHE_SHARD_ENTRIES) {
                    break;
                }
            }
        }
        assert!(counts.iter().all(|&c| c == RS_CACHE_SHARD_ENTRIES));
        let mut keys = [0u64; RS_CACHE_ENTRIES];
        for (i, key) in keys.iter_mut().enumerate() {
            *key = buckets[i / RS_CACHE_SHARD_ENTRIES][i % RS_CACHE_SHARD_ENTRIES];
        }
        let live = |tag| {
            let hits = keys.iter().filter(|&&ip| {
                let hit = cache.get_for_thread(ip, tag);
                assert!(hit.is_none_or(|(pi, _)| (pi.start_ip, pi.end_ip) == (ip, tag)));
                hit.is_some()
            });
            hits.count()
        };
        let fill = |tag| {
            for &ip in &keys {
                cache.insert_for_thread(cache.epoch(), ip, tag, &test_pi(ip, tag), &cfi);
            }
        };
        // Tag zero is the global mode. The others start at different shards.
        let tag1 = 0x7f00_0001u64;
        let tag2 = (0x7f00_0002..)
            .find(|&tag| RsCache::first_shard(tag) != RsCache::first_shard(tag1))
            .expect("distinct shard for second thread tag");
        let tags = [0, tag1, tag2];
        assert_ne!(RsCache::first_shard(tags[1]), RsCache::first_shard(tags[2]));
        for size in [1, 8, 16, RS_CACHE_ENTRIES, 4] {
            cache.set_size(size).unwrap();
            for tag in tags {
                assert_eq!(live(tag), 0, "a resize drops the earlier rows");
            }
            for tag in tags {
                fill(tag);
                assert_eq!(live(tag), size, "size {size} tag {tag:#x}");
                cache.flush(0, 0);
            }
            // Windows of up to one shard do not evict each other's rows.
            fill(tags[1]);
            fill(tags[2]);
            assert_eq!(live(tags[2]), size);
            if size <= RS_CACHE_SHARD_ENTRIES {
                assert_eq!(live(tags[1]), size);
            }
            cache.flush(0, 0);
        }
    }

    #[test]
    fn rs_cache_concurrent_use_returns_only_matching_entries() {
        static CACHE: RsCache = RsCache::new();
        let cfi = CfiRegState::new(16, 8, false);
        // Synthetic tags (no `%fs:0` asm) and fewer rounds keep this runnable under Miri,
        // which checks the shard-lock and epoch accesses for data races and aliasing.
        let rounds: u64 = if cfg!(miri) { 300 } else { 20_000 };
        let period = rounds / 20;

        std::thread::scope(|s| {
            for worker in 0..4u64 {
                s.spawn(move || {
                    let tag = if worker % 2 == 0 {
                        0
                    } else {
                        0x7f00_0000 + worker
                    };
                    for i in 0..rounds {
                        let ip = 0x1000 + (i % 257) * 16;
                        let epoch = CACHE.epoch();
                        match CACHE.get_for_thread(ip, tag) {
                            Some((hit, _)) => {
                                assert_eq!((hit.start_ip, hit.end_ip), (ip, tag));
                            }
                            None => {
                                CACHE.insert_for_thread(epoch, ip, tag, &test_pi(ip, tag), &cfi);
                            }
                        }
                        if worker == 0 && i % period == 0 {
                            CACHE.set_size(1 << ((i / period) % 8)).unwrap();
                        } else if worker == 1 && i % (period / 2 + 1) == 0 {
                            CACHE.flush(ip, ip + 16);
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn rs_cache_rejects_sizes_above_capacity_without_flushing() {
        let cache = RsCache::new();
        let cfi = CfiRegState::new(16, 8, false);
        cache.set_size(16).unwrap();
        assert_eq!(cache.active_slots.load(Ordering::Relaxed), 16);
        let epoch_before = cache.epoch();
        cache.insert(epoch_before, 0x1010, &test_pi(0x1000, 0x1040), &cfi);
        assert!(cache.get(0x1010).is_some());

        for oversized in [RS_CACHE_ENTRIES + 1, usize::MAX] {
            assert_eq!(cache.set_size(oversized), Err(UnwindError::NoMem));
            assert_eq!(cache.active_slots.load(Ordering::Relaxed), 16);
            assert_eq!(cache.epoch(), epoch_before);
            assert!(cache.get(0x1010).is_some());
        }

        // Zero maps to one active slot; exact maximum capacity succeeds.
        assert_eq!(cache.set_size(0), Ok(()));
        assert_eq!(cache.active_slots.load(Ordering::Relaxed), 1);
        assert!(cache.get(0x1010).is_none());

        assert_eq!(cache.set_size(RS_CACHE_ENTRIES), Ok(()));
        assert_eq!(
            cache.active_slots.load(Ordering::Relaxed),
            RS_CACHE_ENTRIES as u32
        );
        assert!(cache.get(0x1010).is_none());
    }

    #[test]
    fn locked_shard_fails_try_lock_without_blocking() {
        let shard = RsCacheShard::new();
        let guard = shard.try_lock().expect("unlocked shard");
        assert!(shard.try_lock().is_none());
        drop(guard);
        assert!(shard.try_lock().is_some());
    }

    #[test]
    fn rs_cache_resets_victim_after_flush_so_global_and_per_thread_match() {
        let cache = RsCache::new();
        let cfi = CfiRegState::new(16, 8, false);
        let run_two_passes = |thread_tag: u64| {
            cache.flush(0, 0);
            let mut misses = 0usize;
            for _ in 0..2 {
                misses = 0;
                for i in 0..63u64 {
                    let ip = 0x61ad_a25d_5b10 + i;
                    let epoch = cache.epoch();
                    if cache.get_for_thread(ip, thread_tag).is_none() {
                        misses += 1;
                        cache.insert_for_thread(epoch, ip, thread_tag, &test_pi(ip, ip + 1), &cfi);
                    }
                }
            }
            misses
        };
        // First global run fills shards and cycles Tree-PLRU across all 8 ways.
        let global_misses = run_two_passes(0);
        // Dirty Tree-PLRU state further with a distinct workload before testing per-thread tags.
        let _ = run_two_passes(0);
        for tag in [0u64, 1, 0x7fff_1234_5678, 0xdead_beef_cafe_babe] {
            assert_eq!(run_two_passes(tag), global_misses, "tag={tag:#x}");
        }
    }

    #[test]
    fn rs_cache_stale_matching_key_still_resets_plru_after_flush() {
        let shard = RsCacheShard::new();
        let make_entry = |id: u64| RsCacheEntry {
            start_ip: id,
            end_ip: id + 1,
            lsda: 0,
            handler: 0,
            gp: 0,
            flags: 0,
            format: 0,
            cfi: CfiRegState::new(16, 8, false),
        };
        let ways = 2usize;
        let mut guard = shard.try_lock().unwrap();
        // Epoch 1: insert A, B, C so C replaces A and Tree-PLRU points to slot 1.
        guard.store(ways, 1, 0, 0x100, make_entry(1));
        guard.store(ways, 1, 0, 0x200, make_entry(2));
        guard.store(ways, 1, 0, 0x300, make_entry(3));
        // Epoch 2 (after flush): reuse stale key C, then insert B, then D.
        // C must take the stale slot-0 branch and reset PLRU to 0 so D evicts C, not B.
        guard.store(ways, 2, 0, 0x300, make_entry(30));
        guard.store(ways, 2, 0, 0x200, make_entry(20));
        guard.store(ways, 2, 0, 0x400, make_entry(40));
        // SAFETY: Guard owns shard lock exclusively.
        let keys = unsafe { &*shard.keys.get() };
        assert_eq!(keys[0].lookup_ip, 0x400);
        assert_eq!(keys[0].epoch, 2);
        assert_eq!(keys[1].lookup_ip, 0x200);
        assert_eq!(keys[1].epoch, 2);
    }

    #[test]
    fn plru_state_machine_never_evicts_just_touched_way() {
        for bits in 0..=u8::MAX {
            for ways in [1usize, 2, 4, 8] {
                assert!(plru_victim(bits, ways) < ways);
            }
            for ways in [2usize, 4, 8] {
                for way in 0..ways {
                    let mut state = bits;
                    plru_touch(&mut state, way);
                    assert_ne!(
                        plru_victim(state, ways),
                        way,
                        "ways={ways} way={way} bits={bits:#04x}"
                    );
                }
            }
            for way in 0..8usize {
                let mut state = bits;
                plru_touch(&mut state, way);
                let v1 = plru_victim(state, 8);
                plru_touch(&mut state, v1);
                let v2 = plru_victim(state, 8);
                plru_touch(&mut state, v2);
                let v3 = plru_victim(state, 8);
                assert!(
                    v1 != way && v2 != way && v3 != way,
                    "8-way PLRU evicted touched way={way} within 3 inserts from bits={bits:#04x}: \
                     v1={v1} v2={v2} v3={v3}"
                );
            }
        }
    }

    #[test]
    fn rs_cache_plru_protects_recently_hit_entry_across_all_read_paths() {
        let cache = RsCache::new();
        let cfi = CfiRegState::new(16, 8, false);
        let mut shard0_ips = [0u64; 36];
        let mut found = 0usize;
        for ip in 1..100_000u64 {
            if (mix64(ip) >> 60) == 0 {
                shard0_ips[found] = ip;
                found += 1;
                if found == shard0_ips.len() {
                    break;
                }
            }
        }
        assert_eq!(found, shard0_ips.len());

        // `ways = 1` replaces slot 0 cleanly.
        cache.set_size(1).unwrap();
        let (s0, w1) = cache.locate(shard0_ips[0], 0);
        assert_eq!((s0, w1), (0, 1));
        cache.insert(
            cache.epoch(),
            shard0_ips[0],
            &test_pi(shard0_ips[0], 1),
            &cfi,
        );
        cache.insert(
            cache.epoch(),
            shard0_ips[1],
            &test_pi(shard0_ips[1], 1),
            &cfi,
        );
        assert!(cache.get(shard0_ips[0]).is_none());
        assert!(cache.get(shard0_ips[1]).is_some());

        for (size, ways) in [(2usize, 2usize), (4, 4), (RS_CACHE_ENTRIES, 8)] {
            cache.set_size(size).unwrap();
            for read_path in 0..3u8 {
                for hot_pos in 0..ways {
                    cache.flush(0, 0);
                    // Fill shard 0 and cycle 4 extra entries so PLRU leaves a non-zero tree state.
                    for &ip in &shard0_ips[..ways + 4] {
                        assert_eq!(cache.locate(ip, 0), (0, ways));
                        cache.insert(cache.epoch(), ip, &test_pi(ip, 1), &cfi);
                    }
                    // Pick the key actually occupying `hot_pos` (under Tree-PLRU, cycling 4 extra
                    // keys replaces scattered ways rather than 0..4 in FIFO order).
                    let hot_ip = {
                        let guard = cache.shards[0].try_lock().unwrap();
                        // SAFETY: Guard owns shard lock exclusively.
                        unsafe { (*guard.shard.keys.get())[hot_pos].lookup_ip }
                    };
                    let hit = match read_path {
                        0 => cache.get(hot_ip).is_some(),
                        1 => cache.read_proc_info(hot_ip, 0).is_some(),
                        _ => cache
                            .read_fast_with_epoch(hot_ip, 0, |p, _| p.start_ip)
                            .is_some(),
                    };
                    assert!(hit, "expected hot_ip to be resident before touch");

                    let new_ip = shard0_ips[ways + 4];
                    cache.insert(cache.epoch(), new_ip, &test_pi(new_ip, 1), &cfi);
                    assert!(
                        cache.get(hot_ip).is_some(),
                        "read_path={read_path} ways={ways} hot_pos={hot_pos} evicted just-hit entry"
                    );
                    assert!(cache.get(new_ip).is_some());
                }
            }
        }

        // Reproduce test_mixed_flush.c when walk()'s P1 and walk_again()'s P2 share shard 0.
        cache.set_size(RS_CACHE_ENTRIES).unwrap();
        cache.flush(0, 0);
        let p1 = shard0_ips[0];
        let p2 = shard0_ips[1];
        let fillers = &shard0_ips[2..34];
        let touch_or_insert = |ip: u64| {
            let epoch = cache.epoch();
            if cache.get(ip).is_none() {
                cache.insert(epoch, ip, &test_pi(ip, 1), &cfi);
                false
            } else {
                true
            }
        };
        for &fill in fillers {
            let _ = touch_or_insert(p1);
            let _ = touch_or_insert(fill);
        }
        // walk_again() #1
        let _ = touch_or_insert(p1);
        let _ = touch_or_insert(p2);
        // walk_again() #2 must hit both frames with zero misses.
        assert!(touch_or_insert(p1), "P1 was self-evicted by P2");
        assert!(touch_or_insert(p2), "P2 missed on second walk_again()");
    }

    #[test]
    fn rs_cache_read_proc_info_and_read_fast_behavior() {
        let cache = RsCache::new();
        let mut cfi = CfiRegState::new(16, 8, false);
        cfi.set_reg_rule(1, reunwind_dwarf::RegRule::Offset(-8))
            .unwrap();
        let pi = test_pi(0x4000, 0x4080);
        let epoch = cache.epoch();
        cache.insert_for_thread(epoch, 0x4020, 7, &pi, &cfi);

        // Hit with matching thread tag.
        let hit = cache.read_proc_info(0x4020, 7).expect("cache hit");
        assert_eq!(
            (hit.start_ip, hit.end_ip, hit.gp),
            (pi.start_ip, pi.end_ip, pi.gp)
        );
        assert_eq!(
            cache.read_fast(0x4020, 7, |p, r| (p.start_ip, r.reg_rule(1))),
            Some((0x4000, reunwind_dwarf::RegRule::Offset(-8)))
        );
        // Miss on wrong thread tag.
        assert!(cache.read_proc_info(0x4020, 8).is_none());
        assert_eq!(cache.read_fast(0x4020, 8, |p, _| p.start_ip), None);
        // Nonblocking None while shard lock is held.
        let (shard_idx, _) = cache.locate(0x4020, 7);
        let shard = &cache.shards[shard_idx];
        let held = shard.try_lock().unwrap();
        assert!(cache.read_proc_info(0x4020, 7).is_none());
        assert_eq!(cache.read_fast(0x4020, 7, |p, _| p.start_ip), None);
        drop(held);
        // Miss after flush.
        cache.flush(0, 0);
        assert!(cache.read_proc_info(0x4020, 7).is_none());
        assert_eq!(cache.read_fast(0x4020, 7, |p, _| p.start_ip), None);
    }

    #[test]
    fn fast_trace_cache_hit_miss_flush_isolation_and_sizing() {
        let cache = FastTraceCache::new();
        let (mask, ways) = FastTraceCache::geometry(0);
        assert_eq!((mask, ways), (FAST_TRACE_SETS - 1, FAST_TRACE_WAYS));
        assert_eq!(cache.get(1, 0, 0x1000, mask, ways), None);

        // Two distinct IPs forced into the same set via mask = 0 stay resident together (2-way).
        cache.insert(1, 0, 0x1000, 0, 2, 0xaaaa);
        cache.insert(1, 0, 0x2000, 0, 2, 0xbbbb);
        assert_eq!(cache.get(1, 0, 0x1000, 0, 2), Some(0xaaaa));
        assert_eq!(cache.get(1, 0, 0x2000, 0, 2), Some(0xbbbb));

        // Thread tag and epoch isolation.
        assert_eq!(cache.get(1, 7, 0x1000, 0, 2), None);
        assert_eq!(cache.get(2, 0, 0x1000, 0, 2), None);

        // In-place update replaces payload for same (epoch, tag, ip).
        cache.insert(1, 0, 0x1000, 0, 2, 0xcccc);
        assert_eq!(cache.get(1, 0, 0x1000, 0, 2), Some(0xcccc));
        assert_eq!(cache.get(1, 0, 0x2000, 0, 2), Some(0xbbbb));

        // Active size 1 limits cache to way 0 of set 0.
        let (m1, w1) = FastTraceCache::geometry(1);
        assert_eq!((m1, w1), (0, 1));
        cache.insert(2, 0, 0x3000, m1, w1, 0x1111);
        assert_eq!(cache.get(2, 0, 0x3000, m1, w1), Some(0x1111));
        cache.insert(2, 0, 0x4000, m1, w1, 0x2222);
        assert_eq!(cache.get(2, 0, 0x3000, m1, w1), None);
        assert_eq!(cache.get(2, 0, 0x4000, m1, w1), Some(0x2222));

        // Odd seq simulates an interrupted writer: both get and store skip it without blocking.
        let slot = &cache.sets[0][0];
        slot.seq.store(3, Ordering::Relaxed);
        assert_eq!(slot.get(2, 0, 0x4000), None);
        slot.store(2, 0, 0x5000, 0x9999);
        assert_eq!(slot.seq.load(Ordering::Relaxed), 3);
        assert_eq!(slot.lookup_ip.load(Ordering::Relaxed), 0x4000);
        // Active size 4 gives 2 sets × 2 ways.
        assert_eq!(FastTraceCache::geometry(4), (1, 2));
    }

    #[test]
    fn fast_trace_cache_concurrent_readers_and_writers() {
        const MAGIC: u64 = 0x55aa_55aa_55aa_55aa;
        #[cfg(miri)]
        const ITERS: u64 = 64;
        #[cfg(not(miri))]
        const ITERS: u64 = 5_000;

        let cache = FastTraceCache::new();
        std::thread::scope(|s| {
            let cache_ref = &cache;
            let reader = s.spawn(move || {
                for i in 0..ITERS {
                    let ip = 0x1000 + (i % 4);
                    if let Some(payload) = cache_ref.get(1, 0, ip, 0, 1) {
                        assert_eq!(payload, ip ^ MAGIC, "torn read for ip={ip:#x}");
                    }
                }
            });
            for i in 0..ITERS {
                let ip = 0x1000 + (i % 4);
                cache_ref.insert(1, 0, ip, 0, 1, ip ^ MAGIC);
            }
            reader.join().unwrap();
        });
    }
}
