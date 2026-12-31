// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Fixed-capacity, nonblocking cache for evaluated DWARF rows.

use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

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

/// Cached register-state entry for a single lookup PC.
#[derive(Copy, Clone, Debug)]
struct RsCacheEntry {
    /// [`RsCache`] epoch whose lookup filled this entry. The entry is live only while this
    /// equals the cache's current epoch; `0` marks a never-filled slot (epochs start at `1`).
    epoch: u64,
    /// `0` for `UNW_CACHE_GLOBAL`, or the host thread pointer for `UNW_CACHE_PER_THREAD`.
    /// The callback argument in a space whose arguments are separate targets.
    thread_tag: u64,
    lookup_ip: u64,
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
            epoch: 0,
            thread_tag: 0,
            lookup_ip: 0,
            start_ip: 0,
            end_ip: 0,
            lsda: 0,
            handler: 0,
            gp: 0,
            flags: 0,
            format: 0,
            cfi: CfiRegState::new(0, size_of::<u64>() as u8, false),
        }
    }
}

/// Independently locked shard of [`RsCache`] entries so threads avoid lock contention
/// and signal-handler re-entrancy stays non-blocking (`try_lock`). Intentionally not
/// reset across `fork()`; see `docs/intended-behaviour.md`.
#[derive(Debug)]
struct RsCacheShard {
    locked: AtomicBool,
    /// Only reached through an [`RsCacheShardGuard`], i.e. while `locked` is held.
    entries: UnsafeCell<[RsCacheEntry; RS_CACHE_SHARD_ENTRIES]>,
    dyn_list: UnsafeCell<Option<DynListAddress>>,
}

#[derive(Debug, Copy, Clone)]
struct DynListAddress {
    epoch: RsCacheEpoch,
    thread_tag: u64,
    address: u64,
}

// SAFETY: Both cells are only accessed through `RsCacheShardGuard`, which exists only while its
// creator owns `locked` (taken by a successful compare-exchange, never by waiting). A second
// thread or a signal handler interrupting the owner fails `try_lock` and never touches
// either cell. Both cells hold plain Copy data.
unsafe impl Sync for RsCacheShard {}

impl RsCacheShard {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            entries: UnsafeCell::new([RsCacheEntry::empty(); RS_CACHE_SHARD_ENTRIES]),
            dyn_list: UnsafeCell::new(None),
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
    fn dyn_list(&mut self) -> &mut Option<DynListAddress> {
        // SAFETY: Only this guard holds the shard lock. The borrow cannot outlive it.
        unsafe { &mut *self.shard.dyn_list.get() }
    }

    #[inline]
    fn entry_mut(&mut self, idx: usize) -> &mut RsCacheEntry {
        // SAFETY: This guard owns `shard.locked` until it is dropped, so no other guard can
        // exist and nothing else references `entries`; borrowing `&mut self` keeps the
        // returned reference unique for as long as it lives.
        let entries = unsafe { &mut *self.shard.entries.get() };
        &mut entries[idx]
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

/// Lock-sharded, fixed-size `#![no_std]` DWARF register-state cache embedded in an address space.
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
#[derive(Debug)]
pub struct RsCache {
    /// Current epoch, starting at `1` and advanced by every flush. A `u64` cannot wrap back
    /// to the empty-slot value `0` in practice (it would take 2^64 flushes).
    epoch: AtomicU64,
    /// Active slot count minus one (power of two, `unw_set_cache_size(3)`). It only steers
    /// which slot a key maps to: every index is also masked with the fixed capacity, and hits
    /// are checked against the full key, so lookups racing a resize stay in bounds and never
    /// return another key's entry.
    slot_mask: AtomicU32,
    shards: [RsCacheShard; RS_CACHE_SHARDS],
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

    /// Create an empty register-state cache for crate-internal static
    /// storage. Runtime address spaces initialize their embedded cache in
    /// place with [`Self::init_at`], so all 128 slots stay off the stack.
    pub(crate) const fn new() -> Self {
        let mut cache = MaybeUninit::uninit();
        // SAFETY: The slot is exclusive and init_at initializes every field.
        unsafe {
            Self::init_at(cache.as_mut_ptr());
            cache.assume_init()
        }
    }

    // SAFETY: dst must point to exclusive, aligned storage for one cache.
    pub(crate) const unsafe fn init_at(dst: *mut Self) {
        // SAFETY: Project raw field pointers without borrowing the uninitialized
        // cache. The loop writes every element of the shard array exactly once.
        unsafe {
            (&raw mut (*dst).epoch).write(AtomicU64::new(1));
            (&raw mut (*dst).slot_mask).write(AtomicU32::new((RS_CACHE_ENTRIES - 1) as u32));
            let mut index = 0;
            while index < RS_CACHE_SHARDS {
                (&raw mut (*dst).shards[index]).write(const { RsCacheShard::new() });
                index += 1;
            }
        }
    }

    /// First shard of a thread's window. Global entries (tag zero) start at shard zero.
    #[inline]
    fn first_shard(thread_tag: u64) -> usize {
        let hash = (thread_tag.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize;
        hash & (RS_CACHE_SHARDS - 1)
    }

    /// Map a key into the thread's window of the active slot count. The windows
    /// of threads with different first shards stay disjoint up to eight slots.
    /// Larger ones overlap, so that a single thread can fill the whole pool.
    #[inline]
    fn locate(&self, lookup_ip: u64, thread_tag: u64) -> (usize, usize) {
        let h_ip = (lookup_ip.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize;
        let mask = (self.slot_mask.load(Ordering::Relaxed) as usize) & (RS_CACHE_ENTRIES - 1);
        let start = Self::first_shard(thread_tag) * RS_CACHE_SHARD_ENTRIES;
        let slot = (start + (h_ip & mask)) & (RS_CACHE_ENTRIES - 1);
        (slot / RS_CACHE_SHARD_ENTRIES, slot % RS_CACHE_SHARD_ENTRIES)
    }

    /// Snapshot the current epoch; take it before the lookup whose result will be inserted.
    #[inline]
    pub fn epoch(&self) -> RsCacheEpoch {
        RsCacheEpoch(self.epoch.load(Ordering::Acquire))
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
        if let Some(mut guard) = shard.try_lock()
            && let Some(hit) = *guard.dyn_list()
            && hit.epoch == epoch
            && hit.thread_tag == thread_tag
        {
            return Ok(Some(hit.address));
        }
        let Some(address) = fetch()? else {
            return Ok(None);
        };
        if let Some(mut guard) = shard.try_lock()
            && self.epoch() == epoch
        {
            *guard.dyn_list() = Some(DynListAddress {
                epoch,
                thread_tag,
                address,
            });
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
        let pow2 = requested.max(1).next_power_of_two();
        let mask = (pow2 - 1) as u32;
        if self.slot_mask.swap(mask, Ordering::Relaxed) != mask {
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

    /// Copy a cached row straight from its slot to `row`. Initialize `row` and return
    /// the procedure only for a hit.
    fn read_into(
        &self,
        lookup_ip: u64,
        thread_tag: u64,
        row: &mut MaybeUninit<CfiRegState>,
    ) -> Option<UnwProcInfo> {
        let (shard_idx, entry_idx) = self.locate(lookup_ip, thread_tag);
        let mut guard = self.shards[shard_idx].try_lock()?;
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        let entry = guard.entry_mut(entry_idx);
        if entry.epoch != cur_epoch
            || entry.thread_tag != thread_tag
            || entry.lookup_ip != lookup_ip
        {
            return None;
        }
        let pi = UnwProcInfo {
            start_ip: entry.start_ip,
            end_ip: entry.end_ip,
            lsda: entry.lsda,
            handler: entry.handler,
            gp: entry.gp,
            flags: entry.flags,
            format: entry.format,
            unwind_info_size: 0,
            unwind_info: core::ptr::null_mut(),
            extra: UnwTdepProcInfo::default(),
        };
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
        let (shard_idx, entry_idx) = self.locate(lookup_ip, thread_tag);
        let Some(mut guard) = self.shards[shard_idx].try_lock() else {
            return;
        };
        if self.epoch.load(Ordering::Acquire) != snapshot.0 {
            return;
        }
        *guard.entry_mut(entry_idx) = RsCacheEntry {
            epoch: snapshot.0,
            thread_tag,
            lookup_ip,
            start_ip: pi.start_ip,
            end_ip: pi.end_ip,
            lsda: pi.lsda,
            handler: pi.handler,
            gp: pi.gp,
            flags: pi.flags,
            format: pi.format,
            cfi: *cfi,
        };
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
        // One key per slot of the full pool.
        let mut keys = [0u64; RS_CACHE_ENTRIES];
        for ip in 1..100_000u64 {
            let (shard, entry) = cache.locate(ip, 0);
            let key = &mut keys[shard * RS_CACHE_SHARD_ENTRIES + entry];
            if *key == 0 {
                *key = ip;
            }
        }
        assert!(keys.iter().all(|&ip| ip != 0));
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
        let tags = [0, 0x7f00_0001, 0x7f00_0002];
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
        assert_eq!(cache.slot_mask.load(Ordering::Relaxed), 15);
        let epoch_before = cache.epoch();
        cache.insert(epoch_before, 0x1010, &test_pi(0x1000, 0x1040), &cfi);
        assert!(cache.get(0x1010).is_some());

        for oversized in [RS_CACHE_ENTRIES + 1, usize::MAX] {
            assert_eq!(cache.set_size(oversized), Err(UnwindError::NoMem));
            assert_eq!(cache.slot_mask.load(Ordering::Relaxed), 15);
            assert_eq!(cache.epoch(), epoch_before);
            assert!(cache.get(0x1010).is_some());
        }

        // Zero maps to one active slot (mask 0); exact maximum capacity succeeds.
        assert_eq!(cache.set_size(0), Ok(()));
        assert_eq!(cache.slot_mask.load(Ordering::Relaxed), 0);
        assert!(cache.get(0x1010).is_none());

        assert_eq!(cache.set_size(RS_CACHE_ENTRIES), Ok(()));
        assert_eq!(
            cache.slot_mask.load(Ordering::Relaxed),
            (RS_CACHE_ENTRIES - 1) as u32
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
}
