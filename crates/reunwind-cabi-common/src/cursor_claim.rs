// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Debug-build detection of overlapping calls on one `unw_cursor_t`.
//!
//! The `libunwind(3)` contract permits one thread at a time per cursor. In
//! debug builds every cursor API entry point claims the cursor's address
//! in a fixed table before it reads or writes the cursor, and releases the
//! claim when the call returns, on `unw_resume` transfer, or just before
//! any other transfer that does not return. Nested use by the owning
//! thread (an accessor callback that reads registers through the public
//! API, for example) increments a depth counter instead of reporting
//! misuse. Use by any other thread, including a signal handler on a
//! different thread, fails with [`UnwindError::Invalid`] (`-UNW_EINVAL`)
//! before the cursor is touched.
//!
//! Claims live outside cursor storage, keyed by address. A cursor copied
//! by assignment, or a saved copy assigned back over the original, never
//! carries a claim with it, the check never reads bytes of uninitialized
//! storage passed to an initializer, and no claim state sits inside the
//! cursor structures that backends borrow.
//!
//! The table is a static in this crate, so each shared library and static
//! archive that links it has its own. Misuse that mixes the local and
//! generic libraries on one cursor at the same moment is therefore not
//! reported. Sharing one table would need an extra export, which the
//! pinned ABI export lists forbid.
//!
//! The table is direct-mapped and every slot is guarded by a try-lock held
//! for a few instructions. All operations are allocation-free and bounded,
//! so a signal handler unwinding with its own cursor never blocks. The
//! check is best effort and fails open, leaving the call unchecked rather
//! than reporting misuse that did not happen, when a slot already tracks
//! another live cursor, when the slot lock stays contended, or when one
//! thread nests deeper than [`MAX_DEPTH`]. Release builds compile every
//! operation away.
//!
//! The check identifies callers by thread. A signal handler that
//! interrupts a call on the same thread and reuses that cursor looks like
//! nested use and is not reported. Direct C reads and writes of cursor
//! storage bypass this check by construction; it covers API entry points
//! only.

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
#[cfg(debug_assertions)]
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    sync::atomic::{AtomicBool, Ordering},
};

use reunwind_core::UnwindError;

/// Deepest same-thread nesting tracked per cursor; deeper claims fail open.
pub const MAX_DEPTH: u32 = 64;

/// Slots in the per-library claim table, a power of two.
#[cfg(debug_assertions)]
const SLOTS: usize = 512;
/// Slot lock attempts before a claim fails open.
#[cfg(debug_assertions)]
const ENTER_ATTEMPTS: usize = 1 << 10;
/// Slot lock attempts before a release gives up. Another thread holds a
/// slot lock for only a few instructions, so this bound is reached only
/// when a signal handler releases a claim whose slot lock the interrupted
/// code on the same thread holds. The slot is then marked as
/// [`Slot::missed_release`].
#[cfg(debug_assertions)]
const RELEASE_ATTEMPTS: usize = 1 << 16;

/// Identity of the calling thread. Miri cannot run the inline assembly
/// that reads the thread pointer, so under Miri the address of a
/// thread-local stands in for it.
#[cfg(all(debug_assertions, not(miri)))]
fn thread_tag() -> u64 {
    crate::cache::current_thread_tag()
}

#[cfg(all(debug_assertions, miri))]
fn thread_tag() -> u64 {
    extern crate std;
    std::thread_local!(static TAG: u8 = const { 0 });
    TAG.with(|tag| core::ptr::from_ref(tag) as usize as u64)
}

/// One tracked cursor: its address (zero when the slot is free), the
/// owning thread and the owner's nesting depth.
#[cfg(debug_assertions)]
#[derive(Clone, Copy)]
struct Entry {
    addr: usize,
    owner: u64,
    depth: u32,
}

#[cfg(debug_assertions)]
struct Slot {
    lock: AtomicBool,
    /// A release gave up on the lock, so the entry may name a finished call.
    /// The next holder of the lock forgets it, which fails open.
    missed_release: AtomicBool,
    entry: UnsafeCell<Entry>,
}

// SAFETY: `entry` is only accessed while `lock` is held, and the
// acquire/release lock operations order those accesses across threads.
#[cfg(debug_assertions)]
unsafe impl Sync for Slot {}

#[cfg(debug_assertions)]
impl Slot {
    const fn free() -> Self {
        Self {
            lock: AtomicBool::new(false),
            missed_release: AtomicBool::new(false),
            entry: UnsafeCell::new(Entry {
                addr: 0,
                owner: 0,
                depth: 0,
            }),
        }
    }

    /// Run `f` on the entry under the slot lock, or return `None` when the
    /// lock stays contended for `attempts` tries.
    fn with<R>(&self, attempts: usize, f: impl FnOnce(&mut Entry) -> R) -> Option<R> {
        for _ in 0..attempts {
            if self
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                // SAFETY: The lock grants exclusive access to the entry
                // until the release store below; `f` cannot reenter this
                // module.
                let entry = unsafe { &mut *self.entry.get() };
                if self.missed_release.swap(false, Ordering::Acquire) {
                    entry.addr = 0;
                }
                let result = f(entry);
                self.lock.store(false, Ordering::Release);
                return Some(result);
            }
            spin_loop();
        }
        None
    }
}

#[cfg(debug_assertions)]
static TABLE: [Slot; SLOTS] = [const { Slot::free() }; SLOTS];

/// Table slot for a cursor address (Fibonacci hashing over the address
/// without its always-zero alignment bits).
#[cfg(debug_assertions)]
fn slot_index(addr: usize) -> usize {
    const SHIFT: u32 = u64::BITS - SLOTS.trailing_zeros();
    ((addr as u64 >> 2).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> SHIFT) as usize
}

/// A held claim on one cursor address. Dropping releases one depth level.
/// An inactive claim (release build, failed-open claim, or an explicitly
/// released claim) does nothing on drop. Claims are not `Send`: the owner
/// thread recorded in the table must be the one that releases.
#[derive(Debug)]
pub struct CursorClaim {
    #[cfg(debug_assertions)]
    addr: usize,
    active: bool,
    _not_send: PhantomData<*const ()>,
}

impl CursorClaim {
    /// Claim the cursor at `cursor` for the calling thread.
    ///
    /// Returns [`UnwindError::Invalid`] while another thread holds a claim
    /// on the same address. Nested claims by the owning thread succeed and
    /// must be released the same number of times. The pointer is only
    /// hashed, never dereferenced, so any value is accepted; a null
    /// pointer yields an inactive claim.
    #[cfg(debug_assertions)]
    pub fn enter<T>(cursor: *const T) -> Result<Self, UnwindError> {
        let addr = cursor as usize;
        let mut claim = Self {
            addr,
            active: false,
            _not_send: PhantomData,
        };
        if addr == 0 {
            return Ok(claim);
        }
        let owner = thread_tag();
        let outcome = TABLE[slot_index(addr)].with(ENTER_ATTEMPTS, |entry| {
            if entry.addr == 0 {
                *entry = Entry {
                    addr,
                    owner,
                    depth: 1,
                };
                Ok(true)
            } else if entry.addr != addr {
                // Another live cursor occupies the slot: fail open.
                Ok(false)
            } else if entry.owner != owner {
                Err(UnwindError::Invalid)
            } else if entry.depth >= MAX_DEPTH {
                // Unreasonable nesting depth: fail open.
                Ok(false)
            } else {
                entry.depth += 1;
                Ok(true)
            }
        });
        // A contended slot lock fails open.
        claim.active = outcome.unwrap_or(Ok(false))?;
        Ok(claim)
    }

    /// Release-build counterpart: never claims anything.
    #[cfg(not(debug_assertions))]
    pub fn enter<T>(_cursor: *const T) -> Result<Self, UnwindError> {
        Ok(Self {
            active: false,
            _not_send: PhantomData,
        })
    }

    /// Release this claim now instead of on drop, for `unw_resume` and any
    /// other transfer that does not return through the claiming frame.
    /// Safe to call on an inactive or already released claim.
    pub fn release(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        #[cfg(debug_assertions)]
        {
            let (addr, owner) = (self.addr, thread_tag());
            let slot = &TABLE[slot_index(addr)];
            let released = slot.with(RELEASE_ATTEMPTS, |entry| {
                if entry.addr == addr && entry.owner == owner {
                    entry.depth = entry.depth.saturating_sub(1);
                    if entry.depth == 0 {
                        entry.addr = 0;
                    }
                }
            });
            if released.is_none() {
                slot.missed_release.store(true, Ordering::Release);
            }
        }
    }
}

impl Drop for CursorClaim {
    fn drop(&mut self) {
        self.release();
    }
}

/// A mutable cursor borrow together with the claim that guards it. The
/// claim is released when the borrow ends, or earlier through
/// [`Claimed::release_claim`] on resume and other transfer paths.
#[derive(Debug)]
pub struct Claimed<'a, T> {
    inner: &'a mut T,
    claim: CursorClaim,
}

impl<'a, T> Claimed<'a, T> {
    /// Pair a validated mutable cursor borrow with its claim.
    pub fn new(inner: &'a mut T, claim: CursorClaim) -> Self {
        Self { inner, claim }
    }

    /// Release the claim while keeping the borrow usable for the
    /// remainder of a transfer that does not return through this frame.
    pub fn release_claim(&mut self) {
        self.claim.release();
    }
}

impl<T> Deref for Claimed<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.inner
    }
}

impl<T> DerefMut for Claimed<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.inner
    }
}

/// A shared cursor borrow together with the claim that guards it.
#[derive(Debug)]
pub struct ClaimedShared<'a, T> {
    inner: &'a T,
    claim: CursorClaim,
}

impl<'a, T> ClaimedShared<'a, T> {
    /// Pair a validated shared cursor borrow with its claim.
    pub fn new(inner: &'a T, claim: CursorClaim) -> Self {
        Self { inner, claim }
    }

    /// Release the claim while keeping the borrow usable for the
    /// remainder of a transfer that does not return through this frame.
    pub fn release_claim(&mut self) {
        self.claim.release();
    }
}

impl<T> Deref for ClaimedShared<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.inner
    }
}

/// An owned cursor value copied out of C storage, together with the claim
/// on the storage it came from. Used by backends whose cursor may be only
/// 4-byte aligned and is therefore loaded by value. Write the value back
/// before releasing the claim (see [`ClaimedOwned::into_parts`]).
#[derive(Debug)]
pub struct ClaimedOwned<T> {
    inner: T,
    claim: CursorClaim,
}

impl<T> ClaimedOwned<T> {
    /// Pair a loaded cursor value with its claim.
    pub fn new(inner: T, claim: CursorClaim) -> Self {
        Self { inner, claim }
    }

    /// Release the claim while keeping the value usable for a transfer
    /// that does not return through this frame.
    pub fn release_claim(&mut self) {
        self.claim.release();
    }

    /// Split into the value (for write-back to C storage) and the claim,
    /// which the caller drops only after the write-back completes.
    pub fn into_parts(self) -> (T, CursorClaim) {
        (self.inner, self.claim)
    }
}

impl<T> Deref for ClaimedOwned<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> DerefMut for ClaimedOwned<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    extern crate std;

    use super::*;
    use std::boxed::Box;
    use std::sync::{Arc, Barrier};
    use std::vec::Vec;

    /// Tests share the static table, so they run one at a time to keep
    /// one test's claims from colliding with another's slots.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Distinct live cursor storage.
    fn storage() -> Box<[u64; 16]> {
        Box::new([0; 16])
    }

    /// Owner and depth recorded for `addr`, if any.
    fn entry(addr: usize) -> Option<(u64, u32)> {
        TABLE[slot_index(addr)]
            .with(ENTER_ATTEMPTS, |e| {
                (e.addr == addr).then_some((e.owner, e.depth))
            })
            .flatten()
    }

    fn claim_elsewhere(addr: usize) -> Result<(), UnwindError> {
        let other = std::thread::spawn(move || {
            CursorClaim::enter(core::ptr::without_provenance::<u64>(addr)).map(drop)
        });
        other.join().unwrap_or(Err(UnwindError::Unspecified))
    }

    /// A signal handler can release while the code it interrupted holds the
    /// slot lock. The lost release must not block other threads later.
    #[test]
    fn recovers_from_a_release_that_loses_the_lock() {
        let _serial = serial();
        let cursor = storage();
        let ptr = cursor.as_ptr();
        let claim = CursorClaim::enter(ptr).unwrap();
        assert_eq!(claim_elsewhere(ptr as usize), Err(UnwindError::Invalid));
        TABLE[slot_index(ptr as usize)]
            .with(ENTER_ATTEMPTS, |_| drop(claim))
            .unwrap();
        assert_eq!(claim_elsewhere(ptr as usize), Ok(()));
        assert_eq!(entry(ptr as usize), None);
    }

    #[test]
    fn nested_same_thread_claims_release_in_order() {
        let _serial = serial();
        let cursor = storage();
        let ptr = cursor.as_ptr();
        let addr = ptr as usize;
        let mut outer = CursorClaim::enter(ptr).unwrap();
        let inner = CursorClaim::enter(ptr).unwrap();
        assert_eq!(entry(addr).map(|e| e.1), Some(2));
        drop(inner);
        assert_eq!(entry(addr).map(|e| e.1), Some(1));
        outer.release();
        assert_eq!(entry(addr), None);
        // Explicit release makes the drop a no-op.
        drop(outer);
        assert_eq!(entry(addr), None);
    }

    #[test]
    fn other_thread_is_rejected_while_claimed() {
        let _serial = serial();
        let cursor = storage();
        let addr = cursor.as_ptr() as usize;
        let held = Arc::new(Barrier::new(2));
        let checked = Arc::new(Barrier::new(2));
        let owner = {
            let (held, checked) = (Arc::clone(&held), Arc::clone(&checked));
            std::thread::spawn(move || {
                let guard = CursorClaim::enter(core::ptr::without_provenance::<u64>(addr));
                assert!(guard.is_ok());
                held.wait();
                checked.wait();
                drop(guard);
            })
        };
        held.wait();
        assert_eq!(
            CursorClaim::enter(core::ptr::without_provenance::<u64>(addr)).err(),
            Some(UnwindError::Invalid)
        );
        checked.wait();
        assert!(owner.join().is_ok());
        // After release another thread may claim the same storage.
        assert_eq!(claim_elsewhere(addr), Ok(()));
        assert_eq!(entry(addr), None);
    }

    #[test]
    fn copies_and_restores_never_carry_claims() {
        let _serial = serial();
        let mut original = storage();
        let mut saved = storage();
        let guard = CursorClaim::enter(original.as_ptr()).unwrap();
        // C copies the cursor while a call on the original is active...
        *saved = *original;
        assert_eq!(claim_elsewhere(saved.as_ptr() as usize), Ok(()));
        drop(guard);
        // ...and assigns the saved copy back after that call returned.
        *original = *saved;
        assert_eq!(claim_elsewhere(original.as_ptr() as usize), Ok(()));
    }

    #[test]
    fn excessive_nesting_fails_open() {
        let _serial = serial();
        let cursor = storage();
        let ptr = cursor.as_ptr();
        let guards: Vec<_> = (0..MAX_DEPTH)
            .map(|_| CursorClaim::enter(ptr).unwrap())
            .collect();
        // One level beyond the tracked depth succeeds without a claim.
        let extra = CursorClaim::enter(ptr).unwrap();
        assert!(!extra.active);
        drop(extra);
        assert_eq!(entry(ptr as usize).map(|e| e.1), Some(MAX_DEPTH));
        drop(guards);
        assert_eq!(entry(ptr as usize), None);
    }

    #[test]
    fn slot_collision_fails_open() {
        let _serial = serial();
        let cursor = storage();
        let addr = cursor.as_ptr() as usize;
        // Another address in the same slot; it is only hashed.
        let twin = (1..)
            .map(|i| addr + i * 8)
            .find(|&other| slot_index(other) == slot_index(addr))
            .unwrap();
        let first = CursorClaim::enter(core::ptr::without_provenance::<u64>(addr)).unwrap();
        let second = CursorClaim::enter(core::ptr::without_provenance::<u64>(twin)).unwrap();
        assert!(first.active);
        assert!(!second.active);
        drop((first, second));
        assert_eq!(entry(addr), None);
    }

    #[test]
    fn null_cursor_is_never_claimed() {
        let _serial = serial();
        let claim = CursorClaim::enter(core::ptr::null::<u64>()).unwrap();
        assert!(!claim.active);
    }

    #[test]
    fn slot_indices_spread_over_the_table() {
        let _serial = serial();
        let cursor = storage();
        let base = cursor.as_ptr() as usize;
        let used: std::collections::BTreeSet<_> =
            (0..SLOTS * 4).map(|i| slot_index(base + i * 8)).collect();
        assert!(used.len() > SLOTS / 2);
        assert!(used.iter().all(|&i| i < SLOTS));
    }
}
