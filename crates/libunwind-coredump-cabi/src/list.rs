// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Handle-owned allocations with stable addresses for borrowed unwind tables.
use core::{
    cell::{Cell, UnsafeCell},
    mem::MaybeUninit,
    ptr,
};
use reunwind_os_linux::mmap_pool;

struct Block<T, const N: usize> {
    entries: [UnsafeCell<MaybeUninit<T>>; N],
    used: Cell<usize>,
    next: *mut Self,
}

pub struct List<T, const N: usize = 1> {
    head: Cell<*mut Block<T, N>>,
}
impl<T, const N: usize> List<T, N> {
    pub fn new() -> Self {
        const { assert!(N > 0) };
        Self {
            head: Cell::new(ptr::null_mut()),
        }
    }

    pub fn push(&self, item: T) -> Option<&T> {
        let head = self.head.get();
        // SAFETY: every published block is live and initialized until List drops.
        let block = match unsafe { head.as_ref() } {
            Some(block) if block.used.get() < N => block,
            _ => {
                let fresh = mmap_pool::alloc_zeroed::<Block<T, N>>()?;
                // SAFETY: zero is valid for used, next and uninitialized slots.
                // The new block has no outstanding references.
                unsafe { (*fresh).next = head };
                self.head.set(fresh);
                // SAFETY: the list now owns the initialized block.
                unsafe { &*fresh }
            }
        };
        let index = block.used.get();
        // SAFETY: only this unused slot is written. Later pushes never move it.
        let entry = unsafe { (*block.entries[index].get()).write(item) };
        block.used.set(index + 1);
        Some(entry)
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        // SAFETY: blocks stay live for the duration of the shared borrow.
        let mut block = unsafe { self.head.get().as_ref() };
        let mut remaining = block.map_or(0, |b| b.used.get());
        core::iter::from_fn(move || {
            let b = block?;
            remaining -= 1;
            // SAFETY: this slot was already initialized when iteration began.
            let entry = unsafe { (*b.entries[remaining].get()).assume_init_ref() };
            if remaining == 0 {
                // SAFETY: the preceding block is still owned by the list.
                block = unsafe { b.next.as_ref() };
                remaining = block.map_or(0, |b| b.used.get());
            }
            Some(entry)
        })
    }
}
impl<T, const N: usize> Drop for List<T, N> {
    fn drop(&mut self) {
        let mut block = self.head.get();
        while !block.is_null() {
            // SAFETY: the list exclusively owns each block and its initialized prefix.
            unsafe {
                let b = &mut *block;
                for entry in &mut b.entries[..b.used.get()] {
                    entry.get_mut().assume_init_drop();
                }
                let next = b.next;
                mmap_pool::free_mapped(block);
                block = next;
            }
        }
    }
}
