<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-cabi-common

Rust building blocks for libunwind-compatible C libraries on Linux. Use the
`abi` module for C layouts, `addr_space` for callback-backed memory,
`dwarf` and `dwarf32` for unwind table lookup, and `cache` for register-state
caching. These are implementation APIs shared by the architecture libraries.

`UnwAccessors<N, W, F>` describes the target's cursor length in words, its
integer word type, and its floating-point ABI. Pointers to callbacks belong to
the host. For a foreign target, callbacks convert values to host byte order.
The architecture-specific `reunwind-common-*` crates supply concrete aliases.

```rust
use reunwind_cabi_common::abi::UnwAccessors;

// Start an s390x callback table. Supply memory, register, and procedure
// callbacks before using it to walk a target.
let callbacks = UnwAccessors::<384, u64, f64>::empty();
assert!(callbacks.access_mem.is_none());
```

Keep the address space, callbacks and callback argument live while any
cursor initialized from them is in use. Give each call exclusive access
to its cursor. A cursor marker identifies the backend. The caller must
still supply initialized storage for that backend.

Remote byte reads use aligned target words. A failed callback stops the
read immediately. A vDSO copy failure reports the callback error and
keeps the `[vdso]` pathname when the buffer fits. Other failed image
copies leave the pathname buffer untouched.

A compressed zlib debug section must contain exactly one complete stream.
Trailing data after the Adler-32 checksum invalidates the section.

The data-relative index uses the header address. Set `di.gp` to the runtime
GOT address for data-relative FDE fields. Table searches pass that base
through `pi.gp` for subsequent cursor steps. ELF64 ptrace and core readers
keep the target FDE address and the relocated `.text` base together in
opaque unwind information when the record requires both. A handle has
eight slots for simultaneous text-relative results. Return each result
using the original procedure pointer and `put_unwind_info`. An ordinary
walk needs only one slot. Other records use no slots.

On i386 and Arm, a dynamic alias can cover a prefix of a template.
CFI transitions are checked against the full template FDE. Procedure
metadata and row callbacks stay within the registered alias. For
`.debug_frame`, the local library keeps the original load bias with the
retained section so both libraries can resolve `DW_OP_addr` in the
template object.

## Address-space storage

Each address space uses a 128-slot 8-way set-associative register-state
cache. `unw_set_cache_size` rejects requests above 128 slots with
`-UNW_ENOMEM` without changing or flushing the active cache. Pair
`LocalSpace::new` or `LocalSpace::new_arm` with a separate static
`RsCache::new()` so the zero-initialized cache lives in `.bss` rather than
`.data`. The local and generic Arm libraries each have their own static
instance. A Rust `const fn` can still run at runtime when called outside a
constant context.

For remote unwinding, `unw_create_addr_space` maps the address space and its
trailing zero-initialized cache together, so the cache pages stay untouched
until first use and never live on the caller's stack.

The space also reserves zeroed storage where libunwind's `unw_flush_cache`
writes, because link order can hand that function a space of this library.
Read the cache through `UnwAddrSpace::cache`, which treats such a write as a
flush. The storage adds 128 KiB to each space. Remote spaces never touch
those pages.

For table-based JIT registrations, `get_dyn_info_list_addr` supplies the
address of the target's list. The unwinder reads entries through
`access_mem` using the target's word size and byte order. With caching
enabled, `unw_flush_cache` invalidates the saved list address, including
a cached zero. Each lookup checks the current entries so cancelled
registrations cannot leave stale rows in the cache.

## DWARF register states

`unw_step` evaluates expressions before calling `put_unwind_info`. The
register-state cache skips rows that borrow expression bytes from the
provider's CIE or FDE.

To keep a row from `unw_reg_states_iterate`, copy exactly
`reg_states_data_size` bytes during the callback. The opaque payload
includes the table format, byte order and all CFA and register expression
bytes. Offsets within the payload allow the copy to move. Small rows use
stack storage and larger ones use a temporary anonymous mapping.

Pass the intact copy to `unw_apply_reg_state` for a frame in the reported
IP range. The copy may be unaligned and the provider may already have
released the unwind information. Keep the copy readable and unchanged
through the call. Register reads and memory dereferences still use the
cursor's target.
