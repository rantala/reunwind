<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-x86_64

Low-level local and callback-driven unwinding for little-endian x86-64 Linux
and FreeBSD.
The `no_std` crate includes SysV AMD64 register numbers, libunwind cursor
and callback layouts, instruction decoders, and native context capture.
The `local` and `remote` modules back the x86-64 C ABI libraries.

On x86-64 Linux or FreeBSD, collect instruction pointers from the current thread by
pairing a local address space with its native accessors. Use static storage
for the address space so its register-state cache stays off the thread stack.

```rust
#[cfg(all(any(target_os = "linux", target_os = "freebsd"), target_arch = "x86_64"))]
{
    use std::{ffi::c_void, ptr};
    use reunwind_arch_x86_64::{UNW_TDEP_CURSOR_LEN, UnwFpreg, local};
    use reunwind_cabi_common::abi::LocalSpace;
    use reunwind_cabi_common::cache::RsCache;

    static CACHE: RsCache = RsCache::new();
    static SPACE: LocalSpace<UNW_TDEP_CURSOR_LEN, UnwFpreg> =
        LocalSpace::new(local::local_accessors(), &CACHE);
    let mut frames = [ptr::null_mut::<c_void>(); 8];
    // SAFETY: The address space lives for the call and the array has eight writable slots.
    let count = unsafe {
        local::backtrace_local(SPACE.as_ptr(), frames.as_mut_ptr(), frames.len() as i32)
    };
    assert!(count > 0);
    for &ip in &frames[..count as usize] {
        println!("{ip:p}");
    }
}
```

When a local frame index appears stale, a lookup can retry within the
object to recover a missing function or find a nearer nested one. If a
damaged record prevents recovery, a verified match remains usable and a
miss still allows the PLT and frame-pointer fallbacks. An explicit stop
or a failure reading the primary candidate still propagates.

Without CFI, a step at the `mov` or `jmp` of a mold x86-64 `.plt` entry
can recover the return address from the top of the stack. Canonical
entries for address-taken functions start with `ENDBR64`, which is also
a valid sampling point. For a direct jump rewritten by glibc, with or
without that prefix, the decoder checks the preceding slot or the
resolver header. This covers both `JMP rel32` and, for a target out of
its range on a CPU with APX, `JMPABS`. The resolver itself changes the
stack and is outside this fallback.

For mold 3.1 and 3.2 `.plt.got` entries, the decoder recognizes the
indirect jump and, for IFUNCs, the preceding `ENDBR64`. It checks the
whole aligned 16-byte block, including the trap padding. Older 8-byte
entries need a matching pair in the block or, for a final entry with
zero alignment fill, a preceding mold PLT entry or pair. An isolated
short jump, for example in an older binary with one `.plt.got` entry
and no `.plt`, is ambiguous and leaves the other fallbacks available.

For a remote address space, supply `UnwAccessors` callbacks for target
memory, registers, and metadata. Keep their context and the address space
alive throughout the walk. Initialize an `UnwCursor` with
`remote::init_remote`, then call `remote::step` to advance and
`remote::get_reg` to read recovered registers. These APIs use libunwind's
signed return conventions. A positive step means another frame, zero ends
the walk, and negative values encode an `UnwindError`.
