<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-cabi-x86_64

Generic x86-64 libunwind C ABI. Build on x86-64 Linux or FreeBSD.
The public C interface is declared in `libunwind-x86_64.h`,
included in this package's `include/` directory.

### Build and link

From an unpacked package, build with
`CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release`.
On FreeBSD, also set `RUSTFLAGS=-Cforce-unwind-tables=yes`.
For a cross-build, install the `x86_64-unknown-linux-gnu` Rust target and
configure its Linux C linker. Cargo emits `libunwind_x86_64.so` and
`libunwind_x86_64.a`. Install the shared object as `libunwind-x86_64.so.11`
with a `libunwind-x86_64.so` linker symlink, alongside the host's matching
`libunwind.so.11`. Link a C consumer with `-lunwind-x86_64 -lunwind`.

```c
#include <libunwind-x86_64.h>
#include <stdio.h>

int main(void)
{
    puts(unw_regname(UNW_REG_IP));
    return 0;
}
```

For a remote walk, fill an `unw_accessors_t` with callbacks that read
the target's memory, registers and procedure info. Create an address space
with `unw_create_addr_space`, pass the capture to `unw_init_remote`, then
call `unw_step` until it returns zero or a negative error. Keep callbacks
and the capture alive for the walk. Supply aligned pointers and writable
output buffers of the declared size. Give each mutating call exclusive
access to its cursor. Release the space with
`unw_destroy_addr_space`. The generic library can also initialize a cursor from a native x86-64 context.

For local JIT names, the generic library uses the registry in
`libunwind.so.11`. Keep each nonzero `name_ptr` readable and unchanged
until `_U_dyn_cancel` returns. See the [registration lifetime
requirements](../libunwind-cabi/README.md#register-a-jit-procedure-name).

### Debug-frame discovery for Linux perf

Native x86-64 builds export `_Ux86_64_dwarf_find_debug_frame`. Build perf
with `LIBUNWIND=1` and point `LIBUNWIND_DIR` at the staged headers and
libraries so its link probe detects the helper.
The helper locates `.debug_frame` in the executable or its
separate debug file. The returned host-local `UNW_INFO_FORMAT_TABLE`
descriptor and its index remain valid for the lifetime of the loaded
library. Pass the descriptor to `_Ux86_64_dwarf_search_unwind_table` in
the same generic library. The index represents 32-bit link-time FDE start
addresses. Discovery returns the incoming `found` value if a start
address exceeds that range or the section is unavailable. Runtime IPs
and the load bias are 64-bit.
