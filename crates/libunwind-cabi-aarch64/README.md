<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-cabi-aarch64

Generic AArch64 libunwind C ABI. Build on AArch64 Linux or FreeBSD for native local and remote cursors, or on x86-64 Linux for callback-driven walks of an AArch64 target.
The public C interface is declared in `libunwind-aarch64.h`,
included in this package's `include/` directory.

### Build and link

From an unpacked package, build with
`CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release`.
For a cross-build, install the `aarch64-unknown-linux-gnu` Rust target and
configure its Linux C linker. Cargo emits `libunwind_aarch64.so` and
`libunwind_aarch64.a`. Install the shared object as `libunwind-aarch64.so.11`
with a `libunwind-aarch64.so` linker symlink, alongside the host's matching
`libunwind.so.11`. Link a C consumer with `-lunwind-aarch64 -lunwind`.

```c
#include <libunwind-aarch64.h>
#include <stdio.h>

int main(void)
{
    puts(unw_regname(UNW_REG_IP));
    return 0;
}
```

For a remote walk, fill an `unw_accessors_t` with callbacks that read
the target's memory, registers and procedure info. This backend supports
little-endian AArch64 targets. Pass zero or `__LITTLE_ENDIAN` to
`unw_create_addr_space`, pass the capture to `unw_init_remote`, then
call `unw_step` until it returns zero or a negative error. Keep callbacks
and the capture alive for the walk. Supply aligned pointers and writable
output buffers of the declared size. Give each mutating call exclusive
access to its cursor. Release the space with
`unw_destroy_addr_space`. Native signal-frame walks recover the interrupted context, including its program counter.
