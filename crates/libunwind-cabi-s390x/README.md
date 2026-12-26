<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-cabi-s390x

Generic s390x libunwind C ABI. Build on s390x Linux for native local and remote cursors, or on x86-64 Linux for callback-driven walks of a s390x target.
The public C interface is declared in `libunwind-s390x.h`,
included in this package's `include/` directory.

### Build and link

From an unpacked package, build with
`CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release`.
For a cross-build, install the `s390x-unknown-linux-gnu` Rust target and
configure its Linux C linker. Cargo emits `libunwind_s390x.so` and
`libunwind_s390x.a`. Install the shared object as `libunwind-s390x.so.11`
with a `libunwind-s390x.so` linker symlink, alongside the host's matching
`libunwind.so.11`. Link a C consumer with `-lunwind-s390x -lunwind`.

```c
#include <libunwind-s390x.h>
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
`unw_destroy_addr_space`. On a little-endian host, convert big-endian target bytes to a host-order integer in `access_mem`.
