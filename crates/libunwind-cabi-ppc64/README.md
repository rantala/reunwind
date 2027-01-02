<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-cabi-ppc64

Remote PowerPC64 unwinding on x86-64 Linux. Build with
`CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release`. Install
`libunwind_ppc64.so` as `libunwind-ppc64.so.11` alongside the host
`libunwind.so.11`. Link with `-lunwind-ppc64 -lunwind`.

```c
#include <libunwind-ppc64.h>
#include <stdio.h>

int main(void)
{
    puts(unw_regname(UNW_REG_IP));
    return 0;
}
```

Pass zero or `LITTLE_ENDIAN` to `unw_create_addr_space` for little-endian
Linux PPC64, or `BIG_ENDIAN` for big-endian ELFv1 and ELFv2 stacks.
The separate `_Uppc64_get_func_addr` function treats big-endian function
pointers as ELFv1 descriptors. Perf supplies instruction addresses directly.
Return host-order integers from `access_mem`. Keep the address space,
callbacks and argument live for the walk. Initialize the cursor with
`unw_init_remote` and call `unw_step`
until it returns zero or a negative error. The Linux rt_sigreturn trampoline
restores the interrupted instruction and link register. Native context
capture and vector registers are unavailable.
