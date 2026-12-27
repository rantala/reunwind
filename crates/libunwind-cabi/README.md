<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-cabi

Native Linux `libunwind.so.11` and `libunwind.a` for x86-64, AArch64, armhf,
i386, RV64 LP64D, LoongArch64 LP64D, and s390x, and for FreeBSD amd64,
arm64, riscv64 and armv7. The public interface for applications is C.
The archive includes the matching public headers in `include/`. Architecture
headers derived from upstream libunwind retain their MIT notices.

On x86-64 the library exports `_ULx86_64_dwarf_find_debug_frame` for
on-demand discovery of `.debug_frame` in the executable
or separate debuginfo. Pass the resulting descriptor to
`_ULx86_64_dwarf_search_unwind_table` in the same library.

### Walk the current thread

```c
#define UNW_LOCAL_ONLY
#include <libunwind.h>
#include <stdio.h>

int main(void)
{
    unw_context_t context;
    unw_cursor_t cursor;
    if (unw_getcontext(&context) < 0 || unw_init_local(&cursor, &context) < 0)
        return 1;
    int step;
    do {
        unw_word_t ip;
        if (unw_get_reg(&cursor, UNW_REG_IP, &ip) < 0)
            return 1;
        printf("%#lx\n", (unsigned long)ip);
        step = unw_step(&cursor);
    } while (step > 0);
    return step < 0;
}
```

From an unpacked crate on a supported Linux host, save this example as
`walk.c` and link it to the static archive:

```sh
CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release
cc -Iinclude walk.c target/release/libunwind.a -o walk
./walk
```

For dynamic linking, install Cargo's `libunwind.so` as `libunwind.so.11`
and provide a `libunwind.so` linker symlink. The native context must remain
live while its cursor is in use. Each mutating call needs exclusive access
to its cursor. A step of zero ends the walk, and negative values are
libunwind errors. For callback-driven unwinding use the matching
`libunwind-cabi-<arch>` package.

### Register a JIT procedure name

Set `name_ptr` to zero for an unnamed procedure. Otherwise, supply a
NUL-terminated ASCII string as specified by
`libunwind-dynamic(3)`. The registry borrows the name.

Keep the descriptor and name storage alive from `_U_dyn_register(&di)`
until `_U_dyn_cancel(&di)` **returns**. Keep the name readable and unchanged
throughout that interval. To rename a procedure, cancel its registration,
update the name and register it again. Freeing, unmapping or protecting
the string earlier can fault a concurrent lookup.

Use both registration functions outside signal handlers. They wait for
active readers, including any thread copying a long name. The registry
lock delays cancellation, but only the caller controls the mapping.
