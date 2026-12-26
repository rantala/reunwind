/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 local-only fixture for libunwind.so.11 under QEMU: address
 * spaces cannot be created, destroying NULL or the local space is a no-op,
 * unw_init_remote fails with -UNW_EINVAL and unw_init_local still steps. */

#define UNW_LOCAL_ONLY
#include <assert.h>
#include <libunwind.h>

int main(void)
{
    unw_accessors_t accessors = *unw_get_accessors(unw_local_addr_space);
    unw_cursor_t cursor;
    unw_context_t ctx = {0};

    assert(unw_create_addr_space(&accessors, 0) == NULL);
    unw_destroy_addr_space(NULL);
    unw_destroy_addr_space(unw_local_addr_space);
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_remote(&cursor, unw_local_addr_space, &ctx) == -UNW_EINVAL);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    return 0;
}
