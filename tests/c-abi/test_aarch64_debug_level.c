/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 check for libunwind.so.11 and libunwind-aarch64.so.11 under
 * QEMU: _Uaarch64_get_exe_image_path returns "/proc/self/exe", and
 * _UIaarch64_debug_level starts at zero and is writable. */

#include <assert.h>
#include <limits.h>
#include <string.h>

#include "test_alloc.h"

extern long _UIaarch64_debug_level;
extern void _Uaarch64_get_exe_image_path(char *);

int main(void)
{
    char *path = test_alloc(sizeof("/proc/self/exe"));
    _Uaarch64_get_exe_image_path(path);
    assert(strcmp(path, "/proc/self/exe") == 0);
    free(path);
    volatile long *level = &_UIaarch64_debug_level;
    assert(*level == 0);
    *level = LONG_MAX;
    assert(*level == LONG_MAX);
    *level = 0;
    return 0;
}
