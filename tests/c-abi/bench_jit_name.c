/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Benchmark of unw_get_proc_name_by_ip() with one live UNW_INFO_FORMAT_DYNAMIC registration,
 * built against libunwind.so.11 (local) and libunwind-x86_64.so.11 (generic) by
 * scripts/bench-jit-name.py. For names of 8, 32 and 128 bytes (excluding the NUL, each
 * within one page), it times batches of 1,000 lookups with CLOCK_THREAD_CPUTIME_ID until
 * at least 100 ms have elapsed and prints the mean nanoseconds per lookup. Registration,
 * cancellation and the result check stay outside the timed loop. See docs/test-fixtures.md
 * for measurements. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <libunwind.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void)
{
    struct timespec time;
    int rc = clock_gettime(CLOCK_THREAD_CPUTIME_ID, &time);
    assert(rc == 0);
    return (uint64_t)time.tv_sec * 1000000000 + time.tv_nsec;
}

int main(void)
{
    const size_t lengths[] = {8, 32, 128};
    /* Keep every name within one page across runs. */
    _Alignas(256) char name[129];
    char out[sizeof(name)];
    unw_dyn_info_t entry = {
        .start_ip = 0x10000, .end_ip = 0x10100,
        .format = UNW_INFO_FORMAT_DYNAMIC,
        .u.pi.name_ptr = (unw_word_t)(uintptr_t)name,
    };
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        size_t len = lengths[i];
        memset(name, 'x', len);
        name[len] = '\0';
        _U_dyn_register(&entry);
        unw_word_t offset = 0;
        uint64_t elapsed = 0;
        size_t count = 0;
        do {
            uint64_t start = now_ns();
            for (size_t j = 0; j < 1000; ++j) {
                int rc = unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip + 1,
                                                 out, sizeof(out), &offset, NULL);
                assert(rc == 0);
            }
            elapsed += now_ns() - start;
            count += 1000;
            assert(offset == 1 && memcmp(name, out, len + 1) == 0);
        } while (elapsed < 100000000);
        printf("%zu bytes: %.1f ns/lookup\n", len, (double)elapsed / count);
        _U_dyn_cancel(&entry);
    }
    return 0;
}
