/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* PTRACE_BATCH_EXPERIMENT for test_ptrace.c (x86-64 baseline, --batch). Walks
   the stopped child with _UPT_access_mem and a process_vm_readv callback with
   four 256-byte windows, then checks partial reads at an unmapped guard page. */

#define _GNU_SOURCE
#include "ptrace_batch.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "ptrace_windows.h"

static unsigned char *pages;

void prepare_ptrace_pages(void)
{
    long size = sysconf(_SC_PAGESIZE);
    assert(size >= (long)sizeof(windows[0].data));
    page_size = (size_t)size;
    pages = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(pages != MAP_FAILED);
    memset(pages, 0x5a, page_size);
    memset(pages + page_size - sizeof(unw_word_t), 0xa5, sizeof(unw_word_t));
}

void unmap_ptrace_guard(void)
{
    assert(munmap(pages + page_size, page_size) == 0);
}

static uint64_t nanoseconds(void)
{
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

struct walker {
    unw_addr_space_t as;
    void *ui;
};

static uint64_t walks(struct walker w, int count, int batch)
{
    unw_cursor_t cursor;
    uint64_t start = nanoseconds();
    for (int i = 0; i < count; ++i) {
        if (batch)
            reset_windows();
        check_ptrace_walk(w.as, w.ui, &cursor, 0);
    }
    return (nanoseconds() - start) / count;
}

static int compare_times(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static void check_partial(struct walker w)
{
    unw_word_t a = (uintptr_t)(pages + page_size) - 2 * sizeof(unw_word_t);
    unw_word_t word, expected;
    reset_windows();
    assert(batched_mem(w.as, a, &word, 0, w.ui) == 0);
    if (getenv("PTRACE_BATCH_NO_READV"))
        assert(windows[0].valid == 0);
    else
        assert(windows[0].valid == 2 * sizeof(word));
    assert(_UPT_access_mem(w.as, a, &expected, 0, w.ui) == 0 && word == expected);
    unw_word_t first = expected;
    assert(_UPT_access_mem(w.as, a + sizeof(word), &expected, 0, w.ui) == 0 && first != expected);
    assert(batched_mem(w.as, a + sizeof(word), &word, 0, w.ui) == 0 && word == expected);
    /* Both the straddling and the wholly unmapped word must preserve the
       pinned accessor's result, including the value on any successful read. */
    unw_word_t end = a + 2 * sizeof(word);
    for (unw_word_t addr = end - 1; addr <= end; ++addr) {
        expected = word = 0;
        int rc = _UPT_access_mem(w.as, addr, &expected, 0, w.ui);
        assert(batched_mem(w.as, addr, &word, 0, w.ui) == rc);
        assert(rc < 0 || word == expected);
        printf("guard offset %ld: pinned and batched rc=%d\n",
               (long)(addr - a) - (long)(end - a), rc);
    }
}

void compare_ptrace_reads(pid_t child)
{
    tracee = child;
    unw_accessors_t accessors = _UPT_accessors;
    accessors.access_mem = batched_mem;
    struct walker modes[] = {{unw_create_addr_space(&_UPT_accessors, 0), _UPT_create(child)},
                             {unw_create_addr_space(&accessors, 0), _UPT_create(child)}};
    for (int i = 0; i < 2; ++i) {
        assert(modes[i].as && modes[i].ui);
        assert(unw_set_caching_policy(modes[i].as, UNW_CACHE_NONE) == 0);
    }
    if (getenv("PTRACE_BATCH_TIMING")) {
        enum { pairs = 11, iterations = 100 };
        uint64_t elapsed[2][pairs];
        for (int i = 0; i < 2; ++i)
            walks(modes[i], 1, i);
        for (int p = 0; p < pairs; ++p) {
            for (int j = 0; j < 2; ++j) {
                int i = (p + j) % 2;
                elapsed[i][p] = walks(modes[i], iterations, i);
            }
        }
        for (int i = 0; i < 2; ++i) {
            qsort(elapsed[i], pairs, sizeof(uint64_t), compare_times);
            printf("%s median ns/walk (%d sets of %d): %lu\n",
                   i ? "batched" : "pinned", pairs, iterations,
                   (unsigned long)elapsed[i][pairs / 2]);
        }
    } else {
        /* The trace summarizer isolates these two complete, cold walks. */
        fputs("BEGIN pinned walk\n", stderr);
        walks(modes[0], 1, 0);
        fputs("BEGIN batched walk\n", stderr);
        walks(modes[1], 1, 1);
        fputs("END walks\n", stderr);
    }
    check_partial(modes[1]);
    reset_windows();
    for (int i = 0; i < 2; ++i) {
        _UPT_destroy(modes[i].ui);
        unw_destroy_addr_space(modes[i].as);
    }
    assert(munmap(pages, 2 * page_size) == 0);
}
