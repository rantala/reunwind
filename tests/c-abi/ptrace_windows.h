/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Four forward windows shared by the shallow and deep ptrace experiments. */
#pragma once
#include <libunwind-ptrace.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>

/* Experiment parameters. Each walk starts with four empty forward windows. */
struct window {
    unw_word_t base;
    size_t valid;
    unsigned char data[256];
};
static struct window windows[4];
static size_t victim;
static pid_t tracee;
static size_t page_size;

static void reset_windows(void)
{
    for (size_t i = 0; i < sizeof(windows) / sizeof(windows[0]); ++i)
        windows[i].valid = 0;
    victim = 0;
}

static int batched_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *word,
                       int write, void *arg)
{
    if (write) {
        reset_windows();
        return _UPT_access_mem(as, addr, word, write, arg);
    }
    for (size_t i = 0; i < sizeof(windows) / sizeof(windows[0]); ++i) {
        const struct window *w = &windows[i];
        if (addr >= w->base && w->valid >= sizeof(*word) &&
            addr - w->base <= w->valid - sizeof(*word)) {
            memcpy(word, w->data + (addr - w->base), sizeof(*word));
            return 0;
        }
    }

    struct window *w = &windows[victim];
    victim = (victim + 1) % (sizeof(windows) / sizeof(windows[0]));
    w->valid = 0;
    if (addr <= UINTPTR_MAX - sizeof(w->data)) {
        struct iovec local = {w->data, sizeof(w->data)};
        size_t first = page_size - addr % page_size;
        if (first > local.iov_len)
            first = local.iov_len;
        /* process_vm_readv(2): separate remote iovecs at the page boundary
           so a fault in the second page can leave a usable first prefix. */
        struct iovec remote[] = {{(void *)addr, first},
                                 {(void *)(addr + first), local.iov_len - first}};
        ssize_t n = process_vm_readv(tracee, &local, 1, remote,
                                     first == local.iov_len ? 1 : 2, 0);
        if (n >= (ssize_t)sizeof(*word)) {
            w->base = addr;
            w->valid = (size_t)n;
            memcpy(word, w->data, sizeof(*word));
            return 0;
        }
    }
    return _UPT_access_mem(as, addr, word, 0, arg);
}
