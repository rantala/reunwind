/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* A program linked with --no-eh-frame-hdr. LSB Core 5.0 section 10.6.2: the
   header is an index of .eh_frame, and the linker writes it only on request.
   A local walk finds the frames of inner, outer and main without it, and
   unw_get_proc_info and unw_get_proc_info_by_ip give the start of each. */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>

int main(void);

/* Return whether the program itself has the header. */
static int has_header(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    (void)data;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_GNU_EH_FRAME)
            return 1;
    /* The program comes first. */
    return 2;
}

static uintptr_t address(int (*function)(int))
{
    return (uintptr_t)function;
}

static int outer(int value);

__attribute__((noinline)) static int inner(int value)
{
    const uintptr_t starts[] = {address(inner), address(outer), (uintptr_t)main};
    unw_context_t context;
    unw_cursor_t cursor;
    unw_proc_info_t info;
    unw_word_t ip;
    assert(unw_getcontext(&context) == 0 && unw_init_local(&cursor, &context) == 0);
    for (int i = 0; i < 3; i++) {
        assert(unw_get_proc_info(&cursor, &info) == 0 && info.start_ip == starts[i]);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
        assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip - 1, &info, NULL) == 0);
        assert(info.start_ip == starts[i] && ip <= info.end_ip);
        assert(i == 2 || unw_step(&cursor) > 0);
    }
    return value + 1;
}

__attribute__((noinline)) static int outer(int value)
{
    return inner(value + 1) + 1;
}

int main(void)
{
    assert(dl_iterate_phdr(has_header, NULL) == 2);
    volatile int value = 1;
    assert(outer(value) == 4);
    puts("PASS: walk without .eh_frame_hdr");
    return 0;
}
