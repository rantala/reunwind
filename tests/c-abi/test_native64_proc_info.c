/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native procedure metadata for libunwind.so.11 and libunwind-<arch>.so.11 on RV64, LoongArch64
 * and s390x: gp matches DT_PLTGOT, find_proc_info descriptors stay live across a generic step,
 * and a cursor at IP UINT64_MAX gets a fallback range except on s390x (`s390x-proc-info`). */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <stdint.h>
#include <string.h>

#ifdef __FreeBSD__
/* glibc declares it in <link.h>. */
extern ElfW(Dyn) _DYNAMIC[];
#endif

static void check_descriptor(const unw_proc_info_t *info, unw_word_t ip)
{
    assert(info->start_ip <= ip && ip < info->end_ip);
    assert(info->format == UNW_INFO_FORMAT_TABLE);
    assert(info->unwind_info && info->unwind_info_size > 0);
}

#ifndef UNW_LOCAL_ONLY
static unsigned acquired;

static int forward_find(unw_addr_space_t space, unw_word_t ip, unw_proc_info_t *info,
                        int need, void *arg)
{
    (void)space;
    const unw_accessors_t *local = unw_get_accessors(unw_local_addr_space);
    int rc = local->find_proc_info(unw_local_addr_space, ip, info, need, arg);
    if (rc == 0 && need) {
        check_descriptor(info, ip);
        ++acquired;
    }
    return rc;
}

static void forward_put(unw_addr_space_t space, unw_proc_info_t *info, void *arg)
{
    (void)space;
    const unw_accessors_t *local = unw_get_accessors(unw_local_addr_space);
    local->put_unwind_info(unw_local_addr_space, info, arg);
}
#endif

static __attribute__((noinline)) void check_metadata(int pinned)
{
    (void)pinned;
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    unw_word_t ip;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);

    /* The public gp matches the dynamic loader's DT_PLTGOT entry for this PIE.
       System V gABI, Dynamic Section: DT_NULL terminates the entries. */
    const ElfW(Dyn) *dynamic = _DYNAMIC;
    while (dynamic->d_tag != DT_PLTGOT && dynamic->d_tag != DT_NULL)
        ++dynamic;
    assert(dynamic->d_tag == DT_PLTGOT);
    for (int custom = 0; custom <= 1; ++custom) {
        unw_set_iterate_phdr_function(unw_local_addr_space, custom ? dl_iterate_phdr : NULL);
        unw_proc_info_t info = {0};
        assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &info, NULL) == 0);
        assert(info.start_ip <= ip && ip < info.end_ip);
        assert(info.gp == dynamic->d_un.d_ptr);
    }
    unw_set_iterate_phdr_function(unw_local_addr_space, NULL);

    const unw_accessors_t *local = unw_get_accessors(unw_local_addr_space);
    unw_proc_info_t info = {0};
    assert(local->find_proc_info(unw_local_addr_space, ip, &info, 1, &cursor) == 0);
    check_descriptor(&info, ip);
    local->put_unwind_info(unw_local_addr_space, &info, &cursor);

#ifndef UNW_LOCAL_ONLY
    /* unw_create_addr_space(3): the descriptor stays live across consumption
       by an independent generic cursor until its paired put_unwind_info. */
    unw_accessors_t forwarding = *local;
    forwarding.find_proc_info = forward_find;
    forwarding.put_unwind_info = forward_put;
    unw_addr_space_t space = unw_create_addr_space(&forwarding, 0);
    assert(space);
    unw_cursor_t remote;
    assert(unw_init_remote(&remote, space, &cursor) == 0);
    assert(unw_step(&remote) == 1);
    assert(acquired != 0);
    unw_word_t caller;
    assert(unw_get_reg(&remote, UNW_REG_IP, &caller) == 0);
    assert(caller == (unw_word_t)__builtin_return_address(0));
    unw_destroy_addr_space(space);
#endif

    assert(unw_set_reg(&cursor, UNW_REG_IP, UINT64_MAX) == 0);
#if defined(__s390x__)
    /* s390x-proc-info: no synthetic [UINT64_MAX,0) on lookup failure. */
    if (!pinned) {
        assert(unw_get_proc_info(&cursor, &info) == -UNW_ENOINFO);
        assert(unw_get_proc_info_by_ip(unw_local_addr_space, UINT64_MAX, &info, NULL) == -UNW_ENOINFO);
        return;
    }
#endif
    assert(unw_get_proc_info(&cursor, &info) == 0);
#if defined(__loongarch64)
    /* The fallback covers one four-byte LoongArch instruction. */
    assert(info.start_ip == UINT64_MAX && info.end_ip == 3);
#else
    assert(info.start_ip == UINT64_MAX && info.end_ip == 0);
#endif
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, UINT64_MAX, &info, NULL) == -UNW_ENOINFO);
}

int main(int argc, char **argv)
{
    check_metadata(argc == 2 && !strcmp(argv[1], "--pinned"));
    return 0;
}
