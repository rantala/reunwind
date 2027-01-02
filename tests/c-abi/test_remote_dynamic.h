/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Shared check for the AArch64, i386, LoongArch64, PPC64, RV64 and s390x remote
 * fixtures. A target registers a UNW_INFO_FORMAT_DYNAMIC procedure and its
 * find_proc_info callback knows nothing. By-IP and cursor queries both return
 * the registered range, GP, handler and flags (`remote-dyn-cursor-proc-info`),
 * also at an odd version-1 generation, where a stopped target can stay.
 *
 * With `pinned`, libunwind's by-IP query omits the handler and flags. Its
 * cursor query returns `pinned_rc`, or `pinned_len` bytes at the IP and zero
 * metadata. Include libunwind-<arch>.h first. */

#ifndef RU_TEST_REMOTE_DYNAMIC_H
#define RU_TEST_REMOTE_DYNAMIC_H

#include <assert.h>
#include <endian.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { DYN_CODE = 0x1000, DYN_LIST = 0x2000, DYN_NODE = 0x3000, DYN_STACK = 0x6000 };

/* Target words from DYN_LIST and DYN_NODE. */
struct dyn_target {
    unw_word_t list[3], node[12];
};

/* Two adjacent 32-bit fields, as one or two target words. */
static size_t dyn_pair(unw_word_t *out, uint32_t first, uint32_t second, int big_endian)
{
    if (sizeof(*out) == 4) {
        out[0] = first;
        out[1] = second;
        return 2;
    }
    uint64_t high = big_endian ? first : second, low = big_endian ? second : first;
    *out = (unw_word_t)(high << 32 | low);
    return 1;
}

static int dyn_list_address(unw_addr_space_t as, unw_word_t *out, void *arg)
{
    (void)as;
    (void)arg;
    *out = DYN_LIST;
    return 0;
}

static int dyn_find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    (void)as;
    (void)ip;
    (void)pi;
    (void)need;
    (void)arg;
    return -UNW_ENOINFO;
}

static void dyn_put(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as;
    (void)pi;
    (void)arg;
}

static int dyn_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as;
    const struct dyn_target *t = arg;
    if (write || addr % sizeof(*value))
        return -UNW_EINVAL;
    if (addr >= DYN_LIST && addr < DYN_LIST + sizeof(t->list))
        *value = t->list[(addr - DYN_LIST) / sizeof(*value)];
    else if (addr >= DYN_NODE && addr < DYN_NODE + sizeof(t->node))
        *value = t->node[(addr - DYN_NODE) / sizeof(*value)];
    else
        return -UNW_EINVAL;
    return 0;
}

static int dyn_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg)
{
    (void)as;
    (void)arg;
    if (write)
        return -UNW_EREADONLYREG;
    *value = reg == UNW_REG_SP ? DYN_STACK : DYN_CODE + 4;
    return 0;
}

static int dyn_fpreg(unw_addr_space_t as, unw_regnum_t reg, unw_fpreg_t *value, int write,
                     void *arg)
{
    (void)as;
    (void)reg;
    (void)value;
    (void)write;
    (void)arg;
    return -UNW_EBADREG;
}

static void check_dyn_info(const unw_proc_info_t *pi, int pinned)
{
    assert(pi->start_ip == DYN_CODE && pi->end_ip == DYN_CODE + 0x50 && pi->gp == 0x1234);
    assert(pi->handler == (pinned ? 0 : 0x777) && pi->flags == (pinned ? 0 : 2));
    assert(pi->format == UNW_INFO_FORMAT_DYNAMIC && !pi->unwind_info);
}

static void check_remote_dynamic(int pinned, int pinned_rc, unw_word_t pinned_len, int big_endian)
{
    unw_accessors_t acc = {
        .find_proc_info = dyn_find, .put_unwind_info = dyn_put,
        .get_dyn_info_list_addr = dyn_list_address,
        .access_mem = dyn_mem, .access_reg = dyn_reg, .access_fpreg = dyn_fpreg,
    };
    unw_addr_space_t as = unw_create_addr_space(&acc, big_endian ? BIG_ENDIAN : 0);
    assert(as);
    static const uint32_t states[][2] = {{0, 2}, {0, 3}, {1, 4}, {1, 3}};
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); ++i) {
        struct dyn_target t = {0};
        /* libunwind-dynamic.h, in the target layout. remote-dyn-list-layout:
           libunwind's 32-bit walker follows the generation as the first
           link, so point both at the entry there. */
        uint32_t generation = pinned && sizeof(unw_word_t) == 4 ? DYN_NODE : states[i][1];
        t.list[dyn_pair(t.list, states[i][0], generation, big_endian)] = DYN_NODE;
        t.node[2] = DYN_CODE;
        t.node[3] = DYN_CODE + 0x50;
        t.node[4] = 0x1234;
        size_t n = 5 + dyn_pair(t.node + 5, UNW_INFO_FORMAT_DYNAMIC, 0, big_endian);
        t.node[n + 1] = 0x777;
        dyn_pair(t.node + n + 2, 2, 0, big_endian);

        unw_proc_info_t pi;
        memset(&pi, 0xff, sizeof(pi));
        assert(unw_get_proc_info_by_ip(as, DYN_CODE + 4, &pi, &t) == 0);
        check_dyn_info(&pi, pinned);
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, as, &t) == 0);
        memset(&pi, 0xff, sizeof(pi));
        int rc = unw_get_proc_info(&cursor, &pi);
        if (!pinned) {
            assert(rc == 0);
            check_dyn_info(&pi, 0);
        } else {
            assert(rc == pinned_rc);
            if (!rc) {
                assert(pi.start_ip == DYN_CODE + 4 && pi.end_ip == DYN_CODE + 4 + pinned_len);
                assert(!pi.gp && !pi.handler && !pi.flags);
            }
        }
    }
    unw_destroy_addr_space(as);
}

#endif
