/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Shared check for the AArch64, Arm and LoongArch64 remote fixtures: a remote
 * unw_resume at an IP of zero writes no register and does not call the resume
 * accessor (`resume-zero-ip`). libunwind returns -UNW_EINVAL, on Arm after
 * writing the registers. Include libunwind-<arch>.h first. */

#ifndef RU_TEST_RESUME_ZERO_IP_H
#define RU_TEST_RESUME_ZERO_IP_H

#include <assert.h>

static int zero_ip_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write,
                       void *arg)
{
    (void)as;
    *(int *)arg += write;
    if (!write)
        *value = reg == UNW_REG_SP ? 0x6000 : 0;
    return 0;
}

static int zero_ip_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write,
                       void *arg)
{
    (void)as; (void)addr; (void)value; (void)write; (void)arg;
    return -UNW_EINVAL;
}

static int zero_ip_resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    (void)as; (void)cursor;
    ++*(int *)arg;
    return 0;
}

static void check_resume_zero_ip(int pinned)
{
    unw_accessors_t acc = {
        .access_mem = zero_ip_mem, .access_reg = zero_ip_reg, .resume = zero_ip_resume,
    };
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    unw_cursor_t c;
    int changes = 0;
    assert(as && unw_init_remote(&c, as, &changes) == 0);
    assert(unw_resume(&c) == (pinned ? -UNW_EINVAL : -UNW_EINVALIDIP));
    assert(pinned || changes == 0);
    unw_destroy_addr_space(as);
}

#endif
