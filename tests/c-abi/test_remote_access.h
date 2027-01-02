/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Shared checks for the i386, LoongArch64, PPC64, RV64 and s390x remote fixtures. An
 * initial frame has live registers and no CFI.
 * - unw_create_addr_space(3) defines zero as the only success. A register read,
 *   register write or procedure lookup that returns 1 has no result.
 * - A rejected IP write leaves the target stopped (`remote-resume-errors`,
 *   `x86-resume-write-error` and `s390x-resume-ip`), as does an odd IP except
 *   on i386 (`misaligned-ip`).
 *
 * libunwind takes positive statuses for success, resumes after rejected writes
 * and resumes at odd addresses, so the callers skip these checks with
 * `--pinned`. Include libunwind-<arch>.h first. */

#ifndef RU_TEST_REMOTE_ACCESS_H
#define RU_TEST_REMOTE_ACCESS_H

#include <assert.h>
#include <stdint.h>
#include <string.h>

enum { ACC_CODE = 0x1000, ACC_STACK = 0x6000 };

struct acc_target {
    int status_reg, status_write, status; /* the access that returns `status` */
};

static int acc_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg)
{
    (void)as;
    const struct acc_target *t = arg;
    if (write) {
        return t->status_write ? t->status : 0;
    }
    *value = reg == UNW_REG_SP ? ACC_STACK : ACC_CODE;
    return !t->status_write && reg == t->status_reg ? t->status : 0;
}

static int acc_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as; (void)addr; (void)value; (void)write; (void)arg;
    return -UNW_EINVAL;
}

static int acc_find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    (void)as; (void)need; (void)arg;
    memset(pi, 0, sizeof(*pi));
    pi->start_ip = ip - 0x100;
    pi->end_ip = ip + 0x100;
    return 1;
}

static void acc_put(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as; (void)pi; (void)arg;
}

static int acc_list(unw_addr_space_t as, unw_word_t *out, void *arg)
{
    (void)as; (void)out; (void)arg;
    return -UNW_ENOINFO;
}

struct acc_resume {
    int reject, ip_reg; /* the register whose write fails, and the target PC */
    unw_word_t sp, ip;
    unsigned resumes;
};

static int acc_resume_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write,
                          void *arg)
{
    (void)as;
    struct acc_resume *t = arg;
    if (write && reg == t->reject)
        return -UNW_EREADONLYREG;
    if (reg != UNW_REG_SP && reg != t->ip_reg) {
        *value = write ? *value : 0;
        return 0;
    }
    unw_word_t *slot = reg == UNW_REG_SP ? &t->sp : &t->ip;
    if (write)
        *slot = *value;
    else
        *value = *slot;
    return 0;
}

static int acc_resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    (void)as; (void)cursor;
    ++((struct acc_resume *)arg)->resumes;
    return 0;
}

/* `pc` is the register that the target continues at. */
static void check_remote_resume(int pc)
{
    unw_accessors_t acc = {
        .find_proc_info = acc_find, .put_unwind_info = acc_put,
        .get_dyn_info_list_addr = acc_list, .access_mem = acc_mem,
        .access_reg = acc_resume_reg, .resume = acc_resume,
    };
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    const int rejects[] = {pc, -1};
    for (size_t i = 0; i < sizeof(rejects) / sizeof(*rejects); ++i) {
        struct acc_resume t = {.reject = rejects[i], .ip_reg = pc, .sp = ACC_STACK, .ip = ACC_CODE};
        unw_cursor_t c;
        assert(unw_init_remote(&c, as, &t) == 0);
        assert(unw_resume(&c) == (rejects[i] < 0 ? 0 : -UNW_EREADONLYREG));
        assert(t.resumes == (rejects[i] < 0));
        if (sizeof(unw_word_t) == 4)
            continue; /* i386 instructions are not aligned */
        t.reject = -1;
        t.resumes = 0;
        assert(unw_set_reg(&c, UNW_REG_IP, ACC_CODE + 1) == 0);
        assert(unw_resume(&c) == -UNW_EINVALIDIP && t.resumes == 0);
    }
    unw_destroy_addr_space(as);
}

/* `saved` is a general-purpose register that a fresh cursor reads through access_reg. */
static void check_remote_access(int saved)
{
    unw_accessors_t acc = {
        .find_proc_info = acc_find, .put_unwind_info = acc_put,
        .get_dyn_info_list_addr = acc_list, .access_mem = acc_mem, .access_reg = acc_reg,
    };
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    unw_cursor_t c;
    unw_word_t value = 0;
    struct acc_target t = {.status_reg = UNW_REG_SP, .status = 1};
    assert(unw_init_remote(&c, as, &t) < 0);

    t.status_reg = saved;
    assert(unw_init_remote(&c, as, &t) == 0);
    assert(unw_get_reg(&c, saved, &value) < 0);
    unw_proc_info_t pi;
    memset(&pi, 0, sizeof(pi));
    int rc = unw_get_proc_info(&c, &pi);
    assert(rc != 0 || pi.start_ip == ACC_CODE);

    t.status_write = 1;
    rc = unw_set_reg(&c, UNW_REG_IP, ACC_CODE + 0x20);
    assert(unw_get_reg(&c, UNW_REG_IP, &value) == 0);
    assert(value == (rc ? ACC_CODE : ACC_CODE + 0x20));
    unw_destroy_addr_space(as);
}

#endif
