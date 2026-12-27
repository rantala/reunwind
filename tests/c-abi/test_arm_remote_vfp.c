/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* DWARF VFP register fixture for the generic libunwind-arm.so.11, run on the hosted
   x86-64 backend (verify-remote.sh arm) and on native armhf under QEMU. It relies
   on this project's DWARF extensions, so it is not run against libunwind.
   - Saved D registers from D columns and older S-column pairs. Raw reads fill only
     the two target words of the host unw_fpreg_t. Save locations report memory,
     a live register or none for split sources. DWARF-saved slots and split
     locations are read-only, while a register rule writes the live register.
   - D16 redirected by DWARF to live D31 reads through the public upper-bank
     numbers and is restored on resume (`arm-upper-vfp`).
   - Resume restores the saved doubles. A failed memory or FP read leaves the
     output and the registers untouched.
   - With LR saved in S0, a Thumb return address comes from the low word of live
     D0 (`arm-vfp-register-source`). The pin stops at this FDE
     (`arm-remote-dwarf-step`).
   - With no FP accessor or with perf's -UNW_EINVAL response, a rule saving r0 in
     S0 leaves r0 unavailable and the walk continues. A rule saving LR in S0
     ends the walk with 0 (`step-without-fp-registers`), or fails with
     -UNW_EBADREG without an accessor, and preserves the cursor.
   - Positive integer and FP accessor errors are rejected during capture, direct
     reads and recovery of a saved PC.
   - In the unstepped frame, live D15 round-trips the host value and reports slot
     S15, while D20, S0, r0 and NULL arguments are rejected. */

#include <assert.h>
#include <libunwind-arm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "asan.h"

enum {
    CODE = 0x1000,
    FRAME = 0x2000,
    HEADER = 0x3000,
    STACK = 0x4000,
};

/* DWARF 5 §6.4 and LSB Core 5.0 §10.5–10.6. CFA is SP + 32.
   S0 holds r0 for the first 16 bytes, then LR.
   The FDE uses modern D columns (AADWARF32 §4.1) and older S-column pairs.
   D7: missing low word; D8: stack[0..1]; D9: stack[2] and stack[6]; D10: stack[3..4];
   D11: stack[5] and the high word of live D11; D12: live D15;
   D13: undefined; D14: both words of live D15; D20: stack[7..8]. */
static const unsigned char eh_frame[] = {
    0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
    1, 0x7c, 14, 1, 0x1b,  0x0c, 13, 32,
    0x48, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xef, 0xff, 0xff,
    0, 1, 0, 0,  0,
    0x09, 0, 64, 0x50, /* DW_CFA_register r0, S0 and DW_CFA_advance_loc 16 */
    0xc0, 0, 0, 0, /* DW_CFA_restore r0 and padding */
    0x09, 14, 64, 0, /* DW_CFA_register LR, S0 and DW_CFA_nop */
    0x05, 0x88, 2, 8,  0x05, 82, 6,  0x05, 83, 2,
    0x05, 84, 5,  0x05, 85, 4,  0x05, 86, 3,
    0x09, 0x8c, 2, 0x8f, 2,  0x07, 0x8d, 2,  0x05, 0x94, 2, 1,
    0x09, 0x90, 2, 0x9f, 2,  0, 0, 0, /* DW_CFA_register D16, D31 */
    0x09, 92, 94,  0x09, 93, 95,  0x07, 78,
    0, 0, 0, 0,
};

static const unw_word_t eh_frame_hdr[] = {
    0x3b031b01, FRAME - (HEADER + 4), 1, CODE - HEADER, FRAME + 0x14 - HEADER,
};

struct fixture {
    unw_word_t regs[16];
    unw_word_t stack[9];
    unw_fpreg_t live_fp[32];
    unw_word_t unreadable;
    unw_regnum_t unreadable_fp;
    int unsupported_fp, reject_pc;
};

static int read_word(unw_word_t addr, unw_word_t *value, unw_word_t base,
                     const void *bytes, size_t size)
{
    if (addr < base || addr - base > size - sizeof(*value))
        return 0;
    memcpy(value, (const unsigned char *)bytes + (addr - base), sizeof(*value));
    return 1;
}

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (write)
        return -UNW_EUNSPEC;
    if (addr == f->unreadable)
        return -UNW_EINVAL;
    if (read_word(addr, value, FRAME, eh_frame, sizeof(eh_frame)) ||
        read_word(addr, value, HEADER, eh_frame_hdr, sizeof(eh_frame_hdr)) ||
        read_word(addr, value, STACK, f->stack, sizeof(f->stack)))
        return 0;
    return -UNW_EINVAL;
}

static int access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (!write && reg == UNW_REG_IP && f->reject_pc)
        return UNW_EUNSPEC;
    if (reg < UNW_ARM_R0 || reg > UNW_ARM_R15)
        return -UNW_EBADREG;
    if (write)
        f->regs[reg] = *value;
    else
        *value = f->regs[reg];
    return 0;
}

static int resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    const struct fixture *f = arg;
    (void)as;
    (void)cursor;
    uint64_t bits;
    memcpy(&bits, &f->live_fp[8], sizeof(bits));
    assert(bits == UINT64_C(0xc00a000000000000));
    memcpy(&bits, &f->live_fp[9], sizeof(bits));
    assert(bits == UINT64_C(0x0123456789abcdef));
    assert(f->live_fp[12] == 4.25L);
    assert(f->live_fp[16] == 8.5L);
    return 0;
}

static int access_fpreg(unw_addr_space_t as, unw_regnum_t reg, unw_fpreg_t *value,
                       int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    /* Linux perf's Arm access_fpreg reports unsupported reads with -UNW_EINVAL. */
    if (f->unsupported_fp)
        return f->unsupported_fp;
    /* Pinned foreign libunwind uses internal slots 64–79 for D0–D15. */
    unw_fpreg_t *live;
    if (reg >= UNW_ARM_S0 && reg <= UNW_ARM_S15)
        live = &f->live_fp[reg - UNW_ARM_S0];
    else if (reg == UNW_ARM_D16 || reg == UNW_ARM_D31)
        live = &f->live_fp[reg - UNW_ARM_D0];
    else
        return -UNW_EBADREG;
    if (!write && reg == f->unreadable_fp)
        return -UNW_ESTOPUNWIND;
    if (write)
        memcpy(live, value, sizeof(*live));
    else
        memcpy(value, live, sizeof(*value));
    return 0;
}

static int find_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                          int need, void *arg)
{
    return unw_get_proc_info_in_range(CODE, CODE + 0x100, HEADER, sizeof(eh_frame_hdr),
                                      0, 0, as, ip, pi, need, arg);
}

static int get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
    (void)as;
    (void)addr;
    (void)arg;
    return -UNW_ENOINFO;
}

static void check_raw(unw_cursor_t *cursor, unw_regnum_t reg, uint64_t expected)
{
    unw_fpreg_t *output = malloc(sizeof(*output));
    assert(output);
    memset(output, 0xa5, sizeof(*output));
    uint64_t bits;
    unsigned char *bytes = (unsigned char *)output;
    poison_region(bytes + sizeof(bits), sizeof(*output) - sizeof(bits));
    assert(unw_get_fpreg(cursor, reg, output) == 0);
    unpoison_region(bytes + sizeof(bits), sizeof(*output) - sizeof(bits));
    memcpy(&bits, output, sizeof(bits));
    assert(bits == expected);
    /* Foreign libunwind's saved VFP reads fill only the two target words. */
    for (size_t i = sizeof(bits); i < sizeof(*output); i++)
        assert(bytes[i] == 0xa5);
    free(output);
}

static void check_live(unw_cursor_t *cursor)
{
    unw_fpreg_t output;
    const unw_fpreg_t precise = 0x1.0000000000000002p0L;
    assert(unw_set_fpreg(cursor, UNW_ARM_D15, precise) == 0);
    assert(unw_get_fpreg(cursor, UNW_ARM_D15, &output) == 0);
    assert(output == precise);
    assert(unw_get_fpreg(cursor, UNW_ARM_D20, &output) == -UNW_EBADREG);
    assert(unw_set_fpreg(cursor, UNW_ARM_D20, precise) == -UNW_EBADREG);
    assert(unw_get_fpreg(cursor, UNW_ARM_S0, &output) == -UNW_EBADREG);
    assert(unw_get_fpreg(cursor, UNW_ARM_R0, &output) == -UNW_EBADREG);
    assert(unw_get_fpreg(cursor, UNW_ARM_D15, NULL) == -UNW_EINVAL);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, UNW_ARM_D15, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_ARM_S15);
    assert(unw_get_save_loc(cursor, UNW_ARM_D20, &loc) == 0);
    assert(loc.type == UNW_SLT_NONE);
    assert(unw_get_save_loc(cursor, UNW_ARM_D15, NULL) == -UNW_EINVAL);
}

static void check_saved(unw_cursor_t *cursor, struct fixture *f)
{
    /* arm-remote-dwarf-step: the pinned foreign library stops at this FDE. */
    assert(unw_step(cursor) == 1);
    /* arm-vfp-register-source: LR comes from S0 in the live D0. */
    unw_word_t pc;
    assert(unw_get_reg(cursor, UNW_REG_IP, &pc) == 0 && pc == 0x5005);
    check_raw(cursor, UNW_ARM_D8, UINT64_C(0xc00a000000000000));
    check_raw(cursor, UNW_ARM_D9, UINT64_C(0x0123456789abcdef));
    check_raw(cursor, UNW_ARM_D10, UINT64_C(0x0076543210fedcba));
    check_raw(cursor, UNW_ARM_D11, UINT64_C(0x456789abfedcba98));
    check_raw(cursor, UNW_ARM_D20, UINT64_C(0x7ff8abcdef123456));

    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, UNW_ARM_D8, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK);
    assert(unw_get_save_loc(cursor, UNW_ARM_D9, &loc) == 0);
    assert(loc.type == UNW_SLT_NONE);
    assert(unw_get_save_loc(cursor, UNW_ARM_D10, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK + 12);
    assert(unw_get_save_loc(cursor, UNW_ARM_D11, &loc) == 0);
    assert(loc.type == UNW_SLT_NONE);
    assert(unw_get_save_loc(cursor, UNW_ARM_D12, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_ARM_S15);
    assert(unw_get_save_loc(cursor, UNW_ARM_D13, &loc) == 0);
    assert(loc.type == UNW_SLT_NONE);
    assert(unw_get_save_loc(cursor, UNW_ARM_D14, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_ARM_S15);
    assert(unw_get_save_loc(cursor, UNW_ARM_D20, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK + 28);

    unw_fpreg_t output = 7.5L;
    /* arm-upper-vfp: D16 comes from the live D31, including on resume. */
    assert(unw_get_save_loc(cursor, UNW_ARM_D16, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_ARM_D31);
    assert(unw_get_fpreg(cursor, UNW_ARM_D16, &output) == 0 && output == 8.5L);
    assert(unw_get_fpreg(cursor, UNW_ARM_D7, &output) == -UNW_EBADREG);
    assert(unw_set_fpreg(cursor, UNW_ARM_D7, 4.25L) == -UNW_EBADREG);
    assert(unw_set_fpreg(cursor, UNW_ARM_D8, 4.25L) == -UNW_EREADONLYREG);
    assert(unw_set_fpreg(cursor, UNW_ARM_D9, 4.25L) == -UNW_EREADONLYREG);
    assert(unw_set_fpreg(cursor, UNW_ARM_D12, 4.25L) == 0);
    assert(unw_get_fpreg(cursor, UNW_ARM_D15, &output) == 0 && output == 4.25L);
    assert(unw_get_fpreg(cursor, UNW_ARM_D14, &output) == 0 && output == 4.25L);
    assert(unw_get_fpreg(cursor, UNW_ARM_D13, &output) == -UNW_EBADREG);
    assert(unw_set_fpreg(cursor, UNW_ARM_D13, 4.25L) == -UNW_EBADREG);
    f->unreadable = STACK + 4;
    assert(unw_get_fpreg(cursor, UNW_ARM_D8, &output) == -UNW_EINVAL);
    assert(output == 4.25L);
    f->unreadable_fp = UNW_ARM_S11;
    assert(unw_get_fpreg(cursor, UNW_ARM_D11, &output) == -UNW_ESTOPUNWIND);
    assert(output == 4.25L);
    f->unreadable = 0;
    /* A later read failure must leave the earlier registers untouched. */
    assert(unw_resume(cursor) == -UNW_ESTOPUNWIND);
    assert(f->regs[UNW_REG_SP] == STACK && f->live_fp[8] == 0);
    f->unreadable_fp = 0;
    assert(unw_resume(cursor) == 0);
}

static void check_unavailable_fp(unw_accessors_t accessors)
{
    /* arm-vfp-register-source: only the second row needs S0 to recover PC. */
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 1, [UNW_REG_SP] = STACK, [UNW_ARM_R14] = 0x5005},
        .unsupported_fp = -UNW_EINVAL,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    unw_cursor_t cursor;
    f.reject_pc = 1;
    assert(unw_init_remote(&cursor, as, &f) == -UNW_EUNSPEC);
    f.reject_pc = 0;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1);
    unw_word_t word;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &word) == 0 && word == 0x5005);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &word) == 0 && word == STACK + 32);
    assert(unw_get_reg(&cursor, UNW_ARM_R0, &word) == -UNW_EBADREG);

    f.regs[UNW_REG_IP] = CODE + 0x21;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    /* step-without-fp-registers: perf keeps the frames before this one. */
    int expected = accessors.access_fpreg ? 0 : -UNW_EBADREG;
    assert(unw_step(&cursor) == expected);
    if (accessors.access_fpreg) {
        unw_fpreg_t value;
        f.unsupported_fp = UNW_EINVAL;
        assert(unw_get_fpreg(&cursor, UNW_ARM_D0, &value) == -UNW_EINVAL);
        assert(unw_step(&cursor) == 0);
    }
    assert(unw_get_reg(&cursor, UNW_REG_IP, &word) == 0 && word == CODE + 0x21);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &word) == 0 && word == STACK);
    unw_destroy_addr_space(as);
}

int main(void)
{
    unw_accessors_t accessors = {
        .find_proc_info = find_proc_info,
        .get_dyn_info_list_addr = get_dyn_info_list_addr,
        .access_mem = access_mem,
        .access_reg = access_reg,
        .access_fpreg = access_fpreg,
        .resume = resume,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 0x21, [UNW_REG_SP] = STACK},
        .stack = {0, 0xc00a0000, 0x89abcdef, 0x10fedcba, 0x00765432, 0xfedcba98,
                  0x01234567, 0xef123456, 0x7ff8abcd},
    };
    f.live_fp[31] = 8.5L;
    const uint64_t live_d0 = UINT64_C(0xdeadbeef00005005);
    memcpy(&f.live_fp[0], &live_d0, sizeof(live_d0));
    const uint64_t live_d11 = UINT64_C(0x456789ab13579bdf);
    memcpy(&f.live_fp[11], &live_d11, sizeof(live_d11));
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    check_saved(&cursor, &f);
    assert(unw_init_remote(&cursor, as, &f) == 0);
    check_live(&cursor);
    unw_destroy_addr_space(as);
    check_unavailable_fp(accessors);
    accessors.access_fpreg = NULL;
    check_unavailable_fp(accessors);
    puts("PASS: Arm C ABI DWARF VFP registers");
    return 0;
}
