/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Remote s390x fixture for the generic libunwind-s390x.so.11, hosted on x86-64 and run
   natively under QEMU. Its callbacks serve big-endian target data at 64-bit addresses.
   - Fresh samples at FDE entry and after the stack adjustment step correctly before
     register-state iteration. The table lookup decodes big-endian entries from
     host-order callback words (`s390x-cross-endian-table`).
   - Dynamic registration fields are read big-endian, with the format in the high half
     of the word shared with pad. A DYNAMIC procedure is reported by IP and for a
     cursor (test_remote_dynamic.h, `remote-dyn-cursor-proc-info`).
   - Resume installs the stepped PSW address, and the new one after an IP write
     (`s390x-resume-ip`).
   - All FPR names and invalid register numbers (`s390x-fpreg-names`).
   - Lookup failures match the by-IP API, including the last address (`s390x-proc-info`).
   - Legacy and realtime Linux signal frames.
   - Only a zero accessor status is a success, and an unreadable or rejected
     register prevents resume (test_remote_access.h, `remote-resume-errors`).
   - An unspecified PSW return rule ends the walk (`s390x-register-defaults`).
   - Stops from the trampoline probe and a final frame's saved SP
     (`fallback-stop-unwind`).
   `--pinned` skips the stops, the statuses, the resume errors, the resume without an
   IP write, the register names and the cursor's lookup failures. */

#define _GNU_SOURCE
#include <assert.h>
#include <endian.h>
#include <libunwind-s390x.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_remote_access.h"
#include "test_remote_dynamic.h"

/* libunwind-s390x.h and the pinned GNU/Linux s390x ABI baseline. */
_Static_assert(sizeof(unw_word_t) == 8, "word size");
_Static_assert(sizeof(unw_cursor_t) == 384 * 8 && _Alignof(unw_cursor_t) == 8, "cursor layout");
_Static_assert(sizeof(unw_proc_info_t) == 72 && offsetof(unw_proc_info_t, unwind_info) == 56,
               "procedure info layout");
_Static_assert(sizeof(unw_save_loc_t) == 24, "save location layout");
_Static_assert(sizeof(unw_accessors_t) == 88, "accessor table size");
_Static_assert(sizeof(unw_dyn_info_t) == 80, "dynamic info layout");
_Static_assert(_Generic((unw_fpreg_t)0, double: 1, default: 0), "FP value passed as C double");
_Static_assert(UNW_REG_IP == 32 && UNW_REG_SP == 15 && UNW_S390X_CFA == 33, "public numbers");

extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

#define CODE UINT64_C(0x100001000)
#define EH (CODE + 0x3000)
#define TABLE (EH + 0x100)
#define HEADER (EH + 0x200)
#define STACK (CODE + 0x7000)
#define STOP (CODE + 16)
#define CALLER (CODE + 0x30)

/* DWARF 5 §6.4 and s390x ELF ABI §1.6. A stmg at offset 0 saves r12, r14,
   and r15, aghi at 6 allocates 160 bytes, and std at 10 saves f8. */
static unsigned char eh_frame[] = {
    0,0,0,0x14, 0,0,0,0, 1,'z','R',0, 1,0x78,14,1,
    0x1b,0x0c,15,0xa0, 1,0,0,0, 0,0,0,0x1c, 0,0,0,0x1c,
    0xff,0xff,0xcf,0xe0, 0,0,0,18, 0,0x46,0x8c,8, 0x8e,6,0x8f,5,
    0x44,0x0e,0xc0,2, 0x44,0x98,22,0, 0,0,0,0, 0,0,0,0,
};

/* LSB Core 5.0 §10.6.2: pcrel/sdata4 .eh_frame pointer, udata4 count,
   and one datarel/sdata4 (start IP, FDE) pair. Tail padding permits word reads. */
static const unsigned char eh_frame_hdr[] = {
    1,0x1b,3,0x3b, 0xff,0xff,0xfd,0xfc, 0,0,0,1,
    0xff,0xff,0xce,0, 0xff,0xff,0xfe,0x18, 0,0,0,0,
};

struct fixture {
    unsigned char stack[1024];
    unw_word_t stack_base;
    unw_word_t regs[UNW_REG_IP + 1];
    unw_fpreg_t fp[16];
    unw_word_t last_ip;
    int lookup_error;
    int sigreturn;
    unw_word_t expected_ip;
    int resume_calls;
    unw_word_t list;
    unw_word_t stop_at; /* access_mem refuses this word */
};

static void store_word(unsigned char *dst, unw_word_t value)
{
    uint64_t be = htobe64(value);
    memcpy(dst, &be, sizeof(be));
}

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as;
    struct fixture *f = arg;
    const unsigned char *p;
    unw_word_t base = f->stack_base ? f->stack_base : STACK;
    if (f->stop_at && addr == f->stop_at)
        return -UNW_ESTOPUNWIND;
    if (addr >= base && addr <= base + sizeof(f->stack) - 8) {
        p = f->stack + (addr - base);
        if (write) {
            store_word(f->stack + (addr - base), *value);
            return 0;
        }
    } else if (write) {
        return -UNW_EINVAL;
    } else if (addr >= EH && addr <= EH + sizeof(eh_frame) - 8) {
        p = eh_frame + (addr - EH);
    } else if (addr >= HEADER && addr <= HEADER + sizeof(eh_frame_hdr) - 8) {
        p = eh_frame_hdr + (addr - HEADER);
    } else if (addr == TABLE) {
        /* LSB Core 5.0 §10.6.2: sdata4 table pair relative to EH. */
        *value = UINT64_C(0xffffd00000000018);
        return 0;
    } else if (addr == CODE && f->sigreturn) {
        /* The SVC at CODE + 2 straddles the middle of a callback word. */
        *value = UINT64_C(0x07000a0007000700) | ((uint64_t)f->sigreturn << 32);
        return 0;
    } else if (addr >= CODE && addr <= CALLER + 8) {
        /* BCR 0,0 (NOP) in each halfword, z/Architecture Principles of Operation. */
        *value = UINT64_C(0x0700070007000700);
        return 0;
    } else {
        return -UNW_EINVAL;
    }
    uint64_t word;
    memcpy(&word, p, sizeof(word));
    /* unw_create_addr_space(3): the callback delivers a host-order integer. */
    *value = be64toh(word);
    return 0;
}

static int access_reg(unw_addr_space_t as, int reg, unw_word_t *value, int write, void *arg)
{
    (void)as;
    struct fixture *f = arg;
    if ((reg < 0 || reg > UNW_S390X_R15) && reg != UNW_REG_IP)
        return -UNW_EBADREG;
    if (write)
        f->regs[reg] = *value;
    else
        *value = f->regs[reg];
    return 0;
}

static int access_fp(unw_addr_space_t as, int reg, unw_fpreg_t *value, int write, void *arg)
{
    (void)as;
    struct fixture *f = arg;
    if (reg < UNW_S390X_F0 || reg > UNW_S390X_F15)
        return -UNW_EBADREG;
    if (write)
        f->fp[reg - UNW_S390X_F0] = *value;
    else
        *value = f->fp[reg - UNW_S390X_F0];
    return 0;
}

static int find_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need,
                          void *arg)
{
    unw_dyn_info_t di = {
        .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .start_ip = CODE,
        .end_ip = CODE + 18,
        .u.rti = {.segbase = EH, .table_len = 1, .table_data = TABLE},
    };
    struct fixture *f = arg;
    f->last_ip = ip;
    if (f->lookup_error)
        return f->lookup_error;
    if (ip < di.start_ip || ip >= di.end_ip)
        return -UNW_ENOINFO;
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
}

static void put_proc_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as; (void)pi; (void)arg;
}

static int dyn_list(unw_addr_space_t as, unw_word_t *out, void *arg)
{
    (void)as;
    const struct fixture *f = arg;
    if (f->list) {
        *out = f->list;
        return 0;
    }
    return -UNW_ENOINFO;
}

static int copy_name(unw_word_t ip, char *buf, size_t len, unw_word_t *offset, const char *name)
{
    if (ip < CODE || ip >= CODE + 18)
        return -UNW_ENOINFO;
    *offset = ip - CODE;
    if (len <= strlen(name))
        return -UNW_ENOMEM;
    strcpy(buf, name);
    return 0;
}

static int get_proc_name(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                         unw_word_t *offset, void *arg)
{
    (void)as; (void)arg;
    return copy_name(ip, buf, len, offset, "code");
}

static int get_elf_filename(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                            unw_word_t *offset, void *arg)
{
    (void)as; (void)arg;
    return copy_name(ip, buf, len, offset, "/guest/code");
}

static int resume(unw_addr_space_t as, unw_cursor_t *c, void *arg)
{
    (void)as; (void)c;
    struct fixture *f = arg;
    ++f->resume_calls;
    assert(f->regs[UNW_REG_SP] == STACK + 160);
    assert(f->regs[UNW_REG_IP] == f->expected_ip);
    assert(f->regs[UNW_S390X_R12] == 0x12345678);
    assert(f->fp[8] == -6.25);
    return -UNW_ESTOPUNWIND;
}

static unw_word_t get(unw_cursor_t *c, int reg)
{
    unw_word_t value;
    assert(unw_get_reg(c, reg, &value) == 0);
    return value;
}

static int copy_row(void *token, void *data, size_t size, unw_word_t start, unw_word_t end)
{
    if (start <= STOP && STOP < end) {
        void **copy = token;
        assert(*copy == NULL);
        *copy = malloc(size);
        assert(*copy != NULL);
        memcpy(*copy, data, size);
    }
    return 0;
}

static void check_unwind(unw_addr_space_t as, int pinned)
{
    struct fixture f = {
        .regs = {[UNW_REG_SP] = STACK, [UNW_REG_IP] = STOP, [UNW_S390X_R14] = CODE + 8},
        .fp = {[8] = 2.5},
    };
    store_word(f.stack + 320 - 64, 0x12345678);
    store_word(f.stack + 320 - 48, CALLER);
    store_word(f.stack + 320 - 40, STACK + 160);
    store_word(f.stack + 320 - 176, UINT64_C(0x4009000000000000)); /* IEEE binary64: 3.125 */
    unw_cursor_t c;
    /* Sample the first instruction and the row immediately after aghi.
       Test fresh cursors before register-state iteration changes the pin's
       lookup convention. */
    for (int offset = 0; offset <= 10; offset += 10) {
        unw_proc_info_t info;
        f.regs[UNW_REG_IP] = CODE + offset;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_get_proc_info(&c, &info) == 0 && info.start_ip == CODE && info.end_ip == CODE + 18);
        assert(unw_step(&c) == 1 && f.last_ip == CODE + offset);
        assert(get(&c, UNW_REG_IP) == (offset ? CALLER : CODE + 8));
        assert(get(&c, UNW_REG_SP) == (offset ? STACK + 160 : STACK));
    }
    f.regs[UNW_REG_IP] = STOP;
    assert(unw_init_remote(&c, as, &f) == 0);
    assert(get(&c, UNW_REG_IP) == STOP && get(&c, UNW_REG_SP) == STACK);
    assert(get(&c, UNW_S390X_CFA) == STACK);
    assert(unw_set_reg(&c, UNW_REG_SP, 0) == -UNW_EREADONLYREG);
    assert(unw_set_reg(&c, UNW_S390X_CFA, 0) == -UNW_EREADONLYREG);
    unw_fpreg_t value;
    assert(unw_get_fpreg(&c, UNW_S390X_F8, &value) == 0 && value == 2.5);
    assert(unw_set_fpreg(&c, UNW_S390X_F8, 1.25) == 0 && f.fp[8] == 1.25);
    assert(unw_is_signal_frame(&c) == 0);
    unw_proc_info_t pi;
    /* s390x-cross-endian-table: the callback returns host-order words for a big-endian FDE. */
    assert(unw_get_proc_info(&c, &pi) == 0 && pi.start_ip == CODE && pi.end_ip == CODE + 18);
    memset(&pi, 0, sizeof(pi));
    assert(unw_get_proc_info_in_range(CODE, CODE + 18, HEADER, 20, 0, 0,
                                      as, STOP, &pi, 0, &f) == 0);
    assert(pi.start_ip == CODE && pi.end_ip == CODE + 18 && !pi.unwind_info);
    void *row = NULL;
    assert(unw_reg_states_iterate(&c, copy_row, &row) == 0 && row != NULL);
    unw_cursor_t from_row = c;
    assert(unw_apply_reg_state(&from_row, row) == 1);
    free(row);
    assert(get(&from_row, UNW_REG_IP) == CALLER);
    assert(unw_step(&c) == 1);
    assert(get(&c, UNW_REG_IP) == CALLER);
    assert(get(&c, UNW_REG_SP) == STACK + 160);
    assert(get(&c, UNW_S390X_CFA) == STACK + 320);
    assert(get(&c, UNW_S390X_R12) == 0x12345678);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_S390X_R12, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK + 320 - 64);
    assert(unw_get_save_loc(&c, UNW_REG_IP, &loc) == 0 && loc.type == UNW_SLT_NONE);
    assert(unw_get_fpreg(&c, UNW_S390X_F8, &value) == 0 && value == 3.125);
    assert(unw_set_fpreg(&c, UNW_S390X_F8, -6.25) == 0);
    /* s390x-resume-ip: no intervening write to the captured PSW. */
    if (!pinned) {
        f.expected_ip = get(&c, UNW_REG_IP);
        /* remote-resume-errors: the saved r12 is unreadable. */
        f.stop_at = STACK + 320 - 64;
        assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resume_calls == 0);
        assert(f.regs[UNW_REG_IP] == STOP && f.regs[UNW_REG_SP] == STACK);
        f.stop_at = 0;
        assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resume_calls == 1);
        f.resume_calls = 0;
    }
    f.expected_ip = CODE + 6;
    assert(unw_set_reg(&c, UNW_REG_IP, CODE + 6) == 0);
    assert(get(&c, UNW_REG_IP) == CODE + 6 && f.regs[UNW_REG_IP] == CODE + 6);
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resume_calls == 1);

    /* libunwind-dynamic.h, big-endian target. The format is the high
       half of the word shared with pad. Keep the list below the spills. */
    f.list = STACK;
    f.lookup_error = -UNW_ENOINFO;
    f.regs[UNW_REG_IP] = STOP;
    f.regs[UNW_REG_SP] = STACK;
    const uint64_t list[] = {
        1, STACK + sizeof(unw_dyn_info_list_t),
        0, 0, CODE, CODE + 18, 0, (uint64_t)UNW_INFO_FORMAT_REMOTE_TABLE << 32,
        0, EH, 1, TABLE,
    };
    for (size_t i = 0; i < sizeof(list) / sizeof(list[0]); ++i)
        store_word(f.stack + i * sizeof(list[0]), list[i]);
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &f) == 0);
    assert(unw_get_proc_info(&c, &pi) == 0 && pi.start_ip == CODE && pi.end_ip == CODE + 18);
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);

    /* A caller return address at the exclusive end of [CODE, CODE + 18)
       resolves inside the call and adjusts successful offsets back to +18. */
    if (!pinned) {
        char name[32];
        unw_word_t off = 99;
        f.list = 0;
        f.lookup_error = 0;
        f.regs[UNW_REG_IP] = CODE;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_get_proc_name(&c, name, sizeof(name), &off) == 0);
        assert(strcmp(name, "code") == 0 && off == 0);
        assert(unw_get_elf_filename(&c, name, sizeof(name), &off) == 0);
        assert(strcmp(name, "/guest/code") == 0 && off == 0);
        store_word(f.stack + 320 - 48, CODE + 18);
        f.regs[UNW_REG_IP] = STOP;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CODE + 18);
        assert(unw_get_proc_name(&c, name, sizeof(name), &off) == 0);
        assert(strcmp(name, "code") == 0 && off == 18);
        assert(unw_get_elf_filename(&c, name, sizeof(name), &off) == 0);
        assert(strcmp(name, "/guest/code") == 0 && off == 18);
        off = 99;
        assert(unw_get_proc_name(&c, name, 2, &off) == -UNW_ENOMEM && off == 17);
        off = 99;
        assert(unw_get_elf_filename(&c, name, 2, &off) == -UNW_ENOMEM && off == 17);
    }
}

static void check_lookup_errors(unw_addr_space_t as, int pinned)
{
    struct fixture f = {.regs = {[UNW_REG_SP] = STACK, [UNW_REG_IP] = STOP}};
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, &f) == 0);
    /* s390x-proc-info: compare both interfaces, including the wrap boundary. */
    for (int i = 0; i < 3; ++i) {
        unw_proc_info_t pi = {0};
        f.lookup_error = i == 1 ? -UNW_EBADVERSION : -UNW_ENOINFO;
        f.regs[UNW_REG_IP] = i == 2 ? UINT64_MAX : STOP;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_get_proc_info_by_ip(as, f.regs[UNW_REG_IP], &pi, &f) == f.lookup_error);
        if (!pinned)
            assert(unw_get_proc_info(&c, &pi) == f.lookup_error);
    }
    f.regs[UNW_REG_IP] = STOP;
    f.regs[UNW_S390X_R14] = CALLER;
    assert(unw_init_remote(&c, as, &f) == 0);
    f.lookup_error = -UNW_EBADVERSION;
    assert(unw_step(&c) == -UNW_EBADVERSION && get(&c, UNW_REG_IP) == STOP);
    f.lookup_error = -UNW_ENOINFO;
    assert(unw_step(&c) == 0 && get(&c, UNW_REG_IP) == 0);
    assert(unw_step(&c) == 0 && get(&c, UNW_REG_IP) == 0);
}

/* fallback-stop-unwind: a stop from the signal-trampoline probe, or from the saved
   SP of a frame whose return address is zero, leaves the cursor for a retry. */
static void check_stops(unw_addr_space_t as)
{
    struct fixture f = {.regs = {[UNW_REG_SP] = STACK, [UNW_REG_IP] = STOP}};
    store_word(f.stack + 320 - 40, STACK + 160);
    const unw_word_t stops[] = {STOP, STACK + 320 - 40};
    for (size_t i = 0; i < sizeof(stops) / sizeof(*stops); ++i) {
        unw_cursor_t c;
        f.stop_at = stops[i];
        f.last_ip = 0;
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_step(&c) == -UNW_ESTOPUNWIND);
        assert((f.last_ip != 0) == (i != 0));
        assert(get(&c, UNW_REG_IP) == STOP && get(&c, UNW_REG_SP) == STACK);
        f.stop_at = 0;
        assert(unw_step(&c) == 0);
        assert(get(&c, UNW_REG_IP) == 0 && get(&c, UNW_REG_SP) == STACK + 160);
    }
}

static void check_signal(unw_addr_space_t as)
{
    /* Linux s390 UAPI sigcontext.h and ucontext.h: the handler frame starts
       with the 160-byte register save area; the rt frame also contains a
       pointer-sized restorer slot and 128-byte siginfo before its ucontext. */
    for (int rt = 0; rt <= 1; ++rt) {
        struct fixture f = {
            .regs = {[UNW_REG_SP] = STACK, [UNW_REG_IP] = CODE + 2},
            .sigreturn = rt ? 173 : 119, /* arch/s390/kernel/syscalls/syscall.tbl */
        };
        size_t mcontext = rt ? 160 + 8 + 128 + 40 : 192;
        if (!rt) {
            /* The pinned native ABI follows the legacy sigcontext's sregs pointer
               in this process. Keep that context addressable by both readers. */
            f.stack_base = (uintptr_t)f.stack;
            f.regs[UNW_REG_SP] = f.stack_base;
            store_word(f.stack + 160 + 8, f.stack_base + mcontext);
        }
        store_word(f.stack + mcontext + 8, STOP);
        store_word(f.stack + mcontext + 16 + 15 * 8, STACK + 736);
        store_word(f.stack + mcontext + 16 + 6 * 8, UINT64_C(0x123456789abcdef0));
        unw_cursor_t c;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_is_signal_frame(&c) == (rt ? 2 : 1));
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == STOP);
        assert(get(&c, UNW_REG_SP) == STACK + 736);
        assert(get(&c, UNW_S390X_R6) == UINT64_C(0x123456789abcdef0));
    }
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    unw_accessors_t acc = {
        .access_mem = access_mem, .access_reg = access_reg, .access_fpreg = access_fp,
        .find_proc_info = find_proc_info, .put_unwind_info = put_proc_info,
        .get_dyn_info_list_addr = dyn_list, .resume = resume,
        .get_proc_name = get_proc_name, .get_elf_filename = get_elf_filename,
    };
    assert(!unw_create_addr_space(&acc, __LITTLE_ENDIAN));
    assert(!unw_create_addr_space(&acc, 99));
    assert(strcmp(unw_regname(UNW_S390X_R14), "R14") == 0);
    assert(strcmp(unw_regname(UNW_REG_IP), "IP") == 0);
    if (!pinned) {
        /* DEVIATION(s390x-fpreg-names) */
        for (int i = 0; i < 16; ++i) {
            char name[8];
            snprintf(name, sizeof(name), "F%d", i);
            assert(!strcmp(unw_regname(UNW_S390X_F0 + i), name));
        }
        int unknown[] = {INT_MIN, -1, 33, 34, INT_MAX};
        for (size_t i = 0; i < sizeof(unknown) / sizeof(*unknown); ++i)
            assert(!strcmp(unw_regname(unknown[i]), "???"));
    }
    assert(unw_is_fpreg(UNW_S390X_F8) && !unw_is_fpreg(UNW_REG_IP));
    check_remote_dynamic(pinned, 0, 1, 1); /* remote-dyn-cursor-proc-info */
    if (!pinned) {
        check_remote_access(UNW_S390X_R6);
        check_remote_resume(UNW_REG_IP);
    }
    for (int i = 0; i < 2; ++i) {
        unw_addr_space_t as = unw_create_addr_space(&acc, i ? __BIG_ENDIAN : 0);
        assert(as && unw_get_accessors(as)->access_mem == access_mem);
        check_unwind(as, pinned);
        check_lookup_errors(as, pinned);
        check_signal(as);
        if (!pinned) {
            check_stops(as);
            /* s390x ELF ABI §1.6.4, no rule for the PSW address. */
            struct fixture psw = {.regs = {[UNW_REG_IP] = STOP, [UNW_REG_SP] = STACK}};
            store_word(psw.stack + 320 - 40, STACK + 160);
            unw_cursor_t pc;
            eh_frame[14] = 65;
            unw_flush_cache(as, 0, 0);
            assert(unw_init_remote(&pc, as, &psw) == 0);
            assert(unw_step(&pc) == 0);
            eh_frame[14] = 14;
            unw_flush_cache(as, 0, 0);
            /* null-call-recovery: initial PC 0 recovers r14 once and stops at 0. */
            struct fixture nf = {
                .regs = {[UNW_REG_IP] = 0, [UNW_REG_SP] = STACK, [UNW_S390X_R14] = CALLER},
            };
            unw_cursor_t nc;
            assert(unw_init_remote(&nc, as, &nf) == 0);
            assert(unw_step(&nc) == 1 && get(&nc, UNW_REG_IP) == CALLER);
            assert(get(&nc, UNW_REG_SP) == STACK);
            unw_word_t r14 = 0;
            assert(unw_get_reg(&nc, UNW_S390X_R14, &r14) == -UNW_EBADREG);
            nf.regs[UNW_S390X_R14] = 0;
            assert(unw_init_remote(&nc, as, &nf) == 0);
            assert(unw_step(&nc) == 0 && unw_step(&nc) == 0);

            /* Signal frame restoring PC = 0 exposes the interrupted frame, then recovers r14. */
            nf = (struct fixture){
                .regs = {[UNW_REG_SP] = STACK, [UNW_REG_IP] = CODE + 2},
                .sigreturn = 173,
            };
            size_t mcontext = 160 + 8 + 128 + 40;
            store_word(nf.stack + mcontext + 8, 0);
            store_word(nf.stack + mcontext + 16 + 14 * 8, CALLER);
            store_word(nf.stack + mcontext + 16 + 15 * 8, STACK + 736);
            assert(unw_init_remote(&nc, as, &nf) == 0);
            assert(unw_step(&nc) == 1 && get(&nc, UNW_REG_IP) == 0);
            assert(unw_step(&nc) == 1 && get(&nc, UNW_REG_IP) == CALLER);
            assert(get(&nc, UNW_REG_SP) == STACK + 736);
        }
        unw_destroy_addr_space(as);
    }
    puts("PASS: s390x remote C ABI");
    return 0;
}
