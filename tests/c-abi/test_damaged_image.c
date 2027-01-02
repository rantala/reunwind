/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Generic libunwind-x86_64.so.11 walks of a target image with one thing wrong.
 * The image is 1 KiB and holds everything a walk reads: an .eh_frame_hdr index,
 * CFI with expressions, code, a signal trampoline and the stack with its
 * ucontext_t. The fixture walks it after changing each byte in several ways,
 * with each length it can be cut to, and with a failure or an explicit stop from
 * each access of unw_step. It repeats this without the index, where the walk
 * follows frame records. Every walk must
 *   - return documented codes, and -UNW_ESTOPUNWIND when asked to stop,
 *   - leave the cursor's IP and SP alone when a step fails,
 *   - make progress with every step that succeeds and terminate before the
 *     step limit, except when the outer frame explicitly preserves RIP,
 *   - read a bounded amount of memory and write none.
 * The fuzz targets cover the other architectures, whose cursors have no C ABI
 * in them. The x86-64 cursor does, so its damaged inputs are checked here.
 */

#include <assert.h>
#include <libunwind-x86_64.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef RU_TEST_MEMCHECK
#define CHANGES 2 /* Each walk is much slower. */
#else
#define CHANGES 8
#endif

extern int UNW_OBJ(dwarf_search_unwind_table)(
    unw_addr_space_t as, unw_word_t ip, unw_dyn_info_t *di, unw_proc_info_t *pi,
    int need_unwind_info, void *arg
);

enum {
    BASE = 0x10000, SIZE = 0x400,
    FRAMES = 0x80, CODE = 0x200, TRAMPOLINE = 0x2c0, STACK = 0x2e0,
    FUNCTION = 0x40, FUNCTION_SIZE = 0x30, FUNCTIONS = 4,
    MAX_STEPS = 64,
    /* More than twice what any damaged image needs. */
    MAX_ACCESSES = 3000,
};

struct target {
    uint8_t image[SIZE];
    size_t size, outer_rule;
    unw_word_t rip, rsp, rbp;
    bool without_index;
    bool stepping;
    unsigned accesses; /* By unw_step. */
    unsigned fail_at;  /* The one that fails, from 1. */
    int failure;
    bool failed;
};

static int find_proc_info(
    unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg
) {
    struct target *t = arg;
    uint32_t count;
    if (t->without_index)
        return -UNW_ENOINFO;
    memcpy(&count, t->image + 8, sizeof(count));
    unw_dyn_info_t di = {
        .start_ip = BASE, .end_ip = BASE + SIZE, .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .u.rti = {.segbase = BASE, .table_data = BASE + 12, .table_len = count},
    };
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
}

static void put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg) {
    (void)as, (void)pi, (void)arg;
}

static int no_dyn_info(unw_addr_space_t as, unw_word_t *list, void *arg) {
    (void)as, (void)list, (void)arg;
    return -UNW_ENOINFO;
}

static int access_mem(
    unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg
) {
    struct target *t = arg;
    (void)as;
    assert(!write);
    if (t->stepping && ++t->accesses == t->fail_at) {
        t->failed = true;
        return t->failure;
    }
    if (addr < BASE || t->size < sizeof(*value) || addr - BASE > t->size - sizeof(*value))
        return -UNW_EINVAL;
    assert(t->accesses <= MAX_ACCESSES);
    memcpy(value, t->image + (addr - BASE), sizeof(*value));
    return 0;
}

static int access_reg(
    unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg
) {
    struct target *t = arg;
    (void)as;
    assert(!write);
    switch (reg) {
    case UNW_X86_64_RIP: *value = t->rip; return 0;
    case UNW_X86_64_RSP: *value = t->rsp; return 0;
    case UNW_X86_64_RBP: *value = t->rbp; return 0;
    case UNW_X86_64_RBX: *value = 0; return 0;
    default: return -UNW_EBADREG;
    }
}

static int access_fpreg(
    unw_addr_space_t as, unw_regnum_t reg, unw_fpreg_t *value, int write, void *arg
) {
    (void)as, (void)reg, (void)value, (void)write, (void)arg;
    return -UNW_EBADREG;
}

static int resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg) {
    (void)as, (void)cursor, (void)arg;
    assert(0);
    return -UNW_EINVAL;
}

static int proc_name(
    unw_addr_space_t as, unw_word_t ip, char *name, size_t size, unw_word_t *offset, void *arg
) {
    (void)as, (void)ip, (void)name, (void)size, (void)offset, (void)arg;
    return -UNW_ENOINFO;
}

static void put32(uint8_t *at, uint32_t value) { memcpy(at, &value, sizeof(value)); }
static void put64(uint8_t *at, uint64_t value) { memcpy(at, &value, sizeof(value)); }

/* One CIE or FDE, padded with DW_CFA_nop to a multiple of four bytes. */
static uint8_t *record(uint8_t *at, uint32_t id, const uint8_t *body, size_t len) {
    size_t padded = (len + 3) & ~(size_t)3;
    put32(at, 4 + padded);
    put32(at + 4, id);
    memcpy(at + 8, body, len);
    return at + 8 + padded;
}

static void build(struct target *t) {
    memset(t, 0, sizeof(*t));
    uint8_t *m = t->image;

    /* LSB Core 5.0 section 10.6.1: version 1, "zR", code and data alignment 1
       and -8, return column 16, pcrel | sdata4. CFA = rsp + 8, RIP at CFA - 8. */
    static const uint8_t cie[] = {
        1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1,
    };
    /* DWARF 5 section 6.4.2 and AMD64 psABI figure 3.36. */
    static const uint8_t programs[FUNCTIONS][16] = {
        /* def_cfa_offset 24, offset rbx -16 */
        {0x0e, 24, 0x83, 2},
        /* def_cfa_expression { breg7 0; lit16; plus }, expression rbp { lit16; minus } */
        {0x0f, 4, 0x77, 0, 0x40, 0x22, 0x10, 6, 2, 0x40, 0x1c},
        /* def_cfa rbp 16, offset rbp -16 */
        {0x0c, 6, 16, 0x86, 2},
        /* undefined rip: the outermost function */
        {0x07, 16},
    };
    uint8_t *at = record(m + FRAMES, 0, cie, sizeof(cie));
    /* Section 10.6.2: version 1, pcrel | sdata4, udata4, datarel | sdata4. */
    memcpy(m, (const uint8_t[]){1, 0x1b, 0x03, 0x3b}, 4);
    put32(m + 4, FRAMES - 4);
    put32(m + 8, FUNCTIONS);
    for (int i = 0; i < FUNCTIONS; ++i) {
        uint32_t start = CODE + i * FUNCTION, here = at - m;
        uint8_t body[9 + 16] = {0};
        put32(body, start - (here + 8));
        put32(body + 4, FUNCTION_SIZE);
        memcpy(body + 9, programs[i], sizeof(programs[i]));
        if (i == FUNCTIONS - 1)
            t->outer_rule = here + 8 + 9;
        put32(m + 12 + 8 * i, start);
        put32(m + 16 + 8 * i, here);
        at = record(at, here + 4 - FRAMES, body, sizeof(body));
    }
    assert(at <= m + CODE);

    memset(m + CODE, 0x90, FUNCTIONS * FUNCTION);
    /* Linux signal trampoline: mov $15, %rax; syscall (sigreturn(2)). */
    memcpy(m + TRAMPOLINE, "\x48\xc7\xc0\x0f\0\0\0\x0f\x05", 9);

    /* Function 0 returns to 1, which returns to the trampoline. The
       interrupted function 2 returns to 3. */
    t->rip = BASE + CODE + 8;
    t->rsp = BASE + STACK;
    t->rbp = BASE + STACK;
    put64(m + STACK + 16, BASE + CODE + FUNCTION + 8);
    put64(m + STACK + 32, BASE + TRAMPOLINE);
    /* AMD64 Linux ucontext_t: uc_mcontext.gregs at 40. RBP is 10, RSP 15, RIP 16. */
    uint8_t *gregs = m + STACK + 40 + 40;
    uint32_t interrupted = STACK + 40 + 40 + 17 * 8;
    put64(gregs + 10 * 8, BASE + interrupted + 8);
    put64(gregs + 15 * 8, BASE + interrupted);
    put64(gregs + 16 * 8, BASE + CODE + 2 * FUNCTION + 8);
    put64(m + interrupted + 8, BASE + interrupted);
    /* Without the index, a frame record (AMD64 psABI section 3.2.2) leads from
       function 0 to 1, and the next one to 3. */
    put64(m + STACK, BASE + interrupted + 8);
    put64(m + STACK + 8, BASE + CODE + FUNCTION + 8);
    put64(m + interrupted + 16, BASE + CODE + 3 * FUNCTION + 8);
    assert(interrupted + 24 <= SIZE);
    t->size = SIZE;
}

/* The error that ended the walk, or the number of steps it took. */
static int walk(unw_addr_space_t as, struct target *t) {
    unw_cursor_t cursor;
    /* DWARF 5 section 6.4.2.3: changing undefined RIP to same_value keeps
       returning to function 3 with CFA = rsp + 8. No stack read ends it. */
    bool repeat = !t->without_index && t->image[t->outer_rule] == 0x08;
    t->accesses = 0;
    t->failed = false;
    int rc = unw_init_remote(&cursor, as, t);
    if (rc < 0)
        return rc;
    for (int steps = 0; steps < MAX_STEPS; ++steps) {
        unw_word_t ip, sp, next_ip, next_sp;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
        assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
        /* Neither fails on x86-64 (docs/intended-behaviour.md). */
        unw_proc_info_t pi;
        rc = unw_is_signal_frame(&cursor);
        assert(rc == 0 || rc == 1);
        assert(unw_get_proc_info(&cursor, &pi) == 0 && pi.start_ip < pi.end_ip);
        t->stepping = true;
        rc = unw_step(&cursor);
        t->stepping = false;
        assert(rc >= -UNW_ENOINFO);
        if (t->failed && t->failure == -UNW_ESTOPUNWIND)
            assert(rc == -UNW_ESTOPUNWIND);
        if (repeat)
            assert(rc > 0);
        if (rc == 0)
            return steps;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &next_ip) == 0);
        assert(unw_get_reg(&cursor, UNW_REG_SP, &next_sp) == 0);
        assert((ip == next_ip && sp == next_sp) == (rc < 0));
        if (repeat && steps >= 4) {
            assert(ip == BASE + CODE + 3 * FUNCTION + 8);
            assert(next_ip == ip && next_sp == sp + 8);
        }
        if (rc < 0)
            return rc;
    }
    assert(repeat);
    return MAX_STEPS;
}

static void check(unw_addr_space_t as, struct target *t, int steps) {
    assert(walk(as, t) == steps);
    const unsigned accesses = t->accesses;
    unsigned most = 0, walks = 0, differ = 0;

    for (size_t at = 0; at < SIZE; ++at) {
        const uint8_t original = t->image[at];
        const uint8_t values[8] = {
            0xff, original + 1, original - 1, 0x00, 0x7f, 0x80, original ^ 0x40, original ^ 0x08,
        };
        for (size_t i = 0; i < CHANGES; ++i) {
            t->image[at] = values[i];
            differ += walk(as, t) != steps;
            most = t->accesses > most ? t->accesses : most;
            ++walks;
        }
        t->image[at] = original;
    }
    assert(differ > 0 && differ < walks);
    printf("PASS: %u walks with a changed byte, %u take other steps, at most %u accesses\n",
           walks, differ, most);

    for (t->size = 0; t->size < SIZE; ++t->size) {
        int rc = walk(as, t);
        /* The stack is last, and no frame of it is readable without its start. */
        assert(t->size >= STACK + 16 || rc <= 0);
    }
    puts("PASS: walks with the end of the image missing");

    for (size_t i = 0; i < 2; ++i) {
        t->failure = i ? -UNW_ESTOPUNWIND : -UNW_EINVAL;
        for (t->fail_at = 1; t->fail_at <= accesses; ++t->fail_at) {
            int rc = walk(as, t);
            assert(t->failed && (!i || rc == -UNW_ESTOPUNWIND));
        }
    }
    t->fail_at = 0;
    assert(walk(as, t) == steps && t->accesses == accesses);
    printf("PASS: a failure and a stop from each of %u accesses\n", accesses);
}

int main(void) {
    unw_accessors_t accessors = {
        .find_proc_info = find_proc_info, .put_unwind_info = put_unwind_info,
        .get_dyn_info_list_addr = no_dyn_info, .access_mem = access_mem,
        .access_reg = access_reg, .access_fpreg = access_fpreg, .resume = resume,
        .get_proc_name = proc_name,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as && unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);

    struct target t;
    build(&t);
    check(as, &t, 4);
    puts("The same image without its index:");
    t.without_index = true;
    check(as, &t, 2);
    unw_destroy_addr_space(as);
    return 0;
}
