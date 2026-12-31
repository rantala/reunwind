/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native dynamic-registration fixture for libunwind.so.11 and libunwind-<arch>.so.11 on
 * AArch64, Arm, RV64, LoongArch64, s390x and i386 under QEMU. It registers synthetic
 * UNW_INFO_FORMAT_REMOTE_TABLE entries for a code buffer and steps a constructed context.
 *
 * - The local get_dyn_info_list_addr accessor reports _U_dyn_info_list_addr().
 *   Registration links the entry and changes the generation, and cancellation restores
 *   the list head.
 * - Under UNW_CACHE_GLOBAL, steps use the registered table. After cancellation the walk
 *   falls back to the return address (LoongArch64 and s390x end the walk), and
 *   registering the table again takes effect.
 * - A replacement table at the same PC is first walked in a signal handler, with no
 *   intervening miss (`dyn-registration-flushes-cache`).
 * - Cancelling and overwriting a two-row table in the first unw_reg_states_iterate()
 *   callback stops iteration with -UNW_ENOINFO.
 * - Walks and name lookups in ELF code stay complete while another thread registers and
 *   cancels entries.
 * - An UNW_INFO_FORMAT_DYNAMIC alias of an assembled template steps, iterates and reports
 *   its bounds and name. find_proc_info returns a DYNAMIC entry's handler and descriptor.
 * - Arm and i386 also alias a .debug_frame template whose DW_OP_addr names a
 *   different function. Moving the code range must preserve that address.
 *   Both ELF32 templates advance past a shorter alias. Stepping must use the
 *   template row and iteration must stop at the registered end.
 * - On Arm and i386, a data-relative FDE uses gp, distinct from the index address (`arm-dwarf-got`).
 * - On Arm, unw_get_proc_info_by_ip resolves a registered UNW_INFO_FORMAT_ARM_EXIDX table.
 * - On AArch64 and i386, ordinary local, direct signal and remote (generic only) samples
 *   compare a row transition and adjacent FDEs that use distinct caller slots. Procedure
 *   bounds and the first step must agree at the boundary.
 *
 * `--pinned` skips the ELF32 data-relative FDE, the fallback after cancellation, the second
 * registration, the signal-handler walk, iteration cancellation and the alias and handler
 * checks, and flushes the cache explicitly before stepping the replacement.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <libunwind.h>
#include <stdint.h>
#include <signal.h>
#include <string.h>

#ifdef __aarch64__
#include "aarch64_context.h"
#elif defined(__riscv)
#include "riscv_context.h"
#endif
#include "test_alloc.h"

extern unw_word_t _U_dyn_info_list_addr(void);

/* AADWARF32 §3.1, AADWARF64 §4.1, RISC-V psABI, DWARF Register Numbers, s390x ELF ABI §1.6.3 and Intel386 psABI §2.4 give these DWARF columns.
 * Linux's architecture-specific mcontext_t holds the register capture. */
#if defined(__arm__)
#define DWARF_SP 13
#define DWARF_RA 14
#elif defined(__aarch64__)
#define DWARF_SP 31
#define DWARF_RA 30
#elif defined(__riscv) && __riscv_xlen == 64
#define DWARF_SP 2
#define DWARF_RA 1
#elif defined(__loongarch64)
/* LoongArch DWARF ABI, "CIE". */
#define DWARF_SP 3
#define DWARF_RA 1
#elif defined(__s390x__)
#define DWARF_SP 15
#define DWARF_RA 14
#define SAVE_AREA 160
#elif defined(__i386__)
#define DWARF_SP 4
#define DWARF_RA 8
#else
#error "Unsupported target"
#endif
#ifndef SAVE_AREA
#define SAVE_AREA 0
#endif
#define STRINGIFY_(x) #x
#define STRINGIFY(x) STRINGIFY_(x)

/* Registrations in another thread must not end walks through ordinary ELF code. */
static atomic_int churning = 1;
static atomic_ulong churn_rounds = 0;
static void *churn(void *arg)
{
    unw_dyn_info_t *di = arg;
    while (atomic_load(&churning)) {
        _U_dyn_register(di);
        _U_dyn_cancel(di);
        atomic_fetch_add_explicit(&churn_rounds, 1, memory_order_relaxed);
    }
    return NULL;
}

static __attribute__((noinline)) int walk_depth(void)
{
    unw_context_t ctx;
    unw_cursor_t c;
    int depth = 0, rc;
    assert(unw_getcontext(&ctx) == 0 && unw_init_local(&c, &ctx) == 0);
    while ((rc = unw_step(&c)) > 0)
        assert(++depth < 64);
#if defined(__FreeBSD__) && defined(__riscv)
    /* _start of FreeBSD has no CFI and leaves its own return address in ra. */
    assert(rc == -UNW_EBADFRAME);
#else
    assert(rc == 0);
#endif
    return depth;
}

static void check_concurrent_registration(void)
{
    /* An entry that stays registered keeps every lookup on the locked path. */
    static unw_word_t unused[4];
    unw_dyn_info_t entries[2] = {0};
    for (int i = 0; i < 2; ++i) {
        entries[i].start_ip = (unw_word_t)&unused[2 * i];
        entries[i].end_ip = entries[i].start_ip + sizeof(unused[0]);
        entries[i].format = UNW_INFO_FORMAT_DYNAMIC;
    }
    _U_dyn_register(&entries[0]);
    int expected = walk_depth();
    atomic_store(&churning, 1);
    atomic_store(&churn_rounds, 0);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, churn, &entries[1]) == 0);
    while (atomic_load_explicit(&churn_rounds, memory_order_relaxed) == 0)
        sched_yield();
    for (int i = 0;
         i < 60 || (i < 300 && atomic_load_explicit(&churn_rounds, memory_order_relaxed) < 200);
         ++i) {
        assert(walk_depth() == expected);
        unw_context_t ctx;
        unw_cursor_t c;
        char name[64];
        unw_word_t offset;
        assert(unw_getcontext(&ctx) == 0 && unw_init_local(&c, &ctx) == 0);
        assert(unw_get_proc_name(&c, name, sizeof(name), &offset) == 0);
    }
    atomic_store(&churning, 0);
    assert(pthread_join(thread, NULL) == 0);
    _U_dyn_cancel(&entries[0]);
}

/* The cursor only reads these addresses. DWARF 5 §6.4 and LSB §10.6:
 * each zR CIE selects PC-relative signed four-byte FDE addresses,
 * CFA above the register save area, with RA saved in the test stack. */
struct table {
    unsigned char frame[48];
    int32_t offsets[2];
    unw_dyn_info_t di;
};
static struct table first, second;
static uint32_t code[8];
/* Use native words for all fixed-width DWARF fields. LEB128 is independent of EI_DATA. */
static void prepare(struct table *t, unsigned stack_bytes)
{
    uintptr_t pc = (uintptr_t)code, base = (uintptr_t)t->frame;
    unsigned cfa = SAVE_AREA + stack_bytes;
    const uint32_t cie_length = 20, fde_length = 16, cie_distance = 28, code_size = sizeof(code);
    const unsigned char cie[] = {1, 'z', 'R', 0, 1, 0x80 - sizeof(unw_word_t), DWARF_RA,
                                 1, 0x1b, 0x0c, DWARF_SP, (cfa & 127) | 128, cfa >> 7};
    const int32_t relative = (int32_t)(pc - (base + 32));
    const unsigned char row[] = {0, 0x80 | DWARF_RA, 1 + SAVE_AREA / sizeof(unw_word_t)};
    memcpy(t->frame, &cie_length, sizeof(cie_length));
    memcpy(t->frame + 8, cie, sizeof(cie));
    memcpy(t->frame + 24, &fde_length, sizeof(fde_length));
    memcpy(t->frame + 28, &cie_distance, sizeof(cie_distance));
    memcpy(t->frame + 32, &relative, sizeof(relative));
    memcpy(t->frame + 36, &code_size, sizeof(code_size));
    memcpy(t->frame + 40, row, sizeof(row));
    t->offsets[0] = (int32_t)(pc - base);
    t->offsets[1] = 24;
    t->di.start_ip = pc;
    t->di.end_ip = pc + sizeof(code);
    t->di.format = UNW_INFO_FORMAT_REMOTE_TABLE;
    t->di.u.rti.segbase = base;
    t->di.u.rti.table_data = (unw_word_t)t->offsets;
    const size_t index_bytes = sizeof(t->offsets);
    t->di.u.rti.table_len = index_bytes / sizeof(unw_word_t);
}

#if defined(__aarch64__) || defined(__i386__)
static struct table before, after;

#ifndef UNW_LOCAL_ONLY
static int no_dynamic(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
    (void)as;
    (void)addr;
    (void)arg;
    return -UNW_ENOINFO;
}

extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

static int sample_fde(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    unw_dyn_info_t *di = ip < before.di.end_ip ? &before.di : &after.di;
    if (ip < di->start_ip || ip >= di->end_ip)
        return -UNW_ENOINFO;
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, di, pi, need, arg);
}

/* Give both remote backends the exact sample without relying on the
   local library's private register accessor argument. */
static int sample_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg)
{
    (void)as;
    unw_context_t *ctx = arg;
    if (write)
        return -UNW_EREADONLYREG;
#ifdef __aarch64__
    if (reg != UNW_AARCH64_PC && reg != UNW_REG_SP)
        return -UNW_EBADREG;
    *value = reg == UNW_AARCH64_PC ? CONTEXT_PC(ctx) : CONTEXT_SP(ctx);
#else
    if (reg != UNW_REG_IP && reg != UNW_REG_SP)
        return -UNW_EBADREG;
    *value = ctx->uc_mcontext.gregs[reg == UNW_REG_IP ? REG_EIP : REG_ESP];
#endif
    return 0;
}
#endif

/* unw_init_local(3), DWARF 5 §6.4.4. The same PC is either the return
   from the preceding call or the first instruction of the next row. */
static void check_initial_row(unw_context_t *ctx, int adjacent)
{
    memset(&before, 0, sizeof(before));
    memset(&after, 0, sizeof(after));
    const unw_word_t boundary = (unw_word_t)code + 4;
    prepare(&before, 2 * sizeof(unw_word_t));
    if (adjacent) {
        prepare(&after, 4 * sizeof(unw_word_t));
        uint32_t first_size = 4, second_size = sizeof(code) - 4;
        int32_t relative = (int32_t)(boundary - (uintptr_t)(after.frame + 32));
        memcpy(before.frame + 36, &first_size, 4);
        memcpy(after.frame + 32, &relative, 4);
        memcpy(after.frame + 36, &second_size, 4);
        before.di.end_ip = after.di.start_ip = boundary;
        after.offsets[0] += 4;
        _U_dyn_register(&after.di);
    } else {
        /* DW_CFA_advance_loc 4, DW_CFA_def_cfa_offset 4 words. */
        const unsigned char row[] = {0x44, 0x0e, 4 * sizeof(unw_word_t)};
        const uint32_t length = 20;
        memcpy(before.frame + 24, &length, 4);
        memcpy(before.frame + 43, row, sizeof(row));
    }
    _U_dyn_register(&before.di);
    /* The AArch64 capture can be shorter than a kernel ucontext. Leave
       room for the zero terminator after the captured FPSIMD record. */
    ucontext_t signal_ctx = {0};
    memcpy(&signal_ctx, ctx, sizeof(*ctx));
#ifndef UNW_LOCAL_ONLY
    unw_accessors_t access = *unw_get_accessors(unw_local_addr_space);
    access.access_reg = sample_reg;
    access.find_proc_info = sample_fde;
    access.get_dyn_info_list_addr = no_dynamic;
    unw_addr_space_t remote = unw_create_addr_space(&access, 0);
    assert(remote);
#endif
    for (int mode = 0; mode < 3; ++mode) {
        /* The pin caches both lookup modes under the raw PC. */
        unw_flush_cache(unw_local_addr_space, 0, 0);
        unw_cursor_t c;
        unw_proc_info_t pi;
        unw_word_t ip;
        if (mode == 0)
            assert(unw_init_local(&c, ctx) == 0);
        else if (mode == 1)
            assert(unw_init_local2(&c, (unw_context_t *)&signal_ctx, UNW_INIT_SIGNAL_FRAME) == 0);
        else {
#ifdef UNW_LOCAL_ONLY
            break;
#else
            assert(unw_init_remote(&c, remote, ctx) == 0);
#endif
        }
        const unw_dyn_info_t *expected = adjacent && mode ? &after.di : &before.di;
        assert(unw_get_proc_info(&c, &pi) == 0);
        assert(pi.start_ip == expected->start_ip && pi.end_ip == expected->end_ip);
        assert(unw_step(&c) == 1);
        assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0 && ip == (mode ? 0x8000 : 0x4000));
    }
#ifndef UNW_LOCAL_ONLY
    unw_destroy_addr_space(remote);
#endif
    _U_dyn_cancel(&before.di);
    if (adjacent)
        _U_dyn_cancel(&after.di);
}
#endif

static unw_word_t step(unw_context_t *ctx)
{
    unw_cursor_t c;
    unw_word_t ip;
    assert(unw_init_local(&c, ctx) == 0);
    assert(unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0);
    return ip;
}

/* dyn-registration-flushes-cache. The first lookup of replacement
   metadata can run on a signal stack, without an intervening miss. */
static unw_context_t captured;
static volatile sig_atomic_t sampled;

#if defined(__i386__)
/* QEMU linux-user can deliver a signal with only four-byte alignment.
   Realign ESP before calling step as required by i386 psABI §2.2.2. */
__attribute__((force_align_arg_pointer))
#endif
static void sample_replacement(int signo)
{
    (void)signo;
    sampled = step(&captured) == 0x8000;
}

static int check_range(void *arg, void *row, size_t size, unw_word_t start, unw_word_t end)
{
    unw_word_t *pc = arg;
    assert(row && size && start <= *pc && *pc < end);
    return -UNW_ESTOPUNWIND;
}

#if defined(__arm__) || defined(__i386__)
static int check_short_alias(void *arg, void *row, size_t size, unw_word_t start, unw_word_t end)
{
    int *calls = arg;
    assert(row && size && !*calls);
    assert(start == (unw_word_t)code && end == start + 8);
    ++*calls;
    return 0;
}
#endif

struct cancel_state {
    struct table *table;
    int calls;
};

static int cancel_during_iterate(void *arg, void *row, size_t size, unw_word_t start,
                                 unw_word_t end)
{
    struct cancel_state *st = arg;
    (void)row;
    (void)size;
    (void)start;
    (void)end;
    if (st->calls++ == 0) {
        _U_dyn_cancel(&st->table->di);
        memset(st->table->frame, 0xff, sizeof(st->table->frame));
    }
    return 0;
}

int main(int argc, char **argv)
{
    unw_context_t ctx = {0};
    unw_word_t stack[32] = {0, 0x4000, 0, 0x8000};
    assert(unw_getcontext(&ctx) == 0);
    check_concurrent_registration();
    unw_word_t pc = (unw_word_t)code + 4;
    const unw_word_t ra = 0xc000;
#if defined(__arm__)
    ctx.regs[UNW_ARM_R15] = pc;
    ctx.regs[UNW_ARM_R13] = (unw_word_t)stack;
    ctx.regs[UNW_ARM_R14] = ra;
#elif defined(__aarch64__)
    CONTEXT_PC(&ctx) = pc;
    CONTEXT_SP(&ctx) = (unw_word_t)stack;
    CONTEXT_X(&ctx)[30] = ra;
    CONTEXT_X(&ctx)[29] = (unw_word_t)stack;
#elif defined(__loongarch64)
    ctx.uc_mcontext.__pc = pc;
    ctx.uc_mcontext.__gregs[1] = ra;
    ctx.uc_mcontext.__gregs[3] = (unw_word_t)stack;
#elif defined(__s390x__)
    ctx.uc_mcontext.psw.addr = pc;
    ctx.uc_mcontext.gregs[15] = (unw_word_t)stack;
    ctx.uc_mcontext.gregs[14] = ra;
    stack[0] = (unw_word_t)&stack[8];
    stack[8 + 14] = ra;
#elif defined(__i386__)
    ctx.uc_mcontext.gregs[REG_EIP] = pc;
    ctx.uc_mcontext.gregs[REG_ESP] = (unw_word_t)stack;
    ctx.uc_mcontext.gregs[REG_EBP] = (unw_word_t)&stack[4];
    stack[5] = ra;
#else
    CONTEXT_PC(&ctx) = pc;
    CONTEXT_SP(&ctx) = (unw_word_t)stack;
    CONTEXT_RA(&ctx) = ra;
    CONTEXT_S0(&ctx) = (unw_word_t)stack;
#endif
#if defined(__aarch64__) || defined(__i386__)
    check_initial_row(&ctx, 0);
    check_initial_row(&ctx, 1);
    unw_flush_cache(unw_local_addr_space, 0, 0);
#endif
    prepare(&first, 2 * sizeof(unw_word_t));
    prepare(&second, 4 * sizeof(unw_word_t));
    if (argc == 1) {
        /* arm-dwarf-got on Arm: LSB Core §10.5.1 datarel | sdata4 initial PC.
           Keep the index relative to frame but the FDE relative to gp. */
        first.di.gp = (unw_word_t)first.offsets;
        first.frame[16] = 0x3b;
        int32_t offset = (int32_t)((uintptr_t)code - first.di.gp);
        memcpy(first.frame + 32, &offset, sizeof(offset));
    }

    unw_dyn_info_list_t *list = (void *)(uintptr_t)_U_dyn_info_list_addr();
    assert(list);
    unw_dyn_info_t *original = list->first;
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    unw_word_t address = 0;
    unw_accessors_t *accessors = unw_get_accessors(unw_local_addr_space);
    assert(accessors->get_dyn_info_list_addr(unw_local_addr_space, &address, NULL) == 0);
    assert(address == (unw_word_t)list);
    uint32_t generation = list->generation;
    _U_dyn_register(&first.di);
    assert(list->first == &first.di);
    assert(list->generation != generation);
    assert(step(&ctx) == stack[1]);
    assert(step(&ctx) == stack[1]);
    _U_dyn_cancel(&first.di);
    assert(list->first == original);
    if (argc == 1) {
#if defined(__loongarch64)
        unw_cursor_t end;
        unw_word_t ip;
        assert(unw_init_local(&end, &ctx) == 0 && unw_step(&end) == 0);
        assert(unw_get_reg(&end, UNW_REG_IP, &ip) == 0 && ip == pc);
#elif defined(__s390x__)
        /* The native s390x ABI stops when the instruction has no unwind info. */
        unw_cursor_t end;
        unw_word_t ip;
        assert(unw_init_local(&end, &ctx) == 0 && unw_step(&end) == 0);
        assert(unw_get_reg(&end, UNW_REG_IP, &ip) == 0 && ip == 0);
#else
        assert(step(&ctx) == ra);
#endif
    }
    if (argc == 1) {
        _U_dyn_register(&first.di);
        assert(step(&ctx) == stack[1]);
        _U_dyn_cancel(&first.di);
    }
    _U_dyn_register(&second.di);
    /* dyn-registration-flushes-cache: older references need an explicit flush. */
    if (argc > 1 && strcmp(argv[1], "--pinned") == 0)
        unw_flush_cache(unw_local_addr_space, 0, 0);
    if (argc == 1) {
        captured = ctx;
        assert(signal(SIGUSR1, sample_replacement) != SIG_ERR);
        assert(raise(SIGUSR1) == 0 && sampled);
    }
    assert(step(&ctx) == stack[3]);
    _U_dyn_cancel(&second.di);
    assert(list->first == original);
    if (argc == 1) {
        /* Cancelling a dynamic table during unw_reg_states_iterate must stop
           immediately with -UNW_ENOINFO before reading subsequent CFI rows. */
        static struct table two_rows;
        memset(&two_rows, 0, sizeof(two_rows));
        prepare(&two_rows, 2 * sizeof(unw_word_t));
        unsigned cfa2 = SAVE_AREA + 4 * sizeof(unw_word_t);
        const unsigned char extra[] = {0x44, 0x0e, (unsigned char)((cfa2 & 127) | 128),
                                       (unsigned char)(cfa2 >> 7)};
        const uint32_t fde_len = 20;
        memcpy(two_rows.frame + 24, &fde_len, 4);
        memcpy(two_rows.frame + 43, extra, sizeof(extra));
        _U_dyn_register(&two_rows.di);
        unw_cursor_t iter;
        assert(unw_init_local(&iter, &ctx) == 0);
        struct cancel_state cs = {.table = &two_rows, .calls = 0};
        assert(unw_reg_states_iterate(&iter, cancel_during_iterate, &cs) == -UNW_ENOINFO);
        assert(cs.calls == 1);

        extern void dynamic_template(void);
        unw_dyn_region_info_t region = {.insn_count = 2, .op_count = 1};
        _U_dyn_op_alias(&region.op[0], _U_QP_TRUE, 0, (unw_word_t)dynamic_template);
        unw_dyn_info_t alias = {.start_ip = (unw_word_t)code, .end_ip = (unw_word_t)code + 8,
                                .format = UNW_INFO_FORMAT_DYNAMIC};
        alias.u.pi.name_ptr = (unw_word_t)"jit-alias";
        alias.u.pi.regions = &region;
        _U_dyn_register(&alias);
        assert(step(&ctx) == stack[3]);
        unw_cursor_t cursor;
        assert(unw_init_local(&cursor, &ctx) == 0);
        assert(unw_reg_states_iterate(&cursor, check_range, &pc) == -UNW_ESTOPUNWIND);
#if defined(__arm__) || defined(__i386__)
        /* DWARF 5 §6.4.2.1. The next valid template row starts at +12,
           beyond the eight bytes registered for the alias. */
        int calls = 0;
        assert(unw_init_local(&cursor, &ctx) == 0);
        assert(unw_reg_states_iterate(&cursor, check_short_alias, &calls) == 0 && calls == 1);
#endif
        unw_proc_info_t pi = {0};
        unw_word_t off = 0;
        const size_t name_len = 16;
        char *name = test_alloc(name_len);
        assert(unw_get_proc_info_by_ip(unw_local_addr_space, alias.start_ip + 4, &pi, NULL) == 0);
        assert(pi.start_ip == alias.start_ip && pi.end_ip == alias.end_ip);
        assert(unw_get_proc_name_by_ip(unw_local_addr_space, alias.start_ip + 4,
                                       name, name_len, &off, NULL) == 0);
        assert(strcmp(name, "jit-alias") == 0 && off == 4);
        free(name);
        _U_dyn_cancel(&alias);

#if defined(__arm__) || defined(__i386__)
        extern char debug_template[];
        _U_dyn_op_alias(&region.op[0], _U_QP_TRUE, 0, (unw_word_t)debug_template);
        _U_dyn_register(&alias);
        assert(step(&ctx) == (unw_word_t)dynamic_template);
        assert(unw_init_local(&cursor, &ctx) == 0);
        calls = 0;
        assert(unw_reg_states_iterate(&cursor, check_short_alias, &calls) == 0 && calls == 1);
        _U_dyn_cancel(&alias);
#endif

        unw_dyn_info_t proc = {.start_ip = alias.start_ip, .end_ip = alias.end_ip,
                               .format = UNW_INFO_FORMAT_DYNAMIC};
        proc.u.pi.handler = (unw_word_t)dynamic_template;
        _U_dyn_register(&proc);
        assert(accessors->find_proc_info(unw_local_addr_space, pc, &pi, 1, NULL) == 0);
        assert(pi.start_ip == proc.start_ip && pi.end_ip == proc.end_ip);
        assert(pi.handler == proc.u.pi.handler && pi.unwind_info == &proc);
        accessors->put_unwind_info(unw_local_addr_space, &pi, NULL);
        _U_dyn_cancel(&proc);

#if defined(__arm__)
        static struct {
            uint32_t insns[2];
            uint32_t exidx[2];
        } arm_exidx_dyn;
        arm_exidx_dyn.exidx[0] =
            (uint32_t)((uintptr_t)arm_exidx_dyn.insns - (uintptr_t)&arm_exidx_dyn.exidx[0]) &
            0x7fffffffU;
        arm_exidx_dyn.exidx[1] = 0x80b0b0b0U;
        unw_dyn_info_t exidx_di = {
            .start_ip = (unw_word_t)(uintptr_t)arm_exidx_dyn.insns,
            .end_ip = (unw_word_t)(uintptr_t)(arm_exidx_dyn.insns + 2),
            .format = UNW_INFO_FORMAT_ARM_EXIDX,
            .u.rti = {
                .table_data = (unw_word_t)(uintptr_t)arm_exidx_dyn.exidx,
                .table_len = sizeof(arm_exidx_dyn.exidx),
            },
        };
        _U_dyn_register(&exidx_di);
        memset(&pi, 0, sizeof(pi));
        assert(unw_get_proc_info_by_ip(unw_local_addr_space, exidx_di.start_ip + 4, &pi, NULL) ==
               0);
        assert(pi.format == UNW_INFO_FORMAT_ARM_EXIDX);
        assert(pi.start_ip == exidx_di.start_ip && pi.end_ip == exidx_di.end_ip - 1);
        _U_dyn_cancel(&exidx_di);
#endif
    }
    return 0;
}

__asm__(".pushsection .text\n"
#if defined(__riscv)
        ".option push\n.option norvc\n"
#endif
        ".balign 4\n"
        ".global dynamic_template\n"
        ".type dynamic_template, %function\n"
        "dynamic_template:\n"
        ".cfi_startproc\n"
        ".cfi_def_cfa " STRINGIFY(DWARF_SP) ", " STRINGIFY(SAVE_AREA) " + 4 * " STRINGIFY(__SIZEOF_POINTER__) "\n"
        ".cfi_offset " STRINGIFY(DWARF_RA) ", -" STRINGIFY(SAVE_AREA) " - " STRINGIFY(__SIZEOF_POINTER__) "\n"
        /* The queried PC is four bytes into the alias. */
#if defined(__i386__)
        ".rept 5\nnop\n.endr\n"
#else
        "nop\n"
#endif
#if defined(__arm__)
        "bx lr\n"
#elif defined(__loongarch64)
        "jr $ra\n"
#elif defined(__s390x__)
        "br %r14\n.space 8 - (. - dynamic_template)\n"
#else
        "ret\n"
#endif
#if defined(__arm__) || defined(__i386__)
        ".space 12 - (. - dynamic_template)\n"
        ".cfi_def_cfa_offset 8\n.space 4\n"
#endif
        ".cfi_endproc\n"
        ".size dynamic_template, .-dynamic_template\n"
#if defined(__riscv)
        ".option pop\n"
#endif
        ".popsection\n");

#if defined(__arm__) || defined(__i386__)
/* DWARF 5 §§6.4.1, 6.4.2 and 7.7.1. A v1 CIE with CFA = SP + 16,
 * then DW_CFA_val_expression RA, DW_OP_addr dynamic_template. */
__asm__(".pushsection .text\n"
        ".balign 4\n.global debug_template\ndebug_template:\n.space 16\n"
        ".popsection\n"
        ".pushsection .debug_frame,\"\",%progbits\n"
        ".Lalias_cie:\n.long 12,-1\n"
        ".byte 1,0,1,0x7c," STRINGIFY(DWARF_RA) ",0x0c," STRINGIFY(DWARF_SP) ",16\n"
        ".long 24,.Lalias_cie,debug_template,16\n"
        ".byte 0x16," STRINGIFY(DWARF_RA) ",5,3\n.long dynamic_template\n"
        /* DWARF 5 §7.24. Advance by 12 and change the CFA offset. */
        ".byte 0x4c,0x0e,8,0\n"
        ".popsection\n");
#endif
