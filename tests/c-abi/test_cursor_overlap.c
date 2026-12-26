/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/*
 * Remote x86_64 cursor coordination checks for debug builds of the generic
 * libunwind-x86_64.so.11. Independent cursors, a sequential thread handoff,
 * and a signal handler that unwinds with its own cursor while the
 * interrupted thread holds a claim all complete while sharing one
 * synthetic JIT unwind image. While one thread is blocked inside an
 * access_mem callback during unw_get_proc_info, every API call on the same
 * cursor from another thread, including unw_init_remote, fails with
 * -UNW_EINVAL. A copy of the cursor taken inside that callback is not
 * claimed and stays usable from the other thread, and assigning the saved
 * copy back over the original after the call does not revive the claim.
 * Every wait is bounded, so a regression fails instead of hanging.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind-x86_64.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sched.h>
#include <string.h>
#include <time.h>
#include <sys/ucontext.h>

extern int UNW_OBJ(dwarf_search_unwind_table)(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_dyn_info_t *di,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg
);

enum {
    JIT_CODE = 0x1000,
    JIT_HEAD = 0x2000,
    JIT_NODE = 0x3000,
    JIT_TABLE = 0x4000,
    JIT_FRAME = 0x5000,
    JIT_STACK = 0x6000,
    JIT_CALLER = 0x7000,
    JIT_PREFIX = 0x10000,
    JIT_COUNT = 4,
};

struct overlap_ctx {
    ucontext_t uc;
    unw_dyn_info_list_t head;
    unw_dyn_info_t node;
    atomic_int signal_done;
    /* Cursor whose dynamic-list read in access_mem blocks, or NULL. */
    unw_cursor_t *block_cursor;
    /* Copy of block_cursor taken inside the blocked callback. */
    unw_cursor_t copy;
    /* 0 idle, 1 callback blocked, 2 callback may return. */
    atomic_int block_phase;
    /* Set by the blocked-call worker once its API call has returned. */
    atomic_int worker_done;
    /* Raise SIGUSR1 from the next dynamic-list read in access_mem. */
    atomic_int raise_in_callback;
};

/* Wait until *flag == value or *done is set, failing after ten seconds. */
static void wait_for(atomic_int *flag, int value, atomic_int *done) {
    struct timespec start, now;
    assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
    while (atomic_load(flag) != value && (done == NULL || !atomic_load(done))) {
        assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
        assert(now.tv_sec - start.tv_sec < 10);
        sched_yield();
    }
}

static const int greg_index[] = {
    REG_RAX, REG_RDX, REG_RCX, REG_RBX, REG_RSI, REG_RDI, REG_RBP, REG_RSP,
    REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15,
    REG_RIP,
};

static int list_addr(unw_addr_space_t as, unw_word_t *out, void *arg) {
    (void)as;
    (void)arg;
    *out = JIT_HEAD;
    return 0;
}

static void put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg) {
    (void)as;
    (void)pi;
    (void)arg;
}

static int resume_stub(unw_addr_space_t as, unw_cursor_t *cursor, void *arg) {
    (void)as;
    (void)cursor;
    (void)arg;
    return -UNW_EINVAL;
}

static int access_reg(
    unw_addr_space_t as,
    unw_regnum_t regnum,
    unw_word_t *valp,
    int write,
    void *arg
) {
    (void)as;
    if (write)
        return -UNW_EINVAL;
    struct overlap_ctx *ctx = arg;
    if (regnum < 0 || regnum > UNW_X86_64_RIP)
        return -UNW_EBADREG;
    *valp = (unw_word_t)ctx->uc.uc_mcontext.gregs[greg_index[regnum]];
    return 0;
}

static int access_mem(
    unw_addr_space_t as,
    unw_word_t addr,
    unw_word_t *valp,
    int write,
    void *arg
) {
    (void)as;
    struct overlap_ctx *ctx = arg;
    static const uint8_t frame[] = {
        16, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8,
        16, 0, 0, 0, 24, 0, 0, 0, 0xe4, 0xbf, 0xff, 0xff, 0x50, 0, 0, 0, 0, 0x90, 1, 0,
    };
    static const int32_t table[] = {JIT_CODE - JIT_FRAME, 20};
    if (write)
        return -UNW_EINVAL;
    if (addr == JIT_HEAD && atomic_exchange(&ctx->raise_in_callback, 0))
        assert(raise(SIGUSR1) == 0);
    if (addr == JIT_HEAD && ctx->block_cursor != NULL && atomic_load(&ctx->block_phase) == 0) {
        /* Copy the cursor by assignment while the call on it is active. */
        ctx->copy = *ctx->block_cursor;
        atomic_store(&ctx->block_phase, 1);
        wait_for(&ctx->block_phase, 2, NULL);
    }
    if (addr >= JIT_PREFIX && addr < JIT_PREFIX + JIT_COUNT * sizeof(ctx->node)) {
        size_t index = (addr - JIT_PREFIX) / sizeof(ctx->node);
        size_t offset = (addr - JIT_PREFIX) % sizeof(ctx->node);
        unw_dyn_info_t entry = {
            .next = (void *)(index ? JIT_PREFIX + (index - 1) * sizeof(entry) : JIT_NODE),
            .start_ip = 0x100000 + index * 16,
            .end_ip = 0x100010 + index * 16,
        };
        if (offset > sizeof(entry) - sizeof(*valp))
            return -UNW_EINVAL;
        memcpy(valp, (const char *)&entry + offset, sizeof(*valp));
        return 0;
    }
    if (addr >= JIT_HEAD && addr <= JIT_HEAD + sizeof(ctx->head) - sizeof(*valp))
        memcpy(valp, (const char *)&ctx->head + (addr - JIT_HEAD), sizeof(*valp));
    else if (addr >= JIT_NODE && addr <= JIT_NODE + sizeof(ctx->node) - sizeof(*valp))
        memcpy(valp, (const char *)&ctx->node + (addr - JIT_NODE), sizeof(*valp));
    else if (addr == JIT_TABLE)
        memcpy(valp, table, sizeof(*valp));
    else if (addr >= JIT_FRAME && addr <= JIT_FRAME + sizeof(frame) - sizeof(*valp))
        memcpy(valp, frame + (addr - JIT_FRAME), sizeof(*valp));
    else if (addr == JIT_STACK)
        *valp = JIT_CALLER;
    else if (addr >= JIT_CODE && addr < JIT_CODE + 0x100)
        *valp = 0x90909090;
    else
        return -UNW_EINVAL;
    return 0;
}

static int find_proc_info(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg
) {
    struct overlap_ctx *ctx = arg;
    unw_dyn_info_t di = ctx->node;
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need_unwind_info, arg);
}

static unw_accessors_t g_acc;

static unw_addr_space_t make_space(void) {
    g_acc.find_proc_info = find_proc_info;
    g_acc.put_unwind_info = put_unwind_info;
    g_acc.get_dyn_info_list_addr = list_addr;
    g_acc.access_mem = access_mem;
    g_acc.access_reg = access_reg;
    g_acc.access_fpreg = NULL;
    g_acc.resume = resume_stub;
    g_acc.get_proc_name = NULL;
    unw_addr_space_t as = unw_create_addr_space(&g_acc, 0);
    assert(as);
    return as;
}

static void init_ctx(struct overlap_ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->head.generation = 1;
    ctx->head.first = (void *)JIT_NODE;
    ctx->node.start_ip = JIT_CODE;
    ctx->node.end_ip = JIT_CODE + 0x50;
    ctx->node.format = UNW_INFO_FORMAT_REMOTE_TABLE;
    ctx->node.u.rti.segbase = JIT_FRAME;
    ctx->node.u.rti.table_len = 1;
    ctx->node.u.rti.table_data = JIT_TABLE;
    ctx->uc.uc_mcontext.gregs[REG_RSP] = JIT_STACK;
    ctx->uc.uc_mcontext.gregs[REG_RIP] = JIT_CODE + 4;
}

static struct overlap_ctx *g_signal_ctx;
static unw_addr_space_t g_as;

static void usr1_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    struct overlap_ctx local;
    init_ctx(&local);
    memcpy(&local.uc, uctx, sizeof(local.uc));
    unw_cursor_t cursor;
    unw_proc_info_t pi;
    assert(unw_init_remote(&cursor, g_as, &local) == 0);
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    atomic_store(&g_signal_ctx->signal_done, 1);
}

static void *get_proc_info_worker(void *arg) {
    unw_cursor_t *cursor = arg;
    unw_proc_info_t pi;
    return (void *)(intptr_t)unw_get_proc_info(cursor, &pi);
}

static void *blocked_call_worker(void *arg) {
    struct overlap_ctx *ctx = arg;
    unw_proc_info_t pi;
    int ret = unw_get_proc_info(ctx->block_cursor, &pi);
    atomic_store(&ctx->worker_done, 1);
    return (void *)(intptr_t)ret;
}

static void *parallel_init_get_proc_info(void *arg) {
    struct {
        unw_addr_space_t as;
        struct overlap_ctx *ctx;
        unw_cursor_t cursor;
    } *bundle = arg;
    unw_proc_info_t pi;
    assert(unw_init_remote(&bundle->cursor, bundle->as, bundle->ctx) == 0);
    return (void *)(intptr_t)unw_get_proc_info(&bundle->cursor, &pi);
}

static void test_independent_cursors(unw_addr_space_t as, struct overlap_ctx *ctx) {
    struct overlap_ctx ctx_b;
    init_ctx(&ctx_b);
    ctx_b.head = ctx->head;
    ctx_b.node = ctx->node;
    ctx_b.uc = ctx->uc;
    ctx_b.uc.uc_mcontext.gregs[REG_RIP] = JIT_CODE + 8;

    struct {
        unw_addr_space_t as;
        struct overlap_ctx *ctx;
        unw_cursor_t cursor;
    } a = {.as = as, .ctx = ctx}, b = {.as = as, .ctx = &ctx_b};

    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, parallel_init_get_proc_info, &a) == 0);
    assert(pthread_create(&t2, NULL, parallel_init_get_proc_info, &b) == 0);
    void *s1, *s2;
    assert(pthread_join(t1, &s1) == 0);
    assert(pthread_join(t2, &s2) == 0);
    assert((intptr_t)s1 == 0 && (intptr_t)s2 == 0);
}

static void test_sequential_handoff(unw_addr_space_t as, struct overlap_ctx *ctx) {
    unw_cursor_t cursor;
    unw_proc_info_t pi;
    assert(unw_init_remote(&cursor, as, ctx) == 0);
    assert(unw_get_proc_info(&cursor, &pi) == 0);

    pthread_t thread;
    assert(pthread_create(&thread, NULL, get_proc_info_worker, &cursor) == 0);
    void *status;
    assert(pthread_join(thread, &status) == 0);
    assert((intptr_t)status == 0);

    unw_word_t ip;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == JIT_CODE + 4);
}

static void test_signal_own_cursor(unw_addr_space_t as, struct overlap_ctx *ctx) {
    struct sigaction sa = {
        .sa_sigaction = usr1_handler,
        .sa_flags = SA_SIGINFO,
    };
    sigemptyset(&sa.sa_mask);
    assert(sigaction(SIGUSR1, &sa, NULL) == 0);

    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    assert(pthread_sigmask(SIG_UNBLOCK, &usr1, NULL) == 0);

    /*
     * The handler interrupts this thread inside access_mem, while the
     * unw_get_proc_info call below holds its cursor's claim, and unwinds
     * with a cursor of its own. raise() delivers before it returns.
     */
    g_signal_ctx = ctx;
    atomic_store(&ctx->signal_done, 0);
    unw_cursor_t cursor;
    unw_proc_info_t pi;
    assert(unw_init_remote(&cursor, as, ctx) == 0);
    atomic_store(&ctx->raise_in_callback, 1);
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(atomic_load(&ctx->raise_in_callback) == 0);
    assert(atomic_load(&ctx->signal_done) == 1);
}

/*
 * unw_get_proc_info reads the registered dynamic list through access_mem.
 * A call blocked in that callback holds the cursor claim, so another thread's
 * calls on that cursor fail with -UNW_EINVAL instead of racing on it. A
 * copy made during the call does not inherit the claim.
 */
static void test_blocked_call_rejects_other_thread(unw_addr_space_t as, struct overlap_ctx *ctx) {
    unw_cursor_t cursor;
    unw_word_t ip;
    unw_proc_info_t pi;
    assert(unw_init_remote(&cursor, as, ctx) == 0);
    ctx->block_cursor = &cursor;
    atomic_store(&ctx->block_phase, 0);
    atomic_store(&ctx->worker_done, 0);

    pthread_t thread;
    assert(pthread_create(&thread, NULL, blocked_call_worker, ctx) == 0);
    wait_for(&ctx->block_phase, 1, &ctx->worker_done);
    /* The worker must be blocked in the callback, not finished. */
    assert(atomic_load(&ctx->block_phase) == 1);

    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == -UNW_EINVAL);
    assert(unw_get_proc_info(&cursor, &pi) == -UNW_EINVAL);
    assert(unw_is_signal_frame(&cursor) == -UNW_EINVAL);
    assert(unw_step(&cursor) == -UNW_EINVAL);
    assert(unw_init_remote(&cursor, as, ctx) == -UNW_EINVAL);

    /* The copy is a separate cursor and is not claimed. */
    ip = 0;
    assert(unw_get_reg(&ctx->copy, UNW_REG_IP, &ip) == 0 && ip == JIT_CODE + 4);

    atomic_store(&ctx->block_phase, 2);
    void *status;
    assert(pthread_join(thread, &status) == 0);
    assert((intptr_t)status == 0);
    ctx->block_cursor = NULL;

    /* Both cursors are free again once the blocked call returns. */
    ip = 0;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == JIT_CODE + 4);

    /*
     * Assigning the copy saved during the worker's call back over the
     * original must not revive the worker's finished claim.
     */
    cursor = ctx->copy;
    ip = 0;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == JIT_CODE + 4);
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(unw_init_remote(&cursor, as, ctx) == 0);
    assert(unw_get_proc_info(&ctx->copy, &pi) == 0);
    assert(pi.start_ip == JIT_CODE);
    assert(unw_init_remote(&ctx->copy, as, ctx) == 0);
}

int main(void) {
    struct overlap_ctx ctx;
    init_ctx(&ctx);
    unw_addr_space_t as = make_space();
    g_as = as;

    test_independent_cursors(as, &ctx);
    test_sequential_handoff(as, &ctx);
    test_signal_own_cursor(as, &ctx);
    test_blocked_call_rejects_other_thread(as, &ctx);

    unw_destroy_addr_space(as);
    return 0;
}