/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Local libunwind.so.11 walks from process states that a crash handler meets
 * (x86-64 Linux). No walk may fault, and each ends after a bounded number of steps.
 *   1. Every combination of a damaged RIP, RSP and RBP as the interrupted state:
 *      null, misaligned, non-canonical and wrapping addresses, guard pages, the
 *      last bytes of a mapping, execute-only and discarded code, the vsyscall page
 *      and data. A failed step leaves the IP alone.
 *   2. Stacks full of words that look like return addresses and frame records.
 *   3. A makecontext(3) stack and clone(2) children on their own stacks, with
 *      and without CLONE_VFORK. Each walk finds the function that began it.
 *   4. A walk in a process that has used up its file descriptors, and one under a
 *      seccomp(2) filter that refuses process_vm_readv(2). When the filter also
 *      refuses pipe2(2), no address can be checked. The walk can then end early.
 *      Skip individual cases when the host already denies a required operation.
 */
#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <libunwind.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "x86_64_context.h"

enum { PAGE = 4096, MAX_STEPS = 4096 };

static unw_word_t data_word;

/* The number of steps, or the error that ended the walk. */
static int walk(ucontext_t *uc) {
    unw_cursor_t cursor;
    int rc = unw_init_local2(&cursor, uc, UNW_INIT_SIGNAL_FRAME);
    if (rc < 0)
        return rc;
    for (int steps = 0; steps < MAX_STEPS; ++steps) {
        unw_word_t ip, next, offset;
        unw_proc_info_t pi;
        char name[16];
        assert(!unw_get_reg(&cursor, UNW_REG_IP, &ip));
        (void)unw_is_signal_frame(&cursor);
        (void)unw_get_proc_info(&cursor, &pi);
        (void)unw_get_proc_name(&cursor, name, sizeof(name), &offset);
        rc = unw_step(&cursor);
        assert(rc >= -UNW_ENOINFO);
        if (rc == 0)
            return steps;
        if (rc < 0) {
            assert(!unw_get_reg(&cursor, UNW_REG_IP, &next) && ip == next);
            return rc;
        }
    }
    /* A walk over the fixture's stacks is far shorter. */
    assert(0);
    return 0;
}

static uint8_t *map(size_t pages, int protection) {
    void *at = mmap(NULL, pages * PAGE, protection, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(at != MAP_FAILED);
    return at;
}

__attribute__((noinline)) static void check_registers(void) {
    ucontext_t original;
    assert(!unw_getcontext(&original));
    const unw_word_t rip = CONTEXT_REGS(&original)[REG_RIP];
    const unw_word_t rsp = CONTEXT_REGS(&original)[REG_RSP];
    const unw_word_t rbp = CONTEXT_REGS(&original)[REG_RBP];
    assert(walk(&original) > 0);

    /* Code without CFI at the end of its page: push %rbp; ...; ret. */
    uint8_t *code = map(2, PROT_READ | PROT_WRITE);
    memset(code, 0x90, PAGE);
    code[0] = 0x55;
    code[PAGE - 1] = 0xc3;
    assert(!mprotect(code + PAGE, PAGE, PROT_NONE) && !mprotect(code, PAGE, PROT_READ | PROT_EXEC));
    uint8_t *execute_only = map(1, PROT_EXEC);
    uint8_t *discarded = map(1, PROT_READ | PROT_EXEC);
    /* A readable page between two guard pages. */
    uint8_t *guarded = map(3, PROT_NONE) + PAGE;
    assert(!mprotect(guarded, PAGE, PROT_READ | PROT_WRITE));
    /* After the other mappings, which could take its place. */
    assert(!munmap(discarded, PAGE));

    const unw_word_t ips[] = {
        rip, rip + 1, 0, 1, UINT64_MAX, (unw_word_t)1 << 63, (unw_word_t)1 << 47,
        (uintptr_t)code, (uintptr_t)code + 1, (uintptr_t)code + PAGE - 1, (uintptr_t)code + PAGE,
        (uintptr_t)execute_only, (uintptr_t)execute_only + 8, (uintptr_t)discarded + 8,
        (uintptr_t)&data_word, 0xffffffffff600000, 0xffffffffff600409, rsp,
    };
    const unw_word_t stacks[] = {
        rsp, rsp + 1, rsp + 4, 0, 8, UINT64_MAX, UINT64_MAX - 7, UINT64_MAX - 15,
        (unw_word_t)1 << 63, ((unw_word_t)1 << 47) - 8, (unw_word_t)1 << 47,
        (uintptr_t)guarded - 8, (uintptr_t)guarded - 1, (uintptr_t)guarded,
        (uintptr_t)guarded + PAGE - 8, (uintptr_t)guarded + PAGE - 4, (uintptr_t)guarded + PAGE,
        (uintptr_t)discarded, (uintptr_t)code,
    };
    enum { IPS = sizeof(ips) / sizeof(*ips), STACKS = sizeof(stacks) / sizeof(*stacks) };
    unsigned walks = 0, stepped = 0;
    for (int i = 0; i < IPS; ++i)
        for (int s = 0; s < STACKS; ++s)
            for (int b = 0; b <= STACKS; ++b) {
                ucontext_t uc = original;
                CONTEXT_REGS(&uc)[REG_RIP] = ips[i];
                CONTEXT_REGS(&uc)[REG_RSP] = stacks[s];
                CONTEXT_REGS(&uc)[REG_RBP] = b < STACKS ? stacks[b] : rbp;
                stepped += walk(&uc) > 0;
                ++walks;
            }
    assert(stepped > 0 && stepped < walks);
    printf("PASS: %u walks from damaged registers, %u find a caller\n", walks, stepped);

    /* Words that point at code, at the stack and nowhere, from xorshift64. */
    unw_word_t *words = (unw_word_t *)guarded, state = 0x9e3779b97f4a7c15;
    for (int round = 0; round < 2000; ++round) {
        for (size_t i = 0; i < PAGE / sizeof(*words); ++i) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            words[i] = state % 4 == 0 ? ips[(state >> 8) % IPS]
                     : state % 4 == 3 ? stacks[(state >> 8) % STACKS]
                     : (uintptr_t)guarded + (state >> 8) % PAGE;
        }
        ucontext_t uc = original;
        CONTEXT_REGS(&uc)[REG_RIP] = ips[round % IPS];
        CONTEXT_REGS(&uc)[REG_RSP] = (uintptr_t)guarded + (state >> 20) % PAGE / 8 * 8;
        CONTEXT_REGS(&uc)[REG_RBP] = (uintptr_t)guarded + (state >> 40) % PAGE / 8 * 8;
        (void)walk(&uc);
    }
    puts("PASS: walks over stacks of random pointers");
    assert(!munmap(code, 2 * PAGE) && !munmap(execute_only, PAGE));
    assert(!munmap(guarded - PAGE, 3 * PAGE));
}

/* Whether a walk from here passes through the function that starts at `entry`. */
__attribute__((noinline)) static int finds(uintptr_t entry) {
    unw_context_t uc;
    unw_cursor_t cursor;
    int found = 0, rc;
    if (unw_getcontext(&uc) || unw_init_local(&cursor, &uc))
        return 0;
    for (int steps = 0; steps < 32; ++steps) {
        unw_proc_info_t pi;
        found |= !unw_get_proc_info(&cursor, &pi) && pi.start_ip == entry;
        rc = unw_step(&cursor);
        if (rc <= 0)
            return found;
    }
    return 0;
}

static ucontext_t main_context;
static int coroutine_result;

static void coroutine(void) {
    coroutine_result = finds((uintptr_t)coroutine);
}

static int cloned(void *arg) {
    (void)arg;
    return finds((uintptr_t)cloned) ? 0 : 1;
}

static int child_status(pid_t pid) {
    int status;
    assert(pid > 0 && waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status));
    return WEXITSTATUS(status);
}

__attribute__((noinline)) static void check_stacks(void) {
    enum { SIZE = 64 * PAGE };
    uint8_t *stack = map(SIZE / PAGE, PROT_READ | PROT_WRITE);
    ucontext_t context;
    assert(!getcontext(&context));
    context.uc_stack.ss_sp = stack;
    context.uc_stack.ss_size = SIZE;
    context.uc_link = &main_context;
    makecontext(&context, coroutine, 0);
    assert(!swapcontext(&main_context, &context) && coroutine_result);
    puts("PASS: walk on a makecontext stack");

    /* clone(2): share the caches and suspend the parent. A vfork(2) child
       could not call the unwinder or safely use its parent's stack. */
    assert(child_status(clone(cloned, stack + SIZE, CLONE_VM | CLONE_VFORK | SIGCHLD, NULL)) == 0);
    assert(finds((uintptr_t)check_stacks));
    puts("PASS: walks in a CLONE_VFORK child and its parent");

    assert(child_status(clone(cloned, stack + SIZE, CLONE_VM | CLONE_FILES | SIGCHLD, NULL)) == 0);
    assert(!munmap(stack, SIZE));
    puts("PASS: walk in a clone child");
}

/* Forget what earlier walks cached, so that the walk has to read. */
static int fresh_walk(uintptr_t entry) {
    unw_flush_cache(unw_local_addr_space, 0, 0);
    return finds(entry);
}

enum { SKIP = 77 };

static void check_limit_child(pid_t pid, const char *description) {
    int status = child_status(pid);
    assert(status == 0 || status == SKIP);
    printf("%s: %s\n", status == SKIP ? "SKIP" : "PASS", description);
}

/* Probe independently of libunwind, before removing its pipe fallback. */
static int can_read_self(void) {
    char source = 'x', copy = 0;
    struct iovec local = {&copy, 1}, remote = {&source, 1};
    ssize_t n = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    if (n < 0 && (errno == EPERM || errno == EACCES || errno == ENOSYS))
        return 0;
    assert(n == 1 && source == copy);
    return 1;
}

__attribute__((noinline)) static void check_limits(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        if (!can_read_self())
            _exit(SKIP);
        const struct rlimit limit = {0, 0};
        if (setrlimit(RLIMIT_NOFILE, &limit))
            _exit(2);
        assert(open("/dev/null", O_RDONLY) == -1 && errno == EMFILE);
        _exit(fresh_walk((uintptr_t)check_limits) ? 0 : 1);
    }
    check_limit_child(pid, "walk without a free descriptor (requires process_vm_readv)");

    for (int pipes = 1; pipes >= 0; --pipes) {
        fflush(stdout);
        pid = fork();
        if (pid) {
            check_limit_child(pid, pipes ? "seccomp walk without process_vm_readv"
                                         : "seccomp walk without process_vm_readv and pipe2");
            continue;
        }
        /* Linux UAPI linux/seccomp.h and linux/filter.h. */
        struct sock_filter code[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_process_vm_readv, 1, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, pipes ? UINT32_MAX : SYS_pipe2, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        const struct sock_fprog program = {sizeof(code) / sizeof(*code), code};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
            if (errno == EINVAL || errno == ENOSYS || errno == EPERM || errno == EACCES)
                _exit(SKIP);
            _exit(2);
        }
        assert(!can_read_self());
        int fds[2];
        if (pipes) {
            if (pipe2(fds, O_CLOEXEC)) {
                if (errno == EPERM || errno == EACCES || errno == ENOSYS)
                    _exit(SKIP);
                _exit(2);
            }
            assert(!close(fds[0]) && !close(fds[1]));
        } else {
            assert(pipe2(fds, O_CLOEXEC) == -1 && errno == EPERM);
        }
        if (!fresh_walk((uintptr_t)check_limits) && pipes)
            _exit(1);
        ucontext_t uc;
        if (unw_getcontext(&uc))
            _exit(3);
        CONTEXT_REGS(&uc)[REG_RSP] = 1 << 20;
        CONTEXT_REGS(&uc)[REG_RBP] = 1 << 20;
        (void)walk(&uc);
        _exit(0);
    }
}

int main(void) {
    check_registers();
    check_stacks();
    check_limits();
    return 0;
}
