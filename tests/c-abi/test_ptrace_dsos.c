/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 ptrace walk through distinct copies of a DSO, with additional
 * mappings to exercise the tracer's own ELF identity lookups.
 * Resolve symbols locally and using a nonleader TID, including when
 * openat2 returns EPERM or ENOSYS. Build once with -DSHARED for the
 * DSO and once without for the tracer. Compare a single aligned page and
 * the four-window baseline on the same walk. Reuse an unmodified handle
 * across PTRACE_CONT/waitpid after changing a stack word. */
#define _GNU_SOURCE
#include <assert.h>

typedef void (*step_fn)(void *);

#ifdef SHARED
/* Build without sibling calls or frame pointers. Each return needs CFI. */
void descend(void *arg)
{
    step_fn *next = arg;
    (*next)(next + 1);
}
#else
#include <dlfcn.h>
#include <errno.h>
#include <libunwind-ptrace.h>
#include <signal.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if __has_include(<linux/filter.h>) && __has_include(<linux/seccomp.h>)
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif

#include "ptrace_windows.h"

enum { DEPTH = 16 };
static step_fn frames[DEPTH + 1];

static void stop(void *arg)
{
    (void)arg;
    volatile unw_word_t marker = 17;
    /* Intel SDM Vol. 2, INT3. Keep the address of the changing stack
       word in the callee-saved R12 at the first stop. */
    __asm__ volatile ("mov %0, %%r12; int3" :: "r"(&marker) : "r12", "memory");
    marker = 29;
    __asm__ volatile ("int3" ::: "memory");
}

/* seccomp(2), Linux UAPI linux/filter.h and linux/seccomp.h. Restrict
 * only this worker so the subsequent ptrace walk runs normally. */
static int filter_openat2(int error)
{
#if defined(SYS_openat2) && defined(SECCOMP_RET_ERRNO)
    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat2, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | error),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {.len = sizeof(insns) / sizeof(*insns), .filter = insns};
    if (!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) &&
        !prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
        assert(syscall(SYS_openat2, -1, "", NULL, 0) == -1 && errno == error);
        return 1;
    }
#endif
    fprintf(stderr, "SKIP: cannot filter openat2 to return %d\n", error);
    return 0;
}

/* File lookup needs only the task mapping, so the worker can query its
 * own code without tracing itself or reading any running registers. */
static void *check_task(void *arg)
{
    int error = *(int *)arg;
    if (error && !filter_openat2(error))
        return NULL;
    pid_t tid = (pid_t)syscall(SYS_gettid); /* gettid(2) */
    assert(tid != getpid());
    unw_addr_space_t as = unw_create_addr_space(&_UPT_accessors, 0);
    void *ui = _UPT_create(tid);
    assert(as && ui);
    char name[64];
    unw_word_t off;
    assert(!unw_get_proc_name_by_ip(unw_local_addr_space, (uintptr_t)check_task,
                                    name, sizeof(name), &off, NULL));
    assert(!strcmp(name, "check_task") && off == 0);
    assert(_UPT_get_proc_name(as, (uintptr_t)frames[0], name, sizeof(name), &off, ui) == 0);
    assert(!strcmp(name, "descend") && off == 0);
    _UPT_destroy(ui);
    unw_destroy_addr_space(as);
    return NULL;
}

/* x86-64 Linux base page. The tracer knows exactly when the walk ends.
   The public _UPT_access_mem callback has no such notification. */
static struct {
    unsigned char data[4096];
    unw_word_t base;
    int valid;
} page;

static int page_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *word, int write, void *arg)
{
    size_t off = addr % sizeof page.data;
    unw_word_t base = addr - off;
    if (write) {
        page.valid = 0;
        return _UPT_access_mem(as, addr, word, write, arg);
    }
    if (off <= sizeof page.data - sizeof *word) {
        if (!page.valid || page.base != base) {
            struct iovec here = {page.data, sizeof page.data};
            struct iovec there = {(void *)base, sizeof page.data};
            page.valid = process_vm_readv(tracee, &here, 1, &there, 1, 0) == (ssize_t)sizeof page.data;
            page.base = base;
        }
        if (page.valid) {
            memcpy(word, page.data + off, sizeof *word);
            return 0;
        }
    }
    /* ptrace(2). All-ones can be either data or an error. */
    errno = 0;
    long result = ptrace(PTRACE_PEEKDATA, tracee, (void *)addr, NULL);
    if (result == -1 && errno)
        return -UNW_EINVAL;
    *word = (unw_word_t)result;
    return 0;
}

enum mode { WORD, WINDOWS, PAGE };

static void walk(pid_t child, enum mode mode)
{
    tracee = child;
    page_size = sizeof page.data;
    reset_windows();
    page.valid = 0;
    unw_accessors_t acc = _UPT_accessors;
    if (mode == WINDOWS) acc.access_mem = batched_mem;
    if (mode == PAGE) acc.access_mem = page_mem;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    void *ui = _UPT_create(child);
    assert(as && ui && unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    for (int i = DEPTH; i >= 0; --i) {
        unw_word_t ip;
        Dl_info info;
        assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0);
        if (i < DEPTH) {
            /* The parent loaded each object before fork at the same address. */
            assert(dladdr((void *)(ip - 1), &info) && info.dli_saddr == (void *)frames[i]);
        }
        assert(unw_step(&c) == 1);
    }
    int rc;
    do {
        rc = unw_step(&c);
    } while (rc > 0);
    assert(rc == 0);
    page.valid = 0;
    reset_windows();
    _UPT_destroy(ui);
    unw_destroy_addr_space(as);
}

static unsigned char *boundary;

static void check_next_stop(pid_t child)
{
    unw_addr_space_t as = unw_create_addr_space(&_UPT_accessors, 0);
    void *ui = _UPT_create(child);
    unw_word_t addr, word;
    int status;
    assert(as && ui);
    /* Cross a page boundary and force the short-read path on an
       inaccessible page. PTRACE_PEEKDATA can read the PROT_NONE page. */
    unw_word_t expected;
    for (int i = -1; i <= 0; ++i) {
        addr = (uintptr_t)(boundary + i);
        assert(!_UPT_access_mem(as, addr, &expected, 0, ui));
        assert(!page_mem(as, addr, &word, 0, ui) && word == expected);
        assert(!page.valid);
    }
    assert(!_UPT_access_reg(as, UNW_X86_64_R12, &addr, 0, ui));
    assert(!_UPT_access_mem(as, addr, &word, 0, ui) && word == 17);
    /* There is no _UPT_resume call for a handle cache to observe. */
    assert(!ptrace(PTRACE_CONT, child, NULL, NULL));
    assert(waitpid(child, &status, 0) == child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
    assert(!_UPT_access_mem(as, addr, &word, 0, ui) && word == 29);
    _UPT_destroy(ui);
    unw_destroy_addr_space(as);
}

static uint64_t now(void)
{
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

int main(int argc, char **argv)
{
    assert(argc > DEPTH);
    for (int i = 1; i < argc; ++i) {
        void *handle = dlopen(argv[i], RTLD_NOW | RTLD_LOCAL);
        assert(handle);
        if (i <= DEPTH) {
            frames[i - 1] = (step_fn)dlsym(handle, "descend");
            assert(frames[i - 1]);
        }
    }
    frames[DEPTH] = stop;
    int errors[] = {EPERM, ENOSYS, 0};
    for (size_t i = 0; i < sizeof(errors) / sizeof(*errors); ++i) {
        pthread_t worker;
        assert(pthread_create(&worker, NULL, check_task, &errors[i]) == 0);
        assert(pthread_join(worker, NULL) == 0);
    }
    unsigned char *probe = mmap(NULL, 2 * sizeof page.data, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(probe != MAP_FAILED);
    boundary = probe + sizeof page.data;
    memset(probe, 0xa5, sizeof page.data);
    memset(boundary, 0x5a, sizeof page.data);
    assert(!mprotect(boundary, sizeof page.data, PROT_NONE));
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        frames[0](frames + 1);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
    for (enum mode m = WORD; m <= PAGE; ++m) {
        if (getenv("PTRACE_READ_TRACE"))
            fprintf(stderr, "walk %d start\n", m);
        walk(child, m);
        if (getenv("PTRACE_READ_TRACE"))
            fprintf(stderr, "walk %d end\n", m);
    }
    const char *reps = getenv("PTRACE_WALKS");
    if (reps) {
        long count = strtol(reps, NULL, 10);
        assert(count > 0);
        uint64_t start = now();
        for (long i = 0; i < count; ++i)
            walk(child, WORD);
        printf("%lu ns/walk\n", (unsigned long)((now() - start) / count));
    }
    check_next_stop(child);
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!munmap(probe, 2 * sizeof page.data));
    puts("PASS: ptrace through 16 DSOs");
}
#endif
