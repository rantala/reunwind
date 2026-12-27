/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 SIGPROF fixture for the local libunwind.so.11. ITIMER_PROF samples taken during
 * allocation, library loading, caching policy changes and dynamic registration must find
 * the interrupted frame with both unw_backtrace and unw_step. Run with sigprof_allocator.c
 * preloaded, the handler must not allocate; --check-allocator verifies that interposer.
 * On glibc, another thread is held inside dl_iterate_phdr until the uncached handler has
 * found the interrupted frame. Given the path of unlinked.c's library, the fixture loads
 * and unlinks it, then compares default and custom iterator lookup and steps through
 * it. EXTENDED_SECTIONS forces the maps path with a 65,299-section DSO.
 * Both paths also exercise a program header table in a later PT_LOAD
 * with an oversized PT_GNU_EH_FRAME memory extent.
 * With glibc's _dl_find_object it repeats the walk with RLIMIT_NOFILE set to zero.
 */

#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <libunwind.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <unistd.h>

#include "test_alloc.h"
#include "x86_64_context.h"

/* Read by the allocator interposer. During the threaded test the other
 * thread stays inside the iterator callback until the handler returns. */
volatile sig_atomic_t sigprof_active;
static volatile sig_atomic_t sampled;
static void **frames;
#ifdef __FreeBSD__
/* libthr holds back a signal that arrives in one of its critical sections, and calls the
 * handler later with a context from getcontext(2). The IP in that context is the same as in
 * any other from this call, and is in no frame of the stack. */
static unw_word_t deferred_pc;
#endif

static void profile(int sig, siginfo_t *info, void *ctx)
{
    (void)sig;
    (void)info;
    int saved_errno = errno;
    sigprof_active = 1;
    const ucontext_t *interrupted = ctx;
    unw_word_t pc = CONTEXT_REGS(interrupted)[REG_RIP];
    unw_word_t sp = CONTEXT_REGS(interrupted)[REG_RSP];
    int count = unw_backtrace(frames, 12);
    if (count <= 0)
        _exit(10);
#ifdef __FreeBSD__
    if (pc == deferred_pc) {
        sampled = 1;
        sigprof_active = 0;
        errno = saved_errno;
        return;
    }
#endif
    int i;
    for (i = 0; i < count; i++)
        if ((uintptr_t)frames[i] == pc)
            break;
    if (i == count)
        _exit(10);

    unw_context_t uc;
    unw_cursor_t cursor;
    if (unw_getcontext(&uc) < 0 || unw_init_local(&cursor, &uc) < 0)
        _exit(11);
    for (i = 0; i < 12; i++) {
        unw_word_t ip, frame_sp;
        if (unw_step(&cursor) <= 0 ||
            unw_get_reg(&cursor, UNW_REG_IP, &ip) < 0 ||
            unw_get_reg(&cursor, UNW_REG_SP, &frame_sp) < 0)
            _exit(12);
        if (ip == pc && frame_sp == sp)
            break;
    }
    if (i == 12)
        _exit(13);
    sampled = 1;
    sigprof_active = 0;
    errno = saved_errno;
}

static void allocate(void)
{
    volatile char *bytes = malloc(4096);
    assert(bytes);
    *bytes = 1;
    free((void *)bytes);
}

#ifdef __FreeBSD__
#define LIBM "libm.so.5"
#else
#define LIBM "libm.so.6"
#endif

static void load_library(void)
{
    void *handle = dlopen(LIBM, RTLD_NOW | RTLD_LOCAL);
    assert(handle);
    assert(dlclose(handle) == 0);
}

static void change_policy(void)
{
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_PER_THREAD) == 0);
}

static void register_unwind_info(void)
{
    /* Publish a valid empty range of operations at an unused data address. */
    static char token;
    static unw_dyn_info_t di;
    di.start_ip = (uintptr_t)&token;
    di.end_ip = di.start_ip + 1;
    di.format = UNW_INFO_FORMAT_DYNAMIC;
    _U_dyn_register(&di);
    _U_dyn_cancel(&di);
}

static void sample_during(void (*work)(void))
{
    /* Rearm after each handler returns, even if unwinding takes longer
     * than the interval. Require actual timer delivery in every phase. */
    const struct itimerval timer = {.it_value = {.tv_usec = 1000}};
    for (int i = 0; i < 12; i++) {
        sampled = 0;
        assert(setitimer(ITIMER_PROF, &timer, NULL) == 0);
        do {
            work();
        } while (!sampled);
    }
}

#ifdef __GLIBC__
static pthread_barrier_t rendezvous;

static void synchronize(void)
{
    int rc = pthread_barrier_wait(&rendezvous);
    assert(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static int hold_iterator(struct dl_phdr_info *info, size_t size, void *arg)
{
    (void)info;
    (void)size;
    (void)arg;
    /* glibc holds the loader lock throughout this callback. */
    synchronize();
    synchronize();
    return 1;
}

static void *iterate(void *arg)
{
    assert(dl_iterate_phdr(hold_iterator, arg) == 1);
    return NULL;
}

static void sample_with_loader_lock_held(void)
{
    pthread_t thread;
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    sampled = 0;
    assert(pthread_barrier_init(&rendezvous, NULL, 2) == 0);
    assert(pthread_create(&thread, NULL, iterate, NULL) == 0);
    synchronize();
    assert(raise(SIGPROF) == 0 && sampled);
    synchronize();
    assert(pthread_join(thread, NULL) == 0);
    assert(pthread_barrier_destroy(&rendezvous) == 0);
}
#endif

static void check_caller(void *caller)
{
    unw_cursor_t cursor;
    unw_context_t context;
    unw_word_t ip;
    assert(unw_getcontext(&context) == 0);
    assert(unw_init_local(&cursor, &context) == 0);
    assert(unw_step(&cursor) == 1); /* call_from_unlinked */
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == (unw_word_t)caller);
}

#if defined(EXTENDED_SECTIONS) && defined(__GLIBC__)
int _dl_find_object(void *address, struct dl_find_object *object)
{
    (void)address;
    (void)object;
    return -1;
}
#endif

static int iterate_all(unw_iterate_phdr_callback_t visit, void *arg)
{
    return dl_iterate_phdr(visit, arg);
}

static void check_unlinked(const char *path)
{
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    assert(handle);
    void (*call)(void (*)(void *)) = dlsym(handle, "call_from_unlinked");
    assert(call && unlink(path) == 0);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    unw_proc_info_t pi;
    unw_word_t ip = (unw_word_t)call;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &pi, NULL) == 0);
    assert(pi.start_ip == ip && pi.end_ip > ip);
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate_all);
    unw_proc_info_t custom;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &custom, NULL) == 0);
    assert(custom.start_ip == pi.start_ip && custom.end_ip == pi.end_ip);
    unw_set_iterate_phdr_function(unw_local_addr_space, NULL);
    call(check_caller);
#if defined(__GLIBC__) && !defined(EXTENDED_SECTIONS)
    /* glibc's async-signal-safe object lookup also works without /proc. */
    if (dlsym(RTLD_DEFAULT, "_dl_find_object")) {
        struct rlimit saved;
        assert(getrlimit(RLIMIT_NOFILE, &saved) == 0);
        struct rlimit limit = saved;
        limit.rlim_cur = 0;
        assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);
        call(check_caller);
        assert(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    }
#endif
    assert(dlclose(handle) == 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--check-allocator") == 0) {
        sigprof_active = 1;
        allocate();
        return 1; /* The preloaded allocator must exit before returning. */
    }
    if (argc == 2)
        check_unlinked(argv[1]);
#ifdef EXTENDED_SECTIONS
    return 0;
#endif
#ifdef __FreeBSD__
    ucontext_t uc;
    assert(getcontext(&uc) == 0);
    deferred_pc = CONTEXT_REGS(&uc)[REG_RIP];
#endif
    frames = test_alloc(12 * sizeof(*frames));
    struct sigaction previous;
    struct sigaction action = {.sa_sigaction = profile, .sa_flags = SA_SIGINFO};
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGPROF, &action, &previous) == 0);
    alarm(30);
    sample_during(allocate);
    sample_during(load_library);
    sample_during(change_policy);
    sample_during(register_unwind_info);
#ifdef __GLIBC__
    sample_with_loader_lock_held();
#endif
    alarm(0);
    assert(sigaction(SIGPROF, &previous, NULL) == 0);
    free(frames);
    puts("PASS: SIGPROF backtraces and cursor walks found the interrupted frame");
    return 0;
}
