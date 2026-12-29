/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* unw_flush_cache() of this project's local library with an address space of
 * a peer library (`foreign-addr-space`). Every flush must reach the peer,
 * also when flushes of one space overlap in two threads or in a signal
 * handler. A peer that sends the flush back must not recurse without end.
 * With -DPEER this file is a stand-in for libunwind's generic library. The
 * runner is scripts/verify-mixed-flush.sh. */
#define _GNU_SOURCE
#include <libunwind.h>

#ifdef PEER
static long space[1024];
unw_addr_space_t unw_local_addr_space = (unw_addr_space_t)space;
void (*peer_hook)(unw_word_t lo);

void unw_flush_cache(unw_addr_space_t as, unw_word_t lo, unw_word_t hi)
{
    (void)hi;
    if (as == unw_local_addr_space) peer_hook(lo);
}
#else
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);      \
            exit(1);                                                     \
        }                                                                \
    } while (0)

extern void (*peer_hook)(unw_word_t lo);
static unsigned calls;

static unsigned count(void) { return __atomic_load_n(&calls, __ATOMIC_SEQ_CST); }

static void flush(unw_word_t lo) { unw_flush_cache(unw_local_addr_space, lo, lo + 1); }

static void count_call(unw_word_t lo)
{
    (void)lo;
    __atomic_add_fetch(&calls, 1, __ATOMIC_SEQ_CST);
}

/* Stay in the first flush until the second one arrives, or for 10 seconds. */
static void wait_for_second(unw_word_t lo)
{
    count_call(lo);
    for (int i = 0; i < 10000 && count() < 2; ++i)
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
}

static void raise_in_first(unw_word_t lo)
{
    count_call(lo);
    if (lo == 1) raise(SIGUSR1);
}

#ifdef __i386__
/* qemu-i386 8.2 enters handlers with a misaligned stack. */
__attribute__((force_align_arg_pointer))
#endif
static void handler(int sig)
{
    (void)sig;
    flush(2);
}

static void send_back(unw_word_t lo)
{
    count_call(lo);
    CHECK(count() < 100);
    flush(lo);
}

static void *thread(void *arg)
{
    (void)arg;
    flush(1);
    return NULL;
}

int main(void)
{
    peer_hook = count_call;
    flush(1);
    flush(1);
    CHECK(count() == 2);

    calls = 0;
    peer_hook = wait_for_second;
    pthread_t other;
    CHECK(!pthread_create(&other, NULL, thread, NULL));
    while (count() == 0) nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
    flush(2);
    CHECK(!pthread_join(other, NULL));
    CHECK(count() == 2);

    calls = 0;
    peer_hook = raise_in_first;
    CHECK(signal(SIGUSR1, handler) != SIG_ERR);
    flush(1);
    CHECK(count() == 2);

    calls = 0;
    peer_hook = send_back;
    flush(1);
    CHECK(count() >= 1);
    /* The recursion left nothing behind. */
    calls = 0;
    peer_hook = count_call;
    flush(1);
    CHECK(count() == 1);
    puts("PASS: flushes forwarded to a peer library");
    return 0;
}
#endif
