/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 static musl. Interrupt the VM critical section used by
   pthread_mutex_unlock on process-shared mutexes. Name lookup releases
   an ELF mapping before the interrupted thread can release the lock. */
#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#include <errno.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Internal musl test hooks, available only with static linkage. */
extern void __vm_lock(void);
extern void __vm_unlock(void);
static unsigned char alt[65536];
static volatile sig_atomic_t result, saved_errno;

static void handler(int sig)
{
    char name[64];
    unw_word_t off;
    errno = EDOM;
    int rc = unw_get_proc_name_by_ip(unw_local_addr_space, (uintptr_t)handler,
                                     name, sizeof(name), &off, NULL);
    saved_errno = errno;
    result = sig == SIGUSR1 && !rc && !off && !strcmp(name, "handler") &&
             (uintptr_t)name - (uintptr_t)alt < sizeof(alt);
}

int main(void)
{
    memset(alt, 0xa5, sizeof(alt));
    stack_t stack = {.ss_sp = alt, .ss_size = sizeof(alt)};
    struct sigaction action = {.sa_handler = handler, .sa_flags = SA_ONSTACK};
    assert(!sigaltstack(&stack, NULL) && !sigaction(SIGUSR1, &action, NULL));
    alarm(5);
    __vm_lock();
    assert(!raise(SIGUSR1));
    __vm_unlock();
    alarm(0);
    size_t unused = 0;
    while (unused < sizeof(alt) && alt[unused] == 0xa5) ++unused;
    printf("musl name lookup on alternate stack: %zu bytes, errno %d\n",
           sizeof(alt) - unused, saved_errno);
    assert(result && unused && saved_errno == EDOM);
}
