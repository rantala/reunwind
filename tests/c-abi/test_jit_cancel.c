/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* JIT-name cancellation fixture for the x86-64 local libunwind.so.11 and
 * the generic libunwind-x86_64.so.11. A generic lookup must reach the
 * library that owns the registration. Walking a snapshot instead would let
 * cancellation finish mid-copy.
 *
 * An interposed process_vm_readv() pauses the first probe of a registered
 * three-page name while another thread calls _U_dyn_cancel(). The writer
 * must stay blocked after receiving 1 ms of thread CPU time. After the
 * writer unmaps the name, the paused lookup must return the complete copy
 * and offset, and a subsequent lookup must fail with -UNW_ENOINFO. */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "test_alloc.h"

static unw_dyn_info_t entry;
static char *name;
static size_t size;
static pthread_t writer;
enum { IDLE, CANCELLING, CANCELLED };
static atomic_int state;

static uint64_t cpu_ns(clockid_t clock)
{
    struct timespec time;
    assert(clock_gettime(clock, &time) == 0);
    return (uint64_t)time.tv_sec * 1000000000 + time.tv_nsec;
}

static void *cancel(void *unused)
{
    (void)unused;
    atomic_store(&state, CANCELLING);
    _U_dyn_cancel(&entry);
    atomic_store(&state, CANCELLED);
    /* Storage can be reclaimed as soon as _U_dyn_cancel returns. */
    assert(munmap(name, size) == 0);
    return NULL;
}

/* Interpose the first name probe to hold a real lookup in progress.
 * Use writer CPU time so a descheduled writer cannot pass the test. */
ssize_t process_vm_readv(pid_t pid, const struct iovec *local, unsigned long nlocal,
                         const struct iovec *remote, unsigned long nremote,
                         unsigned long flags)
{
    if (atomic_load(&state) == IDLE && nremote && remote[0].iov_base == name) {
        assert(pthread_create(&writer, NULL, cancel, NULL) == 0);
        clockid_t clock;
        assert(pthread_getcpuclockid(writer, &clock) == 0);
        while (atomic_load(&state) == IDLE)
            sched_yield();
        uint64_t start = cpu_ns(clock);
        while (cpu_ns(clock) - start < 1000000) {
            assert(atomic_load(&state) == CANCELLING);
            sched_yield();
        }
        assert(atomic_load(&state) == CANCELLING);
    }
    /* process_vm_readv(2) with the original arguments. */
    return syscall(SYS_process_vm_readv, pid, local, nlocal, remote, nremote, flags);
}

int main(void)
{
    alarm(15);
    long page = sysconf(_SC_PAGESIZE);
    assert(page > 0);
    size = 3 * (size_t)page;
    name = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(name != MAP_FAILED);
    memset(name, 'j', size - 1);
    name[size - 1] = '\0';
    entry.start_ip = 0x10000;
    entry.end_ip = 0x10100;
    entry.format = UNW_INFO_FORMAT_DYNAMIC;
    entry.u.pi.name_ptr = (unw_word_t)(uintptr_t)name;
    _U_dyn_register(&entry);

    char *out = test_alloc(size);
    unw_word_t offset = 0;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip + 7,
                                   out, size, &offset, NULL) == 0);
    assert(atomic_load(&state) != IDLE && pthread_join(writer, NULL) == 0);
    assert(offset == 7 && out[size - 1] == '\0' && strspn(out, "j") == size - 1);
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip,
                                   out, size, NULL, NULL) == -UNW_ENOINFO);
    free(out);
    puts("PASS: cancellation waits for the registered name copy");
    return 0;
}
