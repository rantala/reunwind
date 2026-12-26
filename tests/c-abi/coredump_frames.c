/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Crashing program for test_coredump.c. A worker thread pauses while main
   raises SIGABRT in core_leaf via core_middle, called from a SIGUSR1 handler
   when given one argument. "sparse <oracle>" also maps the sparse probe page. */

#include "coredump_sparse.h"
#include <fcntl.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

static int ready[2];
static void *worker(void *unused)
{
    (void)unused;
    assert(write(ready[1], "x", 1) == 1);
    for (;;)
        pause();
    return NULL;
}

__attribute__((noinline)) static void core_leaf(void)
{
    raise(SIGABRT);
}

__attribute__((noinline)) static void core_middle(int sig)
{
    (void)sig;
    core_leaf();
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "sparse")) {
        int fd = open(argv[2], O_CREAT | O_TRUNC | O_RDWR, 0600);
        assert(fd >= 0);
        uintptr_t address = map_sparse_probe(fd);
        assert(write(fd, &address, sizeof(address)) == sizeof(address));
        close(fd);
    }
    pthread_t thread;
    char byte;
    /* With an in-mapping guard page, GDB can fail to copy the entire
       worker stack into the core. Keep this test stack fully readable. */
    pthread_attr_t attr;
    assert(pthread_attr_init(&attr) == 0);
    assert(pthread_attr_setguardsize(&attr, 0) == 0);
    assert(pipe(ready) == 0 && pthread_create(&thread, &attr, worker, NULL) == 0);
    assert(pthread_attr_destroy(&attr) == 0);
    assert(read(ready[0], &byte, 1) == 1);
    if (argc == 2) {
        assert(signal(SIGUSR1, core_middle) != SIG_ERR);
        raise(SIGUSR1);
    } else {
        core_middle(0);
    }
    return 1;
}
