// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

/*
 * Workload for scripts/verify-perf-container.sh. Build it as two different programs
 * with -DBUILD=a and -DBUILD=b, each with its own libwork.so (container_lib.c), so
 * that a caller taken from the wrong build has the wrong name.
 *
 * Expected chain, with every function named after its build:
 *   a_leaf < a_callback < a_lib_inner < a_lib_outer < a_run < main
 * With "signal" as the first argument, a_leaf runs in a SIGALRM handler that
 * interrupts a loop in a_run. No libc function is in between, because musl's libc
 * has no call frame information on Alpine:
 *   a_leaf < a_handler < (signal frame) < a_run < main
 *
 * Usage: app [chain|signal|forks] [seconds]
 * "forks" starts a new process every 50 ms that runs the chain through execv.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PASTE(a, b) a##b
#define EXPAND(a, b) PASTE(a, b)
#define NAME(x) EXPAND(BUILD, x)
#define NOINLINE __attribute__((noinline, noclone))

typedef void (*work_fn)(volatile unsigned long *);
void NAME(_lib_outer)(work_fn fn, volatile unsigned long *sink);

static volatile unsigned long counter;
static volatile sig_atomic_t handled;

static double now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

NOINLINE void NAME(_leaf)(volatile unsigned long *sink)
{
    for (unsigned i = 0; i < 3000000; i++)
        *sink += i;
}

NOINLINE void NAME(_callback)(volatile unsigned long *sink)
{
#ifdef PADDED
    volatile char pad[200];

    memset((char *)pad, 1, sizeof(pad));
    *sink += (unsigned long)pad[*sink % sizeof(pad)];
#endif
    NAME(_leaf)(sink);
    ++*sink;
}

static NOINLINE void NAME(_handler)(int sig)
{
    NAME(_leaf)(&counter);
    handled = sig;
}

NOINLINE void NAME(_run)(int by_signal, double end)
{
    while (now() < end) {
        if (by_signal) {
            struct itimerval soon = {.it_value.tv_usec = 100};

            handled = 0;
            setitimer(ITIMER_REAL, &soon, NULL);
            while (!handled)
                ++counter;
        } else {
            NAME(_lib_outer)(NAME(_callback), &counter);
        }
    }
    ++counter;
}

static int fork_workers(char *self, double end)
{
    while (now() < end) {
        pid_t pid = fork();

        if (pid < 0)
            return 1;
        if (!pid) {
            execv(self, (char *[]){self, "chain", "0.05", NULL});
            _exit(127);
        }
        int status;

        if (waitpid(pid, &status, 0) != pid || status)
            return 1;
        usleep(50000);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "chain";
    double end = now() + (argc > 2 ? atof(argv[2]) : 1);

    if (!strcmp(mode, "forks"))
        return fork_workers(argv[0], end);
    if (signal(SIGALRM, NAME(_handler)) == SIG_ERR)
        return 1;
    NAME(_run)(!strcmp(mode, "signal"), end);
    return counter == 0;
}
