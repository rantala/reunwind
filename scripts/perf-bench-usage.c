/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double seconds(struct timeval value)
{
    return value.tv_sec + value.tv_usec / 1e6;
}

int main(int argc, char **argv)
{
    struct timespec start, end;
    struct rusage usage;
    int status;
    pid_t pid, result;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s PERF [ARG...]\n", argv[0]);
        return 2;
    }

    /*
     * Linux fs/exec.c (exec_mmap) carries the old mm's peak RSS into the new
     * executable. Fork from this small process, with a fresh mm, so wait4
     * does not charge the Python driver's callchain parsing memory to perf.
     */
    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0) {
        perror("clock_gettime");
        return 1;
    }
    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0) {
            perror("redirect perf stdout");
            _exit(1);
        }
        if (fd != STDOUT_FILENO)
            close(fd);
        execv(argv[1], argv + 1);
        perror("exec perf");
        _exit(1);
    }

    do {
        result = wait4(pid, &status, 0, &usage);
    } while (result < 0 && errno == EINTR);
    if (result < 0 || clock_gettime(CLOCK_MONOTONIC, &end) < 0) {
        perror(result < 0 ? "wait4" : "clock_gettime");
        return 1;
    }
    if (WIFSIGNALED(status)) {
        fprintf(stderr, "perf died from signal %d\n", WTERMSIG(status));
        return 1;
    }
    if (!WIFEXITED(status))
        return 1;
    if (WEXITSTATUS(status))
        return WEXITSTATUS(status);

    /* getrusage(2) reports ru_maxrss in KiB on Linux. */
    double wall = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
    printf("{\"user_seconds\":%.6f,\"system_seconds\":%.6f,\"wall_seconds\":%.9f,"
           "\"peak_rss_kib\":%ld,\"minor_faults\":%ld,\"major_faults\":%ld,"
           "\"voluntary_switches\":%ld,\"involuntary_switches\":%ld}\n",
           seconds(usage.ru_utime), seconds(usage.ru_stime), wall,
           usage.ru_maxrss, usage.ru_minflt, usage.ru_majflt, usage.ru_nvcsw, usage.ru_nivcsw);
    return 0;
}
