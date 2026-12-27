/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/*
 * Thread cancellation fixture for both x86-64 library namespaces. POSIX.1-2017 §2.9.5.2 lists
 * open, read, write and close as cancellation points. Each thread has a deferred cancellation
 * pending when it calls into the library. The request must stay pending until
 * pthread_testcancel, because a cancellation inside the library would skip the cleanup of its
 * descriptors and mappings. The pinned libunwind is cancelled inside its calls.
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <libunwind.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(e)                                                                 \
    do {                                                                         \
        if (!(e)) {                                                              \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #e);        \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static int returned;

static int open_descriptors(void) {
    int count = 0;
#ifdef __FreeBSD__
    /* fdescfs(5) lists only the standard descriptors by default. */
    for (int fd = 0; fd < 1024; fd++)
        count += fcntl(fd, F_GETFD) >= 0;
#else
    DIR *dir = opendir("/proc/self/fd");
    CHECK(dir != NULL);
    while (readdir(dir) != NULL)
        count++;
    closedir(dir);
#endif
    return count;
}

__attribute__((noinline)) static void call_library(int which) {
    unw_context_t uc;
    unw_cursor_t cursor;
    unw_word_t offset;
    char name[4096];
    void *trace[16];
    CHECK(unw_getcontext(&uc) == 0 && unw_init_local(&cursor, &uc) == 0);
    switch (which) {
    case 0:
        while (unw_step(&cursor) > 0)
            ;
        break;
    case 1:
        CHECK(unw_backtrace(trace, 16) > 0);
        break;
    case 2:
        CHECK(unw_get_proc_name(&cursor, name, sizeof(name), &offset) == 0);
        CHECK(strcmp(name, "call_library") == 0);
        break;
    default:
        CHECK(unw_get_elf_filename(&cursor, name, sizeof(name), &offset) == 0);
        break;
    }
}

static void *run(void *arg) {
    int state;
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state) == 0);
    CHECK(pthread_cancel(pthread_self()) == 0);
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &state) == 0);
    call_library(*(const int *)arg);
    returned++;
    pthread_testcancel();
    return NULL;
}

int main(void) {
    int before = open_descriptors();
    for (int which = 0; which < 4; which++) {
        pthread_t thread;
        void *result;
        returned = 0;
        CHECK(pthread_create(&thread, NULL, run, &which) == 0);
        CHECK(pthread_join(thread, &result) == 0);
        CHECK(result == PTHREAD_CANCELED && returned == 1);
    }
    CHECK(open_descriptors() == before);
    puts("PASS: a pending cancellation waits for the library call to return");
    return 0;
}
