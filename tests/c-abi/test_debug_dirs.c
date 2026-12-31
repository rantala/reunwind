/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Names a local function of a stripped shared object from its separate debuginfo file.
 * verify-phase0.sh runs it in a mount namespace with a fake /usr/lib/debug, to cover the
 * global debug directory (GDB Manual §18.3):
 *
 * - /usr/lib/debug/.build-id/<nn>/<rest>.debug, including when both files declare
 *   two-byte note alignment and the stripped image has no debuglink;
 * - /usr/lib/debug/<dir>/<link> for an image in <dir> (deviation debuglink-global-dir);
 * - a .build-id file with a different or absent ID, skipped for the .gnu_debuglink next to
 *   the image (deviation build-id-debug-file-match).
 *
 * A stopped child also resolves an unlinked DSO by kernel build ID at
 * function entry and inside the function, even when objcopy reuses the
 * empty executable segment's file offset for read-only data.
 * An unavailable ID must not select a debug file. A single executable
 * mapping must retain its live unwind table with separate debug symbols.
 *
 * Usage: test-debug-dirs <stripped object built from test_name_lookup.c with
 *                         -DRU_LONGPATH_PROBE_LIB> <expected name of its local function>
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <libunwind.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "test_alloc.h"

#ifdef DELETED_REMOTE
#include "procmap_query.h"
#include <assert.h>
#include <fcntl.h>
#include <libunwind-ptrace.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

static int deleted(const char *path, unw_word_t ip, const char *want, int combined)
{
    assert(unlink(path) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        raise(SIGSTOP);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
    char maps[64], name[64];
    snprintf(maps, sizeof maps, "/proc/%d/maps", pid);
    int fd = open(maps, O_RDONLY);
    assert(fd >= 0);
    unsigned char id[64];
    struct procmap_query q = {.size = sizeof q, .query_addr = ip,
                              .build_id_size = sizeof id, .build_id_addr = (uintptr_t)id};
    int queried = ioctl(fd, PROCMAP_QUERY, &q);
    close(fd);
    if (queried == 0) {
        unw_addr_space_t space = unw_create_addr_space(&_UPT_accessors, 0);
        void *arg = _UPT_create(pid);
        assert(space && arg);
        unw_word_t offset = 0;
        for (unw_word_t delta = 0; delta <= 1; ++delta) {
            int rc = _UPT_get_proc_name(space, ip + delta, name, sizeof name, &offset, arg);
            if (combined) {
                unw_proc_info_t pi = {0};
                assert(_UPT_find_proc_info(space, ip + 1, &pi, 1, arg) == 0);
                assert(pi.start_ip == ip && pi.end_ip > ip + 1 && pi.unwind_info);
                _UPT_put_unwind_info(space, &pi, arg);
            }
            if ((q.build_id_size || combined) && strcmp(want, "--missing")) {
                assert(rc == 0 && !strcmp(name, want) && offset == delta);
            } else {
                assert(rc == -UNW_ENOINFO);
            }
        }
        printf("PASS: unlinked DSO, kernel returned %u build-ID bytes\n", q.build_id_size);
        _UPT_destroy(arg);
        unw_destroy_addr_space(space);
    } else {
        puts("SKIP: PROCMAP_QUERY unavailable");
    }
    assert(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}
#endif

int main(int argc, char **argv) {
#ifdef DELETED_REMOTE
    assert(argc == 4);
#else
    if (argc != 3) {
        fprintf(stderr, "usage: %s <stripped shared object> <expected name>\n", argv[0]);
        return 2;
    }
#endif
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 1;
    }
    void *(*local_addr)(void) = (void *(*)(void))dlsym(handle, "ru_longpath_local_addr");
    if (local_addr == NULL) {
        fprintf(stderr, "dlsym: %s\n", dlerror());
        return 1;
    }
    unw_word_t ip = (unw_word_t)(uintptr_t)local_addr();

#ifdef DELETED_REMOTE
    return deleted(argv[1], ip, argv[2], !strcmp(argv[3], "noseparate-code"));
#endif
    const size_t name_len = 64;
    char *name = test_alloc(name_len);
    name[0] = 0;
    unw_word_t off = 1;
    int rc = unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, name_len, &off, NULL);
    if (rc != 0 || strcmp(name, argv[2]) != 0 || off != 0) {
        fprintf(stderr, "FAIL: %s: rc %d, \"%s\"+%lu, want \"%s\"+0\n", argv[1], rc, name,
                (unsigned long)off, argv[2]);
        free(name);
        return 1;
    }
    dlclose(handle);
    free(name);
    return 0;
}
