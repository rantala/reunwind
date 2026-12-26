/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */
/* PTRACE_PROCMAP_EXPERIMENT for test_ptrace.c (x86-64 baseline, --procmaps).
   Walks the stopped child while checking and timing mapping and build-ID lookup
   via /proc/<pid>/maps and libdw against PROCMAP_QUERY (exit 77 without it). */
#define _GNU_SOURCE
#include <assert.h>
#include <elfutils/libdwelf.h>
#include <errno.h>
#include <fcntl.h>
#include <libunwind-ptrace.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "procmap_query.h"

struct mapping {
    unsigned long start, end, offset;
    char path[4096];
    unsigned char id[64];
    size_t id_len;
};
static char maps_path[64];
static pid_t tid;
static int query_supported, use_ioctl;
static struct mapping expected;
extern const char ptrace_first_stop[];
void check_ptrace_walk(unw_addr_space_t, void *, unw_cursor_t *, int);

static void text_lookup(unsigned long ip, struct mapping *m)
{
    FILE *f = fopen(maps_path, "r");
    assert(f);
    char *line = NULL;
    size_t size = 0;
    int pos = 0;
    while (getline(&line, &size, f) > 0) {
        if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %n",
                   &m->start, &m->end, &m->offset, &pos) == 3 &&
            ip >= m->start && ip < m->end)
            break;
        pos = 0;
    }
    assert(pos && line[pos] == '/');
    line[strcspn(line, "\n")] = 0;
    assert(strlen(line + pos) < sizeof(m->path));
    strcpy(m->path, line + pos);
    free(line);
    fclose(f);
    char path[sizeof(m->path) + 32];
    /* This benchmark queries only the stopped fixture's own executable.
       proc_pid_exe(5) still opens its original inode after unlink. */
    const char deleted[] = " (deleted)";
    size_t len = strlen(m->path);
    if (len >= sizeof(deleted) - 1 && !strcmp(m->path + len - (sizeof(deleted) - 1), deleted))
        snprintf(path, sizeof(path), "/proc/%d/exe", tid);
    else
        snprintf(path, sizeof(path), "/proc/%d/root%s", tid, m->path);
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    Elf *elf = elf_begin(fd, ELF_C_READ_MMAP_PRIVATE, NULL);
    assert(elf);
    const void *id;
    ssize_t n = dwelf_elf_gnu_build_id(elf, &id);
    assert(n > 0 && (size_t)n <= sizeof(m->id));
    m->id_len = n;
    memcpy(m->id, id, n);
    elf_end(elf);
    close(fd);
}

static void lookup(unsigned long ip, struct mapping *m)
{
    if (use_ioctl && query_supported) {
        struct procmap_query q = {.size = sizeof(q), .query_addr = ip,
            .vma_name_addr = (uintptr_t)m->path, .vma_name_size = sizeof(m->path),
            .build_id_addr = (uintptr_t)m->id, .build_id_size = sizeof(m->id)};
        int fd = open(maps_path, O_RDONLY);
        assert(fd >= 0);
        int rc = ioctl(fd, PROCMAP_QUERY, &q);
        int err = errno;
        close(fd);
        if (!rc) {
            m->start = q.vma_start;
            m->end = q.vma_end;
            m->offset = q.vma_offset;
            assert(q.build_id_size <= sizeof(m->id));
            m->id_len = q.build_id_size;
            return;
        }
        assert(err == ENOTTY);
        fputs("SKIP: PROCMAP_QUERY unavailable; using /proc maps text\n", stderr);
        query_supported = 0;
    }
    text_lookup(ip, m);
}

static void checked_lookup(unsigned long ip)
{
    struct mapping m;
    lookup(ip, &m);
    assert(m.start == expected.start && m.end == expected.end && m.offset == expected.offset);
    assert(strcmp(m.path, expected.path) == 0 && m.id_len == expected.id_len &&
           memcmp(m.id, expected.id, m.id_len) == 0);
}

static int find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *ui)
{
    checked_lookup(ip);
    return _UPT_find_proc_info(as, ip, pi, need, ui);
}

static uint64_t ns(void)
{
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int compare_procmaps(pid_t child)
{
    tid = child;
    assert(elf_version(EV_CURRENT) != EV_NONE);
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", child);
    uintptr_t ip = (uintptr_t)ptrace_first_stop;
    text_lookup(ip, &expected);
    query_supported = 1;
    unw_accessors_t acc = _UPT_accessors;
    acc.find_proc_info = find;
    for (use_ioctl = 0; use_ioctl < 2; ++use_ioctl) {
        unw_addr_space_t as = unw_create_addr_space(&acc, 0);
        void *ui = _UPT_create(child);
        assert(as && ui && unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
        unw_cursor_t c;
        check_ptrace_walk(as, ui, &c, 0);
        _UPT_destroy(ui);
        unw_destroy_addr_space(as);
    }
    /* The fallback walk above is still checked on older kernels. There is
       no ioctl measurement to time or compare when that interface is absent. */
    if (!query_supported)
        return 77;
    int trace = getenv("PROCMAP_TRACE") != NULL;
    int pairs = trace ? 1 : 500;
    uint64_t total[2] = {0, 0};
    for (int p = 0; p < pairs; ++p) {
        for (int j = 0; j < 2; ++j) {
            use_ioctl = (p + j) % 2;
            if (trace)
                fprintf(stderr, "BEGIN %s lookup\n", use_ioctl ? "query" : "text");
            uint64_t start = ns();
            checked_lookup(ip);
            if (!query_supported)
                return 77;
            total[use_ioctl] += ns() - start;
        }
    }
    if (trace)
        fputs("END lookups\n", stderr);
    else
        printf("mean ns/lookup over %d pairs: text=%lu query=%lu\n", pairs,
               (unsigned long)(total[0] / pairs), (unsigned long)(total[1] / pairs));
    return 0;
}
