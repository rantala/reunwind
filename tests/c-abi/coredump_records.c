/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Linux 7.4 core socket collector for x86-64. Check sparse reconstruction
   and incomplete streams on any host. In a disposable guest, --live also
   negotiates two kernel dumps and walks them with and without stack data.
   The parent removes the socket even if the collector aborts. This
   fixture never changes core_pattern. */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind-coredump.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linux UAPI linux/coredump.h, coredump_req/ack v1 and record header v0.
   Use native byte order, including on hosts with older installed headers. */
struct request {
    uint32_t size, size_ack;
    uint64_t mask, memory_types, memory_types_mask;
};
struct ack {
    uint32_t size, spare;
    uint64_t mask, memory_types;
};
struct record {
    uint32_t size, type;
    uint64_t flags, offset, len;
};
enum {
    COREDUMP_KERNEL = 1 << 0, COREDUMP_RECORDS = 1 << 4,
    COREDUMP_SPARSE = 1 << 5, COREDUMP_MEMORY_TYPES = 1 << 6,
    COREDUMP_MEMORY_ANON_PRIVATE = 1 << 0,
    COREDUMP_MARK_REQACK = 0,
    COREDUMP_RECORD_DATA = 0, COREDUMP_RECORD_END = 1, COREDUMP_RECORD_ZERO = 2,
};
_Static_assert(sizeof(struct request) == 32 && sizeof(struct ack) == 24 &&
               sizeof(struct record) == 32, "linux/coredump.h wire sizes");

/* Consume extensions to the known structure, including on a stream socket. */
static int header(FILE *in, void *data, size_t known)
{
    uint32_t size;
    if (fread(data, 1, known, in) != known)
        return 0;
    memcpy(&size, data, sizeof(size));
    if (size < known || size > 4096)
        return 0;
    for (size_t i = known; i < size; ++i)
        if (getc(in) == EOF)
            return 0;
    return 1;
}

static int collect(FILE *in, FILE *out, int *sparse)
{
    const uint64_t limit = 64 * 1024 * 1024; /* Enough for the fixture child. */
    uint64_t offset = 0;
    struct record r;
    *sparse = 0;
    while (header(in, &r, sizeof(r))) {
        if (r.flags || r.offset != offset || r.len > limit - offset)
            return 0;
        if (r.type == COREDUMP_RECORD_END)
            return r.len == 0 && getc(in) == EOF && feof(in) &&
                   !fflush(out) && !ftruncate(fileno(out), offset);
        offset += r.len;
        if (r.type == COREDUMP_RECORD_ZERO) {
            if (fseeko(out, offset, SEEK_SET))
                return 0;
            *sparse = 1;
        } else if (r.type == COREDUMP_RECORD_DATA) {
            unsigned char buf[8192];
            while (r.len) {
                size_t n = r.len < sizeof(buf) ? r.len : sizeof(buf);
                if (fread(buf, 1, n, in) != n || fwrite(buf, 1, n, out) != n)
                    return 0;
                r.len -= n;
            }
        } else {
            return 0;
        }
    }
    return 0; /* EOF before END is never a complete dump. */
}

static void check_records(void)
{
    struct record data = {sizeof(data), COREDUMP_RECORD_DATA, 0, 0, 3};
    struct record hole = {sizeof(hole), COREDUMP_RECORD_ZERO, 0, 3, 5};
    struct record end = {sizeof(end), COREDUMP_RECORD_END, 0, 8, 0};
    enum test_case {
        VALID, NO_END, FLAGS, UNKNOWN_TYPE, GAP, SHORT_HEADER, OVERFLOW,
        EXTENDED_HEADER, SHORT_DATA, TRAILING, BAD_END, CASES
    };
    for (enum test_case test = VALID; test < CASES; ++test) {
        FILE *in = tmpfile(), *out = tmpfile();
        assert(in && out);
        struct record r = hole, last = end;
        if (test == FLAGS) r.flags = 1;
        if (test == UNKNOWN_TYPE) r.type = 99;
        if (test == GAP) r.offset++;
        if (test == SHORT_HEADER) r.size--;
        if (test == OVERFLOW) r.len = UINT64_MAX;
        if (test == EXTENDED_HEADER) r.size++;
        if (test == BAD_END) last.len++;
        assert(fwrite(&data, sizeof(data), 1, in) == 1);
        size_t n = test == SHORT_DATA ? 2 : 3;
        assert(fwrite("ELF", 1, n, in) == n);
        if (test != SHORT_DATA) {
            assert(fwrite(&r, sizeof(r), 1, in) == 1);
            if (test == EXTENDED_HEADER) assert(putc(0, in) == 0);
            if (test != NO_END) assert(fwrite(&last, sizeof(last), 1, in) == 1);
            if (test == TRAILING) assert(putc(0, in) == 0);
        }
        rewind(in);
        int sparse;
        int valid = collect(in, out, &sparse);
        assert(valid == (test == VALID || test == EXTENDED_HEADER));
        if (valid) {
            char bytes[8];
            rewind(out);
            assert(sparse && fread(bytes, 1, sizeof(bytes), out) == sizeof(bytes));
            assert(!memcmp(bytes, "ELF\0\0\0\0", 8) && getc(out) == EOF);
        }
        fclose(in);
        fclose(out);
    }
    puts("PASS: sparse core records and incomplete streams");
}

static void check_walk(const char *path, int stack)
{
    struct UCD_info *core = _UCD_create(path);
    unw_addr_space_t as = unw_create_addr_space(&_UCD_accessors, 0);
    unw_cursor_t cursor;
    assert(core && as && !unw_init_remote(&cursor, as, core));
    unw_word_t sp, word = 123;
    assert(!unw_get_reg(&cursor, UNW_REG_SP, &sp));
    int rc = _UCD_access_mem(as, sp, &word, 0, core);
    assert(stack ? !rc : rc < 0 && word == 123);
    rc = unw_step(&cursor);
    assert(stack ? rc > 0 : rc <= 0);
    if (stack) {
        char name[64];
        unw_word_t offset;
        assert(!unw_get_proc_name(&cursor, name, sizeof(name), &offset));
        assert(!strncmp(name, "capture", 7));
    }
    unw_destroy_addr_space(as);
    _UCD_destroy(core);
}

__attribute__((noinline)) static void trap(void)
{
    /* Intel SDM Vol. 2, INT3. Keep the saved IP inside this function. */
    __asm__ volatile ("int3; nop" ::: "memory");
    _exit(1);
}

__attribute__((noinline)) static void capture(int server, int stack)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        close(server);
        assert(!prctl(PR_SET_DUMPABLE, 1));
        trap();
    }
    int fd = accept(server, NULL, NULL);
    assert(fd >= 0);
    FILE *in = fdopen(fd, "rb");
    struct request req;
    const struct ack ack = {
        .size = sizeof(ack),
        .mask = COREDUMP_KERNEL | COREDUMP_RECORDS | COREDUMP_SPARSE | COREDUMP_MEMORY_TYPES,
        .memory_types = stack ? COREDUMP_MEMORY_ANON_PRIVATE : 0,
    };
    assert(in && header(in, &req, sizeof(req)) && req.size_ack >= sizeof(ack));
    assert(!(ack.mask & ~req.mask) && !(ack.memory_types & ~req.memory_types_mask));
    assert(send(fd, &ack, sizeof(ack), MSG_NOSIGNAL) == sizeof(ack));
    /* Linux fs/coredump.c, coredump_sock_mark sends sizeof(enum coredump_mark). */
    uint32_t mark;
    assert(fread(&mark, sizeof(mark), 1, in) == 1 && mark == COREDUMP_MARK_REQACK);
    /* Keep the dump anonymous even if an assertion fails mid-stream. */
    FILE *out = tmpfile();
    int sparse;
    assert(out && collect(in, out, &sparse) && sparse);
    assert(!fclose(in));
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGTRAP);
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fileno(out));
    check_walk(path, stack);
    assert(!fclose(out));
    printf("PASS: kernel core %s stack bytes\n", stack ? "with" : "without");
}

int main(int argc, char **argv)
{
    check_records();
    if (argc == 1) return 0;
    assert(argc == 2 && !strcmp(argv[1], "--live"));
    assert(!prctl(PR_SET_DUMPABLE, 0));
    const struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/tmp/reunwind-core.sock"};
    FILE *pattern = fopen("/proc/sys/kernel/core_pattern", "r");
    char line[128];
    assert(pattern && fgets(line, sizeof(line), pattern) && !fclose(pattern));
    assert(!strcmp(line, "@@/tmp/reunwind-core.sock\n"));
    assert(!fflush(stdout));
    int server = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(server >= 0 && !bind(server, (const struct sockaddr *)&addr, sizeof(addr)));
    pid_t collector = fork();
    if (!collector) {
        alarm(15);
        assert(!listen(server, 1));
        capture(server, 1);
        capture(server, 0);
        return 0;
    }
    close(server);
    int status;
    pid_t done = collector > 0 ? waitpid(collector, &status, 0) : -1;
    assert(!unlink(addr.sun_path));
    return done > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
