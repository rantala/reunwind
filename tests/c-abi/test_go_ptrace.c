/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Walks of a Go program (tests/go/top_frame.go) through libunwind-ptrace.
   Go's linker writes only .debug_frame, compressed by default.

   - The goroutine that hits the breakpoint reports main.leaf, main.middle and
     main.outer. The walk ends without an error in runtime.goexit. On targets
     with a link register its CFI marks the return address as undefined. On
     x86-64 and i386 the return address slot at the top of the stack is zero.
   - A perf sample can hold only the lower part of a stack. With reads above
     each frame's SP refused, a walk reports a prefix of the same frames. The
     frames below the limit are all there.
   - On targets with a link register, the walk of the runtime's monitor thread
     ends the same way in runtime.mstart. On x86-64 and i386 clone enters
     mstart without a return address or CFI that says so. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind-ptrace.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MAX_FRAMES = 32, MAX_THREADS = 64 };

struct walk {
    unw_word_t ip[MAX_FRAMES], sp[MAX_FRAMES];
    int count, end;
};

/* Stack reads at or above this address fail. */
static unw_word_t stack_limit = ~(unw_word_t)0;

static int read_memory(unw_addr_space_t as, unw_word_t address, unw_word_t *value, int write, void *ui)
{
    if (address >= stack_limit)
        return -UNW_EINVAL;
    return _UPT_access_mem(as, address, value, write, ui);
}

static struct walk walk_thread(unw_addr_space_t as, void *ui)
{
    struct walk walk = {.count = 0};
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, ui) == 0);
    do {
        assert(walk.count < MAX_FRAMES);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &walk.ip[walk.count]) == 0);
        assert(unw_get_reg(&cursor, UNW_REG_SP, &walk.sp[walk.count]) == 0);
        walk.count++;
        walk.end = unw_step(&cursor);
    } while (walk.end > 0);
    return walk;
}

/* Compare the name of a frame. Go adds ".abi0" to the names of assembly functions. */
static int has_name(unw_addr_space_t as, void *ui, unw_word_t ip, const char *want)
{
    char name[128];
    unw_word_t offset;
    if (unw_get_proc_name_by_ip(as, ip - 1, name, sizeof(name), &offset, ui) != 0)
        return 0;
    size_t len = strlen(want);
    return strncmp(name, want, len) == 0 && (!name[len] || strcmp(name + len, ".abi0") == 0);
}

static void check_goroutine(unw_addr_space_t as, pid_t thread)
{
    void *ui = _UPT_create(thread);
    assert(ui);
    struct walk full = walk_thread(as, ui);
    static const char *const names[] = {"main.leaf", "main.middle", "main.outer"};
    /* runtime.breakpoint comes first, and a wrapper can follow main.outer. */
    assert(full.count >= 5);
    for (int i = 0; i < 3; i++)
        assert(has_name(as, ui, full.ip[i + 1], names[i]));
    assert(has_name(as, ui, full.ip[full.count - 1], "runtime.goexit"));
    assert(full.end == 0);

    for (int i = 0; i < full.count; i++) {
        stack_limit = full.sp[i];
        struct walk cut = walk_thread(as, ui);
        /* The return address of a frame is below the SP of its caller. */
        assert(cut.count >= i + 1 && cut.count <= full.count);
        assert(memcmp(cut.ip, full.ip, cut.count * sizeof(cut.ip[0])) == 0);
        assert(memcmp(cut.sp, full.sp, cut.count * sizeof(cut.sp[0])) == 0);
    }
    stack_limit = ~(unw_word_t)0;
    _UPT_destroy(ui);
    printf("PASS: goroutine walk ends in runtime.goexit after %d frames\n", full.count);
}

#if !defined(__x86_64__) && !defined(__i386__)
/* Return 1 if the thread runs the monitor. It can still be starting up. */
static int check_monitor(unw_addr_space_t as, pid_t thread)
{
    void *ui = _UPT_create(thread);
    assert(ui);
    struct walk walk = walk_thread(as, ui);
    int monitor = 0;
    for (int i = 1; i < walk.count; i++)
        monitor |= has_name(as, ui, walk.ip[i], "runtime.sysmon");
    if (monitor) {
        assert(has_name(as, ui, walk.ip[walk.count - 1], "runtime.mstart"));
        assert(walk.end == 0);
        printf("PASS: monitor thread walk ends in runtime.mstart after %d frames\n", walk.count);
    }
    _UPT_destroy(ui);
    return monitor;
}
#endif

int main(int argc, char **argv)
{
    assert(argc == 2);
    pid_t child = fork(), threads[MAX_THREADS], thread;
    assert(child >= 0);
    if (!child) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execv(argv[1], argv + 1);
        _exit(127);
    }
    alarm(60);
    int status, count = 0;
    assert(waitpid(child, &status, 0) == child && WIFSTOPPED(status));
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, PTRACE_O_TRACECLONE | PTRACE_O_EXITKILL) == 0);
    assert(ptrace(PTRACE_CONT, child, NULL, NULL) == 0);

    /* Run up to the breakpoint. */
    for (;;) {
        thread = waitpid(-1, &status, __WALL);
        assert(thread > 0 && WIFSTOPPED(status));
        int known = 0, sig = WSTOPSIG(status);
        for (int i = 0; i < count; i++)
            known |= threads[i] == thread;
        if (!known) {
            assert(count < MAX_THREADS);
            threads[count++] = thread;
        }
        if (sig == SIGTRAP && !(status >> 16))
            break;
        /* A clone event stops the parent with SIGTRAP and the new thread with SIGSTOP. */
        if (sig == SIGTRAP || sig == SIGSTOP)
            sig = 0;
        assert(ptrace(PTRACE_CONT, thread, NULL, (long)sig) == 0);
    }

    unw_accessors_t accessors = _UPT_accessors;
    accessors.access_mem = read_memory;
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as && unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
    check_goroutine(as, thread);
#if !defined(__x86_64__) && !defined(__i386__)
    int found = 0;
    for (int i = 0; !found; i = (i + 1) % count) {
        if (threads[i] == thread)
            continue;
        assert(syscall(SYS_tgkill, child, threads[i], SIGSTOP) == 0);
        assert(waitpid(threads[i], &status, __WALL) == threads[i] && WIFSTOPPED(status));
        found = check_monitor(as, threads[i]);
        assert(ptrace(PTRACE_CONT, threads[i], NULL, NULL) == 0);
    }
#endif
    unw_destroy_addr_space(as);
    return 0;
}
