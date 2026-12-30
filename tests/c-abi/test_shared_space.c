/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* DEVIATION: companion-cache-per-handle
 *
 * One address space with caching on unwinds two processes or two core files.
 * They run builds of this file with different FRAME values. Both have stop_here
 * at the same address, so that a row cached for one gives a wrong stack pointer
 * for the other.
 *
 * Build with -no-pie, once per FRAME, and with -DCORES for core files:
 *   test_shared_space SMALL SMALL_FRAME LARGE LARGE_FRAME [CORE_SMALL CORE_LARGE]
 *   test_shared_space --stop    (the traced side)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifdef CORES
#include <libunwind-coredump.h>
#else
#include <libunwind-ptrace.h>
#endif
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef FRAME
#define FRAME 32
#endif
#define STR2(x) #x
#define STR(x) STR2(x)

/* Reserve FRAME bytes and trap. Every instruction has a fixed length. On x86 and
   s390x the PC stops after the trap, so another trap follows it. The CFA
   is the caller's SP by each psABI's definition, plus the return address on x86
   and the 160-byte register save area on s390x. */
void stop_here(void);
__asm__(".text\n"
#ifdef __arm__
        /* The index table has no entry for this function. */
        ".cfi_sections .eh_frame\n.arm\n"
#endif
        ".balign 64\n.globl stop_here\n"
#ifdef __arm__
        ".type stop_here, %function\nstop_here:\n.cfi_startproc\n"
#else
        ".type stop_here, @function\nstop_here:\n.cfi_startproc\n"
#endif
#if defined(__x86_64__)
        ".byte 0x48, 0x81, 0xec\n.long " STR(FRAME) "\n" /* sub $imm32, %rsp */
        ".cfi_adjust_cfa_offset " STR(FRAME) "\nint3\nud2\n"
#elif defined(__i386__)
        ".byte 0x81, 0xec\n.long " STR(FRAME) "\n" /* sub $imm32, %esp */
        ".cfi_adjust_cfa_offset " STR(FRAME) "\nint3\nud2\n"
#elif defined(__aarch64__)
        "sub sp, sp, #" STR(FRAME) "\n.cfi_def_cfa_offset " STR(FRAME) "\nbrk #0\n"
#elif defined(__arm__)
        "sub sp, sp, #" STR(FRAME) "\n.cfi_def_cfa_offset " STR(FRAME) "\nbkpt #0\n"
#elif defined(__riscv)
        ".option push\n.option norvc\naddi sp, sp, -" STR(FRAME) "\n"
        ".cfi_def_cfa_offset " STR(FRAME) "\nebreak\n.option pop\n"
#elif defined(__loongarch64)
        "addi.d $sp, $sp, -" STR(FRAME) "\n.cfi_def_cfa_offset " STR(FRAME) "\nbreak 0\n"
#elif defined(__s390x__)
        "stg %r15, 120(%r15)\n.cfi_offset 15, -40\naghi %r15, -" STR(FRAME) "\n"
        ".cfi_adjust_cfa_offset " STR(FRAME) "\n.short 0x0001\n.short 0x0001\n"
#else
#error "Unsupported architecture"
#endif
        ".cfi_endproc\n.size stop_here, .-stop_here\n");

#if defined(__x86_64__) || defined(__i386__)
#define RETURN_ADDRESS sizeof(unw_word_t)
#else
#define RETURN_ADDRESS 0
#endif

#define CHECK(x) \
    do { \
        if (!(x)) { \
            fprintf(stderr, "%s:%d: %s (%s)\n", __FILE__, __LINE__, #x, what); \
            exit(1); \
        } \
    } while (0)

struct target {
    const char *program;
    unw_word_t frame;
    pid_t pid;
    const char *core;
    void *handle;
};

static unw_word_t reg(unw_cursor_t *cursor, int regnum, const char *what) {
    unw_word_t value = 0;
    CHECK(unw_get_reg(cursor, regnum, &value) == 0);
    return value;
}

static void check_step(unw_cursor_t *cursor, const struct target *t, const char *what) {
    unw_word_t sp = reg(cursor, UNW_REG_SP, what);
    CHECK(unw_step(cursor) > 0);
    CHECK(reg(cursor, UNW_REG_SP, what) == sp + t->frame + RETURN_ADDRESS);
}

#ifdef CORES
#define ACCESSORS _UCD_accessors
#define DESTROY _UCD_destroy
static void open_target(struct target *t, const char *what) {
    t->handle = _UCD_create(t->core);
    CHECK(t->handle != NULL);
}
#else
#define ACCESSORS _UPT_accessors
#define DESTROY _UPT_destroy
static void open_target(struct target *t, const char *what) {
    t->handle = _UPT_create(t->pid);
    CHECK(t->handle != NULL);
}

static void start(struct target *t) {
    const char *what = t->program;
    int status;
    t->pid = fork();
    CHECK(t->pid >= 0);
    if (t->pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execl(t->program, t->program, "--stop", (char *)NULL);
        _exit(127);
    }
    /* ptrace(2): a traced execve stops with SIGTRAP. stop_here is the second stop. */
    CHECK(waitpid(t->pid, &status, 0) == t->pid && WIFSTOPPED(status));
    CHECK(ptrace(PTRACE_CONT, t->pid, NULL, NULL) == 0);
    CHECK(waitpid(t->pid, &status, 0) == t->pid && WIFSTOPPED(status));
    CHECK(WSTOPSIG(status) == SIGTRAP);
}
#endif

int main(int argc, char **argv) {
    static const struct {
        unw_caching_policy_t policy;
        const char *name;
    } policies[] = {{UNW_CACHE_NONE, "no cache"},
                    {UNW_CACHE_GLOBAL, "global"},
                    {UNW_CACHE_PER_THREAD, "per thread"}};
    const char *what = "setup";
    struct target t[2] = {{0}};
    unw_cursor_t cursor[2];

    if (argc == 2 && !strcmp(argv[1], "--stop")) {
        stop_here();
        return 1;
    }
#ifdef CORES
    CHECK(argc == 7);
#else
    CHECK(argc == 5);
#endif
    for (int i = 0; i < 2; i++) {
        t[i].program = argv[1 + 2 * i];
        t[i].frame = strtoul(argv[2 + 2 * i], NULL, 10);
#ifdef CORES
        t[i].core = argv[5 + i];
#else
        start(&t[i]);
#endif
    }
    for (size_t p = 0; p < sizeof(policies) / sizeof(policies[0]); p++) {
        what = policies[p].name;
        unw_addr_space_t as = unw_create_addr_space(&ACCESSORS, 0);
        CHECK(as != NULL && unw_set_caching_policy(as, policies[p].policy) == 0);
        open_target(&t[0], what);
        open_target(&t[1], what);

        /* Alternate whole walks, as strace -f -k does. */
        for (int i = 0; i < 6; i++) {
            CHECK(unw_init_remote(&cursor[0], as, t[i % 2].handle) == 0);
            check_step(&cursor[0], &t[i % 2], what);
        }
        /* Both cursors exist before either takes its first step. */
        unw_flush_cache(as, 0, 0);
        for (int i = 0; i < 2; i++) CHECK(unw_init_remote(&cursor[i], as, t[i].handle) == 0);
        CHECK(reg(&cursor[0], UNW_REG_IP, what) == reg(&cursor[1], UNW_REG_IP, what));
        for (int i = 0; i < 2; i++) check_step(&cursor[i], &t[i], what);

        /* A new handle can have the address of a destroyed one. */
        DESTROY(t[0].handle);
        DESTROY(t[1].handle);
        for (int i = 0; i < 4; i++) {
            open_target(&t[i % 2], what);
            CHECK(unw_init_remote(&cursor[0], as, t[i % 2].handle) == 0);
            check_step(&cursor[0], &t[i % 2], what);
            DESTROY(t[i % 2].handle);
        }
        unw_destroy_addr_space(as);
    }
#ifndef CORES
    for (int i = 0; i < 2; i++) {
        kill(t[i].pid, SIGKILL);
        waitpid(t[i].pid, NULL, 0);
    }
#endif
    puts("PASS: targets sharing an address space keep their own cached rows");
    return 0;
}
