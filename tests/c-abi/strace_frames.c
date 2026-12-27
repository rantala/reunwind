/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* DEVIATION: companion-cache-per-handle
 *
 * The traced program of verify-strace.sh. Two processes take turns to call
 * getppid(2) below frames that have the same addresses and different sizes.
 *
 *   strace_frames exec ROUNDS PROGRAM_A PROGRAM_B   non-PIE builds
 *   strace_frames plugin ROUNDS PLUGIN_A PLUGIN_B   fork, then dlopen. The children
 *                                                   inherit one memory layout.
 * Build with FRAME, and with -shared -DPLUGIN for a plugin.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef FRAME
#define FRAME 24
#endif
#define STR2(x) #x
#define STR(x) STR2(x)

/* A name that needs several rounds of -UNW_ENOMEM from strace's 40-byte buffer. */
#define NAME10(x) x##_long_name
#define NAME(x) NAME10(x##_long_name_long_name_long_name_long_name_long_name_long_name_long_name)

/* Fixed-length sub and add of $imm32 keep both builds' addresses equal. */
#define SUB_RSP ".byte 0x48, 0x81, 0xec\n.long " STR(FRAME) "\n.cfi_adjust_cfa_offset " STR(FRAME) "\n"
#define ADD_RSP ".byte 0x48, 0x81, 0xc4\n.long " STR(FRAME) "\n.cfi_adjust_cfa_offset -" STR(FRAME) "\n"
#define FUNCTION(name, body) \
    ".type " name ", @function\n" name ":\n.cfi_startproc\n" SUB_RSP body ADD_RSP \
    "ret\n.cfi_endproc\n.size " name ", .-" name "\n"

#define LEAF STR(NAME(frame_leaf))
__asm__(".text\n.balign 64\n"
        FUNCTION(LEAF, "movl $110, %eax\nsyscall\n") /* getppid, asm/unistd_64.h */
        FUNCTION("frame_middle", "call " LEAF "\n")
        ".globl frame_outer\n"
        FUNCTION("frame_outer", "call frame_middle\n"));

#ifndef PLUGIN
void frame_outer(void);

static void take_turns(int rounds, int in, int out, void (*call)(void)) {
    char byte;
    for (int i = 0; i < rounds; i++) {
        if (read(in, &byte, 1) != 1) _exit(2);
        call();
        /* The peer may have finished its rounds. */
        if (write(out, "x", 1) != 1) _exit(2);
    }
}

int main(int argc, char **argv) {
    int pipes[2][2], failed = 0;
    if (argc == 5 && !strcmp(argv[1], "child")) {
        take_turns(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), frame_outer);
        return 0;
    }
    if (argc != 5 || pipe(pipes[0]) || pipe(pipes[1])) return 2;
    int plugin = !strcmp(argv[1], "plugin"), ready[2];
    if (pipe(ready)) return 2;
    for (int i = 0; i < 2; i++) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid) continue;
        if (plugin) {
            void *handle = dlopen(argv[3 + i], RTLD_NOW);
            void (*call)(void);
            *(void **)&call = handle ? dlsym(handle, "frame_outer") : NULL;
            if (!call || write(ready[1], "x", 1) != 1) _exit(2);
            take_turns(atoi(argv[2]), pipes[i][0], pipes[!i][1], call);
            _exit(0);
        }
        char in[16], out[16];
        snprintf(in, sizeof(in), "%d", pipes[i][0]);
        snprintf(out, sizeof(out), "%d", pipes[!i][1]);
        execl(argv[3 + i], argv[3 + i], "child", argv[2], in, out, (char *)NULL);
        _exit(127);
    }
    /* Start the turns when both plugins are mapped. The children of exec map
       their libraries during the first rounds. */
    char byte;
    for (int i = 0; plugin && i < 2; i++)
        if (read(ready[0], &byte, 1) != 1) return 2;
    if (write(pipes[0][1], "x", 1) != 1) return 2;
    for (int i = 0, status; i < 2; i++)
        failed |= wait(&status) < 0 || status != 0;
    return failed;
}
#endif
