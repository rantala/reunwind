/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* The ptrace(2) requests that the companion tests share between Linux and FreeBSD. */
#ifndef TEST_PTRACE_H
#define TEST_PTRACE_H

#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/uio.h>

/* Transfer a register set of the stopped process. */
static inline int ptrace_regset(int write, pid_t pid, int note, struct iovec *io)
{
#ifdef __FreeBSD__
    return ptrace(write ? PT_SETREGSET : PT_GETREGSET, pid, (caddr_t)io, note);
#else
    return (int)ptrace(write ? PTRACE_SETREGSET : PTRACE_GETREGSET, pid, (void *)(long)note, io);
#endif
}

#ifdef __FreeBSD__
#define PTRACE_TRACEME PT_TRACE_ME
#define PTRACE_CONT PT_CONTINUE
#define PTRACE_DETACH PT_DETACH
/* A traced process already dies with its tracer (kern.kill_on_debugger_exit). */
#define PTRACE_SETOPTIONS (-1)
#define PTRACE_O_EXITKILL 0

static inline long linux_ptrace(int request, pid_t pid, void *addr, void *data)
{
    (void)addr;
    if (request == PTRACE_SETOPTIONS)
        return 0;
    /* Address 1 continues where the process stopped. */
    return ptrace(request, pid, (caddr_t)1, (int)(intptr_t)data);
}
#define ptrace linux_ptrace
#endif

#endif
