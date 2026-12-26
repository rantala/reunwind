/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Capture a Linux signal frame for the LoongArch64 cursor replay test. */
#define _GNU_SOURCE
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

static void capture(int signo, siginfo_t *info, void *context)
{
    const ucontext_t *uc = context;
    const void *entry_sp = __builtin_dwarf_cfa();
    const void *restorer = __builtin_extract_return_addr(__builtin_return_address(0));
    if (signo != SIGUSR1 || entry_sp != (const void *)info)
        _exit(1);

    struct {
        uint64_t pc, gprs[32]; /* Independent oracle from the handler's ucontext. */
        uint32_t trampoline[2];
        unsigned char frame[sizeof(siginfo_t) + sizeof(ucontext_t)];
    } snapshot = { .pc = uc->uc_mcontext.__pc };
    memcpy(snapshot.gprs, uc->uc_mcontext.__gregs, sizeof(snapshot.gprs));
    memcpy(snapshot.trampoline, restorer, sizeof(snapshot.trampoline));

    /* Keep the original displacement from entry SP. Only the integer state
       is needed for replay, so the rest of the snapshot can stay zero. */
    uintptr_t offset = (uintptr_t)&uc->uc_mcontext - (uintptr_t)entry_sp;
    size_t size = offsetof(mcontext_t, __gregs) + sizeof(snapshot.gprs);
    if (offset > sizeof(snapshot.frame) - size)
        _exit(1);
    memcpy(snapshot.frame + offset, &uc->uc_mcontext, size);
    if (write(STDOUT_FILENO, &snapshot, sizeof(snapshot)) != sizeof(snapshot))
        _exit(1);
}

int main(void)
{
    struct sigaction action = { .sa_sigaction = capture, .sa_flags = SA_SIGINFO };
    sigemptyset(&action.sa_mask);
    return sigaction(SIGUSR1, &action, NULL) != 0 || raise(SIGUSR1) != 0;
}
