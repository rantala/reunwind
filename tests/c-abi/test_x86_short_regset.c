/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* i386 libunwind-ptrace.so.0 fixture with an interposed ptrace(2) and no
   tracee. Inject a short successful GETREGSET from the Linux ptrace(2) ABI
   and count kernel write requests: a one-byte-short FXSAVE response rejects
   XMM0 and ST0 writes without a SETREGSET, and a complete one is written. */
#define _GNU_SOURCE
#include <assert.h>
#include <elf.h>
#include <libunwind-ptrace.h>
#include <stdarg.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>

static int reads, writes;
static size_t length;

long ptrace(enum __ptrace_request request, ...)
{
    va_list ap;
    va_start(ap, request);
    (void)va_arg(ap, int);
    assert(va_arg(ap, unsigned long) == NT_PRXFPREG);
    struct iovec *io = va_arg(ap, struct iovec *);
    va_end(ap);
    if (request == PTRACE_GETREGSET) {
        ++reads;
        assert(io->iov_len >= length);
        io->iov_len = length;
    } else {
        assert(request == PTRACE_SETREGSET);
        ++writes;
    }
    return 0;
}

int main(void)
{
    void *ui = _UPT_create(1);
    assert(ui);
    unw_fpreg_t value = {.val128 = {{0}}};
    length = sizeof(struct user_fpxregs_struct) - 1;
    assert(_UPT_access_fpreg(NULL, UNW_X86_XMM0, &value, 1, ui) == -UNW_EBADREG);
    assert(_UPT_access_fpreg(NULL, UNW_X86_ST0, &value, 1, ui) == -UNW_EBADREG);
    assert(reads == 2 && !writes);
    ++length;
    assert(!_UPT_access_fpreg(NULL, UNW_X86_XMM0, &value, 1, ui));
    assert(reads == 3 && writes == 1);
    _UPT_destroy(ui);
    return 0;
}
