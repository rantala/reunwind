/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* i386 libunwind-ptrace.so.0 fixture with an interposed ptrace(2) and no
   tracee. Inject a short successful GETREGSET from the Linux ptrace(2) ABI
   and count kernel write requests: a one-byte-short FXSAVE response rejects
   XMM0 and ST0 writes without a SETREGSET, and a complete one is written.
   ST0 uses NT_PRFPREG only when the kernel lacks NT_PRXFPREG, and only at
   its i386 size. */
#define _GNU_SOURCE
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <libunwind-ptrace.h>
#include <stdarg.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>

static int reads, writes;
static size_t length, legacy_length;
static int xfp_error; /* errno of an NT_PRXFPREG read */

long ptrace(enum __ptrace_request request, ...)
{
    va_list ap;
    va_start(ap, request);
    (void)va_arg(ap, int);
    unsigned long note = va_arg(ap, unsigned long);
    assert(note == NT_PRXFPREG || note == NT_PRFPREG);
    struct iovec *io = va_arg(ap, struct iovec *);
    va_end(ap);
    size_t size = note == NT_PRFPREG ? legacy_length : length;
    if (request == PTRACE_GETREGSET) {
        ++reads;
        if (note == NT_PRXFPREG && xfp_error) {
            errno = xfp_error;
            return -1;
        }
        assert(io->iov_len >= size);
        io->iov_len = size;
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

    /* A transient failure must not reach the legacy write, which rebuilds FOP. */
    legacy_length = sizeof(struct user_fpregs_struct);
    xfp_error = ESRCH;
    assert(_UPT_access_fpreg(NULL, UNW_X86_ST0, &value, 1, ui) == -UNW_EBADREG);
    assert(reads == 4 && writes == 1);
    /* Linux regset.c: no such note, or no FXSR. */
    const int unavailable[] = {EINVAL, ENODEV};
    for (int i = 0; i < 2; ++i) {
        xfp_error = unavailable[i];
        assert(!_UPT_access_fpreg(NULL, UNW_X86_ST0, &value, 1, ui));
        assert(!_UPT_access_fpreg(NULL, UNW_X86_ST0, &value, 0, ui));
        assert(writes == i + 2);
    }
    /* After an exec, an x86-64 tracee has a 512-byte NT_PRFPREG. */
    legacy_length = sizeof(struct user_fpxregs_struct);
    for (int write = 0; write < 2; ++write)
        assert(_UPT_access_fpreg(NULL, UNW_X86_ST0, &value, write, ui) == -UNW_EBADREG);
    assert(writes == 3);
    _UPT_destroy(ui);
    return 0;
}
