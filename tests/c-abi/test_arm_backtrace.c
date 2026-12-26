/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* libgcc backtrace fixture for the local libunwind on native armhf, linked shared
   (libunwind.so.11) and static (libunwind.a). It gives _Unwind_Backtrace a
   virtual caller at a PC inside a linked EHABI entry that names the hidden Rust
   abort-runtime personality stub. The arguments are the image's _ULarm_step
   address and that PC. The backtrace must visit the frame and then stop with
   _URC_FAILURE, without triggering a panic trap. */

#include <assert.h>
#include <libunwind.h>
#include <stdint.h>
#include <stdlib.h>
#include <unwind.h>

/* Give libgcc a deterministic sample in an actual Rust EHABI entry.
   The virtual caller's LR is the supplied PC (r2). Keep our own return
   address in a separate pair so the real call can return normally.
   EHABI32, Arm-defined frame unwinding instructions. */
extern _Unwind_Reason_Code sample(_Unwind_Trace_Fn, void *, uintptr_t);
asm(".arm\n"
    ".global sample\n"
    ".type sample,%function\n"
    "sample:\n"
    ".fnstart\n"
    "push {r4,lr}\n"
    ".save {r4,lr}\n"
    "push {r1,r2}\n"
    "bl _Unwind_Backtrace\n"
    "add sp,sp,#8\n"
    "pop {r4,pc}\n"
    ".fnend\n");

static _Unwind_Reason_Code trace(struct _Unwind_Context *context, void *arg)
{
    uintptr_t *expected = arg;
    static int frames;
    if (++frames == 2) {
        assert(_Unwind_GetIP(context) == *expected);
        *expected = 0;
    }
    assert(frames <= 2);
    return _URC_NO_REASON;
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    /* The driver already selected a return PC inside the EXIDX range.
       Relocate it using a symbol in the same image. */
    uintptr_t pc = (uintptr_t)unw_step - strtoul(argv[1], NULL, 16)
                   + strtoul(argv[2], NULL, 16);
    assert(sample(trace, &pc, pc) == _URC_FAILURE);
    assert(pc == 0);
    return 0;
}
