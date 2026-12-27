<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-setjmp-cabi

Build `libunwind-setjmp.so.0` and its static archive for x86-64, AArch64,
RV64 LP64D, Armv7 hard-float, i386, s390x and LoongArch64 Linux and for
FreeBSD amd64, arm64, riscv64 and armv7. Programs include `<setjmp.h>` and link with
`pkg-config --libs libunwind-setjmp` from the staged pkg-config directory.

What the library does depends on the C library. libunwind has the same split.

- **glibc:** the library defines no jump functions, so programs use the ones
  in glibc. glibc encrypts the stack pointer and the return address in
  `jmp_buf`, and its `pthread_cleanup_push` relies on its own `sigsetjmp`.
  The library exists so that programs linked with `-lunwind-setjmp` still
  start. It exports the symbols in libunwind's ABI baseline and nothing else.
- **musl on x86-64:** the library defines `longjmp`, `_longjmp` and
  `siglongjmp`. `setjmp` and `sigsetjmp` come from musl.
- **FreeBSD amd64:** as on x86-64 musl, but with FreeBSD's own functions for
  `setjmp`, `_setjmp` and `sigsetjmp`.
- **FreeBSD arm64, riscv64 and armv7:** the library also defines `setjmp`,
  `_setjmp` and `sigsetjmp`, which fill in the same buffers as those in
  FreeBSD's libc. In `libc.a` they share object files with `longjmp`, so a
  static program could not take only one of them from there.
- **musl on other targets:** as with glibc, programs use the C library's
  functions.

## Jumps on musl and FreeBSD

`longjmp` unwinds the calling thread until it finds the frame that called
`setjmp`. It then loads the registers from the buffer. If it does not find
the frame, for example because that function has returned, it calls `abort`
instead of continuing on a stale stack. As in libunwind, all frames in
between need unwind information. Build C code with
`-fasynchronous-unwind-tables`, add `-Wl,--eh-frame-hdr` when linking with
`musl-gcc`, which does not do so itself, and build this library in
release mode with Rust 1.88, or for FreeBSD, using `RUSTFLAGS=-Cforce-unwind-tables=yes`.

On FreeBSD, `longjmp` first calls `longjmperror`, which programs can define,
as longjmp(3) specifies. Its buffers on arm64, riscv64 and armv7 record which
function filled them in. As in libc, `longjmp` accepts only a buffer from
`setjmp`, and `_longjmp` only one from `_setjmp`.

`_longjmp` keeps the signal mask. `longjmp` keeps it on musl and restores it on
FreeBSD, as the C libraries do. `siglongjmp` restores the mask
if the call to `sigsetjmp` saved it. Jumps out of signal handlers work, also
from an alternate signal stack.

Put `-lunwind-setjmp` before the C library when linking, which is what
compiler drivers do. A static program needs
`libunwind-setjmp.a libunwind.a` in this order.

## Verification

[verify-freebsd.sh](../../scripts/verify-freebsd.sh) runs the FreeBSD tests.

`scripts/verify-setjmp.sh` checks the SONAME, exports, direct dependencies
and ABI baseline, then runs [test_setjmp.c](../../tests/c-abi/test_setjmp.c)
and upstream's `test-setjmp.c` with the shared and static libraries. Set
`SETJMP_TARGET` to a Rust target triple, `CC` to its C compiler and
`SETJMP_RUNNER` to an emulator for other targets. On
`x86_64-unknown-linux-musl` the test also requires that the jump functions
come from this library.
