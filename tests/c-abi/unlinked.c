/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Shared object unlinked by test_sigprof.c and test_aarch64_phdr.c before lookup.
 * Compiled without a frame pointer so the caller needs this DSO's CFI. */
void call_from_unlinked(void (*check)(void *))
{
    check(__builtin_return_address(0));
}
