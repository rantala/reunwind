/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 walk through a function whose FDE LLD left out of .eh_frame_hdr,
   inside the range of another FDE (overlapping-fdes). The enclosing FDE
   describes a different frame, so applying it would find a wrong caller.
   Check both ends of the dropped range and the enclosing rows after it.
   Link with overlapping_fdes.S and -fuse-ld=lld. The pinned libunwind
   checks only the nearest index entry and misses both ranges. Without
   section bounds reunwind must also decline the enclosing match. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <string.h>

extern void overlap_inner(void (*)(void)), overlap_call(void (*)(void));
extern const char overlap_return[], overlap_call_return[];
extern const char overlap_outer[], overlap_inner_end[], overlap_outer_end[];

static int walked;

/* overlapping_fdes.S calls this with an aligned stack. */
static void probe(void)
{
    unw_context_t context;
    unw_cursor_t cursor;
    unw_word_t ip;
    assert(unw_getcontext(&context) == 0 && unw_init_local(&cursor, &context) == 0);
    assert(unw_step(&cursor) > 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(ip == (unw_word_t)overlap_return);
    assert(unw_step(&cursor) > 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(ip == (unw_word_t)overlap_call_return);
    walked = 1;
}

int main(int argc, char **argv)
{
    int missing = argc == 2 && (!strcmp(argv[1], "--pinned") || !strcmp(argv[1], "--no-section"));
    unw_proc_info_t pi = {0};
    unw_word_t inner = (unw_word_t)overlap_inner;
    unw_word_t end = (unw_word_t)overlap_inner_end;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, inner + 4, &pi, NULL) == 0);
    assert(pi.start_ip == inner && pi.end_ip == inner + 8);
    const unw_word_t pcs[] = {inner + 8, (unw_word_t)overlap_return, end - 1, end};
    for (unsigned i = 0; i < sizeof(pcs) / sizeof(pcs[0]); ++i) {
        int rc = unw_get_proc_info_by_ip(unw_local_addr_space, pcs[i], &pi, NULL);
        if (missing) {
            assert(rc == -UNW_ENOINFO);
        } else if (pcs[i] < end) {
            assert(rc == 0 && pi.start_ip == inner && pi.end_ip == end);
        } else {
            assert(rc == 0 && pi.start_ip == (unw_word_t)overlap_outer);
            assert(pi.end_ip == (unw_word_t)overlap_outer_end);
        }
    }
    overlap_call(probe);
    assert(walked);
    return 0;
}
