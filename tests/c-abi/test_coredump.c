/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* libunwind-coredump.so.0 walk of both threads in a coredump_frames.c core.
   --sparse checks the omitted probe page, --initial reports only first frames,
   and a debug-file pair checks handle-owned debug images after a rename. */

#include "coredump_sparse.h"
#include <libunwind-coredump.h>
#include <stdio.h>
#include <string.h>

#include "test_alloc.h"

int main(int argc, char **argv)
{
    assert(argc == 2 || argc == 4);
    int initial = argc == 4 && !strcmp(argv[2], "--initial");
    int sparse = initial || (argc == 4 && !strcmp(argv[2], "--sparse"));
    int debug_cache = argc == 4 && !sparse;
    if (sparse) {
        uintptr_t address;
        FILE *f = fopen(argv[3], "rb");
        assert(f && fread(&address, sizeof(address), 1, f) == 1);
        fclose(f);
        check_sparse_probe(argv[1], address);
    }
    struct UCD_info *missing = NULL;
    unw_word_t debug_pc = 0;
    struct UCD_info *core = _UCD_create(argv[1]);
    assert(core);
    unw_addr_space_t as = unw_create_addr_space(&_UCD_accessors, 0);
    assert(as);
    int threads = _UCD_get_num_threads(core);
    assert(threads == 2);
    int found_leaf = 0, found_middle = 0, found_worker = 0, previous_tid = -1;
    for (int i = 0; i < threads; ++i) {
        _UCD_select_thread(core, i);
        int tid = _UCD_get_pid(core);
        assert(tid > 0 && tid != previous_tid);
        previous_tid = tid;
        printf("thread %d signal %d\n", tid, _UCD_get_cursig(core));
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, as, core) == 0);
        int rc;
        unsigned frames = 0;
        do {
            unw_word_t pc, sp, offset;
            const size_t name_len = 256;
            char *name = test_alloc(name_len);
            assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
            assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
            int named = unw_get_proc_name(&cursor, name, name_len, &offset) == 0;
            if (debug_cache && !missing && named && strcmp(name, "core_leaf") == 0) {
                /* A second name lookup needs the handle-owned debug image. */
                assert(rename(argv[2], argv[3]) == 0);
                missing = _UCD_create(argv[1]);
                debug_pc = pc;
                assert(missing);
                assert(_UCD_get_proc_name(as, pc, name, name_len, &offset, missing) == -UNW_ENOINFO);
                name[0] = 0;
                assert(_UCD_get_proc_name(as, pc, name, name_len, &offset, core) == 0);
                assert(strcmp(name, "core_leaf") == 0);
            }
            found_leaf |= named && strcmp(name, "core_leaf") == 0;
            found_middle |= named && strcmp(name, "core_middle") == 0;
            found_worker |= named && strcmp(name, "worker") == 0;
            free(name);
            printf("%#lx %#lx signal=%d\n", (unsigned long)pc, (unsigned long)sp,
                   unw_is_signal_frame(&cursor));
            assert(++frames < 64);
            rc = initial ? 0 : unw_step(&cursor);
        } while (rc > 0);
#if !defined(__FreeBSD__) || !defined(__riscv)
        /* On FreeBSD riscv64, neither _start nor thread_start has CFI that ends the walk.
           Both leave a stale return address in ra, so the last step can fail. */
        assert(rc == 0);
#endif
    }
    assert(initial || (found_leaf && found_middle && found_worker));
    if (debug_cache) {
        const size_t name_len = 256;
        char *name = test_alloc(name_len);
        unw_word_t off;
        assert(missing && rename(argv[3], argv[2]) == 0);
        assert(_UCD_get_proc_name(as, debug_pc, name, name_len, &off, missing) == -UNW_ENOINFO);
        _UCD_destroy(missing);
        struct UCD_info *fresh = _UCD_create(argv[1]);
        assert(fresh && _UCD_get_proc_name(as, debug_pc, name, name_len, &off, fresh) == 0);
        assert(strcmp(name, "core_leaf") == 0);
        free(name);
        _UCD_destroy(fresh);
    }
    _UCD_destroy(core);
    unw_destroy_addr_space(as);
}
