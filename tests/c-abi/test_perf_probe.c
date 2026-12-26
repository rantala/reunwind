/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Clean-room compile/link probe exercising the exact C API surface used by
 * Linux perf's remote x86_64 unwinder (util/libunwind-arch/libunwind-x86_64.c). */

#include <assert.h>
#include <libunwind-x86_64.h>
#include <stddef.h>
#include <stdio.h>

extern int UNW_OBJ(dwarf_search_unwind_table)(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_dyn_info_t *di,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg
);

static int stub_find_proc_info(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg
) {
    (void)as;
    (void)ip;
    (void)pi;
    (void)need_unwind_info;
    (void)arg;
    return -UNW_ENOINFO;
}

static void stub_put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg) {
    (void)as;
    (void)pi;
    (void)arg;
}

static int stub_get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *dil_addr, void *arg) {
    (void)as;
    (void)dil_addr;
    (void)arg;
    return -UNW_ENOINFO;
}

static int stub_access_mem(
    unw_addr_space_t as,
    unw_word_t addr,
    unw_word_t *valp,
    int write,
    void *arg
) {
    (void)as;
    (void)addr;
    (void)valp;
    (void)write;
    (void)arg;
    return -UNW_EINVAL;
}

static int stub_access_reg(
    unw_addr_space_t as,
    unw_regnum_t regnum,
    unw_word_t *valp,
    int write,
    void *arg
) {
    (void)as;
    (void)regnum;
    (void)valp;
    (void)write;
    (void)arg;
    return -UNW_EINVAL;
}

static int stub_access_fpreg(
    unw_addr_space_t as,
    unw_regnum_t regnum,
    unw_fpreg_t *valp,
    int write,
    void *arg
) {
    (void)as;
    (void)regnum;
    (void)valp;
    (void)write;
    (void)arg;
    return -UNW_EINVAL;
}

static int stub_resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg) {
    (void)as;
    (void)cursor;
    (void)arg;
    return -UNW_EINVAL;
}

static int stub_get_proc_name(
    unw_addr_space_t as,
    unw_word_t addr,
    char *bufp,
    size_t buf_len,
    unw_word_t *offp,
    void *arg
) {
    (void)as;
    (void)addr;
    (void)bufp;
    (void)buf_len;
    (void)offp;
    (void)arg;
    return -UNW_ENOINFO;
}

int main(void) {
    static unw_accessors_t acc = {
        .find_proc_info = stub_find_proc_info,
        .put_unwind_info = stub_put_unwind_info,
        .get_dyn_info_list_addr = stub_get_dyn_info_list_addr,
        .access_mem = stub_access_mem,
        .access_reg = stub_access_reg,
        .access_fpreg = stub_access_fpreg,
        .resume = stub_resume,
        .get_proc_name = stub_get_proc_name,
    };

    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    unw_cursor_t cursor;
    unw_dyn_info_t di = {
        .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .start_ip = 0,
        .end_ip = 0,
        .u = {
            .rti = {
                .segbase = 0,
                .table_data = 0,
                .table_len = 0,
            },
        },
    };
    unw_proc_info_t pi;
    unw_word_t ip = 0;

    if (as != NULL) {
        (void)unw_set_caching_policy(as, UNW_CACHE_GLOBAL);
        (void)unw_init_remote(&cursor, as, NULL);
        (void)unw_step(&cursor);
        (void)unw_get_reg(&cursor, UNW_REG_IP, &ip);
        (void)unw_is_signal_frame(&cursor);
        (void)UNW_OBJ(dwarf_search_unwind_table)(as, 0, &di, &pi, 1, NULL);
        unw_flush_cache(as, 0, 0);
        unw_destroy_addr_space(as);
    } else {
        /* Phase 0 stub path: still ensure every perf-required symbol resolves and links. */
        assert(UNW_OBJ(dwarf_search_unwind_table)(NULL, 0, &di, &pi, 1, NULL) == -UNW_ENOINFO);
        assert(unw_init_remote(&cursor, NULL, NULL) == -UNW_EINVAL);
        assert(unw_step(&cursor) == -UNW_EINVAL);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == -UNW_EBADREG);
        assert(unw_is_signal_frame(&cursor) == 0);
        assert(unw_strerror(-UNW_ENOINFO) != NULL);
        unw_flush_cache(NULL, 0, 0);
        unw_destroy_addr_space(NULL);
    }

    printf("PASS: Linux perf x86_64 remote API probe\n");
    return 0;
}
