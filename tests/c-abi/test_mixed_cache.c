/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Mixed local/generic library pairs on native AArch64 under QEMU:
 * unw_local_addr_space and unw_flush_cache can bind to different DSOs
 * (and, in a mixed install, to different implementations with
 * incompatible private address-space layouts). The verifier runs the
 * fixture with libunwind's generic library beside the Rust local library
 * in both link orders, with the Rust generic library on libunwind's local
 * base linked generic-first, and on both matched pairs in both orders.
 *
 * - The Rust local setter rejects libunwind's generic local space
 *   (foreign-addr-space). List callbacks on a remote space expose the
 *   lost local-first flush and verify the generic owner's flush.
 * - With a libunwind base, the Rust generic library searches a host
 *   table and a supplied range on a remote space it created.
 * - unw_get_proc_info_by_ip() and unw_get_proc_name_by_ip() on the local
 *   space find main. A Rust generic library on libunwind's local base
 *   forwards its local accessors with libunwind's own local space, also
 *   before anything else has initialized libunwind.
 *
 * The harness passes the expected defining DSO basenames for the flush
 * entry point and the local-space variable so a run whose symbols
 * happened to bind the other way fails instead of passing vacuously.
 * Cache semantics themselves are covered by test_native_cache.c on
 * matched pairs. */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <libunwind.h>
#include <stdint.h>
#include <string.h>

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static void check_owner(const void *addr, const char *expected)
{
    Dl_info info;
    assert(dladdr(addr, &info) != 0 && info.dli_fname);
    assert(strcmp(base_name(info.dli_fname), expected) == 0);
}

__attribute__((noinline)) static void step_once(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    unw_word_t pc;

    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(pc == (unw_word_t)__builtin_return_address(0));
}

/* AArch64 local and generic exports from the GNU/Linux ABI baseline. */
extern int _ULaarch64_set_cache_size(unw_addr_space_t, size_t, int);
extern int _Uaarch64_dwarf_search_unwind_table(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                               unw_proc_info_t *, int, void *);

static unw_dyn_info_list_t list;
static unsigned queries;

static int get_list(unw_addr_space_t as, unw_word_t *out, void *arg)
{
    (void)as;
    (void)arg;
    ++queries;
    *out = (uintptr_t)&list;
    return 0;
}

static int read_word(unw_addr_space_t as, unw_word_t addr, unw_word_t *out, int write, void *arg)
{
    (void)as;
    (void)arg;
    if (write)
        return -UNW_EINVAL;
    memcpy(out, (const void *)(uintptr_t)addr, sizeof(*out));
    return 0;
}

static int no_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    (void)as;
    (void)ip;
    (void)pi;
    (void)need;
    (void)arg;
    return -UNW_ENOINFO;
}

/* The generic library owns this remote space. Count list address fetches
 * to distinguish an actual flush from the local-first no-op tracked in
 * TODO.md. The owner's own flush provides a positive control. */
static void check_foreign_cache(int local_first)
{
    check_owner((const void *)_ULaarch64_set_cache_size, "libunwind.so.11");
    assert(_ULaarch64_set_cache_size(unw_local_addr_space, 64, 0) == -UNW_EINVAL);
    unw_accessors_t acc = {.access_mem = read_word, .find_proc_info = no_info,
                           .get_dyn_info_list_addr = get_list};
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as && unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);
    unw_proc_info_t pi;
    for (int i = 0; i < 2; ++i)
        assert(unw_get_proc_info_by_ip(as, 0x1000, &pi, NULL) == -UNW_ENOINFO);
    assert(queries == 1);
    unw_flush_cache(as, 0, 0);
    assert(unw_get_proc_info_by_ip(as, 0x1000, &pi, NULL) == -UNW_ENOINFO);
    assert(queries == (local_first ? 1u : 2u));
    void *owner = dlopen("libunwind-aarch64.so.11", RTLD_NOW | RTLD_NOLOAD);
    assert(owner);
    __typeof__(&unw_flush_cache) flush = dlsym(owner, "_Uaarch64_flush_cache");
    check_owner((const void *)flush, "libunwind-aarch64.so.11");
    flush(as, 0, 0);
    assert(unw_get_proc_info_by_ip(as, 0x1000, &pi, NULL) == -UNW_ENOINFO);
    assert(queries == (local_first ? 2u : 3u));
    unw_destroy_addr_space(as);
    assert(dlclose(owner) == 0);
}

/* LSB Core 5.0 §§10.5–10.6 and DWARF 5 §6.4. A single data-relative
 * index pair points at the FDE at +20. Its pcrel/sdata4 address is
 * relative to the field at +28. Return column x30 (AADWARF64 §4.3). */
static void check_remote_tables(void)
{
    static const unsigned char frame[] __attribute__((aligned(8))) = {
        16,0,0,0, 0,0,0,0, 1,'z','R',0, 1,0x78,30,1, 0x1b,0x0c,31,16,
        16,0,0,0, 24,0,0,0, 0x24,0,0,0, 16,0,0,0, 0,0,0,0,
        0,0,0,0, 0,0,0,0,
    };
    unw_word_t base = (uintptr_t)frame, ip = base + 64;
    const int32_t offsets[] = {64, 20};
    unw_word_t pair;
    memcpy(&pair, offsets, sizeof(pair));
    unw_dyn_info_t di = {.start_ip = ip, .end_ip = ip + 16, .format = UNW_INFO_FORMAT_TABLE,
                         .u.ti = {.segbase = base, .table_len = 1, .table_data = &pair}};
    unw_accessors_t acc = {.access_mem = read_word};
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    unw_proc_info_t pi = {0};
    assert(_Uaarch64_dwarf_search_unwind_table(as, ip, &di, &pi, 1, NULL) == 0);
    assert(pi.start_ip == ip && pi.end_ip == ip + 16 && pi.unwind_info == frame + 20);
    memset(&pi, 0, sizeof(pi));
    assert(unw_get_proc_info_in_range(ip, ip + 16, base, sizeof(frame), 0, 0,
                                      as, ip, &pi, 1, NULL) == 0);
    assert(pi.start_ip == ip && pi.end_ip == ip + 16 && pi.unwind_info == frame + 20);
    unw_destroy_addr_space(as);
}

/* The by-IP entry points bind to the generic library. A Rust generic
 * library on libunwind's local base forwards its local accessors with
 * libunwind's own local space (foreign-addr-space). */
int main(int argc, char **argv);
static void check_by_ip(void)
{
    unw_proc_info_t pi;
    unw_word_t ip = (unw_word_t)(uintptr_t)&main;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &pi, NULL) == 0);
    assert(pi.start_ip <= ip && ip < pi.end_ip);
    char name[16];
    unw_word_t off = 1;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, sizeof(name), &off,
                                   NULL) == 0);
    assert(off == 0 && strcmp(name, "main") == 0);
}

int main(int argc, char **argv)
{
    if (argc == 3 || argc == 4) {
        check_owner((const void *)unw_flush_cache, argv[1]);
        check_owner((const void *)&unw_local_addr_space, argv[2]);
    } else {
        assert(argc == 1);
    }

    /* libunwind fills in its local accessor table on first use. */
    if (argc == 4 && strcmp(argv[3], "rust-generic") == 0)
        check_by_ip();
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    step_once();
    assert(unw_set_cache_size(unw_local_addr_space, 64, 0) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    step_once();

    check_by_ip();
    if (argc == 4) {
        if (strcmp(argv[3], "rust-local") == 0)
            check_foreign_cache(strcmp(argv[1], "libunwind.so.11") == 0);
        else {
            assert(strcmp(argv[3], "rust-generic") == 0);
            check_remote_tables();
        }
    }
    return 0;
}
