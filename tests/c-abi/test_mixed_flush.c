/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* unw_flush_cache() is the one entry point that both the local and the
 * generic library export and that writes to the address space. With one of
 * them from libunwind and the other from this project, link order can hand
 * the flush a space that the other implementation created. The runner is
 * scripts/verify-mixed-flush.sh.
 *
 * Fill the whole register-state cache of a space, flush it, and check that
 * the next lookup asks for the unwind info again (`foreign-addr-space`).
 * The generic build checks a remote space and unw_local_addr_space. The
 * UNW_LOCAL_ONLY build checks the local library's space.
 *
 * argv[1] is the library that must define unw_flush_cache(), and argv[2]
 * the one that must define unw_local_addr_space. With `--local-kept` the
 * flush cannot reach the rows of local cursors, or they are never cached,
 * so only require that local walks keep working. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <libunwind.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void check_owner(const void *addr, const char *expected)
{
    Dl_info info;
    assert(dladdr(addr, &info) != 0 && info.dli_fname);
    const char *slash = strrchr(info.dli_fname, '/');
    assert(strcmp(slash ? slash + 1 : info.dli_fname, expected) == 0);
}

/* Uncached rows call the object iterator, or the space's find_proc_info()
 * accessor when another library supplies it. */
static unsigned searches;

static int count_objects(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data)
{
    ++searches;
    return dl_iterate_phdr(callback, data);
}

static __typeof__(((unw_accessors_t *)0)->find_proc_info) local_find;

static int count_find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    ++searches;
    return local_find(as, ip, pi, need, arg);
}

__attribute__((noinline)) static void walk(void)
{
    unw_context_t context;
    unw_cursor_t cursor;
    assert(unw_getcontext(&context) == 0);
    assert(unw_init_local(&cursor, &context) == 0);
    /* The second step looks up the call site. */
    assert(unw_step(&cursor) > 0);
    unw_word_t pc;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)__builtin_extract_return_addr(__builtin_return_address(0)));
    assert(unw_step(&cursor) > 0);
}

#define FOUR(x) x; x; x; x
__attribute__((noinline)) static void walk_many(void)
{
    /* 256 call sites, twice the default number of cached rows. */
    FOUR(FOUR(FOUR(FOUR(walk()))));
}

/* One call site, so that repeated calls look up the same rows. */
__attribute__((noinline)) static unsigned walk_again(void)
{
    searches = 0;
    walk();
    return searches;
}

static void check_local(int kept)
{
    unw_set_iterate_phdr_function(unw_local_addr_space, count_objects);
    unw_accessors_t *accessors = unw_get_accessors(unw_local_addr_space);
    local_find = accessors->find_proc_info;
    if (local_find)
        accessors->find_proc_info = count_find;
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    walk_many();
    walk_again();
    unsigned cached = walk_again();
    unw_flush_cache(unw_local_addr_space, 0, 0);
    unsigned flushed = walk_again();
    printf("local: %u searches cached, %u after a flush\n", cached, flushed);
    if (!kept) {
        assert(cached == 0);
        assert(flushed > 0);
    }
    unw_flush_cache(unw_local_addr_space, 0, 0);
    walk_again();
    if (!kept)
        assert(walk_again() == 0);
}

#ifndef UNW_LOCAL_ONLY
/* DWARF register numbers of the stack pointer and the return address, from
 * the psABI of each target. */
#if defined(__x86_64__)
enum { SP = 7, RA = 16 };
#elif defined(__i386__)
enum { SP = 4, RA = 8 };
#elif defined(__aarch64__)
enum { SP = 31, RA = 30 };
#elif defined(__arm__)
enum { SP = 13, RA = 14 };
#elif defined(__riscv)
enum { SP = 2, RA = 1 };
#elif defined(__s390x__)
enum { SP = 15, RA = 14 };
#elif defined(__loongarch64)
enum { SP = 3, RA = 1 };
#endif

/* The CIE sets CFA = SP + 16 and saves the return address one word below
 * it. The FDE at byte 24 covers `text` (DWARF 5 §6.4, LSB Core 5.0 §10.6). */
static unsigned char frame[48] __attribute__((aligned(8)));
static unsigned char text[1024] __attribute__((aligned(8)));
static unw_word_t stack[16];
static unw_word_t ip;
static unsigned lookups, list_reads;
static unw_dyn_info_list_t list;

static void put32(unsigned at, uint32_t value)
{
    memcpy(frame + at, &value, 4);
}

static void build_frame(void)
{
    const unsigned char cie[] = {1, 'z', 'R', 0, 1, sizeof(void *) == 8 ? 0x78 : 0x7c, RA, 1,
                                 0x1b, 0x0c, SP, 16, 0x80 | RA, 1};
    put32(0, 20);
    memcpy(frame + 8, cie, sizeof(cie));
    put32(24, 16);
    put32(28, 28);
    put32(32, (uint32_t)((uintptr_t)text - (uintptr_t)(frame + 32)));
    put32(36, sizeof(text));
}

static int find_proc_info(unw_addr_space_t as, unw_word_t addr, unw_proc_info_t *pi, int need,
                          void *arg)
{
    ++lookups;
    if (addr < (uintptr_t)text || addr >= (uintptr_t)text + sizeof(text))
        return -UNW_ENOINFO;
    /* LSB Core 5.0 §10.6.2: one sorted pair of data-relative offsets. */
    unw_word_t base = (uintptr_t)frame;
    static int32_t pair[2] __attribute__((aligned(8)));
    pair[0] = (int32_t)((uintptr_t)text - base);
    pair[1] = 24;
    unw_dyn_info_t di = {.start_ip = (uintptr_t)text, .end_ip = (uintptr_t)text + sizeof(text),
                         .format = UNW_INFO_FORMAT_REMOTE_TABLE,
                         .u.rti = {.segbase = base, .table_len = 8 / sizeof(unw_word_t),
                                   .table_data = (uintptr_t)pair}};
    extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                                  unw_proc_info_t *, int, void *);
    return UNW_OBJ(dwarf_search_unwind_table)(as, addr, &di, pi, need, arg);
}

static void put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as, (void)pi, (void)arg;
}

static int get_list(unw_addr_space_t as, unw_word_t *out, void *arg)
{
    (void)as, (void)arg;
    ++list_reads;
    *out = (uintptr_t)&list;
    return 0;
}

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as, (void)arg;
    if (write)
        return -UNW_EINVAL;
    memcpy(value, (const void *)(uintptr_t)addr, sizeof(*value));
    return 0;
}

static int access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg)
{
    (void)as, (void)arg;
    if (write)
        return -UNW_EINVAL;
    *value = reg == UNW_REG_SP ? (uintptr_t)stack : ip;
    return 0;
}

static void step_at(unw_addr_space_t as, unsigned offset)
{
    unw_cursor_t cursor;
    unw_word_t pc;
    ip = (uintptr_t)text + offset;
    assert(unw_init_remote(&cursor, as, NULL) == 0);
    assert(unw_step(&cursor) > 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(pc == stack[0]);
}

static void check_remote(void)
{
    unw_accessors_t accessors = {.find_proc_info = find_proc_info, .put_unwind_info = put_unwind_info,
                                 .get_dyn_info_list_addr = get_list, .access_mem = access_mem,
                                 .access_reg = access_reg};
    build_frame();
    for (unsigned i = 0; i < 16; ++i)
        stack[i] = (uintptr_t)text; /* no loop below looks up this caller */
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as && unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);
    /* Repeat, since each flush must be noticed and not only the first. */
    for (int round = 0; round < 2; ++round) {
        for (unsigned offset = 4; offset < sizeof(text); offset += 4)
            step_at(as, offset);
        step_at(as, 128);
        lookups = list_reads = 0;
        step_at(as, 128);
        assert(lookups == 0 && list_reads == 0);
        unw_flush_cache(as, 0, 0);
        step_at(as, 128);
        assert(lookups == 1 && list_reads == 1);
        step_at(as, 128);
        assert(lookups == 1 && list_reads == 1);
        /* Two flushes in a row need only one new lookup. */
        unw_flush_cache(as, 0, 0);
        unw_flush_cache(as, 0, 0);
        step_at(as, 128);
        assert(lookups == 2 && list_reads == 2);
        assert(unw_get_accessors(as)->access_mem == access_mem);
    }
    unw_destroy_addr_space(as);
    puts("remote: every flush reaches the cached rows");
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    assert(argc == 3 || (argc == 4 && strcmp(argv[3], "--local-kept") == 0));
    check_owner((const void *)unw_flush_cache, argv[1]);
    check_owner((const void *)&unw_local_addr_space, argv[2]);
#ifndef UNW_LOCAL_ONLY
    check_remote();
#endif
    check_local(argc == 4);
    return 0;
}
