/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Standalone fixture for the generic x86-64 library: link only
 * libunwind-x86_64.a. The application supplies the registration
 * list (libunwind-dynamic.h), with no local library to forward names to.
 * The shared build runs against the matched local library and, with
 * `--pinned-local`, against libunwind's local library.
 *
 * - A completed version-0 registration stays visible at odd and even
 *   generations, both to unw_get_proc_name_by_ip() and to the generic
 *   library's own list walk through unw_get_proc_info_by_ip().
 * - With version 1, an even generation is visible and an odd generation
 *   still reads as an update in progress (-UNW_ENOINFO). With
 *   `--pinned-local` the forwarded name lookup accepts it, while the
 *   generic walk still fails.
 * - An empty list yields -UNW_ENOINFO.
 * - A version-0 cancel finishes on the first name read, leaving the
 *   generation unchanged. Neither the name nor the offset may escape.
 *   A second test races the reader with repeated cancel and reuse.
 * - The same cancel during a table search returns no procedure from the
 *   reused table. A step across it leaves no cached row behind, and a
 *   registration that pauses before linking its entry is used once it
 *   completes (`dyn-registration-flushes-cache`).
 * - With `--pinned-local` the local library supplies its own name walker.
 *   Skip the races and check that the Rust generic initializer rejects
 *   libunwind's local address space (`foreign-addr-space`). */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static unw_dyn_info_list_t list;

unw_word_t _U_dyn_info_list_addr(void)
{
    return (unw_word_t)(uintptr_t)&list;
}

static const char race_text[] = "standalone";
static char race_name[sizeof(race_text)];
static unw_dyn_info_t race_entry;
static int race_done;
static int unlink_on_probe;

/* DWARF 5 §6.4, LSB Core 5.0 §10.5-10.6 and AMD64 psABI §3.6.2. The CIE
 * sets CFA = RSP + 8 (byte 19) and RIP at CFA - 8. The FDE at byte 20 has a
 * pcrel/sdata4 address at byte 28 and its length at byte 32. */
static const unsigned char cfi_template[] = {
    16,0,0,0, 0,0,0,0, 1,'z','R',0, 1,0x78,16,1, 0x1b,0x0c,7,8,
    16,0,0,0, 24,0,0,0, 0,0,0,0, 0x50,0,0,0, 0,0x90,1,0,
};
static struct {
    unsigned char frame[sizeof(cfi_template)];
    int32_t index[2]; /* Function and FDE, relative to frame. */
} table __attribute__((aligned(8)));
static int unlink_on_table;

/* Finish a version-0 cancel on the first name or table probe, and reuse the
 * storage. The generation already advanced before lookup, so only checking
 * the link catches it. */
ssize_t process_vm_readv(pid_t pid, const struct iovec *local, unsigned long nlocal,
                         const struct iovec *remote, unsigned long nremote,
                         unsigned long flags)
{
    if (unlink_on_probe && nremote && remote[0].iov_base == race_name) {
        unlink_on_probe = 0;
        list.first = NULL;
        memset(race_name, 'X', sizeof(race_name) - 1);
    }
    if (unlink_on_table && nremote && remote[0].iov_base == table.index) {
        unlink_on_table = 0;
        list.first = NULL;
        table.frame[32] = 0x20;
    }
    /* process_vm_readv(2) with the original arguments. */
    return syscall(SYS_process_vm_readv, pid, local, nlocal, remote, nremote, flags);
}

static void pause_briefly(void)
{
    struct timespec delay = {.tv_nsec = 20000};
    nanosleep(&delay, NULL);
}

/* Cancel the registration, free and reuse its name storage, then
 * register it again, in the version-0 writer order: advance the
 * generation, then change the links (libunwind-dynamic.h). */
static void *cancel_and_reuse(void *arg)
{
    (void)arg;
    volatile char *name = race_name;
    while (!__atomic_load_n(&race_done, __ATOMIC_ACQUIRE)) {
        pause_briefly();
        __atomic_add_fetch(&list.generation, 1, __ATOMIC_SEQ_CST);
        pause_briefly(); /* preempted before unlink */
        __atomic_store_n(&list.first, NULL, __ATOMIC_SEQ_CST);
        for (size_t i = 0; i + 1 < sizeof(race_name); ++i)
            name[i] = 'X';
        pause_briefly();
        for (size_t i = 0; i + 1 < sizeof(race_name); ++i)
            name[i] = race_text[i];
        __atomic_add_fetch(&list.generation, 1, __ATOMIC_SEQ_CST);
        __atomic_store_n(&list.first, &race_entry, __ATOMIC_SEQ_CST);
    }
    return NULL;
}

/* A name copied while another thread cancels the registration and
 * reuses its storage is discarded: every successful lookup returns the
 * registered name. */
static void check_cancel_during_copy(void)
{
    memcpy(race_name, race_text, sizeof(race_text));
    race_entry = (unw_dyn_info_t){
        .start_ip = 0x20000, .end_ip = 0x20100,
        .format = UNW_INFO_FORMAT_DYNAMIC,
        .u.pi.name_ptr = (unw_word_t)(uintptr_t)race_name,
    };
    list.version = 0;
    list.generation = 1;
    list.first = &race_entry;
    unlink_on_probe = 1;
    char buf[sizeof(race_text)];
    unw_word_t off = 99;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, race_entry.start_ip + 3,
                                   buf, sizeof(buf), &off, NULL) == -UNW_ENOINFO);
    assert(!unlink_on_probe && !buf[0] && off == 99);

    memcpy(race_name, race_text, sizeof(race_text));
    list.generation = 2;
    list.first = &race_entry;
    pthread_t writer;
    assert(pthread_create(&writer, NULL, cancel_and_reuse, NULL) == 0);
    for (int i = 0; i < 2000; ++i) {
        char out[sizeof(race_text)];
        int rc = unw_get_proc_name_by_ip(unw_local_addr_space,
                                         race_entry.start_ip, out, sizeof(out),
                                         NULL, NULL);
        assert(rc == -UNW_ENOINFO || (rc == 0 && strcmp(out, race_text) == 0));
    }
    __atomic_store_n(&race_done, 1, __ATOMIC_RELEASE);
    assert(pthread_join(writer, NULL) == 0);
    list.first = NULL;
}

/* Register a table for `code` with the given CFA offset from RSP. */
static void set_table(unw_dyn_info_t *entry, const void *code, unsigned char cfa)
{
    memcpy(table.frame, cfi_template, sizeof(cfi_template));
    table.frame[19] = cfa;
    int32_t pcrel = (int32_t)((intptr_t)code - (intptr_t)(table.frame + 28));
    memcpy(table.frame + 28, &pcrel, sizeof(pcrel));
    table.index[0] = (int32_t)((intptr_t)code - (intptr_t)table.frame);
    table.index[1] = 20;
    *entry = (unw_dyn_info_t){
        .start_ip = (uintptr_t)code, .end_ip = (uintptr_t)code + 0x50,
        .format = UNW_INFO_FORMAT_TABLE,
        .u.ti = {.segbase = (uintptr_t)table.frame, .table_len = 1,
                 .table_data = (unw_word_t *)table.index},
    };
}

/* The caller PC after one step from the first instruction of `code`, or zero
 * without a caller. RSP points at the words 0x1111 and 0x2222. */
static unw_word_t step_from(const void *code)
{
    static unw_word_t stack[] = {0x1111, 0x2222};
    unw_context_t ctx;
    assert(getcontext(&ctx) == 0);
    ctx.uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)code;
    ctx.uc_mcontext.gregs[REG_RSP] = (greg_t)(uintptr_t)stack;
    ctx.uc_mcontext.gregs[REG_RBP] = 0;
    unw_cursor_t cursor;
    assert(unw_init_local2(&cursor, &ctx, UNW_INIT_SIGNAL_FRAME) == 0);
    unw_word_t ip;
    if (unw_step(&cursor) <= 0)
        return 0;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    return ip;
}

/* libunwind's writer advances the generation, then changes a link. Pause it
 * between the two steps, look the procedure up, and complete the update. */
static void check_paused_update(void)
{
    static const char jit_code[0x50];
    unw_dyn_info_t entry;
    unw_proc_info_t pi;
    list.version = 0;

    set_table(&entry, jit_code, 8);
    list.first = &entry;
    list.generation = 11;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, entry.start_ip, &pi, NULL) == 0);
    assert(pi.start_ip == entry.start_ip && pi.end_ip == entry.end_ip);
    unlink_on_table = 1;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, entry.start_ip, &pi, NULL)
           == -UNW_ENOINFO);
    assert(!unlink_on_table);

    /* Cancel the only entry, then one behind a newer entry, which leaves
     * the list head alone. No cached row may outlive the registration. */
    set_table(&entry, jit_code, 8);
    unw_dyn_info_t newer = {.next = &entry, .start_ip = 1, .end_ip = 2};
    unw_dyn_info_t **links[] = {&list.first, &newer.next};
    for (size_t i = 0; i < 2; ++i) {
        list.first = i ? &newer : &entry;
        ++list.generation;
        assert(step_from(jit_code) == 0x1111);
        *links[i] = NULL;
        assert(step_from(jit_code) == 0);
    }
    list.first = NULL;

    /* Register over a function with its own CFI, CFA = RSP + 8 at entry. */
    ++list.generation;
    assert(step_from((const void *)check_cancel_during_copy) == 0x1111);
    set_table(&entry, (const void *)check_cancel_during_copy, 16);
    list.first = &entry;
    assert(step_from((const void *)check_cancel_during_copy) == 0x2222);
    ++list.generation;
    list.first = NULL;
    assert(step_from((const void *)check_cancel_during_copy) == 0x1111);
}

/* Only the shared link supplies the local library's separate handle. */
extern unw_addr_space_t _ULx86_64_local_addr_space __attribute__((weak));

int main(int argc, char **argv)
{
    /* With libunwind's local library beside the generic one, the generic
     * name lookup forwards to libunwind's walker, which knows no
     * version-1 parity protocol and accepts any stable generation. */
    int pinned_local = argc == 2 && strcmp(argv[1], "--pinned-local") == 0;
    assert(argc == 1 || pinned_local);
    if (pinned_local) {
        /* foreign-addr-space: reject the handle before reading registers
         * or retaining it for a later step, resume or metadata query. */
        unw_context_t ctx = {0};
        unw_cursor_t cursor;
        assert(&_ULx86_64_local_addr_space && _ULx86_64_local_addr_space);
        assert(unw_init_remote(&cursor, _ULx86_64_local_addr_space, &ctx) == -UNW_EINVAL);
    }
    static const char name[] = "standalone";
    unw_dyn_info_t entry = {
        .start_ip = 0x10000, .end_ip = 0x10100,
        .format = UNW_INFO_FORMAT_DYNAMIC,
        .u.pi.name_ptr = (unw_word_t)(uintptr_t)name,
    };
    list.first = &entry;
    char out[sizeof(name)];
    unw_word_t off = 0;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip + 3,
                                   out, sizeof(out), &off, NULL) == 0);
    assert(off == 3 && strcmp(out, name) == 0);
    /* libunwind's writer publishes version 0 and advances generation by one
     * per completed register/cancel (libunwind-dynamic.h), so a completed
     * registration stays visible at both parities. Only this library's
     * version-1 writer uses an odd generation for an update in progress. */
    for (uint32_t generation = 1; generation <= 3; ++generation) {
        list.version = 0;
        list.generation = generation;
        assert(unw_get_proc_name_by_ip(unw_local_addr_space,
                                       entry.start_ip + 3, out, sizeof(out),
                                       &off, NULL) == 0);
        assert(off == 3 && strcmp(out, name) == 0);
        /* The generic library's own list walk (not the forwarded local
         * name lookup) must also see the completed registration. */
        unw_proc_info_t pi;
        assert(unw_get_proc_info_by_ip(unw_local_addr_space,
                                       entry.start_ip + 3, &pi, NULL) == 0);
        assert(pi.start_ip == entry.start_ip && pi.end_ip == entry.end_ip);
        assert(pi.format == UNW_INFO_FORMAT_DYNAMIC && pi.unwind_info == NULL);
    }
    list.version = 1;
    list.generation = 2;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip + 3,
                                   out, sizeof(out), &off, NULL) == 0);
    assert(off == 3 && strcmp(out, name) == 0);
    for (uint32_t generation = 1; generation <= 3; generation += 2) {
        list.generation = generation;
        int rc = unw_get_proc_name_by_ip(unw_local_addr_space,
                                         entry.start_ip + 3, out, sizeof(out),
                                         &off, NULL);
        if (pinned_local) {
            assert(rc == 0 && off == 3 && strcmp(out, name) == 0);
        } else {
            assert(rc == -UNW_ENOINFO);
        }
        /* The generic walk still honors the version-1 parity protocol. */
        unw_proc_info_t pi;
        assert(unw_get_proc_info_by_ip(unw_local_addr_space,
                                       entry.start_ip + 3, &pi, NULL)
               == -UNW_ENOINFO);
    }
    list.version = 0;
    list.generation = 0;
    list.first = NULL;
    /* libunwind's walker reports the result of the generic library's ELF image lookup. */
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip,
                                   out, sizeof(out), NULL, NULL)
           == (pinned_local ? -UNW_EUNSPEC : -UNW_ENOINFO));
    /* The generic library searches tables itself on either local library. */
    check_paused_update();
    /* libunwind's local walker copies without a generation recheck. */
    if (!pinned_local)
        check_cancel_during_copy();
    puts("PASS: standalone generic archive reads an external JIT name");
    return 0;
}
