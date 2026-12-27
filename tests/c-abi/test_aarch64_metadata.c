/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Native AArch64 procedure and ELF metadata fixture under QEMU, built for the
 * local libunwind.so.11 (UNW_LOCAL_ONLY) and the generic
 * libunwind-aarch64.so.11, and under ASan by verify-aarch64-asan.sh.
 * - _Uaarch64_get_exe_image_path returns "/proc/self/exe", or the real path on FreeBSD.
 * - unw_get_proc_name and unw_get_proc_name_by_ip report the function and its
 *   offset. A truncated cursor name returns -UNW_ENOMEM with the offset of
 *   the lookup IP (IP - 1).
 * - unw_get_elf_filename and its by-IP form agree on the path and file
 *   offset. Truncation returns -UNW_ENOMEM, keeps a terminated prefix and
 *   leaves the offset untouched.
 * - unw_get_proc_info, its by-IP form and unw_get_proc_info_in_range on the
 *   executable's PT_GNU_EH_FRAME report the same bounds and GP, with no LSDA
 *   or handler. At IP 1 procedure lookups return -UNW_ENOINFO, and name and
 *   filename lookups return -UNW_EUNSPEC with an empty name and the offset
 *   untouched.
 * - The local access_mem accessor reads and writes a stack word. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "test_alloc.h"

extern void _Uaarch64_get_exe_image_path(char *);

static int check_range(struct dl_phdr_info *image, size_t size, void *arg) {
    (void)size;
    const unw_proc_info_t *expected = arg;
#ifndef __FreeBSD__ /* It gives the path of the executable, which comes first. */
    if (*image->dlpi_name)
        return 0;
#endif

    for (ElfW(Half) i = 0; i < image->dlpi_phnum; ++i) {
        const ElfW(Phdr) *phdr = &image->dlpi_phdr[i];
        if (phdr->p_type != PT_GNU_EH_FRAME)
            continue;

        /* LSB Core 5.0 §10.6.2: PT_GNU_EH_FRAME points at .eh_frame_hdr. */
        const unw_word_t header = image->dlpi_addr + phdr->p_vaddr;
        const unw_word_t ip = expected->start_ip;
        unw_proc_info_t info = {0};
        assert(unw_get_proc_info_in_range(ip, expected->end_ip, header, phdr->p_filesz,
                                          0, 0, unw_local_addr_space, ip, &info, 0, NULL) == 0);
        assert(info.start_ip == ip && info.end_ip == expected->end_ip);
        return 1;
    }
    return 0;
}

static void check_name_by_ip(unw_word_t ip, unw_word_t offset) {
    const size_t name_len = sizeof("check_cursor_metadata");
    char *name = test_alloc(name_len);
    unw_word_t off = (unw_word_t)-1;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, name_len, &off, NULL) == 0);
    assert(strcmp(name, "check_cursor_metadata") == 0);
    free(name);
    assert(off == offset);
}

__attribute__((noinline))
static void check_cursor_metadata(void) {
    unw_context_t context;
    unw_cursor_t cursor;
    assert(unw_getcontext(&context) == 0);
    assert(unw_init_local(&cursor, &context) == 0);

    unw_word_t ip;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    const unw_word_t function = (unw_word_t)(uintptr_t)&check_cursor_metadata;
    assert(ip > function);

    const size_t name_len = sizeof("check_cursor_metadata");
    char *name = test_alloc(name_len);
    unw_word_t off = (unw_word_t)-1;
    assert(unw_get_proc_name(&cursor, name, name_len, &off) == 0);
    assert(strcmp(name, "check_cursor_metadata") == 0);
    free(name);
    assert(off == ip - function);
    check_name_by_ip(function, 0);
    check_name_by_ip(ip, ip - function);

    const size_t tiny_len = 6;
    char *tiny = test_alloc(tiny_len);
    off = 123;
    assert(unw_get_proc_name(&cursor, tiny, tiny_len, &off) == -UNW_ENOMEM);
    assert(strcmp(tiny, "check") == 0);
    /* A truncated cursor name reports the offset of the lookup IP. */
    assert(off == ip - function - 1);

    const size_t path_len = PATH_MAX;
    char *path = test_alloc(path_len);
    char *path_by_ip = test_alloc(path_len);
    unw_word_t file_off = 0, file_off_by_ip = 0;
    assert(unw_get_elf_filename(&cursor, path, path_len, &file_off) == 0);
    assert(strstr(path, "test-aarch64-metadata") != NULL);
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, ip, path_by_ip, path_len,
                                      &file_off_by_ip, NULL) == 0);
    assert(strcmp(path, path_by_ip) == 0);
    assert(file_off != 0 && file_off == file_off_by_ip);
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, function, path_by_ip,
                                      path_len, &file_off_by_ip, NULL) == 0);
    assert(strcmp(path, path_by_ip) == 0);
    assert(file_off == file_off_by_ip + ip - function);
    free(path_by_ip);
    off = 123;
    assert(unw_get_elf_filename(&cursor, tiny, tiny_len, &off) == -UNW_ENOMEM);
    assert(strncmp(tiny, path, tiny_len - 1) == 0 && tiny[tiny_len - 1] == '\0');
    assert(off == 123);
    free(tiny);
    free(path);

    unw_proc_info_t proc = {0}, proc_by_ip = {0};
    assert(unw_get_proc_info(&cursor, &proc) == 0);
    assert(proc.start_ip == function && ip < proc.end_ip);
    assert(proc.lsda == 0 && proc.handler == 0);
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, function, &proc_by_ip, NULL) == 0);
    assert(proc_by_ip.start_ip == function && proc_by_ip.end_ip == proc.end_ip);
    assert(proc.gp == proc_by_ip.gp);
    assert(dl_iterate_phdr(check_range, &proc) == 1);

    assert(unw_set_reg(&cursor, UNW_REG_IP, 1) == 0);
    assert(unw_get_proc_info(&cursor, &proc) == -UNW_ENOINFO);
}

static void check_missing_metadata(void) {
    const size_t name_len = sizeof("sentinel");
    char *name = test_alloc(name_len);
    memcpy(name, "sentinel", name_len);
    unw_word_t off = 123;
    unw_proc_info_t proc = {0};
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, 1, name, name_len, &off, NULL)
           == -UNW_EUNSPEC);
    assert(name[0] == '\0' && off == 123);
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, 1, name, name_len, &off, NULL)
           == -UNW_EUNSPEC);
    free(name);
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, 1, &proc, NULL) == -UNW_ENOINFO);
    assert(unw_get_proc_info_in_range(1, 2, 0, 0, 0, 0, unw_local_addr_space, 1, &proc, 0, NULL)
           == -UNW_ENOINFO);
}

static void check_access_mem(void) {
    const unw_accessors_t *accessors = unw_get_accessors(unw_local_addr_space);
    assert(accessors != NULL && accessors->access_mem != NULL);
    unw_word_t slot = 123, restored = 0, replacement = 321;
    const unw_word_t address = (unw_word_t)(uintptr_t)&slot;
    assert(accessors->access_mem(unw_local_addr_space, address, &restored, 0, NULL) == 0);
    assert(restored == 123);
    assert(accessors->access_mem(unw_local_addr_space, address, &replacement, 1, NULL) == 0);
    assert(slot == 321);
    assert(accessors->access_mem(unw_local_addr_space, address, &restored, 1, NULL) == 0);
    assert(slot == 123);
}

int main(void) {
    #ifdef __FreeBSD__
    char *path = test_alloc(PATH_MAX);
#else
    char *path = test_alloc(sizeof("/proc/self/exe"));
#endif
    _Uaarch64_get_exe_image_path(path);
#ifdef __FreeBSD__
    assert(path[0] == '/' && access(path, X_OK) == 0);
#else
    assert(strcmp(path, "/proc/self/exe") == 0);
#endif
    free(path);
    check_cursor_metadata();
    check_missing_metadata();
    check_access_mem();
    puts("AArch64 procedure and ELF metadata OK");
    return 0;
}
