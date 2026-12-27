/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 program-header iterator fixture for the local libunwind.so.11
   under QEMU, using unw_set_iterate_phdr_function on unw_local_addr_space.
   - Unlink a DSO with separate header and executable mappings and repeat lookup.
   - An iterator reporting only the executable yields the default procedure
     bounds and GP, and unw_step uses it after a cache flush.
   - An iterator whose PT_GNU_EH_FRAME header has an unsupported version must
     still yield the original procedure bounds from the mapped .eh_frame
     (`eh-frame-hdr-version-fallback`). With --pinned it expects the pin's
     -UNW_ENOINFO.
   - A bad encoding or CIE under a version-1 header keeps -UNW_EBADVERSION.
   - An iterator reporting no objects gives -UNW_ENOINFO. Resetting it to NULL
     restores the default lookup without calling the custom iterator. */

#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#include <dlfcn.h>
#include <link.h>
#include <unistd.h>
#include <libunwind.h>

#include "aarch64_context.h"
#include <string.h>

static struct dl_phdr_info executable;
static unsigned calls;

static int save_executable(struct dl_phdr_info *info, size_t size, void *arg)
{
    (void)size;
    (void)arg;
    /* FreeBSD gives the path of the executable, which comes first. */
#ifndef __FreeBSD__
    if (info->dlpi_name[0] != '\0')
        return 0;
#endif
    executable = *info;
    return 1;
}

static int only_executable(unw_iterate_phdr_callback_t visit, void *arg)
{
    ++calls;
    return visit(&executable, sizeof(executable), arg);
}

/* LSB Core 5.0 §10.6.2. Replace only the header in the iterator's
   view, leaving the mapped executable and its .eh_frame intact. */
static unsigned variant;
static int substitute_header(unw_iterate_phdr_callback_t visit, void *arg)
{
    /* LSB Core 5.0 §10.5–6. Unsupported version, reserved pointer
       encoding, then pcrel|sdata4 pointing at a CIE with version 9.
       The FDE references the CIE from its second word. */
    static const unsigned char headers[][40] = {
        {2, 0xff, 0xff, 0xff},
        {1, 0x07, 0xff, 0xff},
        {1, 0x1b, 0xff, 0xff, 4, 0, 0, 0,
         8, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0,
         12, 0, 0, 0, 16, 0, 0, 0}
    };
    struct dl_phdr_info info = executable;
    ElfW(Phdr) ph[info.dlpi_phnum];
    memcpy(ph, info.dlpi_phdr, sizeof(ph));
    info.dlpi_phdr = ph;
    for (unsigned i = 0; i < info.dlpi_phnum; ++i) {
        if (ph[i].p_type == PT_GNU_EH_FRAME) {
            ph[i].p_vaddr = (uintptr_t)headers[variant] - info.dlpi_addr;
            ph[i].p_memsz = ph[i].p_filesz = variant == 2 ? 8 : 4;
            ++calls;
            return visit(&info, sizeof(info), arg);
        }
    }
    return 0;
}

static int no_objects(unw_iterate_phdr_callback_t visit, void *arg)
{
    (void)visit;
    (void)arg;
    ++calls;
    return 0;
}

__attribute__((noinline)) static void check_lookup(int pinned)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    unw_proc_info_t original, info;
    unw_word_t pc;

    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, CONTEXT_PC(&ctx),
                                   &original, NULL) == 0);

    unw_set_iterate_phdr_function(unw_local_addr_space, only_executable);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    assert(unw_get_proc_info(&cursor, &info) == 0);
    assert(calls && info.start_ip == original.start_ip && info.end_ip == original.end_ip);
    assert(info.gp == original.gp);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    calls = 0;
    assert(unw_step(&cursor) == 1 && calls);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(pc == (unw_word_t)__builtin_return_address(0));

    /* eh-frame-hdr-version-fallback. Only a section scan can find this FDE. */
    unw_set_iterate_phdr_function(unw_local_addr_space, substitute_header);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    calls = 0;
    int rc = unw_get_proc_info_by_ip(unw_local_addr_space, CONTEXT_PC(&ctx), &info, NULL);
    assert(calls);
    if (pinned) {
        assert(rc == -UNW_ENOINFO);
    } else {
        assert(rc == 0 && info.start_ip == original.start_ip && info.end_ip == original.end_ip);
        for (variant = 1; variant <= 2; ++variant) {
            unw_flush_cache(unw_local_addr_space, 0, 0);
            calls = 0;
            assert(unw_get_proc_info_by_ip(unw_local_addr_space, CONTEXT_PC(&ctx),
                                           &info, NULL) == -UNW_EBADVERSION);
            assert(calls);
        }
    }

    unw_set_iterate_phdr_function(unw_local_addr_space, no_objects);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    calls = 0;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, CONTEXT_PC(&ctx),
                                   &info, NULL) == -UNW_ENOINFO);
    assert(calls);
    unw_set_iterate_phdr_function(unw_local_addr_space, NULL);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    calls = 0;
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, CONTEXT_PC(&ctx), &info, NULL) == 0);
    assert(!calls && info.start_ip == original.start_ip);
}

static void check_unlinked(const char *path)
{
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    assert(handle);
    unw_word_t ip = (unw_word_t)dlsym(handle, "call_from_unlinked");
    unw_proc_info_t original, info;
    assert(ip && unw_get_proc_info_by_ip(unw_local_addr_space, ip, &original, NULL) == 0);
    assert(original.start_ip == ip && original.end_ip > ip);
    assert(unlink(path) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &info, NULL) == 0);
    assert(info.start_ip == ip && info.end_ip == original.end_ip && info.gp == original.gp);
    assert(dlclose(handle) == 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--pinned"))
        check_unlinked(argv[1]);
    assert(dl_iterate_phdr(save_executable, NULL) == 1);
    check_lookup(argc == 2 && !strcmp(argv[1], "--pinned"));
    return 0;
}
