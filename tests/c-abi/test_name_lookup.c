/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Procedure-name and ELF-filename lookups through either x86-64 library, libunwind.so.11
 * (local) or libunwind-x86_64.so.11 (generic), shared or with both static archives:
 *
 * 1. A procedure registered with _U_dyn_register() in libunwind.so.11 is named when
 *    unwinding through libunwind-x86_64.so.11, which shares that library's list.
 *    Registered names of 8, 32 and 128 bytes fill one-byte, truncated, exact-fit and
 *    oversized outputs. The output prefix is left uninitialized and every byte after the
 *    terminator is checked. Names end just before a guard page, cross a readable page
 *    boundary or exactly fill a separate allocation, and a page-aligned name spans two
 *    pages. With its last NUL replaced by a nonzero byte, that name yields the entire
 *    readable prefix followed by a NUL and -UNW_ENOMEM when the next page is inaccessible.
 *    A name in the inaccessible page falls back to ELF lookup at every output size,
 *    including a single byte.
 * 2. Empty buffers fail with -UNW_ENOMEM without touching the buffer, the offset or the
 *    accessors (`empty-name-buffer`), and failed lookups leave an empty string.
 * 3. Images whose path is longer than 1024 bytes are found, opened and reported in full,
 *    and too-small path buffers fail with -UNW_ENOMEM, also in _Ux86_64_get_elf_image()
 *    (`elf-image-short-path`).
 * 4. The separate debuginfo file of such an image, in the .debug directory next to it, is
 *    found through its .gnu_debuglink and supplies the names of local functions.
 * 5. Names in an image linked by lld, which starts several PT_LOAD segments in one file
 *    page, are found at the load bias of the segment that holds the address.
 *    Sectionless copies resolve exported symbols via GNU and SysV hashes.
 * 6. The vDSO, which no file backs, is copied from memory: its functions are named, and
 *    _Ux86_64_get_elf_image() returns the copy and the path "[vdso]", as in libunwind.
 *    A remote read failure on the first or a later word preserves its error and the path.
 *    Other failed image copies leave the path untouched.
 *    Only the vDSO check is skipped under Memcheck when Valgrind omits AT_SYSINFO_EHDR. ASan
 *    and ordinary builds always require it.
 * 7. A shared object whose path contains a newline is selected by both procedure lookup
 *    and _Ux86_64_get_elf_image(), although another ELF with a different symbol occupies
 *    the literal "\012" spelling shown by procfs. The image API keeps the procfs spelling.
 *    The first procedure lookup runs in a signal handler on a 32 KiB alternate stack with
 *    a guard page.
 * 8. A local function is named from the XZ-compressed ELF file in .gnu_debugdata (GDB Manual
 *    §18.4, MiniDebugInfo), also on the alternate stack of item 7. An exported one keeps
 *    its .dynsym name.
 * 9. On Linux, local name and filename lookups still succeed in a surviving thread after the
 *    thread-group leader exits via pthread_exit(3) (`proc-thread-self-fallback`).
 *
 * Usage: test-name-lookup <path of a shared object built with -DRU_LONGPATH_PROBE_LIB>
 *                         <path of a stripped copy with a .gnu_debuglink>
 *                         <path of the same object linked with -fuse-ld=lld>
 *                         <path containing a newline> <GNU sectionless> <SysV sectionless>
 *                         <path of a stripped copy with .gnu_debugdata>
 */

#ifdef RU_LONGPATH_PROBE_LIB

#include <stdint.h>

int ru_longpath_probe(int x);
void *ru_longpath_local_addr(void);

int ru_longpath_probe(int x) {
    return x + 1;
}

/* Named only in .symtab, which stripping moves to the separate debuginfo file. */
__attribute__((noinline, used)) static int ru_longpath_local(int x) {
    return x * 3;
}

void *ru_longpath_local_addr(void) {
    return (void *)(uintptr_t)ru_longpath_local;
}

#else

#define _GNU_SOURCE
#include <dlfcn.h>
#include <libunwind.h>
#include <limits.h>
#include <signal.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef __linux__
#include <fcntl.h>
#include <pthread.h>
#include <sys/wait.h>
#include <time.h>
#endif

#include "asan.h"
#include "vdso.h"

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);   \
            abort();                                                                   \
        }                                                                              \
    } while (0)

static char *alloc_buffer(size_t size) {
    char *buf = malloc(size);
    CHECK(buf);
    return buf;
}

/* Internal ELF image descriptor matching the upstream libunwind ABI. */
struct elf_image {
    void *image;
    size_t size;
};

extern int _Ux86_64_get_elf_image(
    unw_addr_space_t as,
    struct elf_image *ei,
    pid_t pid,
    unw_word_t ip,
    unsigned long *segbase,
    unsigned long *mapoff,
    char *path,
    size_t pathlen,
    void *arg);
extern unw_word_t _U_dyn_info_list_addr(void);

/* ---- 1. Dynamic registration seen through the library in use ---- */

static const char dyn_name[] = "ru_registered_jit_proc";

__attribute__((noinline))
static void dyn_inspector(void) {
    unw_context_t uc;
    unw_cursor_t c;
    unw_word_t off = 0;
    CHECK(unw_getcontext(&uc) == 0);
    CHECK(unw_init_local(&c, &uc) == 0);
    CHECK(unw_step(&c) > 0); /* to dyn_registered_frame() */
    char *frame = alloc_buffer(sizeof(dyn_name));
    CHECK(unw_get_proc_name(&c, frame, sizeof(dyn_name), &off) == 0);
    CHECK(strcmp(frame, dyn_name) == 0);
    free(frame);
    CHECK(unw_step(&c) > 0); /* through the registered frame, via its alias */
    const size_t caller_len = sizeof("test_dyn_registration");
    char *caller = alloc_buffer(caller_len);
    CHECK(unw_get_proc_name(&c, caller, caller_len, &off) == 0);
    CHECK(strcmp(caller, "test_dyn_registration") == 0);
    free(caller);
}

__attribute__((noinline))
static void dyn_registered_frame(void) {
    dyn_inspector();
    __asm__ __volatile__("" ::: "memory");
}

static union {
    unw_dyn_region_info_t region;
    char storage[sizeof(unw_dyn_region_info_t) + sizeof(unw_dyn_op_t)];
} g_region;

__attribute__((noinline))
static void test_dyn_registration(void) {
    unw_proc_info_t pi;
    memset(&pi, 0, sizeof(pi));
    unw_word_t fn = (unw_word_t)(uintptr_t)&dyn_registered_frame;
    CHECK(unw_get_proc_info_by_ip(unw_local_addr_space, fn, &pi, NULL) == 0);
    CHECK(pi.start_ip <= fn && fn < pi.end_ip);

    /* Register dyn_registered_frame() under another name. The UNW_DYN_ALIAS operation
     * (libunwind-dynamic(3)) points its unwind info at its own code, so unwinding through
     * it keeps working. */
    unw_dyn_region_info_t *region = &g_region.region;
    region->next = NULL;
    region->insn_count = (int32_t)(3 * ((pi.end_ip - pi.start_ip + 15) / 16));
    region->op_count = 2;
    _U_dyn_op_alias(&region->op[0], 0, -1, pi.start_ip);
    _U_dyn_op_stop(&region->op[1]);

    unw_dyn_info_t di;
    memset(&di, 0, sizeof(di));
    di.start_ip = pi.start_ip;
    di.end_ip = pi.end_ip;
    di.format = UNW_INFO_FORMAT_DYNAMIC;
    char *registered_name = alloc_buffer(sizeof(dyn_name));
    memcpy(registered_name, dyn_name, sizeof(dyn_name));
    di.u.pi.name_ptr = (unw_word_t)(uintptr_t)registered_name;
    di.u.pi.regions = region;
    _U_dyn_register(&di);

    dyn_registered_frame();

    const size_t name_len = 64;
    char *name = alloc_buffer(name_len);
    memset(name, 0x5a, name_len);
    unw_word_t off = 0;
    CHECK(unw_get_proc_name_by_ip(
              unw_local_addr_space, pi.start_ip + 1, name, name_len, &off, NULL) == 0);
    CHECK(strcmp(name, dyn_name) == 0 && off == 1);
    CHECK(name[sizeof(dyn_name)] == 0x5a);

    /* Names that do not fit fail with -UNW_ENOMEM and keep a NUL-terminated prefix. */
    const size_t tiny_len = 5;
    char *tiny = alloc_buffer(tiny_len);
    CHECK(unw_get_proc_name_by_ip(
              unw_local_addr_space, pi.start_ip, tiny, tiny_len, NULL, NULL) == -UNW_ENOMEM);
    CHECK(strcmp(tiny, "ru_r") == 0);
    free(tiny);

    /* The local accessors report the list that libunwind.so.11 maintains. */
    unw_accessors_t *acc = unw_get_accessors(unw_local_addr_space);
    unw_word_t list_addr = 0;
    CHECK(acc != NULL && acc->get_dyn_info_list_addr != NULL);
    CHECK(acc->get_dyn_info_list_addr(unw_local_addr_space, &list_addr, NULL) == 0);
    CHECK(list_addr == _U_dyn_info_list_addr());

    _U_dyn_cancel(&di);
    free(registered_name);
    CHECK(unw_get_proc_name_by_ip(
              unw_local_addr_space, pi.start_ip + 1, name, name_len, &off, NULL) == 0);
    CHECK(strcmp(name, "dyn_registered_frame") == 0);
    free(name);
}

/* The registered buffer has no length field. The reader must stop at
 * the first NUL, including when a second readable page starts mid-name. */
static void check_jit_buffers(char *name, size_t length) {
    memset(name, 'a', length);
    name[length] = '\0';
    unw_dyn_info_t entry = {
        .start_ip = 0x10000, .end_ip = 0x10100,
        .format = UNW_INFO_FORMAT_DYNAMIC,
        .u.pi.name_ptr = (unw_word_t)(uintptr_t)name,
    };
    _U_dyn_register(&entry);
    const size_t sizes[] = {1, length, length + 1, length + 17};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        size_t size = sizes[i];
        size_t copied = size > length ? length : size - 1;
        char *out = alloc_buffer(size + 1);
        /* Leave the output prefix uninitialized, including the NUL slot. */
        memset(out + copied + 1, '!', size - copied);
        unw_word_t offset = 0;
        int rc = unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip + 7,
                                         out, size, &offset, NULL);
        CHECK(rc == (size > length ? 0 : -UNW_ENOMEM));
        CHECK(offset == 7 && memcmp(out, name, copied) == 0 && out[copied] == '\0');
        for (size_t j = copied + 1; j <= size; ++j)
            CHECK(out[j] == '!');
        free(out);
    }
    _U_dyn_cancel(&entry);
}

static void test_jit_buffers(void) {
    long page = sysconf(_SC_PAGESIZE);
    CHECK(page > 128);
    char *mapping = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mapping != MAP_FAILED);
    char *guard = mapping + 2 * page;
    CHECK(mprotect(guard, page, PROT_NONE) == 0);
    const size_t lengths[] = {8, 32, 128};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        size_t len = lengths[i];
        check_jit_buffers(guard - len - 1, len);
        check_jit_buffers(mapping + page - len / 2, len);
        /* A page-sized probe would reach beyond this allocation. */
        char *name = alloc_buffer(len + 1);
        check_jit_buffers(name, len);
        free(name);
    }
    /* Page-aligned source, with the terminator at the end of page two. */
    check_jit_buffers(mapping, 2 * page - 1);

    /* Malformed input: replace the NUL with a nonzero byte. The first
     * probe in the guard page must fail without a raw load there. */
    guard[-1] = 'a';
    unw_dyn_info_t entry = {
        .start_ip = 0x10000, .end_ip = 0x10100,
        .format = UNW_INFO_FORMAT_DYNAMIC,
        .u.pi.name_ptr = (unw_word_t)(uintptr_t)mapping,
    };
    _U_dyn_register(&entry);
    size_t prefix = 2 * page;
    char *out = alloc_buffer(prefix + 2);
    out[prefix + 1] = '!';
    unw_word_t offset = 0;
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip + 7,
                                  out, prefix + 2, &offset, NULL) == -UNW_ENOMEM);
    CHECK(offset == 7 && memcmp(out, mapping, prefix) == 0);
    CHECK(out[prefix] == '\0' && out[prefix + 1] == '!');
    _U_dyn_cancel(&entry);

    /* An unreadable name falls back to ELF lookup, which finds nothing
     * here, at every output size, including a single byte. */
    entry.u.pi.name_ptr = (unw_word_t)(uintptr_t)guard;
    _U_dyn_register(&entry);
    char one = 'x';
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip, &one, 1,
                                  NULL, NULL) == -UNW_ENOINFO);
    CHECK(one == '\0');
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, entry.start_ip, out,
                                  prefix + 2, NULL, NULL) == -UNW_ENOINFO);
    _U_dyn_cancel(&entry);
    free(out);
    CHECK(munmap(mapping, 3 * page) == 0);
}

/* ---- 2. Empty and failed name buffers ---- */

#ifndef UNW_LOCAL_ONLY
static int g_accessor_calls;

static int no_dyn_info(unw_addr_space_t as, unw_word_t *addr, void *arg) {
    (void)as;
    (void)addr;
    (void)arg;
    return -UNW_ENOINFO;
}

static int counting_name_lookup(
    unw_addr_space_t as, unw_word_t ip, char *buf, size_t len, unw_word_t *offp, void *arg) {
    (void)as;
    (void)ip;
    (void)buf;
    (void)len;
    (void)offp;
    (void)arg;
    g_accessor_calls++;
    return -UNW_ENOINFO;
}
#endif

__attribute__((noinline))
static void test_empty_and_failed_buffers(void) {
#ifdef UNW_LOCAL_ONLY
    unw_addr_space_t as = unw_local_addr_space;
#else
    unw_accessors_t acc;
    memset(&acc, 0, sizeof(acc));
    acc.get_dyn_info_list_addr = no_dyn_info;
    acc.get_proc_name = counting_name_lookup;
    acc.get_elf_filename = counting_name_lookup;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    CHECK(as != NULL);
#endif

    char *one = alloc_buffer(1);
    *one = 'x';
    poison_region(one, 1);
    unw_word_t off = 0x5a5a;
    CHECK(unw_get_proc_name_by_ip(as, 0x1000, one, 0, &off, NULL) == -UNW_ENOMEM);
    CHECK(unw_get_elf_filename_by_ip(as, 0x1000, one, 0, &off, NULL) == -UNW_ENOMEM);
    unpoison_region(one, 1);
    CHECK(*one == 'x' && off == 0x5a5a);

    const size_t buf_len = 16;
    char *buf = alloc_buffer(buf_len);
#ifndef UNW_LOCAL_ONLY
    CHECK(g_accessor_calls == 0);
    memset(buf, 'x', buf_len);
    CHECK(unw_get_proc_name_by_ip(as, 0x1000, buf, buf_len, &off, NULL) == -UNW_ENOINFO);
    CHECK(buf[0] == '\0');
    memset(buf, 'x', buf_len);
    CHECK(unw_get_elf_filename_by_ip(as, 0x1000, buf, buf_len, &off, NULL) == -UNW_ENOINFO);
    CHECK(buf[0] == '\0' && g_accessor_calls == 2);
    unw_destroy_addr_space(as);
#endif

    /* Unknown IPs in the local address space. */
    memset(buf, 'x', buf_len);
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, 0, buf, buf_len, &off, NULL) < 0);
    CHECK(buf[0] == '\0');
    memset(buf, 'x', buf_len);
    CHECK(unw_get_elf_filename_by_ip(unw_local_addr_space, 0, buf, buf_len, &off, NULL) < 0);
    CHECK(buf[0] == '\0');

    /* The cursor variants. */
    unw_context_t uc;
    unw_cursor_t c;
    CHECK(unw_getcontext(&uc) == 0);
    CHECK(unw_init_local(&c, &uc) == 0);
    off = 0x5a5a;
    poison_region(one, 1);
    CHECK(unw_get_proc_name(&c, one, 0, &off) == -UNW_ENOMEM);
    CHECK(unw_get_elf_filename(&c, one, 0, &off) == -UNW_ENOMEM);
    unpoison_region(one, 1);
    CHECK(*one == 'x' && off == 0x5a5a);
    CHECK(unw_get_proc_name(&c, one, 1, NULL) == -UNW_ENOMEM && *one == '\0');
    *one = 'x';
    CHECK(unw_get_elf_filename(&c, one, 1, NULL) == -UNW_ENOMEM && *one == '\0');
    free(one);
    CHECK(unw_get_proc_name(&c, buf, buf_len, &off) == -UNW_ENOMEM);
    CHECK(strlen(buf) == buf_len - 1 && strncmp(buf, "test_empty_and_", 15) == 0);
    free(buf);
}

/* ---- 3. Image paths longer than 1024 bytes ---- */

#ifdef __FreeBSD__
/* PATH_MAX is only 1024. */
#define LONG_PATH 600
#else
#define LONG_PATH 1024
#endif

__attribute__((noinline))
static void test_long_image_path(const char *so_path) {
    static char want[PATH_MAX];
    /* Room for a "/proc/<pid>/root" prefix in front of a pathname of up to PATH_MAX bytes. */
    const size_t got_len = PATH_MAX + 32;
    char *got = alloc_buffer(got_len);
    static char want_rooted[PATH_MAX + 32];
    const size_t small_len = 600;
    char *small = alloc_buffer(small_len);
    CHECK(realpath(so_path, want) != NULL);
    CHECK(strlen(want) > LONG_PATH && strlen(want) < PATH_MAX);

    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    void *fn = dlsym(handle, "ru_longpath_probe");
    CHECK(fn != NULL);
    unw_word_t ip = (unw_word_t)(uintptr_t)fn;
    unw_word_t off = 0;

    memset(got, 'x', got_len);
    CHECK(unw_get_elf_filename_by_ip(unw_local_addr_space, ip, got, got_len, &off, NULL) == 0);
    CHECK(strcmp(got, want) == 0);

    memset(small, 'x', small_len);
    CHECK(unw_get_elf_filename_by_ip(
              unw_local_addr_space, ip, small, small_len, &off, NULL) == -UNW_ENOMEM);
    CHECK(small[small_len - 1] == '\0');
    CHECK(strncmp(small, want, small_len - 1) == 0);

    /* Symbol lookup must open the image by its full path. */
    const size_t name_len = 64;
    char *name = alloc_buffer(name_len);
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, name_len, &off, NULL) == 0);
    CHECK(strcmp(name, "ru_longpath_probe") == 0 && off == 0);
    free(name);

    /* _Ux86_64_get_elf_image(): a too-small path buffer fails before mapping anything. */
    struct elf_image ei = {NULL, 0};
    unsigned long segbase = 0, mapoff = 0;
    pid_t pid = getpid();
    poison_region(got, got_len);
    CHECK(_Ux86_64_get_elf_image(
              unw_local_addr_space, &ei, pid, ip, &segbase, &mapoff, got, 0, NULL) == -UNW_ENOMEM);
    unpoison_region(got, got_len);
    CHECK(_Ux86_64_get_elf_image(
              unw_local_addr_space, &ei, pid, ip, &segbase, &mapoff, small, small_len, NULL)
          == -UNW_ENOMEM);
    CHECK(ei.image == NULL && ei.size == 0);

#ifdef __FreeBSD__
    strcpy(want_rooted, want);
#else
    /* Like libunwind, the image is opened, and reported, through the process's root
       directory, so a buffer that fits only the bare pathname is too small. */
    CHECK(snprintf(want_rooted, sizeof(want_rooted), "/proc/%d/root%s", (int)pid, want)
          < (int)sizeof(want_rooted));
#endif
    const size_t exact = strlen(want_rooted) + 1;
#ifdef __FreeBSD__
    const size_t capacities[] = {1, exact - 1, exact};
#else
    const size_t capacities[] = {1, strlen(want) + 1, exact - 1, exact};
#endif
    for (size_t i = 0; i < sizeof(capacities) / sizeof(capacities[0]); ++i) {
        size_t len = capacities[i];
        CHECK(len <= got_len);
        memset(got, 'x', got_len);
        poison_region(got + len, got_len - len);
        int rc = _Ux86_64_get_elf_image(
            unw_local_addr_space, &ei, pid, ip, &segbase, &mapoff, got, len, NULL);
        unpoison_region(got + len, got_len - len);
        CHECK(rc == (len < exact ? -UNW_ENOMEM : 0));
        if (len < exact)
            CHECK(ei.image == NULL && ei.size == 0);
        for (size_t j = len; j < got_len; ++j)
            CHECK(got[j] == 'x');
    }
    CHECK(strcmp(got, want_rooted) == 0);
    CHECK(ei.image != NULL && ei.size > 4 && memcmp(ei.image, "\177ELF", 4) == 0);
    CHECK(segbase <= ip);
    munmap(ei.image, ei.size);

    /* Without an image descriptor only the path is reported. */
    memset(got, 0, got_len);
    CHECK(_Ux86_64_get_elf_image(
              unw_local_addr_space, NULL, pid, ip, &segbase, &mapoff, got, got_len, NULL) == 0);
    CHECK(strcmp(got, want) == 0);
    CHECK(_Ux86_64_get_elf_image(
              unw_local_addr_space, NULL, pid, ip, &segbase, &mapoff, small, small_len, NULL)
          == -UNW_ENOMEM);
    CHECK(small[small_len - 1] == '\0');
    CHECK(_Ux86_64_get_elf_image(
              unw_local_addr_space, NULL, pid, ip, &segbase, &mapoff, NULL, 0, NULL)
          == -UNW_EINVAL);

    free(small);
    free(got);
    dlclose(handle);
}

static void test_failed_anonymous_image(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    void *p = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    struct elf_image ei = {NULL, 0};
    char path[64] = "untouched";
    CHECK(_Ux86_64_get_elf_image(unw_local_addr_space, &ei, getpid(), (unw_word_t)p,
                                  NULL, NULL, path, sizeof(path), NULL) == -UNW_EUNSPEC);
    CHECK(!ei.image && !ei.size && !strcmp(path, "untouched"));
    CHECK(munmap(p, page) == 0);
}

/* ---- 4. Separate debuginfo next to an image with a long path ---- */

__attribute__((noinline))
static void test_long_path_debuglink(const char *so_path) {
    CHECK(strlen(so_path) > LONG_PATH);
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    void *(*local_addr)(void) = (void *(*)(void))dlsym(handle, "ru_longpath_local_addr");
    CHECK(local_addr != NULL);
    unw_word_t ip = (unw_word_t)(uintptr_t)local_addr();

    const size_t name_len = 64;
    char *name = alloc_buffer(name_len);
    unw_word_t off = 1;
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, name_len, &off, NULL) == 0);
    CHECK(strcmp(name, "ru_longpath_local") == 0 && off == 0);
    free(name);
    dlclose(handle);
}

/* ---- 5. An image whose PT_LOAD segments share file pages ---- */

/* Returns 1 if an executable PT_LOAD of the object loaded from `data` starts in the same file
   page as an earlier PT_LOAD, so both mappings have the same file offset; 2 if it does not. */
static int shares_first_code_page(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    if (strcmp(info->dlpi_name, (const char *)data) != 0) {
        return 0;
    }
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *x = &info->dlpi_phdr[i];
        if (x->p_type != PT_LOAD || !(x->p_flags & PF_X)) {
            continue;
        }
        for (int j = 0; j < i; j++) {
            const ElfW(Phdr) *r = &info->dlpi_phdr[j];
            if (r->p_type == PT_LOAD && r->p_offset / 4096 == x->p_offset / 4096) {
                return 1;
            }
        }
    }
    return 2;
}

__attribute__((noinline))
static void test_lld_image(const char *so_path, int sectionless) {
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    if (!sectionless)
        CHECK(dl_iterate_phdr(shares_first_code_page, (void *)so_path) == 1);
    void *exported = dlsym(handle, "ru_longpath_probe");
    void *(*local_addr)(void) = (void *(*)(void))dlsym(handle, "ru_longpath_local_addr");
    CHECK(exported != NULL && local_addr != NULL);

    const size_t name_len = 64;
    char *name = alloc_buffer(name_len);
    unw_word_t off = 0;
    CHECK(unw_get_proc_name_by_ip(
              unw_local_addr_space, (unw_word_t)(uintptr_t)exported + 1, name, name_len, &off,
              NULL)
          == 0);
    CHECK(strcmp(name, "ru_longpath_probe") == 0 && off == 1);
    if (!sectionless) {
        off = 1;
        CHECK(unw_get_proc_name_by_ip(
                  unw_local_addr_space, (unw_word_t)(uintptr_t)local_addr(), name, name_len, &off,
                  NULL)
              == 0);
        CHECK(strcmp(name, "ru_longpath_local") == 0 && off == 0);
    }
    free(name);
    dlclose(handle);
}

/* ---- 6. The vDSO ---- */

static const ElfW(Ehdr) *vdso_ehdr(void) {
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)vdso_base();
    CHECK(eh != NULL && memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0);
    return eh;
}

/* The vDSO's dynamic symbol table, from its section headers, which are part of the image. */
static const ElfW(Sym) *vdso_dynsym(size_t *count, const char **strtab) {
    const ElfW(Ehdr) *eh = vdso_ehdr();
    const char *base = (const char *)eh;
    const ElfW(Shdr) *sh = (const ElfW(Shdr) *)(base + eh->e_shoff);
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type == SHT_DYNSYM) {
            *count = sh[i].sh_size / sizeof(ElfW(Sym));
            *strtab = base + sh[sh[i].sh_link].sh_offset;
            return (const ElfW(Sym) *)(base + sh[i].sh_offset);
        }
    }
    CHECK(!"vDSO without .dynsym");
    return NULL;
}

/* Runtime address of vDSO symbol value `value`. */
static uintptr_t vdso_address(ElfW(Addr) value) {
    const ElfW(Ehdr) *eh = vdso_ehdr();
    const ElfW(Phdr) *ph = (const ElfW(Phdr) *)((const char *)eh + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD) {
            return (uintptr_t)eh + (value - (ph[i].p_vaddr - ph[i].p_offset));
        }
    }
    CHECK(!"vDSO without PT_LOAD");
    return 0;
}

#ifndef UNW_LOCAL_ONLY
struct vdso_reads {
    unw_word_t base, calls[4];
    unsigned count, fail;
};

static int read_vdso(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as;
    struct vdso_reads *reads = arg;
    CHECK(!write && reads->count < 4);
    reads->calls[reads->count++] = addr;
    if (reads->count == reads->fail)
        return -UNW_ESTOPUNWIND;
    CHECK(addr == reads->base + (reads->count - 1) * sizeof(*value));
    memcpy(value, (const void *)addr, sizeof(*value));
    return 0;
}

static void test_vdso_errors(unw_word_t ip)
{
    unw_accessors_t acc = {.access_mem = read_vdso};
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    CHECK(as);
    for (unsigned fail = 1; fail <= 3; fail += 2) {
        struct vdso_reads reads = {.base = (uintptr_t)vdso_ehdr(), .fail = fail};
        struct elf_image ei = {NULL, 0};
        char path[sizeof("[vdso]")] = {0};
        CHECK(_Ux86_64_get_elf_image(as, &ei, getpid(), ip, NULL, NULL,
                                      path, sizeof(path), &reads) == -UNW_ESTOPUNWIND);
        CHECK(!strcmp(path, "[vdso]") && !ei.image && !ei.size && reads.count == fail);
        for (unsigned i = 0; i < fail; ++i)
            CHECK(reads.calls[i] == reads.base + i * sizeof(unw_word_t));
    }
    unw_destroy_addr_space(as);
}
#endif

__attribute__((noinline))
static void test_vdso(void) {
    size_t count = 0;
    const char *strtab = NULL;
    const ElfW(Sym) *sym = vdso_dynsym(&count, &strtab);
    const ElfW(Sym) *fn = NULL;
    for (size_t i = 0; i < count && fn == NULL; i++) {
        if (ELF64_ST_TYPE(sym[i].st_info) == STT_FUNC && sym[i].st_shndx != SHN_UNDEF
            && sym[i].st_size > 1) {
            fn = &sym[i];
        }
    }
    CHECK(fn != NULL);
    unw_word_t ip = vdso_address(fn->st_value) + 1;
#ifndef UNW_LOCAL_ONLY
    test_vdso_errors(ip);
#endif

    /* The vDSO exports aliases, such as clock_gettime and __vdso_clock_gettime; any function
       at that address will do. */
    const size_t name_len = 64;
    char *name = alloc_buffer(name_len);
    unw_word_t off = 0;
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, name_len, &off, NULL) == 0);
    CHECK(off == 1);
    int known = 0;
    for (size_t i = 0; i < count; i++) {
        known |= sym[i].st_value == fn->st_value && strcmp(strtab + sym[i].st_name, name) == 0;
    }
    CHECK(known);
    free(name);

    struct elf_image ei = {NULL, 0};
    unsigned long segbase = 0, mapoff = 1;
    /* The kernel vDSO name needs no process root prefix. */
    const size_t path_len = 64;
    char *path = alloc_buffer(path_len);
    CHECK(_Ux86_64_get_elf_image(
              unw_local_addr_space, &ei, getpid(), ip, &segbase, &mapoff, path, path_len, NULL)
          == 0);
    CHECK(strcmp(path, "[vdso]") == 0);
    free(path);
    CHECK(segbase == (uintptr_t)vdso_ehdr() && mapoff == 0);
    size_t size = ei.size;
#ifdef __FreeBSD__
    /* The kernel keeps the changing clock data in the same page. */
    const ElfW(Ehdr) *eh = vdso_ehdr();
    size = eh->e_shoff + (size_t)eh->e_shnum * eh->e_shentsize;
    CHECK(ei.size >= size);
#endif
    CHECK(ei.image != NULL && size > 0 && memcmp(ei.image, (const void *)segbase, size) == 0);
    munmap(ei.image, ei.size);
}

struct signal_lookup {
    unw_word_t ip;
    const char *want;
    stack_t stack;
    volatile sig_atomic_t found;
};

static _Atomic(struct signal_lookup *) pending_lookup;

static void lookup_on_stack(int sig) {
    (void)sig;
    struct signal_lookup *request = pending_lookup;
    uintptr_t frame = (uintptr_t)__builtin_frame_address(0);
    if (frame - (uintptr_t)request->stack.ss_sp >= request->stack.ss_size)
        return;
    char name[64];
    unw_word_t off = 1;
    request->found = unw_get_proc_name_by_ip(unw_local_addr_space, request->ip,
                                              name, sizeof(name), &off, NULL) == 0 &&
                     off == 0 && strcmp(name, request->want) == 0;
}

/* sigaltstack(2): exercise both path buffers on a bounded alternate
   stack with an inaccessible page below it. */
static void test_signal_lookup(unw_word_t ip, const char *want) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t size = 32 * 1024;
    char *mapping = mmap(NULL, page + size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mapping != MAP_FAILED);
    CHECK(mprotect(mapping + page, size, PROT_READ | PROT_WRITE) == 0);
    struct signal_lookup request = {
        .ip = ip, .want = want, .stack = {.ss_sp = mapping + page, .ss_size = size}};
    struct sigaction action = {.sa_handler = lookup_on_stack, .sa_flags = SA_ONSTACK};
    struct sigaction previous;
    stack_t saved;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaltstack(&request.stack, &saved) == 0);
    pending_lookup = &request;
    CHECK(sigaction(SIGUSR1, &action, &previous) == 0);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(sigaction(SIGUSR1, &previous, NULL) == 0);
    pending_lookup = NULL;
    CHECK(request.found);
    CHECK(sigaltstack(&saved, NULL) == 0);
    CHECK(munmap(mapping, page + size) == 0);
}

/* proc_pid_maps(5) prints a newline as the literal bytes "\012".
   The fixture puts a different ELF at that spelling. */
static void test_ambiguous_path(const char *so_path) {
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    unw_word_t ip = (uintptr_t)dlsym(handle, "ru_longpath_probe");
    CHECK(ip != 0);
    test_signal_lookup(ip, "ru_longpath_probe");
    unw_word_t off = 1;
    char name[64];
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, ip, name, sizeof(name), &off, NULL) == 0);
    CHECK(strcmp(name, "ru_longpath_probe") == 0 && off == 0);

    struct elf_image ei = {NULL, 0};
    char path[PATH_MAX + 32];
    CHECK(_Ux86_64_get_elf_image(unw_local_addr_space, &ei, getpid(), ip, NULL, NULL,
                                 path, sizeof(path), NULL) == 0);
#ifdef __FreeBSD__
    CHECK(strstr(path, "/libru-\n.so") != NULL);
#else
    /* Preserve the procfs spelling while selecting the original image. */
    CHECK(strstr(path, "/libru-\\012.so") != NULL);
#endif
    CHECK(memmem(ei.image, ei.size, "ru_longpath_probe", sizeof("ru_longpath_probe")) != NULL);
    CHECK(memmem(ei.image, ei.size, "ru_impostor_probe", sizeof("ru_impostor_probe")) == NULL);
    CHECK(munmap(ei.image, ei.size) == 0);

    /* Path-only _Ux86_64_get_elf_image and unw_get_elf_filename_by_ip must preserve
       the exact same unprefixed spelling and truncation boundaries (including PROCMAP_QUERY). */
    char plain[PATH_MAX + 32];
    char exact_buf[PATH_MAX + 32];
    CHECK(unw_get_elf_filename_by_ip(unw_local_addr_space, ip, plain, sizeof(plain), &off, NULL)
          == 0);
#ifdef __FreeBSD__
    CHECK(strstr(plain, "/libru-\n.so") != NULL);
#else
    CHECK(strstr(plain, "/libru-\\012.so") != NULL);
#endif
    size_t exact = strlen(plain);
    CHECK(_Ux86_64_get_elf_image(unw_local_addr_space, NULL, getpid(), ip, NULL, NULL,
                                 exact_buf, exact, NULL) == -UNW_ENOMEM);
    CHECK(_Ux86_64_get_elf_image(unw_local_addr_space, NULL, getpid(), ip, NULL, NULL,
                                 exact_buf, exact + 1, NULL) == 0);
    CHECK(strcmp(exact_buf, plain) == 0);
    CHECK(unw_get_elf_filename_by_ip(unw_local_addr_space, ip, exact_buf, exact, &off, NULL)
          == -UNW_ENOMEM);
    CHECK(unw_get_elf_filename_by_ip(unw_local_addr_space, ip, exact_buf, exact + 1, &off, NULL)
          == 0);
    CHECK(strcmp(exact_buf, plain) == 0);
    CHECK(dlclose(handle) == 0);
}

/* ---- 8. MiniDebugInfo ---- */

static void test_minidebuginfo(const char *so_path) {
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    void *(*local_addr)(void) = (void *(*)(void))dlsym(handle, "ru_longpath_local_addr");
    unw_word_t exported = (uintptr_t)dlsym(handle, "ru_longpath_probe");
    CHECK(local_addr != NULL && exported != 0);
    unw_word_t local = (uintptr_t)local_addr();
    test_signal_lookup(local, "ru_longpath_local");
    unw_word_t off = 0;
    char name[64];
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, local + 1, name, sizeof(name), &off,
                                  NULL) == 0);
    CHECK(strcmp(name, "ru_longpath_local") == 0 && off == 1);
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, exported + 1, name, sizeof(name), &off,
                                  NULL) == 0);
    CHECK(strcmp(name, "ru_longpath_probe") == 0 && off == 1);
    CHECK(dlclose(handle) == 0);
}

#if defined(__linux__) && !defined(RU_TEST_MEMCHECK)
/* ---- 9. Local lookups after thread-group leader exits ----
   Skipped under Memcheck: when a pthread_create worker outlives the initial
   thread and terminates the child process, glibc's live allocate_dtv
   interior pointer is reported as possibly lost by --leak-check=full. */

struct leader_sync {
    int ready_fd;
    unw_word_t dso_ip;
};

__attribute__((noinline, used))
void leader_worker_frame(unw_word_t dso_ip) {
    /* Wait until /proc/self/maps is empty, confirming the leader mm is gone. */
    struct timespec delay = {.tv_sec = 0, .tv_nsec = 1000000};
    int emptied = 0;
    for (int attempt = 0; attempt < 2000; ++attempt) {
        int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            emptied = 1;
            break;
        }
        char buf[64];
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n == 0) {
            emptied = 1;
            break;
        }
        nanosleep(&delay, NULL);
    }
    if (!emptied)
        _exit(10);

    unw_context_t uc;
    unw_cursor_t c;
    if (unw_getcontext(&uc) != 0 || unw_init_local(&c, &uc) != 0)
        _exit(11);
    char name[128], path[PATH_MAX];
    unw_word_t off = 0;
    int saw_worker = 0;
    for (int i = 0; i < 8; ++i) {
        if (unw_get_proc_name(&c, name, sizeof(name), &off) == 0 &&
            strcmp(name, "leader_worker_frame") == 0) {
            if (unw_get_elf_filename(&c, path, sizeof(path), &off) != 0)
                _exit(12);
            saw_worker = 1;
            break;
        }
        if (unw_step(&c) <= 0)
            break;
    }
    if (!saw_worker)
        _exit(13);

    if (unw_get_proc_name_by_ip(unw_local_addr_space, (uintptr_t)leader_worker_frame + 1,
                                name, sizeof(name), &off, NULL) != 0 ||
        strcmp(name, "leader_worker_frame") != 0)
        _exit(14);
    if (unw_get_proc_name_by_ip(unw_local_addr_space, dso_ip, name, sizeof(name), &off, NULL) != 0 ||
        strcmp(name, "ru_longpath_probe") != 0)
        _exit(15);
    const uintptr_t vdso = vdso_base();
    if (vdso) {
        if (unw_get_elf_filename_by_ip(unw_local_addr_space, vdso, path, sizeof(path),
                                       &off, NULL) != 0 ||
            strcmp(path, "[vdso]") != 0)
            _exit(16);
    }
    _exit(0);
}

static struct leader_sync g_leader_sync;

static void *leader_worker_main(void *arg) {
    struct leader_sync *sync = arg;
    unw_word_t dso_ip = sync->dso_ip;
    int ready_fd = sync->ready_fd;
    char byte = 1;
    if (write(ready_fd, &byte, 1) != 1)
        _exit(9);
    leader_worker_frame(dso_ip);
    _exit(17);
}

static void test_leader_exited(const char *so_path) {
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    unw_word_t dso_ip = (uintptr_t)dlsym(handle, "ru_longpath_probe");
    CHECK(dso_ip != 0);
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        g_leader_sync.ready_fd = ready[1];
        g_leader_sync.dso_ip = dso_ip;
        pthread_t thread;
        if (pthread_create(&thread, NULL, leader_worker_main, &g_leader_sync) != 0)
            _exit(8);
        pthread_exit(NULL);
    }
    close(ready[1]);
    char byte = 0;
    CHECK(read(ready[0], &byte, 1) == 1);
    close(ready[0]);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(dlclose(handle) == 0);
}
#endif

int main(int argc, char **argv) {
    if (argc != 8) {
        fprintf(stderr, "usage: %s <long-path shared object> <stripped copy> <lld-linked copy> <newline path> <GNU sectionless> <SysV sectionless> <MiniDebugInfo copy>\n",
                argv[0]);
        return 2;
    }
    test_dyn_registration();
    test_jit_buffers();
    test_empty_and_failed_buffers();
    test_long_image_path(argv[1]);
    test_failed_anonymous_image();
    test_long_path_debuglink(argv[2]);
    test_lld_image(argv[3], 0);
    test_lld_image(argv[5], 1);
    test_lld_image(argv[6], 1);
    test_ambiguous_path(argv[4]);
    test_minidebuginfo(argv[7]);
#if defined(__linux__) && !defined(RU_TEST_MEMCHECK)
    test_leader_exited(argv[1]);
#elif defined(__linux__)
    puts("SKIP: leader-exit lookup skipped under Memcheck");
#endif
#ifdef RU_TEST_MEMCHECK
    /* Valgrind can omit the vDSO from the guest auxiliary vector. */
    if (!vdso_base()) {
        puts("SKIP: vDSO unavailable under Memcheck");
        puts("PASS: dynamic registration, empty buffers, long image paths, "
             "long-path debuglink, lld segment layout");
        return 0;
    }
#endif
    test_vdso();
    printf("PASS: name lookups (dynamic registration, empty buffers, long image paths, "
           "long-path debuglink, lld segment layout, vDSO)\n");
    return 0;
}

#endif /* RU_LONGPATH_PROBE_LIB */
