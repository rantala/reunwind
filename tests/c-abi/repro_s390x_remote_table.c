/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Standalone Linux reproducer for libunwind 9bec6eeab947. Point NATIVE
   and FOREIGN at installation prefixes of the s390x and x86-64-hosted
   s390x builds. SYSROOT contains the s390x dynamic loader and libc.

   s390x-linux-gnu-gcc -I"$NATIVE/include" repro_s390x_remote_table.c \
       -L"$NATIVE/lib" -Wl,-rpath-link,"$NATIVE/lib" -lunwind-s390x -o native
   qemu-s390x -L "$SYSROOT" -E LD_LIBRARY_PATH="$NATIVE/lib" ./native
   cc -I"$FOREIGN/include" repro_s390x_remote_table.c \
       -L"$FOREIGN/lib" -lunwind-s390x -o foreign
   LD_LIBRARY_PATH="$FOREIGN/lib" ./foreign

   Observed with the pinned libunwind on s390x (QEMU): rc=0, [0x1000,0x1010).
   On x86-64 the same lookup returns -10 (-UNW_ENOINFO). The index word
   returned by access_mem has the value 0xfffff0000000001c on both hosts.
   reunwind returns the expected range with both executables when its
   corresponding library directory is selected with LD_LIBRARY_PATH. */

#define _DEFAULT_SOURCE
#include <endian.h>
#include <inttypes.h>
#include <libunwind-s390x.h>
#include <stdio.h>
#include <string.h>

/* The exported table search used by Linux perf's find_proc_info callback.
   Calling it directly isolates the lookup from cursor and register state. */
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

enum { CODE = 0x1000, END = 0x1010, TABLE = 0x2000 };

/* s390x-cross-endian-table. All target data below is big-endian.
   LSB Core 5.0 §§10.6.1–2 and DWARF 5 §6.4 define the encodings. */
static const unsigned char image[] = {
    /* One datarel/sdata4 index entry relative to TABLE: CODE and the FDE. */
    0xff, 0xff, 0xf0, 0x00,  0, 0, 0, 0x1c,
    /* 0x2008: CIE, zR, code alignment 1, data alignment -8, return r14.
       FDE addresses use pcrel/sdata4. CFA = r15 + 0. */
    0, 0, 0, 16,  0, 0, 0, 0,  1, 'z', 'R', 0,
    1, 0x78, 14, 1,  0x1b, 0x0c, 15, 0,
    /* 0x201c: FDE. CIE at 0x2020 - 24, PC at 0x2024 - 0x1024. */
    0, 0, 0, 16,  0, 0, 0, 24,  0xff, 0xff, 0xef, 0xdc,
    0, 0, 0, 16,  0, 0, 0, 0,
};

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as;
    (void)arg;
    uint64_t word;
    if (write || addr < TABLE || addr - TABLE > sizeof(image) - sizeof(word))
        return -UNW_EINVAL;
    memcpy(&word, image + (addr - TABLE), sizeof(word));
    /* unw_create_addr_space(3) requires host-order words for access_mem. */
    *value = be64toh(word);
    return 0;
}

int main(void)
{
    unw_accessors_t accessors = {.access_mem = access_mem};
    unw_addr_space_t as = unw_create_addr_space(&accessors, __BIG_ENDIAN);
    if (!as) {
        fputs("could not create big-endian s390x address space\n", stderr);
        return 2;
    }
    unw_dyn_info_t table = {
        .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .start_ip = CODE, .end_ip = END,
        .u.rti = {.segbase = TABLE, .table_len = 1, .table_data = TABLE},
    };
    unw_proc_info_t pi = {0};
    int rc = UNW_OBJ(dwarf_search_unwind_table)(as, CODE + 8, &table, &pi, 0, NULL);
    unw_destroy_addr_space(as);
    printf("lookup rc=%d", rc);
    if (rc == 0)
        printf(" range=[%#" PRIx64 ",%#" PRIx64 ")", (uint64_t)pi.start_ip, (uint64_t)pi.end_ip);
    putchar('\n');
    return rc == 0 && pi.start_ip == CODE && pi.end_ip == END ? 0 : 1;
}
