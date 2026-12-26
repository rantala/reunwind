/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 .eh_frame_hdr fixture for the local libunwind.so.11. It supplies
   unw_get_proc_info_in_range directly, bypassing perf, which discards the table
   encoding, with independently encoded pointers and table pairs
   (`eh-frame-hdr-encodings`), swapped entries (`eh-frame-hdr-scan-fallback`), a
   function around a nested one (`overlapping-fdes`), an index with fewer pairs
   than it declares, raw extended-length records, and readable FDEs or CIEs
   before the advertised start of .eh_frame. scripts/diff-test.sh runs it against reunwind and, with --pinned,
   against the pinned reference: the pin returns -UNW_EINVAL for a pcrel table and
   -UNW_ENOINFO for swapped entries and after a nested FDE, and the raw record
   and out-of-range FDE and CIE cases are skipped. */

#include <assert.h>
#include <libunwind.h>
#include <stdint.h>
#include <string.h>

/* LSB Core 5.0 §§10.5.1, 10.6.1–2. Two signed four-byte pairs follow
   the 12-byte prefix. The CIE and FDEs lie outside the supplied index. */
enum {
    PCREL = 0x1b, DATAREL = 0x3b, UDATA4 = 3,
    HEADER = 28, FRAME = 32, FIRST = FRAME + 20, SECOND = FIRST + 20,
    CODE = 128, NEXT = 160, LENGTH = 16
};
static _Alignas(8) unsigned char image[192];

static void relative(int at, int target, int encoding)
{
    int32_t offset = target - (encoding == PCREL ? at : 0);
    memcpy(image + at, &offset, sizeof(offset));
}

static int lookup_at(int start, int size)
{
    unw_word_t base = (unw_word_t)image;
    unw_proc_info_t pi = {0};
    int rc = unw_get_proc_info_in_range(base + CODE, base + NEXT + LENGTH,
                                       base, size, 0, 0, unw_local_addr_space,
                                       base + start + 1, &pi, 0, NULL);
    if (!rc) {
        assert(pi.start_ip == base + start);
        assert(pi.end_ip == base + start + LENGTH);
    }
    return rc;
}

static int lookup_image(int size)
{
    return lookup_at(NEXT, size);
}

static int lookup(int ptr, int table, int swapped, int size)
{
    /* DWARF 5 §6.4.1 and AMD64 psABI §3.6.2. zR, data alignment -8,
       RIP return column, CFA = RSP + 8. FDEs use pcrel signed words. */
    const unsigned char cie[] = {
        16,0,0,0, 0,0,0,0, 1,'z','R',0, 1,0x78,16,1, PCREL,0x0c,7,8
    };
    memcpy(image + FRAME, cie, sizeof(cie));
    image[0] = 1;
    image[1] = ptr;
    image[2] = UDATA4;
    image[3] = table;
    relative(4, FRAME, ptr);
    image[8] = 2;
    for (int i = 0; i < 2; ++i) {
        int fde = i ? SECOND : FIRST, pc = i ? NEXT : CODE;
        int pair = 12 + 8 * (i ^ swapped);
        relative(pair, pc, table);
        relative(pair + 4, fde, table);
        image[fde] = 16;
        image[fde + 4] = fde + 4 - FRAME;
        relative(fde + 8, pc, PCREL);
        image[fde + 12] = LENGTH;
    }
    return lookup_image(size);
}

/* LSB Core 5.0 §§10.6.1.1–2. The length escape changes neither
   the zero CIE ID nor the four-byte backward CIE pointer. */
static int record(int at, int extended)
{
    if (extended) {
        memset(image + at, 0xff, 4);
        image[at + 4] = 16;
        return at + 12;
    }
    image[at] = 16;
    return at + 4;
}

static void extended_records(void)
{
    for (int mask = 1; mask <= 3; ++mask) {
        memset(image, 0, sizeof(image));
        int id = record(0, mask & 1);
        const unsigned char cie[] = {1,'z','R',0, 1,0x78,16,1, PCREL,0x0c,7,8};
        memcpy(image + id + 4, cie, sizeof(cie));
        int ptr = record(id + 16, mask & 2);
        image[ptr] = ptr;
        relative(ptr + 4, NEXT, PCREL);
        image[ptr + 8] = LENGTH;
        assert(lookup_image(ptr + 16) == 0);
        assert(lookup_image(ptr + 15) == -UNW_EBADFRAME);
    }
}

/* overlapping-fdes, DWARF 5 §6.4.1: FIRST encloses SECOND. The closest
   entry before the last PC is SECOND, which has already ended. */
static void nested_records(int pinned)
{
    unw_word_t base = (unw_word_t)image;
    assert(lookup(PCREL, DATAREL, 0, HEADER) == 0);
    image[FIRST + 12] = 2 * (NEXT - CODE);
    const struct { int ip, start, len; } cases[] = {
        {CODE, CODE, 2 * (NEXT - CODE)}, {NEXT, NEXT, LENGTH},
        {NEXT + LENGTH - 1, NEXT, LENGTH}, {NEXT + LENGTH, CODE, 2 * (NEXT - CODE)},
        {2 * NEXT - CODE - 1, CODE, 2 * (NEXT - CODE)}, {2 * NEXT - CODE, 0, 0},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        unw_proc_info_t pi = {0};
        int rc = unw_get_proc_info_in_range(base, base + 256, base, HEADER, 0, 0,
                                           unw_local_addr_space, base + cases[i].ip,
                                           &pi, 0, NULL);
        if (!cases[i].len || (pinned && cases[i].ip >= NEXT + LENGTH)) {
            assert(rc == -UNW_ENOINFO);
        } else {
            assert(rc == 0 && pi.start_ip == base + cases[i].start);
            assert(pi.end_ip == pi.start_ip + cases[i].len);
        }
    }
}

/* LSB Core 5.0 §10.6.2: fde_count declares pairs that the supplied length
   may not hold. Only complete pairs are searched, so a function in one of
   them is found and any other is missing (libunwind commit d7a541f2). */
static void truncated_index(void)
{
    assert(lookup(PCREL, DATAREL, 0, HEADER) == 0);
    for (int size = HEADER - 1; size >= 12; --size) {
        assert(lookup_at(CODE, size) == (size >= HEADER - 8 ? 0 : -UNW_ENOINFO));
        assert(lookup_at(NEXT, size) == -UNW_ENOINFO);
    }
    const uint32_t counts[] = {3, UINT32_MAX};
    for (unsigned i = 0; i < sizeof(counts) / sizeof(*counts); ++i) {
        memcpy(image + 8, &counts[i], sizeof(counts[i]));
        assert(lookup_at(CODE, HEADER) == 0 && lookup_at(NEXT, HEADER) == 0);
    }
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    assert(lookup(PCREL, DATAREL, 0, HEADER) == 0);
    /* eh-frame-hdr-encodings: the table encoding matters independently
       of the pointer encoding in direct unw_get_proc_info_in_range. */
    assert(lookup(DATAREL, DATAREL, 0, HEADER) == 0);
    assert(lookup(PCREL, PCREL, 0, HEADER) == (pinned ? -UNW_EINVAL : 0));
    /* eh-frame-hdr-scan-fallback: the binary predecessor misses NEXT. */
    assert(lookup(PCREL, DATAREL, 1, HEADER) == (pinned ? -UNW_ENOINFO : 0));
    nested_records(pinned);
    truncated_index();
    if (!pinned) {
        assert(lookup(PCREL, DATAREL, 0, HEADER) == 0);
        /* LSB Core 5.0 §10.6.1–2. Both the selected FDE and its CIE
           must follow eh_frame_ptr even when earlier bytes are readable. */
        relative(4, SECOND + 4, PCREL);
        assert(lookup_image(HEADER) == -UNW_EBADFRAME);
        relative(4, FIRST, PCREL);
        assert(lookup_image(HEADER) == -UNW_EBADFRAME);
        extended_records();
    }
    return 0;
}
