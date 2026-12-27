/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Address of the vDSO's ELF header in this process, or 0. */
#ifndef VDSO_H
#define VDSO_H

#include <stdint.h>

#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <elf.h>
#include <unistd.h>

static inline uintptr_t vdso_base(void)
{
    /* sysctl(3), KERN_PROC_AUXV: elf_aux_info(3) does not report AT_KPRELOAD. */
    Elf_Auxinfo aux[AT_COUNT];
    size_t size = sizeof(aux);
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_AUXV, getpid()};
    if (sysctl(mib, 4, aux, &size, NULL, 0) != 0)
        return 0;
    for (size_t i = 0; i < size / sizeof(*aux); i++) {
        if (aux[i].a_type == AT_KPRELOAD)
            return aux[i].a_un.a_val;
    }
    return 0;
}
#else
#include <sys/auxv.h>

static inline uintptr_t vdso_base(void)
{
    return getauxval(AT_SYSINFO_EHDR);
}
#endif

#endif
