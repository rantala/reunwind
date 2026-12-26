/* SPDX-License-Identifier: MIT */
/* Derived from libunwind include/api/libunwind.h.in (commit 9bec6eeab9471ac3f0f84bbb99f9902291b09070).
 * The staged libunwind-riscv.h supports RV64 only. */

#ifndef UNW_REMOTE_ONLY

#if defined __x86_64__
# include "libunwind-x86_64.h"
#elif defined __aarch64__
# include "libunwind-aarch64.h"
#elif defined __arm__
# include "libunwind-arm.h"
#elif defined __i386__
# include "libunwind-x86.h"
#elif defined __loongarch64
# include "libunwind-loongarch64.h"
#elif defined __s390x__
# include "libunwind-s390x.h"
#elif defined __riscv || defined __riscv__
# include "libunwind-riscv.h"
#else
# error "Unsupported arch"
#endif

#else /* UNW_REMOTE_ONLY */

#if defined __aarch64__
# include "libunwind-aarch64.h"
#elif defined __arm__
# include "libunwind-arm.h"
#elif defined __i386__
# include "libunwind-x86.h"
#elif defined __loongarch64
# include "libunwind-loongarch64.h"
#elif defined __s390x__
# include "libunwind-s390x.h"
#elif defined __riscv || defined __riscv__
# include "libunwind-riscv.h"
#else
# include "libunwind-x86_64.h"
#endif

#endif /* UNW_REMOTE_ONLY */
