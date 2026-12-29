/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2002 Hewlett-Packard Co.

   Permission is hereby granted, free of charge, to any person obtaining
   a copy of this software and associated documentation files (the
   "Software"), to deal in the Software without restriction, including
   without limitation the rights to use, copy, modify, merge, publish,
   distribute, sublicense, and/or sell copies of the Software, and to
   permit persons to whom the Software is furnished to do so, subject to
   the following conditions:

   The above copyright notice and this permission notice shall be
   included in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
   NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
   LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
   OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
   WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE. */
/* Derived from libunwind include/api/libunwind.h.in (commit 80cf98857fbff55f3335be7b304b450b3ce805c3).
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
