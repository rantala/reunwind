/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Hooks shared by test_ptrace.c and ptrace_batch.c (PTRACE_BATCH_EXPERIMENT). */

#ifndef TEST_PTRACE_BATCH_H
#define TEST_PTRACE_BATCH_H
#include <libunwind-ptrace.h>
#include <sys/types.h>

void check_ptrace_walk(unw_addr_space_t as, void *ui, unw_cursor_t *stopped, int report);
void prepare_ptrace_pages(void);
void unmap_ptrace_guard(void);
void compare_ptrace_reads(pid_t child);
#endif
