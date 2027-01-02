<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# C ABI test fixtures

The programs under [tests/c-abi](../tests/c-abi/) exercise the C libraries
from outside, as C clients do. Each file starts with a comment that says
what it checks. This index lists one line per file and links the
[documented deviations](deviations.md) that each fixture exercises. See
[native Linux targets](native-targets.md) for the verifiers that build and
run them, and [test coverage](test-coverage.md) for measuring the Rust code
they reach.

## Writing fixtures

- Start the file with the SPDX and copyright lines, then a comment that
  names the library and namespace under test and lists the checked
  behaviors. Name each deviation ID the fixture exercises.
- Run the fixture from the verifier for its target and add it to this index.
- Accept `--pinned` when an assertion differs for libunwind, and say in the
  header what it skips or expects instead. The verifiers pass it when they
  run the fixture against libunwind. See
  [reference comparisons](native-targets.md#reference-comparisons).
- Give each name, path and backtrace output its own allocation with
  [`test_alloc`](../tests/c-abi/test_alloc.h). Pass the allocation size to
  the API, in bytes for strings and slots for backtraces. Allocate saved
  register states using the callback's byte count. The deliberately
  unaligned row has one extra byte before the copy.
- Keep stack storage where frame layout matters. Allocate and free outside
  signal handlers and allocator checks.
- Test malformed and truncated inputs alongside the valid case.
- Do not use `raise()` in fixtures that unwind or `longjmp` through its frame
  and can run on musl: older `musl` (such as Ubuntu 24.04's 1.2.4) omits CFI
  and frame pointers in `raise()`. Use an instruction trap or an unwindable
  helper instead.
- Resolve imported library symbols with `dlsym(RTLD_NEXT, ...)` (falling back
  to the direct symbol for static builds) rather than comparing `&fn`, which
  yields a canonical PLT stub in non-PIE builds (`-fno-pie -no-pie`).
- Annotate hand-written assembly helpers with `.cfi_startproc` and
  `.cfi_endproc` so fixtures pass under `-O2 -fomit-frame-pointer`.
- Guard variables used only outside sanitizer builds with `#ifndef RU_TEST_ASAN`
  to avoid `-Werror=unused-variable` under ASan.
- Avoid architecture- and OS-specific flakes: check whether a PAC signature
  actually modified the saved return address (a 7-bit signature on 48-bit VA is
  zero in 1 of 128 runs), and on FreeBSD x86-64 compare only the loaded vDSO
  segment rather than the whole shared page, which carries live kernel clock
  data.

### Helpers

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_alloc.h](../tests/c-abi/test_alloc.h) | Helper: `test_alloc()` gives each fixture output buffer its own malloc block for ASan and Memcheck. | — |
| [test_remote_access.h](../tests/c-abi/test_remote_access.h) | Shared by the i386, LoongArch64, PPC64, RV64 and s390x remote fixtures: positive accessor statuses are failures; a rejected IP write, and except on i386 an odd IP, prevents resume. | [`misaligned-ip`](deviations.md#misaligned-ip-unw_step-man-page), [`remote-resume-errors`](deviations.md#remote-resume-errors-unw_resume-man-page), [`s390x-resume-ip`](deviations.md#s390x-resume-ip-unw_resume-man-page) |
| [test_resume_zero_ip.h](../tests/c-abi/test_resume_zero_ip.h) | Shared by the AArch64, Arm and LoongArch64 remote fixtures: a resume at an IP of zero fails before any register write. | [`resume-zero-ip`](deviations.md#resume-zero-ip-unw_resume-man-page) |
| [test_remote_dynamic.h](../tests/c-abi/test_remote_dynamic.h) | Shared by the AArch64, i386, LoongArch64, PPC64, RV64 and s390x remote fixtures: a registered DYNAMIC procedure by IP and for a cursor, also at an odd list generation. | [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`remote-dyn-list-layout`](deviations.md#remote-dyn-list-layout-unw_create_addr_space-man-page) |
| [asan.h](../tests/c-abi/asan.h) | Helper: `poison_region`/`unpoison_region` for ASan and Memcheck; no-ops in ordinary builds. | — |

## x86-64

The local `libunwind.so.11` and generic `libunwind-x86_64.so.11` fixtures.
[verify-phase0.sh](../scripts/verify-phase0.sh) builds and runs them, and
[diff-test.sh](../scripts/diff-test.sh) reruns the ones that accept
`--pinned` against libunwind.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_remote_unwind.c](../tests/c-abi/test_remote_unwind.c) | Generic libunwind-x86_64.so.11 hosted remote walks, perf-style: short, reversed and shifted .eh_frame_hdr index, 50-rule AVX-512 row and alternate stack, PIE DW_OP_addr and dereference in copied rows, provider ranges with an unknown start, four-byte CIE address relocation, invalid CFI row boundaries and composite locations, JIT lists and names, signal frames, fallbacks (including signal interruptions, query stops and retries across mold `.plt` and `.plt.got` entries, frame-pointer recovery in PLT0 and at unconfirmed jumps and a 2-byte `push %r12` at a guard-page edge), zeroed `shstk_ra` return slot, cache limits, register writes, resume. | [`eh-frame-hdr-scan-fallback`](deviations.md#eh-frame-hdr-scan-fallback-lsb-50-1062), [`fixed-rs-cache-capacity`](deviations.md#fixed-rs-cache-capacity-unw_set_cache_size-man-page), [`remote-dyn-names`](deviations.md#remote-dyn-names-unw_get_proc_name_by_ip-man-page), [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`vsyscall-step-updates-ip`](deviations.md#vsyscall-step-updates-ip-amd64-psabi-v10-322), [`x86-64-last-pop`](deviations.md#x86-64-last-pop-unw_step-man-page), [`x86-64-mold-plt`](deviations.md#x86-64-mold-plt-amd64-psabi-52), [`x86-64-restorer-syscall`](deviations.md#x86-64-restorer-syscall-sigreturn-man-page), [`x86-64-scratch-saves`](deviations.md#x86-64-scratch-saves-dwarf-5-6423), [`x86-64-signal-no-progress`](deviations.md#x86-64-signal-no-progress-unw_step-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page), [`x86-rejected-ip-write`](deviations.md#x86-rejected-ip-write-unw_set_reg-man-page), [`x86-resume-write-error`](deviations.md#x86-resume-write-error-unw_resume-man-page), [`x86-64-truncated-proc-name-offset`](deviations.md#x86-64-truncated-proc-name-offset-unw_get_proc_name-man-page) |
| [test_damaged_image.c](../tests/c-abi/test_damaged_image.c) | Generic x86-64 walks of a 1 KiB target image (index, CFI, signal frame, stack) with each byte changed, each truncation, and a failure or an explicit stop from each access of `unw_step`: documented codes, progress, no writes, bounded reads, unchanged IP and SP on failure, and termination except for the outer `same_value` RIP rule. | — |
| [test_odd_states.c](../tests/c-abi/test_odd_states.c) | Local x86-64 Linux walks from damaged RIP, RSP and RBP (null, non-canonical, guard pages, execute-only and unmapped code), over stacks of random pointers, on `makecontext` stacks, in `clone` children with separate stacks and shared memory (with and without `CLONE_VFORK`), without free descriptors and under seccomp filters. | — |
| [test_layout_and_symbols.c](../tests/c-abi/test_layout_and_symbols.c) | x86-64 ABI layout and smoke test (local and generic, shared and static): save locations, scratch saves, unw_backtrace2. | [`x86-64-scratch-saves`](deviations.md#x86-64-scratch-saves-dwarf-5-6423) |
| [test_cancel.c](../tests/c-abi/test_cancel.c) | A pending `pthread_cancel` is not acted on inside local steps, backtraces and name lookups, which leave no descriptors open. | — |
| [test_resume_signal.c](../tests/c-abi/test_resume_signal.c) | x86-64 unw_resume from signal handlers in both namespaces: mask, registers, FP controls, DWARF save chain, direct resume, walks across null calls, nested signal trampolines on Linux. | [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page), [`direct-signal-resume`](deviations.md#direct-signal-resume-unw_resume-man-page), [`x86-resume-write-error`](deviations.md#x86-resume-write-error-unw_resume-man-page) |
| [test_phase3_apis.c](../tests/c-abi/test_phase3_apis.c) | Local libunwind.so.11 API sweep: names, ELF image (and negative process IDs), tables (rejecting oversized images), local `access_reg` error precedence, dynamic registration, deterministic initialized register states, resume, cache size, phdr hook. | [`elf-image-short-path`](deviations.md#elf-image-short-path-unw_get_elf_filename_by_ip-man-page), [`empty-name-buffer`](deviations.md#empty-name-buffer-unw_get_proc_name_by_ip-man-page), [`fixed-rs-cache-capacity`](deviations.md#fixed-rs-cache-capacity-unw_set_cache_size-man-page), [`x86-64-truncated-filename-offset`](deviations.md#x86-64-truncated-filename-offset-unw_get_elf_filename_by_ip-man-page) |
| [test_relative_fde.c](../tests/c-abi/test_relative_fde.c) | Local, ptrace and core lookup and stepping with text-relative FDEs and split GOT sections, including missing headers, a damaged index and concurrent results. | [`eh-frame-hdr-section-scan`](deviations.md#eh-frame-hdr-section-scan-lsb-50-1062) |
| [test_eh_frame_hdr.c](../tests/c-abi/test_eh_frame_hdr.c) | Local x86-64 unw_get_proc_info_in_range on crafted .eh_frame_hdr encodings, a custom iterator with its own GOT, swapped pairs, functions before the first shifted key, two nested functions hidden by shifted keys, PLT fallback after a retry finds a truncated record, nested FDEs, a run of nine equal starts, an index shorter than its declared count and extended-length CIEs and FDEs; --pinned for diff-test.sh. | [`eh-frame-hdr-encodings`](deviations.md#eh-frame-hdr-encodings-lsb-50-1062), [`eh-frame-hdr-scan-fallback`](deviations.md#eh-frame-hdr-scan-fallback-lsb-50-1062), [`overlapping-fdes`](deviations.md#overlapping-fdes-dwarf-5-641) |
| [test_mold_plt.c](../tests/c-abi/test_mold_plt.c) | Local unw_is_plt_entry and unw_step on every live mold `.plt` entry, including canonical and rewritten slots, and on ordinary and IFUNC `.plt.got` stubs. Supports --pinned for [differential checks](building.md#verify-the-x86-64-c-abi) with `REUNWIND_MOLD`. | [`x86-64-mold-plt`](deviations.md#x86-64-mold-plt-amd64-psabi-52) |
| [test_plt_entry.c](../tests/c-abi/test_plt_entry.c) | Local unw_is_plt_entry on an LLD .iplt stub in a non-PIE and unw_step from synthetic mold `.plt` and `.plt.got` entries without CFI or a frame pointer. Supports --pinned for diff-test.sh. | [`x86-64-mold-plt`](deviations.md#x86-64-mold-plt-amd64-psabi-52), [`x86-64-plt-sections`](deviations.md#x86-64-plt-sections-amd64-psabi-52) |
| [test_overlapping_fdes.c](../tests/c-abi/test_overlapping_fdes.c) | Checks both ends of the range LLD omits from the index, the enclosing range after it and the local walk with and without section bounds using [overlapping_fdes.S](../tests/c-abi/overlapping_fdes.S). | [`overlapping-fdes`](deviations.md#overlapping-fdes-dwarf-5-641) |
| [test_expression_stack.c](../tests/c-abi/test_expression_stack.c) | Local x86-64 CFA expression stack (128/129 slots) and step (8,192/8,193) limits, `DW_OP_bregx` with unknown registers, an encoded caller address and a CFA offset above the signed limit. Includes --pinned for diff-test.sh. | [`unsigned-cfa-offset`](deviations.md#unsigned-cfa-offset-dwarf-5-6422), [`dwarf-expression-stack`](deviations.md#dwarf-expression-stack-dwarf-5-251), [`dwarf-expression-steps`](deviations.md#dwarf-expression-steps-dwarf-5-2515), [`expression-unknown-register`](deviations.md#expression-unknown-register-dwarf-5-2512) |
| [test_find_debug_frame.c](../tests/c-abi/test_find_debug_frame.c) | dwarf_find_debug_frame, local and generic, x86-64 PIE and AArch64: embedded, split, zlib, zstd, MiniDebugInfo, missing, negative load bias. | — |
| [find_debug_frame.S](../tests/c-abi/find_debug_frame.S) | .debug_frame-only leaf with an end label, the target for test_find_debug_frame.c. | — |
| [test_debug_frame.c](../tests/c-abi/test_debug_frame.c) | Generic remote steps through .debug_frame-only functions with perf-style ELF lookup; bounded re-parse, bare "S" CIE, split debuglink FDEs from ptrace and a GDB core; zlib, .zdebug_frame, zstd, MiniDebugInfo, damaged checksums and trailing zlib or XZ data. | [`compressed-debug-frame`](deviations.md#compressed-debug-frame-sysv-gabi-ch-4), [`minidebuginfo-cfi`](deviations.md#minidebuginfo-cfi-gdb-manual-184) |
| [debug_frame_fixture.S](../tests/c-abi/debug_frame_fixture.S) | x86-64 functions without a frame pointer, CFI only in .debug_frame, one .cfi_signal_frame. | — |
| [test_debug_dirs.c](../tests/c-abi/test_debug_dirs.c) | Resolves a stripped DSO's local function from separate debuginfo, including two-byte note alignment, missing and mismatched IDs, entry and interior PCs in deleted DSOs with separate or combined loads, reused segment offsets and incorrect load bias. | [`build-id-debug-file-match`](deviations.md#build-id-debug-file-match-gdb-manual-183), [`debuglink-global-dir`](deviations.md#debuglink-global-dir-gdb-manual-183) |
| [test_diff_oracle.c](../tests/c-abi/test_diff_oracle.c) | diff-test.sh oracle: prints strerror/regname tables and local backtraces to compare with the reference. | — |
| [test_perf_probe.c](../tests/c-abi/test_perf_probe.c) | Compile/link probe for the exact perf x86_64 remote API surface on libunwind-x86_64.so.11. | — |
| [test_local_stack.c](../tests/c-abi/test_local_stack.c) | Seven uncached x86-64 local steps on a signal stack, with a 28 KiB release budget including the signal frame. | — |
| [test_setjmp.c](../tests/c-abi/test_setjmp.c) | Jumps with libunwind-setjmp: return values, preserved registers, a frame extended after setjmp, functions split into hot and cold parts, signal masks, handlers on alternate stacks below and above the thread's stack, Linux x86-64 nested signal restorers. On x86-64 musl and FreeBSD also aborts for a returned frame or across a CFI-less, frame-pointerless intermediate frame. On FreeBSD also `longjmperror`, the mask that `longjmp` restores and, on x86-64, the floating-point control words. | [`setjmp-extended-frame`](deviations.md#setjmp-extended-frame-libunwind-setjmp-man-page) |
| [test_sigprof.c](../tests/c-abi/test_sigprof.c) | Local SIGPROF sampling during allocation, dlopen, policy changes, registration and loader lock. Checks default and custom iterator bounds for unlinked DSOs, extended section numbering, relocated program headers with an oversized `PT_GNU_EH_FRAME` memory extent on glibc and musl, and RLIMIT_NOFILE=0 on glibc. | — |
| [sigprof_allocator.c](../tests/c-abi/sigprof_allocator.c) | LD_PRELOAD allocator interposer that exits 14 if malloc/calloc/realloc/free runs in the SIGPROF handler. | — |
| [unlinked.c](../tests/c-abi/unlinked.c) | DSO without a frame pointer for x86-64 stepping and AArch64 lookup after unlink. | — |
| [test_cursor_overlap.c](../tests/c-abi/test_cursor_overlap.c) | Debug-build generic x86_64 cursor claims: concurrent misuse gets -UNW_EINVAL; copies, handoff, signal handler. | — |

## Caches, JIT registration and native helpers

Shared fixtures for dynamic registration, name lookup and the cache, plus
native checks that several target verifiers build.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_native_cache.c](../tests/c-abi/test_native_cache.c) | Native local-cursor cache: policies, `unw_set_cache_size` limits, phdr-iterator replacement, flush during a miss; plus x86-64 diff-test. | [`fixed-rs-cache-capacity`](deviations.md#fixed-rs-cache-capacity-unw_set_cache_size-man-page) |
| [test_dyn_cache.c](../tests/c-abi/test_dyn_cache.c) | x86-64 local, generic and static: JIT register/cancel invalidates cached rows; oldest of 4,097 names; cancellation during iteration. | [`dyn-registration-flushes-cache`](deviations.md#dyn-registration-flushes-cache-_u_dyn_cancel-man-page) |
| [test_mixed_cache.c](../tests/c-abi/test_mixed_cache.c) | AArch64 mixed pairs in both link orders check resize rejection, cross-library cache flushes, by-IP lookup and remote table and range searches. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page) |
| [test_flush_forward.c](../tests/c-abi/test_flush_forward.c) | Every target: `unw_flush_cache` of this project forwards each flush of a foreign space to a stand-in peer library, also when flushes overlap in threads or a signal handler, and bounds recursion. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page) |
| [test_mixed_flush.c](../tests/c-abi/test_mixed_flush.c) | Every target: `unw_flush_cache` from one implementation on a space of the other, with a full cache, for remote and local spaces. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page) |
| [test_musl_signal.c](../tests/c-abi/test_musl_signal.c) | x86-64 static musl name lookup under the VM lock, alternate stack usage and errno. | — |
| [test_musl_shared.c](../tests/c-abi/test_musl_shared.c) | Shared x86-64 libunwind on dynamic musl: walks from a signal handler through a shared library to main, with and without `.eh_frame_hdr`, `unw_init_local2`, both backtrace functions and `unw_resume`. | — |
| [x86_64_mold_plt.h](../tests/c-abi/x86_64_mold_plt.h) | Shared local and remote samples of a mold resolver, ordinary, canonical and rewritten (`JMP rel32` and `JMPABS`) `.plt` entries and 8-byte and 16-byte `.plt.got` stubs. | [`x86-64-mold-plt`](deviations.md#x86-64-mold-plt-amd64-psabi-52) |
| [x86_64_context.h](../tests/c-abi/x86_64_context.h) | General registers of the Linux and FreeBSD x86-64 `ucontext_t` by index. | — |
| [vdso.h](../tests/c-abi/vdso.h) | Address of the vDSO on Linux and FreeBSD. | — |
| [test_name_lookup.c](../tests/c-abi/test_name_lookup.c) | Sectionless GNU and SysV hash lookup. x86-64 local/generic name and filename lookups: JIT names, empty buffers, long paths, debuglink, lld, vDSO and remote word-read errors, failed anonymous image copies, newline path, MiniDebugInfo, surviving thread after leader exit. | [`empty-name-buffer`](deviations.md#empty-name-buffer-unw_get_proc_name_by_ip-man-page), [`elf-image-short-path`](deviations.md#elf-image-short-path-unw_get_elf_filename_by_ip-man-page), [`proc-thread-self-fallback`](deviations.md#proc-thread-self-fallback-unw_get_proc_name-man-page) |
| [test_jit_cancel.c](../tests/c-abi/test_jit_cancel.c) | x86-64 local/generic: `_U_dyn_cancel` blocks until an in-progress JIT name copy completes. | — |
| [test_jit_standalone.c](../tests/c-abi/test_jit_standalone.c) | Generic x86-64 static and shared builds check JIT list parity, names, tables and cached rows across paused updates, and rejection of libunwind's local space. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page), [`dyn-registration-flushes-cache`](deviations.md#dyn-registration-flushes-cache-_u_dyn_cancel-man-page) |
| [bench_jit_name.c](../tests/c-abi/bench_jit_name.c) | Times `unw_get_proc_name_by_ip` with one live JIT registration (8/32/128-byte names), local and generic. | — |
| [test_native_dynamic.c](../tests/c-abi/test_native_dynamic.c) | Native JIT table registration: steps, walks during concurrent registration, same-PC replacement, cancellation during iteration, alias/handler, ELF32 data-relative records, Arm EXIDX `get_proc_info_by_ip`, short aliases of both frame formats and aliased `DW_OP_addr`, FDE-boundary samples. | [`dyn-registration-flushes-cache`](deviations.md#dyn-registration-flushes-cache-_u_dyn_cancel-man-page), [`arm-dwarf-got`](deviations.md#arm-dwarf-got-lsb-50-1051) |
| [test_native_reg_state.c](../tests/c-abi/test_native_reg_state.c) | Native `unw_reg_states_iterate` stop and `unw_apply_reg_state` result match `unw_step` on all native backends. | — |
| [test_no_frame_header.c](../tests/c-abi/test_no_frame_header.c) | Local walk and `unw_get_proc_info` in a program linked with `--no-eh-frame-hdr` on x86-64, i386, AArch64, RV64, LoongArch64 and s390x. | [`x86-unindexed-eh-frame`](deviations.md#x86-unindexed-eh-frame-lsb-50-1062) |
| [test_native32_bias.c](../tests/c-abi/test_native32_bias.c) | i386/Arm synthetic ELF32 below link address: gp via file and iterator, datarel FDE, excessive FDE count, negative and high positive bias in raw and retained debug tables. | [`arm-dwarf-got`](deviations.md#arm-dwarf-got-lsb-50-1051) |
| [test_native64_proc_info.c](../tests/c-abi/test_native64_proc_info.c) | RV64/LoongArch64/s390x: gp equals DT_PLTGOT, descriptor lifetime across a generic step, UINT64_MAX lookup. | [`s390x-proc-info`](deviations.md#s390x-proc-info-unw_get_proc_info-man-page) |

## i386

Hosted on x86-64 by `verify-remote.sh x86` and run natively under QEMU by
`verify-x86-native.sh`.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_x86_context.c](../tests/c-abi/test_x86_context.c) | Native i386 libunwind.so.11 getcontext/_Ux86_setcontext: fpregs points at the FSAVE area; EAX and x87 control word restored. | — |
| [test_x86_frames.c](../tests/c-abi/test_x86_frames.c) | Native i386 local walk over x86_native_frames.S (CFI or EBP chain), both namespaces; checks EIP/ESP/ESI, output diffed against the reference. | — |
| [test_x86_generic.c](../tests/c-abi/test_x86_generic.c) | Native i386 generic libunwind-x86.so.11 with base _ULx86: cursor parity, preinit publication, direct access_reg, error precedence, static co-link. | [`x86-selector-width`](deviations.md#x86-selector-width-unw_set_reg-man-page) |
| [test_x86_layout.c](../tests/c-abi/test_x86_layout.c) | Compile-time i386 GNU/Linux header checks: ABI sizes and alignments, register numbering, signal-frame offsets; runs under qemu-i386. | — |
| [test_x86_metadata.c](../tests/c-abi/test_x86_metadata.c) | Native i386 local metadata: names, filenames, proc info and GP, ELF/DWARF table helpers, iterate_phdr, .debug_frame-only CFI. | — |
| [test_x86_native.c](../tests/c-abi/test_x86_native.c) | Native i386 local cursor, both namespaces: capture/backtrace parity, private overrides, direct access_reg, Rust-only error probes, zero-PC EBP chain, SIMD CFI resume. | [`x86-selector-width`](deviations.md#x86-selector-width-unw_set_reg-man-page), [`x86-simd-cfi`](deviations.md#x86-simd-cfi-sysv-intel386-psabi-v12-221), [`x86-frame-pointer-below-sp`](deviations.md#x86-frame-pointer-below-sp-sysv-intel386-psabi-v12-222) |
| [test_x86_remote.c](../tests/c-abi/test_x86_remote.c) | i386 remote accessor fixture (hosted x86-64 and native QEMU): CFI, signal frames, resume, names, dyn list, distinct index/GOT bases, range lookups, oversized FDE counts, null calls, accessor stops and foreign handles. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page), [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`x86-readonly-esp`](deviations.md#x86-readonly-esp-unw_set_reg-man-page), [`x86-rejected-ip-write`](deviations.md#x86-rejected-ip-write-unw_set_reg-man-page), [`x86-signal-eflags`](deviations.md#x86-signal-eflags-unw_resume-man-page), [`x86-signal-fpreg-width`](deviations.md#x86-signal-fpreg-width-unw_set_fpreg-man-page), [`x86-ebp-resume`](deviations.md#x86-ebp-resume-unw_resume-man-page), [`x86-simd-cfi`](deviations.md#x86-simd-cfi-sysv-intel386-psabi-v12-221), [`x86-resume-write-error`](deviations.md#x86-resume-write-error-unw_resume-man-page), [`x86-saved-pc-error`](deviations.md#x86-saved-pc-error-unw_step-man-page), [`x86-frame-pointer-below-sp`](deviations.md#x86-frame-pointer-below-sp-sysv-intel386-psabi-v12-222), [`fallback-stop-unwind`](deviations.md#fallback-stop-unwind-unw_create_addr_space-man-page), [`empty-name-buffer`](deviations.md#empty-name-buffer-unw_get_proc_name_by_ip-man-page), [`remote-dyn-list-layout`](deviations.md#remote-dyn-list-layout-unw_create_addr_space-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [test_x86_resume.c](../tests/c-abi/test_x86_resume.c) | Native i386 unw_resume in ordinary/direct/walk modes: EBP-chain registers, unreadable spill, zero-EIP rejection, signals during resume, null-call backtraces, selectors, FP widths, signal mask. | [`x86-ebp-resume`](deviations.md#x86-ebp-resume-unw_resume-man-page), [`x86-selector-width`](deviations.md#x86-selector-width-unw_set_reg-man-page), [`x86-signal-fpreg-width`](deviations.md#x86-signal-fpreg-width-unw_set_fpreg-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [x86_native_frames.S](../tests/c-abi/x86_native_frames.S) | Assembly parent (CFI) and middle frame (CFI, or EBP-only with no FDE) for test_x86_frames.c. | — |

## AArch64

Hosted on x86-64 by `verify-remote.sh aarch64` and run natively under QEMU
by `verify-aarch64-native.sh`.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [aarch64_context.h](../tests/c-abi/aarch64_context.h) | Registers of the Linux and FreeBSD arm64 `ucontext_t`, and `AT_HWCAP`. | — |
| [test_aarch64_backtrace.c](../tests/c-abi/test_aarch64_backtrace.c) | Native local libunwind.so.11 backtrace APIs: backtrace alias, implicit/explicit/signal contexts, buffer bounds, --dump diff against libunwind. | — |
| [test_aarch64_debug_level.c](../tests/c-abi/test_aarch64_debug_level.c) | Exe image path and writable _UIaarch64_debug_level in libunwind.so.11 and libunwind-aarch64.so.11 under QEMU. | — |
| [test_aarch64_fpreg.c](../tests/c-abi/test_aarch64_fpreg.c) | Native local/generic V0–V31 access, D8/D9 spill width and writes, X30/X19 recovered from D0/D1 after BRK. | [`aarch64-fpreg-width`](deviations.md#aarch64-fpreg-width-aadwarf64-41), [`aarch64-simd-sources`](deviations.md#aarch64-simd-sources-aadwarf64-41) |
| [test_aarch64_generic.c](../tests/c-abi/test_aarch64_generic.c) | Generic libunwind-aarch64.so.11 local cursor (shared and static) matches _ULaarch64 IP/SP; accessors; phdr iterator use. | — |
| [test_aarch64_layout.c](../tests/c-abi/test_aarch64_layout.c) | Staged AArch64 header sizes, alignments, register numbers, rt_sigframe offsets and header-only unw_getcontext. | — |
| [test_aarch64_local_only.c](../tests/c-abi/test_aarch64_local_only.c) | Local-only libunwind.so.11 rejects address-space creation and unw_init_remote; unw_init_local still steps. | — |
| [test_aarch64_metadata.c](../tests/c-abi/test_aarch64_metadata.c) | Native proc name, ELF filename and proc info (by IP, in range), truncation and missing cases, local access_mem. | — |
| [test_aarch64_native.c](../tests/c-abi/test_aarch64_native.c) | Native local/generic init and step, saved VG in x19, PROT_NONE classification, x19/d8 resume, signal resume and mask, null-call recovery, `.cfi_signal_frame` `UNW_AARCH64_PC` agreement, damaged-record `unw_resume` rejection. | [`aarch64-saved-vg`](deviations.md#aarch64-saved-vg-aadwarf64-41), [`aarch64-signal-read`](deviations.md#aarch64-signal-read-unw_is_signal_frame-man-page), [`aarch64-fpreg-width`](deviations.md#aarch64-fpreg-width-aadwarf64-41) |
| [test_aarch64_phdr.c](../tests/c-abi/test_aarch64_phdr.c) | Unlinked split DSO and local custom phdr iterators including executable-only, unsupported .eh_frame_hdr version falls back to .eh_frame, invalid encodings and CIEs propagate errors, empty, reset. | [`eh-frame-hdr-version-fallback`](deviations.md#eh-frame-hdr-version-fallback-lsb-50-1062) |
| [test_aarch64_plt.c](../tests/c-abi/test_aarch64_plt.c) | Local unw_is_plt_entry on the puts PLT entry, an LSL #12 variant and non-PLT code. | — |
| [test_aarch64_remote.c](../tests/c-abi/test_aarch64_remote.c) | Generic AArch64 remote callbacks (hosted x86-64 and native): fallback, PAC (including undefined signing state), `DW_SUB_OP_AARCH64_sign` rejection, VG, vectors/Z spills, signals (including truncated-after-FPSIMD samples, zero-magic and SVE flags validation), null calls, accessor stops, names, DYNAMIC registrations, resume. | [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`aarch64-frameless-leaf`](deviations.md#aarch64-frameless-leaf-aapcs64-646), [`aarch64-fallback-pac`](deviations.md#aarch64-fallback-pac-aapcs64-646), [`aarch64-frame-record-validity`](deviations.md#aarch64-frame-record-validity-aapcs64-646), [`aarch64-return-pc`](deviations.md#aarch64-return-pc-aapcs64-65), [`aarch64-saved-vg`](deviations.md#aarch64-saved-vg-aadwarf64-41), [`aarch64-dw-op-operation`](deviations.md#aarch64-dw-op-operation-aadwarf64-45), [`aarch64-elr-mode`](deviations.md#aarch64-elr-mode-aadwarf64-41), [`aarch64-simd-sources`](deviations.md#aarch64-simd-sources-aadwarf64-41), [`aarch64-fpreg-width`](deviations.md#aarch64-fpreg-width-aadwarf64-41), [`aarch64-z-alias`](deviations.md#aarch64-z-alias-aadwarf64-41), [`aarch64-signal-read`](deviations.md#aarch64-signal-read-unw_is_signal_frame-man-page), [`aarch64-sigreturn-svc`](deviations.md#aarch64-sigreturn-svc-unw_is_signal_frame-man-page), [`aarch64-resume-write-error`](deviations.md#aarch64-resume-write-error-unw_resume-man-page), [`aarch64-target-order`](deviations.md#aarch64-target-order-unw_create_addr_space-man-page), [`fallback-stop-unwind`](deviations.md#fallback-stop-unwind-unw_create_addr_space-man-page), [`step-without-fp-registers`](deviations.md#step-without-fp-registers-unw_step-man-page), [`step-without-sampled-register`](deviations.md#step-without-sampled-register-unw_step-man-page), [`aarch64-pac-ret-pc`](deviations.md#aarch64-pac-ret-pc-aadwarf64-44) |
| [test_aarch64_live_vg.c](../tests/c-abi/test_aarch64_live_vg.c) | Initial VG in captures, inline and extended signal records, CFA stepping across scalable stack teardown with ordinary and signed factored offsets and non-SVE availability. | [`aarch64-sve-epilogue`](deviations.md#aarch64-sve-epilogue-dwarf-5-6422), [`aarch64-signal-vg`](deviations.md#aarch64-signal-vg-aadwarf64-41) |
| [test_aarch64_pac.c](../tests/c-abi/test_aarch64_pac.c) | Indexed lookup of callers of frames signed with SP or with SP and PC, through each signing opcode, saved states and a reserved state, and `DW_OP_AARCH64_operation` / `DW_SUB_OP_AARCH64_sign` with and without HWCAP; --pinned. | [`aarch64-pac-ret-pc`](deviations.md#aarch64-pac-ret-pc-aadwarf64-44), [`aarch64-dw-op-operation`](deviations.md#aarch64-dw-op-operation-aadwarf64-45) |
| [test_aarch64_signal_fpreg.c](../tests/c-abi/test_aarch64_signal_fpreg.c) | Local signal and ordinary resume of V8/V15 from D saves and Z spills at vector lengths 16 and 256. | [`aarch64-z-alias`](deviations.md#aarch64-z-alias-aadwarf64-41) |
| [test_aarch64_tables.c](../tests/c-abi/test_aarch64_tables.c) | Native local/generic ELF image, dwarf_find_unwind_table and dwarf_search_unwind_table bounds and GP. | — |

## Armv7 hard-float

Hosted on x86-64 by `verify-remote.sh arm` and run natively under QEMU by
`verify-arm-native.sh`. The verifiers rerun method selection in fresh
processes with `UNW_ARM_UNWIND_METHOD` set before and after cursor
initialization.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [arm_context.h](../tests/c-abi/arm_context.h) | Registers of the Linux and FreeBSD `ucontext_t` on 32-bit Arm. | — |
| [arm_native_frames.S](../tests/c-abi/arm_native_frames.S) | Arm parent and Thumb child EHABI/DWARF frames, plus an LR-in-S0 VFP frame, for test_arm_native.c. | [`arm-vfp-register-source`](deviations.md#arm-vfp-register-source-dwarf-5-641) |
| [arm_resume_frames.S](../tests/c-abi/arm_resume_frames.S) | An Arm return through LR, an interrupt with no libc wrapper, a second DWARF signal row, CANTUNWIND and finish leaves. | — |
| [test_arm_backtrace.c](../tests/c-abi/test_arm_backtrace.c) | libgcc _Unwind_Backtrace through a local libunwind EHABI entry naming the Rust personality stub stops with _URC_FAILURE. | — |
| [test_arm_compat_signal.c](../tests/c-abi/test_arm_compat_signal.c) | Local libunwind recognizes and steps arm64 CONFIG_COMPAT Arm and Thumb legacy and realtime kernel restorers. | [`arm-sigreturn-recognition`](deviations.md#arm-sigreturn-recognition-unw_is_signal_frame-man-page) |
| [test_arm_generic.c](../tests/c-abi/test_arm_generic.c) | Native generic libunwind-arm: address space ready in preinit, generic cursors match _ULarm, phdr hook isolated. | — |
| [test_arm_layout.c](../tests/c-abi/test_arm_layout.c) | Header-only Arm ABI layout and sigframe asserts plus unw_getcontext capture, built -marm and -mthumb. | — |
| [test_arm_metadata.c](../tests/c-abi/test_arm_metadata.c) | Native ELF32 metadata: Thumb name offsets, adjacent functions and boundary caller, EXIDX and DWARF ranges and GOT, EXIDX personality and LSDA, method word before init. | [`arm-method-before-init`](deviations.md#arm-method-before-init-unw_get_proc_info_by_ip-man-page), [`arm-exidx-lsda`](deviations.md#arm-exidx-lsda-unw_get_proc_info-man-page), [`arm-thumb-name-bounds`](deviations.md#arm-thumb-name-bounds-aaelf32-553), [`arm-exidx-return-ip`](deviations.md#arm-exidx-return-ip-dwarf-5-644) |
| [test_arm_native.c](../tests/c-abi/test_arm_native.c) | Mixed Arm/Thumb local and generic walks via EXIDX or DWARF, plus caller recovery from D0. | [`arm-vfp-register-source`](deviations.md#arm-vfp-register-source-dwarf-5-641) |
| [test_arm_remote.c](../tests/c-abi/test_arm_remote.c) | Hosted and native libunwind-arm callbacks: EXIDX/DWARF lookup, JIT registrations, boundary caller names, stepping, signals, null calls, VFP, stops, caching, resume (including halfword Thumb stop PCs) and foreign handles. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page), [`remote-dyn-list-layout`](deviations.md#remote-dyn-list-layout-unw_create_addr_space-man-page), [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`arm-invalid-exidx-fallback`](deviations.md#arm-invalid-exidx-fallback-ehabi32-6), [`arm-dwarf-got`](deviations.md#arm-dwarf-got-lsb-50-1051), [`arm-metadata-storage`](deviations.md#arm-metadata-storage-unw_create_addr_space-man-page), [`arm-sigreturn-recognition`](deviations.md#arm-sigreturn-recognition-unw_is_signal_frame-man-page), [`arm-exidx-return-ip`](deviations.md#arm-exidx-return-ip-dwarf-5-644), [`arm-consumed-lr`](deviations.md#arm-consumed-lr-ehabi32-103), [`arm-cantunwind-same-frame`](deviations.md#arm-cantunwind-same-frame-unw_step-man-page), [`arm-exidx-last-byte`](deviations.md#arm-exidx-last-byte-ehabi32-52), [`arm-exidx-only-stop`](deviations.md#arm-exidx-only-stop-ehabi32-6), [`arm-estopunwind-lr-fallback`](deviations.md#arm-estopunwind-lr-fallback-unw_step-man-page), [`arm-upper-vfp`](deviations.md#arm-upper-vfp-aapcs32-6121), [`arm-remote-dwarf-step`](deviations.md#arm-remote-dwarf-step-dwarf-5-64), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [test_arm_remote_vfp.c](../tests/c-abi/test_arm_remote_vfp.c) | Hosted and native DWARF-saved VFP reads, save locations, writes, upper bank and LR recovered from S0. | [`arm-upper-vfp`](deviations.md#arm-upper-vfp-aapcs32-6121), [`arm-vfp-register-source`](deviations.md#arm-vfp-register-source-dwarf-5-641), [`arm-remote-dwarf-step`](deviations.md#arm-remote-dwarf-step-dwarf-5-64), [`step-without-fp-registers`](deviations.md#step-without-fp-registers-unw_step-man-page) |
| [test_arm_resume.c](../tests/c-abi/test_arm_resume.c) | Local and generic armhf ordinary and signal resume with separate LR and PC, D8 slot alias, misaligned/zero IP rejection, signal mask, CANTUNWIND leaf, second signal row, null-call recovery. | [`arm-local-vfp-alias`](deviations.md#arm-local-vfp-alias-unw_create_addr_space-man-page), [`arm-sigreturn-recognition`](deviations.md#arm-sigreturn-recognition-unw_is_signal_frame-man-page), [`arm-resume-mask`](deviations.md#arm-resume-mask-unw_resume-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |

## RV64 LP64D

Hosted on x86-64 by `verify-remote.sh riscv` and run natively under QEMU
by `verify-riscv-native.sh`.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [riscv_context.h](../tests/c-abi/riscv_context.h) | Registers of the Linux and FreeBSD riscv64 `ucontext_t`, and the system call that signals a thread. | — |
| [test_riscv_generic.c](../tests/c-abi/test_riscv_generic.c) | Generic libunwind-riscv: local space exists before preinit; _UL, init_local2 and init_remote cursors agree. | — |
| [test_riscv_layout.c](../tests/c-abi/test_riscv_layout.c) | RV64 header layout, register numbers, signal-frame offsets, API symbol names and libc getcontext compatibility. | — |
| [test_riscv_local_abi.c](../tests/c-abi/test_riscv_local_abi.c) | Native RV64: walk through a no-CFI assembly caller, setcontext round trip, metadata, backtrace, resume with a0 and fs0. | — |
| [test_riscv_native.c](../tests/c-abi/test_riscv_native.c) | Local RV64 call chain that recovers s2 and prints caller IPs and CFA changes for diffing against libunwind. | — |
| [test_riscv_remote.c](../tests/c-abi/test_riscv_remote.c) | Remote RV64 (hosted and QEMU): vlenb CFA through callbacks and ptrace, no-CFI prologue scans (including Zcb ALU and reserved `LOAD` `funct3 = 7`), perf short reads, Zicfiss missing-`ssp` stop and supplied-`ssp` one-shot recovery, boundary caller names, null calls, error propagation, DYNAMIC registrations, register states. | [`riscv-companion-vlenb`](deviations.md#riscv-companion-vlenb-risc-v-psabi-dwarf-register-numbers), [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`fallback-stop-unwind`](deviations.md#fallback-stop-unwind-unw_create_addr_space-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page), [`expression-unknown-register`](deviations.md#expression-unknown-register-dwarf-5-2512), [`riscv-fp-register-source`](deviations.md#riscv-fp-register-source-dwarf-5-641) |
| [test_riscv_signal.c](../tests/c-abi/test_riscv_signal.c) | Live RV64 signal-frame resume with edited a0, fs0 and PC; t1, mask, alternate stack restored and null-call recovery. | [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [test_riscv_vector_cfi.c](../tests/c-abi/test_riscv_vector_cfi.c) | Local Clang vector CFA expression at a given vlenb, with the return address in ft0. | [`riscv-fp-register-source`](deviations.md#riscv-fp-register-source-dwarf-5-641) |

## LoongArch64

Hosted on x86-64 by `verify-remote.sh loongarch64` and run natively under
QEMU by `verify-loongarch64-native.sh`.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_loongarch64_layout.c](../tests/c-abi/test_loongarch64_layout.c) | Compile-time checks of the LoongArch64 header, type sizes, register aliases and Linux signal-frame layout against libunwindned baseline. | — |
| [test_loongarch64_native.c](../tests/c-abi/test_loongarch64_native.c) | Local and generic native cursor: terminal leaf frame, metadata, save locations, FP rejection, backtraces, one step and resume with edited a0. | — |
| [test_loongarch64_remote.c](../tests/c-abi/test_loongarch64_remote.c) | Remote LoongArch64 (hosted and QEMU): indexed relative FDEs without R, r1/PC slots, rejected writes, resume, prologue scan seeded by get_proc_name, signal frames, leaf rows, boundary caller names, null calls, DYNAMIC registrations. | [`loongarch64-implicit-pcrel`](deviations.md#loongarch64-implicit-pcrel-lsb-50-10612), [`loongarch64-signal-ip`](deviations.md#loongarch64-signal-ip-unw_set_reg-man-page), [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`loongarch64-prologue-scan`](deviations.md#loongarch64-prologue-scan-loongarch-pcs-the-stack), [`fallback-stop-unwind`](deviations.md#fallback-stop-unwind-unw_create_addr_space-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [test_loongarch64_resume_fp.c](../tests/c-abi/test_loongarch64_resume_fp.c) | Resumes past a frame that spilled and overwrote fs0, both ordinarily and across a signal frame. | [`loongarch64-resume-fp`](deviations.md#loongarch64-resume-fp-dwarf-5-642) |
| [test_loongarch64_signal.c](../tests/c-abi/test_loongarch64_signal.c) | Live signal-frame resume with edited PC and a0; null-call recovery; the FAILED_SCAN build must still keep a4 and the mask. | [`loongarch64-signal-ip`](deviations.md#loongarch64-signal-ip-unw_set_reg-man-page), [`loongarch64-signal-retry`](deviations.md#loongarch64-signal-retry-unw_resume-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [capture_loongarch64_signal.c](../tests/c-abi/capture_loongarch64_signal.c) | Helper that snapshots a guest LoongArch64 signal frame for the Rust cursor replay test. | — |

## s390x

Hosted on x86-64 by `verify-remote.sh s390x` and run natively under QEMU
by `verify-s390x-native.sh`.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_s390x_generic.c](../tests/c-abi/test_s390x_generic.c) | Generic libunwind-s390x: local space exists before preinit; _UL, init_local2 and init_remote cursors agree. | — |
| [test_s390x_layout.c](../tests/c-abi/test_s390x_layout.c) | s390x header and ucontext layout against libunwindned baseline, plus a runtime PSW and r15 alignment check. | — |
| [test_s390x_native.c](../tests/c-abi/test_s390x_native.c) | Local and generic native cursor: PSW/r15/CFA, save locations, f9 as a double, step, backtrace, resume and sectionless DSO names. | — |
| [test_ppc64_remote.c](../tests/c-abi/test_ppc64_remote.c) | PPC64 LE and BE remote DWARF, live and saved LR reads after stepping and applying rows, LR and r31 save locations, FPR calls, back chains, ELFv2 global entries in both byte orders, PLT queries, short and long ELFv2 stubs and indirect startup calls with TOC recovery, loader r31 spills below the sampled SP, with and without FPR saves above them or a wrapper preserving r31, frameless GPR, FPR and vector save and restore helpers, all four Linux signal trampoline instructions, retry after a stopped read, DYNAMIC procedure metadata and resume at IP zero. | [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`ppc64-sigtramp`](deviations.md#ppc64-sigtramp-dwarf-5-644), [`ppc64-red-zone-cfa`](deviations.md#ppc64-red-zone-cfa-sysv-powerpc64-elfv1-3513), [`ppc64-linkage`](deviations.md#ppc64-linkage-sysv-powerpc64-elfv1-3511), [`ppc64-global-entry`](deviations.md#ppc64-global-entry-sysv-powerpc64-elfv2-2321), [`ppc64-gpr-helpers`](deviations.md#ppc64-gpr-helpers-sysv-powerpc64-elfv2-2331), [`ppc64-save-loc`](deviations.md#ppc64-save-loc-libunwind-man-page), [`ppc64-step-retry`](deviations.md#ppc64-step-retry-unw_step-man-page), [`misaligned-ip`](deviations.md#misaligned-ip-unw_step-man-page), [`remote-resume-errors`](deviations.md#remote-resume-errors-unw_resume-man-page) |
| [test_s390x_remote.c](../tests/c-abi/test_s390x_remote.c) | Remote big-endian s390x: FDE samples, dynamic list, resume PSW, FPR names, lookup errors, boundary caller names, signal frames, null calls. | [`remote-dyn-cursor-proc-info`](deviations.md#remote-dyn-cursor-proc-info-unw_get_proc_info_by_ip-man-page), [`s390x-cross-endian-table`](deviations.md#s390x-cross-endian-table-unw_create_addr_space-man-page), [`s390x-resume-ip`](deviations.md#s390x-resume-ip-unw_resume-man-page), [`s390x-fpreg-names`](deviations.md#s390x-fpreg-names-unw_regname-man-page), [`s390x-proc-info`](deviations.md#s390x-proc-info-unw_get_proc_info-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page), [`s390x-register-defaults`](deviations.md#s390x-register-defaults-dwarf-5-641) |
| [test_s390x_signal.c](../tests/c-abi/test_s390x_signal.c) | Live signal-frame resume, direct and walked, restoring r0–r2, f2, the mask and the alternate stack, plus null-call recovery. | [`direct-signal-resume`](deviations.md#direct-signal-resume-unw_resume-man-page), [`null-call-recovery`](deviations.md#null-call-recovery-unw_step-man-page) |
| [repro_s390x_remote_table.c](../tests/c-abi/repro_s390x_remote_table.c) | Standalone upstream reproducer: big-endian table lookup on native versus x86-64-hosted s390x builds. | [`s390x-cross-endian-table`](deviations.md#s390x-cross-endian-table-unw_create_addr_space-man-page) |

## Ptrace and coredump companions

`verify-ptrace-native.sh`, `verify-coredump-native.sh` and
`verify-coredump.sh` build these against `libunwind-ptrace.so.0` and
`libunwind-coredump.so.0`. The `*_ptrace_frames.S` programs are the
stopped children and crashing processes for each target.

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [test_ptrace.c](../tests/c-abi/test_ptrace.c) | Stopped-child _UPT walk and resume on seven arches; companion register writes, i386 XMM/x87/selectors, x86-64 RFLAGS signal resume, rt_sigreturn stop walk, syscall restart cancellation, compat exec, damaged .eh_frame_hdr. | [`x86-companion-xmm`](deviations.md#x86-companion-xmm-unw_create_addr_space-man-page), [`x86-fp-controls`](deviations.md#x86-fp-controls-unw_create_addr_space-man-page), [`x86-signal-eflags`](deviations.md#x86-signal-eflags-unw_resume-man-page), [`x86-64-signal-rflags`](deviations.md#x86-64-signal-rflags-unw_resume-man-page), [`x86-64-restorer-syscall`](deviations.md#x86-64-restorer-syscall-sigreturn-man-page), [`ptrace-syscall-restart`](deviations.md#ptrace-syscall-restart-unw_resume-man-page), [`eh-frame-hdr-section-scan`](deviations.md#eh-frame-hdr-section-scan-lsb-50-1062) |
| [test_go_ptrace.c](../tests/c-abi/test_go_ptrace.c) | Walks of a [Go program](../tests/go/top_frame.go) on six arches: a goroutine ends in runtime.goexit, also with a truncated stack, and on link-register targets the monitor thread ends in runtime.mstart. | — |
| [test_shared_space.c](../tests/c-abi/test_shared_space.c) | One address space for two processes, or two x86-64 core files, with different code at the same address: alternating and interleaved walks and reused handle addresses under each caching policy. | [`companion-cache-per-handle`](deviations.md#companion-cache-per-handle-unw_init_remote-man-page) |
| [strace_frames.c](../tests/c-abi/strace_frames.c) | x86-64 program traced by `verify-strace.sh`: two processes take turns below frames with equal addresses and different sizes, after exec or after fork and dlopen. | [`companion-cache-per-handle`](deviations.md#companion-cache-per-handle-unw_init_remote-man-page) |
| [test_ptrace_dsos.c](../tests/c-abi/test_ptrace_dsos.c) | x86-64 local and nonleader symbol lookup with and without a seccomp filter returning EPERM or ENOSYS for openat2, 16-DSO walks with word, window and aligned-page reads, guard boundaries and handle reuse after direct resume. | — |
| [x86_64_ptrace_accessors.c](../tests/c-abi/x86_64_ptrace_accessors.c) | x86-64 PTRACE_BACKEND_TEST hook: _UPT memory/register R/W, proc name, ELF filename, proc info, aligned-only vDSO and indirect-personality reads, stops from vDSO image reads, debuglink, .debug_frame variants. | — |
| [ptrace_batch.c](../tests/c-abi/ptrace_batch.c) | x86-64 --batch experiment: four-window process_vm_readv access_mem versus _UPT_access_mem walks, timing, guard-page partial reads. | — |
| [ptrace_windows.h](../tests/c-abi/ptrace_windows.h) | Four bounded read windows shared by the shallow and deep ptrace experiments. | — |
| [ptrace_batch.h](../tests/c-abi/ptrace_batch.h) | Prototypes shared by test_ptrace.c and the ptrace_batch.c batch experiment. | — |
| [test_ptrace.h](../tests/c-abi/test_ptrace.h) | The ptrace requests of test_ptrace.c on Linux and FreeBSD. | — |
| [procmap_query.h](../tests/c-abi/procmap_query.h) | Linux mapping and build-ID query layout for fixtures using older sysroots. | — |
| [ptrace_procmap.c](../tests/c-abi/ptrace_procmap.c) | x86-64 --procmaps experiment: /proc maps+libdw versus PROCMAP_QUERY mapping/build-ID lookup during walks; exits 77 without the ioctl. | — |
| [test_coredump.c](../tests/c-abi/test_coredump.c) | _UCD walk of a two-thread coredump_frames.c core; --sparse/--initial modes; handle-owned split-debug image. | — |
| [test_x86_short_regset.c](../tests/c-abi/test_x86_short_regset.c) | i386 interposed ptrace: a short NT_PRXFPREG read rejects XMM0/ST0 writes with no SETREGSET; a complete read writes. NT_PRFPREG serves only as the fallback for a missing NT_PRXFPREG, at its i386 size. | — |
| [aarch64_ptrace_cache.c](../tests/c-abi/aarch64_ptrace_cache.c) | AArch64 --regsets experiment: times libunwind versus lazily cached NT_PRSTATUS/NT_ARM_PAC_MASK register access during walks. | — |
| [test_aarch64_ptrace_sve.c](../tests/c-abi/test_aarch64_ptrace_sve.c) | Live SVE/SSVE child: full regset compared after each V0–V31/FPSR/FPCR write; distinct bytes; active VG. | [`aarch64-ptrace-sve-writes`](deviations.md#aarch64-ptrace-sve-writes-unw_create_addr_space-man-page) |
| [test_aarch64_ptrace_headers.c](../tests/c-abi/test_aarch64_ptrace_headers.c) | Interposed ptrace checks VG with absent, malformed and inactive (8 or 16 byte) SVE/SSVE headers and distinct active VLs. | — |
| [aarch64_ptrace_frames.S](../tests/c-abi/aarch64_ptrace_frames.S) | Three nested frames (X19 markers, two SIGTRAPs, optional PAC signing, companion middle stop) for ptrace and core capture. | — |
| [arm_ptrace_frames.S](../tests/c-abi/arm_ptrace_frames.S) | Three nested EHABI frames (r4 markers, Thumb middle, two SIGTRAPs) for ptrace and core capture. | — |
| [loongarch64_ptrace_frames.S](../tests/c-abi/loongarch64_ptrace_frames.S) | Three nested CFI frames (s0 markers, two SIGTRAPs) for ptrace and core capture. | — |
| [riscv64_ptrace_frames.S](../tests/c-abi/riscv64_ptrace_frames.S) | Three nested CFI frames (s2 markers, two SIGTRAPs) for ptrace and core capture. | — |
| [s390x_ptrace_frames.S](../tests/c-abi/s390x_ptrace_frames.S) | Three nested CFI frames (r6 markers, 160-byte frames, two SIGTRAPs) for ptrace and core capture. | — |
| [x86_64_ptrace_frames.S](../tests/c-abi/x86_64_ptrace_frames.S) | Three nested CFI frames (R12 markers, two INT3s, optional .debug_frame) for ptrace and core capture. | — |
| [x86_ptrace_frames.S](../tests/c-abi/x86_ptrace_frames.S) | Three nested CFI frames (ESI markers, two INT3s) for ptrace and core capture. | — |
| [coredump_boundaries.py](../tests/c-abi/coredump_boundaries.py) | ctypes test on synthetic x86-64 cores: partial loads, NT_FILE, backing-file registration, note reloads, truncation, vDSO name lookup. | [`coredump-partial-word`](deviations.md#coredump-partial-word-unw_create_addr_space-man-page), [`coredump-incomplete-prstatus`](deviations.md#coredump-incomplete-prstatus-libunwind-coredump-man-page) |
| [coredump_frames.c](../tests/c-abi/coredump_frames.c) | Two-thread crashing program (SIGUSR1 or direct, optional sparse probe) that produces cores for test_coredump.c. | — |
| [coredump_memory.c](../tests/c-abi/coredump_memory.c) | Synthesized 67-thread core: partial load, NT_FILE backing, backing build-ID mismatch, FIFO and device rejection, per-arch FP/XMM/XSAVE/SVE/PAC and RV64 vector notes, both inactive SVE sizes, name lookup in the test program (Thumb on Arm) and a truncated header. | [`riscv-companion-vlenb`](deviations.md#riscv-companion-vlenb-risc-v-psabi-dwarf-register-numbers), [`x86-companion-xmm`](deviations.md#x86-companion-xmm-unw_create_addr_space-man-page), [`x86-fp-controls`](deviations.md#x86-fp-controls-unw_create_addr_space-man-page), [`x86-core-xstate`](deviations.md#x86-core-xstate-libunwind-coredump-man-page), [`aarch64-core-sve`](deviations.md#aarch64-core-sve-libunwind-coredump-man-page), [`coredump-partial-word`](deviations.md#coredump-partial-word-unw_create_addr_space-man-page), [`coredump-backing-build-id`](deviations.md#coredump-backing-build-id-libunwind-coredump-man-page) |
| [coredump_registers.c](../tests/c-abi/coredump_registers.c) | Capture program and _UCD reader: initial PC/SP versus NT_PRSTATUS, labels, saved markers, interrupted frame, signed LR, executable with an unknown .eh_frame_hdr version. | [`coredump-aarch64-pac-mask`](deviations.md#coredump-aarch64-pac-mask-aadwarf64-41) |
| [coredump_damaged.c](../tests/c-abi/coredump_damaged.c) | x86-64 _UCD walks of a two-thread core and its backing ELF file with each byte of either changed and each truncation: documented codes, termination except for the outer `same_value` RIP rule, terminated names and no leaked descriptors or mappings. | — |
| [coredump_records.c](../tests/c-abi/coredump_records.c) | Linux sparse core record validation and optional live socket capture with and without stack bytes. | — |
| [test_x86_64_extended.c](../tests/c-abi/test_x86_64_extended.c) | x86-64 walks with the CFA, return address or %rbx in an opmask or APX register: synthesized cores with two XSAVE layouts, a ptrace stop and a kernel core (AVX-512BW, Linux 6.12). Run by `verify-phase0.sh`. | [`x86-64-companion-extended`](deviations.md#x86-64-companion-extended-amd64-psabi-362) |
| [coredump_sparse.h](../tests/c-abi/coredump_sparse.h) | Helpers: map a shared file page in the crasher, then assert that no PT_LOAD dumped it. | — |

## Perf replay

[verify-arm-ehabi-perf.sh](../scripts/verify-arm-ehabi-perf.sh) checks
recordings of the Arm probe. See [Arm and Thumb signal
replay](perf-replay.md#arm-and-thumb-signal-replay).

| Fixture | Checks | Deviations |
| --- | --- | --- |
| [perf_fp.c](../tests/perf/perf_fp.c) | Four-frame workload for [x86-64 DWARF, FP and deferred FP sampling](perf-replay.md#x86-64-frame-pointer-controls) and [AArch64 DWARF replay](perf-replay.md#aarch64). | — |
| [container_app.c](../tests/perf/container_app.c), [container_lib.c](../tests/perf/container_lib.c) | Program and shared library for the [container checks](perf-replay.md#containers), built in two versions whose functions have different names, addresses and frame sizes. | — |
| [container_replay.c](../tests/perf/container_replay.c) | Samples a process in a container and replays the samples like perf, checking build IDs and reading separate debuginfo. | — |
| [arm_ehabi_signal.S](../tests/perf/arm_ehabi_signal.S) | Static Armv7 EHABI SIGALRM probe with an Arm or Thumb interrupted loop, for perf replay. | — |

## Related Rust tests

Some behaviors are tested in Rust instead of from C.

| Test | Checks | Deviations |
| --- | --- | --- |
| [reunwind-arch-aarch64/tests/local.rs](../crates/reunwind-arch-aarch64/tests/local.rs) | Restores VG from a stack slot without a live value and samples each instruction of a leaf that allocates up to 80 bytes, with zero and nonzero X29. | — |
| [reunwind-arch-aarch64/tests/step.rs](../crates/reunwind-arch-aarch64/tests/step.rs) | Crosses `rt_sigreturn` with a handler VG save and replaces it from `sve_context`, including `extra_context`; missing, truncated or malformed records leave VG unavailable. | [`aarch64-signal-vg`](deviations.md#aarch64-signal-vg-aadwarf64-41) |
| [reunwind-arch-riscv/tests/step.rs](../crates/reunwind-arch-riscv/tests/step.rs) | Follows both ends of libgcc's `__riscv_save_0` with a caller that has no CFI and counts its prologue once. | — |
| [reunwind-arch-loongarch64/tests/prologue.rs](../crates/reunwind-arch-loongarch64/tests/prologue.rs) | Clang-generated prologues, bodies and epilogues, frames larger than one immediate, and instructions that must end the walk. | [`loongarch64-prologue-scan`](deviations.md#loongarch64-prologue-scan-loongarch-pcs-the-stack) |
| [reunwind-arch-x86/tests/step.rs](../crates/reunwind-arch-x86/tests/step.rs) | i386 XMM swaps, chained save rules and clearing volatile locations. | [`x86-simd-cfi`](deviations.md#x86-simd-cfi-sysv-intel386-psabi-v12-221) |
| [reunwind-common-x86/src/remote/context.rs](../crates/reunwind-common-x86/src/remote/context.rs) | A failed signal-frame store restores the prior and partial slots. | — |
| [reunwind-os/tests/phdr.rs](../crates/reunwind-os/tests/phdr.rs) | Read-only image below its link address and executable mappings on both sides of an ELF header with a second copy of the same file page. | — |
| [reunwind-os/tests/remote_image.rs](../crates/reunwind-os/tests/remote_image.rs) | Replaces an unlinked image at its original name and its ` (deleted)` spelling. A failed rooted lookup keeps the literal name for the unrooted retry. | — |
| [reunwind-cabi-common/src/dwarf/tests.rs](../crates/reunwind-cabi-common/src/dwarf/tests.rs) | Generation changes during procedure lookup, FDE parsing, CFI decoding and expression copying; provider cleanup, explicit callback stops and final-row cancellation. | — |
| [reunwind-cabi-common/src/cache.rs](../crates/reunwind-cabi-common/src/cache.rs) | Reentry at the boundary immediately before invalidation. | [`dyn-registration-flushes-cache`](deviations.md#dyn-registration-flushes-cache-_u_dyn_cancel-man-page) |
| [reunwind-cabi-common/src/abi.rs](../crates/reunwind-cabi-common/src/abi.rs) | Under Miri, the x86-64 `long double` payload reader leaves the six padding bytes unread. | — |
| [reunwind-cabi-common/src/addr_space.rs](../crates/reunwind-cabi-common/src/addr_space.rs) | Under Miri, the cache, hook and memory entry points leave a sentinel-filled foreign space untouched, also four bytes past an eight-byte boundary. | [`foreign-addr-space`](deviations.md#foreign-addr-space-unw_create_addr_space-man-page) |

## JIT name lookup benchmark

[bench_jit_name.c](../tests/c-abi/bench_jit_name.c) times
`unw_get_proc_name_by_ip` with one live registration. The
[runner](../scripts/bench-jit-name.py) builds the working tree and an
optional Git revision in separate temporary directories. It uses the same
executable for each pair of runs, alternates builds and reports the median
of five per-run averages for each API and length.

```sh
./scripts/bench-jit-name.py --baseline <revision>
```

Omit `--baseline` to measure the current tree alone. To reuse an existing
release build, pass `--stage /path/to/abi-stage`. The release ABI check
runs this mode without a performance threshold. To pin the measurements
to one CPU, prefix the command with, for example, `taskset -c 6`.

Median nanoseconds of thread CPU time per lookup over five runs on one
AMD Ryzen AI 7 PRO 350 core, alternating the release libraries from
before and after the optimization in December 2026:

| Name bytes | Local before | Local after | Generic before | Generic after |
| ---: | ---: | ---: | ---: | ---: |
| 8 | 3,871 | 438 | 5,472 | 442 |
| 32 | 14,033 | 449 | 15,463 | 452 |
| 128 | 54,285 | 505 | 55,192 | 500 |

With the registry read lock held, lookup probes the first byte and
each 4 KiB boundary through the kernel. It reads the remaining bytes
individually through the first NUL. The generic x86-64 library forwards
local name queries to the registry owner when available. For snapshots
of external registrations without a read lock, every byte still goes
through the kernel because the owner can release the name concurrently.
