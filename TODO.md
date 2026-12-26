<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# TODO

See [native Linux targets](docs/native-targets.md) for platform support
and [building and verification](docs/building.md) for workspace checks.

## Priorities

Kernel activity over the past 12 months (non-merge commits outside
`boot/dts`, at v7.4-rc5) and distribution support suggest this order after
x86-64:

1. arm64 (1377 commits, 236 authors)
2. riscv64 (547 commits, 179 authors)
3. arm (284 commits) and i386: both are maintained but shrinking. The kernel
   removed 486 support in 8b793a92d862 and deprecated ARM1136r0.
4. s390x (654) and loongarch64 (311)

perf picks the libunwind backend from the recording's ELF machine, so on a
64-bit host it uses `libunwind-x86` for 32-bit x86 tasks and `libunwind-arm`
for AArch32 tasks. That keeps i386 and arm useful even as native 32-bit
systems disappear.

See [target scope](AGENTS.md#target-scope) for exclusions.

## December 2026 crate review

The initial reviews covered all 23 `unwind-*` crates plus `libunwind-cabi`,
`libunwind-cabi-aarch64` and `libunwind-cabi-arm` on December 19. Follow-up
reviews covered the seven `reunwind-common-*` crates, the AArch64, Arm and
LoongArch64 backends, the five remaining per-architecture `libunwind-cabi-*`
crates, `libunwind-coredump-cabi`, `libunwind-ptrace-cabi` and
`tools/elf-unwind-audit` on December 25. Differential checks used libunwind
`9bec6eea`. Items marked **Verify** still need a reproducer or a contract
check. Turn the review probes into regression tests. Some failures also occur
in the pin, so check the public contract and [document intentional
differences](AGENTS.md#standards-precedence-and-deviation-tracking).

| Area | Start with |
| --- | --- |
| [Cursor and architecture reviews](#cursor-and-architecture-reviews) | x86-64 SP writes, LoongArch64 signal IP/`$ra`, remaining accessor stops and remote resume |
| [Linux ptrace and coredump](#register-and-core-coverage) | i386 FP-bank validation, FXSAVE-only cores, Thumb offsets and x86 extended registers |
| [C ABI](#shared-c-abi), [linking](#reunwind-cabi-build) and [core types](#reunwind-core) | Mixed libraries, remote metadata and symbol resolution |
| [DWARF](#reunwind-dwarf) and [ELF](#reunwind-elf) | High register columns, symbol ranking and load bounds |
| [Linux](#reunwind-os-linux) | Remote pathnames |
| [elf-unwind-audit](#elf-unwind-audit) | `.eh_frame_hdr` overflow, localized `readelf`, CFA-only rows and worker accounting |

## Cursor and architecture reviews

The follow-up reviews covered the seven `reunwind-common-*` crates, the
AArch64, Arm and LoongArch64 backends, and the five remaining
`libunwind-cabi-*` wrappers (`riscv`, `loongarch64`, `s390x`, `x86`,
`x86_64`). See [intended behaviour](docs/intended-behaviour.md) for settled
compatibility decisions.

### Remote resume, register writes and accessor stops

- [ ] **Reject writes to read-only `UNW_REG_SP` on x86-64.**
      [`set_reg`](crates/reunwind-arch-x86_64/src/remote.rs) rejects CFA writes
      but allows `UNW_X86_64_RSP` on a fresh cursor, mutating the target
      register bank or local [`ucontext_t`](crates/reunwind-arch-x86_64/src/local.rs)
      while leaving the cached CFA unchanged, then returns
      `-UNW_EREADONLYREG` after a step. Reject RSP unconditionally alongside
      CFA as the sibling backends do (`libunwind-common.h`, `unw_set_reg(3)`).
- [ ] **Separate LoongArch64 signal-frame IP from interrupted `$ra`.** After
      stepping through a recognized [signal trampoline](crates/reunwind-arch-loongarch64/src/linux.rs),
      `unw_get_reg(UNW_REG_IP)` returns the interrupted PC, but
      `unw_get_save_loc(UNW_REG_IP)` points to `sc_regs[1]` and
      `unw_set_reg(UNW_REG_IP)` overwrites `$ra` instead of `sc_pc`, causing
      [remote resume](crates/libunwind-cabi-loongarch64/src/remote.rs) to
      install the new IP into both PC and `$ra`. Keep the logical IP save
      location (`sc_pc`) distinct from physical R1.
- [ ] **Verify remote resume error handling on RV64, LoongArch64 and s390x.**
      [RV64](crates/libunwind-cabi-riscv/src/remote.rs) and
      [LoongArch64](crates/libunwind-cabi-loongarch64/src/remote.rs) discard
      register-write errors (including PC/SP) and continue;
      [s390x](crates/libunwind-cabi-s390x/src/remote.rs) checks PC and SP
      writes only, and all three turn failed reads into `None` via `.ok()`,
      allowing resume with stale SP or missing callee-saved registers.
      Pinned RV64 and LoongArch64 also ignore write errors; decide whether
      to abort before continuation per `unw_resume(3)` with a deviation
      marker or document pin parity.
- [ ] **Propagate remaining `-UNW_ESTOPUNWIND` stops without advancing the
      cursor.** Shared dynamic-list lookups and AArch64/Arm/i386 fallbacks
      now propagate stops, but these paths still swallow or partially commit
      them:
  - [ ] Signal-trampoline probes in
        [RV64](crates/libunwind-cabi-riscv/src/remote.rs) (`try_step` and
        `is_signal_frame`, via bool
        [`is_linux_signal_trampoline`](crates/reunwind-arch-riscv/src/linux.rs))
        and [s390x](crates/libunwind-cabi-s390x/src/remote.rs) (`try_step`).
  - [ ] Partial cursor advancement on stops: [RV64 prologue scan](crates/reunwind-arch-riscv/src/prologue.rs)
        mutates `locations` and `sp` before reading the saved PC, leaving SP
        advanced when `read_saved_pc` returns `-UNW_ESTOPUNWIND`;
        [s390x](crates/reunwind-arch-s390x/src/lib.rs) swallows a saved-SP
        stop when the recovered PC is zero and commits a terminal frame.
        Stage candidate frames before committing.
  - [ ] [x86-64 no-CFI heuristics](crates/reunwind-arch-x86_64/src/remote.rs):
        `CodeMemory::byte`, `read_loc_exact`, `get_proc_name` inside prologue
        decoding, and `step_frame_pointer` (which also updates cursor slots
        before reading the return address). Use `StopWatch` and commit only
        after recovery completes.
- [ ] **Verify** [RV64 fallback](crates/reunwind-arch-riscv/src/lib.rs)
      reporting the same frame twice when a frame without CFI or prologue
      reuses the RA spill already consumed by the previous DWARF step.
      Pinned RV64 reproduces this; decide whether to reject stale-RA
      duplicate frames per `unw_step(3)` or document it.
- [ ] Reject misaligned ordinary caller IPs and resume targets with
      `-UNW_EINVALIDIP` on [RV64](crates/libunwind-cabi-riscv/src/remote.rs),
      [LoongArch64](crates/libunwind-cabi-loongarch64/src/remote.rs) and
      [s390x](crates/libunwind-cabi-s390x/src/remote.rs). RV64 and
      LoongArch64 accept odd DWARF return PCs in `unw_step` (s390x already
      rejects them), and all three resume to odd target IPs.
- [ ] Separate trampoline recognition failure from context-read failure in
      [LoongArch64 `try_step`](crates/libunwind-cabi-loongarch64/src/remote.rs)
      and [`step_linux_signal`](crates/reunwind-arch-loongarch64/src/linux.rs).
      A `-UNW_ENOINFO` read of a recognized trampoline's saved PC currently
      falls through to CFI and can fabricate an unrelated caller.
- [ ] Honor the aligned-word `access_mem` contract in
      [x86-64 instruction probes](crates/reunwind-arch-x86_64/src/remote.rs)
      (use the aligned byte-reading helper instead of raw `read_loc_exact`
      on arbitrary IPs/RAs) and in memory-backed `unw_set_reg` writes for
      unaligned expression locations on
      [RV64](crates/libunwind-cabi-riscv/src/remote.rs),
      [LoongArch64](crates/libunwind-cabi-loongarch64/src/remote.rs) and
      [s390x](crates/libunwind-cabi-s390x/src/remote.rs) (split aligned
      read-modify-write or reject before invoking the callback).
- [ ] Retain `RegLoc::Mem(rbp)` in [x86-64 `step_frame_pointer`](crates/reunwind-arch-x86_64/src/remote.rs)
      instead of storing `RegLoc::Val(caller_rbp)`, which makes
      `unw_get_save_loc(RBP)` report `UNW_SLT_NONE` and `unw_set_reg(RBP)`
      return `-UNW_EREADONLYREG`.
- [ ] **Verify** [i386 `_Ux86_set_fpreg`](crates/libunwind-cabi-x86/src/lib.rs)
      taking [`UnwFpreg([u8; 16])`](crates/reunwind-common-x86/src/lib.rs) by
      value when a C caller initializes only the 10-byte `val80` union
      member. Use an ABI-compatible `MaybeUninit`/union parameter at the FFI
      boundary and copy only the register's defined bytes.
- [ ] Clean up C ABI wrapper edge cases and contract documentation:
  - [ ] Pass `NULL` as the callback argument when [generic x86-64 local name
        lookup](crates/libunwind-cabi-x86_64/src/lib.rs) forwards to
        `_ULx86_64_get_proc_name_by_ip` (`unw_get_proc_name_by_ip(3)`).
  - [ ] Preserve the caller's offset on early `-UNW_ENOMEM` failures before
        a provider writes one in [x86-64](crates/reunwind-arch-x86_64/src/remote.rs)
        and [i386](crates/reunwind-common-x86/src/remote.rs) name/filename
        lookups (currently zero-initialized and published as 0 or 1).
  - [ ] Add a `DEVIATION` marker for x86-64's truncated `unw_get_proc_name`
        offset in [remote.rs](crates/reunwind-arch-x86_64/src/remote.rs)
        (matches `unw_get_proc_name(3)` and `x86-64-truncated-filename-offset`
        but differs from libunwind).
  - [ ] Require `rc == 0` instead of `rc >= 0` for non-mem accessor results
        in [RV64](crates/libunwind-cabi-riscv/src/remote.rs),
        [LoongArch64](crates/libunwind-cabi-loongarch64/src/remote.rs)
        (register reads and `get_proc_info`),
        [s390x](crates/libunwind-cabi-s390x/src/remote.rs) and
        [i386 EIP writes](crates/reunwind-common-x86/src/remote.rs).
  - [ ] **Verify** pin-parity decisions and document or align: non-stop
        `find_proc_info` errors (`-UNW_EBADVERSION`) falling back on RV64 or
        ending with 0 on LoongArch64; x86-64 `unw_is_signal_frame` returning
        0 on trampoline read stops; i386 `unw_is_signal_frame` returning
        `-UNW_EINVAL` when `access_mem` is NULL (vs 0 in
        [intended-behaviour.md](docs/intended-behaviour.md)); i386
        `unw_get_save_loc` returning `0`/`UNW_SLT_NONE` for invalid register
        numbers; and [`unw_set_caching_policy`](crates/reunwind-cabi-common/src/addr_space.rs)
        accepting invalid enum integers as `UNW_CACHE_GLOBAL` (currently
        expected by [test_layout_and_symbols.c](tests/c-abi/test_layout_and_symbols.c)).

### Arm and Thumb

- [ ] **Verify ptrace resume on a live Arm kernel.** With a simulated
      register set, [resume](crates/reunwind-common-arm/src/remote.rs)
      retained the old CPSR.T on both Arm-to-Thumb and Thumb-to-Arm
      returns. The pin also retains it. Install the untagged PC and
      matching T bit together and check the instruction set at the next stop.
- [ ] Check that remote resume fails before continuing when a recovered
      D8 must be restored but `access_fpreg` is absent. An EHABI step
      recovered the stack save and resume silently skipped it.
- [ ] **Verify** invalid continuations. Remote resume accepts IP 0 while
      local resume returns `-UNW_EINVAL`. EXIDX stepping accepts an
      Arm-state LR of `0x2002`. Check `-UNW_EINVALIDIP` against the
      `unw_resume(3)` and `unw_step(3)` contracts.
- [ ] Return the instruction read error from `unw_is_signal_frame` when
      the trampoline cannot be inspected. Arm currently reports 0.
- [ ] **Verify** Thumb state recovery for DWARF-only signal frames.
      The recovered PC lacks the Thumb bit. Recognized Linux trampolines
      already recover it from CPSR.T. Check what the CFI alone can supply.
- [ ] Make the generic `unw_get_save_loc` for R4 after signal-context
      initialization resolve to the value from `unw_get_reg`. The accessor
      reads the `ucontext_t` header while the local library uses `arm_r4`.
- [ ] Expose the personality address and known GNU handler-data address
      in [EXIDX procedure info](crates/reunwind-common-arm/src/tables.rs).
      Compare `handler` and `lsda` with libunwind for an out-of-line
      `.ARM.extab` entry using `.personality` and `.handlerdata`.

### Register recovery and incomplete unwind data

- [ ] Clear unsaved volatile vector locations in Rust `Cursor::new` walks.
      [Arm EHABI](crates/reunwind-arch-arm/src/ehabi.rs) retains D0 where
      DWARF clears it. [AArch64 DWARF](crates/reunwind-arch-aarch64/src/lib.rs)
      retains V0 while clearing x0. Preserve explicit saves and the C ABI's
      existing register retention.
- [ ] Honor Arm `DW_CFA_register` saving D8 in D9. Both native libraries
      reject `unw_get_fpreg` and `unw_set_fpreg` despite the explicit save.
- [ ] **Verify** LoongArch64 resume from a supplied signal context.
      [LocalCursor::from_context](crates/reunwind-arch-loongarch64/src/local.rs)
      omits saved FP state, leaving live fs0–fs7 in place as libunwind
      does. Compare with stepping through the trampoline and check
      `loongarch64-resume-fp`.
      A copied context need not be a live kernel signal frame.
- [ ] **Verify** [LoongArch64 CFI](crates/reunwind-arch-loongarch64/src/lib.rs)
      that recovers the return address from `$f24` on the first frame
      and after an FP spill on a remote step. Initial FP locations are
      absent and remote steps track only integer rules. The public header
      assigns no FP register numbers.
- [ ] Honor explicit i386 spill and undefined rules for EFLAGS, GS and
      ST1. Check values and save locations. A `pushfl` test returned live
      `0x202` where libunwind recovered saved `0x203` from the stack.
- [ ] Track i386 MXCSR saved in EDX by `DW_CFA_register` or
      `DW_CFA_expression`. Check the value and `UNW_SLT_REG` location
      alongside `x86-simd-cfi`.
- [ ] **Verify** [i386 EBP fallback](crates/reunwind-common-x86/src/remote.rs)
      after `-UNW_ENOINFO` while decoding an already located FDE. Losing
      the rule saving EIP in ESI selects an unrelated EBP caller in both
      libraries. Decide whether to propagate the read error as for
      `x86-saved-pc-error`. Keep a genuinely missing FDE as a control.

## FreeBSD support

- [ ] Add FreeBSD support after the Linux milestones. Keep the shared
      cursor and address-space APIs usable on both systems. Isolate
      process memory and mapping access, register capture, and signal-frame
      layouts in the OS backends so the DWARF and ELF code can be reused.
  - [ ] Scope FreeBSD support to userland targets the tree still ships
        (`amd64`, `arm64`, `armv7`, `riscv64`, and any remaining 32-bit
        compat userspace). FreeBSD removed the i386 **kernel** in
        `d7deefe` (December 2026) but keeps limited `sys/i386` headers;
        do not plan a kernel i386 backend. FreeBSD has no `loongarch64`
        or `s390x` port. `PT_*` in FreeBSD's `sys/sys/ptrace.h` does
        not match Linux `PTRACE_*` numbering.
  - [ ] Handle asymmetric signal trampolines: `amd64`
        (`sys/amd64/amd64/sigtramp.S`) maps
        `__vdso_sigcode` in an ELF shared-page VDSO with
        `.cfi_signal_frame` `.eh_frame` (including high DWARF columns
        49–59 for `%rflags`, segment registers and `%fs.base`/`%gs.base`),
        whereas `arm64` and `riscv64` still emit raw `sigcode` bytes
        without `.eh_frame` CFI. Query `sysctl` `KERN_PROC_SIGTRAMP` (`41`,
        preserving `errno`) rather than probing arbitrary instructions at
        `PC`.
  - [ ] Discover mappings without `/proc` via `dl_iterate_phdr` locally,
        `sysctl` `KERN_PROC_VMMAP` (`32`) or `ptrace(PT_VM_ENTRY, ...)`
        remotely, and `NT_PROCSTAT_VMMAP` (`10`) in core dumps, and reuse
        ELF `NT_*` register parsers through `PT_GETREGSET` (`42`).

## Linux ptrace and coredump backends

### Verified native ports

The [native ptrace verifier](scripts/verify-ptrace-native.sh) checks register
access, three recovered frames and a second stop after resume.

| Target | Runtime coverage |
| --- | --- |
| x86-64 | Shared and static linkage, split debuginfo and saved R12. |
| AArch64 | Plain and PAC-signed frames on QEMU `max` and `cortex-a53`, plus SVE and streaming SVE preservation on `max`. |
| RV64 LP64D | Saved S2, kernel PC and floating-point register access. |
| Armv7 hard-float | Arm–Thumb–Arm EHABI walk, bounded EXIDX lookup and cache flush. |
| i386 | Native 32-bit tracer and child, EIP, saved ESI, x87 and XMM access. |
| s390x | Big-endian PSW address, stack offsets and saved R6. |
| LoongArch64 | Kernel R3 and `csr_era` checked directly at the first stop. |


### Register and core coverage

- [ ] **Verify i386 ptrace `NT_PRFPREG` bank size on every transfer.**
      [linux.rs](crates/libunwind-ptrace-cabi/src/linux.rs) checks exact
      `GREG_SIZE` for `NT_PRSTATUS` and `FXSAVE_SIZE` for `NT_PRXFPREG`
      writes, but accepts `NT_PRFPREG` whenever the field fits. After an
      ABI-changing `exec` (such as to x86-64's 512-byte FP bank), an i386
      handle can misread or overwrite unrelated FP fields. Require the exact
      108-byte i386 `NT_PRFPREG` length on every transfer, including fallback
      writes, and return `-UNW_EBADREG` on mismatch.
- [ ] **Preserve `errno` on i386 `NT_PRXFPREG` fetch failures before legacy
      fallback.** [linux.rs](crates/libunwind-ptrace-cabi/src/linux.rs)
      falls back from `NT_PRXFPREG` to `NT_PRFPREG` on any `PTRACE_GETREGSET`
      failure, including transient errors; on a 64-bit kernel the compat
      legacy write reconstructs FOP from FCS and can clear FOP. Fall back to
      `NT_PRFPREG` only when the extended regset is genuinely unavailable.
- [ ] **Recover x87 registers from i386 FXSAVE-only (`NT_PRXFPREG`) cores.**
      [lib.rs](crates/libunwind-coredump-cabi/src/lib.rs) records
      `thread.xfp`, but ST0–ST7 and x87 control/address registers consult
      only `NT_PRFPREG` and `NT_X86_XSTATE`, returning `-UNW_EBADREG` on
      GDB SSE-without-XSAVE cores while XMM reads succeed. Add a bounded
      FXSAVE fallback with full tag-word reconstruction using
      [x86.rs](crates/reunwind-ptrace/src/native/x86.rs).
- [ ] **Accept older Linux AArch64 SME inactive-bank headers on ptrace
      writes.** [`write_sve`](crates/libunwind-ptrace-cabi/src/linux.rs)
      probes `NT_ARM_SSVE` first; [`sve_header` and `sve::update`](crates/reunwind-ptrace/src/sve.rs)
      reject inactive streaming headers of size 8 or older FPSIMD
      representations (Linux `b93e685ecff7`, `c3f83d021162`), returning
      `-UNW_EBADREG` before inspecting the active bank. Recognize known
      inactive-bank headers while continuing to reject incomplete active state.
- [ ] **Fix Arm Thumb procedure offsets in both companions.**
      [ptrace](crates/libunwind-ptrace-cabi/src/linux.rs) and
      [coredump](crates/libunwind-coredump-cabi/src/lib.rs) call
      `Elf32File::lookup_symbol`, which computes offsets from the untagged
      address instead of the Thumb symbol value (AAELF32 §5.5.3; e.g. symbol
      `0x1001`, IP `0x1004` returns 4 instead of 3). Switch both main and
      separate debuginfo lookups to [`lookup_proc_name`](crates/reunwind-elf/src/elf32.rs).
- [ ] **Verify split-debuginfo `.debug_frame` lookup on 32-bit companions
      and 64-bit misses.** `separate_frame_table` in
      [coredump](crates/libunwind-coredump-cabi/src/lib.rs) and
      [ptrace](crates/libunwind-ptrace-cabi/src/linux.rs) is gated on
      64-bit targets and `edi.di_debug.format < 0`, while proc-name lookup
      already reads separate debuginfo on both classes. Generalize separate
      `.debug_frame` discovery to ELF32 and allow fallback after a main
      `.debug_frame` miss.
- [ ] **Propagate `-UNW_ESTOPUNWIND` during ptrace image recovery.** The
      custom `access_mem` read loop in
      [linux.rs](crates/libunwind-ptrace-cabi/src/linux.rs) turns every
      negative callback return into `false`, losing explicit stops so the
      image resolver falls back or returns `-UNW_ENOINFO`.
- [ ] **Align coredump accessor error codes, output clearing and backing-file
      order.**
  - [ ] Return `-UNW_EBADREG` for unmapped FP register numbers in
        [`_UCD_access_fpreg`](crates/libunwind-coredump-cabi/src/lib.rs)
        instead of `-UNW_EINVAL` (matching `_UCD_access_reg`, short note
        banks and both ptrace accessors; verify pin parity if needed).
  - [ ] Validate NULL `dilap` with `-UNW_EINVAL` and clear `*dilap` to 0 in
        [`_UCD_get_dyn_info_list_addr`](crates/libunwind-coredump-cabi/src/lib.rs)
        (`unw_create_addr_space(3)`, matching `_UPT_get_dyn_info_list_addr`).
  - [ ] Validate NULL `path` and `offset + mem_size` overflow before the
        already-mapped shortcut in
        [`_UCD_add_backing_file_at_vaddr`](crates/libunwind-coredump-cabi/src/lib.rs),
        and resolve overlapping explicit backing files in registration order
        (first-wins per [README](crates/libunwind-coredump-cabi/README.md))
        instead of newest-first [`List::iter`](crates/libunwind-coredump-cabi/src/list.rs).
  - [ ] **Verify** coredump write-rejection error codes: coredump returns
        `-UNW_EINVAL` for all writes (matching system libunwind), whereas
        ptrace returns `-UNW_EREADONLYREG` for architectural-zero, VG and
        VLENB registers; align or document in
        [intended-behaviour.md](docs/intended-behaviour.md).
- [ ] **x86 extended registers.** Parse Linux 6.12's core-wide
      [`NT_X86_XSAVE_LAYOUT`](https://github.com/torvalds/linux/commit/ba386777a30b)
      for APX and opmask registers. Check component offsets and sizes
      against each thread's `NT_X86_XSTATE` bytes and presence bits.
      Test cores with different CPU layouts, truncated records and no
      layout note. Keep legacy x87 and XMM access working without it.

## Setjmp

- [ ] Implement `libunwind-setjmp.so.0`.

## Upstream pin updates

- [ ] Document the procedure for moving `vendor/libunwind` to a newer commit:
      re-stage `libunwind-common.h`, `libunwind-aarch64.h`, and
      `libunwind-riscv.h` into `crates/libunwind-cabi/include/`; rerun the
      `abidw` comparisons against the new baselines; review each entry in
      [docs/deviations.md](docs/deviations.md), since an upstream fix can
      turn a deviation into a match; and update the export counts quoted in
      `README.md`.

## Shared C ABI

- [ ] Route a local-first Rust `unw_flush_cache` to libunwind when its
      generic library owns the address space. The Rust ownership check
      currently leaves the foreign cache intact. A stale dynamic list
      address can then survive a flush. Keep the operation async-signal-safe
      and avoid assumptions about the owner's private layout or lifetime.
      [The mixed cache fixture](tests/c-abi/test_mixed_cache.c) counts list
      address fetches before and after each library's flush. Once fixed,
      require a fresh lookup in both link orders.
- [ ] Linked local-first beside libunwind's local library, the Rust
      generic library loses `unw_flush_cache` to libunwind, which then
      writes into the Rust generic local space through its private layout.
      Hand libunwind its own local space there, for example as the generic
      `unw_local_addr_space`, and run [the mixed cache fixture](scripts/verify-aarch64-native.sh#L92)
      in that order too.
- [ ] Make local lookups work in a Rust native generic library on
      libunwind's local library. libunwind fills in its local accessor
      table on first use, but [the forwarding accessors](crates/reunwind-cabi-common/src/native_generic.rs#L116)
      read it directly. Until something initializes libunwind they return
      `-UNW_ENOINFO`. By-IP queries fail on AArch64, Arm and i386, an Arm
      cursor cannot be initialized, and an i386 walk stops at once. After
      initialization the i386 walk ends after one step, against four with
      matched libraries. On Arm and i386 libunwind's `find_proc_info` also
      never consults the `_U_dyn_register` list, so registered procedures
      stay invisible.
      Then run [the native JIT fixture](tests/c-abi/test_native_dynamic.c)
      in the mixed directories that the Arm and i386 verifiers stage.
- [ ] Decide whether exported ELF helpers should keep treating every
      negative PID as self. Compare `getpid()`, −1 and `INT_MIN` in
      pathname-only and image modes on x86-64, AArch64, RV64, LoongArch64
      and s390x. The pin returns `-UNW_EUNSPEC` for negative PIDs and for
      unmapped IPs with valid PIDs. Rust returns `-UNW_ENOINFO` for the
      latter. Track this separately from `elf-image-short-path`.
- [ ] Test the 15-byte NUL-terminated `/proc/self/exe` result with an
      exact-size buffer. Correct the `PATH_MAX` preconditions on the native
      wrappers and document the 64 KiB vDSO exception in the
      [x86-64 ELF helper](crates/reunwind-common-x86_64/src/lib.rs#L52).
- [ ] Return a stable `"???"` for invalid register numbers, including
      [negative LoongArch64 inputs](crates/reunwind-common-loongarch64/src/lib.rs#L97).
      Record pin differences for AArch64, i386 and RV64. Probe −1 and
      `INT_MIN` in isolated processes. Test AArch64 v0–v31, aliases,
      unnamed slots and FPCR independently of the name table.
- [ ] Recover a [debug cursor claim](crates/reunwind-cabi-common/src/cursor_claim.rs#L227)
      if bounded release loses contention. Hold the slot lock through the
      retry budget, then verify another thread can acquire the cursor.
- [ ] **Multi-process `UNW_CACHE_GLOBAL` isolation for `strace -f -k`.**
      strace's `src/unwind-libunwind.c` creates one global
      `unw_addr_space_t` with `UNW_CACHE_GLOBAL` and passes per-tracee
      `_UPT_create(tcp->pid)` cookies as `arg` to `unw_init_remote`,
      calling `unw_flush_cache` only when that tracee's own `mmap_cache`
      is rebuilt (`MMAP_CACHE_REBUILD_RENEWED`). Alternating stops between
      already-mapped processes (`MMAP_CACHE_REBUILD_READY`) do not flush
      the shared space, while [`with_frame_cfi`](crates/reunwind-cabi-common/src/dwarf.rs)
      and [`RsCache`](crates/reunwind-cabi-common/src/cache.rs) key global
      entries solely by `lookup_ip` (`thread_tag = 0`), like pinned
      `libunwind`. Evaluate mixing `arg` (or `_UPT` target identity) into
      remote `RsCache` lookups so distinct processes mapping different
      binaries at overlapping addresses cannot collide, and add an
      end-to-end `strace -k` / `strace -f -k` check covering
      `unw_get_proc_name`'s `-UNW_ENOMEM` buffer-growth loop.

## reunwind-cabi-build

- [ ] Check the owner of `backtrace` with `dlopen`, `dlsym` and `dladdr`.
      On all seven GNU/Linux targets the generic library resolved glibc's
      symbol before libunwind's. Fix [dependency ordering](crates/reunwind-cabi-build/src/lib.rs#L220).
- [ ] Align the Arm [build script and diagnostic](crates/libunwind-cabi-arm/build.rs#L11)
      with the [crate gate](crates/libunwind-cabi-arm/src/lib.rs#L6).
      Accept little-endian Linux Arm and x86-64 hosts. Reject an s390x
      host at configuration time before the missing panic handler error.
- [ ] Reconcile the missing `_UIx86_64_debug_level` in local and generic
      libraries with [the filtered baseline](scripts/verify-phase0.sh#L610).
      The pin exports it with `debug_logs=true` and omits it by default.
      Test a C consumer with shared and static libraries without companion
      archives. Use [the shared definition](crates/reunwind-native-debug/src/lib.rs#L7)
      if required by the chosen ABI, or document the configuration difference.
- [ ] Avoid host interfaces when Cargo uses `clang` with a Rust-only
      `--target` link argument. Check the ELF machine for AArch64 with
      generic and target-specific `CC`. Diagnose mismatches before linking.
- [ ] Build generic stubs without startup files or libgcc, as for the
      companions. Test `cc -m32` without host multilib, skip unused stubs
      on static-only musl, and cover strict C11 and hidden visibility.
- [ ] **Low priority — compiler selection.** Recognize `ld.bfd` and
      target-prefixed bare linkers in the [compiler check](crates/reunwind-cabi-build/src/lib.rs#L58).
      With `RUSTC_LINKER=ld.bfd`, `CC=cc` and no target-specific compiler,
      verify that `cc` builds the C link interface. Run a direct `ld.lld`
      link as well. Keep compiler-driver `-Wl,` syntax out of bare linker
      arguments. Test quoted compiler paths and arguments with spaces
      without invoking a shell.

## reunwind-core

- [ ] Forward signed 16-, 32- and 64-bit reads through [StopWatch](crates/reunwind-core/src/memory.rs#L168).
      Test a signed override returning `StopUnwind` while unsigned reads
      succeed. A subsequent success must leave the stop recorded.
- [ ] Document that [ElfDynInfo](crates/reunwind-core/src/types.rs#L286)
      needs the [Arm wrapper](crates/reunwind-common-arm/src/lib.rs#L71)
      for the native ABI. Assert `di_arm` at offset 104 and total size 152.
      Cite DWARF 5 §7.5.5 for byte order and the public common header for
      save-location discriminants.

## reunwind-dwarf

- [ ] Verify and extend cursor mappings for high DWARF columns, including
      x86-64 k4–k7. Primary ABI assignments:
      the x86-64 psABI assigns `xmm16`–`xmm31` = 67–82,
      `k0`–`k7` = 118–125, APX `r16`–`r31` = 130–145, AMX `tmm0`–`tmm7` =
      146–153 and `tilecfg` = 154 (CET `SSP` remains unassigned);
      the RISC-V ELF psABI assigns 64 (alternate frame return column),
      96–127 (`v0`–`v31`) and `4096 + csr` (`ssp` = 4113, `vlenb` = 7202);
      the LoongArch ABI v2.50 assigns only 0–31 (GPR) and 32–63 (FPR).
- [ ] Test GNU as `.cfi_val_encoded_addr %rip,0x1b,caller`. Decode
      `DW_OP_GNU_encoded_addr` with the original operand PC even for copied
      states. The pin also fails this case.
- [ ] **x86-64 APX registers in CFI.** Support the APX registers
      `%r16`–`%r31` (DWARF columns 130–145 in the x86-64 psABI
      register numbering, exercised by the `apx_ra` and `apx_cfa`
      scenarios in `perf-backtrace-test-progs`). The sparse CFI
      rule storage in [cfi.rs](crates/reunwind-dwarf/src/cfi.rs)
      already keys rules by `u32` column, but the pinned
      [libunwind-x86_64.h](crates/libunwind-cabi/include/libunwind-x86_64.h)
      defines no `UNW_X86_64_R16`–`R31`, so a remote `access_reg`
      callback cannot be asked for them. Do not invent register
      numbers that could collide with a future upstream assignment;
      record the psABI columns in the arch crate and carry them
      through the internal DWARF-column cursor paths, and leave
      every mapping that crosses the C ABI (`access_reg`, ptrace and
      coredump register access) ready to enable once upstream
      assigns numbers.
  - [ ] Record `apx_ra` and `apx_cfa` on hardware that supports
        [Linux 7.4's R16–R31 and SSP sampling](https://github.com/torvalds/linux/blob/v7.4/arch/x86/include/uapi/asm/perf_regs.h#L33).
        Check `PERF_SAMPLE_REGS_ABI_SIMD` because the masks overlap XMM.
        The [perf libunwind adapter](https://github.com/torvalds/linux/blob/v7.4/tools/perf/util/libunwind-arch/libunwind-x86_64.c#L42)
        still ends at R15.
- [ ] **AArch64 `DW_OP_AARCH64_operation` (`0xea`).** AADWARF64
      (2025Q4/2026Q3 §4.5) defines `DW_OP_AARCH64_operation`
      (`0xea`, sub-op `DW_SUB_OP_AARCH64_sign = 0x00`), which is currently
      unrecognized in [expr.rs](crates/reunwind-dwarf/src/expr.rs) (while
      the `'B'`, `'G'`, `'N'` CIE augmentations and
      `DW_CFA_AARCH64_set_ra_state` `0x2b` are already handled). Track
      producer adoption; PAC signing sub-operations cannot execute on
      foreign-arch remote hosts because PAC keys are privileged.
- [ ] Decode XZ-compressed MiniDebugInfo in `.gnu_debugdata`. The CFI audit
      currently inventories the section. Treat `.gnu_debugdata` strictly as
      an auxiliary symbol and CFI fallback when the main ELF only has
      `.dynsym` (and no separate debuginfo matches). Do not trust program
      headers inside the embedded mini-ELF; compute address synchronization
      from section headers and the `e_entry` delta against the main ELF,
      retaining the 2 GiB output cap and bounded XZ memory limits. From
      `doc/xz-file-format.txt` (0BSD; neither `object` nor
      `backtrace-rs` decodes `.gnu_debugdata` — `backtrace-rs` does
      inflate `SHF_COMPRESSED` debug for symbolization only), a clean-room
      decoder
      must explicitly cap LZMA2 (`0x21`) dictionary sizes (the 1-byte
      property encodes up to `4 GiB - 1`), support `CRC64` (`0x04`, `xz`'s
      default) alongside `CRC32` (`0x01`) and `None` (`0x00`), and support
      BCJ executable filters chained ahead of LZMA2 across supported
      targets, including `ARM64` (`0x0A`) and `RISC-V` (`0x0B`) as well as
      `x86` (`0x04`), `ARM` (`0x07`) and `ARM-Thumb` (`0x08`).
- [ ] **Runtime decompression of compressed `.debug_frame` sections.**
      Go binaries and `c-gcc-O2-debugframe-gz` store valid DWARF CFI in
      zlib-compressed (`SHF_COMPRESSED`) `.debug_frame` sections (and older
      toolchains emit GNU `.zdebug_frame`). Evaluate inflating compressed
      `.debug_frame` on the remote/perf unwind path (while keeping local
      signal-safe unwinding allocation-free and compressed-section-skipping),
      with size/checksum verification and a documented deviation if adopted.
  - [ ] Account for Go linker conventions
        (`src/cmd/link/internal/ld/dwarf.go`, `writeframes`): Go
        emits CIE v3 (`augmentation = ""`, `code_alignment_factor = 1`,
        `data_alignment_factor = -4`) in `ELFCOMPRESS_ZLIB`
        `SHF_COMPRESSED` `.debug_frame`, emitting `DW_CFA_undefined` on
        `TopFrame()` (`runtime.goexit`, `runtime.mstart`) only on LR
        targets (`arm64`, `riscv64`, `loong64`, `s390x`, `arm`) and
        omitting it on `amd64` and `386` (unfinished Go linker `TODO`),
        where `RIP`/`EIP` stays `[CFA - PtrSize]`. Stepping
        `runtime.goexit.abi0` on x86-64/i386 must treat both a zeroed
        top-of-goroutine-stack slot and a short `perf` stack read as
        end-of-walk.
  - [ ] On `s390x`, Go emits `DW_CFA_def_cfa(r15, 0)` plus
        `DW_CFA_val_offset(r15, 0)` instead of the C ABI's `r15 + 160`
        (already compatible with
        [reunwind-arch-s390x](crates/reunwind-arch-s390x/src/lib.rs); add a
        Go `s390x` regression check if adopted).
- [ ] **Bounded recovery from incomplete frame indexes.** The shared
      lookup checks up to six additional entries around a binary-search
      miss. This recovers adjacent swaps in `eh-hdr-unsorted`. An
      ordinary gap in a complete sorted table does not scan records.
      The header decoder can detect a short count when another complete
      pair fits in the supplied extent. With record bounds it can then
      scan intact `.eh_frame` records.
  - [ ] Recover entries displaced beyond the probe window without
        making every miss linear. Select ranges as in
        [overlapping-fdes](docs/deviations.md#overlapping-fdes-dwarf-5-641).
        LLD drops the later of two FDEs with one start from the index, so
        a wider dropped range (Edge 159 has 298) is reachable only by a scan.
        Keep both `eh-hdr-unsorted` and `eh-hdr-short` as full-chain
        tests. Corrupt records must never cause reads into adjacent
        sections. Prefer exact section bounds over a whole object when
        available.
  - [ ] Recover from unsupported header versions on remote ELF paths
        ([dwarf.rs](crates/reunwind-cabi-common/src/dwarf.rs) and
        [dwarf32.rs](crates/reunwind-cabi-common/src/dwarf32.rs)).
        LSB Core 5.0 §10.6.2 defines version 1. The shared decoder
        rejects other versions. The
        [local ELF64 lookup](crates/reunwind-os-linux/src/local_dwarf.rs)
        can scan the file's `.eh_frame` section. The dyn-info ABI has
        no section-scan format. Investigate indexing during ELF
        discovery and caching hits and misses per image with explicit
        invalidation. Count reads across repeated lookups and flushes.
        Never cache transient accessor errors as missing FDEs. Address-
        indexed rule/fallback caches must likewise never cache
        walk-dependent evaluation failures (short sampled stack reads,
        unknown register values, or arithmetic overflow on corrupt stack
        values, as noted), and any future
        x86-64 epilogue analysis must not treat an intra-function `jmp`
        (`0xeb`/`0xe9`) after a `0x58`–`0x5f` byte as a tail call
       .

## reunwind-elf

- [ ] **Verify load bounds.** Compare zero-length and overlapping loads,
      negative ELF32 bias and a DSO at `0xf7000000`. Exercise the 4 KiB
      page assumption on larger-page kernels and a return PC exactly at
      an executable segment's end.
- [ ] Make [the compressed-frame test](crates/reunwind-elf/tests/compressed_debug_frame.rs#L23)
      portable across supported hosts. AArch64 `as` rejects `--64`.
      Keep both ELF classes. Extend [parser fuzz coverage](fuzz/fuzz_targets/elf_parse.rs)
      to native Thumb name lookup, core memory, note iteration and file
      mappings with input-dependent addresses.

## reunwind-os-linux

Confirm the runtime effects on glibc and musl. The December 2026 x86-64
probes ran on Linux `7.0.0-48-generic`. Test newer interfaces on supporting
kernels and retain the existing paths where the interfaces are unavailable.

- [ ] Accept a [`dl_phdr_info` prefix](crates/reunwind-os-linux/src/phdr.rs#L63)
      through `dlpi_phnum` without borrowing a larger structure. Test an
      exact prefix and one byte short.
- [ ] Require callers of [raw iterator APIs](crates/reunwind-os-linux/src/phdr.rs#L199)
      to uphold the synchronous callback and record lifetime contract.
      Use an unsafe API or a validated wrapper. Keep calls without a
      custom hook safe and test the distinction with compile-fail cases.
- [ ] Check the `DT_PLTGOT` relocation heuristic with a small nonzero
      load bias on musl. Compare file-backed and live header lookups
      when the link-time address also falls inside the runtime mapping.
      Preserve the RV64 convention of returning the unadjusted value.
- [ ] Compare remote pathnames containing newlines across the maps ioctl
      and text fallback with different buffer sizes. Preserve file identity
      checks when opening the path.
- [ ] Track [direct read and write support](crates/reunwind-os-linux/src/mem_validate.rs#L162)
      independently. An unsupported write or a thread-specific denial
      should leave working direct reads available to other threads.
- [ ] Verify local and remote vDSO lookup on an AArch64 kernel with 64 KiB pages.

## elf-unwind-audit

Offline analysis tool ([tools/elf-unwind-audit](tools/elf-unwind-audit/README.md)).
Row-retention and buffer-copy items remain under
[Avoidable copies in the crates](#avoidable-copies-in-the-crates), and
decoder crate upgrades under [Tooling and environment](#tooling-and-environment).

- [ ] **Use checked address arithmetic for `.eh_frame_hdr` bounds.**
      [`eh_frame_from_hdr` and `audit_eh_frame_hdr`](tools/elf-unwind-audit/src/analyze.rs)
      compute `hdr + 1`, `hdr + 4` and `hdr + hsize` without checked
      arithmetic, aborting debug builds on overflow and wrapping in release.
      Compute and validate the exclusive end once.
- [ ] **Force `LC_ALL=C` for oracle subprocesses.**
      [`oracle.rs`](tools/elf-unwind-audit/src/oracle.rs) inherits the host
      locale; localized `readelf` section headings go unrecognized, leaving
      `kinds_printed` empty and silently disabling all differential
      comparisons. Report when a populated section produces zero recognized
      FDEs.
- [ ] **Compare valid CFA-only `readelf` rows.**
      [`ReadelfParser`](tools/elf-unwind-audit/src/oracle.rs) suppresses rows
      whenever `columns.is_empty()`, discarding legal `LOC CFA`-only tables
      (DWARF 5 §§6.4.1–6.4.2) while counting `fdes-compared=1`. Track table
      header presence separately from register columns.
- [ ] **Account for queued files on worker startup failure.**
      [`worker_thread`](tools/elf-unwind-audit/src/main.rs) returns on a
      failed `spawn_worker`, abandoning remaining queued files while `scan`
      exits 0. Ensure remaining files are processed or recorded as errors and
      fail if completed counts mismatch total inputs.
- [ ] **Validate `PT_LOAD` file ranges before allocating and report skipped
      segments.** [`build_image`](tools/elf-unwind-audit/src/analyze.rs)
      allocates `vec![0u8; filesz]` (up to 2 GiB) before checking
      `p.offset + p.filesz <= file_size`, and silently drops oversized or
      unreadable segments without an anomaly record.
- [ ] **Bound emitted record fields instead of killing workers at 1 MiB.**
      Unbounded producer strings (such as `.comment`) can exceed the 1 MiB
      supervisor line cap in [`main.rs`](tools/elf-unwind-audit/src/main.rs),
      killing the worker with `SIGKILL`, losing the file's remaining records
      and misreporting `worker-crash`. Cap or truncate producer keys at the
      source.
- [ ] **Stop oracle normalization from masking real rule differences.**
      - [ ] Parse `readelf` `u` entries into `NRule::Undef` instead of
            dropping them and stripping `Undef`/`Const` on both sides in
            [`oracle.rs`](tools/elf-unwind-audit/src/oracle.rs); avoid
            truncating CFA offsets to `i32` beyond what `readelf` requires.
      - [ ] Preserve or compare expression operands for `NCfa::Expr` and
            `NRule::Expr`/`ValExpr` in [`cfi.rs`](tools/elf-unwind-audit/src/cfi.rs)
            and [`oracle.rs`](tools/elf-unwind-audit/src/oracle.rs) (or mark
            expression rows explicitly as partially compared).
- [ ] **Harden compressed-section verification in [`elf.rs`](tools/elf-unwind-audit/src/elf.rs).**
      - [ ] Distinguish omitted vs explicit zero Zstandard `content_size`
            (RFC 8878 §3.1.1.1.4) so an explicit zero frame with nonzero
            decoded output fails.
      - [ ] Use a bounded zlib decoder reporting consumed input and reject
            trailing bytes after Adler-32 (RFC 1950 §2.2, gABI §3.7).
      - [ ] Pin `FrameDecoder::set_max_window_size(128 MiB)` explicitly
            instead of relying on `ruzstd`'s default.
- [ ] **Report malformed section, symbol, header and note metadata instead
      of returning empty results.** In [`elf.rs`](tools/elf-unwind-audit/src/elf.rs)
      and [`analyze.rs`](tools/elf-unwind-audit/src/analyze.rs), record
      `header_problems` for `e_shoff == 0` with nonzero `shnum`, out-of-range
      section-name indices, compressed `shstrtab`, invalid `sh_entsize` or
      trailing partial entries, missing `MAX_ENTRIES` cap and unreadable
      `.symtab` (currently `from-symtab=1, funcs-checked=0`), `PN_XNUM`
      without section 0, `phoff == 0 && phnum > 0`, truncated notes and
      unreadable `PT_NOTE` build-IDs.
- [ ] **Bound sectionless `.eh_frame` discovery by `PT_GNU_EH_FRAME`
      `p_filesz`.** [`eh_frame_from_hdr`](tools/elf-unwind-audit/src/analyze.rs)
      can currently read `eh_frame_ptr` past a 4-byte `PT_GNU_EH_FRAME`;
      validate the complete header before discovery and compare `p_filesz`
      against `p_memsz`.
- [ ] **Fix oracle register-name mapping and AArch64 CIE augmentation /
      signing handling.**
      - [ ] Map x86-64 APX `R16`–`R31` to DWARF columns 130–145 before the
            generic `r<N>` fallback in [`regs.rs`](tools/elf-unwind-audit/src/regs.rs)
            (which maps `R16` to column 16), add RISC-V `ssp`/`vlenb` CSR
            names, and narrow the generic `r<N>` fallback.
      - [ ] Recognize AArch64 CIE augmentation `N` (AADWARF64 §4.3), gate
            `S`/`B`/`G` flags on `known` after unknown letters, use v4
            `address_size` for `eh` in [`cfi.rs`](tools/elf-unwind-audit/src/cfi.rs),
            and preserve/report AArch64 signing-state values (0/1/2 vs
            reserved 3–15) instead of silently folding `reg34=3` into `1`.
- [ ] **Fix Arm EXIDX Thumb handling, terminal sentinels and compact bounds
      in [`exidx.rs`](tools/elf-unwind-audit/src/exidx.rs).** Clear Thumb bit
      0 consistently on EXIDX starts before range/sort/coverage checks,
      recognize LLD's terminal `CANTUNWIND` sentinel at executable segment
      end, validate PR1/compact additional-word counts against `.ARM.extab`,
      and flag generic entries when `.ARM.extab` is absent.
- [ ] **Propagate output I/O failures, malformed summary lines and CLI
      validation in [`main.rs`](tools/elf-unwind-audit/src/main.rs).** Fail
      on write/flush errors (such as `/dev/full`) in `file` and `scan`,
      diagnose invalid UTF-8 / malformed lines in `summarize` instead of
      stopping silently with exit 0, validate `--timeout`/`--file-timeout`/
      `--oracle-max-size` (reject `--timeout 0`), and return nonzero when
      errors or worker crashes occur (or document exit semantics).
- [ ] **Clean up audit diagnostics, accounting and robustness:** reject
      invalid machine/class combinations (such as ELF64 `EM_ARM`) in
      [`elf.rs`](tools/elf-unwind-audit/src/elf.rs); separate CIE decode
      failure from valid forward `.debug_frame` references in
      [`analyze.rs`](tools/elf-unwind-audit/src/analyze.rs); count total
      errors independently of the 200-example retention cap in
      [`report.rs`](tools/elf-unwind-audit/src/report.rs); emit
      `oracle:skipped-*` counts for sectionless/oversized files, run the
      missing-FDE sweep on oracle timeout and preserve completed FDEs when a
      later oracle header line fails to parse in
      [`oracle.rs`](tools/elf-unwind-audit/src/oracle.rs); key duplicate
      frame sections without `(kind, offset)` collisions; avoid truncating
      >64-byte build-IDs in dedup keys and debuginfo paths; bound `walk_ops`
      `DW_CFA_remember_state` stack growth in
      [`cfi.rs`](tools/elf-unwind-audit/src/cfi.rs); and document or extend
      the big-endian (beyond s390x-64) and `ET_REL` skip policy.

## Perf compatibility

- [ ] Resolve the Go and compressed `.debug_frame` callchain gap vs `libdw`.
      Investigation against `elfutils` and `perf-backtrace-test-progs`
      showed:
  - `c-gcc-O2-fp-nocfi` (workload code compiled without CFI, though the
    executable still carries startup/linker `.eh_frame` entries) already
    matches `libdw` identically across `reunwind`, pinned `libunwind`
    and `libdw` (54/54 samples, 674/674 frames).
  - Go (`bin/go`, `bin/go-noopt`, `bin/gocgo`) and `c-gcc-O2-debugframe-gz`
    are shorter in both libunwinds because both ship zlib-compressed
    (`SHF_COMPRESSED`) `.debug_frame` sections (Go includes FDEs for
    `runtime.main` with `CFA = rsp+296` in its body, `runtime.goexit.abi0`
    with `CFA = rsp+8`, and `main.stackGrow` with `CFA = rsp+1088` in its
    body). `libdw` inflates compressed `.debug_frame`; both libunwinds skip
    it and fall back to `%rbp`, which stops at `runtime.main` because
    `runtime.goexit.abi0` has no frame pointer.
  - [ ] Decide whether inflating compressed `.debug_frame` on the remote
        unwind path warrants a deviation from pinned `libunwind`.
- [ ] **Unwind-source attribution in differential harnesses.** Record which
      mechanism produced each stepped frame (`eh_frame`, `debug_frame`,
      `ehabi`, `signal`, `frame_pointer`, `prologue_scan`, analogous to
      elfutils's `Dwfl_Unwound_Source`) in internal diagnostics and audit/diff
      tooling so `libdw` vs `libunwind` divergences identify their exact
      source immediately.
- [ ] **Cross-sample ELF identity caching.** Key cached remote ELF images by
      `(dev, ino, mtime)` in addition to path/mapping metadata (analogous to
      elfutils's `dwflst_tracker_find_elf`) and precompute per-architecture
      perf-register lookup tables once per address space rather than per
      sample where hot.
- [ ] Extend the [Ubuntu replay matrix](docs/perf-ubuntu-replay.md) to
      32-bit, musl, SFrame, MiniDebugInfo and the remaining toolchain-only
      cases, plus `dynamic-corner`.
- [ ] **Wire the December 2026 `perf-backtrace-test-progs` fixtures
      into verification.** The workload programs added there since
      the last replay (`eh-hdr-*`, `cfi-encoding-edge`,
      `cfi-reg-expr`, `apx-edge`, `shstk-edge`, `uprobe-workload`,
      `edge-aarch64-sme`, `edge-armhf-ehabi`, `edge-s390x-frames`,
      `edge-riscv64-zicfiss` and the new `edge-m32` scenarios) are in
      no program set in
      [perf-ubuntu-matrix.sh](scripts/perf-ubuntu-matrix.sh) and not
      in [coverage](docs/test-coverage.md), and the matrix records
      each program once without a scenario argument while these
      fixtures select cases through `SCENARIO=` in the workloads'
      own `tools/run.sh`. Add per-scenario recordings (or replay the
      recordings under the workloads' `data/` through
      [diff-remote-perf.sh](scripts/diff-remote-perf.sh) and the
      native verifiers), and judge chain correctness against
      `compare.py`'s default ground-truth chains: treat the
      workloads' `--expect-current` lists (`KNOWN_DIVERGENCES`,
      `EMPTY_CHAIN_DIVERGENCES`) as upstream libunwind/libdw bugs to
      recheck against DWARF 5 and the LSB, never as expected
      reunwind output. The ppc64le `savegpr` and RV32 `c_jal`
      fixtures stay out: [target scope](AGENTS.md#target-scope)
      leaves PPC64 unimplemented and excludes RV32.
  - [ ] Include the x86-64 expression cases in regular perf replay.
        On perf 7.4.rc5, `stack_mid` reached `main` for 255/255 samples
        with reunwind and 0/255 with pinned libunwind
        ([dwarf-expression-stack](docs/deviations.md#dwarf-expression-stack-dwarf-5-251)).
        Both libraries reached `main` on all 254 `steps_over` samples.
        Across all 24 December 2026 x86-64 recordings, reunwind also
        matched libdw on the `cfi-reg-expr` `reg_chain` (246/254) and
        `val_expr_reg_opreg` (267/276) recordings, where the pin returned
        a bogus caller such as `0x4` after the first frame. Confirm the
        rules against DWARF 5 §6.4.2, add deviation markers and reference
        them from a regression test.
  - [ ] Record `edge-aarch64-sme` (`sme_vg`) with distinct streaming
        and non-streaming vector lengths. Replay the same perf sample
        against both libraries and verify `spin → sme_switch →
        sme_sve_frame → _start`. With the compiled fixture's FDEs and
        a synthetic stack, reunwind recovered all four frames. Pinned
        libunwind reported VG 1 instead of the saved 8 and stopped at
        `sme_sve_frame` (see [aarch64-saved-vg](docs/deviations.md#aarch64-saved-vg-aadwarf64-41)).
- [ ] **Shadow-stack and uretprobe frames: bounded stops, no
      fabricated callers.** For x86-64 CET the psABI DWARF register
      table assigns no number to the shadow stack pointer, and
      upstream perf samples SSP without dumping the shadow stack;
      RISC-V Zicfiss has a register (`ssp`, CSR address 0x011 in
      the RISC-V unprivileged ISA §34.2.2, hence DWARF column 4113
      by the RISC-V psABI rule that a CSR's DWARF number is its CSR
      number plus 4096) but perf neither samples it nor dumps the
      shadow stack; a pending uretprobe replaces the return address
      on the ordinary stack and keeps the original only in kernel
      memory. In all three cases (`shstk_ra`, `zicfiss`,
      `uretprobe` in `perf-backtrace-test-progs`) no DWARF-based
      remote unwinder can recover the caller from what perf records,
      so require a clean stop at the frame whose return address is
      unavailable — never a caller read from the zeroed slot or the
      `[uprobes]` trampoline address — and require the control and
      signal variants (`shstk_control`, `shstk_signal`,
      `uprobe_entry`) to keep unwinding fully, verified by
      recording. Revisit only if perf grows a shadow-stack dump
      or a standard way to expose the uretprobe original.
  - [ ] Use synchronous `fp` as the uretprobe control. Since Linux 6.11
        the kernel [repairs trampoline IPs](https://github.com/torvalds/linux/blob/v7.4/kernel/events/callchain.c#L254)
        on that path. Deferred capture returns before the repair.
        [DWARF sampling copies bytes at SP](https://github.com/torvalds/linux/blob/v7.4/kernel/events/core.c#L8122),
        including any trampoline address.
- [ ] **s390x packed-stack frames without CFI.** The
      `s390_packed` scenario uses the GCC `-mpacked-stack
      -mbackchain` layout (back chain at offset 152 of the register
      save area, r14 two words below it, instead of the standard
      back-chain slot and save slots of the s390x ELF ABI
      §§1.2.2.1–1.2.2.2), which is a compiler option contract, not
      anything the binary advertises. The remote no-info step in
      [lib.rs](crates/reunwind-arch-s390x/src/lib.rs) ends the walk
      because §1.2.2.1 makes maintenance of the back chain
      optional. `s390x-abi/lzsabi.tex` (v1.7) contains no
      specification or mention of `-mpacked-stack`, makes back-chain
      maintenance optional (§1.2.2.1), and permits callees to use the
      register save area in any way (§1.2.2.2), so record
      `s390_packed` in coverage as an expected bounded stop rather
      than adding a heuristic that invents callers from arbitrary
      stack words. The same fixture's legacy (`svc 119`) and RT
      (`svc 173`) restorers are already distinguished in
      [linux.rs](crates/reunwind-arch-s390x/src/linux.rs); they need
      recording coverage only.

## Container support for perf

The [Ubuntu replay matrix](scripts/perf-ubuntu-matrix.sh#L307) records host
processes launched with a copied rootfs's loader. Extend coverage to live
workloads in distinct PID and mount namespaces.

- [ ] **Host perf, container workload (A).** Attach host `perf record`
      to the workload's host-visible PID with `--call-graph dwarf`.
      Verify host `perf script` and `perf report` while the container is
      running, then replay after it is removed with a preserved rootfs
      supplied through `--symfs` or a populated build-ID cache.
      [perf record](https://www.man7.org/linux/man-pages/man1/perf-record.1.html)
      and [perf script](https://man7.org/linux/man-pages/man1/perf-script.1.html)
- [ ] **Container perf, container workload (B).** With perf events permitted,
      run `perf record`, `perf script`, and `perf report` inside the
      container using reunwind and the container's own binaries and
      debuginfo. Export the recording and matching ELF files and confirm
      host replay reproduces the callchains.
- [ ] Add a regression workload with known caller frames across an
      executable and a stripped shared library with separate debuginfo.
      Give a second container different builds at the same paths. Verify
      that both workflows use the correct build IDs and recover the expected
      caller IPs and symbols. Compare the same recordings with pinned
      libunwind and trace differences through perf's DSO lookup and the
      unwind step.
- [ ] Profile a whole container from the host with `perf record --cgroup`.
      Verify that workers which fork and exec during capture appear in
      the recording and that a workload in a sibling cgroup is excluded.
      [perf record documentation](https://github.com/torvalds/linux/blob/master/tools/perf/Documentation/perf-record.txt)
- [ ] Replay a small container recording in CI with an empty build-ID
      cache. Preserve its matching ELF files, separate debuginfo, build
      IDs, and expected caller frames. Repeat with a required ELF missing
      and with a different build at the same path. Verify that neither
      case yields callers from the wrong binary.
      [Replay manifest tooling](scripts/bench-perf-replay.py#L92)
- [ ] Verify an x86-64 musl container end to end. Use a musl-linked
      workload with a shared library and a signal handler. Exercise the
      in-container C ABI and replay the same capture on the host.
      [Target scope](AGENTS.md#target-scope)

## Avoidable copies in the crates

Measure the CPU time and peak RSS impact of cache changes with the
[perf replay benchmark](docs/perf-benchmark.md).

- [ ] Have `lookup_or_fetch` write cache hits directly into the caller's
      result storage. The release build copies the 1,080-byte result
      after taking a snapshot under the shard lock. Pass the row by
      reference on insertion to avoid staging another roughly 1 KiB on
      a miss. Keep the shard lock scoped to cache access.
      [Register-state cache](crates/reunwind-cabi-common/src/cache.rs#L391)
- [ ] Borrow `.eh_frame` directly from its image. For `.debug_frame`, reuse
      the input buffer when uncompressed and move the decoded buffer into
      `Image`, then borrow its bytes for the audit.
      [Section loading](tools/elf-unwind-audit/src/analyze.rs#L370),
      [decompression](tools/elf-unwind-audit/src/elf.rs#L588)
- [ ] Count all CFI rows but retain only the first 64 for the single-IP
      cross-check. The audit currently saves every row, each about 1 KiB
      on x86-64. Keep the cross-check conditional on successful evaluation.
      [CFI row cross-check](tools/elf-unwind-audit/src/analyze.rs#L1227)
- [ ] Compare borrowed rows in the LLVM oracle path. Normalize owned rows
      for `readelf`, which filters register rules and truncates CFA offsets.
      [Oracle row comparison](tools/elf-unwind-audit/src/oracle.rs#L709)
- [ ] Move `machine` into the audit file record. Clippy flagged the clone.
      [File record](tools/elf-unwind-audit/src/analyze.rs#L248)

## Coverage notes for fallbacks

- Most Ubuntu armhf C code has no EHABI entry. In glibc, `.ARM.exidx` starts
  after the start of `.text`, so perror, abort and `__assert` have no entry.
  Of 220,033 functions on 26.04 armhf, 27,435 are covered only by
  `CANTUNWIND` regions.
- Ubuntu 20.04 riscv64 code built by GCC 9 often has no FDE because async
  unwind tables were disabled by default. The scanner needs a function
  start. Linux perf's `util/libunwind-arch/libunwind-riscv.c` still returns
  `-UNW_ENOINFO` from `get_proc_name`, leaving only the link register.
  A cancelled scan does the same and keeps the sampled SP. Unrecognized
  opcodes cancel it; `jal t0, __riscv_save_*` routines are followed. A perf short read ends
  the walk only when the saved PC comes from a DWARF row.
- Go binaries have no `.eh_frame` for Go code, but the Go linker emits DWARF
  CFI in a zlib-compressed (`SHF_COMPRESSED`) `.debug_frame` section
  (covering `runtime.main`, `runtime.goexit.abi0` and `main.stackGrow`)
  alongside `.gopclntab`. Runtime lookup currently skips compressed
  `.debug_frame` and falls back to `%rbp`, which terminates at
  `runtime.main` because `runtime.goexit.abi0` does not maintain a frame
  pointer.

## Tooling and environment

`verify-x86.sh` and `verify-riscv.sh` skip C checks without a cross compiler.
Use `gcc-i686-linux-gnu` and `gcc-riscv64-linux-gnu`, respectively. For RV64
with Ubuntu cross packages extracted under `<sysroot>`, Clang also works
with `RISCV_CC="clang --target=riscv64-linux-gnu --sysroot=<sysroot> -fuse-ld=lld"`
and `RISCV_SYSROOT=<sysroot>/usr/riscv64-linux-gnu`.

The full verification of December 17, 2026 passed on x86-64
and, under QEMU, on all six foreign targets with the workarounds in
[cross-toolchain notes](docs/native-targets.md#cross-toolchain-notes).

- [ ] Run the live signal tests on a real kernel or in a full-system VM
      for architectures tested only under qemu-user, which builds its own
      signal frames.
- [ ] Extend the [CFI audit](scripts/elf-unwind-audit.sh) to the 20.04–24.04
      foreign-architecture root filesystems, `/snap` and EHABI execution.
- [ ] Format `scripts/*.sh` consistently. The scripts mix `shfmt` styles;
      those that use `case` follow `shfmt -i 4 -ci`.
- [ ] Upgrade `ruzstd` and `miniz_oxide` in
      [elf.rs](tools/elf-unwind-audit/src/elf.rs) once releases after
      `0.9.1` are published. zstd-rs `master` adds three unreleased
      decoder hardening commits (`d7f37b8` rejecting oversized compressed
      block bodies before buffer growth, `91a3a6e` enforcing the 128 KiB
      per-block decoded size limit on literal-only blocks, and `96b83ce`
      rejecting reserved `Symbol_Compression_Modes` bits per RFC 8878
      §3.1.1.3.2.1; `DEFAULT_MAX_WINDOW_SIZE` remains 128 MiB).
      miniz_oxide `master` adds two unreleased inflate fixes
      (`cdd7ddd` `#204` and `27b9663` `#211`);
      `decompress_to_vec_zlib_with_limit` sets
      `TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF` and is unaffected by
      `#211`, so avoid wrapping-buffer `InflateState` mode for any
      streaming `.debug_frame` inflation until upgraded.
- [ ] Align ABI verification tools with libabigail `master` (3.2-dev).
      Distributions may still ship `abidw`/`abidiff` 2.9.0 while
      [building.md](docs/building.md) expects libabigail tools for ABI
      matrices. Build 3.x from source or document the skew
      when reading `abidiff` logs.
- [ ] When exercising MiniDebugInfo decompression, compare behaviour against
      `xz` `master` (5.8.5); the host `xz` utility may lag (for example
      5.8.3).

## Rust and Clippy checks

The enforced x86-64 gates pass with Clippy 0.1.100 and the locked
Rust 1.88.0 build. The scoped Clippy checks for AArch64, armhf, i686,
RV64, LoongArch64 and s390x pass with the GCC 15 cross compilers, which
also build the foreign C link interfaces.

The read-only audit with Clippy 0.1.100 reported 3,117 distinct
diagnostics, deduplicated by lint, location and message, across the
x86-64 workspace and the AArch64, armhf, i686, RV64, and s390x target
checks. Adding LoongArch64 raises the total to 3,173. The largest groups
are `clippy::arithmetic_side_effects`, `clippy::indexing_slicing` and
`clippy::cast_possible_truncation`. Keep the broad pedantic, nursery,
indexing, and arithmetic checks available for opt-in audits. The
workspace denies `clippy::undocumented_unsafe_blocks` and enforces
`clippy::panic`, `clippy::unwrap_used` and `clippy::expect_used` in
runtime code, and the audit reported none of those four.
[Run Clippy for each native target](docs/building.md#clippy-by-target)
to include code gated by `target_arch`.
