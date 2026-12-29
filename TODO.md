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
`9bec6eea`. Some failures also occur in the pin, so check the public
contract and [document intentional differences](AGENTS.md#standards-precedence-and-deviation-tracking).

On December 29, Muse Code Ember (high) reviewed all 35 workspace crates.
Gemini Neon (xhigh) supplied a second review for 22 crates.
The 13 crates with only a Muse report were `reunwind-arch-s390x`,
`reunwind-cabi-build`, `reunwind-native-debug`, `reunwind-panic`,
`libunwind-cabi-{arm,s390x,x86,x86_64}` and
`reunwind-common-{aarch64,loongarch64,riscv,s390x,x86_64}`.

**Reproduced** marks a failing check. **Verify** means the trigger or
expected behaviour still needs checking. The other December 29 findings
come from source review. Compare with the
[documented behaviours](docs/intended-behaviour.md) and add a regression
test for each fix.

The review found no new work for `reunwind-core`, `reunwind-panic`,
`reunwind-native-debug`, `reunwind-common-loongarch64` or
`libunwind-cabi-{arm,s390x,x86,x86_64}`.

| Area | Start with |
| --- | --- |
| [Audit tool](#elf-unwind-audit) | The readelf failure blocking the workspace tests |
| [Cursor and architecture reviews](#cursor-and-architecture-reviews) | Local x86-64 resume and unaligned remote saves |
| [Ptrace and coredump](#reunwind-ptrace) | Register transfers and unindexed images |
| [Shared C ABI](#shared-c-abi) | Saved expressions and foreign address spaces |
| [DWARF](#reunwind-dwarf) | Padded indexes and explicit accessor stops |
| [OS](#reunwind-os) and [ELF](#reunwind-elf) | Mapping lengths and repeated string scans |

## Cursor and architecture reviews

### reunwind-arch-x86_64

- [ ] Reject a zero RIP or RSP in [local_resume](crates/reunwind-arch-x86_64/src/local.rs)
      before preparing either context transfer. Exercise both ordinary and
      signal contexts. Keep the remote callback's zero-IP behaviour.
- [ ] Replace the unbounded address range in FreeBSD `trampoline_context`
      with checked offsets. A matching byte at `u64::MAX` can overflow the
      iterator. Check short return addresses and frame-slot arithmetic in
      `follows_call` and the fallback steppers for wraparound too.
- [ ] Route unaligned `RegLoc::Mem` reads and writes in `remote.rs` through
      aligned accessor words. Test a save spanning two words and failure
      on the second write.
- [ ] Update `after_sigframe` only when the cursor advances. Test both a
      signal-interrupted null call and a failed fallback without CFI.
- [ ] **Reproduced** with `cargo check -p reunwind-arch-x86_64
      --target aarch64-unknown-linux-gnu`. Gate the calls in `local.rs` to
      the three x86-64 context routines with their definitions.

### reunwind-common-x86_64

- [ ] Correct the two image helper contracts in `src/lib.rs`. FreeBSD
      `get_exe_image_path` requires `PATH_MAX` bytes. `get_elf_image`
      rejects negative PIDs, including `-1` (see `test_phase3_apis.c`).

### reunwind-arch-aarch64

- [ ] Preserve the signal frame's PSTATE location and tracked V0–V31
      locations in `generic_save_location`. Compare local and generic
      `unw_get_save_loc` after stepping out of a handler.
- [ ] Honour the tracked width in `fp_slot` when a D-register save resolves
      to a captured V register. Test that an eight-byte write preserves
      the high half. Commit FP locations and widths on the undefined-RA
      exit of `step_dwarf_with` as well.
- [ ] **Verify** trampoline recognition across a page boundary. An unreadable
      prefix can hide a readable word that rules out the candidate. Reject
      address wrap and validate FreeBSD SVE record sizes and the end marker
      before reading the vector length.

### reunwind-common-aarch64

- [ ] Document the FreeBSD `PATH_MAX` output requirement for
      `_Uaarch64_get_exe_image_path` in `src/lib.rs`.

### libunwind-cabi-aarch64

- [ ] **Verify** native remote `TABLE` searches with a prefilled
      `unw_proc_info_t`. Compare the fields written by the base library
      with the generic search for both values of `need_unwind_info`.
- [ ] Base `RemoteCursor::stepped` on actual advancement. Check the SP
      save location after a truncated sample and a successful null-call
      recovery, where the old PC alone gives the wrong answer.
- [ ] **Verify** remote resume at an unaligned PC and access to FPSR/FPCR
      through a cursor backed by the ptrace and core accessors. Compare
      the return codes and any register writes with libunwind.

### reunwind-arch-riscv

- [ ] Stage prologue recovery until the caller PC is read and validated.
      A failed RA read currently consumes the RA location and can leave
      SP and saved registers advanced. Test retry after an accessor error.
- [ ] In `prologue.rs`, discard unsaved locations clobbered according to
      `Frame::written`. Cancel the scan when frame depth or displacement
      cannot be represented, before treating a store as unrelated to SP.
- [ ] Read the first instruction parcel before fetching a second one
      in the signal probe. Test a compressed instruction at page end.
      Propagate unreadable instruction errors from local
      `unw_is_signal_frame` as the remote query does.

### reunwind-common-riscv

- [ ] Document the FreeBSD `PATH_MAX` output requirement for
      `_Uriscv_get_exe_image_path` in `src/lib.rs`.

### libunwind-cabi-riscv

- [ ] Distinguish `OutsideSample` during CFI lookup from a missing recipe
      in `try_step`. Test a short FDE read with an available link register.
      For signal CFI, distinguish a missing saved PC from a genuine fault
      at zero so the next step cannot invent a caller.
- [ ] **Verify** native local caching policy and program-header iterator
      changes with a foreign base library. Check which space receives
      the changes against the forwarding in `_Uriscv_set_cache_size`.

### reunwind-arch-arm

- [ ] Propagate `StopUnwind` from VFP expressions in `vfp.rs`. Keep
      unrelated registers available when optional VFP data is missing.
      Test the high word of a D-register save at the 32-bit boundary.
- [ ] Restrict neighbouring instruction reads in Linux `arm_sigreturn`
      and `thumb_sigreturn` to plausible syscall sequences. Test an
      ordinary instruction at the start of a readable page.
- [ ] Treat PC 1 as a tagged null address in `finish_step` and the Linux
      signal probe. Keep a Thumb fault at zero recoverable as an activation.

### reunwind-common-arm

- [ ] Reject a Thumb-tagged null PC in native `context::resume` before
      changing the saved context. Remote resume already masks bit zero.
- [ ] Use `AccessorMemory::write_word` for unaligned saves in `set_reg`.
      Reject out-of-range save addresses before narrowing them in
      `get_save_loc`, including VFP slots crossing the address limit.
- [ ] **Verify** the missing-table sentinel in `tables.rs` with EXIDX-only
      and DWARF-only images. Zeroing the unused descriptor sets its
      format to `Dynamic`. Compare host `TABLE` support and short remote
      index searches with the shared DWARF helpers.
- [ ] Preserve dynamic procedure formats returned by local registrations
      and custom providers in `proc_info_at`. Test a successful lookup
      with null EXIDX data and a null header in `get_proc_info_in_range`
      before attempting a read at address zero.
- [ ] Track the original context type independently of the current
      signal frame in `get_save_loc`. Check nested signals and a CFI
      signal row after `UNW_INIT_SIGNAL_FRAME`.
- [ ] Document the FreeBSD `PATH_MAX` output requirement for
      `_Uarm_get_exe_image_path` in `src/native.rs`.

### reunwind-arch-x86

- [ ] Keep PC and SP save locations consistent with their values when
      the return column is undefined. Test `exhausted` after setting EIP
      to zero and after restoring a null-call activation from a signal.
- [ ] **Verify** which auxiliary register expression errors should stop
      `step_with_defaults`. Exercise an unavailable XMM source, a tracked
      word source and an explicit accessor stop separately.
- [ ] Bound stack and signal reads to 32-bit addresses even on a 64-bit
      host. In `follows_call`, reject a two-byte candidate requiring a SIB
      byte before reading at the return PC.

### reunwind-common-x86

- [ ] **Reproduced** with `cargo check -p reunwind-common-x86 --tests
      --target aarch64-unknown-linux-gnu`. Give the
      `set_fpreg_reads_only_the_register` test the same gate as `remote`.
- [ ] Respect explicit `DW_CFA_undefined` for MXCSR in `other_snapshot`
      and `restore_signal` so resume cannot reinstall the signal value.
- [ ] Check ownership in the direct Rust cursor initializers or document
      the precondition enforced by `_Ux86_init_remote`. Check the local
      resume sites for missing `x86-resume-write-error` and
      `x86-signal-eflags` markers.

### reunwind-arch-loongarch64

- [ ] **Verify** signal CFI with a separate return column, an explicit SP
      rule and an independently saved r1. `apply_row` requires column 1,
      uses the CFA as public SP and clears r1. Compare both cursor APIs.
- [ ] **Verify** that prologue scanning on native hosts cannot leave an
      FP location usable after a later integer-only step. Preserve the
      [documented FP limits](docs/intended-behaviour.md).
- [ ] **Verify** a sample at the second instruction of the Linux signal
      restorer. Check recovery at both the load and the syscall.

### libunwind-cabi-loongarch64

- [ ] Compare remote `get_proc_info` with `get_proc_info_by_ip` for
      metadata-only requests. Check the provider's `need_unwind_info`,
      dynamic lookup stops and release calls while retaining the
      documented fallback range on an ordinary miss.

### reunwind-arch-s390x

- [ ] **Verify** a nonzero return PC with SP zero and successive rows
      using PSW address column 65. Check that the second row reads the
      current PC instead of the original capture.
- [ ] **Verify** `unw_get_save_loc` for a spilled r14 and volatile
      registers against libunwind before changing the preserved-only list.

### reunwind-common-s390x

- [ ] Check negative `_Us390x_regname` inputs against the pin and include
      the site in `regname-negative` if it has the same divergence.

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

### reunwind-ptrace

- [ ] Require both words of the FreeBSD AArch64 address-mask note in
      `code_mask`. The reader currently accepts a note containing only
      the instruction mask.
- [ ] Check XSAVE component numbers and support in `Component::from_cpu`
      and `from_core`. Test legacy, unsupported and supervisor components
      before interpreting their offsets as user register data.
- [ ] **Verify** `sve_header` against Linux FPSIMD and inactive SSVE
      regsets. Record the kernel's `max_size` and returned flags before
      changing which headers the reader accepts.

### libunwind-ptrace-cabi

- [ ] In FreeBSD `transfer`, handle RV64 `Register::Zero` as Linux does.
      Read zero and report `-UNW_EREADONLYREG` on writes.
- [ ] Distinguish absent SVE state from failed or oversized FreeBSD
      `PT_GETREGSET` replies. Check the returned length before using
      register bytes and report failed updates to the caller.
- [ ] Use the selected `access_mem` callback for indirect reads in
      [find_in_image](crates/libunwind-ptrace-cabi/src/accessors.rs).
      The unindexed FDE path calls `_UPT_access_mem` directly. Test a
      custom callback returning `-UNW_ESTOPUNWIND`.
- [ ] Keep the pending Linux Arm PC write until `select_instruction_set`
      succeeds. Retry resume after a failed regset read or write and
      check both R15 and CPSR.T.

### libunwind-coredump-cabi

- [ ] Give anonymous ELF images in dumped segments the same unindexed
      `.eh_frame` fallback as file-backed images. Test a vDSO without
      `.eh_frame_hdr` or a backing file.
- [ ] Reject FreeBSD map reloads with no usable file entries without
      discarding earlier mappings. In `auxv`, check the record size and
      stop at `AT_NULL`.
- [ ] **Verify** precedence for overlapping ranges in separate `NT_FILE`
      or `VMMAP` notes. `collect_files` pushes notes in file order and
      the list returns the last note first. Compare with two overlapping
      entries in one note.

## Shared C ABI

- [ ] Route a local-first Rust `unw_flush_cache` to libunwind when its
      generic library owns the address space. The Rust ownership check
      currently leaves the foreign cache intact. A stale dynamic list
      address can then survive a flush. Keep the operation async-signal-safe
      and avoid assumptions about the owner's private layout or lifetime.
      [The mixed cache fixture](tests/c-abi/test_mixed_cache.c) counts list
      address fetches before and after each library's flush. Once fixed,
      require a fresh lookup in both link orders and remove the limit from
      [Mixing with libunwind](docs/native-targets.md#mixing-with-libunwind).

### libunwind-cabi

- [ ] Use the copied expression reader in
      [native64 apply_reg_state](crates/libunwind-cabi/src/native64/reg_state.rs).
      It currently discards the reader and evaluates the original addresses
      through local memory. Retain a row with a CFA expression, release the
      original table, then apply the complete copy on each native64 backend.
- [ ] Check ownership before Arm `local_find_proc_info` reads the private
      `arm_unwind_method` field. Test the exported accessor with a foreign
      space and check that no private fields are touched.
- [ ] Distinguish remote FDE addresses from host pointers in native64
      `dwarf_search_unwind_table`. It returns `Table` for both. Test a
      remote-only address and a foreign space with a host table.
- [ ] Reserve stack space before staging registers in i386 `_Ux86_setcontext`.
      Test signal delivery while restoring a context captured in the same
      frame. A signal can overwrite words below the current ESP.
- [ ] Check asynchronous walks through the naked i386 and Arm backtrace
      entry points and capture routines. Supply missing unwind directives
      for the intervals where they change the stack.
- [ ] On FreeBSD arm64, validate only the context required for direct
      `sigreturn`. Test a context at page start. On FreeBSD RV64, roll
      back saved PC and FP changes if `enable_saved_fp` fails.
- [ ] Synchronize AArch64 `access_fpreg` writes with the cursor's
      initialized FP mask. Test a write to an uncaptured slot followed
      by a cursor read and resume.

### reunwind-cabi-common

- [ ] Check the full target address before the aligned fast path in
      [write_word](crates/reunwind-cabi-common/src/addr_space.rs).
      With 32-bit words, `0x1_0000_0000` reaches the callback as zero.
      Require an error without a callback.
- [ ] Bound decoded section sizes before mapping output in `decoded.rs`.
      Enforce the 128 MiB history limit even for larger outputs. Retain
      only the key for a failed decode. Test a leading skippable Zstandard
      frame and a second frame needing a larger window.
- [ ] Include the compression format and declared size in the decoded
      cache key. `find` compares only source bytes, so a failed decode
      with a wrong size can hide a later valid section and a cache hit
      can bypass the size check. Test both lookup orders.
- [ ] Distinguish an absent dynamic list from a stop in `local_dyn_guard`.
      A successful null list address should allow ordinary procedure
      lookup. Propagate `-UNW_ESTOPUNWIND` instead of returning `NoInfo`.
- [ ] **Verify** the validation boundary in `apply_saved_state`. The API
      requires an intact payload. If extending the existing invalid-byte
      checks to corrupted full copies, validate `CfaRule` and `RuleKind`
      tags before reading a typed `Header`. Keep the complete-copy
      requirement since the caller supplies no length.
- [ ] **Verify** data-relative FDEs through `get_proc_info_in_range` and
      subsequent evaluation. Check the lost data base in `pi.gp`, field
      widths on 32-bit targets and relocation of `DT_PLTGOT` in
      `dwarf_find_unwind_table` for a relocated ELF64 image.
- [ ] **Verify** first use of a foreign base on a small signal stack.
      Measure `initialize_base` with the large RV64 and LoongArch64
      cursor and its temporary context.
- [ ] **Verify** callback re-entry in `libunwind-cabi-aarch64`,
      `libunwind-cabi-riscv` and `libunwind-cabi-loongarch64`. In each
      `remote.rs`, check cursor queries from name, row and resume
      callbacks for overlapping mutable borrows. In particular,
      `cursor_name` reads the cursor again after calling the provider.
      Releasing a debug claim alone does not end a Rust borrow.

### libunwind-setjmp-cabi

- [ ] Test `frame_is_active` with a returned frame and a handler on a
      lower alternate stack. The range between consecutive SPs can
      span two stacks. Preserve jumps past a live frame's `alloca`.
- [ ] **Verify** FreeBSD RV64 `jmp_buf` alignment and measure the 32 KiB
      temporary cursor plus signal frame on a default alternate stack.
- [ ] **Verify** FreeBSD Arm VFP jump-buffer tags against libc in both
      directions. Check the PC-relative address calculation in
      `jump_function!` under Thumb-2 compilation.

## reunwind-dwarf

- [ ] In [search_undeclared_entries](crates/reunwind-dwarf/src/eh_frame.rs),
      recognize LLD padding before applying the segment base. A zero pair
      becomes `(base, base)` and can displace the last real candidate.
      Test a short count, a PC above the base and unreadable speculative
      slots. Keep an ordinary miss as `NoInfo`.
- [ ] Preserve `StopUnwind` through index recovery, zero-padding reads,
      malformed `.debug_frame` record skips and `apply_extra_registers`.
      Test that an earlier index error cannot mask the explicit stop.
- [ ] Validate pointer application bits before the zero shortcut in
      `pe.rs`. Test reserved encodings, indirect relative nulls and
      relocation of aligned operands in `DW_OP_GNU_encoded_addr`.
- [ ] **Verify** segmented CIEs with `DW_CFA_set_loc`. FDE parsing skips
      a selector but the interpreter reads the address immediately.
      Reject unsupported encodings before misreading the next opcode.
- [ ] **Verify** CIE to FDE state continuity in `run_cfi_program` with
      `remember_state` in the CIE and `restore_state` in the FDE. Also
      check the saved CFA offset when the CIE ends in a CFA expression.
- [ ] **AArch64 `DW_OP_AARCH64_operation` (`0xea`).** AADWARF64
      (2025Q4/2026Q3 §4.5) defines `DW_OP_AARCH64_operation`
      (`0xea`, sub-op `DW_SUB_OP_AARCH64_sign = 0x00`), which is currently
      unrecognized in [expr.rs](crates/reunwind-dwarf/src/expr.rs) (while
      the `'B'`, `'G'`, `'N'` CIE augmentations and
      `DW_CFA_AARCH64_set_ra_state` `0x2b` are already handled). Track
      producer adoption; PAC signing sub-operations cannot execute on
      foreign-arch remote hosts because PAC keys are privileged.
- Address-indexed rule caches must never cache walk-dependent evaluation
  failures (short sampled stack reads, unknown register values, or
  arithmetic overflow on corrupt stack values). Any future x86-64
  epilogue analysis must not treat an intra-function `jmp` (`0xeb`/`0xe9`)
  after a `0x58`–`0x5f` byte as a tail call.

## reunwind-os

Confirm the runtime effects on glibc and musl. The December 2026 x86-64
probes ran on Linux `7.0.0-48-generic`. Test newer interfaces on supporting
kernels and retain the existing paths where the interfaces are unavailable.

- [ ] Reject lengths above `isize::MAX` in `MappedElf::copy_from_memory_limited`
      before mapping or forming a slice. Test a 32-bit caller supplying
      a larger explicit limit.
- [ ] Retry interrupted Linux maps opens and reads in `scan_mapping`.
      Check that failed maps scans, `map_file` and `mmap_pool::alloc_bytes`
      preserve the interrupted thread's `errno`.

## reunwind-elf

- [ ] Reuse `Elf64File::program_header_count` in `CoreFile::parse`.
      Test a `PN_XNUM` core with the count in section zero and no
      enumerable sections. The second `shdr(0)` lookup can lose the count.
- [ ] Bound repeated string-table scans in ELF32 and ELF64 lookups.
      Test many improving symbol candidates sharing one long name and
      many section names sharing a long suffix. Compare named sections
      only through the requested name and its terminator.

## elf-unwind-audit

- [ ] **Reproduced** with GNU readelf 2.46 in all three x86-64 verifier
      configurations. [section_kind](tools/elf-unwind-audit/src/oracle.rs)
      consumes `.eh_frame_hdr` as `.eh_frame`, then skips the real section
      and compares zero FDEs. Match whole section names and test both
      headings in order. Run `cargo test -p elf-unwind-audit --test cli
      oracles_use_the_c_locale_and_must_print_known_headings`.
- [ ] Grow zlib output as decoding progresses in `elf.rs`. A tiny truncated
      stream can reserve its entire declared size up front. Retain the
      2 GiB limit and exact size and checksum checks.
- [ ] Bound row storage for Arm EHABI comparisons in `ehabi.rs` and for
      both sides of `compare_fde` in `oracle.rs`. Exercise one large FDE
      and report any incomplete comparison.
- [ ] Index CIE offsets once in `audit_cfi_section`. Repeated references
      to a forward or undecodable CIE currently rescan all records.
- [ ] In `elf.rs`, resolve symbol `SHN_XINDEX` through `SHT_SYMTAB_SHNDX`.
      Skip absent and non-file-backed section name tables. Test extended
      section numbering with and without a name table.
- [ ] Clear the Thumb tag on Arm function addresses for symbol matching
      and coverage. Test adjacent Thumb and Arm functions.
- [ ] Recognize LoongArch `$sp`, floating-point ABI names and LLVM
      `F<n>_64` columns. Report unmapped CIE register names too.
- [ ] Accept an omitted personality pointer in `cfi::skip_encoded`
      without consuming an operand. Compare the CIE decoders.
- [ ] Pass native paths to both external tools with an option terminator.
      Test a leading dash and a non-UTF-8 filename.

## reunwind-cabi-build

- [ ] Qualify the README's 32-bit Arm Linux `libgcc_s` link rule.
      `link_arm_personality_routines` checks for the GNU environment and
      skips the self-contained musl build.

## Perf compatibility

- [ ] **Record the remaining `perf-backtrace-test-progs` fixtures.**
      `apx-edge` needs a processor with APX, `shstk-edge` one with CET and
      `edge-riscv64-zicfiss` one with Zicfiss. Judge the
      callchains by `compare.py`'s expected chains. Its `--expect-current`
      lists describe upstream libunwind and libdw bugs, never the expected
      reunwind output. The ppc64le `savegpr` and RV32 `c_jal` fixtures
      stay out: [target scope](AGENTS.md#target-scope) leaves PPC64
      unimplemented and excludes RV32.
  - [ ] Record `apx_ra` and `apx_cfa` on hardware that supports
        [Linux 7.4's R16–R31 and SSP sampling](https://github.com/torvalds/linux/blob/v7.4/arch/x86/include/uapi/asm/perf_regs.h#L33).
        Check `PERF_SAMPLE_REGS_ABI_SIMD` because the masks overlap XMM.
        The [perf libunwind adapter](https://github.com/torvalds/linux/blob/v7.4/tools/perf/util/libunwind-arch/libunwind-x86_64.c#L42)
        still ends at R15, and it cannot be asked for more until libunwind
        numbers the registers. Then map the numbers to
        [`ExtendedRegister`](crates/reunwind-cabi-common/src/x86_64_extended.rs)
        in the public accessors.
- [ ] **Shadow-stack frames: bounded stops, no fabricated callers.** For
      x86-64 CET the psABI DWARF register
      table assigns no number to the shadow stack pointer, and
      upstream perf samples SSP without dumping the shadow stack;
      RISC-V Zicfiss has a register (`ssp`, CSR address 0x011 in
      the RISC-V unprivileged ISA §34.2.2, hence DWARF column 4113
      by the RISC-V psABI rule that a CSR's DWARF number is its CSR
      number plus 4096) but perf neither samples it nor dumps the
      shadow stack. In both cases (`shstk_ra` and `zicfiss` in
      `perf-backtrace-test-progs`) no DWARF-based
      remote unwinder can recover the caller from what perf records,
      so require a clean stop at the frame whose return address is
      unavailable, never a caller read from the zeroed slot, and require
      the control and signal variants (`shstk_control`, `shstk_signal`) to
      keep unwinding fully, verified by recording. Revisit only if perf
      grows a shadow-stack dump.

## Coverage notes for fallbacks

- Most Ubuntu armhf C code has no EHABI entry. In glibc, `.ARM.exidx` starts
  after the start of `.text`, so perror, abort and `__assert` have no entry.
  Of 220,033 functions on 26.04 armhf, 27,435 are covered only by
  `CANTUNWIND` regions.
- In the 20.04 and 22.04 riscv64 base systems, about 6,500 functions with a
  symbol have no FDE. The 24.04 base system has 21.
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
  alongside `.gopclntab`. Remote lookups inflate it. Local steps skip it
  and fall back to `%rbp`, which terminates at `runtime.main` because
  `runtime.goexit.abi0` does not maintain a frame pointer.

## Tooling and environment

`verify-x86.sh` and `verify-riscv.sh` skip C checks without a cross compiler.
Use `gcc-i686-linux-gnu` and `gcc-riscv64-linux-gnu`, respectively. For RV64
with Ubuntu cross packages extracted under `<sysroot>`, Clang also works
with `RISCV_CC="clang --target=riscv64-linux-gnu --sysroot=<sysroot> -fuse-ld=lld"`
and `RISCV_SYSROOT=<sysroot>/usr/riscv64-linux-gnu`.

The full verification of December 17, 2026 passed on x86-64
and, under QEMU, on all six foreign targets with the workarounds in
[cross-toolchain notes](docs/native-targets.md#cross-toolchain-notes).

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
