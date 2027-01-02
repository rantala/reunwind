<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind

Build a clean-room Rust replacement for libunwind. Match its C API, binary ABI,
runtime behavior, public headers and pkg-config metadata. See the
[README](README.md) for the workspace layout and documentation index,
[native Linux targets](docs/native-targets.md) for cross-builds, and
[TODO.md](TODO.md) for open work.

## Target scope

- Prioritize Linux perf and full local and remote unwinding on x86-64 with
  glibc and musl. Also support AArch64, armhf, i386, RV64, LoongArch64 and
  s390x, including ptrace, coredump and setjmp. Non-Linux ports come later.
- Exclude IA-64, MIPS and RV32. Use RV64 headers, baselines and fixtures for
  RISC-V. Support PPC64 remote unwinding on x86-64 Linux, with both
  byte orders. Keep native PPC64 and companion libraries out of scope for now.
- Permanently exclude HPPA, SuperH, Alpha, SPARC64, OpenRISC and PPC32.
  Linux perf lacks backends for the first five and PPC32 use is shrinking.
  Do not add code paths, staged headers, baselines or tests for excluded targets.
- Never implement Itanium C++ exception handling, including `_Unwind_*` exports,
  personality routines, LSDA or exception objects.

## Clean-room implementation and licensing

Derive algorithms and assembly from primary specifications: DWARF 4 and 5,
the LSB, the processor ABIs, Linux documentation and man pages. **Never copy
or translate implementation code from `vendor/libunwind/src/`.** Use the pinned submodule only for public
contracts, edge-case checks, differential testing and upstream assets
(headers, ABI baselines, suppressions, tests and man pages).

License every Cargo package as `MIT OR Apache-2.0`. Workspace members inherit
it with `license.workspace = true`. Packages that ship the libunwind headers
in `include/` declare `(MIT OR Apache-2.0) AND MIT` instead. Keep `LICENSE-MIT`
and `LICENSE-APACHE` at the root and symlink both into each member.

Preserve existing copyright notices. In each new original source file,
include both lines below as comments. Replace the placeholders with the
year and the name of the copyright holder. An email address is optional.
This applies to scripts, C fixtures, pkg-config templates, Cargo manifests
and Markdown documents too. Use HTML comments in Markdown.

```text
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) <year> <copyright holder>
```

Preserve upstream MIT notices verbatim. Keep adaptations outside the submodule
and record their provenance. After cloning or changing the pin, run
`git submodule update --init vendor/libunwind`. The other submodules are
optional, see [vendor/README.md](vendor/README.md). After upstream header changes, run
`./scripts/stage-headers.sh <temporary-directory>` and copy the configured
`libunwind-common.h`, `libunwind-aarch64.h`, `libunwind-ppc64.h` and `libunwind-riscv.h` into
`crates/libunwind-cabi/include/`. Keep the other headers linked.

## Standards precedence and deviation tracking

Cite the primary specification and section in code comments for every
constant, opcode, flag, enum value and ABI magic number. Cite RISC-V psABI
sections by name, not number (`verify-phase0.sh` rejects numeric citations).
Use the libunwind man page or ABI baseline for library contracts. Prefer
standards over upstream behavior unless binary compatibility requires an
explicitly documented exception. Before tightening a parser or validator
against a specification, verify how GNU binutils, GDB, Linux and libunwind
behave on real inputs (for example, small ELF note alignments, Thumb
`NT_PRSTATUS` PCs, or valid MiniDebugInfo without `.debug_frame`).

Mark each intentional difference at every implementation site. Use the same
kebab-case ID and citation throughout, and reference the ID in differential tests.
Explain the interoperability impact and cite upstream history and issues.

```rust
// DEVIATION(<id>, DWARF 5 §<section>): <difference and impact>
// Why: <rationale> (issue #<n>, PR #<n>, commit <hash>).
```

Use `GDB Manual §18.3` for separate debuginfo lookup and `<page> man page`
when upstream breaks its documented contract and no standard applies.
Regenerate [docs/deviations.md](docs/deviations.md) with
`./scripts/list-deviations.sh` after adding, changing or removing markers.

## Runtime and safety

- Separate pure `#![no_std]` unwinding, architecture, DWARF and ELF code from
  OS access and C exports. Minimize dependencies. Keep parsers, CFI, expressions
  and caches in safe Rust with bounded slices, checked arithmetic and explicit
  errors for corrupt input.
- Limit unsafe code to FFI, cursor casts, assembly, syscalls and raw memory
  access. Explain the invariants of every unsafe block and unsafe function
  with a `// SAFETY:` comment.
- Never allocate from the system heap on the unwind hot path. Use stack
  storage, fixed pools or mmap-backed arenas. Keep local unwinding
  async-signal-safe, with no stdio or blocking locks.
  Use nonblocking `try_lock` for all read-path locks, including caches and
  dynamic registration. Probe potentially invalid memory without faulting.
- Issue I/O on the local unwind and memory-probe paths (`open`, `read`,
  `write`, `close`, `munmap`) via raw syscalls and preserve `errno`. Libc
  wrappers can act as `pthread_cancel` cancellation points, and musl's
  `munmap` can wait on a lock held by the interrupted thread.
- Keep `unw_step`, `unw_apply_reg_state`, `unw_resume` and error retries
  consistent. Do not mutate cursor state before a fallible memory read
  (`-UNW_ESTOPUNWIND`), reset one-shot frame state (such as signal flags or
  captured shadow-stack pointers) when advancing, and keep strict validation
  on `unw_resume`.
- Watch stack use on the unwind path. In release builds, seven uncached x86-64
  local steps must fit in 28 KiB of signal stack, including the kernel's
  signal frame. `test_local_stack.c` enforces this.
- Prefer portable syscalls across glibc and musl. Use target assembly for
  context capture and resume where needed to avoid libucontext.
- Keep `ruzstd` in the std-based `elf-unwind-audit` CLI; remote `.debug_frame`
  and MiniDebugInfo decompression in the runtime crates use `#![no_std]`
  decoders (`miniz_oxide`, `zstd-zero` and `xz4rust`) backed by `mmap_pool`,
  and local steps never decompress. Verify decoded sizes and checksums. Retain
  the 2 GiB output cap (256 MiB for MiniDebugInfo) and 128 MiB Zstandard
  history limit (enforced explicitly in both `decoded.rs` and `elf.rs`,
  matching `zstd(1)` and `ruzstd`'s `DEFAULT_MAX_WINDOW_SIZE`).
- Keep the workspace building with Rust 1.88, the `rust-version` in
  `Cargo.toml`. CI builds it with that toolchain. Its release builds need
  `RUSTFLAGS=-Cforce-unwind-tables=yes` for complete backtraces.

## C ABI and linking

- Match layouts, alignments, calling conventions and negated error codes.
  Test non-scalar arguments from C, including x86-64 stack-passed
  `long double`. Accept enum inputs as `c_int` and validate them. Positive
  `unw_strerror` inputs return `"invalid error code"`. Use `panic = "abort"`
  or guarantee panic-free FFI. Never unwind through C.
- Match the pinned SONAMEs and exact exports in
  `vendor/libunwind/src/abi/<arch>/<os>/` (`riscv/linux-gnu/64/` for RV64).
  Preserve local `libunwind.so.11`, generic `libunwind-<arch>.so.11` and
  companion `.so.0` libraries, weak aliases and the generic library's
  `DT_NEEDED` on the local library. Use rustc's cdylib export script alone.
  A second anonymous version script breaks GNU ld.
- Keep shared exports and the panic handler in dedicated rlibs so static
  archives link together. Keep LTO disabled and avoid `codegen-units = 1`
  in the release profile. When adding `_UL*` or `_U*` imports to a companion
  library, update the link-interface stubs in `reunwind-cabi-build` and any
  native unit-test stubs, then verify musl and FreeBSD linkage.
- For new backends, extend header staging, symbol checks, abidw/abidiff
  comparisons, C layout and calling-convention tests, and native or QEMU runs.

## Documentation

Update the guide that owns a topic in the same commit as the change.

- [Vendored submodules and specifications](vendor/README.md): what each submodule
  is for, the LSB, RFC and `.xz` texts, and links to the other specifications.
- [Building and verification](docs/building.md): workspace builds, x86-64 ABI
  checks, lint policy, memory checks, Miri, fuzzing, packaging and CI.
- [Native Linux targets](docs/native-targets.md): cross-builds, per-target
  verifiers, ptrace and coredump verifiers, and `--pinned` comparisons.
- [Perf replay](docs/perf-replay.md) and [perf benchmark](docs/perf-benchmark.md):
  replaying and timing recordings. The [Ubuntu replay study](docs/perf-ubuntu-replay.md)
  holds the x86-64 matrix results.
- [Ptrace baselines](docs/ptrace-baselines.md): stopped-child walks, syscall
  counts and read-batching experiments.
- [Test fixtures](docs/test-fixtures.md): one line per C fixture. Describe
  what a fixture checks in its header comment and name its deviation IDs.
- [Test coverage](docs/test-coverage.md): coverage procedures and measured
  tables. State the commit or date of each measurement.
- [Deviations](docs/deviations.md) is generated from the markers. Never edit it.
- [Intended behaviour](docs/intended-behaviour.md): reported findings that are
  kept on purpose. Check it before reporting a defect in a review, and add to
  it, with a comment at the code site, when rejecting one.
- Package READMEs are crate documentation. Keep their examples compiling.

Call the reference C library libunwind. Cite only published commits, issues
and branches; describe unpublished fixes by their behavior. Delete completed
[TODO.md](TODO.md) entries in the commit that completes them; do not leave
`[x]` items behind.

## Git commits

Wrap Git commit messages at a maximum of 80 characters per line, including
the subject line.

## Verification

Run the x86-64 ABI matrix before completing changes. Each `verify-phase0.sh`
run starts with the workspace checks: formatting, Clippy, the deviation list
and `cargo test`.

```sh
./scripts/verify-phase0.sh
REUNWIND_PROFILE=release CARGO_TARGET_DIR=/tmp/ru-rel ./scripts/verify-phase0.sh
RUSTFLAGS=-Clink-arg=-fuse-ld=bfd CARGO_TARGET_DIR=/tmp/ru-bfd ./scripts/verify-phase0.sh
```

In git worktrees, use per-worktree `CARGO_TARGET_DIR` paths (for example with
`mktemp -d`). Sharing `/tmp/ru-rel` or `/tmp/ru-bfd` across checkouts can
reuse stale `.rmeta` files or out-of-tree Meson build directories.

Run the workspace checks directly for a faster loop while developing.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/list-deviations.sh --check
cargo test --workspace
```

Set `DEBUGINFOD_URLS=` for the verifiers. Otherwise `abidw` can stall on
debug symbol downloads. Check the logs for `SKIP` lines, since missing tools
skip checks without failing the run.

Add the checks that match the change.

- Shell scripts or workflows (`scripts/*.sh`, `.github/workflows/*.yml`):
  `shfmt -i 4 -ci -d scripts/*.sh`, `shellcheck --severity=error scripts/*.sh`,
  and `actionlint`. Avoid shell helper names that shadow system tools (such as
  `cc`). Update `paths:` filters in path-gated workflows (like `freebsd.yml`
  and `miri.yml`) whenever a new script, crate or test input is wired into them.
- Public rustdoc or crate READMEs:
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps`.
- FreeBSD-built crates or companion link stubs: `./scripts/check-freebsd.sh`
  (and with `FREEBSD_TARGET=aarch64-unknown-freebsd`).
- Code gated on another `target_arch`: Clippy with `--target`, as shown in
  [Clippy by target](docs/building.md#clippy-by-target). The host run skips it.
- Unsafe code, FFI or memory handling: `./scripts/verify-memory.sh asan` and
  `./scripts/verify-memory.sh memcheck`, plus `./scripts/verify-aarch64-asan.sh`
  for native AArch64 code.
- Parsers, caches and other code Miri can run: `./scripts/verify-miri.sh`.
  Wrap mock callback state in `UnsafeCell` for Stacked Borrows, bound large
  loops under `#[cfg(miri)]`, and reuse large constant test buffers with
  `OnceLock`.
- Public APIs of `reunwind-core`, `reunwind-dwarf` or `reunwind-elf`, or fuzz
  corpus seeds: `cargo test --locked --manifest-path fuzz/Cargo.toml` (outside
  the workspace) and confirm with deterministic tests that every seed reaches
  its intended parser branch.
- Local lookup, live ELF headers, private mappings or signal safety:
  `./scripts/verify-musl-signal.sh` and `./scripts/verify-extended-elf.sh`.
- Shared libraries on x86-64 musl: unset any glibc `REF_*` variables first,
  then run `./scripts/verify-musl-shared.sh`.
- Step trace: `./scripts/verify-step-trace.sh`. Call `FrameSource::note()`
  where a new unwind method is applied.
- Remote lookup that perf uses in containers:
  `sudo ./scripts/verify-container-replay.sh` after `verify-phase0.sh`.
- Caching for `libunwind-ptrace`: `./scripts/verify-strace.sh` with a strace
  built as in [the build guide](docs/building.md#strace).
- Setjmp library: `./scripts/verify-setjmp.sh` for the host and with
  `SETJMP_TARGET=x86_64-unknown-linux-musl`.
- Stack use on the unwind path: the release smoke test with Rust 1.88, as in
  [CI](.github/workflows/packages.yml).
- Cargo manifests, package contents or public headers:
  `./scripts/verify-packages.sh`.

For library changes, add or extend an external C fixture following
[Writing fixtures](docs/test-fixtures.md#writing-fixtures) and test malformed
and truncated inputs. Compare identical workloads against libunwind,
including registers, signal frames and companion walks.

```sh
mkdir -p /tmp/perf-reunwind-build
make -C ../linux/tools/perf O=/tmp/perf-reunwind-build LIBUNWIND=1 LIBUNWIND_DIR="$PWD/target/abi-stage"
LD_LIBRARY_PATH="$PWD/target/abi-stage/lib" /tmp/perf-reunwind-build/perf test dwarf
```

Use the `vendor/perf-backtrace-test-progs` submodule for differential workloads.
Set `PROGS` for `perf-ubuntu-matrix.sh` or `--workloads` for
`prepare-perf-bench.sh` to use another checkout. Commit workload changes in
that repository first, then move the submodule to the pushed commit. See
[native Linux targets](docs/native-targets.md) for prerequisites and
reference library settings. The [perf replay guide](docs/perf-replay.md)
covers recording and comparison commands. Run the relevant scripts in
`scripts/` for each affected target.

- `./scripts/verify-target.sh <arch>` runs all QEMU user-mode checks of a
  target, and `--vm <guest>` the ones that need its kernel.
- For `aarch64`, `arm`, `riscv`, `x86`, `loongarch64` and `s390x`, run
  `verify-<arch>-native.sh` and, except on s390x, `verify-<arch>.sh`.
  On x86-64 run `verify-remote.sh <arch>`. With a recording from the target,
  also run `diff-remote-perf.sh <arch> ...`. Include `verify-arm-ehabi-perf.sh`
  for Arm EHABI.
- Run `verify-ptrace-native.sh` on the target kernel and
  `verify-coredump-native.sh` for native core readers. Run `verify-coredump.sh`
  after staging x86-64 libraries.
