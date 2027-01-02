<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Build and verify reunwind

These commands run from the repository root on x86-64 Linux. For other
targets, see [native Linux verification](native-targets.md). To work on
a single package, use its README or run `cargo doc -p <package> --open`.

## Build the workspace

The minimum Rust version is 1.88. Use current stable Rust with rustfmt
and Clippy for development. Install a C toolchain, GNU binutils
and xz.
Building and testing the Rust workspace does not require any
[submodules](../vendor/README.md). Initialize `vendor/libunwind` when
staging or packaging the public C headers or running the C ABI verifiers.

```sh
cargo build --workspace --locked
git submodule update --init vendor/libunwind
```

With Rust 1.88.0 on x86-64 Linux, set `RUSTFLAGS=-Cforce-unwind-tables=yes`
for release builds. With `panic = "abort"`, that compiler can omit the
frame description for `unw_backtrace` itself. The walk then stops before
it reaches the C caller.

## Verify the x86-64 C ABI

Choose one of the following [verification modes](../scripts/verify-phase0.sh).
Both stage the headers and libraries together with pkg-config metadata.
Paths below are relative to `CARGO_TARGET_DIR`, which defaults to `target`.

| Command | Staging directory | Checks |
| --- | --- | --- |
| `./scripts/verify-phase0.sh --smoke` | `abi-smoke/` | Local and generic libraries, SONAMEs, exported symbols, C layouts, shared and static linkage, remote stepping and SIGPROF |
| `./scripts/verify-phase0.sh` | `abi-stage/` | Workspace checks, full C fixtures, ptrace and coredump companions, upstream tests and differential checks |

The full suite needs LLD, pkg-config, Python 3 and permission to trace a
child process. Install GDB for core captures and libabigail tools for ABI
XML comparisons. The comparisons pass with libabigail 2.4 and 3.1, which
write different ABIXML formats. Check the log for skipped tests. The
[companion tests](native-targets.md#ptrace-and-coredump) support additional
options, including `REF_PTRACE_LIBDIR` and `REF_COREDUMP_LIBDIR`.
Setting `REF_PTRACE_LIBDIR` also runs the x86-64 generic library against
libunwind's local library to check JIT list traversal and rejection of
a foreign address space at cursor initialization.

The [odd process states fixture](../tests/c-abi/test_odd_states.c) probes
`process_vm_readv` before exhausting file descriptors. If the host denies
the probe, that case prints `SKIP`. The two seccomp cases run independently
and report skips if the host prevents installing the filter or using a
required pipe. Once setup succeeds, a failed walk with a working memory
probe or a child killed by a signal fails the test.

The damaged image and core fixtures require walks to end before 64 steps.
Changing the outer frame's RIP rule from `DW_CFA_undefined` to
`DW_CFA_same_value` is the one exception. These walks must keep the same
IP and advance SP by eight bytes on every step through the outer frame.

With Meson and Ninja installed, [diff-test.sh](../scripts/diff-test.sh)
builds the pinned reference out of tree with debug-frame support. Set
`REF_LIBUNWIND_SO` to use an existing reference shared object. Without
those tools or an explicit reference, the script falls back to an
installed library in legacy mode. See [documented deviations](deviations.md)
for intentional differences.

To check real x86-64 mold PLT entries, set `REUNWIND_MOLD` to the absolute
path of mold 3.2 or newer. The live checks require `-z mark-plt` and a
loader that rewrites marked entries. To repeat just the differential
checks after staging the libraries, run

```sh
REUNWIND_MOLD=/path/to/mold ./scripts/diff-test.sh
```

The Ubuntu 26.04 ABI and upstream drift jobs run this check with glibc 2.43.
Both use [the same checksum-verified mold 3.2.0 release](../scripts/install-ci-mold.sh).
The fixture samples every `.plt` entry after the resolver in two non-PIE
executables. It checks each instruction in both ordinary entries and the
canonical entry for `getpid`, whose address the fixture takes. In the
executable linked with `-z mark-plt` it checks the direct jumps that
glibc writes and any `ENDBR64` it preserves for indirect branch tracking.
Both binaries also test the `.plt.got` jump for `puts` and the two
instructions of a local IFUNC stub, with no frame pointer.
The verifier requests low mappings so the targets fit relative jumps.
If the loader leaves a marked entry indirect, the test fails. When
`REUNWIND_MOLD` is unset, the verifier reports a skip for the live test
and still runs the synthetic local and remote checks.

Run all three configurations for the full ABI matrix. Separate target
directories keep the release and GNU ld.bfd builds independent.

```sh
./scripts/verify-phase0.sh
REUNWIND_PROFILE=release CARGO_TARGET_DIR=/tmp/ru-rel ./scripts/verify-phase0.sh
RUSTFLAGS=-Clink-arg=-fuse-ld=bfd CARGO_TARGET_DIR=/tmp/ru-bfd ./scripts/verify-phase0.sh
```

Do not share a `CARGO_TARGET_DIR` across git worktrees: both Cargo `.rmeta`
files and out-of-tree Meson reference directories can reuse stale paths from
another checkout. Use a fresh directory (such as `mktemp -d`) per worktree.
When removing a worktree that has initialized submodules, pass
`git worktree remove --force`.

## Run workspace checks separately

The full verifier already runs these checks. During development you can
run each one independently.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/list-deviations.sh --check
cargo test --workspace
```

The full `verify-phase0.sh` run also checks Rust and C sources for numeric
RISC-V psABI citations. Use the [section names](../vendor/README.md)
so that references survive changes to the chapter numbering.

See [Test coverage](test-coverage.md) for collecting and comparing
coverage from the Rust tests and the [external C fixtures](test-fixtures.md).

### Crate benchmarks

The six performance-critical crates ship [Criterion](https://docs.rs/criterion/0.8.2/criterion/)
`0.8.2` benchmark suites (`cargo_bench_support`, default features disabled):
`reunwind-dwarf`, `reunwind-elf`, `reunwind-cabi-common`, `reunwind-os`,
`reunwind-arch-x86_64`, and `reunwind-arch-aarch64`.

```sh
RUSTFLAGS=-Cforce-unwind-tables=yes cargo bench --workspace --locked
```

Criterion supports named baselines and quick runs directly through Cargo:

```sh
RUSTFLAGS=-Cforce-unwind-tables=yes cargo bench --workspace --locked -- --save-baseline before
RUSTFLAGS=-Cforce-unwind-tables=yes cargo bench --workspace --locked -- --baseline before --quick
```

Without `--bench` (such as `cargo test --workspace --benches --locked`),
Criterion executes each benchmark once in test mode to verify correctness
without slowing down test runs.

Use [scripts/bench-crates.py](../scripts/bench-crates.py) to pin runs to a
CPU, save JSON snapshots from Criterion's `estimates.json`, compare against a
saved baseline or Git revision, and exit non-zero on timing regressions
(default `15%`, minimum `1.0 ns`):

```sh
scripts/bench-crates.py --cpu 0 --save /tmp/baseline.json
scripts/bench-crates.py --cpu 0 --compare /tmp/baseline.json
scripts/bench-crates.py --cpu 0 --baseline-rev origin/master
```

Pass `--markdown` to emit GitHub-flavored Markdown tables suitable for
`$GITHUB_STEP_SUMMARY`. The [benchmarks workflow](../.github/workflows/benchmarks.yml)
runs weekly snapshots on x86-64 and AArch64 (and supports manual
`workflow_dispatch` A/B comparisons via `baseline_rev`).

### Format and lint shell scripts and workflows

Format shell scripts with [shfmt](https://github.com/mvdan/sh) 3.15.0 (four-space
indentation, indented `case` patterns) and run ShellCheck and actionlint before
pushing, matching CI:

```sh
shfmt -i 4 -ci -w scripts/*.sh
shfmt -i 4 -ci -d scripts/*.sh
shellcheck --severity=error scripts/*.sh
SHELLCHECK_OPTS=--severity=warning actionlint
```

Avoid naming shell helper functions after system tools (such as `cc`); when
`$CC` defaults to `cc` on FreeBSD, a `cc()` helper calls itself recursively.

### Clippy by target

The workspace denies `clippy::undocumented_unsafe_blocks`. Put a
`// SAFETY:` comment next to each unsafe operation and explain which
caller guarantees or local checks make it valid.

Clippy also denies `panic!`, `unwrap()` and `expect()` in runtime code.
Return an unwind error for invalid input. Tests may use these operations
to report failures. Use a standalone `#![cfg(test)]` in integration test
files whose helpers need the same exemption. Build scripts use scoped
`#[expect]` attributes for failures that must stop the build.

The by-value address space constructors allow `large_unopt_stack_frames`
because the libraries initialize local spaces statically and only tests
construct remote spaces by value. Runtime creation initializes the cache
in place.

Run Clippy with `--target` for each affected architecture. The host command
checks foreign backends but skips code gated on another `target_arch`.
For example, to check the native AArch64 libraries and tests, run

```sh
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    cargo clippy --target aarch64-unknown-linux-gnu --all-targets \
    -p reunwind-arch-aarch64 -p reunwind-common-aarch64 \
    -p libunwind-cabi -p libunwind-cabi-aarch64 \
    -p libunwind-ptrace-cabi -p libunwind-coredump-cabi \
    -p libunwind-setjmp-cabi -- -D warnings
```

### FreeBSD

The local and generic libraries and the ptrace, coredump and setjmp
companions build for FreeBSD amd64, arm64, riscv64 and armv7. The generic
libraries unwind only their own architecture there. FreeBSD has no
LoongArch64 or s390x port and no longer has an i386 kernel, so those
backends stay Linux-only. Always set `RUSTFLAGS=-Cforce-unwind-tables=yes`. Rust leaves the tables
out on FreeBSD when panics abort, and a walk from `unw_backtrace` then stops
in its first frame.

[check-freebsd.sh](../scripts/check-freebsd.sh) lints the packages that
build for FreeBSD. Cross-checks use Clang and LLD to compile C dependencies
and build the link interfaces for the selected ABI without a FreeBSD sysroot.
Set `FREEBSD_TARGET` to override the amd64 default. To supply a cross
compiler, set the target-specific C compiler variable, for example
`CC_armv7_unknown_freebsd`. The lint job runs no FreeBSD executables.

```sh
sudo apt-get install clang lld  # Debian and Ubuntu cross builds
rustup target add x86_64-unknown-freebsd aarch64-unknown-freebsd
./scripts/check-freebsd.sh
FREEBSD_TARGET=aarch64-unknown-freebsd ./scripts/check-freebsd.sh
```

Rust has no prebuilt standard library for `riscv64gc-unknown-freebsd` and
`armv7-unknown-freebsd`. Both scripts build it from source, which needs the nightly toolchain and its
`rust-src` component. Without a script, use
`cargo +nightly build -Zbuild-std=core,alloc`.

[verify-freebsd.sh](../scripts/verify-freebsd.sh) builds these
libraries and runs the C ABI fixtures that apply to FreeBSD. On a FreeBSD
machine it needs Bash, Rust, xz and the libunwind submodule. On Linux,
point it to a sysroot and to a FreeBSD machine or VM. `FREEBSD_TARGET`
selects the other targets here too.

```sh
FREEBSD_SYSROOT=/path/to/sysroot FREEBSD_RUNNER='ssh root@freebsd' \
    ./scripts/verify-freebsd.sh
```

The [FreeBSD workflow](../.github/workflows/freebsd.yml) runs the Rust tests
and C fixtures in VMs on FreeBSD 14.5 and 15.2 amd64 and 15.2 arm64. On
arm64 it cross-compiles the tests and libraries on the Linux runner and runs
them inside the VM.

For the sysroot, unpack `lib`, `usr/lib` and `usr/include` from the
release's `base.txz`. To run the `reunwind-os` tests by hand, cross-link the
test binary with Clang and LLD. Copy it to a FreeBSD machine or VM and
start it there.

```sh
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER=clang
RUSTFLAGS="-Clink-arg=--target=x86_64-unknown-freebsd15 \
    -Clink-arg=--sysroot=$FREEBSD_SYSROOT -Clink-arg=-fuse-ld=lld" \
    cargo test --locked --no-run --lib \
    --target x86_64-unknown-freebsd -p reunwind-os
```

The `BASIC-CI` images on download.freebsd.org accept SSH logins as root
with an empty password. In QEMU without KVM, use `-cpu Nehalem`. With
`-cpu max`, `sshd` from FreeBSD 15.2 crashed. The arm64 image boots with
`-M virt -cpu max` and the UEFI firmware, and that CPU has SVE. The riscv64
image from `VM-IMAGES` boots with `-M virt` and the U-Boot of Debian's
`u-boot-qemu` package as the kernel. The armv7 `GENERICSD` image boots with
`-M virt,highmem=off -cpu cortex-a15` and the 32-bit UEFI firmware. Enable
`sshd` on their serial consoles.
Keep such a VM off the network.

For a broader, opt-in audit, run

```sh
cargo clippy --workspace --all-targets -- \
    -W clippy::pedantic -W clippy::nursery \
    -W clippy::indexing_slicing -W clippy::arithmetic_side_effects
```

### Property tests and fuzzing

The workspace tests include Proptest checks for target memory reads, DWARF
decoding and ELF metadata. To run more than the default 256 cases per property,
use

```sh
PROPTEST_CASES=10000 cargo test --locked -p reunwind-core -p reunwind-dwarf -p reunwind-elf --test properties
```

Proptest saves failing seeds beside the tests in `*.proptest-regressions`
files. Keep useful seeds under version control so the next run replays them.
Add a focused regression test when a failure reveals a specific boundary case.

The [fuzz targets](../fuzz/README.md#running) exercise the LEB128, encoded
pointer, frame, CFI, expression, ELF, mapping and MiniDebugInfo parsers and
the steppers of each architecture. Seed cases include GCC RISC-V, LLD, OCaml 5
and libgcrypt producer bugs and several hundred malformed inputs. CI compares
the corpus with a fresh generation to catch extra, missing and changed seeds,
then tests each outcome on stable Rust. Run both checks from the repository
root with Python 3 (including `lzma`), `diff` and Cargo.

```sh
python3 fuzz/gen_seeds.py --check
(cd fuzz && cargo test --locked)
```

To fuzz, use nightly Rust and
cargo-fuzz. Copy the seeds to a temporary directory before the run so
libFuzzer leaves the tracked corpus unchanged. With a warm Cargo cache
you can also set `CARGO_NET_OFFLINE=true`.

```sh
corpus=$(mktemp -d)
cp -r fuzz/corpus/cie_fde "$corpus/seeds"
cargo +nightly fuzz run cie_fde "$corpus/seeds" -- -max_total_time=60
```

### Miri

The [Miri workflow](../.github/workflows/miri.yml) runs when the crates or
tools change, with fewer Proptest cases, and in full every week. To run the
same checks on x86-64 Linux, use

```sh
rustup toolchain install nightly --profile minimal --component miri,rust-src
cargo +nightly miri setup
./scripts/verify-miri.sh
```

`--part common`, `arch`, `audit`, `parsers` or `properties` runs one part, as
the parallel CI jobs do.

Miri checks the parsers, host-side architecture and ptrace tests, the audit
CLI, and selected Linux and C ABI tests. These include cursor claims,
concurrent cache access, and reads of partially initialized buffers.
Only the build helper and property tests run with isolation disabled for
filesystem access. Tests that require inline assembly, live process memory
or external tools still run through the native checks.

When adding Miri-covered tests, wrap mock target state passed through raw
callback pointers in `UnsafeCell` to satisfy Stacked Borrows, mark tests that
need inline assembly, `process_vm_readv`, or subprocesses with
`#[cfg_attr(miri, ignore = "...")]`, bound large iteration counts under
`#[cfg(miri)]`, and cache large constant test buffers with `OnceLock` so Miri
CI stays fast.

## Memory checks

### ASan and Memcheck

On x86-64 GNU/Linux, run either check from the repository root. Both
use the staged headers, `cc`, `objcopy` and LLD. Each builds its own
libraries and fixtures under `CARGO_TARGET_DIR` (default `target`).

```sh
./scripts/verify-memory.sh asan
./scripts/verify-memory.sh memcheck
```

Both runs exercise x86-64 local and remote unwinding, dynamic registration
through both libraries, and the AArch64, Arm, LoongArch64, PPC64, RV64, s390x
and i386 remote APIs. Both tools guard released DWARF data, cancelled
descriptors and unused buffer tails. The tests check that registered
name lookups stop at the first NUL and that resume finishes reading
the saved context before leaving its stack.

ASan needs nightly Rust and Clang with the shared x86-64 ASan runtime.
Set `CLANG` to select a versioned compiler. The script uses an explicit
Cargo target with `-Zsanitizer=address -Zexternal-clangrt` and links the
C programs with `-fsanitize=address -shared-libasan` so Rust and C use
the same runtime. [The test helpers](../tests/c-abi/asan.h) check that
the first forbidden byte is poisoned. Ordinary builds keep the sentinel
and return-code checks with the annotations disabled.

If LeakSanitizer reports a fatal error because the sandbox blocks `ptrace`,
run the address checks with leak detection disabled for this command only.
For leak coverage, run Memcheck or repeat the default ASan command in an
environment that permits tracing.

```sh
ASAN_OPTIONS=detect_leaks=0 ./scripts/verify-memory.sh asan
```

Memcheck needs Valgrind and its C headers. It runs without ASan, tracks
origins, checks for leaks and exits with an error on a finding. If Valgrind
omits `AT_SYSINFO_EHDR`, only the vDSO part of the name lookup test is
skipped. ASan and ordinary builds always require that part.

### Native AArch64 ASan

Run `./scripts/verify-aarch64-asan.sh` to instrument the AArch64 Rust
library and C fixtures together. It exercises procedure and ELF metadata
and the backtrace guards for implicit, explicit and signal contexts.
The static link puts libunwind before GCC's ASan runtime so the test
can verify that `backtrace` aliases `unw_backtrace`.

Install nightly Rust with `rust-src` and an AArch64 GNU compiler with
`libasan.a`. The script runs directly on AArch64. On other hosts it
defaults to `aarch64-linux-gnu-gcc`, `qemu-aarch64` and
`/usr/aarch64-linux-gnu`. Override these with `AARCH64_CC`,
`AARCH64_QEMU` and `AARCH64_SYSROOT`. Set `AARCH64_ASAN_RUNTIME` to use a
specific `libasan.a` instead of the compiler's. The QEMU run disables leak
detection because LeakSanitizer cannot trace guest threads.

The Ubuntu GCC 15 cross `libasan.a` for AArch64 crashes at startup under
QEMU, even with an empty C program. Its writable `real_strcat` object is in
`.text`. The native arm64 `libgcc-15-dev` 15.2.0-16ubuntu1 archive puts it
in `.bss`. The script reads the runtime with the compiler's `objdump` and
stops, before building, when that object is in `.text`. Extract the native
package and pass its archive. The GCC 14 and 16 cross runtimes crash in
the same way and trip the same check.

```sh
AARCH64_ASAN_RUNTIME=/path/to/extracted/usr/lib/gcc/aarch64-linux-gnu/15/libasan.a \
    ./scripts/verify-aarch64-asan.sh
```

## Step trace

To see how each frame was recovered, build the libraries with

```sh
RUSTFLAGS="--cfg unwind_step_trace" cargo build --workspace --locked
```

`unw_step` then writes one line to standard error, with the architecture
(`local` for a local AArch64, RISC-V, LoongArch64 or s390x cursor), the PC,
the caller's PC, the return value and the method:

```text
unwind-step: riscv 0x7f8000105a4 0x7f800010622 1 prologue_scan
```

The methods are `eh_frame`, `debug_frame`, `dynamic` (a JIT registration),
`ehabi`, `signal`, `frame_pointer`, `prologue_scan`, `link_register`,
`stack_top` (a PLT entry, the vsyscall page or a call to a bad address) and
`none`. A local cached row of a JIT registration counts as `eh_frame` on
those four architectures. `unw_backtrace` can bypass `unw_step`.

[diff-remote-perf.sh](../scripts/diff-remote-perf.sh) and
[perf-ubuntu-matrix.sh](../scripts/perf-ubuntu-matrix.sh) add the methods to
the frames of a difference when they get such libraries. To add them to
another comparison, such as one with `libdw`, pipe it through
[annotate-unwind-steps.sh](../scripts/annotate-unwind-steps.sh). Other builds
contain none of this code. `./scripts/verify-step-trace.sh` checks the trace.

## strace

strace uses one address space with caching for all traced processes.
[verify-strace.sh](../scripts/verify-strace.sh) traces two processes that
have different code at the same addresses and checks every stack that
`strace -f -k` prints. Run it after `verify-phase0.sh` with a strace linked
to these libraries. Distribution packages often need an older SONAME or use
libdw, so build strace against the staged directory.

```sh
stage="$PWD/target/abi-stage"
ln -sfn libunwind-x86_64.so "$stage/lib/libunwind-generic.so"
cd /path/to/strace
LD_LIBRARY_PATH="$stage/lib" ./configure --with-libunwind="$stage" --without-libdw \
    --enable-mpers=no LDFLAGS="-L$stage/lib"
make
cd -
./scripts/verify-strace.sh /path/to/strace/src/strace "$stage/lib"
```

## Move the libunwind pin

The pin decides the public headers, the ABI baselines and the behaviour that
the deviations refer to. Move it in a commit of its own:

1. Read the upstream log between the two commits. Look for changes in
   `include/`, `src/abi/` and `tests/`, and for fixes of the behaviour that
   [deviations.md](deviations.md) describes. Do not read implementation
   changes for use in this repository. See the clean-room rule in
   [AGENTS.md](../AGENTS.md).
2. Check out the new commit in `vendor/libunwind` and stage the headers:

   ```sh
   scripts/stage-headers.sh /tmp/unwind-headers
   cp /tmp/unwind-headers/libunwind-{common,aarch64,ppc64,riscv}.h crates/libunwind-cabi/include/
   ```

   The other headers in that directory are links into the submodule. The script
   stops if `include/aarch64-fpsimd.patch` no longer applies or if upstream
   added a placeholder. Add a header for a new architecture only when a backend
   needs it.
3. Run [verify-phase0.sh](../scripts/verify-phase0.sh) and the scripts in
   [native-targets.md](native-targets.md). They compare SONAMEs, exported
   symbols and `abidw` output with the new baselines. Correct
   `scripts/check-symbols.sh` and the export counts in
   [native-targets.md](native-targets.md) if an export was added or removed.
4. Rebuild the reference libraries outside the submodule and repeat the
   comparisons that use them: `diff-test.sh`, `REF_PTRACE_LIBDIR`,
   `REF_COREDUMP_LIBDIR` and the `REF_<ARCH>_NATIVE_LIBDIR` variables.
5. Review every entry in [deviations.md](deviations.md) that a fixture run with
   `--pinned` no longer confirms. If upstream now behaves as this
   implementation does, remove the `DEVIATION` comment and the `--pinned`
   branch of the test, and regenerate the list with `list-deviations.sh`.
   The script checks explicit `/* DEVIATION(id) */` and `/* DEVIATION: id`
   references and backticked kebab-case IDs in C fixture comments. It also
   checks prose references such as `deviation debuglink-global-dir` in C
   and Rust comments and the links in [test fixtures](test-fixtures.md)
   against the Rust markers. Hashes
   in the `Why:` lines name the upstream commits that explain a difference, so
   keep them. Replace the pin's own hash only where the claim was checked again.
6. Review [intended-behaviour.md](intended-behaviour.md) in the same way, and
   run the perf comparisons in [perf-replay.md](perf-replay.md) if frame stepping changed.

## Package the crates

Use the initialized submodule to package or verify the public C headers.
The `libunwind-cabi` archive includes the configured headers under `include/`.
To stage headers from the checkout into an include directory, run
`./scripts/stage-headers.sh <output-include-directory>`. Set
`UPSTREAM_LIBUNWIND` to stage headers from another libunwind checkout instead
of `vendor/libunwind`.

Internal dependencies specify an exact release version alongside their local
path. Update these versions together when preparing a release. On x86-64 Linux,
`./scripts/verify-packages.sh` builds the Cargo archives, checks their license
files, builds the unpacked sources, and exercises the packaged C headers.
Use a current stable Cargo for workspace packaging. Pass `--allow-dirty`
to check uncommitted changes. For standalone verification of the C ABI
packages, use `CARGO_PROFILE_DEV_PANIC=abort` for dev builds and
`CARGO_PROFILE_RELEASE_PANIC=abort` for release builds.

## Continuous integration

On pushes and pull requests, CI builds the locked workspace with Rust 1.88.0.
It also runs the x86-64 release smoke test with unwind tables enabled.
The signal-stack fixture checks that seven uncached local steps fit in
28 KiB, including the kernel signal frame.
In the `packages` job, the stable toolchain checks formatting and the
deviation list, runs Clippy (including FreeBSD), workspace tests and doctests,
verifies the Cargo archives, and builds the documentation with warnings
denied. In parallel, the `x86-64-linux` job builds the pinned reference and
runs `verify-phase0.sh` and `verify-coredump-native.sh`, including ABI checks,
stopped-child walks and GDB core comparisons. It runs `verify-musl-signal.sh`
for signal cleanup, `verify-musl-shared.sh` for the shared libraries on musl,
and `verify-extended-elf.sh` for extended ELF numbering on glibc and musl.
It also runs `verify-setjmp.sh` for both C libraries and
`verify-step-trace.sh`.
See the [Cargo packages workflow](../.github/workflows/packages.yml).

The [Linux AArch64 workflow](../.github/workflows/aarch64.yml) runs on an
AArch64 machine. It runs Clippy and the workspace tests, without the
generic libraries of other targets, and then `verify-aarch64.sh`,
`verify-aarch64-native.sh` in debug and release, `verify-ptrace-native.sh`,
`verify-coredump-native.sh` with GDB and kernel cores, `verify-setjmp.sh`,
`verify-go.sh` and `verify-aarch64-asan.sh`. The native C ABI, ptrace and
coredump verifiers compare against libunwind built on the same machine. The
workflow also builds the workspace with Rust 1.88.0, which covers the code
that x86-64 builds leave out, and builds the documentation with warnings
denied.

The [Linux targets workflow](../.github/workflows/targets.yml) runs
[verify-target.sh](native-targets.md#all-checks-for-one-target) for AArch64,
Armv7, i386, LoongArch64, RV64 and s390x under QEMU user mode, and for all but
i386 and LoongArch64 on a real kernel in an emulated machine. It runs 32-bit
Arm on the `aarch64` kernel in a separate job. The PPC64 job runs the
x86-64 remote fixture and compares its common cases with native libunwind
under QEMU in both byte orders.

The [extended checks](../.github/workflows/checks.yml) run

- the full C ABI verifier with release libraries, with GNU ld and on Ubuntu 26.04
- `verify-memory.sh` with ASan and with Memcheck
- the outcome of every fuzz seed, then every fuzz target for one minute
  and for 25 minutes in the weekly run, sharded across two jobs
- the property tests with a million cases
- strace and perf built against the libraries, the two
  [perf stack dump controls](perf-ubuntu-replay.md#stack-dump-controls)
  against pinned libunwind, and `verify-go.sh`
- `elf-unwind-audit` on the runner's own programs and libraries
- line coverage of the Rust tests and C fixtures, shown in the job summary
- shfmt, ShellCheck at its error level, and actionlint

The perf job uses `cpu-clock:u` and skips generating PMU event tables.
It also records [PPC64LE workloads](perf-replay.md#ppc64le-guest-recordings)
in a QEMU guest and compares native and x86-64 remote replay.
A separate [big-endian PPC64 job](perf-replay.md#big-endian-ppc64-guest-recordings)
builds the kernel and native perf from Linux v7.3. It checks synthetic
samples in both byte orders and compares ELFv1 and ELFv2 recordings with
native replay. Both jobs apply the
[exec mapping fix](perf-replay.md#ppc64-replay-after-exec) to guest and
host perf. They also patch host perf to select the recorded
PPC64 architecture and byte order before the first ELF mapping.
Linux v7.3 perf implicitly converts a `.debug_frame` table pointer to an
integer. The job passes `-Wno-error=int-conversion` to perf so GCC 15
reports the conversion as a warning.

CI skips `verify-perf-container.sh` and the full Ubuntu Docker matrix on pull
requests and pushes.

Weekly scheduled runs are staggered across Saturday through Monday:

- **Stability sweeps** re-run the pinned workflows to catch silent runner or
  distribution drift: [checks.yml](../.github/workflows/checks.yml) (Saturday
  02:41 UTC, skipping the static `scripts` job and keeping a rolling fuzz
  corpus per shard merged with `-merge=1` and persisted as 30-day workflow
  artifacts `fuzz-corpus-part-*` restored via the Actions API on `master`
  runs),
  [packages.yml](../.github/workflows/packages.yml) (Sunday 01:13 UTC),
  [aarch64.yml](../.github/workflows/aarch64.yml) (Sunday 02:29 UTC),
  [targets.yml](../.github/workflows/targets.yml) (Sunday 04:11 UTC),
  [freebsd.yml](../.github/workflows/freebsd.yml) (Sunday 06:07 UTC), and
  [miri.yml](../.github/workflows/miri.yml) (Monday 03:17 UTC, 256 Proptest
  cases).
- **Upstream watchtower** ([weekly-upstream.yml](../.github/workflows/weekly-upstream.yml),
  Sunday 21:23 UTC) runs early-warning checks against moving external targets
  without turning PR CI flaky:
  - Linux `master` `perf` on x86-64 (`perf test dwarf`, `verify-perf-fp.sh`,
    and `verify-perf-stack.sh`), native AArch64 (`perf test dwarf` plus a
    `perf_fp.c` recording with `cycles:u` to sample the
    [SVE vector length](perf-replay.md#vector-length)), and cross-arch
    replay via `diff-remote-perf.sh aarch64`. On both native targets,
    `perf test dwarf` checks perf's default unwinder, which can be libdw.
    The recording checks explicitly select `--unwind-style=libunwind`
    in `perf script` to exercise reunwind.
  - all seven real-kernel `qemu-vm.sh` guests built from Linux `master`,
    including `aarch64-max`, `loongarch64`, and `x86_64` running
    `coredump-records --live`
  - clean-room upstream libunwind drift via
    [check-upstream-libunwind.sh](../scripts/check-upstream-libunwind.sh),
    comparing only `include/api/`, `src/abi/`, `tests/`, and `doc/`.
    The script fetches the selected revision with its history to count
    commits since the pin. Set `UPSTREAM_DIR` to use an existing checkout
    without fetching. If the pin's ancestry cannot be established, the
    report compares the two trees directly.
  - Rust `beta` Clippy, tests, docs, and release signal-stack smoke tests on
    `beta` and `nightly`, plus FreeBSD Tier-3 nightly Clippy checks
  - RustSec's checksum-verified `cargo-audit` binary on both lockfiles, an
    unlocked `cargo update` check, and a watched-crate version table
  - `elf-unwind-audit` on `ubuntu:devel`, `fedora:rawhide`, and `alpine:edge`
    (x86-64), `ubuntu:devel` (AArch64), and `gcc:latest` (`amd64`, `arm64`,
    `arm/v7`, and `s390x`). Each scan prints its summary in the log and
    the GitHub job summary.
  - GCC 16 header and C ABI fixture checks inside `gcc:latest` via
    [verify-gcc-container.sh](../scripts/verify-gcc-container.sh) on x86-64
    and AArch64
  - latest `strace` `master`, latest upstream Go, and `verify-musl-shared.sh`
    under `alpine:edge`. The job checks both ptrace ABIs with `abidw` and
    compares the Alpine walk with a pinned libunwind built on Alpine.
  - the [curated perf matrix](perf-ubuntu-replay.md#weekly-comparisons)
    on `26.04` and `devel` with `EVENT=cpu-clock:u`
  - deterministic x86-64 telemetry via
    [collect-ci-telemetry.sh](../scripts/collect-ci-telemetry.sh)
    (signal-stack bytes on `1.88.0`, `stable`, and `beta`, release binary
    sizes, and `libunwind-ptrace` syscall counts)

[Dependabot](../.github/dependabot.yml) opens weekly pull requests for the
pinned actions in the workflows, once a release is a week old.

On disposable Linux runners, CI runs
[`scripts/ci-fast-io.sh`](../scripts/ci-fast-io.sh) to disable Git and dpkg
fsyncs, skip apt Recommends and translations, relax root ext4 write barriers,
and back `TMPDIR` and scratch build directories with `tmpfs`. The FreeBSD
workflow calls it with `--no-tmpfs` before booting the VM and remounts `/`
async inside each guest.

Keep these CI runner constraints in mind when changing workflows or helper
scripts:

- Prebuilt `cargo-fuzz` tarballs are musl-linked and default `--target` to
  `x86_64-unknown-linux-musl`; pass `--target x86_64-unknown-linux-gnu` so
  ASan builds succeed.
- `verify-memory.sh memcheck` still requires `lld` because
  `build-name-fixtures.sh` links fixtures with `-fuse-ld=lld`.
- FreeBSD x86-64 CI must keep `target/` on UFS rather than `tmpfs`. Lookup in
  the unlinked `unlinked.so` fails on `tmpfs`, apparently because the kernel
  drops the vnode and `KERN_PROC_VMMAP` then has no file ID or path. See
  [TODO.md](../TODO.md#reunwind-os).
- Path-filtered workflows (such as `freebsd.yml` and `miri.yml`) must list
  every shared helper script (like `scripts/ci-fast-io.sh`), crate, header
  and fixture directory they depend on.
- Weekly or rolling CI outputs should use workflow artifacts (90-day
  retention) rather than `actions/cache`, which evicts entries unused for
  7 days and expires under cron jitter.

### x86-64 musl signal cleanup

Run `./scripts/verify-musl-signal.sh` with musl-gcc and the Rust
`x86_64-unknown-linux-musl` target. The static test uses musl's internal
VM lock to reproduce an interrupt during process-shared mutex unlock.
A five-second alarm bounds the lookup. It checks errno and measures the
alternate stack with a fill pattern. Private unwind images and pools use
the Linux munmap syscall directly so cleanup cannot wait on that lock.

### Shared libraries on x86-64 musl

Run `./scripts/verify-musl-shared.sh` with musl-gcc and the Rust
`x86_64-unknown-linux-musl` target. Unset glibc `REF_PTRACE_LIBDIR` and other
`REF_*` variables first, because musl's loader cannot load glibc-built
reference libraries. It links shared libunwind,
libunwind-x86_64 and libunwind-ptrace against dynamic musl, runs the ptrace
walks, and walks from a signal handler through a shared library.
`MUSL_RUNNER` names a program that runs a test elsewhere, for example in an
Alpine container. It gets the library directory and the test program.

### Extended ELF section numbering on x86-64

Run `./scripts/verify-extended-elf.sh` with GCC and musl-gcc. It unlinks a
65,299-section DSO after loading it and walks through it with the loader
lookup disabled. It repeats the walk with the program header table moved
to a later load segment and an inflated `PT_GNU_EH_FRAME` memory size.
On glibc it also tests that layout with
`_dl_find_object` and no access to `/proc`. Extended program header counts
require a file with section zero.
