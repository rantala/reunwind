<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind

reunwind is a clean-room Rust implementation of
[libunwind](https://github.com/libunwind/libunwind). Walk the current
thread, inspect a stopped process or core dump, or replay a
`perf` recording from another architecture.

The project targets drop-in C API and binary ABI compatibility with
libunwind, starting with Linux `perf` on x86-64. The core unwinder,
DWARF evaluator and ELF reader use `#![no_std]`. Local unwinding avoids
heap allocation on the hot path. See the [compatibility notes](docs/deviations.md)
for known differences from the pinned upstream library.

## Supported platforms

The seven native Linux targets have local and generic C libraries, ptrace, coredump
and setjmp companions. On x86-64 the generic backends can also unwind
[recordings from the other six targets](docs/perf-replay.md).

| Linux target | Rust cursor | Generic C library |
| --- | --- | --- |
| x86-64 | [reunwind-arch-x86_64](crates/reunwind-arch-x86_64/README.md) | [libunwind-x86_64.so.11](crates/libunwind-cabi-x86_64/README.md) |
| AArch64 | [reunwind-arch-aarch64](crates/reunwind-arch-aarch64/README.md) | [libunwind-aarch64.so.11](crates/libunwind-cabi-aarch64/README.md) |
| Armv7 hard-float | [reunwind-arch-arm](crates/reunwind-arch-arm/README.md) | [libunwind-arm.so.11](crates/libunwind-cabi-arm/README.md) |
| i386 | [reunwind-arch-x86](crates/reunwind-arch-x86/README.md) | [libunwind-x86.so.11](crates/libunwind-cabi-x86/README.md) |
| RV64 LP64D | [reunwind-arch-riscv](crates/reunwind-arch-riscv/README.md) | [libunwind-riscv.so.11](crates/libunwind-cabi-riscv/README.md) |
| LoongArch64 LP64D | [reunwind-arch-loongarch64](crates/reunwind-arch-loongarch64/README.md) | [libunwind-loongarch64.so.11](crates/libunwind-cabi-loongarch64/README.md) |
| s390x | [reunwind-arch-s390x](crates/reunwind-arch-s390x/README.md) | [libunwind-s390x.so.11](crates/libunwind-cabi-s390x/README.md) |

On x86-64 Linux, the [PPC64 remote library](crates/libunwind-cabi-ppc64/README.md)
also walks PowerPC64 samples. Its [Rust cursor](crates/reunwind-arch-ppc64/README.md)
supports both byte orders. See [PPC64 perf replay](docs/perf-replay.md#ppc64)
for the current limits.

The local and generic libraries and the companions also run on FreeBSD amd64, arm64,
riscv64 and armv7. See [building for FreeBSD](docs/building.md#freebsd).

See [target scope](AGENTS.md#target-scope) for excluded architectures.

## Quick start

Use Rust 1.88 or later. Run the examples from the repository root.

### Rust

Inspect the example executable's own ELF headers and unwind metadata.

```sh
cargo run --locked -p reunwind-elf --example readelf
```

For stack walking, start with the [x86-64 backtrace example](crates/reunwind-arch-x86_64/README.md)
or choose a cursor from the table above. Each package README doubles as
API documentation. Run `cargo doc -p <package> --open` to browse it locally.

### C on x86-64 Linux

With a C compiler and GNU binutils installed, build the local and generic
libraries and run the C ABI smoke tests.

```sh
git submodule update --init vendor/libunwind
./scripts/verify-phase0.sh --smoke
```

Save the [current-thread example](crates/libunwind-cabi/README.md#walk-the-current-thread)
as `walk.c`. Link it against the staged static library and print the
instruction pointer of each frame.

```sh
stage="${CARGO_TARGET_DIR:-target}/abi-smoke"
cc -I"$stage/include" walk.c "$stage/lib/libunwind.a" -o walk
./walk
```

For a stopped thread or a core file, use the [ptrace](crates/libunwind-ptrace-cabi/README.md)
or [coredump](crates/libunwind-coredump-cabi/README.md) companion.
[libunwind-setjmp](crates/libunwind-setjmp-cabi/README.md) covers non-local
gotos.

## Workspace layout

- [reunwind-core](crates/reunwind-core/README.md), [reunwind-dwarf](crates/reunwind-dwarf/README.md)
  and [reunwind-elf](crates/reunwind-elf/README.md) supply memory access,
  call frame information, expressions and ELF lookups.
- `reunwind-arch-<arch>` implements frame stepping. [reunwind-os](crates/reunwind-os/README.md)
  provides runtime access on Linux and FreeBSD. [reunwind-ptrace](crates/reunwind-ptrace/README.md)
  describes kernel register layouts.
- [libunwind-cabi](crates/libunwind-cabi/README.md) builds `libunwind.so.11`
  and `libunwind.a`. The `libunwind-cabi-<arch>` packages build the generic
  libraries. They share [reunwind-cabi-common](crates/reunwind-cabi-common/README.md)
  and the target-specific `reunwind-common-<arch>` crates.
- [reunwind-cabi-build](crates/reunwind-cabi-build/README.md), [reunwind-native-debug](crates/reunwind-native-debug/README.md)
  and [reunwind-panic](crates/reunwind-panic/README.md) handle linking, shared
  debug symbols and the standalone C libraries' panic handler.
- The [verification scripts](scripts/) stage the [public headers](include/)
  and [pkg-config files](pkgconfig/) and verify the ABI against the
  [pinned submodule](vendor/libunwind/).
- [vendor/](vendor/README.md) pins optional submodules for differential
  `perf` workloads ([perf-backtrace-test-progs](https://github.com/rantala/perf-backtrace-test-progs))
  and primary DWARF, ELF and processor ABI specifications. Compiling and
  testing the Rust workspace does not require any submodule.

## Documentation

| Task | Guide |
| --- | --- |
| Build, test or package the workspace | [Building and verification](docs/building.md) |
| Cross-compile or test on a target kernel | [Native Linux targets](docs/native-targets.md) |
| Compare stopped-child walks and syscall counts | [Ptrace baselines](docs/ptrace-baselines.md) |
| Compare perf callchains with libunwind and libdw | [Perf replay](docs/perf-replay.md) · [Ubuntu replay study](docs/perf-ubuntu-replay.md) |
| Measure replay time and memory use | [Perf benchmark](docs/perf-benchmark.md) · [Crate benchmarks](docs/building.md#crate-benchmarks) |
| Inspect binaries and unwind tables | [ELF inspection](crates/reunwind-elf/README.md#inspect-elf-files) · [Unwind table audit](tools/elf-unwind-audit/README.md) |
| Check compatibility and test results | [Deviations](docs/deviations.md) · [Test fixtures](docs/test-fixtures.md) · [Test coverage](docs/test-coverage.md) · [Intended behaviour](docs/intended-behaviour.md) |
| Contribute | [Clean-room rules](AGENTS.md#clean-room-implementation-and-licensing) · [Open work](TODO.md) |

## License

Choose either [Apache License 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT).
The public C headers derive from libunwind and are available only under the MIT
license, with the notices they contain. See their [provenance](include/PROVENANCE.md).
