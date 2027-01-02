<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Verify native Linux targets

Choose the test that matches the code you changed. Run commands from the
repository root after `git submodule update --init vendor/libunwind`.

- **C ABI and frame stepping.** Use the target scripts below. They run
  cross-compiled executables under QEMU user mode. For the host x86-64
  libraries, see [x86-64 C ABI verification](building.md#verify-the-x86-64-c-abi).
- **Live ptrace and core capture.** Use the [companion tests](#ptrace-and-coredump)
  on the target kernel, on hardware or in a [full-system VM](#emulated-machines).
- **Recordings from another architecture.** Follow the
  [perf replay guide](perf-replay.md) on x86-64.

## PPC64 reference walks

`./scripts/verify-ppc64-reference.sh` cross-builds pinned libunwind and runs
the common remote C fixture under qemu-ppc64le and qemu-ppc64. Install
`g++-powerpc64le-linux-gnu`, `g++-powerpc64-linux-gnu`, `qemu-user`, Meson
and Ninja. The Linux targets workflow pairs these reference runs with
`./scripts/verify-remote.sh ppc64` on x86-64.

Both PPC64 guests use a POWER9 pSeries machine with the `hvc0` console.
Install `qemu-system-ppc` for `qemu-system-ppc64`. Each guest runs Linux
perf with native libunwind. The reunwind library runs on x86-64.

- [Little-endian](perf-replay.md#ppc64le-guest-recordings) `ppc64le`
  uses Ubuntu 24.04 `ppc64el` packages and defaults to the Ubuntu kernel.
- [Big-endian](perf-replay.md#big-endian-ppc64-guest-recordings) `ppc64`
  requires `KERNEL_SOURCE`. It builds a big-endian kernel and downloads
  `busybox-static` and perf dependencies from Debian Ports sid. Set
  `QEMU_VM_DEBIAN_MIRROR` to use another Debian Ports mirror.

The verifier checks `uname -m` before recording. Linux selects the big-endian
kernel with `CONFIG_CPU_BIG_ENDIAN`. As described in
`arch/powerpc/Kconfig`, `CONFIG_PPC64_BIG_ENDIAN_ELF_ABI_V2` controls the
kernel's internal calling convention. The same guest runs both ELFv1 and
ELFv2 userspace. Both guests compare complete assembly call chains and
[vDSO samples](perf-replay.md#ppc64-vdso-replay). The big-endian guest
also checks the C callback chain through `main`.

Preparing either guest extracts the ELF and compression libraries into
`$QEMU_VM_DIR/<guest>/perf/root`. To cross-build perf with those libraries,
run `scripts/build-ppc64-perf.sh <linux-tree> <guest>`. The default is `ppc64le`.

## Cross-builds

Install the target C compiler, a GNU/Linux sysroot, QEMU user mode and the
Rust targets for the checks you want. The native C ABI suite uses the GNU
target. The separate header and cursor suite uses the target in the last
column to run its Rust tests.

| Architecture | Native C ABI target | Header and cursor test target |
| --- | --- | --- |
| [AArch64](#aarch64) | `aarch64-unknown-linux-gnu` | `aarch64-unknown-linux-musl` |
| [Armv7 hard-float](#armv7-hard-float) | `armv7-unknown-linux-gnueabihf` | `armv7-unknown-linux-musleabihf` |
| [i386](#i386) | `i686-unknown-linux-gnu` | `i686-unknown-linux-musl` |
| [LoongArch64](#loongarch64) | `loongarch64-unknown-linux-gnu` | Same GNU target |
| [RV64 LP64D](#rv64-lp64d) | `riscv64gc-unknown-linux-gnu` | `riscv64gc-unknown-linux-musl` |
| [s390x](#s390x) | `s390x-unknown-linux-gnu` | No separate script |

For example, with the AArch64 cross tools installed, run both suites.

```sh
rustup target add aarch64-unknown-linux-musl aarch64-unknown-linux-gnu
./scripts/verify-aarch64.sh
./scripts/verify-aarch64-native.sh
```

The native scripts stage headers, shared libraries and static archives
under `${CARGO_TARGET_DIR:-target}/<arch>-native-stage`. For a differential
run, set the target's `REF_<ARCH>_NATIVE_LIBDIR` to the directory containing
both pinned shared libraries. See [reference comparisons](#reference-comparisons)
for differences in fixture coverage.

### All checks for one target

[verify-target.sh](../scripts/verify-target.sh) runs everything that an x86-64
host can check for one target, as CI does: Clippy, the suites below, setjmp,
the remote library and the ptrace and coredump libraries. It builds the pinned
libunwind with [build-reference.sh](../scripts/build-reference.sh) and compares
with it, except on LoongArch64. With `--vm` it runs the native, ptrace and
coredump suites on the kernel of an [emulated machine](#emulated-machines).

```sh
./scripts/verify-target.sh riscv
./scripts/qemu-vm.sh prepare riscv64
./scripts/verify-target.sh riscv --vm riscv64
```

Use `./scripts/verify-target.sh arm --vm aarch64` to run the 32-bit Arm C ABI
checks on the `aarch64` kernel's compatibility signal page.

It needs the C and C++ cross compilers, LLVM, Meson, Ninja, ripgrep and libabigail
besides the tools of each suite. i386 also needs GDB and an i386 glibc, such as
Ubuntu's `libc6:i386`, because its ptrace and coredump tests run on the host.

### Emulated machines

QEMU user mode builds its own signal frames and has no ptrace. To check
both against a real kernel, run the cross-built tests in a full-system VM.
[`qemu-vm.sh`](../scripts/qemu-vm.sh) boots Ubuntu 24.04 kernels for Armv7,
AArch64 with 4 KiB or 64 KiB pages, PPC64LE, RV64 and s390x. No KVM is needed. Set
`KERNEL_SOURCE` to [build a kernel](#guests-with-their-own-kernel) for any
guest. The `aarch64-max`, `loongarch64`, `ppc64` and `x86_64` guests require it.
For example, with the AArch64 cross tools and `qemu-system-aarch64`:

```sh
./scripts/qemu-vm.sh prepare aarch64
./scripts/qemu-vm.sh start aarch64 target
./scripts/qemu-vm.sh link aarch64 target/vm-qemu
./scripts/qemu-vm.sh link-runner aarch64 target/vm-runner
AARCH64_QEMU=$PWD/target/vm-qemu ./scripts/verify-aarch64-native.sh
CC=aarch64-linux-gnu-gcc PTRACE_TARGET=aarch64-unknown-linux-gnu \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    PTRACE_RUNNER=$PWD/target/vm-runner ./scripts/verify-ptrace-native.sh
./scripts/qemu-vm.sh stop aarch64
```

The guest runs tests as root. It sees the host's files read-only, apart
from the directories given to `start`. Pass the directory that holds a
`REF_<ARCH>_NATIVE_LIBDIR`, too. The AArch64 guests with 4 KiB pages also
run armhf programs for `ARM_COMPAT_RUNNER`. The emulated Cortex-A72 has
neither SVE nor pointer authentication. Runs with a `-cpu` option stay in
QEMU user mode.

On 2026-12-26 the native and ptrace suites passed in all five guests on
Linux 6.8 (RV64: 7.0). So did the vDSO lookups, with 4 KiB and 64 KiB pages.

#### Guests with their own kernel

Ubuntu has no LoongArch64 kernel, and its AArch64 kernels have SME disabled.
Setting `KERNEL_SOURCE` makes `prepare` build a minimal kernel for any guest
(`arm`, `aarch64`, `aarch64-64k`, `aarch64-max`, `loongarch64`, `ppc64`, `ppc64le`, `riscv64`,
`s390x` or `x86_64`) with the shared options in
[`qemu-vm.config`](../scripts/qemu-vm.config) and guest-specific options
selected in `qemu-vm.sh`. The `arm`, `aarch64` and `aarch64-max` kernels
enable `COMPAT_32BIT_TIME` for armhf glibc's time32 `futex` calls.
RV64 enables `RISCV_ISA_FALLBACK` to boot with QEMU 8.2's `riscv,isa`
device tree property. Override the compiler with `KERNEL_CC`. This takes
about four minutes with four cores.
The `loongarch64` guest downloads Debian
`sid`'s `busybox-static` automatically when `BUSYBOX` is unset, and needs UEFI
firmware such as Ubuntu 25.04+'s `qemu-efi-loongarch64`. QEMU 8.2 accepts
only the first 4 MiB of that file. The rest is padding.

```sh
export KERNEL_SOURCE=$HOME/linux-source-7.3.0 BUSYBOX=$HOME/busybox/busybox
export LOONGARCH64_EFI=$PWD/target/loongarch64-efi.fd
export LOONGARCH64_CC=loongarch64-linux-gnu-gcc-14
head -c 4M QEMU_EFI.fd >"$LOONGARCH64_EFI"
./scripts/qemu-vm.sh prepare loongarch64
./scripts/qemu-vm.sh start loongarch64 target
./scripts/qemu-vm.sh link loongarch64 target/vm-qemu
./scripts/qemu-vm.sh link-runner loongarch64 target/vm-runner
LOONGARCH64_QEMU=$PWD/target/vm-qemu ./scripts/verify-loongarch64-native.sh
CC=$LOONGARCH64_CC PTRACE_TARGET=loongarch64-unknown-linux-gnu \
    CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_GNU_LINKER=$LOONGARCH64_CC \
    RUSTFLAGS=-Clinker-flavor=gcc PTRACE_RUNNER=$PWD/target/vm-runner \
    ./scripts/verify-ptrace-native.sh
```

On 2026-12-27 both suites passed on Linux 7.3 in the LoongArch64 guest.
The AArch64 native suite passed in `aarch64-max`, too.
On that kernel, let `perf record` write to `/tmp` in the guest and copy the
file. In a shared directory it fails with `EFAULT`.

### AArch64

With `aarch64-linux-gnu-gcc` and `qemu-aarch64`, `verify-aarch64.sh`
checks the AArch64 GNU/Linux headers and runs the Rust frame-stepping tests
under QEMU, including native local stepping from a captured context.

Install LLD for `verify-aarch64-native.sh`. The script gives GCC a private
linker search directory so the Ubuntu 24.04 cross compiler can use
`ld.lld` without a system-wide `aarch64-linux-gnu-ld.lld` symlink.

GNU ld 2.46 omits the `.eh_frame_hdr` search table when it encounters
`DW_CFA_AARCH64_set_ra_state`. The native and GCC container suites link
the PAC fixture with LLD and check for the table before walking the frames.
A separate fixture exercises the fallback without a header.

On an AArch64 host, both scripts run the programs directly and default to
`AARCH64_CC=gcc`, `AARCH64_OBJCOPY=objcopy` and `AARCH64_SYSROOT=/`. Set
`AARCH64_QEMU` there to run them under QEMU or in a
[virtual machine](#emulated-machines) instead.

`verify-aarch64-native.sh` still uses QEMU user mode on such a host for
`test_aarch64_live_vg.c`, `test_aarch64_signal_fpreg.c` and
`test_aarch64_pac.c`, on both `cortex-a53` (no SVE or PAC) and `max` (PAC
and 256-byte SVE vectors). That keeps `extra_context` extended signal frames
and pointer authentication tested even when the native arm64 runner uses
16-byte SVE or lacks PAC. `test_aarch64_live_vg.c` runs only there;
`test_aarch64_signal_fpreg.c` and `test_aarch64_pac.c` also run on the host.
Without `qemu-aarch64` the script prints `SKIP` for these runs.

For ordinary contexts, initialize the cursor on the capturing thread before
changing its SVE vector length. The compact context lacks a VG slot, so the
library reads the live length at initialization. Signal cursors use only
the interrupted length in the signal records. The native suite checks CFA
expressions at 16, 64 and 256 bytes and checks a CPU without SVE.

Run `./scripts/verify-aarch64-native.sh` with the same cross tools and the
Rust `aarch64-unknown-linux-gnu` target to build the native local and generic
libraries. It stages both in `target/aarch64-native-stage/lib`
and exercises local initialization, stepping, register access, frame metadata,
backtraces, and ordinary and signal-frame resume under QEMU. The backtrace
fixture uses PIE so `dladdr` can compare the addresses of `backtrace` and
`unw_backtrace` in the shared library. The verifier checks custom
program-header iterators, all three caching policies, cache resizing, and
invalidation. It compares procedure bounds and GP before and after unlinking
a DSO with separate ELF header and code mappings. The verifier checks debug-frame discovery in separate debuginfo,
the writable debug level, and the caller recovered after a registered DWARF
table is replaced. Signal resume checks include inline and extended SVE
records. Upstream fixtures exercise iterator reentry, failed lookups, signal
frames, SVE signal frames, and LR fallback. The generic C fixtures unwind a
remote stack through callbacks and compare local caller IPs and stack pointers
with the local-only ABI.

With `abidw`, the verifier checks both SONAMEs and all defined exports
against the pinned baselines (44 local and 38 generic). For static linkage, pass
`libunwind-aarch64.a` followed by `libunwind.a` to the linker.
Set `REF_AARCH64_NATIVE_LIBDIR` to a pinned upstream GNU AArch64 build to
compare backtrace frame addresses relative to their loaded ELF objects and
run the same C fixtures against it. The setting also runs the
[mixed cache fixture](../tests/c-abi/test_mixed_cache.c) with each Rust
library beside the other libunwind library, in both link orders. The fixture
checks remote range and host table searches with the Rust generic library.
With the Rust local library it verifies that a foreign cache resize fails.
See [Mixing with libunwind](#mixing-with-libunwind).

### Armv7 hard-float

Run `./scripts/verify-arm.sh` for header and cursor tests with Clang,
LLD, an armhf sysroot and `qemu-arm`.

Run `./scripts/verify-arm-native.sh` with the Rust
`armv7-unknown-linux-gnueabihf` target, an armhf GNU/Linux sysroot, and
`qemu-arm`. The script uses an Arm cross-GCC or Clang with LLD. Set
`ARM_CC` or `ARM_SYSROOT` to select a different compiler or sysroot.
The native shared libraries and static archives are staged under
`target/arm-native-stage/lib`.

Set `ARM_COMPAT_RUNNER` to an executable that takes the staged library
directory and the armhf test binary and runs them on an arm64 Linux
kernel with `CONFIG_COMPAT`. The test uses kernel-provided signal
restorers without `SA_RESTORER`. The script reports this test as skipped
when no runner is configured. The hosted remote suite always exercises
the matching and mismatched Arm and Thumb instruction pairs.

With `REF_ARM_NATIVE_LIBDIR` set, the remote fixtures also run with
the Rust generic library on libunwind's local library. They exercise
EXIDX and DWARF searches on Rust-created remote address spaces. The
local walk, resume and JIT fixtures run there too. That pair does not
unwind through a procedure that only `.debug_frame` describes, or
through a `DYNAMIC` registration.

Both libraries unwind mixed Arm and Thumb frames through EHABI and DWARF.
The C fixtures check saved integer and VFP registers, ELF32 procedure
metadata, register-state iteration, cache invalidation, JIT registration,
and ordinary and signal resume. Ordinary resume returns both directly to the
capture and through an Arm trampoline that branches to the restored LR.
This checks independent PC and LR restoration for Arm and Thumb callers.
Set `REF_ARM_NATIVE_LIBDIR` to the directory containing both pinned armhf
shared libraries to compare walks and run the reference fixtures on the
same binaries. On the tested QEMU
setup, libunwind failed the dedicated resume fixture and upstream's
`Ltest-sig-first-insn`. The verifier runs those cases against Rust. For
`arm-resume-mask`, it adjusts only the expected mask in a staged copy of
`Ltest-sig-first-insn.c` to match `unw_resume(3)`.

### i386

Run `./scripts/verify-x86.sh` for header and cursor tests under
`qemu-i386`. The two suites use different Rust targets.

Run `./scripts/verify-x86-native.sh` with the Rust `i686-unknown-linux-gnu`
target, `i686-linux-gnu-gcc`, an i386 GNU/Linux sysroot, and `qemu-i386`.
Set `X86_CC` and `X86_SYSROOT` for a different cross-toolchain. The script
stages both shared libraries and static archives under
`target/x86-native-stage/lib`. Set `REF_X86_NATIVE_LIBDIR` to the directory
containing both pinned i386 shared libraries for the differential checks.
This also runs the remote fixture with the Rust generic library on
libunwind's local library, including the i386 DWARF table search, and
the local walk, resume and JIT fixtures. The limits noted for Arm apply
to that pair too.

The C fixtures walk frames with and without a frame pointer, compare recovered
EIP and ESP, and check x87 control-word restoration and signal resume.
For the upstream signal tests under QEMU user-mode, the verifier compiles
the C handlers with stack realignment. On the host kernel's IA32 ABI those
same tests also passed with the default i386 stack alignment.

Writes to a saved x87 register or an XMM half preserve the adjacent register
in the Linux signal frame. See [the i386 floating-point compatibility note](deviations.md#x86-signal-fpreg-width-unw_set_fpreg-man-page).

### LoongArch64

Run `./scripts/verify-loongarch64.sh` for header layout and cursor tests, and
`./scripts/verify-loongarch64-native.sh` for the LP64D local and generic
libraries. Both use the Rust `loongarch64-unknown-linux-gnu` target, a GNU/Linux
cross compiler and sysroot, and `qemu-loongarch64`. Override the tool paths with
`LOONGARCH64_CC`, `LOONGARCH64_SYSROOT`, `LOONGARCH64_QEMU`, and
`LOONGARCH64_OBJCOPY` as needed.

The native suite checks all 44 local and 37 generic exports, static co-linking,
DWARF and Linux signal walks, and resume. Set `REF_LOONGARCH64_NATIVE_LIBDIR`
to run the C fixtures against libunwind as well. Build the reference
with `-Ddebug_frame=enabled` to compare walks using file-only CFI, including
an executable with a separate debug file.

### RV64 LP64D

Run `./scripts/verify-riscv.sh` with `riscv64-linux-gnu-gcc`,
`qemu-riscv64`, and the Rust `riscv64gc-unknown-linux-musl` target installed.
It checks the RV64 GNU/Linux headers and runs the Rust frame-stepping tests
under QEMU.

Run `./scripts/verify-riscv-native.sh` with the same cross tools and the Rust
`riscv64gc-unknown-linux-gnu` target for the native libraries. It stages
`libunwind.so.11`, `libunwind-riscv.so.11`, and both static archives in
`target/riscv-native-stage/lib`. It checks the 45 local and 37 generic
exports and runs local, callback-based and signal unwinding under QEMU.
Set `REF_RISCV_NATIVE_LIBDIR` to a directory containing both pinned RV64
shared libraries to run the C fixtures against upstream and compare caller
addresses and stack changes with and without GCC save/restore helpers.

The native ptrace verifier uses an interposed `PTRACE_GETREGSET` to test
a vector-dependent CFA at two vector lengths. The coredump verifier
selects threads with different or missing `NT_RISCV_VECTOR` notes.
Both companions read DWARF column 7202 (`vlenb`) without changing the
public register enum. Missing, short or invalid state returns
`-UNW_EBADREG`. Ordinary RV64 perf samples lack this register.

### s390x

Run `./scripts/verify-s390x-native.sh` with the Rust `s390x-unknown-linux-gnu`
target, `s390x-linux-gnu-gcc`, an s390x GNU/Linux sysroot, and `qemu-s390x`.
Set `REF_S390X_NATIVE_LIBDIR` to a directory containing the pinned local and
generic libraries to run the same C binaries against both implementations.
The suite checks register and stack recovery, signal resume, dynamic DWARF
registration, static co-linking, and the 45 local and 37 generic exports.
It also resolves names in sectionless DSOs with SysV, GNU and both
hash tables. The s390x SysV table uses 64-bit entries.

## Cross-toolchain notes

The December 2026 full verification used GCC 15.2 cross compilers with
glibc sysroots, QEMU 10.2.1, libabigail 2.9.0, Rust 1.88.0 and stable
Rust 1.100.1.
See also the [open tooling items](../TODO.md#tooling-and-environment).

- `check-native-abi.sh` strips debug info from a copy of each library
  before running `abidw`, because Rust DWARF types never match the C
  baselines' types. It uses `llvm-objcopy`, then the host `objcopy`, which
  may lack support for the target ELF format. Set `ABI_OBJCOPY` to select
  a specific tool and disable fallback.
- On Ubuntu 26 with QEMU 10.2.1, `verify-riscv-native.sh` selects
  `-cpu max,vlen=128` and `max,vlen=256` for the vector CFA fixture.
  The older `rv64,v=true,vext_spec=v1.0` string faults on the current
  cross glibc. A `v=false` probe skips the no-V path when the sysroot
  libc itself requires the V extension.
- Ubuntu's GCC 15 `arm-linux-gnueabihf-gcc` defaults to an architecture
  without an FPU. `verify-arm-native.sh` adds `-mfpu=vfpv3-d16` to its
  default GCC driver. Pass the same flag in `ARM_CC` or
  `CC_armv7_unknown_linux_gnueabihf` for other armhf builds.
- The armhf libraries list `libgcc_s.so.1` in `DT_NEEDED`, as the pinned
  ones do. Rust's `core` unwind tables reference the EHABI personality
  routines, and GNU ld rejects them as undefined without it. With Rust
  1.100.1, a wrapper script as the Cargo linker received
  `-fuse-ld=lld` and rustc's bundled `gcc-ld` directory, while
  `arm-linux-gnueabihf-gcc` itself linked with GNU ld. The
  `verify-arm-native.sh` wrapper therefore links with LLD. Set
  `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc`
  to test GNU ld.
- [cargo-test-qemu.sh](../scripts/cargo-test-qemu.sh) passes its musl link
  flags to doctests through `RUSTDOCFLAGS` and defaults `RUST_TEST_THREADS=1`.
  Ubuntu 24.04's `qemu-user` 8.2.2 lacks upstream QEMU commit `bbd5630a75`
  (`v8.2.9`) and can crash with `QEMU internal SIGSEGV {code=MAPERR, addr=0x20}`
  when test threads read `/proc/self/maps` concurrently.
- LLD merges adjacent `.ARM.exidx` entries with identical unwind instructions,
  so a live Arm lookup may return the start of an earlier function. On s390x,
  a breakpoint trap advances PC to the next instruction, which falls outside
  the FDE if placed at the end of a function.
- `verify-aarch64-asan.sh` takes `AARCH64_ASAN_RUNTIME` and rejects a GCC
  14–16 cross `libasan.a` whose writable `real_strcat` object is in `.text`.
  See [Native AArch64 ASan](building.md#native-aarch64-asan).

## Mixing with libunwind

A process can load the local library from libunwind and the generic library
from this project, or the reverse. Both libraries export `unw_flush_cache`,
and the one that comes first in link order receives every call.

| `unw_flush_cache` comes from | Address space created by libunwind | Address space created by this project |
| --- | --- | --- |
| libunwind | Flushed | Flushed |
| This project | Flushed | Flushed |

When libunwind's `unw_flush_cache` receives an address space created by this
project, the reserved foreign-flush header in `UnwAddrSpace` detects the flush
on the next cache access. When this project's `unw_flush_cache` receives an
address space created by libunwind, it resolves the owning peer libunwind DSO
live from `/proc/self/maps` (async-signal-safely, without locks or cached
pointers, requiring an executable mapping and unambiguous ownership) and
forwards the flush. The owning peer library must remain loaded while any of its
address spaces is live.

One case fails in both orders. With libunwind's local library and the Rust
generic library on AArch64, RV64, LoongArch64 and s390x, local cursors use
libunwind's own cache. Flushing the generic library's `unw_local_addr_space`
does not reach it, because libunwind exports no function that does.

[verify-mixed-flush.sh](../scripts/verify-mixed-flush.sh) runs the
[mixed flush fixture](../tests/c-abi/test_mixed_flush.c) in the orders that
work. That part needs libunwind's libraries in `REF_*_NATIVE_LIBDIR`, or in
`REF_PTRACE_LIBDIR` for `verify-phase0.sh`. Without them the script still runs the
[forwarding fixture](../tests/c-abi/test_flush_forward.c), whose stand-in peer
library checks that overlapping flushes all arrive.

## Reference comparisons

Some C fixtures accept `--pinned` to skip assertions or check a different
result for the upstream library. The verifiers select this mode per fixture.
A passing reference run therefore covers only the comparisons that apply
to the pin. Examples include the following.

| Target | Pinned behavior | Deviation |
| --- | --- | --- |
| armhf | EXIDX-only `EXIDX_CANTUNWIND` does not stop | [arm-exidx-only-stop](deviations.md#arm-exidx-only-stop-ehabi32-6) |
| i686 | Rejected `unw_set_reg(EIP)` updates the cache | [x86-rejected-ip-write](deviations.md#x86-rejected-ip-write-unw_set_reg-man-page) |
| LoongArch64 | No caller from a step without CFI | [loongarch64-prologue-scan](deviations.md#loongarch64-prologue-scan-loongarch-pcs-the-stack) |
| i386 | Cursor does not track DWARF saves of XMM and MXCSR | [x86-simd-cfi](deviations.md#x86-simd-cfi-sysv-intel386-psabi-v12-221) |
| s390x | Resume can reinstall the original PSW address after stepping | [s390x-resume-ip](deviations.md#s390x-resume-ip-unw_resume-man-page) |
| s390x | Floating-point register names return NULL | [s390x-fpreg-names](deviations.md#s390x-fpreg-names-unw_regname-man-page) |

See the [i386](../tests/c-abi/test_x86_remote.c) and
[s390x](../tests/c-abi/test_s390x_remote.c) remote fixtures for the
assertions selected by `--pinned`.

## Setjmp

Run `./scripts/verify-setjmp.sh` on the same targets. It checks the exports,
the dependencies and the ABI baseline of `libunwind-setjmp.so.0`, then runs
shared and static programs. For a cross-build, set `SETJMP_TARGET`, the Cargo
target linker, `CC` and `SETJMP_RUNNER`, for example
`SETJMP_RUNNER="qemu-aarch64 -L /usr/aarch64-linux-gnu"`. On musl it supports
x86-64 only. [What the library does](../crates/libunwind-setjmp-cabi/README.md)

## Ptrace and coredump

### Ptrace

On ELF64, ptrace and core readers try a separate `.debug_frame` when
the main tables miss. They derive the load bias from the main program
headers. Ptrace retains the debug image until `put_unwind_info`, while
a core handle keeps it until destruction. The standalone table discovery
API has no separate release hook. It shares immutable copies of identical
external sections for the life of the process.

Run `./scripts/verify-ptrace-native.sh` on x86-64, AArch64, RV64 LP64D,
Armv7 hard-float, i386, s390x or LoongArch64 Linux. It builds the Rust
companion and runs a tracer against its own child. For a cross-build, set
`PTRACE_TARGET`, the Cargo target linker and `CC`, then use `--build-only`
to stage the binaries. To run them as part of the same verification, omit
`--build-only` and set `PTRACE_RUNNER` to a program that accepts the staged
library directory and fixture executable as its two arguments.
Set `REF_PTRACE_LIBDIR` to the target's libunwind library directory to compare
the same executable against each implementation. With that directory set, the
verifier also runs [`check-ptrace-reg-offset.sh`](../scripts/check-ptrace-reg-offset.sh)
on the exported `_UPT_reg_offset` table. A runner should forward the
fixture's stdout and send its own diagnostics to stderr. AArch64 compares
both plain and PAC-signed walks. The strict comparison exposes the pinned
[LoongArch64 register mismatch](ptrace-baselines.md#loongarch64).

With Go installed, `./scripts/verify-go.sh` walks a goroutine and a runtime
thread of a Go program with the same variables. The runner must pass a third
argument on to the program.

See the [ptrace C API](../crates/libunwind-ptrace-cabi/README.md)
and [Linux ptrace baselines](ptrace-baselines.md) for the stopped-child
protocol, syscall traces and performance experiments.

### x86-64 ptrace fixtures

On x86-64 Linux, `./scripts/verify-phase0.sh` builds and stages the Rust
`libunwind-ptrace.so.0`, static archive, public header and pkg-config file.
Use the staged `libunwind-ptrace` pkg-config module to link a C tracer.
The caller attaches and waits for a stop before passing its thread ID to
`_UPT_create`. The library reads the stopped thread's registers and memory,
looks up ELF metadata, and continues the thread on `_UPT_resume`.

The verifier checks the SONAME, both libunwind dependencies and all 15
exports. It runs shared, static and file-only DWARF walks and resolves
procedure names from a stripped executable's separate debug file. Set
`REF_PTRACE_LIBDIR` to the pinned build's library directory to compare the
three-frame walk with the reference and with the Rust companion linked to
the pinned architecture library. The x86-64 public register set covers
the GPRs and RIP. Dynamic registration list lookup returns `-UNW_ENOINFO`,
as in the pinned x86-64 backend.

The x86-64 accessor tests read an unaligned indirect personality pointer
through a callback that accepts only aligned words. They check the value
and propagation of `-UNW_ESTOPUNWIND`. The native verifier repeats these
checks with a bad `.eh_frame_hdr` version, a short count and a missing table
to exercise the fallback scan. Run `./scripts/verify-musl-shared.sh` to
exercise the same cases on musl. The comparison with libunwind uses a
separate executable without the accessor hook.

[Stopped-child fixture](../tests/c-abi/test_ptrace.c) · [Verified native ptrace ports](../TODO.md#verified-native-ports)

### Coredump

Run `./scripts/verify-coredump-native.sh` on the same seven targets. Set
`REF_COREDUMP_LIBDIR` to compare against libunwind on identical
core files. Shared and static readers check the initial PC and SP against
the register note, saved registers against assembly labels, and interrupted
frames against the signal context. [Cross-builds and kernel captures](../crates/libunwind-coredump-cabi/README.md#verification)

On x86-64, `./scripts/verify-phase0.sh` stages `libunwind-coredump.so.0`,
the static archive, public header and pkg-config module. When GDB is
available, `./scripts/verify-coredump.sh` checks two-thread walks and saved
registers with both the staged shared libraries and the static archives.
With `REF_COREDUMP_LIBDIR` set, crash, signal, split-debuginfo and sparse
GDB walks are compared frame by frame with the pin. The sparse fixture uses
filter `0x37` and verifies that GDB omitted a known shared file mapping.
For GDB's default filter (`0x33`), both readers compare initial thread
states and the Rust walks must match the `0x37` walks from the same stop.
Run `COREDUMP_CAPTURE_MODE=kernel ./scripts/verify-coredump-native.sh` for
a pinned workload walk on a kernel-written `0x33` core. The GDB suite also
exercises missing backing files, truncated loads and a dumped vDSO. [C API usage](../crates/libunwind-coredump-cabi/README.md)

### Linux 7.4 sparse core records

The x86-64 verifier also runs the synthetic record tests. They cover
data and zero ranges, extended headers, malformed records and EOF before
`COREDUMP_RECORD_END`. The collector is a test program limited to 64 MiB
per dump. It passes an anonymous sparse ELF file to the core reader
through `/proc/self/fd`. The parent removes the socket even if the
collector aborts or times out.

Use a disposable x86-64 guest (such as `qemu-vm.sh`'s `x86_64` guest built
with `KERNEL_SOURCE` pointing to Linux 7.4 or newer) for the live test. The
kernel setting below affects every process in that guest. Copy the staged
`bin/coredump-records` and `lib/` into the guest (or pass the staging directory
to `qemu-vm.sh start x86_64`), keep the executable unstripped and run these
commands from the staging directory as root with a writable `/tmp`.

```sh
(
    old=$(cat /proc/sys/kernel/core_pattern)
    trap 'printf "%s\n" "$old" > /proc/sys/kernel/core_pattern' EXIT
    echo @@/tmp/reunwind-core.sock > /proc/sys/kernel/core_pattern
    LD_LIBRARY_PATH="$PWD/lib" ./bin/coredump-records --live
)
```

The collector requests `COREDUMP_KERNEL`, `COREDUMP_RECORDS`,
`COREDUMP_SPARSE` and `COREDUMP_MEMORY_TYPES` from the
[Linux core socket](https://github.com/torvalds/linux/blob/v7.4/include/uapi/linux/coredump.h).
The first child dumps private anonymous memory, including the stack.
The reader must find the caller. The second dump omits the stack.
Reading SP's contents must fail and stepping must stop at the trap.
