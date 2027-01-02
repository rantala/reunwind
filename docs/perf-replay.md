<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Replay Linux perf recordings on x86-64

Use an x86-64 build of `perf` to compare reunwind and pinned libunwind
on the same recording. The target is the architecture of the sampled
process. For example, an i386 process recorded on x86-64 needs the
`x86` backend.

| Recorded process | Backend argument | Special considerations |
| --- | --- | --- |
| [AArch64](#aarch64) | `aarch64` | Check the arm64 feature macros. |
| [Armv7](#armv7) | `arm` | EXIDX recordings need perf to forward [`.ARM.exidx`](#armv7). |
| [i386](#i386) | `x86` | Check how perf detects 32-bit mappings. |
| [LoongArch64](#loongarch64) | `loongarch64` | Enable the foreign cursor and DWARF lookup. |
| [PPC64](#ppc64) | `ppc64` | Big-endian replay on x86-64 needs a [host perf patch](#big-endian-ppc64-guest-recordings). |
| [RV64](#rv64) | `riscv` | Record an LP64D process. |
| [s390x](#s390x) | `s390x` | Use a native reference for big-endian comparisons. |

For native x86-64 results see the [Ubuntu replay study](perf-ubuntu-replay.md).
To measure CPU and memory use see [Benchmark perf replay](perf-benchmark.md).

For x86-64 samples in a mold PLT entry, perf can read the original
indirect jump from the executable even when glibc rewrote the live
entry to a direct jump (`JMP rel32` or, with APX, `JMPABS`). Reunwind
recognizes both forms, including canonical entries that begin with
`ENDBR64`. It also recognizes mold's 16-byte `.plt.got` stubs. A replay can therefore recover a caller that
pinned libunwind misses
([`x86-64-mold-plt`](deviations.md#x86-64-mold-plt-amd64-psabi-52)).
To check the rewritten instruction itself, inspect the live process.

## Prepare the recording and reference

1. On the recording system, collect user stacks with
   `perf record --call-graph dwarf -- ./workload`. Keep the executable,
   shared libraries and separate debug files at their recorded paths under
   a common directory. Pass that directory as the symbol root (`--symfs`).
2. On the x86-64 host, run `git submodule update --init vendor/libunwind`
   from the reunwind checkout. For a foreign reference, build the pinned
   libunwind with Meson's `host_machine` set to x86-64 Linux, an x86-64
   compiler and `target_machine` set to the recorded architecture. The
   s390x example uses a separate reference executable instead.
3. Choose the appropriate Linux source tree below. Run the host commands
   from the reunwind repository root. Replace the sample paths and
   adjust `target/` if you set `CARGO_TARGET_DIR`.

[verify-remote.sh](../scripts/verify-remote.sh) builds the x86-64 libraries,
stages the target backend and runs its callback and export checks.
[diff-remote-perf.sh](../scripts/diff-remote-perf.sh) verifies which library
the loader selected, then compares `perf script` and `perf report` output
for each recording. You can pass several recordings after the symbol root.
The script prints differences and exits unsuccessfully on a mismatch or
when both implementations produce empty callchains.

## x86-64 frame-pointer controls

With a libunwind-enabled perf, Linux 6.19 or newer and permission to sample
`cpu-clock:u`, run the control once for each library directory.

```sh
./scripts/verify-perf-fp.sh /tmp/perf-reunwind-build/perf target/abi-stage/lib
./scripts/verify-perf-fp.sh /tmp/perf-reunwind-build/perf target/libunwind-ref-debug-frame/src
```

The script compiles [perf_fp.c](../tests/perf/perf_fp.c) with frame pointers,
asynchronous unwind tables and sibling calls disabled. It records the
same binary separately with `--call-graph dwarf`, `fp` and `fp,defer`.
Only DWARF replay uses the selected unwinder. The two kernel walks are
independent controls. The deferred recording must contain
`PERF_RECORD_CALLCHAIN_DEFERRED` events. Every mode must sample `leaf`
and recover `leaf → middle → outer → main` for every such sample.
The script compares names because the return PCs can differ.

For a guest without a compiler, pass the path to a prebuilt workload as
the third argument. Compile with `-O2 -fno-omit-frame-pointer
-fno-optimize-sibling-calls -fasynchronous-unwind-tables` and keep the
symbols.

## Pending uretprobes

While a uretprobe is pending, the return address on the stack is that of
the kernel's `[uprobes]` trampoline. perf copies the stack as it is, so a
DWARF callchain [ends there](deviations.md#step-into-unmapped-code-unw_step-man-page).
On Linux 6.18, all 936 samples of the `uretprobe` scenario of
`uprobe-workload` have `spin`, `uprobe_mid` and the trampoline, as with
libdw. The kernel restores the original address for `--call-graph fp`.
There, a build with frame pointers unwinds to `_start`.

## Containers

[verify-perf-container.sh](../scripts/verify-perf-container.sh) records
programs in Docker containers with `--call-graph dwarf` and checks every
callchain. As root, with Docker and `musl-gcc`:

```sh
scripts/verify-perf-container.sh "$perf" "$PWD/target/abi-stage/lib" "$pinned"
```

`$pinned` is optional and names a directory with the pinned libraries, which
must give the same callchains. The script covers:

- perf on the host, attached to two containers that have different builds of
  a program and its library at the same paths. The recording is replayed
  while they run, after they are removed, and with `--symfs` from an exported
  file system.
- the same recording with the library missing, and with the other container's
  files. The callers up to the library must be right and no frame may come
  from the other build. perf compares build IDs and then leaves the frames in
  the library without a name.
- perf inside the container, and its recording replayed on the host.
- `perf record -a --cgroup` of one container whose workers fork and exec.
- an Alpine container, with a shared library and with a signal handler.

perf in a container needs `CAP_PERFMON` and a seccomp profile that allows
`perf_event_open`. Without `CAP_IPC_LOCK` its ring buffers can fail to map,
because their size counts against a limit that all of root's processes share.
Alpine's musl has call frame information for only a few functions, so a walk that
passes through another libc function, such as `raise`, ends there.

On December 27, 2026 all checks passed with perf 7.3, Ubuntu 24.04 and
Alpine 3.22 containers, and the callchains were the same as those of
libunwind (commit `7980a47f`).

CI does not run this script. It runs
[verify-container-replay.sh](../scripts/verify-container-replay.sh), which needs
no perf: a small C program samples a container and replays the samples with the
right files, without the library and with another build of it. CI also builds
perf from Linux 7.3 for `verify-perf-fp.sh`.

## AArch64

Capture DWARF samples on an AArch64 kernel. The AArch64 verification
and comparison scripts below wrap the common scripts with `aarch64`.
With `abidw`, the ABI check compares the SONAME and defined symbols
with the remote subset of the upstream native AArch64 baseline.

The weekly job builds perf with the flags below on both machines. It
records [perf_fp.c](../tests/perf/perf_fp.c) with `-e cycles:u --delay 25`
to sample VG and skip loader startup. The workload spins for 250 ms of
user CPU time. It checks `getrusage` to avoid sampling the AArch64 vDSO,
which the x86-64 host cannot supply. Copy the executable and libraries
under their resolved paths in the symbol tree to match perf's MMAP records.

Build `perf` against the staged headers and libraries. The extra flags are
for Linux checkouts where the build probe defines `HAVE_LIBUNWIND_AARCH64_SUPPORT`
and the arm64 backend checks `HAVE_LIBUNWIND_ARM64_SUPPORT`. The foreign
backend supports `.eh_frame` via the remote table interface. Upstream's
foreign build omits the native `.debug_frame` discovery entry point.

```sh
./scripts/verify-aarch64-remote.sh
stage="$PWD/target/aarch64-remote-stage"
mkdir -p /tmp/perf-reunwind-aarch64
make -C ../linux/tools/perf O=/tmp/perf-reunwind-aarch64 LIBUNWIND=1 \
    LIBUNWIND_DIR="$stage" \
    EXTRA_CFLAGS='-DHAVE_LIBUNWIND_ARM64_SUPPORT -DNO_LIBUNWIND_DEBUG_FRAME_ARM64'
./scripts/diff-aarch64-perf.sh /tmp/perf-reunwind-aarch64/perf "$stage/lib" \
    /path/to/upstream-remote/lib /path/to/guest-root /path/to/arm64.perf.data
```

### Vector length

CFI can use VG, the vector length, for the CFA of a function with SVE
registers on its stack. perf samples VG only with a hardware counter, for
example `-e cycles:u`, on a machine with SVE. In other recordings, the
callchain [ends at the frame that needs VG](deviations.md#step-without-sampled-register-unw_step-man-page).

`edge-aarch64-sme` in `perf-backtrace-test-progs` changes the length
between frames. Build it with Clang 20, since Clang 18 does not describe
the saved VG. Clang 20 also needs `-mllvm -aarch64-stack-hazard-size=0`.
Otherwise SP can be in a stack page that the program has not touched yet,
and perf records an empty stack. We recorded it on Linux 7.3 in the
`aarch64-max` guest of [`qemu-vm.sh`](native-targets.md#emulated-machines),
with a streaming vector length of 64 bytes and an ordinary one of 16. All
634 samples unwound as `spin < sme_switch < sme_sve_frame < _start`. Pinned
libunwind stops at `spin`.

## Armv7

`./scripts/verify-remote.sh arm` builds and stages an x86-64 ELF
`libunwind-arm.so.11` in `target/arm-remote-stage/lib`. The C fixture covers
32-bit callback words, four-byte cursor alignment, DWARF and EHABI stepping,
and Linux signal frames. A separate C fixture checks reads from DWARF-saved
VFP registers and the register or memory locations that hold them.
DWARF-saved slots and split locations are read-only through this ABI.

For DWARF replay, use a perf build that passes `.eh_frame_hdr` tables
to its Arm backend. EHABI recordings also need perf to forward
file-backed `.ARM.exidx`, clear the Thumb bit for table lookup and
preserve the exact instruction address across a signal restorer.

```sh
./scripts/verify-remote.sh arm
stage="$PWD/target/arm-remote-stage"
mkdir -p /tmp/perf-reunwind-arm
make -C ../linux/tools/perf O=/tmp/perf-reunwind-arm LIBUNWIND=1 LIBUNWIND_DIR="$stage"
./scripts/diff-remote-perf.sh arm /tmp/perf-reunwind-arm/perf "$stage/lib" \
    /path/to/upstream-remote/lib /path/to/guest-root /path/to/armhf.perf.data
```

In December 2026 we recorded the workloads of `perf-backtrace-test-progs`
on an Armv7 VM with Linux 6.8. All six scenarios of `edge-armhf-ehabi`
unwound from `spin` to `_start`. Pinned libunwind gives the same frames
and repeats `_start`. In `edge-armhf`, `arm_vfp_lr` keeps LR in S0, which
perf does not sample, so the callchain
[ends at that frame](deviations.md#step-without-fp-registers-unw_step-man-page).

Clients that supply `.ARM.exidx` can use `unw_get_proc_info_in_range` or
`_Uarm_search_unwind_table`. For DWARF fixture replay, retain the mapping
that contains the unwind table. For example, link Clang fixtures with
`-fdwarf-exceptions -funwind-tables -Wl,--eh-frame-hdr,--no-rosegment`.
The pinned foreign reference stops early on these DWARF-only callchains.
See [documented deviations](deviations.md#arm-remote-dwarf-step-dwarf-5-64).

### Arm and Thumb signal replay

Use the EHABI build and the `stage` directory from the Armv7 example.
The signal replay fixture interrupts a one-instruction loop. The handler
checks the PC in the kernel ucontext. Build both instruction-set variants
on the host with an Arm GNU/Linux sysroot and Clang/LLD.

```bash
cc=(clang --target=arm-linux-gnueabihf -fuse-ld=lld -march=armv7-a -marm
    -mfpu=vfpv3-d16 -nostdlib -static -Wl,--no-rosegment)
"${cc[@]}" tests/perf/arm_ehabi_signal.S -o probe-arm
"${cc[@]}" -DTHUMB_INTERRUPTED tests/perf/arm_ehabi_signal.S -o probe-thumb
```

Copy the binaries to `/probe-arm` and `/probe-thumb` on Armv7 Linux. Record
both and keep the same binaries at those paths under the replay guest root.

```sh
for isa in arm thumb; do
    perf record -e cpu-clock:u -c 1000000 --call-graph dwarf,8192 \
        -o "$isa.data" -- "/probe-$isa" || exit 1
done
```

On x86-64, compare every callchain and the full report against the pinned
backend. The fixture check also requires samples on both sides of signal
delivery, the exact restorer and interrupted addresses, and the final `_start`.

```sh
./scripts/verify-arm-ehabi-perf.sh /tmp/perf-reunwind-arm/perf "$stage/lib" \
    /path/to/upstream-remote/lib /path/to/guest-root arm.data thumb.data
```

A separate static glibc recording reached a terminal `EXIDX_CANTUNWIND`
entry. In 236 of its 240 samples, pinned libunwind reported the final
frame twice with unchanged PC and SP. All preceding frames matched.
See [the terminal-frame deviation](deviations.md#arm-cantunwind-same-frame-unw_step-man-page).

## i386

`./scripts/verify-remote.sh x86` stages the i386 backend in
`target/x86-remote-stage/lib`. The C fixture checks four-byte callback words
and cursor alignment, DWARF stepping, frame-pointer fallback, and the
by-value floating-point register union.

Use a pinned Meson reference with an x86-64 Linux `host_machine` and an
`x86` Linux `target_machine`. Configure it with `-Ddebug_frame=disabled`
and `-Dc_args=-DSYS_sigreturn=119` (the i386 syscall number from the
i686 headers). Perf must select the i386 backend once an ELF mapping
identifies an i386 process in a recording from an x86-64 host. The
foreign i386 backend reads `.eh_frame` through the remote table interface.
With GCC 15, the perf build needed
`EXTRA_CFLAGS='-Wno-error=int-conversion -Wno-error=incompatible-pointer-types'`.

```sh
./scripts/verify-remote.sh x86
stage="$PWD/target/x86-remote-stage"
mkdir -p /tmp/perf-reunwind-i386
make -C ../linux/tools/perf O=/tmp/perf-reunwind-i386 LIBUNWIND=1 LIBUNWIND_DIR="$stage"
./scripts/diff-remote-perf.sh x86 /tmp/perf-reunwind-i386/perf "$stage/lib" \
    /path/to/upstream-remote/lib /path/to/guest-root /path/to/i386.perf.data
```

In December 2026, seven `elf32-check` recordings replayed with a matching
symbol tree. Pinned libunwind matched reunwind on three recordings and
returned fewer frames on the other four.

## LoongArch64

On x86-64, `./scripts/verify-remote.sh loongarch64` stages
`libunwind-loongarch64.so.11` and checks its 34 exports and callback ABI.
Host perf must enable the LoongArch64 cursor and DWARF table lookup when
its feature probe succeeds. For the pinned libunwind comparison,
use an x86-64 Linux Meson `host_machine` and a LoongArch64 Linux
`target_machine`.

Record on LoongArch64 with
`perf record -e cpu-clock:u --call-graph dwarf,8192 -- ./workload`.
Then replay the recording on the host.

```sh
./scripts/verify-remote.sh loongarch64
stage="$PWD/target/loongarch64-remote-stage"
mkdir -p /tmp/perf-reunwind-loongarch64
make -C ../linux/tools/perf O=/tmp/perf-reunwind-loongarch64 LIBUNWIND=1 LIBUNWIND_DIR="$stage"
./scripts/diff-remote-perf.sh loongarch64 /tmp/perf-reunwind-loongarch64/perf "$stage/lib" \
    /path/to/upstream-remote/lib /path/to/guest-root /path/to/perf.data
```

Both `perf script` and `perf report` matched libunwind on recordings
from a LoongArch64 Linux guest running a static C executable and a dynamically
linked pthread workload.

## RV64

`./scripts/verify-remote.sh riscv` stages the RV64 LP64D remote backend at
`target/riscv-remote-stage/lib/libunwind-riscv.so.11`, checks its exports
against the RV64 ABI baseline, and runs an x86-64 C callback fixture.
Capture DWARF samples with an RV64 kernel. The foreign perf backend
reads `.eh_frame` through the remote table interface.

```sh
./scripts/verify-remote.sh riscv
stage="$PWD/target/riscv-remote-stage"
mkdir -p /tmp/perf-reunwind-riscv
make -C ../linux/tools/perf O=/tmp/perf-reunwind-riscv LIBUNWIND=1 LIBUNWIND_DIR="$stage"
./scripts/diff-remote-perf.sh riscv /tmp/perf-reunwind-riscv/perf "$stage/lib" \
    /path/to/upstream-remote/lib /path/to/guest-root /path/to/rv64.perf.data
```

## PPC64

On x86-64 Linux, `./scripts/verify-remote.sh ppc64` stages
`target/ppc64-remote-stage`, checks 35 exports against both pinned ABI
baselines and walks DWARF and back-chain frames in both byte orders.
The [reference check](native-targets.md#ppc64-reference-walks) runs the
common cases under QEMU.

To exercise perf without PowerPC hardware, install `gcc-powerpc64le-linux-gnu`
and initialize `vendor/perf-backtrace-test-progs`. Build a separate perf
executable so the x86-64 reference comparisons can still run without the
PPC64 library.

```sh
./scripts/verify-remote.sh ppc64
stage="$PWD/target/ppc64-remote-stage"
mkdir -p target/perf-ppc64
make -C ../linux/tools/perf O="$PWD/target/perf-ppc64" LIBUNWIND=1 \
    LIBUNWIND_DIR="$stage" EXTRA_CFLAGS=-Wno-error=int-conversion
./scripts/verify-ppc64-perf.py target/perf-ppc64/perf "$stage/lib"
```

The script compiles `src/ppc64le/edge.S` and `src/ppc64le/savegpr.S`.
Each synthetic sample has an empty recorded callchain. The first workload
checks `spin → ppc_backchain → ppc_entry → _start` and samples both TOC
setup instructions at the global entry of `ppc_entry` and the first
instruction at its local entry. All three must reach `_start`.
Before the first DWARF row, the [ELFv2 fallback](deviations.md#ppc64-global-entry-sysv-powerpc64-elfv2-2321)
uses the live LR only when the two instructions match the ABI sequence
and r12 identifies the global entry. This also applies to big-endian ELFv2.

The second workload samples `spin` and each instruction of `_savegpr0_29` and `_restgpr0_29`.
The save helper must return through `ppc_save_frame`. The restore helper
must return directly to `ppc_save_loop` after the frame is released.
When CFI is absent, the backend recognizes the standard GPR, FPR and
vector save and restore helpers in either byte order. The [pinned comparison](deviations.md#ppc64-gpr-helpers-sysv-powerpc64-elfv2-2331)
checks the callers lost by following the back chain inside these helpers.

The script also builds the pinned `src/c/libwork.c` as a shared library and
samples each instruction of the linker-generated `lib_inner` PLT stub.
On PPC64LE it tests both lazy and immediate binding with RELRO. When
GNU ld places the slot beyond the reach of a single load, the stub
uses `addis` and `ld` to load the function address in two instructions.
The [linkage check](deviations.md#ppc64-linkage-sysv-powerpc64-elfv1-3511)
requires the call target and matching TOC restore at the return address.
It recovers `lib_outer` with the live LR and unchanged stack pointer.
At an indirect call it checks CTR against the sampled entry, allowing
one unconditional tail branch such as `frame_dummy → register_tm_clones`.
When r12 and CTR agree on an ELFv2 global entry, it can also follow
that branch after TOC setup or recognize the early return test in
`__do_global_dtors_aux` before the stack changes.

Include `libunwind-ppc64.h` directly for a foreign target. The staging
script adapts the pinned header's target guard and hides native context
capture on x86-64. Pass host-order integers through the memory accessor.
Zero byte order selects little-endian on this host. Pass `BIG_ENDIAN`
for big-endian instruction and stack data. Perf uses instruction addresses
for both ELFv1 and ELFv2. The separate `_Uppc64_get_func_addr` interface
assumes a big-endian function pointer refers to an ELFv1 descriptor.

After a DWARF step or `unw_apply_reg_state`, `unw_get_reg` can read
the recovered LR from its register or stack slot. The next ordinary
frame needs its own rule to return through LR. `unw_get_save_loc` reports
`UNW_SLT_NONE` for LR and the spill address for a saved r31. On both byte
orders, [libunwind leaves the location type unchanged](deviations.md#ppc64-save-loc-libunwind-man-page)
for these queries.

This initial backend handles scalar DWARF saves, the ABI back chain and
Linux signal frames. A sample can land on the vDSO's call to the handler
or on any of the three return instructions. The
[signal step](deviations.md#ppc64-sigtramp-dwarf-5-644) reads the saved
context directly and accounts for the stack adjustment after the handler.
Native unwinding, companion libraries and vector saves remain open. The PLT
check covers GNU ld stubs that save r2 and branch through r12 and CTR.
The separate `unw_is_plt_entry` query recognizes all four instructions
of the short little-endian ELFv2 stub without requiring a sampled LR.
As in libunwind, the query returns zero for the longer `addis` form and
on big-endian targets even where a step through the stub succeeds.

### PPC64 replay after exec

Linux v7.3 perf copies the parent's mappings at fork and can keep them
after the child calls `execve`. When the same DSO loads at a higher
address, perf can choose the parent's lower address as the base for
`.eh_frame_hdr`. This affects the vDSO, libc and the dynamic loader.
Even the correct vDSO image then gives the unwinder the wrong addresses.

The [exec mapping patch](../tests/perf/ppc64-exec-maps.patch) drops the
old user mappings on `PERF_RECORD_MISC_COMM_EXEC`. Apply it to the
disposable Linux tree used to build **both** replay tools. The pinned
libunwind stays unchanged. Pass `--check-exec` to the synthetic test to
map the same image twice across exec. A subsequent plain thread rename
must preserve the new mapping. Without the patch the walk skips
`loader_call` in both byte orders.

On the x86-64 host also apply the
[PPC64 replay patch](../tests/perf/ppc64-cross-endian.patch) for **both**
byte orders. When the first mapping is `[stack]`, Linux v7.3 perf can
choose the host architecture from `/proc/<pid>/exe` before it opens any
recorded ELF image. The patch uses the recording's architecture instead.
`--check-exec` maps the stack first and uses the running verifier's PID
to exercise this collision.

### PPC64LE guest recordings

Use the staged libraries above. On Ubuntu install
`qemu-system-ppc`, `g++-powerpc64le-linux-gnu`, `cpio`, `kmod`, `zstd`,
`curl`, `xz-utils`, `meson`, `ninja-build`, `bison`, `flex` and `pkg-config`.
Use the same Linux source tree for both perf executables. The guest kernel
can be a different version. The default is Ubuntu 24.04's generic kernel.

```sh
build=$(mktemp -d)
linux="$build/linux"
git clone --depth 1 --branch v7.3 https://github.com/torvalds/linux "$linux"
git -C "$linux" apply --whitespace=error "$PWD/tests/perf/ppc64-exec-maps.patch"
./scripts/qemu-vm.sh prepare ppc64le
./scripts/build-ppc64-perf.sh "$linux"

git -C "$linux" apply --whitespace=error "$PWD/tests/perf/ppc64-cross-endian.patch"
mkdir "$build/perf"
make -C "$linux/tools/perf" O="$build/perf" -j"$(nproc)" LIBUNWIND=1 \
    LIBUNWIND_DIR="$stage" EXTRA_CFLAGS=-Wno-error=int-conversion
./scripts/verify-ppc64-perf.py --check-exec "$build/perf/perf" "$stage/lib"
./scripts/verify-ppc64-vm.py "$build/perf/perf" "$stage/lib" \
    "${QEMU_VM_DIR:-target/qemu-vm}/ppc64le/perf"
```

The verifier boots the [guest](native-targets.md#emulated-machines), records
both assembly workloads and the [vDSO workload](#ppc64-vdso-replay) with
`cpu-clock:u` and DWARF stack sampling, and replays each file twice.
The guest uses pinned native libunwind. The host uses the PPC64 remote
backend. The test selects samples from raw IPs and requires every leaf
in the `ppc_local` and `ppc_savegpr` scenarios. If periodic sampling misses
a leaf, the verifier makes up to three recordings. It checks exact remote
symbol chains and compares instruction addresses with native replay.
A mismatched chain fails immediately.

For `_restgpr0_29`, native perf can print a timestamp with no frames.
The test counts these separately and still requires the remote chain
`_restgpr0_29 → ppc_save_loop → _start`. The synthetic test also covers
instruction offsets that QEMU may never sample. The guest stops on exit.
The executables and `edge.data` and `savegpr.data` remain in the guest
perf directory under `recordings/`. Keep the executables at their recorded
paths for further replay.

### Big-endian PPC64 guest recordings

The [big-endian guest](native-targets.md#ppc64-reference-walks) requires a
kernel source tree. Use the QEMU and build tools above with
`g++-powerpc64-linux-gnu`, `bc`, `libelf-dev`, `libdw-dev`, `liblzma-dev`
and `libssl-dev`. Initialize both `vendor/libunwind` and
`vendor/perf-backtrace-test-progs`.

Stock Linux v7.3 perf on x86-64 can select the host address space before
opening the first PPC64 executable. It passes zero for byte order and
reads the `.eh_frame_hdr` count and DSO words in host order. The
[test patch](../tests/perf/ppc64-cross-endian.patch) selects the recorded
PPC64 architecture and byte order and converts these fields. Perf already
swaps the 64-bit registers and stack words in `PERF_RECORD_SAMPLE`.
Build the guest recorder and native reference with the exec mapping fix
first. Apply the cross-endian patch **only to the host build**.

```sh
./scripts/verify-remote.sh ppc64
stage="$PWD/target/ppc64-remote-stage"
build=$(mktemp -d)
linux="$build/linux"
git clone --depth 1 --branch v7.3 https://github.com/torvalds/linux "$linux"
KERNEL_SOURCE="$linux" ./scripts/qemu-vm.sh prepare ppc64
git -C "$linux" apply --whitespace=error "$PWD/tests/perf/ppc64-exec-maps.patch"
./scripts/build-ppc64-perf.sh "$linux" ppc64

git -C "$linux" apply --whitespace=error "$PWD/tests/perf/ppc64-cross-endian.patch"
mkdir "$build/perf"
make -C "$linux/tools/perf" O="$build/perf" -j"$(nproc)" \
    LIBUNWIND=1 LIBUNWIND_DIR="$stage" NO_LIBBPF=1 BUILD_BPF_SKEL=0 \
    NO_LIBTRACEEVENT=1 NO_LIBPYTHON=1 NO_LIBPERL=1 NO_JEVENTS=1 \
    EXTRA_CFLAGS=-Wno-error=int-conversion WERROR=0
./scripts/verify-ppc64-perf.py --check-exec --arch ppc64 "$build/perf/perf" "$stage/lib"
./scripts/verify-ppc64-vm.py --arch ppc64 "$build/perf/perf" "$stage/lib" \
    "${QEMU_VM_DIR:-target/qemu-vm}/ppc64/perf"
```

The verifier checks the guest's `uname -m` and runs the two freestanding
assembly workloads as big-endian ELFv2. It builds the
[vDSO workload](#ppc64-vdso-replay), the pinned `c_shlib` workload and
`libwork.so` with ELFv1 function descriptors. For each sample in
`spin`, the symbol, DSO and instruction address must match native
replay through `spin → shlib_cb → lib_inner → lib_outer → scenario_shlib → main`.
The `c_shlib` comparison stops at `main` because libc startup frames vary
by sysroot.
Keep `workload` and `libwork.so` next to `workload.data` under `recordings/`.

### PPC64 vDSO replay

The kernel supplies the vDSO at runtime. The guest's `[vdso]` MMAP2 event
has no file build ID, so host perf can substitute its own x86-64 vDSO.
This can leave an empty call chain even when all the stack bytes are
available. Both guest verifiers use `perf record --no-buildid-mmap --buildid-all`
to write the build-ID table and cache the guest images in `recordings/.debug`.
Keep that directory with the recordings, including its symlinks.

Both guests record one round of the pinned `src/c/corner.c` with
`libplugin-a.so`. Its `scenario_vdso` loop must yield samples with
`__kernel_clock_gettime → clock_gettime → scenario_vdso → main`.
This exercises the vDSO even if sampling misses `__kernel_getrandom`
during libc startup. Private helper names can vary by kernel.

The verifier selects samples by the `[vdso]` mapping before unwinding.
Every sampled `__kernel_clock_gettime` in this workload must have that mapping.
Each chain must leave the vDSO and match native replay at every frame,
including the sampled IP. Both passes use `--no-inline` to compare physical
frames without needing `addr2line` in the guest.

For example, replay the big-endian recording with the patched host perf
from the previous section. Pass the recordings directory as the symbol
root to `diff-remote-perf.sh` too. Perf looks in `<symfs>/.debug` when
`--symfs` is set, even for `--symfs /`. For PPC64 the script passes
`--no-inline` to both `perf script` and `perf report` on each side.

```sh
out="${QEMU_VM_DIR:-target/qemu-vm}/ppc64/perf/recordings"
LD_LIBRARY_PATH="$stage/lib" "$build/perf/perf" --buildid-dir "$out/.debug" \
    script --no-inline --unwind-style=libunwind -i "$out/corner.data"
```

For a recording made with `--no-buildid`, run
`perf inject -b -i old.data -o with-ids.data` inside the original guest
with the same kernel and binaries. Replay the new file with the build-ID
cache from a verifier run on that guest. Injection alone does not save
the vDSO image.

### PPC64 loader samples

Linux perf records the user stack starting at r1. Frameless copy routines
in `ld64.so.1` and `ld64.so.2` save r31 at r1−8. A larger stack dump
extends the upper end of the sample and still misses this word. A function
that also saves FPRs keeps r31 below them, for example at r1−32 once its
epilogue has released the frame. If the caller
uses r31 as its frame pointer, the [red zone fallback](deviations.md#ppc64-red-zone-cfa-sysv-powerpc64-elfv1-3513)
reads the back chain at r1. It checks the alignment and minimum frame
size, then subtracts the fixed frame size to recover r31. This also works
after a dynamic stack allocation. The DWARF row still locates the saved
LR at CFA+16 and restores the other registers. A readable spill takes
precedence. An explicit accessor stop leaves the step retriable.

In `ld64.so.2`, a wrapper can save LR and allocate 48 bytes while leaving
r31 unchanged. After the wrapper unwinds, the original spill lies 56 bytes
below the current r1. The cursor tracks that spill through r1-based DWARF
rows that preserve r31. When a later row needs r31, the cursor reads the
back chain at the current r1. An explicit new save ends this tracking even
if it names the same address.

Whole-file comparisons with `diff-remote-perf.sh` can show additional
frames in reunwind. Pinned native libunwind can lose the entire loader
chain when r1−8 is unavailable, or skip a caller in a linkage stub.
The [PPC64 C fixture](../tests/c-abi/test_ppc64_remote.c) checks both
behaviours against the native reference and repeats the loader walk
with the missing word supplied.

The synthetic perf test builds [a small loader example](../tests/perf/ppc64_red_zone.S)
in both byte orders. It expects `loader_leaf → loader_call → _start` for
the direct call and `loader_leaf → loader_wrapper → loader_call → _start`
through a 48-byte wrapper. A cyclic back chain or a malformed wrapper row
that claims a fresh r31 save at the leaf's spill address must stop the
walk at `loader_call` and keep all known frames.

## s390x

On x86-64, `./scripts/verify-remote.sh s390x` checks the 34 foreign exports
and walks a big-endian stack through the public callbacks. An `access_mem`
callback must translate eight target bytes into a host-order `unw_word_t`.
Perf must read samples and DSOs in the target byte order.

To reproduce the comparison, record an s390x workload built with DWARF
unwind tables. Link a static executable with `-Wl,--eh-frame-hdr`. Check the sections with `readelf -WS`. Keep the executable and any DSOs
under the recording's paths in the symfs.

```sh
# On s390x Linux
perf record -e cpu-clock:u -F 49 --call-graph dwarf,8192 -o perf.data -- ./workload
```

On the x86-64 host, replay the same recording.

```sh
./scripts/verify-remote.sh s390x
stage="$PWD/target/s390x-remote-stage"
mkdir -p /tmp/perf-reunwind-s390x
make -C ../linux/tools/perf O=/tmp/perf-reunwind-s390x LIBUNWIND=1 LIBUNWIND_DIR="$stage"
./scripts/diff-remote-perf.sh s390x /tmp/perf-reunwind-s390x/perf "$stage/lib" \
    --reference-perf /path/to/native-perf-wrapper /path/to/symfs /path/to/perf.data
```

The wrapper forwards its arguments to an s390x build of the same version
of `perf` linked to pinned native libunwind. For example, it can use
`exec qemu-s390x -L "$sysroot" -E LD_LIBRARY_PATH="$native_libdir" "$native_perf" "$@"`.
Both replay processes need access to the recording and symfs at the supplied paths.

In a full-system QEMU guest running Linux 6.12.121, all 91 samples of
the indexed workload unwound from `capture_leaf` to `_start` through seven
frames. On x86-64, reunwind matched the native pinned `perf script`
output including IPs and symbol offsets, and the `perf report` call graph.
The x86-64 build of pinned s390x libunwind produced empty callchains on
the indexed recording. See [the cross-endian table deviation](deviations.md#s390x-cross-endian-table-unw_create_addr_space-man-page).

On a VM with Linux 6.8, `edge-s390x-frames` interrupts a loop with a legacy
(`svc 119`) and an RT (`svc 173`) signal restorer. All 3,981 samples of
these handlers unwound through the trampoline to `_start`. The 850 samples
in `s390x_packed`, which has no CFI,
[end at that frame](intended-behaviour.md#s390x-walks-end-at-a-frame-without-unwind-information).

The [standalone C reproducer](../tests/c-abi/repro_s390x_remote_table.c)
exercises the same table lookup with 48 bytes of big-endian data and one
memory callback. At upstream commit `9bec6eeab947`, the native s390x build
returns the expected range `[0x1000, 0x1010)` and the x86-64-hosted s390x
build returns `-UNW_ENOINFO`. Both reunwind builds return the expected
range. Build and run commands are in the source file.
