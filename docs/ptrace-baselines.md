<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Linux ptrace baselines

These measurements describe the pinned upstream C libraries at `9bec6eea`.
The [stopped-child fixture](../tests/c-abi/test_ptrace.c) checks three
frames, a saved register and a second stop after resume. The syscall counts
and timings below depend on the kernel, toolchain and fixture.

Run [the baseline script](../scripts/verify-ptrace-baseline.sh) from the
repository root on the target Linux system. It builds the reference with
Meson and Ninja and traces the parent with strace. You need a C compiler
and permission to trace a child process.

```sh
git submodule update --init vendor/libunwind
./scripts/verify-ptrace-baseline.sh
```

| Target | Optional experiment |
| --- | --- |
| [x86-64](#x86-64) | [Mapping lookup](#mapping-and-build-id-lookup) with `--procmaps` or [batched reads](#memory-read-batching) with `--batch` |
| [AArch64](#aarch64) | [Register snapshots](#register-snapshots) with `--regsets` |
| [RV64](#rv64), [Armv7](#armv7), [i386](#i386), [s390x](#s390x) | Run the standard fixture. |
| [LoongArch64](#loongarch64) | Supply kernel registers with `--assisted` to isolate the pinned SP and PC mismatch. |

## x86-64

The parent trace is in
`${CARGO_TARGET_DIR:-target}/ptrace-baseline/parent.strace`.

The child requests `PTRACE_TRACEME` and stops at a breakpoint. The parent
waits for the stop, creates a `_UPT` handle for the child, and initializes
a remote cursor with `_UPT_accessors`. Two uncached steps must recover the
exact return PCs and the caller's saved R12. Stack offsets are relative to
the first stop.

| Frame | PC | SP offset | R12 |
| --- | --- | ---: | ---: |
| Leaf | First breakpoint's successor | 0 | `0x3333` |
| Middle | Return address from leaf | +16 | `0x2222` |
| Outer | Return address from middle | +32 | `0x1111` |

The parent explicitly calls `_UPT_resume` on the stopped cursor. The child
continues to a second breakpoint, where the parent verifies its PC, destroys
the handle, detaches with `PTRACE_DETACH`, and reaps a normal exit. The
caller owns attachment, waiting, and detachment. [libunwind-ptrace(3)](../vendor/libunwind/doc/libunwind-ptrace.tex)

With pin `9bec6eea`, GCC 13.3 and Linux `7.0.0-44-generic`, the parent made
143 successful eight-byte `process_vm_readv` calls to 18 distinct addresses.
It fetched the 216-byte `NT_PRSTATUS` register set seven times, opened
`/proc/<pid>/maps` once, and opened the executable through `/proc/<pid>/root`.
The trace also contained three `wait4` calls and one each of
`PTRACE_SETOPTIONS`, `PTRACE_CONT`, and `PTRACE_DETACH`. These counts cover
the whole fixture, including its explicit register and stack-word checks.

### Mapping and build-ID lookup

Run `./scripts/verify-ptrace-baseline.sh --procmaps` with elfutils libdw
and libelf development headers installed. Both lookup paths checked the
executable mapping, file offset, pathname and build ID while the pinned
backend recovered the same three frames. The timings isolate one lookup,
including opening and closing the maps file.

On Linux 7.0.0-44-generic, `PROCMAP_QUERY` took three syscalls and
averaged 5.7 µs. Parsing maps and opening the ELF through the child's
root took ten syscalls and averaged 19.8 µs over 500 alternating pairs.
Linux 6.11 introduced the ioctl. A Linux 6.6.142 QEMU guest returned
`ENOTTY` for the ioctl. In that case the fixture checks the text fallback,
reports the skipped ioctl comparison and exits with status 77.
[Linux UAPI change](https://github.com/torvalds/linux/commit/ed5d583a88a9)

The Rust tracer also checks the identity of each file it opens against
the tracee's device and inode. It queries its own mapping without a
pathname or build ID, falling back to the text reader if the ioctl fails.
This compares two kernel mapping identities even on filesystems where
`fstat` would report a different device.

On x86-64, `verify-ptrace-native.sh` exercises a full walk through 16
distinct DSOs. To time it with 200 DSOs loaded, use Bash after verification.

```bash
out="${CARGO_TARGET_DIR:-target}/ptrace-native/x86_64"
frames=$(mktemp -d)
for i in {001..200}; do cp "$out/frame.so" "$frames/$i.so"; done
PTRACE_WALKS=30 LD_LIBRARY_PATH="$out/lib" "$out/walk-dsos" "$frames"/*.so
```

Each walk creates a fresh handle and checks every DSO return address.
With release libraries on Linux 7.0.0-44-generic the median of nine
alternating batches of 30 walks was 1.025 ms with a local text scan
and 0.979 ms with the ioctl. The benefit varies with the placement of
the tracer's file mappings. Forcing `ENOTTY` on all ioctls with strace
also completed the walk.

### Memory-read batching

Run `./scripts/verify-ptrace-baseline.sh --batch`. Two address spaces walk
the same stopped thread and check each PC, relative SP, and saved R12. Both
use `UNW_CACHE_NONE`. The experimental memory callback keeps four
256-byte read windows, clears them before each walk, and discards them
before the thread resumes. Both modes use libunwind for register
and procedure access.

| One three-frame walk | Pinned | Batched |
| --- | ---: | ---: |
| `process_vm_readv` calls | 151 | 4 |
| Distinct remote start addresses | 18 | 4 |
| Bytes returned | 1,208 | 1,024 |
| `NT_PRSTATUS` requests | 6 | 6 |
| Opens of the child's maps | 1 | 1 |
| Median elapsed time per walk | 279 µs | 10.8 µs |

The original fixture measured 143 word reads to 18 addresses. The table
compares both callbacks in the same experiment binary, where the pinned
walk made 151 word reads. A parent-only strace isolates one walk per mode.
A separate untraced run on Linux `7.0.0-44-generic` warmed up both modes,
alternated their order, and measured 11 pairs of 100 walks. The times
include cursor initialization and all frame checks.

At a page boundary the kernel returned 16 of the requested 256 bytes.
Both words in that prefix were readable. A word crossing into the unmapped
page and a word wholly inside it each returned `-UNW_EINVAL` in both modes.
If a batch cannot supply a whole word, the callback retries through the
pinned accessor. Injecting `ENOSYS` for every `process_vm_readv` call
exercised its `PTRACE_PEEKDATA` fallback through the full walk and resume.
Linux introduced `process_vm_readv` in 3.2. [process_vm_readv(2)](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)

### Aligned page experiment

The 16-DSO fixture walks a stopped child three times, with the normal
word callback, the four windows above, then one aligned 4 KiB page.
It clears both caches at each walk boundary. A cross-page word or
incomplete page read goes through `PTRACE_PEEKDATA`. The test checks
both paths across a page protected with `PROT_NONE`.

One parent-only trace on x86-64 Linux `7.0.0-56-generic` with GCC and
debug libraries gave the following counts. Code layout and stack
alignment affect the counts. Each walk read three register sets and
needed no peek fallback during the walk.

| Memory callback | Rust readv calls | libunwind readv calls | Bytes returned with Rust |
| --- | ---: | ---: | ---: |
| Normal word | 420 | 1,490 | 3,360 |
| Four 256-byte windows | 47 | 47 | 12,032 |
| One aligned 4 KiB page | 49 | 49 | 200,704 |

Run `./scripts/verify-ptrace-native.sh` first. The numbered markers
delimit each walk in the same order as the table. Use the pinned
library directory for `LD_LIBRARY_PATH` to repeat the comparison.

```bash
out="${CARGO_TARGET_DIR:-target}/ptrace-native/x86_64"
strace -qq -e trace=process_vm_readv,ptrace,write -E PTRACE_READ_TRACE=1 \
    -E LD_LIBRARY_PATH="$out/lib" -o "$out/reads.strace" \
    "$out/walk-dsos" "$out"/frame-{1..16}.so
```

The aligned page copied substantially more data and made two more
calls than the four windows. Keep both experiments in the tracer,
which knows the walk boundaries. The public handle cannot observe
a direct `PTRACE_CONT` and `waitpid` pair. The fixture reuses one
handle across that pair and verifies that the same stack address
changes from 17 to 29. Retaining a page across callbacks without an
explicit boundary would return stale data.

## AArch64

The script runs an unsigned fixture and a variant that signs LR with
`PACIASP` and marks it signed in DWARF. Their parent syscall traces are
`parent.strace` and `parent-pac.strace` under
`${CARGO_TARGET_DIR:-target}/ptrace-baseline/aarch64/`.

Both walks verify the exact leaf PC and both caller PCs. They recover X19
as `0x3333`, `0x2222`, and `0x1111` at stack offsets 0, 16, and 32.
The child sends itself `SIGTRAP` twice. After `_UPT_resume`, the parent
reads the second stop's kernel PC through `_UPT_access_reg` with
`UNW_AARCH64_PC`. The cursor uses `UNW_REG_IP` for the recovered frame IP.

The following counts cover the complete fixture with pinned libunwind
`9bec6eea` and GCC 13.3 in a full-system QEMU guest running AArch64 Linux
`6.18.67-0-virt`. Both CPU configurations recovered all three frames.

| QEMU CPU | Return-address CFI | Eight-byte `process_vm_readv` reads | `NT_PRSTATUS` requests | `NT_ARM_PAC_MASK` requests |
| --- | --- | ---: | ---: | --- |
| `max` (PAC enabled) | Unsigned | 145 | 6 | 0 |
| `max` (PAC enabled) | Signed | 149 | 6 | 2 succeeded |
| `cortex-a53` (no PAC) | Unsigned | 145 | 6 | 0 |
| `cortex-a53` (no PAC) | Signed | 149 | 6 | 2 returned `EINVAL` |

Each signed step requested the 16-byte PAC mask regset. On Cortex-A53 the
signing instructions act as hints, so the saved return addresses already
identify the callers when the kernel rejects the mask request. All four
runs read 21 distinct remote addresses and opened `/proc/<pid>/maps` once.

### Register snapshots

Run `./scripts/verify-ptrace-baseline.sh --regsets` on AArch64 to compare
a cold register snapshot with pinned access on the same stopped thread.
The Linux arm64 port exposed `NT_PRSTATUS` in 3.7. Linux 5.0 added
`NT_ARM_PAC_MASK`. [Initial arm64 regsets](https://github.com/torvalds/linux/blob/v3.7/arch/arm64/kernel/ptrace.c)
and [PAC regset introduction](https://github.com/torvalds/linux/commit/ec6e822d1a22).

| QEMU CPU and walk | GPR requests, pinned → cached | PAC requests, pinned → cached | Mean ms/walk, pinned → cached |
| --- | ---: | ---: | ---: |
| max, unsigned | 5 → 1 | 0 → 0 | 5.52 → 5.42 |
| max, signed | 5 → 1 | 2 → 1 | 5.85 → 5.78 |
| Cortex-A53, unsigned | 5 → 1 | 0 → 0 | 0.748 → 0.757 |
| Cortex-A53, signed | 5 → 1 | 2 → 1 | 0.768 → 0.747 |

Counts cover one three-frame walk. Times come from 100 untraced pairs in
alternating order on the same guest kernel. All PCs, SPs and X19 values
matched. The cached callback used a zero mask after the A53 returned
`EINVAL` and discarded both snapshots before resume.

## RV64

Run `./scripts/verify-ptrace-baseline.sh` on RV64 LP64D Linux to build the
pinned `libunwind-riscv` and ptrace libraries and trace a stopped child.
The parent's trace is in
`${CARGO_TARGET_DIR:-target}/ptrace-baseline/riscv64/parent.strace`.

The fixture checks the leaf PC immediately after `ecall` and both caller
return PCs. It recovers `s2` (x18) as `0x3333`, `0x2222`, and `0x1111`
at stack offsets 0, 16, and 32. After `_UPT_resume`, the parent checks
the second stop's PC before detaching and reaping the child.

Two full-system QEMU runs with Linux `6.18.67-0-lts`, GCC 13.3, and pin
`9bec6eea` gave the same counts. Each complete fixture issued four
`PTRACE_GETREGSET` requests, all for the 256-byte `NT_PRSTATUS` general
register set. It made 147 successful eight-byte `process_vm_readv` calls
to 22 distinct addresses, opened `/proc/<pid>/maps` once, and opened
the executable twice through `/proc/<pid>/root`.

## Armv7

Run `./scripts/verify-ptrace-baseline.sh` on armhf Linux. The stopped child
calls from Arm into Thumb and back into Arm. Using EHABI, the parent recovered
the exact three PCs, including the Thumb return address with bit zero set,
and R4 values `0x3333`, `0x2222`, and `0x1111` at SP offsets 0, 16, and 32.
It then resumed the child to its second stop and detached.

In a full-system Cortex-A15 QEMU guest running Linux `6.18.67-0-virt`,
pin `9bec6eea` made 27 four-byte `process_vm_readv` calls to 13 distinct
addresses, four `NT_PRSTATUS` requests, and one open of the child's maps.
The native verifier saves the parent trace under `ptrace-baseline/arm/`.

## i386

Run `./scripts/verify-ptrace-baseline.sh` on i386 Linux. A 32-bit tracer
and child running on the x86-64 kernel's IA32 compatibility ABI recovered
ESI as `0x3333`, `0x2222`, and `0x1111` at SP offsets 0, 16, and 32.
Both return PCs and the PC after the second breakpoint matched the labels.

On Linux `7.0.0-44-generic`, pin `9bec6eea` used seven `PTRACE_GETREGS`
calls, 165 four-byte `process_vm_readv` reads to 34 distinct addresses,
and one open of the child's maps. The native verifier saves the parent
trace under `ptrace-baseline/x86/`.

## s390x

Run `./scripts/verify-ptrace-baseline.sh` on s390x Linux. The fixture
saves the incoming SP in its ABI register-save slot and describes it in
DWARF. The walk recovered both return PCs and R6 values `0x3333`, `0x2222`,
and `0x1111` at SP offsets 0, 160, and 320. The second stop's PSW address
matched the resume label.

On big-endian Linux `6.12.121-0-lts` under full-system QEMU, pin
`9bec6eea` made seven `NT_PRSTATUS` requests and 164 eight-byte
`process_vm_readv` reads to 23 distinct addresses. The native verifier
saves the parent trace under `ptrace-baseline/s390x/`.

## LoongArch64

Run `./scripts/verify-ptrace-baseline.sh` on LoongArch64 LP64D Linux for
the strict register comparison. A mismatch fails the run. Pass
`--assisted` to measure the remaining callbacks using kernel registers.
In a full-system QEMU guest running Linux `6.18.67-0-lts`, the pinned
`9bec6eea` accessor returned an incorrect R3 (SP) despite a successful
360-byte `NT_PRSTATUS` request. Reading a word at that address returned
`-UNW_EINVAL`. The `process_vm_readv` call failed with `EFAULT` and
`PTRACE_PEEKDATA` with `EIO`. The unmodified backend could not walk the
stopped child.

The fixture compares both SP and PC with Linux's `user_pt_regs.regs[3]`
and `csr_era`. The pinned accessor also disagrees with `csr_era` at the
first stop. In the assisted run, a mismatch selects a callback that reads
the kernel regset directly. With the pinned memory and procedure accessors,
the walk then recovered the exact three PCs and S0 values `0x3333`, `0x2222`, and
`0x1111` at SP offsets 0, 16, and 32. The second stop's `csr_era` matched
the resume label. The recorded assisted trace contains six regset requests,
one failed word read and its ptrace fallback, and 147 successful eight-byte
reads. The verifier saves it under `ptrace-baseline/loongarch64/`.
