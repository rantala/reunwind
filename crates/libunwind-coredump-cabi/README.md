<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-coredump-cabi

Unwind threads from a native GNU/Linux core file on x86-64, AArch64,
RV64 LP64D, Armv7 hard-float, i386, s390x or LoongArch64, or from a native
FreeBSD amd64, arm64, riscv64 or armv7 core file. Include
`<sys/types.h>` and `<libunwind-coredump.h>`
and use `pkg-config --cflags --libs libunwind-coredump` with the staged
pkg-config directory to compile and link a C reader.

Open the file with `_UCD_create(path)` and create an address space with
`unw_create_addr_space(&_UCD_accessors, 0)`. For each index from zero to
`_UCD_get_num_threads(core) - 1`, call `_UCD_select_thread(core, index)`
and initialize a fresh cursor with `unw_init_remote(&cursor, as, core)`.
Read its registers and step through its frames before selecting the next
thread. After the walks finish, call `_UCD_destroy(core)` and
`unw_destroy_addr_space(as)`. Several core handles can share an address
space with caching on, as
[cached rows belong to a handle](../../docs/deviations.md#companion-cache-per-handle-unw_init_remote-man-page).

When calling `_UCD_find_proc_info` directly with `need_unwind_info`,
pair each successful lookup with `_UCD_put_unwind_info` on the same
procedure record. ELF64 text-relative records borrow the text base
from [the handle](../reunwind-cabi-common/README.md).

Use `_UCD_add_backing_file_at_vaddr` with any address inside a load
segment. Its file offset corresponds to the segment start. An existing
`NT_FILE` entry or earlier registration takes precedence, and the reader
opens the named file when it needs bytes. A file supplied after an earlier
failed read can still satisfy the next read on the same handle. An address outside all loads
returns `-UNW_ENOINFO`.

Opening a core requires a complete ELF header table and at least one usable
native thread status. Each note area contributes its complete records up to
its first malformed record. A damaged load leaves other threads and loads
available. Reads of the damaged range fail unless another valid load
supplies the dumped bytes. Among valid overlapping dumps, program-header
order breaks ties. A failed word read leaves the output untouched.
[Partial-word behavior](../../docs/deviations.md#coredump-partial-word-unw_create_addr_space-man-page)

Each module looks up separate debuginfo once per core handle. Open a new
handle to pick up a debug file installed after the first symbol lookup.

## Verification

Run `scripts/verify-coredump-native.sh` from the checkout. It checks the
SONAME, exported symbols and direct dependencies, compares against the
target's ABI baseline when libabigail is available, and builds shared and
static C readers. The default capture uses GDB on the target. Set
`REF_COREDUMP_LIBDIR` to the directory containing all three pinned DSOs
to compare workload frames on identical captures.

The sparse GDB fixture saves two cores at the same stop. Filter `0x37`
keeps private file mappings so the pinned reader can walk through the
workload entry. The default `0x33` filter can omit entire executable load
headers that the pin needs to step. On that core the readers compare initial
register state directly, and the complete Rust walk must match the `0x37`
walk. Both cores must omit the bytes of a known file-backed shared mapping.

For cross-builds, set `COREDUMP_TARGET` to the Rust target triple, `CC` to
the C cross-compiler, and the Cargo target linker. Pass `--build-only` to
stage the executables and libraries under
`${CARGO_TARGET_DIR:-target}/coredump-native/<arch>`. Copy that directory
to the target and execute its `run-fixtures` script. Alternatively set
`COREDUMP_RUNNER` to a program that accepts the stage directory and runs
the fixtures on the target kernel.

For kernel-written cores, set `COREDUMP_CAPTURE_MODE=kernel` in a test guest
with `core_pattern=core`, `core_uses_pid=0` and an unlimited hard core-size
limit. The runner captures under `TMPDIR` (default `/tmp`) and sets the
dump filter only for the capture process. On failure it prints the directory
and keeps the core, capture log and reader output. Kernel sparse cores
use filter `0x33` and retain the load headers for the pinned workload walk.

Both readers check the workload through its entry function. The Rust
reader also walks through process startup to the end of the stack.
The comparison uses instruction addresses for interrupted Thumb frames
and tests whether the signal-frame predicate is positive. On Armv7 the
pinned reader matched the workload frames and faulted when stepping beyond
the final startup frame in a separate full-stack run.

Two cases need additional handling with the pinned reference.

- AArch64 signed frames require a PAC-capable kernel and CPU. The Rust
  companion reads the selected thread's instruction mask from
  `NT_ARM_PAC_MASK`. The pinned companion leaves its mask callback unset.
  On PAC-capable systems the reference fixture supplies the mask from the
  core for both `signed` and `signal`, since libc can sign return addresses
  on the way to `raise`. [Tracked difference](../../docs/deviations.md#coredump-aarch64-pac-mask-aadwarf64-41)
- The i386 direct-syscall signal case compares through the workload entry.
  In the additional libc `raise` case, the pinned walker can repeat a frame
  after the interrupted vDSO instruction. That comparison runs through
  the interrupted PC and SP. The Rust reader continues to stack end.
  The i386 reader also exposes XMM0–XMM7 and their 64-bit halves from
  `NT_PRXFPREG` ([tracked difference](../../docs/deviations.md#x86-companion-xmm-unw_create_addr_space-man-page)).

The portable memory fixture checks a missing backing file, a native word
split between the dump and a backing file, and a truncated header. It also
switches between synthetic threads with distinct register contents. On
x86-64, `scripts/verify-coredump.sh` adds real multithreaded captures,
split debuginfo, backing-file precedence and a dumped vDSO.
