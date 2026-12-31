<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# libunwind-ptrace-cabi

The native `libunwind-ptrace.so.0` and static archive for Linux and for
FreeBSD amd64, arm64, riscv64 and armv7 provide
`_UPT_accessors` for unwinding a stopped thread. The caller owns attach,
wait and detach. Create one handle per thread with `_UPT_create(tid)` and
release it with `_UPT_destroy`. Link the staged libraries with
`pkg-config --libs libunwind-ptrace`.

The Cargo archive includes `include/libunwind-ptrace.h`. Build an unpacked
archive with `CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release`.
Install `libunwind_ptrace.so` as `libunwind-ptrace.so.0` with a
`libunwind-ptrace.so` linker symlink, and `libunwind_ptrace.a` as
`libunwind-ptrace.a`. The two runtime dependencies are `libunwind.so.11`
and the target's `libunwind-<arch>.so.11`. Supported architectures are
x86-64, AArch64, RV64 LP64D, Armv7 hard-float, i386, s390x and LoongArch64.

Each handle keeps up to four idle ELF images, so alternating between modules
can reuse both files. Every lookup checks the current mapping's device and
inode before reuse. Each cached ELF retains any separate debuginfo it opens.
A cached ELF remembers its last unsuccessful debuginfo path and retries when
the tracee maps it at another path. A fresh handle picks up newly installed
symbols at the same path.

Handles for different processes can share an address space with caching on.
Its cached rows belong to the handle that they were looked up for. Flush the
address space when a process changes its own mappings.
[Difference from libunwind](../../docs/deviations.md#companion-cache-per-handle-unw_init_remote-man-page)

When calling `_UPT_find_proc_info` directly with `need_unwind_info`,
pair each successful lookup with `_UPT_put_unwind_info` on the same
procedure record. ELF64 text-relative records borrow the text base
from [the handle](../reunwind-cabi-common/README.md).

On FreeBSD, build with `RUSTFLAGS=-Cforce-unwind-tables=yes`. Mappings come
from the `KERN_PROC_VMMAP` sysctl and memory goes through `PT_IO`. The rest
of this page describes Linux.

Linux 6.11 and later support a direct mapping query.
On older kernels the companion reads `/proc/<tid>/maps`.

When [pidfd path ioctls](https://github.com/torvalds/linux/commit/a9deb044d543)
are available, the companion opens a thread pidfd on a cache miss. It
resolves absolute paths and symlinks inside the thread's root with
`RESOLVE_IN_ROOT`. It can reopen the executable through `PIDFD_GET_EXE`
and `O_EMPTYPATH`. The descriptors last only for that lookup. The procfs
fallback uses `/proc/<tid>/root` and `/proc/<tid>/exe`, including when
the pidfd ioctls succeed but `openat2` is unavailable or filtered with
`EPERM`. Each candidate must match the mapping's device and inode. When the file
has been unlinked, a cached image, the tracee's executable, or an accessible
`map_files` entry can still supply it. Without those, lookup is limited
to an ELF recoverable from a resident mapping of at most 32 KiB.

The built-in memory accessor bulk-reads a resident image with
`process_vm_readv` and retries through the word accessor on a short read
or error. Custom memory callbacks continue to receive word-sized requests.
The staged x86-64 and LoongArch64 headers expose integer register numbers.
Their ptrace floating-point accessors return `-UNW_EBADREG`.

On AArch64, writes to V0–V31, FPSR and FPCR preserve the active SVE or
streaming SVE register set. If the kernel returns incomplete or unsupported
vector data, the write fails with `-UNW_EBADREG`. Threads with only FPSIMD
state continue to use `NT_PRFPREG`.

On i386, XMM0–XMM7 and their 64-bit halves (`UNW_X86_XMM*_lo` / `*_hi`) are
read and written through `NT_PRXFPREG`, preserving adjacent XMM registers,
x87 state, and MXCSR on half-register writes.

Use `scripts/verify-ptrace-native.sh` with `REF_PTRACE_LIBDIR` set to the
target's libunwind libraries for the strict stopped-child differential.
