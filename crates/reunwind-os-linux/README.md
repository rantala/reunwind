<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-os-linux

Linux services used by native unwinders to read stack memory, locate loaded
ELF objects, and find separate debuginfo. The crate uses `no_std` and Linux
system interfaces. `mem_validate::LocalMemory` reads native-endian values
from the current process through kernel-checked copies.

```rust
use reunwind_os_linux::{MemoryAccess, mem_validate::LocalMemory};

let word = 0x1234_5678_u32;
let address = std::ptr::from_ref(&word) as usize as u64;
assert_eq!(LocalMemory.read_u32(address), Ok(word));
```

Use `maps::parse_maps_line` to interpret a saved line from
`/proc/<pid>/maps` or `maps::find_mapping_for_ip` to look up a live mapping.
`maps::MappedElf` owns mapped image bytes. Its `elf` and `elf32` methods
borrow those bytes as ELF readers. On x86-64, `phdr` locates the local
`.eh_frame_hdr` with glibc's signal-safe `_dl_find_object` when available.
The glibc result identifies the object. The smaller of the file and
memory sizes of `PT_GNU_EH_FRAME` bounds the table before the live
reader checks the object limits. An inflated count cannot include
adjacent sections.
The fallback uses `/proc/self/maps` to locate the ELF header and probes
the live program headers. Both paths accept a program header table in
a later load segment when it maps the bytes at `e_phoff` at the same
load bias. The fallback also checks that the mapping belongs to the
same file. Both paths work after unlink and avoid the loader lock.
A caller-supplied iterator takes precedence.
Native ELF64 lookup also probes live headers if it cannot recover the
image from a file or a single mapping. A read-only image can supply its
own metadata. For split images it matches offset-zero mappings on either
side of the code by device and inode. It checks the PC and file offset
against an executable load segment at the same bias. Anonymous
images such as the vDSO are confined to their own mapping.
On 64-bit targets,
`local_dwarf` locates frame description entries and evaluates native unwind
rows. An unsupported header version can trigger a file scan. On x86-64
a local lookup also checks an enclosing FDE against the mapped section
when the nearest index entry ends before the PC. LLD can omit a wider
FDE with the same start even when the index fills the header.
Verifying an enclosing match requires the file to describe the live
header and candidate. Both scans require a load segment to map the
allocated `.eh_frame` section at its advertised address. Invalid encodings
and CIE versions in a version-1 image retain their original errors.

ELF and backing-file opens request `OPENAT2_REGULAR` on Linux 7.2 and
later, so the kernel rejects a device before running its open handler.
If the kernel returns `ENOSYS`, `EINVAL` or `EPERM` (including a seccomp
denial), lookup falls back to a nonblocking open with `O_NOCTTY`. Both
paths check the descriptor type and size before mapping. A file-type
rejection is final. A seccomp policy that terminates the process on
`openat2` leaves no error for the fallback to handle.

For separate debuginfo, the build-ID candidate must contain the exact
requested ID. A missing or mismatched ID falls through to CRC-verified
debuglink candidates. Remote lookup tries adjacent files in the tracee's
root and the global debug directory on the tracer, even when the tracee's
root is inaccessible.

Only remote lookup requests kernel build IDs. When no identity-checked
file opens, a bounded copy of an ELF mapping preserves its live unwind
table. If the mapping cannot supply the image, a matching debug file
can still supply names for a deleted DSO.
The instruction must lie in an executable segment, the predicted ELF
header must map the same file at offset zero, and a fresh mapping query
must still return the same ID. Both fallbacks are uncached.
