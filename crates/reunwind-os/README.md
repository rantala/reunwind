<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-os

Linux and FreeBSD services used by native unwinders to read stack memory,
locate loaded ELF objects, and find separate debuginfo. The crate uses
`no_std` and the interfaces of either system. `mem_validate::LocalMemory`
reads native-endian values from the current process through kernel-checked
copies.

```rust
use reunwind_os::{MemoryAccess, mem_validate::LocalMemory};

let word = 0x1234_5678_u32;
let address = std::ptr::from_ref(&word) as usize as u64;
assert_eq!(LocalMemory.read_u32(address), Ok(word));
```

On Linux, use `maps::parse_maps_line` to interpret a saved line from
`/proc/<pid>/maps`. Use `maps::find_mapping_for_ip` to look up a live mapping.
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
The MiniDebugInfo reader checks that XZ index integers use the shortest
encoding before it reserves space for the embedded ELF file. It accepts
one XZ stream occupying the entire section, so the index used for sizing
belongs to the stream being decoded.

On 64-bit targets,
`local_dwarf` locates frame description entries and evaluates native unwind
rows. It uses the relocated `.text` and GOT addresses for relative record
fields, and the header address for data-relative index entries. The GOT
origin comes from `DT_PLTGOT` when present, including in an image supplied
by a program-header hook. An ELF without that tag can use the loaded
`.got` section instead.
An unsupported header version can trigger a file scan. On x86-64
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

## FreeBSD

The crate supports amd64, arm64, riscv64 and armv7. CI runs its tests on FreeBSD
amd64 and arm64.

FreeBSD has no `process_vm_readv`, so memory accesses always go through a
private pipe, and `write(2)` reports an unreadable source with `EFAULT`.
Mappings come from the `KERN_PROC_VMMAP` sysctl instead of `/proc`. The
kernel knows no name for a file that left its name cache. If that file is
the executable, lookup asks for its name separately. There is no build-ID
query, so nothing replaces the image of a deleted shared object.

The vDSO starts inside the kernel's shared page, after other data.
`AT_KPRELOAD` in the auxiliary vector gives its address, and
`maps::find_mapping_for_ip` reports it as a mapping named `[vdso]`.
`sigtramp::SignalTrampoline::query` finds the kernel's signal return code.
arm64 and riscv64 publish no CFI for that code.

`dl_iterate_phdr` takes the runtime linker's locks for writing and is unsafe
in a signal handler. Local lookup on amd64 reads the live program headers
instead.

`vmmap` decodes the `kinfo_vmentry` records that FreeBSD 12 and later use
for process mappings. The same records come from the sysctl and from the
`NT_PROCSTAT_VMMAP` note of a core file, so the decoder builds on every host
and takes the target's byte order. This note holds one executable mapping of
`/bin/sh`.

```rust
use reunwind_os::{ByteOrder, vmmap::VmEntries};

let mut record = [0u8; 144];
record[0..4].copy_from_slice(&144u32.to_le_bytes()); // kve_structsize
record[4..8].copy_from_slice(&2u32.to_le_bytes()); // KVME_TYPE_VNODE
record[8..16].copy_from_slice(&0x20_1000u64.to_le_bytes()); // kve_start
record[16..24].copy_from_slice(&0x20_3000u64.to_le_bytes()); // kve_end
record[56..60].copy_from_slice(&5u32.to_le_bytes()); // read, execute
record[136..143].copy_from_slice(b"/bin/sh"); // kve_path
let mut note = 1160u32.to_le_bytes().to_vec(); // sizeof(struct kinfo_vmentry)
note.extend_from_slice(&record);

let entry = VmEntries::from_core_note(&note, ByteOrder::Little)?
    .find(0x20_1234)?
    .unwrap();
assert_eq!(entry.path, b"/bin/sh");
assert!(entry.executable);
# Ok::<(), reunwind_os::UnwindError>(())
```
