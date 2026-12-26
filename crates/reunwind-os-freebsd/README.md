<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-os-freebsd

Groundwork for a FreeBSD port. The C libraries and native cursors do not
use this crate yet. CI runs its tests on FreeBSD amd64 and arm64. See the
[open work](https://github.com/rantala/rust-unwind/blob/master/TODO.md#freebsd-support).

`vmmap` decodes the `kinfo_vmentry` records that FreeBSD 12 and later use
for process mappings. The same records come from the `KERN_PROC_VMMAP`
sysctl and from the `NT_PROCSTAT_VMMAP` note of a core file, so the decoder
builds on every host and takes the target's byte order. This note holds one
executable mapping of `/bin/sh`.

```rust
use reunwind_os_freebsd::{ByteOrder, vmmap::VmEntries};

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
# Ok::<(), reunwind_os_freebsd::UnwindError>(())
```

`mem_validate::LocalMemory` reads the current process without faulting.
FreeBSD has no `process_vm_readv`, so the bytes go through a private pipe,
and `write(2)` reports an unreadable source with `EFAULT`. This module also
builds on Linux, where the workspace tests run it.

On FreeBSD, `vmmap::with_process_mappings` queries a live process without
`/proc`, and `sigtramp::SignalTrampoline::query` finds the kernel's signal
return code. arm64 and riscv64 publish no CFI for that code. Both calls
preserve `errno` and avoid the heap.
