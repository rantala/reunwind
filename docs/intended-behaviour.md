<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Intended behaviour

Code reviews have reported the behaviour below as defects. It is kept on
purpose and matches libunwind, so it has no [deviation](deviations.md) marker.
Check this page before reporting a finding, and add to it when a report is
rejected.

## The last `.ARM.exidx` entry has no end

An address above the last indexed function selects that function's entry. The
index records only function starts (EHABI32 §5.2, §6), and the Linux kernel's
lookup does the same (`arch/arm/kernel/unwind.c`, `search_index`). Callers
bound it by choosing the table of the code range that contains the address.
The C API reports the end of that range as the end of the last procedure.

Code: [`IndexTable::lookup`](../crates/reunwind-arch-arm/src/ehabi.rs),
[`exidx_info`](../crates/reunwind-common-arm/src/tables.rs)

## LoongArch `unw_getcontext` skips registers

`$tp`, `$a0`-`$a7` and `$t0`-`$t8` stay unwritten, so reading them from the
captured context returns what the buffer held before. The LoongArch procedure
call standard ("General-purpose registers") does not preserve `$a0`-`$a7` or
`$t0`-`$t8` across a call, and `$tp` is non-allocatable. The
`unw_getcontext(3)` man page promises the preserved and frame-related
registers, and libunwind captures the same set. Floating-point registers are
not captured either; [`loongarch64-resume-fp`](deviations.md) covers how
resume restores them.

Code:
[`_Uloongarch64_getcontext`](../crates/libunwind-cabi/src/loongarch64/context.rs)

## LoongArch `$r0` is not forced to zero

A public read of `$r0` uses its save location, like any other register: the
captured context, where `unw_getcontext` stored zero, or the remote
`access_reg` callback, whose value or error reaches the caller. libunwind does
the same. CFI evaluation does treat `$r0` as zero.

Code: [`read_public_reg`](../crates/reunwind-arch-loongarch64/src/lib.rs),
[`get_reg`](../crates/libunwind-cabi-loongarch64/src/remote.rs)

## LoongArch return addresses kept in a floating-point register

A CFI rule can keep the return address in `$f24`, but the first frame of a
walk then has no caller: neither `unw_getcontext` nor
`libunwind-loongarch64.h`, which numbers no FP registers for the accessors,
supplies its value. A remote cursor also does not follow an earlier spill of
`$f24` to the stack. The walk ends there instead of using a stale address.
Compilers save `$r1` on the stack.

Code: [`apply_row`](../crates/reunwind-arch-loongarch64/src/lib.rs)

## LoongArch resume from a signal context passed to `unw_init_local2`

A cursor initialized from a signal context with `UNW_INIT_SIGNAL_FRAME`
resumes the integer registers and leaves `fs0`–`fs7` as they are. The kernel
saves FP registers in records after the `ucontext_t`, and a copy that a program
passes in does not include them. Stepping through the signal trampoline to the
same frame restores them with `sigreturn`
([`loongarch64-resume-fp`](deviations.md)).

Code: [`LocalCursor::from_context`](../crates/reunwind-arch-loongarch64/src/local.rs)

## i386 resume from a signal context passed to `unw_init_local2`

A cursor initialized from a signal context with `UNW_INIT_SIGNAL_FRAME`
resumes the general registers but not EFLAGS, XMM or MXCSR, and cannot read
the XMM registers. Stepping through the signal trampoline to the same frame
keeps all of them, because that path resumes with `sigreturn`. The context
passed in need not be the kernel's live signal frame, so it is not used that
way. The pinned i386 libunwind behaves the same on the same program.

Code: [`resume_local`](../crates/reunwind-common-x86/src/remote/context.rs)

## `unw_get_proc_info` succeeds when the lookup fails

On x86-64, i386, RV64 and LoongArch64 a cursor without usable unwind
information reports success and a range starting at its PC, one byte long (four
on LoongArch64), whatever error the lookup returned. The end wraps at the top of
the address space. `unw_get_proc_info_by_ip` returns the error. libunwind does
the same, and the frames without unwind information only end the call chain.
The man page says unknown bounds are cleared to 0, and s390x returns the error
instead ([`s390x-proc-info`](deviations.md)).

Code: [`fallback_proc_info` (RV64)](../crates/reunwind-common-riscv/src/lib.rs),
[`fallback_proc_info` (LoongArch64)](../crates/reunwind-common-loongarch64/src/lib.rs),
[x86-64 `get_proc_info`](../crates/reunwind-arch-x86_64/src/remote.rs),
[i386 `get_proc_info`](../crates/reunwind-common-x86/src/remote.rs)

## LoongArch64 names register 32 `"pc"`

`unw_regname(32)` returns `"pc"` and `unw_regname(UNW_LOONGARCH64_PC)`, number
33, returns `"???"`. The pinned libunwind's name table does the same.

Code: [`REGISTER_NAMES`](../crates/reunwind-common-loongarch64/src/lib.rs)

## The exported `_UPT_reg_offset` table varies by target

On [LoongArch64](../crates/reunwind-ptrace/src/native/loongarch64.rs) the
table holds Linux `PTRACE_PEEKUSR` indices (UAPI `asm/ptrace.h` and
`asm/reg.h`). Registers 0–31 map to themselves, entry 32 is unused and
the PC is 33. [`GeneralRegset::slot`](../crates/reunwind-ptrace/src/lib.rs)
converts the PC index to byte offset 264 for `NT_PRSTATUS`.

The table is zero after R15 on [Arm](../crates/reunwind-ptrace/src/native/arm.rs)
and after PSTATE on [AArch64](../crates/reunwind-ptrace/src/native/aarch64.rs).
Both ports locate floating-point registers separately. All three exported
tables match libunwind `80cf9885` byte for byte.

## Arm register names shift from number 120

`unw_regname` leaves no gap for `wR8`-`wR15`, so each number from 120 on gets
the name of the register eight higher: `wR8` is `"spsr"`, `D0` is `"d8"` and
`D24`-`D31` are `"???"`. The pinned libunwind's table is packed the same way.

Code: [`_Uarm_regname`](../crates/reunwind-common-arm/src/lib.rs)

## s390x `unw_get_save_loc` reports only callee-saved registers

On Linux s390x, `unw_get_save_loc` reports a location only for `R6`–`R13`,
`R15` (`SP`) and `F8`–`F15`, returning `UNW_SLT_NONE` for volatile registers,
`R14` (even when spilled on the stack by `stmg`), `IP` and `CFA`. The pinned
libunwind returns the same `UNW_SLT_NONE` for `R0`–`R5`, `R14`, `F0`–`F7`,
`IP` and `CFA`.

Code: [`Cursor::save_location`](../crates/reunwind-arch-s390x/src/lib.rs)

## AArch64 SVE/SSVE `max_size` and read flags

Linux `arch/arm64/kernel/ptrace.c` (`sve_init_header_from_task`) sets
`header->max_size = SVE_PT_SIZE(sve_vq_from_vl(header->max_vl), SVE_PT_REGS_SVE)`
unconditionally, even for FPSIMD-mode and inactive SSVE banks, and emits only
`SVE_PT_REGS_SVE` and `SVE_PT_VL_INHERIT` in `header->flags` (`SVE_PT_VL_ONEXEC`
is a `SETREGSET` input flag). `sve_header` therefore requires `max_size` to
match the scalable maximum and rejects `SVE_PT_VL_ONEXEC` on read.

Code: [`sve_header`](../crates/reunwind-ptrace/src/sve.rs)

## `unw_apply_reg_state` returns 1

On success it advances the cursor and returns 1, or 0 at the end of the stack,
like `unw_step`, on every target. The man page says 0; libunwind returns 1.

Code: [`apply_saved_state`](../crates/reunwind-cabi-common/src/dwarf/saved.rs)

## A saved register state requires a complete copy

The `unw_reg_states_iterate(3)` callback reports `reg_states_data_size`
bytes. A retained copy must include all of them. `unw_apply_reg_state(3)`
receives only a pointer to the data. A length stored inside the payload
would describe the original row even if the caller truncated the copy.

[`emit_saved_state`](../crates/reunwind-cabi-common/src/dwarf/saved.rs)
copies the expression bytes so they survive release of the unwind info.
When they total more than 256 bytes, a temporary anonymous mapping bounds
stack use during iteration. Ordinary `unw_step` calls skip this copy.

## Arm and i386 `unw_is_signal_frame` ignore the CIE `S` augmentation

It recognizes a signal frame by the sigreturn instructions at the PC, so a
frame marked only with `.cfi_signal_frame` reports 0. libunwind's Arm and i386
ports examine only the instructions too. On i386 both also report 0 when the
instructions cannot be read. That part does not cover Arm, where libunwind
returns the accessor's error.

Code: [`is_signal_frame` (Arm)](../crates/reunwind-common-arm/src/remote.rs),
[`is_signal_frame` (i386)](../crates/reunwind-common-x86/src/remote.rs)

## i386 registers read from a signal frame

A local cursor does not expose EFLAGS, TRAPNO or ST0 from a signal frame,
although a remote cursor does. The x87 control, status, tag and data selector
words are returned as the 32-bit words the kernel saved, with its fill in the
upper half. libunwind does both.

Code: [`Local::extra_slot`](../crates/reunwind-common-x86/src/remote.rs),
[`slot`](../crates/reunwind-common-x86/src/remote/signal.rs)

## A truncated procedure name keeps the lookup offset

When `unw_get_proc_name` or `unw_get_elf_filename` returns `-UNW_ENOMEM` for a
caller's frame, i386, AArch64, Arm, RV64, LoongArch64 and s390x leave the
offset relative to the address used for the lookup, one byte before the return
address (with the Thumb bit cleared on Arm). On success the offset is adjusted
back to the frame's PC. libunwind adjusts the offset only on success.

Code: [i386 `cursor_name`](../crates/reunwind-common-x86/src/remote.rs),
[AArch64 `cursor_name`](../crates/libunwind-cabi-aarch64/src/remote.rs),
[Arm `cursor_name`](../crates/reunwind-common-arm/src/remote.rs),
[RV64 `cursor_name`](../crates/libunwind-cabi-riscv/src/remote.rs),
[LoongArch64 `cursor_name`](../crates/libunwind-cabi-loongarch64/src/remote.rs),
[s390x `cursor_name`](../crates/libunwind-cabi-s390x/src/remote.rs),
[native64 `cursor_name`](../crates/libunwind-cabi/src/native64/metadata.rs)

## Core accessors reject every write with `-UNW_EINVAL`

A core file has no writable registers or memory, so the `_UCD` accessors
refuse the operation before they look at the register number. The `_UPT`
accessors write to a live thread and return `-UNW_EREADONLYREG` only for the
registers that cannot change, such as a hardwired zero or a vector length.
libunwind's core accessors return `-UNW_EINVAL` for valid and invalid
registers alike.

Code: [`_UCD_access_reg`](../crates/libunwind-coredump-cabi/src/lib.rs)

## `unw_get_save_loc` succeeds for an unknown register

It returns 0 with the type `UNW_SLT_NONE` for a register number that the target
does not define, as for a register without a save location. `unw_get_reg`
returns `-UNW_EBADREG` for the same number. libunwind does the same on every
target.

Code: [x86-64 `get_save_loc`](../crates/reunwind-arch-x86_64/src/remote.rs),
[i386 `get_save_loc`](../crates/reunwind-common-x86/src/remote.rs)

## `unw_set_caching_policy` accepts unknown policies

A value outside `unw_caching_policy_t` returns 0 and enables the shared cache.
The man page lists only `-UNW_ENOMEM`. libunwind returns 0 as well.

Code: [`set_caching_policy`](../crates/reunwind-cabi-common/src/addr_space.rs)

## A failed `find_proc_info` callback does not always fail `unw_step`

`-UNW_ESTOPUNWIND` always reaches the caller. After other errors, such as
`-UNW_EBADVERSION`, RV64 continues with its fallback for frames without unwind
information and LoongArch64 returns 0. The other targets return the error, and
use a fallback only after `-UNW_ENOINFO`. libunwind behaves the same on each
target.

Code: [RV64 `try_step`](../crates/libunwind-cabi-riscv/src/remote.rs),
[LoongArch64 `dwarf_step_result`](../crates/reunwind-arch-loongarch64/src/lib.rs)

## `unw_is_signal_frame` when the instructions cannot be read

x86-64 and i386 return 0, even if the `access_mem` callback returned
`-UNW_ESTOPUNWIND`. The other targets return the error. libunwind behaves the
same. Without an `access_mem` callback, x86-64 returns 0 and the other targets
`-UNW_EINVAL`, where libunwind calls the null pointer except on RV64.

Code: [x86-64 `is_signal_frame`](../crates/reunwind-arch-x86_64/src/remote.rs),
[i386 `is_signal_frame`](../crates/reunwind-common-x86/src/remote.rs)

## `backtrace` through a `dlopen` handle of a generic library

`dlsym(3)` on a handle searches the dependencies in `DT_NEEDED` order. With
`dlopen("libunwind-x86_64.so.11")`, `backtrace` is glibc's function, since the
generic libraries list `libc.so.6` before `libunwind.so.11`. libunwind lists
them the other way round and yields its own. Stable `rustc` puts the libraries
of dependencies before the linker arguments of a build script, so the order
cannot be changed there. A handle of `libunwind.so.11` finds our `backtrace`. In
a program linked with a generic library, glibc comes first in both cases.

Code: [`link_generic_library`](../crates/reunwind-cabi-build/src/lib.rs)

## `_UIx86_64_debug_level` is only in the companion libraries

libunwind exports `_UI<arch>_debug_level` only when it is configured with
`debug_logs=true`. The variable is internal, no public header declares it, and
libunwind's own companion libraries are its only users. The x86-64 local and
generic libraries follow libunwind's default and leave it out, as distribution
builds do. The checked-in ABI baseline comes from a build with debug logs, so
`scripts/verify-phase0.sh` filters the symbol. The exact export lists in
`scripts/check-symbols.sh` are also checked against the pinned Meson build
with `debug_logs=false`. The libraries of the other six
targets do define it, and their checks against libunwind filter it too.

Code: [`DEBUG_LEVEL`](../crates/reunwind-native-debug/src/lib.rs)

## The x86-64 libraries export `dwarf_find_debug_frame`

The pinned Meson build used by [diff-test.sh](../scripts/diff-test.sh)
enables `debug_frame`. This adds `_ULx86_64_dwarf_find_debug_frame` and
`_Ux86_64_dwarf_find_debug_frame` to the local and generic libraries,
respectively. The x86-64 XML baselines use the default `auto`, which
disables this feature. [verify-phase0.sh](../scripts/verify-phase0.sh)
adjusts the expected XML and checks the helper in both namespaces with
[test_find_debug_frame.c](../tests/c-abi/test_find_debug_frame.c).

## `libunwind-setjmp` leaves the jump functions to glibc

On glibc, `libunwind-setjmp.so.0` does not define `setjmp` or `longjmp`, although
libunwind-setjmp(3) describes them. The pinned library has none either. glibc
2.4 and later encrypt the addresses in `jmp_buf`, so another `longjmp` cannot
read a buffer from glibc's `setjmp`. Replacing both would break
`pthread_cleanup_push`: its C macro calls `__sigsetjmp`, and glibc jumps to that
buffer itself. On x86-64 musl and FreeBSD the library defines `longjmp`,
`_longjmp` and `siglongjmp`. On FreeBSD arm64, riscv64 and armv7 it also defines
`setjmp`, `_setjmp` and `sigsetjmp`, because static programs would otherwise get
a second `longjmp` from the same object files of `libc.a`.

`_UI_longjmp_cont` and `_UI_siglongjmp_cont` are internal landing points of
libunwind. The ABI baselines of x86-64, i386 and AArch64 list them, so we export
them there. Nothing calls them, and they trap.

Code: [`libunwind-setjmp-cabi`](../crates/libunwind-setjmp-cabi/src/lib.rs)

## Remote `unw_resume` at an IP of zero

On x86-64, i386, PPC64, RV64 and s390x the `resume` callback receives a cursor at
address zero, after its registers have been installed. The callback decides
whether to continue there. AArch64, Arm and LoongArch64 return an error before
installing anything ([`resume-zero-ip`](deviations.md)). libunwind has the same
split. A local `unw_resume` never jumps to zero.

Code: [AArch64 `restore`](../crates/libunwind-cabi-aarch64/src/remote.rs),
[RV64 `restore`](../crates/libunwind-cabi-riscv/src/remote.rs)

## An Arm signal frame known only from CFI has an untagged PC

A signal frame that is recognized by its trampoline takes the instruction set
from the saved CPSR and sets bit 0 of a Thumb PC. A CFI row with the `S`
augmentation cannot: AADWARF32 §4.1 allocates no column to the CPSR, so the row
restores the interrupted PC exactly as the kernel saved it, without the bit.
Lookups at the interrupted PC are not affected.

Code: [`step_dwarf`](../crates/reunwind-arch-arm/src/lib.rs),
[`step_signal_context`](../crates/reunwind-arch-arm/src/signal.rs)

## Cursors do not report vector, opmask or APX registers

CFI can save registers that the libunwind headers give no number: on x86-64
`xmm16`–`xmm31` (DWARF columns 67–82), `k0`–`k7` (118–125), `r16`–`r31`
(130–145) and the AMX registers, and on RV64 `v0`–`v31` (96–127).
`unw_get_reg` and `unw_get_fpreg` return `-UNW_EBADREG` for them. Own numbers
could collide with numbers that libunwind assigns later.

The x86-64 cursor still tracks `k0`–`k7` and `r16`–`r31`, so a CFA, a return
address or another register can be recovered from them. Their values in the
first frame come only from our `libunwind-ptrace` and `libunwind-coredump`
([`x86-64-companion-extended`](deviations.md#x86-64-companion-extended-amd64-psabi-362)).
With other accessors, in a local walk and behind a signal frame, they are
unknown until CFI gives a saved location. `unw_get_save_loc` reports
`UNW_SLT_NONE` for a register that was moved into one of them, and `unw_resume`
does not restore them. The psABI makes them caller-saved, so only a frame that
a signal interrupted can miss them.

A core file needs the `NT_X86_XSAVE_LAYOUT` note of Linux 6.12 or later. The
offsets in the XSAVE image depend on the processor, and GDB writes no layout.

A step skips the rules of all other such registers, so the walk and the
registers with a number are unaffected. A register that CFI says was moved into
one of them (`DW_CFA_register`) is unavailable in the caller.

Code: [`apply_registers`](../crates/reunwind-dwarf/src/frame.rs),
[`compute_extended`](../crates/reunwind-arch-x86_64/src/remote.rs)

## s390x walks end at a frame without unwind information

Without CFI or a signal frame, `unw_step` returns 0 on s390x. The ELF ABI
(§1.2.2.1) makes the back chain optional and nothing in the binary says that a
function maintains one. GCC's `-mpacked-stack -mbackchain` also keeps it at
offset 152 of the register save area instead of the start. Following a stack
word on either guess could report callers that do not exist.

Code: [`step_without_info_remote`](../crates/reunwind-arch-s390x/src/lib.rs)

## `dwarf_find_unwind_table` leaves `di_cache.gp` unrelocated on ELF64

On ELF64 images, `dwarf_find_unwind_table` copies `DT_PLTGOT` from the file's
dynamic segment into `edi->di_cache.gp` without adding the runtime load offset.
libunwind does the same on PIE binaries and shared objects (verified on x86-64).
For a GOT-relative FDE, the search needs a runtime address. Use the same
`DT_PLTGOT` origin with and without section headers. On AMD64 the GOT
symbol may lie inside the table (psABI “Global Offset Table (GOT)”) and
`.got.plt` can be separate from `.got`. Only use the start of `.got` when
there is no dynamic tag. The ptrace and
core readers supply it in their private copies of the descriptor. Callers
that construct a table directly should put the runtime GOT in `gp`. The
index itself remains relative to `segbase` (LSB Core 5.0 §§10.5.1, 10.6.2).
ELF64 readers use the loaded `.text` section for text-relative encodings.
The ptrace and core companions retain its address until `put_unwind_info`.
A live segment alone cannot identify the beginning of `.text`. When the
matching file or section headers are missing, the reader reports an error
instead of assuming the executable segment starts at the first instruction.
A bare remote table descriptor has no field for this base. A caller that
only supplies the table cannot describe arbitrary text-relative records.

Code: [`dwarf_find_unwind_table`](../crates/reunwind-cabi-common/src/dwarf.rs)

## AArch64 `unw_step` fails on a partial signal-trampoline match

When the instruction at the PC cannot be read at all, `unw_step` ignores the
signal-trampoline probe and continues with DWARF CFI or frame-pointer
unwinding, because perf samples can omit code pages. Once an instruction of the
trampoline matches, however, an unreadable adjacent instruction fails the step
with `-UNW_ENOINFO` instead of assuming an ordinary frame and falling back to
`x30` or CFI ([`aarch64-signal-read`](deviations.md)).

Code: [`Cursor::signal_trampoline`](../crates/reunwind-arch-aarch64/src/signal.rs)

## Remote Arm `unw_resume` accepts a halfword-aligned PC without bit 0

Linux `NT_PRSTATUS` and FreeBSD `struct reg` report a stopped Thumb thread's PC
without bit 0, keeping the instruction set in `CPSR.T`. Remote `unw_resume`
therefore rejects only `0` and `1` (`pc & !1 == 0`) so resuming an unstepped
Thumb stop at an address ending in `0b10` succeeds and `PcWrite` preserves
`CPSR.T`. Local `unw_resume` loads `r15` with an Arm `ldmia` that interworks on
bit 0, so it still rejects `pc & 3 == 2` as an unaligned Arm address, as
`check_return_address` does for stepped return addresses.

Code: [`RemoteCursor::install_registers`](../crates/reunwind-common-arm/src/remote.rs),
[`PcWrite::select_instruction_set`](../crates/reunwind-ptrace/src/native/arm.rs)

## AArch64 requires a known signing state for a nonzero return

AADWARF64 §4.1 Note 8 initializes column 34 to unsigned. An explicit
`DW_CFA_undefined` removes that information (DWARF 5 §6.4.2.3). Treating
the initial value as a fallback could put a signed address in the PC.
[The cursor](../crates/reunwind-arch-aarch64/src/lib.rs) reports
`-UNW_EBADFRAME` without advancing. A missing or zero return address
still ends the walk without requiring the signing state.

## Full ELF parsers require section header 0 for extended numbering

`Elf64File::parse` and `Elf32File::parse` require a readable section header 0
when `e_phnum == PN_XNUM`, `e_shnum == 0 && e_shoff != 0`, or
`e_shstrndx == SHN_XINDEX` (System V gABI Ch. 4–5), because section header 0
holds the authoritative extended count or index. Live memory headers without
section tables use `Elf64Header::parse_live`, which handles `SHN_XINDEX`
without section headers. Truncated images without extended numbering still
parse, with individual header reads failing when out of bounds.

Code: [`Elf64File::parse`](../crates/reunwind-elf/src/lib.rs),
[`Elf32File::parse`](../crates/reunwind-elf/src/elf32.rs)

## File-backed ELF mappings assume the file is not truncated in place

`MappedElf::map_file` maps regular files with `MAP_PRIVATE` instead of copying
entire binaries and separate debuginfo files into anonymous memory, matching
libunwind and keeping large debuginfo lookups fast and low-memory. If an
external process truncates the underlying inode in place (rather than replacing
it via unlink and rename) between `fstat`/`mmap` and parsing, reading past the
new EOF raises `SIGBUS`, bypassing `mem_validate`.

Code: [`MappedElf::map_file`](../crates/reunwind-os/src/maps.rs)

## Custom locks are not reset across `fork()`

`DYN_INFO_LOCK`, `RsCacheShard`, `FastTraceCache`, and `ActiveForwards` do not
register `pthread_atfork` handlers. Under POSIX.1-2017 `fork(2)`, a child forked
from a multithreaded process may only call async-signal-safe functions before
`exec`, and all unwind read paths (`dyn_try_read`, `RsCacheShard::try_lock`,
`FastTraceCache::get`/`insert` nonblocking seqlock slots,
`ActiveForwards::enter`) are nonblocking and never wait on these locks.
`_U_dyn_register` and `_U_dyn_cancel` are not async-signal-safe. Registering
`pthread_atfork` would match neither libunwind nor `libc`-free initialization
and can allocate via `__register_atfork` or complicate `libc_nonshared.a`
linkage and DSO unloading.

Code: [`DYN_INFO_LOCK`](../crates/reunwind-cabi-common/src/registry.rs),
[`RsCacheShard`](../crates/reunwind-cabi-common/src/cache.rs),
[`FastTraceCache`](../crates/reunwind-cabi-common/src/cache.rs),
[`ActiveForwards`](../crates/reunwind-cabi-common/src/addr_space.rs)

## Decompressed `.debug_frame` sections are retained for process lifetime

The ELF discovery C ABI has no release callback, so valid decompressed
`.debug_frame` sections and valid MiniDebugInfo streams (including those with
no `.debug_frame`) stay cached for the life of the process; evicting returned
`&'static [u8]` buffers would cause use-after-free, and dropping valid empty
MiniDebugInfo keys would re-decompress `.gnu_debugdata` on every repeat lookup.
Negative-cache entries for damaged inputs are capped by `MAX_NEGATIVE_ENTRIES`
so arbitrary corrupt inputs cannot grow the list without bound.

Code: [`HEAD`](../crates/reunwind-cabi-common/src/decoded.rs)

## Negative caches for `OPENAT2_REGULAR` and `PROCMAP_QUERY` are probe-gated

Process-wide negative caching of optional Linux syscalls must not let a
per-thread seccomp filter disable working lookups on unrestricted threads:

- `OPENAT2_REGULAR_UNSUPPORTED` is set only after `openat2` returns `EINVAL`
  and a retry without `OPENAT2_REGULAR` proves `SYS_openat2` reached the
  kernel (either succeeding or returning an error other than `ENOSYS`,
  `EINVAL`, or `EPERM`).
- `PROCMAP_QUERY_UNSUPPORTED` records only `ENOTTY` (never `ENOSYS`), skips
  only non-build-ID lookups (so `deleted_image` always attempts the ioctl),
  and is cleared if a later `PROCMAP_QUERY` succeeds.

Code: [`Fd::regular`](../crates/reunwind-os/src/maps/open/linux.rs),
[`query_mapping_id`](../crates/reunwind-os/src/maps/procfs.rs)

## Remote `unw_resume` does not restore the signal mask

`unw_resume(3)` promises signal-mask restoration only for local unwinding,
where `sigreturn(2)` restores the saved registers and `uc_sigmask` atomically.
For remote unwinding, it specifies installing registers through `access_reg`
and `access_fpreg` and then invoking the `resume` callback, without altering
the target's signal mask on any architecture. libunwind behaves the same way.

Code: [x86-64 `resume`](../crates/reunwind-arch-x86_64/src/remote.rs)
