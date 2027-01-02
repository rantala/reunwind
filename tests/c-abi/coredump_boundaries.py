# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
"""Exercise partial PT_LOADs, NT_FILE page units and first-wins backing-file registration."""
import ctypes as c
from pathlib import Path
import struct
import sys

out = Path(sys.argv[1])
reference = sys.argv[2:] == ["--reference"]
lib = c.CDLL("libunwind-coredump.so.0")
lib._UCD_create.argtypes = [c.c_char_p]
lib._UCD_create.restype = c.c_void_p
lib._UCD_destroy.argtypes = [c.c_void_p]
lib._UCD_access_mem.argtypes = [c.c_void_p, c.c_ulong, c.POINTER(c.c_ulong), c.c_int, c.c_void_p]
lib._UCD_add_backing_file_at_vaddr.argtypes = [c.c_void_p, c.c_ulong, c.c_ulong, c.c_char_p]


def note(kind, data):
    # ELF gABI chapter 5. Linux core notes align to 4 bytes in both classes.
    return struct.pack("<III", 5, len(data), kind) + b"CORE\0\0\0\0" + data + bytes(-len(data) % 4)


def read(core, addr):
    value = c.c_ulong(123)
    rc = lib._UCD_access_mem(None, addr, c.byref(value), 0, core)
    if rc < 0:
        # coredump-partial-word: the output is meaningful only on success.
        if not reference:
            assert value.value == 123
        return None
    return value.value.to_bytes(8, "little")


# ELF gABI chapters 4–5, AMD64 psABI and Linux elfcore.h. Four dumped bytes
# are followed by twelve bytes available only from another file.
base = 0x10000
back = out / "backing"
path = out / "bounds.core"
files = struct.pack("<5Q", 1, 4096, base, base + 16, 1) + bytes(back) + b"\0"
empty_files = note(0x46494C45, struct.pack("<2Q", 0, 4096))
notes = note(1, bytes(336)) + note(0x46494C45, files) + empty_files
offset = 64 + 2 * 56
ident = b"\x7fELF\x02\x01\x01" + bytes(9)
header = struct.pack("<16sHHIQQQIHHHHHH", ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
phdr = struct.Struct("<II6Q")
image = header + phdr.pack(4, 0, offset, 0, 0, len(notes), 0, 4)
image += phdr.pack(1, 4, offset + len(notes), base, 0, 4, 16, 1) + notes + b"CORE"
path.write_bytes(image)
core = lib._UCD_create(bytes(path))
assert core
assert read(core, base) is None
add = lib._UCD_add_backing_file_at_vaddr
# Pinned libunwind accepts interior addresses, preserves NT_FILE and returns
# -UNW_ENOINFO for the first byte past the load (libunwind-common.h).
assert add(core, base + 1, 0, bytes(out / "missing")) == 0
assert add(core, base + 16, 0, bytes(back)) == -10
if reference:
    # Only the failure code is specified for absent bytes. The fixed Rust
    # implementation also leaves the caller's output word intact.
    lib._UCD_destroy(core)
    path.write_bytes(image[:30])
    assert not lib._UCD_create(bytes(path))
    print("PASS: pinned subset (missing memory, backing-file registration and truncated header)")
    sys.exit(0)
back.write_bytes(bytes(4096) + b"abcdefghijklmnop")
assert read(core, base) == b"COREefgh"
assert read(core, base + 8) == b"ijklmnop"
assert read(core, base + 9) is None
# A loader call with only PT_LOAD headers leaves the core's NT_FILE list usable.
lib._UCD_get_mapinfo.argtypes = [c.c_void_p, c.c_void_p, c.c_uint]
load = c.create_string_buffer(64)
struct.pack_into("<II5Qi4xQ", load, 0, 1, 0, 0, base, 4, 16, 1, -1, 0)
assert lib._UCD_get_mapinfo(core, load, 1) == 0 and read(core, base + 8) == b"ijklmnop"
# A valid NT_FILE descriptor can also declare zero mappings. It supplies
# no new map info and must leave the previous address-to-file lookup usable.
struct.pack_into("<II5Qi4xQ", load, 0, 4, 0, offset + len(notes) - len(empty_files),
                 0, len(empty_files), 0, 4, -1, 0)
assert lib._UCD_get_mapinfo(core, load, 1) == -10
assert read(core, base + 8) == b"ijklmnop"

new = out / "replacement"
new.write_bytes(b"0123456789ABCDEF")
assert add(core, base, 0, bytes(new)) == 0
assert read(core, base) == b"COREefgh"
lib._UCD_destroy(core)
# No NT_FILE entry. Register a not-yet-present file from an interior address.
notes2 = note(1, bytes(336))
path.write_bytes(header + phdr.pack(4, 0, offset, 0, 0, len(notes2), 0, 4)
                 + phdr.pack(1, 4, offset + len(notes2), base, 0, 4, 16, 1)
                 + notes2 + b"CORE")
core = lib._UCD_create(bytes(path))
assert core
retry = out / "retry"
assert add(core, base + 7, 8, bytes(retry)) == 0 and read(core, base) is None
retry.write_bytes(b"0123456789abcdefghijklmno")
assert add(core, base, 0, bytes(new)) == 0
assert read(core, base) == b"COREcdef"
lib._UCD_destroy(core)
# An NT_FILE interval can begin in the middle of an explicitly backed load.
files = struct.pack("<5Q", 1, 4096, base + 4, base + 16, 1) + bytes(back) + b"\0"
mixed_notes = note(1, bytes(336)) + note(0x46494C45, files)
path.write_bytes(header + phdr.pack(4, 0, offset, 0, 0, len(mixed_notes), 0, 4)
                 + phdr.pack(1, 4, 0, base, 0, 0, 16, 1) + mixed_notes)
core = lib._UCD_create(bytes(path))
assert core
assert add(core, base, 0, bytes(new)) == 0
assert read(core, base) == b"0123abcd"
# Invalid arguments fail even when NT_FILE already backs the address.
assert add(core, base + 4, 0, None) == -8
assert add(core, base + 4, 2**64 - 8, bytes(new)) == -8
lib._UCD_destroy(core)
# Two loads overlap and only the caller names files. The earlier registration
# supplies the shared bytes, also for a word that starts below it.
plain = note(1, bytes(336))
start = 64 + 3 * phdr.size
wide = bytearray(header)
struct.pack_into("<H", wide, 56, 3)
path.write_bytes(wide + phdr.pack(4, 0, start, 0, 0, len(plain), 0, 4)
                 + phdr.pack(1, 4, 0, base + 8, 0, 0, 8, 1)
                 + phdr.pack(1, 4, 0, base, 0, 0, 32, 1) + plain)
late = out / "late"
late.write_bytes(b"abcdefghijklmnopqrstuvwxyzABCDEF")
core = lib._UCD_create(bytes(path))
assert core
assert add(core, base + 8, 0, bytes(new)) == 0
assert add(core, base, 0, bytes(late)) == 0
assert read(core, base + 8) == b"01234567"
assert read(core, base + 4) == b"efgh0123"
assert read(core, base + 12) == b"4567qrst"
lib._UCD_destroy(core)
# Caching a broad NT_FILE interval must preserve the precedence of a
# narrower entry on either side of the cached address.
overlap = struct.pack("<8Q", 2, 1, base + 8, base + 16, 0, base, base + 32, 4096)
overlap += bytes(new) + b"\0" + bytes(back) + b"\0"
ranges = note(1, bytes(336)) + note(0x46494C45, overlap)
path.write_bytes(header + phdr.pack(4, 0, offset, 0, 0, len(ranges), 0, 4)
                 + phdr.pack(1, 4, 0, base, 0, 0, 32, 1) + ranges)
core = lib._UCD_create(bytes(path))
assert core
assert read(core, base + 16) is None  # The broad backing file ends here.
assert read(core, base + 8) == b"01234567"
assert read(core, base + 4) == b"efgh0123"
lib._UCD_destroy(core)
# Overlapping ranges across two separate NT_FILE notes resolve earliest-note-wins,
# matching within-note order and explicit backing-file registrations.
first_nt_file = struct.pack("<5Q", 1, 1, base + 8, base + 16, 0) + bytes(new) + b"\0"
second_nt_file = struct.pack("<5Q", 1, 1, base, base + 32, 4096) + bytes(back) + b"\0"
two_notes = note(1, bytes(336)) + note(0x46494C45, first_nt_file) + note(0x46494C45, second_nt_file)
path.write_bytes(header + phdr.pack(4, 0, offset, 0, 0, len(two_notes), 0, 4)
                 + phdr.pack(1, 4, 0, base, 0, 0, 32, 1) + two_notes)
core = lib._UCD_create(bytes(path))
assert core
assert read(core, base + 8) == b"01234567"
assert read(core, base + 4) == b"efgh0123"
lib._UCD_destroy(core)
for length in (30, offset - 1):
    path.write_bytes(image[:length])
    assert not lib._UCD_create(bytes(path))
# A missing dumped suffix cannot be supplied by an unrelated file. The
# register notes and the valid neighbouring load remain independently usable.
for file_size, mem_size in [(16, 8), (4096, 4096)]:
    first = note(1, bytes(336)) + note(1, b"") + b"bad"
    second = note(0x46494C45, b"") + note(1, bytes(336)) + bytes(4)
    start = 64 + 4 * phdr.size
    end = start + len(first) + len(second)
    hdr = bytearray(header)
    struct.pack_into("<H", hdr, 56, 4)
    path.write_bytes(hdr + phdr.pack(4, 0, start, 0, 0, len(first), 0, 4)
                     + phdr.pack(4, 0, start + len(first), 0, 0, len(second), 0, 4)
                     + phdr.pack(1, 4, end, base, 0, file_size, mem_size, 1)
                     + phdr.pack(1, 4, end, base + 4096, 0, 8, 8, 1)
                     + first + second + b"complete")
    core = lib._UCD_create(bytes(path))
    lib._UCD_get_num_threads.argtypes = [c.c_void_p]
    assert core and lib._UCD_get_num_threads(core) == 2
    assert read(core, base) is None and read(core, base + 4096) == b"complete"
    lib._UCD_destroy(core)
# The exported note loaders take native coredump_phdr_t records (x86-64 ABI).
# Repeating a thread reload resets the selection. Changing the same header
# buffer must apply the new range, and failed reloads preserve the prior state.
def prstatus(tid):
    data = bytearray(336)
    struct.pack_into("<i", data, 32, tid)
    return note(1, data)


records = prstatus(101) + prstatus(102)
path.write_bytes(header + phdr.pack(4, 0, offset, 0, 0, len(records), 0, 4)
                 + phdr.pack(1, 4, 0, base, 0, 0, 8, 1) + records)
core = lib._UCD_create(bytes(path))
assert core
lib._UCD_get_threadinfo.argtypes = [c.c_void_p, c.c_void_p, c.c_uint]
lib._UCD_select_thread.argtypes = [c.c_void_p, c.c_int]
lib._UCD_select_thread.restype = None
lib._UCD_get_pid.argtypes = [c.c_void_p]
segment = c.create_string_buffer(64)
def reload_threads(pos, size):
    struct.pack_into("<II5Qi4xQ", segment, 0, 4, 0, pos, 0, size, 0, 4, -1, 0)
    return lib._UCD_get_threadinfo(core, segment, 1)


assert reload_threads(offset, len(records)) == 0
lib._UCD_select_thread(core, 1)
assert lib._UCD_get_pid(core) == 102
assert reload_threads(offset, len(records)) == 0 and lib._UCD_get_pid(core) == 101
half = len(records) // 2
# The area ends mid-note but still contains the complete first thread.
assert reload_threads(offset, half + 4) == 0 and lib._UCD_get_num_threads(core) == 1
assert lib._UCD_get_pid(core) == 101
assert reload_threads(offset + half, half) == 0 and lib._UCD_get_pid(core) == 102
assert reload_threads(offset + half, half + 1) == 0 and lib._UCD_get_pid(core) == 102
assert reload_threads(offset + len(records) + 1, half) == -10 and lib._UCD_get_pid(core) == 102
# Multiple ranges preserve order, including when a caller reuses the buffer.
pair = c.create_string_buffer(128)
for i, pos in enumerate((offset + half, offset)):
    struct.pack_into("<II5Qi4xQ", pair, i * 64, 4, 0, pos, 0, half, 0, 4, -1, 0)
for _ in range(2):
    assert lib._UCD_get_threadinfo(core, pair, 2) == 0
    assert lib._UCD_get_num_threads(core) == 2 and lib._UCD_get_pid(core) == 102
    lib._UCD_select_thread(core, 1)
    assert lib._UCD_get_pid(core) == 101
pair.raw = pair.raw[64:] + pair.raw[:64]
assert lib._UCD_get_threadinfo(core, pair, 2) == 0 and lib._UCD_get_pid(core) == 101
lib._UCD_destroy(core)
# Even if the last PT_NOTE extends beyond EOF, its complete prefix is usable.
path.write_bytes(path.read_bytes()[:-1])
core = lib._UCD_create(bytes(path))
assert core and lib._UCD_get_num_threads(core) == 1 and lib._UCD_get_pid(core) == 101
lib._UCD_destroy(core)
# coredump-incomplete-prstatus: an undersized PRSTATUS cannot supply a thread.
bad = note(1, bytes(8))
path.write_bytes(header + phdr.pack(4, 0, offset, 0, 0, len(bad), 0, 4)
                 + phdr.pack(1, 4, 0, base, 0, 0, 8, 1) + bad)
assert not lib._UCD_create(bytes(path))
print("PASS: core boundaries, missing files and explicit registration")

# A single anonymous PT_LOAD can contain an entire ELF (Linux vDSO).
# Borrow its image from the core even when NT_FILE has no entry for it.
vdso_mapping = next(line for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("[vdso]"))
start, end = [int(x, 16) for x in vdso_mapping.split()[0].split("-")]
vdso = c.string_at(start, end - start)
clock = c.cast(c.CDLL("linux-vdso.so.1").__vdso_clock_gettime, c.c_void_p).value
notes = note(1, bytes(336))
image = header + phdr.pack(4, 0, offset, 0, 0, len(notes), 0, 4)
image += phdr.pack(1, 5, offset + len(notes), start, 0, len(vdso), len(vdso), 1)
path.write_bytes(image + notes + vdso)
core = lib._UCD_create(bytes(path))
assert core
lib._UCD_get_proc_name.argtypes = [c.c_void_p, c.c_ulong, c.c_char_p, c.c_size_t,
                                   c.POINTER(c.c_ulong), c.c_void_p]
buf, off = c.create_string_buffer(80), c.c_ulong()
assert lib._UCD_get_proc_name(None, clock, buf, len(buf), c.byref(off), core) == 0
assert buf.value.endswith(b"clock_gettime") and off.value == 0
lib._UCD_destroy(core)
print("PASS: symbol lookup in a core-owned vDSO image")

# A core-owned anonymous ELF (vDSO) whose PT_GNU_EH_FRAME and .eh_frame_hdr
# section are both absent still finds FDEs by scanning .eh_frame directly, just
# like file-backed images. Also place five dumped copies in one core so the
# fifth image exercises dumped_indices beyond four entries.
unindexed_vdso = bytearray(vdso)
(e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum,
 e_shstrndx) = struct.unpack_from("<QQIHHHHHH", unindexed_vdso, 32)
cleared_phdr = False
for i in range(e_phnum):
    pos = e_phoff + i * e_phentsize
    if struct.unpack_from("<I", unindexed_vdso, pos)[0] == 0x6474E550:  # PT_GNU_EH_FRAME
        struct.pack_into("<I", unindexed_vdso, pos, 0)  # PT_NULL
        cleared_phdr = True
assert cleared_phdr, "expected PT_GNU_EH_FRAME in host vDSO"
if e_shoff and e_shentsize and e_shnum and e_shstrndx < e_shnum:
    shstr_off = struct.unpack_from("<Q", unindexed_vdso,
                                   e_shoff + e_shstrndx * e_shentsize + 24)[0]
    for i in range(e_shnum):
        pos = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", unindexed_vdso, pos)[0]
        name_start = shstr_off + sh_name
        name_end = unindexed_vdso.find(b"\0", name_start)
        if name_end > name_start and unindexed_vdso[name_start:name_end] == b".eh_frame_hdr":
            struct.pack_into("<I", unindexed_vdso, pos + 4, 0)  # sh_type = SHT_NULL
            unindexed_vdso[name_start:name_end] = b"_" * (name_end - name_start)

n_copies = 5
phnum_multi = 1 + n_copies
multi_header = struct.pack(
    "<16sHHIQQQIHHHHHH",
    b"\x7fELF\x02\x01\x01" + bytes(9), 4, 62, 1, 0, 64, 0, 0, 64, 56, phnum_multi, 0, 0, 0,
)
multi_offset = 64 + phnum_multi * 56
multi_phdrs = phdr.pack(4, 0, multi_offset, 0, 0, len(notes), 0, 4)
vdso_off = multi_offset + len(notes)
clock_delta = clock - start
copy_bases = [start + k * 0x20000 for k in range(n_copies)]
for vbase in copy_bases:
    multi_phdrs += phdr.pack(1, 5, vdso_off, vbase, 0, len(unindexed_vdso), len(unindexed_vdso), 1)
path.write_bytes(multi_header + multi_phdrs + notes + bytes(unindexed_vdso))
core = lib._UCD_create(bytes(path))
assert core
unw = c.CDLL("libunwind-x86_64.so.11")
unw._Ux86_64_create_addr_space.argtypes = [c.c_void_p, c.c_int]
unw._Ux86_64_create_addr_space.restype = c.c_void_p
unw._Ux86_64_destroy_addr_space.argtypes = [c.c_void_p]
lib._UCD_find_proc_info.argtypes = [c.c_void_p, c.c_ulong, c.c_void_p, c.c_int, c.c_void_p]
space = unw._Ux86_64_create_addr_space(c.addressof(c.c_byte.in_dll(lib, "_UCD_accessors")), 0)
assert space
for vbase in copy_bases:
    pi = c.create_string_buffer(72)
    target_ip = vbase + clock_delta
    assert lib._UCD_find_proc_info(space, target_ip, pi, 1, core) == 0
    start_ip, end_ip = struct.unpack_from("<QQ", pi, 0)
    assert start_ip <= target_ip < end_ip
unw._Ux86_64_destroy_addr_space(space)
lib._UCD_destroy(core)
print("PASS: unindexed .eh_frame scan in 5 core-owned vDSO images without .eh_frame_hdr")

# coredump-backing-build-id: reject an NT_FILE backing image when its GNU
# build ID differs from the ELF header dumped in PT_LOAD.
bid_base = 0x400000
bid_note = struct.pack("<III", 4, 8, 3) + b"GNU\0" + b"\x01\x02\x03\x04\x05\x06\x07\x08"
bid_file = bytearray(0x2000)
bid_file[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
struct.pack_into("<HHIQQQIHHHHHH", bid_file, 16, 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
struct.pack_into("<II6Q", bid_file, 64, 1, 5, 0, 0, 0, 0x2000, 0x2000, 0x1000)
struct.pack_into("<II6Q", bid_file, 120, 4, 4, 0x100, 0x100, 0, len(bid_note), len(bid_note), 4)
bid_file[0x100:0x100 + len(bid_note)] = bid_note
bid_file[0x1000:0x1008] = b"TEXTDATA"
bid_bin = out / "bid-image"
bid_bin.write_bytes(bid_file)
bid_maps = (struct.pack("<5Q", 1, 4096, bid_base, bid_base + 0x2000, 0)
            + bytes(bid_bin) + b"\0")
bid_notes = note(1, bytes(336)) + note(0x46494C45, bid_maps)
bid_core = (header + phdr.pack(4, 0, offset, 0, 0, len(bid_notes), 0, 4)
            + phdr.pack(1, 5, offset + len(bid_notes), bid_base, 0, 0x1000, 0x2000, 1)
            + bid_notes + bytes(bid_file[:0x1000]))
path.write_bytes(bid_core)
core = lib._UCD_create(bytes(path))
assert core and read(core, bid_base + 0x1000) == b"TEXTDATA"
lib._UCD_destroy(core)
bid_file[0x100 + 16] ^= 1
bid_bin.write_bytes(bid_file)
core = lib._UCD_create(bytes(path))
assert core and read(core, bid_base + 0x1000) is None
assert read(core, bid_base) == b"\x7fELF\x02\x01\x01\0"
lib._UCD_destroy(core)
print("PASS: rejected core backing file with mismatched GNU build ID")
