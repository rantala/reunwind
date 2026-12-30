#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
# Run host-side Rust tests under Miri on x86-64 Linux.
#
# Usage: scripts/verify-miri.sh [--part PART] [cargo test arguments...]
#   PART: common, arch, audit, parsers or properties (default: all of them, one after another)
set -eu
cd "$(dirname "$0")/.."
part=all
if [ "${1:-}" = --part ]; then
    part=${2:-}
    shift
    [ $# = 0 ] || shift
fi
case "$part" in
    all | common | arch | audit | parsers | properties) ;;
    *)
        echo "Unknown Miri part '$part'. Use common, arch, audit, parsers or properties." >&2
        exit 2
        ;;
esac

# Preserve Cargo options and append suite filters after the libtest separator.
case " $* " in
    *" -- "*) ;;
    *) set -- "$@" -- ;;
esac

run_common() {
    # Exercise cursor claims, cache shards and registration under isolation.
    # Three cache tests read the thread pointer with inline assembly. The two
    # name-copy tests call process_vm_readv, which Miri cannot emulate.
    cargo +nightly miri test --locked -p reunwind-cabi-common --lib "$@" \
        --skip rs_cache_insert_lookup_and_flush \
        --skip rs_cache_drops_insert_that_crossed_a_flush \
        --skip rs_cache_per_thread_entries_stay_isolated \
        --skip copy_name_initializes_only_the_c_string \
        --skip copy_name_saturates_offset_below_start

    cargo +nightly miri test --locked -p libunwind-cabi-riscv -p libunwind-setjmp-cabi --lib "$@"

    # Select tests that need neither live process mappings nor memory probes.
    cargo +nightly miri test --locked -p reunwind-os --lib "$@" \
        maps::procfs::tests::scanner_ maps::procfs::tests::parses_proc_maps_line \
        maps::tests::vdso_limit vmmap:: sigtramp:: \
        mmap_pool::tests:: local_dwarf::negative_load_bias \
        phdr::tests::empty_reads phdr::tests::hdr_reader phdr::tests::search_cb \
        foreign_dso::tests::hash_functions_ foreign_dso::tests::maps_line_parser_ \
        foreign_dso::tests::dynamic_pointers_
}

run_arch() {
    cargo +nightly miri test --locked --lib --tests \
        -p 'reunwind-arch-*' -p 'reunwind-common-*' -p reunwind-ptrace "$@"
}

run_audit() {
    cargo +nightly miri test --locked -p elf-unwind-audit --bins "$@"
}

run_parsers() {
    # The compressed_debug_frame integration test launches as and objcopy.
    cargo +nightly miri test --locked -p reunwind-core -p reunwind-dwarf -p reunwind-elf --lib "$@"
    cargo +nightly miri test --locked -p reunwind-elf --test elf64 --test build_id "$@"
}

run_properties() {
    # Only these suites need filesystem access. The compiler command parser
    # checks for a file and proptest looks for persisted failures.
    MIRIFLAGS="-Zmiri-disable-isolation ${MIRIFLAGS:-}" \
        cargo +nightly miri test --locked -p reunwind-cabi-build --lib "$@"
    MIRIFLAGS="-Zmiri-disable-isolation ${MIRIFLAGS:-}" \
        cargo +nightly miri test --locked -p reunwind-core -p reunwind-dwarf -p reunwind-elf \
        --test properties "$@"
}

for name in common arch audit parsers properties; do
    if [ "$part" = all ] || [ "$part" = "$name" ]; then "run_$name" "$@"; fi
done
