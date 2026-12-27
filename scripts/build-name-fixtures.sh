#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Sourced by the ABI and memory checks. Return the arguments for
# test_name_lookup.c in NAME_FIXTURES, using the same DSOs in both runs.
# usage: build_name_fixtures <directory> <source> [number of 200-byte path components]
build_name_fixtures() {
    local bin=$1 src=$2 depth=${3:-6}
    local segment dir long_so stripped_so lld_so
    # By default, a shared object whose path is longer than 1024 bytes, longer than any fixed path or
    # /proc/self/maps line buffer short of PATH_MAX.
    segment="$(printf '%0200d' 0 | tr 0 d)"
    dir=$bin/long-path
    while ((depth-- > 0)); do dir+=/$segment; done
    mkdir -p "$dir"
    cc -std=c11 -Wall -Wextra -Werror -shared -fPIC -DRU_LONGPATH_PROBE_LIB \
        "$src" -o "$bin/libru-longpath.so"
    cp "$bin/libru-longpath.so" "$dir/libru-longpath.so"
    long_so="$dir/libru-longpath.so"
    # A stripped copy whose symbols live in <dir>/.debug/, found through its .gnu_debuglink.
    mkdir -p "$dir/.debug"
    stripped_so="$dir/libru-longpath-stripped.so"
    objcopy --only-keep-debug "$long_so" "$dir/.debug/libru-longpath-stripped.so.debug"
    objcopy --strip-all --add-gnu-debuglink="$dir/.debug/libru-longpath-stripped.so.debug" \
        "$long_so" "$stripped_so"
    # A stripped copy with MiniDebugInfo (GDB Manual §18.4): only the symbol missing from .dynsym,
    # compressed with xz.
    local mini="$bin/libru-mini"
    objcopy --strip-all --keep-symbol=ru_longpath_local \
        "$dir/.debug/libru-longpath-stripped.so.debug" "$mini.debug"
    xz -c "$mini.debug" >"$mini.xz"
    objcopy --strip-all --add-section .gnu_debugdata="$mini.xz" "$long_so" "$mini.so"
    # lld starts the code segment in the file page of the read-only segment before it.
    lld_so="$bin/libru-longpath-lld.so"
    cc -std=c11 -g -Wall -Wextra -Werror -shared -fPIC -fuse-ld=lld -DRU_LONGPATH_PROBE_LIB \
        "$src" -o "$lld_so"
    # proc_pid_maps(5) prints both pathnames with the literal sequence \012.
    local newline_so="$bin/"$'libru-\n.so'
    cp "$bin/libru-longpath.so" "$newline_so"
    cc -std=c11 -Wall -Wextra -Werror -shared -fPIC -DRU_LONGPATH_PROBE_LIB \
        -Dru_longpath_probe=ru_impostor_probe "$src" -o "$bin/"'libru-\012.so'
    NAME_FIXTURES=("$long_so" "$stripped_so" "$lld_so" "$newline_so")
    local style so
    for style in gnu sysv; do
        so="$bin/libru-sectionless-$style.so"
        cc -std=c11 -shared -fPIC -fuse-ld=lld -DRU_LONGPATH_PROBE_LIB \
            -Wl,--hash-style="$style",-z,nosectionheader "$src" -o "$so"
        # Older linkers ignore -z nosectionheader. Clear the ELF64 section
        # table fields (System V gABI Ch. 4) so the fixture still exercises it.
        printf '\0%.0s' {1..8} | dd of="$so" bs=1 seek=40 conv=notrunc status=none
        printf '\0%.0s' {1..6} | dd of="$so" bs=1 seek=58 conv=notrunc status=none
        NAME_FIXTURES+=("$so")
    done
    NAME_FIXTURES+=("$mini.so")
}
