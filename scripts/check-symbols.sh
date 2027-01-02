#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <path/to/libunwind.so> <path/to/libunwind-x86_64.so>" >&2
    echo "       $0 --ptrace[-<arch>] <path/to/libunwind-ptrace.so.0>" >&2
    echo "       $0 --coredump[-<arch>] <path/to/libunwind-coredump.so.0>" >&2
    echo "       $0 --setjmp-<arch> <path/to/libunwind-setjmp.so.0>  (or --setjmp-freebsd-<arch>, or --setjmp-musl on x86-64)" >&2
    echo "       $0 --{aarch64,arm,loongarch64,ppc64,riscv,s390x,x86}-remote <path/to/foreign-libunwind.so>" >&2
    echo "       $0 --{aarch64,arm,loongarch64,riscv,s390x,x86}-native <path/to/libunwind.so>" >&2
    echo "       $0 --{aarch64,arm,loongarch64,riscv,s390x,x86}-native-generic <path/to/libunwind-arch.so>" >&2
    exit 2
fi

LIBUNWIND="$1"
LIBUNWIND_GENERIC="$2"

check_soname() {
    local lib="$1"
    local expected="$2"
    local actual
    actual="$(readelf -d "$lib" | sed -n '/SONAME/s/.*Library soname: \[\(.*\)\]/\1/p')"
    if [ "$actual" != "$expected" ]; then
        echo "ERROR: $lib SONAME mismatch: expected '$expected', got '$actual'" >&2
        exit 1
    fi
    echo "OK: $lib SONAME = $actual"
}

# unw_backtrace(3): backtrace is a weak alias of unw_backtrace.
check_backtrace_alias() {
    local alias target
    alias="$(nm -D --defined-only "$1" | awk '$3 == "backtrace" { print $1 }')"
    target="$(nm -D --defined-only "$1" | awk '$3 == "unw_backtrace" { print $1 }')"
    if [[ -z "$alias" || "$alias" != "$target" ]]; then
        echo "ERROR: backtrace and unw_backtrace must alias the same address" >&2
        exit 1
    fi
}

check_exports() (
    local lib="$1"
    shift
    local expected_file actual_file
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    expected_file="$tmp/expected"
    actual_file="$tmp/actual"

    printf '%s\n' "$@" | LC_ALL=C sort >"$expected_file"
    nm -D --defined-only "$lib" | awk '{print $2 " " $3}' | LC_ALL=C sort >"$actual_file"

    if ! diff -u "$expected_file" "$actual_file"; then
        echo "ERROR: Exported dynamic symbol mismatch for $lib" >&2
        exit 1
    fi
    echo "OK: $lib exported dynamic symbols match the expected set ($(wc -l <"$actual_file") symbols)"
)

if [[ $LIBUNWIND =~ ^--coredump(-(aarch64|arm|loongarch64|riscv|s390x|x86|x86_64))?$ ]]; then
    arch=${BASH_REMATCH[2]:-x86_64}
    check_soname "$LIBUNWIND_GENERIC" libunwind-coredump.so.0
    check_exports "$LIBUNWIND_GENERIC" "B _UI${arch}_debug_level" "D _UCD_accessors" \
        "T _UCD_access_fpreg" "T _UCD_access_mem" "T _UCD_access_reg" \
        "T _UCD_add_backing_file_at_vaddr" "T _UCD_create" "T _UCD_destroy" \
        "T _UCD_find_proc_info" "T _UCD_get_cursig" "T _UCD_get_dyn_info_list_addr" \
        "T _UCD_get_elf_filename" "T _UCD_get_mapinfo" "T _UCD_get_num_threads" \
        "T _UCD_get_pid" "T _UCD_get_proc_name" "T _UCD_get_threadinfo" \
        "T _UCD_put_unwind_info" "T _UCD_resume" "T _UCD_select_thread"
    exit
fi

if [[ $LIBUNWIND =~ ^--ptrace(-(aarch64|arm|loongarch64|riscv|s390x|x86|x86_64))?$ ]]; then
    arch=${BASH_REMATCH[2]:-x86_64}
    check_soname "$LIBUNWIND_GENERIC" libunwind-ptrace.so.0
    check_exports "$LIBUNWIND_GENERIC" "B _UI${arch}_debug_level" \
        "D _UPT_accessors" "R _UPT_reg_offset" \
        "T _UPT_access_fpreg" "T _UPT_access_mem" "T _UPT_access_reg" \
        "T _UPT_create" "T _UPT_destroy" "T _UPT_find_proc_info" \
        "T _UPT_get_dyn_info_list_addr" "T _UPT_get_elf_filename" \
        "T _UPT_get_proc_name" "T _UPT_ptrauth_insn_mask" \
        "T _UPT_put_unwind_info" "T _UPT_resume"
    exit
fi

if [[ $LIBUNWIND =~ ^--setjmp-(freebsd-)?(aarch64|arm|loongarch64|musl|riscv|s390x|x86|x86_64)$ ]]; then
    freebsd=${BASH_REMATCH[1]}
    arch=${BASH_REMATCH[2]}
    exports=()
    case "$arch" in
        aarch64 | x86 | x86_64) exports=("T _UI_longjmp_cont" "T _UI_siglongjmp_cont") ;;
        musl)
            arch=x86_64
            exports=("T _UI_longjmp_cont" "T _UI_siglongjmp_cont" "T _longjmp" "T longjmp" "T siglongjmp")
            ;;
    esac
    if [[ -n $freebsd ]]; then
        exports+=("T _longjmp" "T longjmp" "T siglongjmp")
        if [[ $arch != x86_64 ]]; then exports+=("T _setjmp" "T setjmp" "T sigsetjmp"); fi
    fi
    check_soname "$LIBUNWIND_GENERIC" libunwind-setjmp.so.0
    check_exports "$LIBUNWIND_GENERIC" "B _UI${arch}_debug_level" "${exports[@]}"
    exit
fi

architectures='(aarch64|arm|loongarch64|riscv|s390x|x86)'
if [[ "$LIBUNWIND" =~ ^--${architectures}-native$ ]]; then
    arch="${LIBUNWIND#--}"
    arch="${arch%-native}"
    if [[ "$arch" == loongarch64 ]]; then
        arch_exports=("T _U${arch}_getcontext")
    elif [[ "$arch" == s390x || "$arch" == riscv || "$arch" == x86 ]]; then
        arch_exports=("T _U${arch}_getcontext" "T _U${arch}_setcontext")
    else
        arch_exports=("T _UL${arch}_dwarf_find_debug_frame")
        if [[ "$arch" == arm ]]; then
            arch_exports+=("T _ULarm_search_unwind_table" "D _ULarm_unwind_method")
        fi
    fi
    check_soname "$LIBUNWIND_GENERIC" libunwind.so.11
    check_exports "$LIBUNWIND_GENERIC" \
        "T _U_dyn_cancel" \
        "T _U_dyn_info_list_addr" \
        "T _U_dyn_register" \
        "B _UI${arch}_debug_level" \
        "T _UL${arch}_apply_reg_state" \
        "T _UL${arch}_create_addr_space" \
        "${arch_exports[@]}" \
        "T _UL${arch}_dwarf_find_unwind_table" \
        "T _UL${arch}_dwarf_search_unwind_table" \
        "T _UL${arch}_destroy_addr_space" \
        "T _UL${arch}_init_remote" \
        "T _UL${arch}_reg_states_iterate" \
        "T _UL${arch}_get_elf_filename" \
        "T _UL${arch}_get_elf_filename_by_ip" \
        "T _UL${arch}_get_proc_info" \
        "T _UL${arch}_get_proc_info_by_ip" \
        "T _UL${arch}_get_proc_info_in_range" \
        "T _UL${arch}_get_proc_name" \
        "T _UL${arch}_get_proc_name_by_ip" \
        "T _UL${arch}_get_fpreg" \
        "T _UL${arch}_get_reg" \
        "T _UL${arch}_get_save_loc" \
        "T _UL${arch}_init_local" \
        "T _UL${arch}_init_local2" \
        "T _UL${arch}_is_plt_entry" \
        "T _UL${arch}_is_signal_frame" \
        "D _UL${arch}_local_addr_space" \
        "T _UL${arch}_resume" \
        "T _UL${arch}_set_cache_size" \
        "T _UL${arch}_set_caching_policy" \
        "T _UL${arch}_set_fpreg" \
        "T _UL${arch}_set_iterate_phdr_function" \
        "T _UL${arch}_set_reg" \
        "T _UL${arch}_step" \
        "T _U${arch}_flush_cache" \
        "T _U${arch}_get_accessors" \
        "T _U${arch}_get_elf_image" \
        "T _U${arch}_get_exe_image_path" \
        "T _U${arch}_is_fpreg" \
        "T _U${arch}_regname" \
        "T _U${arch}_strerror" \
        "W backtrace" \
        "T unw_backtrace" \
        "T unw_backtrace2"
    check_backtrace_alias "$LIBUNWIND_GENERIC"
    exit 0
fi

if [[ "$LIBUNWIND" == --ppc64-remote || "$LIBUNWIND" =~ ^--${architectures}-(native-generic|remote)$ ]]; then
    arch="${LIBUNWIND#--}"
    arch="${arch%%-*}"
    check_soname "$LIBUNWIND_GENERIC" "libunwind-$arch.so.11"
    if [[ "$LIBUNWIND" == *-native-generic ]]; then
        exports=("D _U${arch}_local_addr_space" "B _UI${arch}_debug_level"
            "T _U${arch}_get_exe_image_path" "T _U${arch}_init_local2")
        if [[ "$arch" == aarch64 || "$arch" == arm ]]; then
            exports+=("T _U${arch}_dwarf_find_debug_frame")
        fi
    else
        exports=("B _U${arch}_local_addr_space")
        if [[ "$arch" == ppc64 ]]; then
            exports+=("T _Uppc64_get_func_addr")
        fi
    fi
    for name in \
        apply_reg_state create_addr_space destroy_addr_space dwarf_find_unwind_table dwarf_search_unwind_table \
        flush_cache get_accessors get_elf_filename get_elf_filename_by_ip get_elf_image \
        get_fpreg get_proc_info get_proc_info_by_ip get_proc_info_in_range get_proc_name \
        get_proc_name_by_ip get_reg get_save_loc init_local init_remote \
        is_fpreg is_plt_entry is_signal_frame reg_states_iterate regname \
        resume set_cache_size set_caching_policy set_fpreg set_iterate_phdr_function \
        set_reg step strerror
    do
        exports+=("T _U${arch}_$name")
    done
    if [[ "$arch" == arm ]]; then
        exports+=("T _Uarm_search_unwind_table" "D _Uarm_unwind_method")
    fi
    check_exports "$LIBUNWIND_GENERIC" "${exports[@]}"
    exit 0
fi

check_soname "$LIBUNWIND" "libunwind.so.11"
check_soname "$LIBUNWIND_GENERIC" "libunwind-x86_64.so.11"

# The reference in diff-test.sh uses Meson's debug_logs=false. Both
# x86-64 namespaces omit _UIx86_64_debug_level. verify-phase0.sh projects
# the debug-logging-enabled XML baseline onto this configuration.

# Meson's debug_frame=enabled adds dwarf_find_debug_frame in both
# namespaces. The XML was generated with auto, disabled on x86-64.
check_exports "$LIBUNWIND" \
    "T _ULx86_64_apply_reg_state" \
    "T _ULx86_64_create_addr_space" \
    "T _ULx86_64_destroy_addr_space" \
    "T _ULx86_64_dwarf_find_debug_frame" \
    "T _ULx86_64_dwarf_find_unwind_table" \
    "T _ULx86_64_dwarf_search_unwind_table" \
    "T _ULx86_64_get_elf_filename" \
    "T _ULx86_64_get_elf_filename_by_ip" \
    "T _ULx86_64_get_fpreg" \
    "T _ULx86_64_get_proc_info" \
    "T _ULx86_64_get_proc_info_by_ip" \
    "T _ULx86_64_get_proc_info_in_range" \
    "T _ULx86_64_get_proc_name" \
    "T _ULx86_64_get_proc_name_by_ip" \
    "T _ULx86_64_get_reg" \
    "T _ULx86_64_get_save_loc" \
    "T _ULx86_64_init_local" \
    "T _ULx86_64_init_local2" \
    "T _ULx86_64_init_remote" \
    "T _ULx86_64_is_plt_entry" \
    "T _ULx86_64_is_signal_frame" \
    "D _ULx86_64_local_addr_space" \
    "T _ULx86_64_reg_states_iterate" \
    "T _ULx86_64_resume" \
    "T _ULx86_64_set_cache_size" \
    "T _ULx86_64_set_caching_policy" \
    "T _ULx86_64_set_fpreg" \
    "T _ULx86_64_set_iterate_phdr_function" \
    "T _ULx86_64_set_reg" \
    "T _ULx86_64_step" \
    "T _U_dyn_cancel" \
    "T _U_dyn_info_list_addr" \
    "T _U_dyn_register" \
    "T _Ux86_64_flush_cache" \
    "T _Ux86_64_get_accessors" \
    "T _Ux86_64_get_elf_image" \
    "T _Ux86_64_get_exe_image_path" \
    "T _Ux86_64_getcontext" \
    "T _Ux86_64_is_fpreg" \
    "T _Ux86_64_regname" \
    "T _Ux86_64_setcontext" \
    "T _Ux86_64_strerror" \
    "W backtrace" \
    "T unw_backtrace" \
    "T unw_backtrace2"
check_backtrace_alias "$LIBUNWIND"

check_exports "$LIBUNWIND_GENERIC" \
    "T _Ux86_64_apply_reg_state" \
    "T _Ux86_64_create_addr_space" \
    "T _Ux86_64_destroy_addr_space" \
    "T _Ux86_64_dwarf_find_debug_frame" \
    "T _Ux86_64_dwarf_find_unwind_table" \
    "T _Ux86_64_dwarf_search_unwind_table" \
    "T _Ux86_64_flush_cache" \
    "T _Ux86_64_get_accessors" \
    "T _Ux86_64_get_elf_filename" \
    "T _Ux86_64_get_elf_filename_by_ip" \
    "T _Ux86_64_get_elf_image" \
    "T _Ux86_64_get_exe_image_path" \
    "T _Ux86_64_get_fpreg" \
    "T _Ux86_64_get_proc_info" \
    "T _Ux86_64_get_proc_info_by_ip" \
    "T _Ux86_64_get_proc_info_in_range" \
    "T _Ux86_64_get_proc_name" \
    "T _Ux86_64_get_proc_name_by_ip" \
    "T _Ux86_64_get_reg" \
    "T _Ux86_64_get_save_loc" \
    "T _Ux86_64_init_local" \
    "T _Ux86_64_init_local2" \
    "T _Ux86_64_init_remote" \
    "T _Ux86_64_is_fpreg" \
    "T _Ux86_64_is_plt_entry" \
    "T _Ux86_64_is_signal_frame" \
    "D _Ux86_64_local_addr_space" \
    "T _Ux86_64_reg_states_iterate" \
    "T _Ux86_64_regname" \
    "T _Ux86_64_resume" \
    "T _Ux86_64_set_cache_size" \
    "T _Ux86_64_set_caching_policy" \
    "T _Ux86_64_set_fpreg" \
    "T _Ux86_64_set_iterate_phdr_function" \
    "T _Ux86_64_set_reg" \
    "T _Ux86_64_step" \
    "T _Ux86_64_strerror"
