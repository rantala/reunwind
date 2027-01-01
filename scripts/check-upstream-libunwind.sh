#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Clean-room drift check against upstream libunwind. Compares only public
# contracts (include/api/, src/abi/, tests/, doc/), stages headers with
# UPSTREAM_LIBUNWIND, verifies x86-64 ABI baselines, builds upstream out of
# tree, checks upstream exports, and runs scripts/diff-test.sh against it.
# Never reads, diffs, or prints upstream src/ implementation files,
# include/tdep-*, or include/libunwind_i.h.
#
# Usage:
#   scripts/check-upstream-libunwind.sh [--out DIR] [--summary FILE] [--strict-headers]
#
# Environment:
#   UPSTREAM_URL    git URL (default: https://github.com/libunwind/libunwind.git)
#   UPSTREAM_REF    branch, tag, or commit (default: master)
#   UPSTREAM_DIR    use an existing checkout instead of cloning
#   REUNWIND_STAGE  use an existing x86-64 abi-stage directory
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

out=""
summary_file=""
strict_headers=0

usage() {
    sed -n '12,20p' "${BASH_SOURCE[0]}" >&2
    exit 2
}

while (($#)); do
    case "$1" in
        --out)
            (($# >= 2)) || usage
            out=$2
            shift 2
            ;;
        --summary)
            (($# >= 2)) || usage
            summary_file=$2
            shift 2
            ;;
        --strict-headers)
            strict_headers=1
            shift
            ;;
        -h | --help)
            sed -n '5,20p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) usage ;;
    esac
done

work=$(mktemp -d "${TMPDIR:-/tmp}/reunwind-upstream-check.XXXXXX")
trap 'rm -rf "$work"' EXIT

if [[ -z $out ]]; then
    out="$work/out"
fi
mkdir -p "$out"
out=$(realpath "$out")

export DEBUGINFOD_URLS=""
export LC_ALL=C

pin_sha=$(git -C "$root/vendor/libunwind" rev-parse HEAD)
upstream_url=${UPSTREAM_URL:-https://github.com/libunwind/libunwind.git}
upstream_ref=${UPSTREAM_REF:-master}

results=()
failed=0
record() {
    local check=$1 status=$2 detail=$3
    results+=("| $check | $status | $detail |")
    if [[ $status == FAIL ]]; then
        failed=1
    fi
}

# 1. Fetch upstream and summarize public-surface drift only.
up=${UPSTREAM_DIR:-}
if [[ -n $up ]]; then
    up=$(realpath "$up")
    [[ -f $up/meson.build ]] || {
        echo "check-upstream-libunwind.sh: UPSTREAM_DIR=$up has no meson.build" >&2
        exit 1
    }
else
    up="$work/upstream"
    git init -q "$up"
    git -C "$up" remote add origin "$upstream_url"
    git -C "$up" fetch -q --depth 1 origin "$upstream_ref"
    git -C "$up" checkout -q FETCH_HEAD
fi

up_sha=$(git -C "$up" rev-parse HEAD)
up_date=$(git -C "$up" show -s --format='%cs' HEAD)

public_dirs=(include/api src/abi tests doc)
surface_log="$out/public-surface.txt"
: >"$surface_log"
if [[ $up_sha == "$pin_sha" ]]; then
    printf 'Upstream matches pinned commit %s (%s).\n' "${pin_sha:0:12}" "$up_date" >"$surface_log"
    record "Upstream revision" "PASS" "At pin \`${pin_sha:0:12}\` ($up_date)"
else
    if ! git -C "$up" cat-file -e "${pin_sha}^{commit}" 2>/dev/null; then
        git -C "$up" fetch -q --depth 100 origin "$pin_sha" 2>/dev/null || true
    fi
    if git -C "$up" merge-base --is-ancestor "$pin_sha" HEAD 2>/dev/null; then
        count=$(git -C "$up" rev-list --count "$pin_sha..HEAD")
        {
            printf 'Pin:      %s\n' "$pin_sha"
            printf 'Upstream: %s (%s, %s commits ahead)\n\n' "$up_sha" "$up_date" "$count"
            printf 'Changed files in public surface (include/api, src/abi, tests, doc):\n'
            git -C "$up" diff --stat "$pin_sha..HEAD" -- "${public_dirs[@]}"
        } >"$surface_log"
        record "Upstream revision" "WARN" "Moved \`${pin_sha:0:12}\` -> \`${up_sha:0:12}\` ($count commits ahead, $up_date)"
    else
        {
            printf 'Pin:      %s\n' "$pin_sha"
            printf 'Upstream: %s (%s, pin not an ancestor in shallow history)\n\n' "$up_sha" "$up_date"
            printf 'Public surface tree differences (include/api, src/abi, tests, doc):\n'
            for dir in "${public_dirs[@]}"; do
                diff -rq "$root/vendor/libunwind/$dir" "$up/$dir" || true
            done
        } >"$surface_log"
        record "Upstream revision" "WARN" "Moved \`${pin_sha:0:12}\` -> \`${up_sha:0:12}\` ($up_date, shallow diff)"
    fi
fi

# 2. Stage public headers from upstream and check the AArch64 patch.
hdr_dir="$work/upstream-headers"
hdr_log="$out/headers.log"
hdr_diff="$out/headers.diff"
if UPSTREAM_LIBUNWIND="$up" "$root/scripts/stage-headers.sh" "$hdr_dir" >"$hdr_log" 2>&1; then
    if diff -ru --exclude=.reunwind-headers "$root/crates/libunwind-cabi/include" "$hdr_dir" >"$hdr_diff"; then
        record "Header staging" "PASS" "Cleanly staged; matches \`crates/libunwind-cabi/include/\`"
    else
        lines=$(wc -l <"$hdr_diff")
        if ((strict_headers)); then
            record "Header staging" "FAIL" "Staged headers differ ($lines diff lines in \`headers.diff\`)"
        else
            record "Header staging" "WARN" "Staged cleanly; public header drift ($lines diff lines in \`headers.diff\`)"
        fi
    fi
else
    record "Header staging" "FAIL" "\`stage-headers.sh\` failed (patch conflict or new placeholder; see \`headers.log\`)"
fi

# 3. Compare src/abi/ baselines for all seven supported targets.
abi_diff="$out/abi-baselines.diff"
: >"$abi_diff"
abi_arches=(
    aarch64/linux-gnu
    arm/linux-gnu
    loongarch64/linux-gnu
    riscv/linux-gnu/64
    s390x/linux-gnu
    x86/linux-gnu
    x86_64/linux-gnu
)
abi_rc=0
for subpath in "${abi_arches[@]}"; do
    diff -ru "$root/vendor/libunwind/src/abi/$subpath" "$up/src/abi/$subpath" >>"$abi_diff" || abi_rc=1
done
if ((abi_rc == 0)); then
    record "ABI baselines (7 arches)" "PASS" "No drift in \`src/abi/\` baselines"
else
    lines=$(wc -l <"$abi_diff")
    record "ABI baselines (7 arches)" "FAIL" "\`src/abi/\` changed ($lines diff lines in \`abi-baselines.diff\`)"
fi

# Prepare reunwind x86-64 libraries for ABI XML and differential checks.
stage_target="$work/cargo-target"
mkdir -p "$stage_target"
if [[ -n ${REUNWIND_STAGE:-} ]]; then
    stage=$(realpath "$REUNWIND_STAGE")
    for lib in libunwind.so.11 libunwind-x86_64.so.11 libunwind-ptrace.so.0 libunwind-coredump.so.0 libunwind-setjmp.so.0; do
        [[ -e $stage/lib/$lib ]] || {
            echo "check-upstream-libunwind.sh: missing $stage/lib/$lib" >&2
            exit 1
        }
    done
    ln -s "$stage" "$stage_target/abi-stage"
else
    stage="$stage_target/abi-stage"
    mkdir -p "$stage/lib" "$stage/include"
    cargo build --locked --target-dir "$stage_target" \
        -p libunwind-cabi -p libunwind-cabi-x86_64 \
        -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi
    "$root/scripts/stage-headers.sh" "$stage/include"
    cp "$stage_target/debug/libunwind.so" "$stage/lib/libunwind.so.11.0.0"
    ln -s libunwind.so.11.0.0 "$stage/lib/libunwind.so.11"
    ln -s libunwind.so.11 "$stage/lib/libunwind.so"
    cp "$stage_target/debug/libunwind_x86_64.so" "$stage/lib/libunwind-x86_64.so.11.0.0"
    ln -s libunwind-x86_64.so.11.0.0 "$stage/lib/libunwind-x86_64.so.11"
    ln -s libunwind-x86_64.so.11 "$stage/lib/libunwind-x86_64.so"
    cp "$stage_target/debug/libunwind_ptrace.so" "$stage/lib/libunwind-ptrace.so.0.0.0"
    ln -s libunwind-ptrace.so.0.0.0 "$stage/lib/libunwind-ptrace.so.0"
    ln -s libunwind-ptrace.so.0 "$stage/lib/libunwind-ptrace.so"
    cp "$stage_target/debug/libunwind_coredump.so" "$stage/lib/libunwind-coredump.so.0"
    ln -s libunwind-coredump.so.0 "$stage/lib/libunwind-coredump.so"
    cp "$stage_target/debug/libunwind_setjmp.so" "$stage/lib/libunwind-setjmp.so.0.0.0"
    ln -s libunwind-setjmp.so.0.0.0 "$stage/lib/libunwind-setjmp.so.0"
    ln -s libunwind-setjmp.so.0 "$stage/lib/libunwind-setjmp.so"
fi

# 4. Compare staged reunwind x86-64 libraries against upstream's x86-64 ABI XML.
abi_xml_log="$out/abi-xml.log"
: >"$abi_xml_log"
up_abi_dir="$up/src/abi/x86_64/linux-gnu"
if command -v abidw >/dev/null 2>&1; then
    xml_ok=1
    for pair in \
        "libunwind-coredump.so.0:libunwind-coredump.abi" \
        "libunwind-ptrace.so.0:libunwind-ptrace.abi" \
        "libunwind-setjmp.so.0:libunwind-setjmp.abi"; do
        lib=${pair%%:*}
        xml=${pair#*:}
        if ! "$root/scripts/check-native-abi.sh" "$up_abi_dir/$xml" "$stage/lib/$lib" "$work/$xml" >>"$abi_xml_log" 2>&1; then
            xml_ok=0
        fi
    done
    abi_symbols() {
        grep -E "soname=|<elf-symbol " "$1" | grep -v "is-defined='no'" |
            sed -e "s/version='[^']*'/version='*'/" -e "s/ alias='[^']*'//g" \
                -e "s/ tracking-non-reachable-types='yes'//"
    }
    for base in libunwind libunwind-x86_64; do
        if ! abidw "$stage/lib/$base.so.11" \
            --no-show-locs --no-comp-dir-path --no-corpus-path \
            --drop-undefined-syms --drop-private-types \
            --out-file "$work/$base.abi" >>"$abi_xml_log" 2>&1; then
            xml_ok=0
            continue
        fi
        abi_symbols "$up_abi_dir/$base.abi" | awk '
            /_UIx86_64_debug_level/ { next }
            /_dwarf_find_unwind_table/ {
                symbol = $0
                sub(/_dwarf_find_unwind_table/, "_dwarf_find_debug_frame", symbol)
                print symbol
            }
            { print }
        ' >"$work/$base.expected-symbols"
        if ! diff -u "$work/$base.expected-symbols" <(abi_symbols "$work/$base.abi") >>"$abi_xml_log" 2>&1; then
            xml_ok=0
        fi
    done
    if ((xml_ok)); then
        record "x86-64 ABI XML check" "PASS" "All 5 libraries match upstream \`src/abi/x86_64/linux-gnu/\`"
    else
        record "x86-64 ABI XML check" "FAIL" "ABI XML mismatch (see \`abi-xml.log\`)"
    fi
else
    record "x86-64 ABI XML check" "SKIP" "\`abidw\` not installed"
fi

# 5. Build upstream out of tree, verify exports, and run diff-test.sh.
up_build="$work/up-build"
build_log="$out/upstream-build.log"
sym_log="$out/upstream-symbols.log"
diff_log="$out/diff-test.log"
if command -v meson >/dev/null 2>&1 && command -v ninja >/dev/null 2>&1; then
    if meson setup "$up_build" "$up" -Ddocumentation=disabled -Ddebug_frame=enabled \
        -Dptrace=enabled -Dcoredump=enabled >"$build_log" 2>&1 &&
        ninja -C "$up_build" src/libunwind.so.11.0.0 src/libunwind-x86_64.so.11.0.0 \
            src/libunwind-ptrace.so.0.0.0 src/libunwind-coredump.so.0.1.0 >>"$build_log" 2>&1; then
        record "Upstream build" "PASS" "Built with Meson and Ninja"
        up_so="$up_build/src/libunwind.so.11"
        up_generic="$up_build/src/libunwind-x86_64.so.11"
        if "$root/scripts/check-symbols.sh" "$up_so" "$up_generic" >"$sym_log" 2>&1; then
            record "Upstream exports" "PASS" "Matches pinned SONAMEs and symbol sets"
        else
            record "Upstream exports" "FAIL" "Upstream export or SONAME mismatch (see \`upstream-symbols.log\`)"
        fi
        if CARGO_TARGET_DIR="$stage_target" REF_LIBUNWIND_SO="$up_so" \
            "$root/scripts/diff-test.sh" >"$diff_log" 2>&1; then
            record "Differential (--pinned)" "PASS" "\`diff-test.sh\` passed against upstream \`${up_sha:0:12}\`"
        else
            record "Differential (--pinned)" "FAIL" "\`diff-test.sh\` reported drift (see \`diff-test.log\`)"
        fi
    else
        if [[ -d $up_build/src ]]; then
            ls -1 "$up_build/src" >>"$build_log" 2>/dev/null || true
        fi
        record "Upstream build" "FAIL" "Meson/Ninja build failed or SONAME changed (see \`upstream-build.log\`)"
        record "Upstream exports" "SKIP" "Upstream build failed"
        record "Differential (--pinned)" "SKIP" "Upstream build failed"
    fi
else
    record "Upstream build" "SKIP" "\`meson\` or \`ninja\` not installed"
    record "Upstream exports" "SKIP" "Upstream build skipped"
    record "Differential (--pinned)" "SKIP" "Upstream build skipped"
fi

summary_md="$out/summary.md"
{
    printf '### Upstream libunwind drift check\n\n'
    printf -- '- Pin: `%s`\n' "$pin_sha"
    printf -- '- Upstream (`%s`): `%s` (%s)\n\n' "$upstream_ref" "$up_sha" "$up_date"
    printf '| Check | Status | Details |\n'
    printf '| --- | --- | --- |\n'
    for row in "${results[@]}"; do
        printf '%s\n' "$row"
    done
    if [[ -s $surface_log ]]; then
        printf '\n<details><summary>Public surface summary (include/api, src/abi, tests, doc)</summary>\n\n```text\n'
        cat "$surface_log"
        printf '```\n</details>\n'
    fi
} >"$summary_md"

cat "$summary_md"
if [[ -n $summary_file ]]; then
    if [[ ! -e $summary_file ]] || [[ $(realpath "$summary_file") != "$(realpath "$summary_md")" ]]; then
        cat "$summary_md" >>"$summary_file"
    fi
fi

exit "$failed"
