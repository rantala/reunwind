#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Differential perf DWARF unwinding against the toolchains and system libraries of
# several Ubuntu releases on x86-64.
#
#   scripts/perf-ubuntu-matrix.sh [release...]
#
# Releases (default: $RELEASES) are processed one at a time. The steps in $STEPS run in
# order, and then what is no longer needed is pruned:
#
#   build    Install gcc, g++, clang, make and, where the archive has them, lld, mold,
#            gold, Go and Rust in an ubuntu:<release> container, cached as the image
#            ru-perf-matrix:<release>. Build the ../perf-backtrace-test-progs
#            workloads that this toolchain can compile. Copy only the programs and the
#            shared objects they load (found with ldd, plus libgcc_s) to
#            $OUT/<release>/rootfs. Absolute symbolic links in the copy are rewritten
#            to stay inside it.
#   record   Record each program on the host with `perf record --call-graph dwarf`.
#            Dynamic programs start through the release's own dynamic loader with
#            LD_LIBRARY_PATH in the rootfs. The release's libc, libstdc++, libgcc_s
#            and their CFI are what perf unwinds, and perf sees host paths for every
#            DSO. perf itself starts through the host's loader with --library-path,
#            so that the workload inherits LD_LIBRARY_PATH without an intermediate
#            process. Older perf builds can then replay these recordings without
#            picking a stale libc mapping left by an exec in a wrapper such as env
#            or sh. The summary flags any sample that reaches a C or C++ runtime
#            outside the rootfs.
#   compare  Report every recording with unwind.style=libunwind and the pinned
#            upstream libunwind ($REF_LIB) and reunwind ($RUST_LIB), and compare
#            the callchains sample by sample. With LIBDW=1 (default), also run
#            tools/compare.py with the reference library, which compares libunwind
#            with libdw on the same perf.data.
#   prune    (always, unless KEEP=1) Delete the recordings and reports of programs
#            whose callchains match, and the rootfs once no recording needs it.
#
# The summary goes to $OUT/summary.txt. Differing samples are in
# $OUT/<release>/cmp/<program>.diff. Building requires Docker but not root on the
# host. Everything runs at idle CPU and I/O priority, with one container and one
# recording at a time. Remove the cached toolchain images with
# `docker image rm ru-perf-matrix:<release>`.
#
# Environment:
#   RELEASES  default "16.04 18.04 20.04 22.04 24.04 25.10 26.04 26.10 devel"
#   OUT       output directory (default /tmp/ru-ubuntu-matrix)
#   PERF      perf built with libunwind and libdw (default /tmp/perf-reunwind-build/perf)
#   REF_LIB   directory with the reference libunwind.so.11 (default /tmp/perfdiff/ref-lib)
#   RUST_LIB  directory with reunwind's libunwind.so.11
#             (default ${CARGO_TARGET_DIR:-target}/abi-stage/lib from verify-phase0.sh)
#   PROGS     perf-backtrace-test-progs checkout (default: next to the main checkout)
#   STEPS     default "build record compare"
#   PROGRAMS  only these programs (default: everything the release can build)
#   ROUNDS FREQ STACK EVENT MMAP_PAGES   recording parameters (defaults 1, 499, 65528,
#             cycles:u, 512; perf's default 129 pages lose samples with 64 KiB stack dumps)
#   JOBS      parallel reports in the compare step (default 1)
#   BUILD_CPUS  CPUs for the build container (default 4)
#   REBUILD=1   rebuild the rootfs even if it exists
#   LIBDW=0     skip tools/compare.py
#   KEEP=1      keep every recording, report, and rootfs
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELF="$ROOT/scripts/$(basename "$0")"

# The test programs live next to the main checkout, also when this runs from a worktree.
default_progs() {
    local common
    common=$(git -C "$ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || common=$ROOT/.git
    echo "$(dirname "$(dirname "$common")")/perf-backtrace-test-progs"
}

export RELEASES=${RELEASES:-16.04 18.04 20.04 22.04 24.04 25.10 26.04 26.10 devel}
export OUT=${OUT:-/tmp/ru-ubuntu-matrix}
export PERF=${PERF:-/tmp/perf-reunwind-build/perf}
export REF_LIB=${REF_LIB:-/tmp/perfdiff/ref-lib}
export RUST_LIB=${RUST_LIB:-${CARGO_TARGET_DIR:-$ROOT/target}/abi-stage/lib}
export PROGS=${PROGS:-$(default_progs)}
export STEPS=${STEPS:-build record compare}
export PROGRAMS=${PROGRAMS:-}
export ROUNDS=${ROUNDS:-1}
export FREQ=${FREQ:-499}
export STACK=${STACK:-65528}
export EVENT=${EVENT:-cycles:u}
export MMAP_PAGES=${MMAP_PAGES:-512}
export JOBS=${JOBS:-1}
export BUILD_CPUS=${BUILD_CPUS:-4}
export REBUILD=${REBUILD:-}
export LIBDW=${LIBDW:-1}
export KEEP=${KEEP:-}
IMAGE_REPO=ru-perf-matrix

# All work, including the extraction of build results, runs at idle priority.
renice -n 19 -p $$ >/dev/null 2>&1 || true
ionice -c 3 -p $$ >/dev/null 2>&1 || true

# Programs built in every release where the toolchain manages, grouped into sets for
# the summary. dynamic-corner is left out: it finds its plugins next to
# /proc/self/exe, which is the dynamic loader when started through it.
C_PROGS="c-gcc-O0 c-gcc-O1 c-gcc-O2 c-gcc-O3 c-gcc-Os c-gcc-Og
c-clang-O0 c-clang-O1 c-clang-O2 c-clang-O3 c-clang-Os c-clang-Oz
c-gcc-O2-fp c-gcc-O2-nopie c-gcc-O2-debugframe c-gcc-O2-debugframe-split
c-gcc-O2-debugframe-gz c-gcc-O2-fp-nocfi c-gcc-O2-lto c-clang-O2-lto
c-gcc-O2-gold c-gcc-O2-lld c-gcc-O2-mold c-gcc-O2-debugframe-mold
c-gcc-O2-no-eh-frame-hdr c-gcc-O2-stripped c-clang-O2-gas c-clang-O2-lld"
STATIC_PROGS="c-gcc-O2-static c-gcc-O2-static-mold c-gcc-O2-static-pie c-gcc-O2-static-hdr-bfd"
CORNER_PROGS="corner-gcc-O0 corner-gcc-O1 corner-gcc-O2 corner-gcc-O3 corner-gcc-Os corner-gcc-Og
corner-clang-O0 corner-clang-O1 corner-clang-O2 corner-clang-O3 corner-clang-Os corner-clang-Oz
corner-gcc-O2-fp corner-gcc-O2-debugframe corner-gcc-O2-fp-nocfi corner-gcc-O2-mold
corner-gcc-O2-stackclash"
CPP_PROGS="cpp-gcc-O0 cpp-gcc-O1 cpp-gcc-O2 cpp-gcc-O3 cpp-gcc-Os
cpp-clang-O0 cpp-clang-O1 cpp-clang-O2 cpp-clang-O3 cpp-clang-Os pthread-cancel"
RUST_PROGS="rust-debug rust-opt1 rust-release rust-opts rust-lto rust-release-fp"
GO_PROGS="go go-noopt gocgo"
MISC_PROGS="fault-entry splitstack-gcc splitstack-gcc-control"
export ALL_PROGS
ALL_PROGS=$(echo $C_PROGS $STATIC_PROGS $CORNER_PROGS $CPP_PROGS $RUST_PROGS $GO_PROGS $MISC_PROGS)

program_set() {
    local p=$1 set
    for set in C STATIC CORNER CPP RUST GO MISC; do
        local list="${set}_PROGS"
        case " $(echo ${!list}) " in *" $p "*)
            echo "$set" | tr 'A-Z' 'a-z'
            return
            ;;
        esac
    done
    echo other
}

# Runs inside the container as root: install the toolchain.
INSTALL_SCRIPT='
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! apt-get update; then
    # End-of-life releases move to old-releases.ubuntu.com.
    sed -i -E "s#https?://(archive|security)\.ubuntu\.com#http://old-releases.ubuntu.com#g" \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.sources 2>/dev/null
    apt-get update || exit 1
fi
apt-get install -y --no-install-recommends gcc g++ clang make binutils libc6-dev || exit 1
for p in lld mold binutils-gold golang-go rustc cargo; do
    apt-get install -y --no-install-recommends "$p" || echo "optional package $p unavailable"
done
apt-get clean
rm -rf /var/lib/apt/lists/*
'

# Runs inside the container as root: build into /work/bin and stage the programs, the
# shared objects they load, and a description of the release in /stage.
BUILD_SCRIPT='
set -uo pipefail
mkdir -p /work/build /work/bin
tar -C /src --exclude=./bin --exclude=./build --exclude=./data --exclude=./.git -cf - . |
    tar -C /work -xf -
cd /work
# Cargo.lock version 4 needs cargo 1.78; the workload has no dependencies.
rm -f src/rust/Cargo.lock
# -buildvcs exists from Go 1.18.
cat >build/go <<EOF
#!/bin/sh
for a; do
    shift
    if [ "\$a" != -buildvcs=false ] || go help build | grep -q buildvcs; then set -- "\$@" "\$a"; fi
done
exec go "\$@"
EOF
chmod +x build/go
targets=""
for p in $PROGRAMS_TO_BUILD; do targets="$targets bin/$p"; done
nice -n 19 make -k -j"$(nproc)" GO=/work/build/go $targets >build/make.log 2>&1
# Without C++20 coroutines, build the C++ workload without its coroutine scenario.
sed -e "/#include <coroutine>/d" -e "/^struct Task {/,/^int main/{/^int main/!d}" \
    -e "/scenario_coroutine();/d" src/cpp/workload.cpp >build/workload-nocoro.cpp
for p in $PROGRAMS_TO_BUILD; do
    case $p in cpp-*) ;; *) continue ;; esac
    [ -x bin/$p ] && continue
    cxx=g++
    case $p in cpp-clang-*) cxx=clang++ ;; esac
    opt=-${p##*-}
    for std in c++20 c++2a c++17 c++14 c++11; do
        if nice -n 19 $cxx -std=$std $opt -g -pthread -o bin/$p build/workload-nocoro.cpp \
            >>build/make.log 2>&1; then
            echo "$p: built without the coroutine scenario (-std=$std)" >>build/notes.txt
            break
        fi
    done
done
for p in $PROGRAMS_TO_BUILD; do
    [ -x bin/$p ] && echo $p
done >programs.txt
{
    echo "release: $(. /etc/os-release && echo "$VERSION_ID $VERSION_CODENAME")"
    echo "glibc: $(ldd --version | head -n1)"
    echo "gcc: $(gcc --version | head -n1)"
    echo "clang: $(clang --version | head -n1)"
    echo "binutils: $(ld --version | head -n1)"
    echo "lld: $(ld.lld --version 2>/dev/null | head -n1)"
    echo "mold: $(mold --version 2>/dev/null | head -n1)"
    echo "go: $(go version 2>/dev/null)"
    echo "rustc: $(rustc --version 2>/dev/null)"
} >toolchain.txt
# Shared objects: what ldd lists for each program, and libgcc_s, which glibc and
# libstdc++ open at run time.
libs=$({
    for f in bin/*; do
        ldd "$f" 2>/dev/null | awk "\$2 == \"=>\" && \$3 ~ /^\\// { print \$3 } \$1 ~ /^\\// { print \$1 }"
    done
    ldconfig -p | awk "\$1 == \"libgcc_s.so.1\" && /x86-64/ { print \$NF }"
} | sort -u)
# Stage each file and every symbolic link on the way to it, with canonical directories,
# plus the directory links of merged-/usr releases.
for f in /lib64/ld-linux-x86-64.so.2 $libs; do
    n=0
    while [ $n -lt 16 ]; do
        echo "$(readlink -f "$(dirname "$f")")/$(basename "$f")"
        [ -L "$f" ] || break
        t=$(readlink "$f")
        case $t in /*) f=$t ;; *) f=$(dirname "$f")/$t ;; esac
        n=$((n + 1))
    done
done >build/stage.list
for d in /lib /lib64 /bin; do [ -L $d ] && echo $d; done >>build/stage.list
for f in $libs; do readlink -f "$(dirname "$f")"; done | awk "!seen[\$0]++" >libdirs.txt
mkdir -p /stage/work
cp -a bin programs.txt toolchain.txt libdirs.txt build/make.log /stage/work/
[ -f build/notes.txt ] && cp build/notes.txt /stage/work/
sort -u build/stage.list | tar -cf - -T - 2>/dev/null | tar -C /stage -xf -
'

ensure_image() {
    local rel=$1 image=$IMAGE_REPO:$1 ctr=ru-perf-matrix-install-$1
    if docker image inspect "$image" >/dev/null 2>&1; then
        return
    fi
    docker rm -f "$ctr" >/dev/null 2>&1 || true
    if ! docker run --platform linux/amd64 --name "$ctr" "ubuntu:$rel" \
        bash -c "$INSTALL_SCRIPT" >"$OUT/$rel/install.log" 2>&1; then
        docker rm -f "$ctr" >/dev/null 2>&1 || true
        echo "$rel: toolchain installation failed, see $OUT/$rel/install.log" >&2
        return 1
    fi
    docker commit "$ctr" "$image" >/dev/null
    docker rm "$ctr" >/dev/null
}

remove_tree() {
    if [ -e "$1" ]; then
        chmod -R u+w "$1"
        rm -rf "$1"
    fi
}

# Keep the absolute symbolic links of a rootfs inside it.
fix_rootfs() {
    local root=$1 link target
    while IFS= read -r -d '' link; do
        target=$(readlink "$link")
        ln -sfn "$root$target" "$link"
    done < <(find "$root" -type l -lname '/*' -print0)
}

build_release() {
    local rel=$1 dir=$OUT/$1 ctr=ru-perf-matrix-build-$1 progs f
    mkdir -p "$dir"
    if [ -f "$dir/rootfs/work/programs.txt" ] && [ -z "$REBUILD" ]; then
        echo "$rel: reusing $dir/rootfs"
        return
    fi
    echo "$rel: building"
    ensure_image "$rel" || return 1
    progs=${PROGRAMS:-$ALL_PROGS}
    docker rm -f "$ctr" >/dev/null 2>&1 || true
    docker run --platform linux/amd64 --cpus "$BUILD_CPUS" --name "$ctr" -v "$PROGS:/src:ro" \
        -e PROGRAMS_TO_BUILD="$(echo $progs)" "$IMAGE_REPO:$rel" \
        bash -c "$BUILD_SCRIPT" >"$dir/build.log" 2>&1 || true
    remove_tree "$dir/rootfs"
    mkdir -p "$dir/rootfs"
    docker cp "$ctr:/stage" - | tar -x -C "$dir/rootfs" --no-same-owner --strip-components=1
    docker rm "$ctr" >/dev/null
    fix_rootfs "$dir/rootfs"
    # Keep the build description beside the rootfs, which pruning may remove.
    for f in programs.txt toolchain.txt make.log notes.txt; do
        [ ! -f "$dir/rootfs/work/$f" ] || cp "$dir/rootfs/work/$f" "$dir/$f"
    done
    if [ ! -s "$dir/rootfs/work/programs.txt" ]; then
        echo "$rel: nothing built, see $dir/build.log" >&2
        return 1
    fi
    echo "$rel: built $(wc -l <"$dir/rootfs/work/programs.txt") programs"
}

interp() {
    readelf -l "$1" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p'
}

# Library path of a release rootfs, in host paths.
release_libpath() {
    local root=$OUT/$1/rootfs d path=
    while read -r d; do
        path=${path:+$path:}$root$d
    done <"$root/work/libdirs.txt"
    echo "$path"
}

record_one() {
    local rel=$1 p=$2 root=$OUT/$1/rootfs dir=$OUT/$1 bin loader libpath= workload status
    bin=$root/work/bin/$p
    mkdir -p "$dir/data"
    workload=("$bin" "$ROUNDS")
    if [ -n "$(interp "$bin")" ]; then
        loader=$(readlink -f "$root$(interp "$bin")")
        case $loader in "$root"/*) ;; *)
            echo "$rel/$p: loader $loader is outside $root" >"$dir/data/$p.rec.err"
            echo 1 >"$dir/data/$p.rec.status"
            return
            ;;
        esac
        libpath=$(release_libpath "$rel")
        workload=("$loader" "${workload[@]}")
    fi
    # The workload inherits LD_LIBRARY_PATH, which unlike --library-path also survives
    # corner's fork+execv; perf gets its libunwind through --library-path instead.
    status=0
    LD_LIBRARY_PATH=$libpath "$PERF_LOADER" --library-path "$REF_LIB" "$PERF" record -q \
        --no-buildid-cache -m "$MMAP_PAGES" -e "$EVENT" -F "$FREQ" --call-graph "dwarf,$STACK" \
        -o "$dir/data/$p.data" -- "${workload[@]}" >/dev/null 2>"$dir/data/$p.rec.err" || status=$?
    echo "$status" >"$dir/data/$p.rec.status"
}

compare_one() {
    local rel=$1 p=$2 dir=$OUT/$1 lib name status
    local data=$dir/data/$p.data cmp=$dir/cmp
    mkdir -p "$cmp"
    [ -s "$data" ] || return 0
    for name in ref rust; do
        lib=$REF_LIB
        [ "$name" = rust ] && lib=$RUST_LIB
        status=0
        PERF_CONFIG=$OUT/perfconfig LD_LIBRARY_PATH=$lib "$PERF" script --ns -i "$data" \
            -F tid,time,ip,sym,symoff,dso >"$cmp/$p.$name.txt" 2>"$cmp/$p.$name.err" || status=$?
        echo "$status" >"$cmp/$p.$name.status"
    done
    diff "$cmp/$p.ref.txt" "$cmp/$p.rust.txt" |
        "$ROOT/scripts/annotate-unwind-steps.sh" "$cmp/$p.rust.err" >"$cmp/$p.diff" || true
    python3 -I - "$rel" "$p" "$(program_set "$p")" "$cmp" "$OUT/$rel/rootfs" \
        "$(cat "$dir/data/$p.rec.status" 2>/dev/null || echo 0)" >"$cmp/$p.summary" <<'PY'
import os
import re
import sys

rel, prog, pset, cmp, root, srec = sys.argv[1:]

def samples(name):
    with open(os.path.join(cmp, f"{prog}.{name}.txt"), errors="replace") as f:
        return [s for s in f.read().split("\n\n") if s.strip()]

ref, rust = samples("ref"), samples("rust")
n = max(len(ref), len(rust))
differ = sum(1 for i in range(n) if i >= len(ref) or i >= len(rust) or ref[i] != rust[i])
status = {}
for name in ("ref", "rust"):
    with open(os.path.join(cmp, f"{prog}.{name}.status")) as f:
        status[name] = f.read().strip()
# Every C/C++ runtime library that a sample reaches must come from the release.
runtime = re.compile(r"/(ld-[^/]*\.so[^/]*|lib(c|m|dl|pthread|rt|stdc\+\+|gcc_s)[-.][^/]*)$")
foreign = set()
for chain in ref:
    for line in chain.splitlines()[1:]:
        m = re.search(r"\(([^()]+)\)\s*$", line)
        if m and runtime.search(m.group(1)) and not m.group(1).startswith(root + "/"):
            foreign.add(m.group(1))
print(rel, prog, pset, n, differ, srec, status["ref"], status["rust"], len(foreign),
      ",".join(sorted(foreign)) or "-")
PY
    if [ "$LIBDW" != 0 ]; then
        mkdir -p "$dir/libdw"
        LD_LIBRARY_PATH=$REF_LIB python3 -I "$PROGS/tools/compare.py" --perf "$PERF" "$data" \
            >"$dir/libdw/$p.txt" 2>&1 || true
    fi
}

# Delete the recordings and reports of matching programs, then the rootfs if nothing
# needs it any more.
prune_release() {
    local rel=$1 dir=$OUT/$1 rel_ p n differ srec sref srust nforeign rest s
    [ -z "$KEEP" ] || return 0
    for s in "$dir"/cmp/*.summary; do
        [ -f "$s" ] || continue
        read -r rel_ p rest n differ srec sref srust nforeign rest <"$s"
        if [ "$differ" = 0 ] && [ "$srec" = 0 ] && [ "$sref" = 0 ] && [ "$srust" = 0 ] &&
            [ "$nforeign" = 0 ]; then
            rm -f "$dir/data/$p.data" "$dir/data/$p.rec.status" "$dir/cmp/$p.diff" \
                "$dir/cmp/$p".{ref,rust}.{txt,err,status}
            [ -s "$dir/data/$p.rec.err" ] || rm -f "$dir/data/$p.rec.err"
        fi
    done
    if ! ls "$dir"/data/*.data >/dev/null 2>&1; then
        remove_tree "$dir/rootfs"
    fi
}

# Internal entry point for xargs.
if [ "${1:-}" = __compare ]; then
    compare_one "$2" "$3"
    exit
fi

[ $# -eq 0 ] || RELEASES="$*"
for tool in docker readelf python3; do
    command -v "$tool" >/dev/null || {
        echo "ERROR: $tool not found" >&2
        exit 1
    }
done
for f in "$PERF" "$REF_LIB/libunwind.so.11" "$RUST_LIB/libunwind.so.11" "$PROGS/Makefile"; do
    [ -e "$f" ] || {
        echo "ERROR: $f not found" >&2
        exit 1
    }
done
mkdir -p "$OUT"
printf '[unwind]\n\tstyle = libunwind\n' >"$OUT/perfconfig"
PERF_LOADER=$(interp "$PERF")
if [ -z "$PERF_LOADER" ]; then
    echo "ERROR: $PERF has no program interpreter" >&2
    exit 1
fi

programs_of() {
    local rel=$1 p
    [ -f "$OUT/$rel/programs.txt" ] || return 0
    while read -r p; do
        if [ -z "$PROGRAMS" ] || [[ " $(echo $PROGRAMS) " == *" $p "* ]]; then
            echo "$p"
        fi
    done <"$OUT/$rel/programs.txt"
}

for rel in $RELEASES; do
    for step in $STEPS; do
        case $step in
            build)
                # A pruned release needs its rootfs again to record.
                if [ ! -d "$OUT/$rel/rootfs" ] || [ -n "$REBUILD" ]; then
                    build_release "$rel" || continue 2
                fi
                ;;
            record)
                if [ ! -d "$OUT/$rel/rootfs" ]; then
                    echo "$rel: no rootfs, run the build step" >&2
                    continue 2
                fi
                echo "$rel: recording"
                programs_of "$rel" | while read -r p; do record_one "$rel" "$p"; done
                ;;
            compare)
                echo "$rel: comparing"
                programs_of "$rel" | sed "s/^/$rel /" | xargs -P "$JOBS" -L1 "$SELF" __compare
                ;;
            *)
                echo "ERROR: unknown step $step" >&2
                exit 2
                ;;
        esac
    done
    prune_release "$rel"
done

case " $STEPS " in *" compare "*) ;; *) exit 0 ;; esac

# Summary: per release and program set, then every program with a difference.
summary=$OUT/summary.txt
for rel in $RELEASES; do
    programs_of "$rel" | while read -r p; do
        cat "$OUT/$rel/cmp/$p.summary" 2>/dev/null ||
            echo "$rel $p $(program_set "$p") 0 0 norecord - - 0 -"
    done
done >"$OUT/summary.raw"
python3 -I - "$OUT/summary.raw" "$OUT" >"$summary" <<'PY'
import collections
import os
import sys

raw, out = sys.argv[1:]
rows = [line.split() for line in open(raw) if line.strip()]
table = collections.OrderedDict()
bad = []
for rel, prog, pset, n, differ, srec, sref, srust, nforeign, foreign in rows:
    t = table.setdefault((rel, pset), [0, 0, 0, 0])
    t[0] += 1
    t[1] += int(n)
    t[2] += int(differ)
    t[3] += int(differ) > 0
    if int(differ) or srec != "0" or sref != "0" or srust != "0" or nforeign != "0":
        bad.append((rel, prog, n, differ, srec, sref, srust, foreign))

print(f"{'release':8} {'set':7} {'progs':>5} {'samples':>8} {'differ':>7} {'progs-differ':>12}")
for (rel, pset), (progs, n, differ, pdiff) in table.items():
    print(f"{rel:8} {pset:7} {progs:5} {n:8} {differ:7} {pdiff:12}")
print()
print("Programs with differing samples, a failed recording or report (exit status),")
print("or runtime DSOs outside the rootfs:")
print(f"{'release':8} {'program':28} {'samples':>7} {'differ':>6} record ref rust foreign")
for rel, prog, n, differ, srec, sref, srust, foreign in bad:
    print(f"{rel:8} {prog:28} {n:>7} {differ:>6} {srec:>6} {sref:>3} {srust:>4} {foreign}")

# libunwind (reference library) vs libdw: the tools/compare.py summary row.
print()
print("libunwind vs libdw (tools/compare.py, reference library):")
print(f"{'release':8} {'program':28} samples same lu<dw dw<lu diverge complete(lu/dw)")
for rel, prog, *_ in rows:
    path = os.path.join(out, rel, "libdw", f"{prog}.txt")
    row = "-"
    if os.path.exists(path):
        for line in open(path, errors="replace"):
            fields = line.split()
            if fields and fields[0] == prog and len(fields) >= 8:
                row = " ".join(fields[1:6]) + " " + "".join(fields[6:8])
                break
    print(f"{rel:8} {prog:28} {row}")
PY
cat "$summary"
