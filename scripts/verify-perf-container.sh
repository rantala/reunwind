#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Check DWARF callchains of programs that run in containers, on x86-64.
#
#   scripts/verify-perf-container.sh <perf> <lib-dir> [reference-lib-dir]
#
# <lib-dir> has reunwind's libunwind*.so.11. With a reference directory, every
# recording is also replayed with those libraries and must give the same callchains.
#
# Two Ubuntu containers run different builds of tests/perf/container_app.c at the same
# paths. The shared library of each is stripped, with its debuginfo in a separate file
# below /usr/lib/debug/.build-id. The script checks:
#
#   host       perf on the host attached to both containers: while they run, after they
#              are removed (from the build-ID cache), and with --symfs from an exported
#              root filesystem. With the other container's files, or without the
#              library, no caller may come from the wrong build.
#   container  perf record, script and report inside the container, and a replay of
#              that recording on the host.
#   cgroup     perf record -a --cgroup for one container whose workers fork and exec.
#              The other container must not appear.
#   musl       an Alpine container, including a signal handler.
#
# Requires root, Docker, gcc and musl-gcc. The host's glibc must not be newer than the
# one in $IMAGE. Set IMAGE and MUSL_IMAGE to use other images,
# and SAVE to a new directory name to keep the recordings and reports.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    echo "Usage: $0 <perf> <lib-dir> [reference-lib-dir]" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
perf=$(realpath "$1")
rust_lib=$(realpath "$2")
ref_lib=${3:+$(realpath "$3")}
image=${IMAGE:-ubuntu:24.04}
musl_image=${MUSL_IMAGE:-alpine:3.22}
for tool in docker musl-gcc objcopy readelf python3; do
    command -v "$tool" >/dev/null || {
        echo "ERROR: $tool not found" >&2
        exit 1
    }
done
[ "$(id -u)" = 0 ] || {
    echo "ERROR: attaching to containers and reading their files needs root" >&2
    exit 1
}
for lib in "$rust_lib" ${ref_lib:+"$ref_lib"}; do
    [ -e "$lib/libunwind-x86_64.so.11" ] || {
        echo "ERROR: $lib/libunwind-x86_64.so.11 not found" >&2
        exit 1
    }
done

tmp=$(mktemp -d)
prefix=ru-perf-container-$$
cgroup=
cleanup() {
    docker ps -aq --filter "name=^$prefix-" | xargs -r docker rm -f >/dev/null
    [ -z "$cgroup" ] || rmdir "$cgroup" 2>/dev/null || true
    [ -z "${SAVE:-}" ] || cp -a "$tmp" "$SAVE"
    rm -rf "$tmp"
}
trap cleanup EXIT
export LC_ALL=C PERF_CONFIG=/dev/null DEBUGINFOD_URLS=

# host_perf LIBDIR ARGS...
host_perf() {
    local lib=$1
    shift
    LD_LIBRARY_PATH=$lib "$perf" "$@"
}

# start NAME IMAGE DIR DOCKER-OPTIONS... -- COMMAND...: prints the host PID
start() {
    local name=$prefix-$1 from=$2 dir=$3 options=()
    shift 3
    while [ "$1" != -- ]; do
        options+=("$1")
        shift
    done
    shift
    docker create --name "$name" "${options[@]}" "$from" "$@" >/dev/null
    tar -C "$dir" -cf - --owner=0 --group=0 app usr/lib/debug | docker cp -q - "$name:/"
    docker start "$name" >/dev/null
    docker inspect -f '{{.State.Pid}}' "$name"
}

# The files that a replay needs, from a container's root filesystem
export_root() {
    mkdir -p "$2"
    docker export "$prefix-$1" | tar -C "$2" -xf - app usr/lib/debug usr/lib/x86_64-linux-gnu/libc.so.6
}

# check LABEL DATA BUILD CHAIN-MODE PERF-SCRIPT-OPTIONS...
#
# CHAIN-MODE is chain or signal (the complete chain is required in at least 95% of the
# samples that start in the leaf), or partial (the files of libwork.so are missing:
# the chain in $tmp/complete must be right up to that library's first frame. Below it,
# the frame-pointer fallback may guess or give up).
check() {
    local label=$1 data=$2 build=$3 mode=$4 lib out
    shift 4
    for lib in "$rust_lib" ${ref_lib:+"$ref_lib"}; do
        out=$tmp/script.rust
        [ "$lib" = "$rust_lib" ] || out=$tmp/script.ref
        host_perf "$lib" --buildid-dir "$cache" script --ns --unwind-style=libunwind --no-inline -F pid,time,ip,sym \
            -i "$data" "$@" >"$out" 2>"$out.err"
    done
    if [ -n "$ref_lib" ] && ! cmp -s "$tmp/script.rust" "$tmp/script.ref"; then
        echo "$label: the callchains differ from the reference library" >&2
        diff "$tmp/script.ref" "$tmp/script.rust" | head -40 >&2
        exit 1
    fi
    check_script "$label" "$tmp/script.rust" "$build" "$mode" "$tmp/complete"
}

# report DATA NAME...: perf report's caller output must show every NAME
report() {
    local data=$1 name
    shift
    host_perf "$rust_lib" --buildid-dir "$cache" report --stdio --unwind-style=libunwind \
        --no-inline --no-children -g graph,0.5,callee,function -i "$data" >"$tmp/report" 2>/dev/null
    for name; do
        grep -qw "$name" "$tmp/report" || {
            echo "perf report does not show $name" >&2
            exit 1
        }
    done
}

check_script() {
    python3 -I - "$@" <<'PY'
import re
import sys

label, path, build, mode, *complete = sys.argv[1:]


def read(path):
    """Map each sample's header (pid and time) to its (address, name) frames."""
    chains = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            header = re.match(r"\s*(\d+)\s+(\d+\.\d+):", line)
            frame = re.match(r"\s+([0-9a-f]+) (.+)", line)
            if header:
                chain = chains.setdefault(header.groups(), [])
            elif frame:
                chain.append((frame[1], frame[2].strip()))
    return chains


samples = read(path)
other = "b" if build == "a" else "a"
foreign = [c for c in samples.values() if any(n.startswith(other + "_") for _, n in c)]
if foreign:
    sys.exit(f"{label}: {len(foreign)} samples have a frame of the other build: {foreign[0]}")
if mode == "partial":
    truth = read(complete[0])
    checked = {k: c for k, c in samples.items() if c and k in truth}
    known = {k: [ip for ip, _ in truth[k]][:3] for k in checked}
    good = [k for k, c in checked.items() if [ip for ip, _ in c][:3] == known[k][:len(c)]]
    print(f"{label}: {len(good)}/{len(checked)} chains are right up to the library")
    if len(checked) < 20 or len(good) != len(checked):
        sys.exit(f"{label}: " + next((f"expected {truth[k]}, got {c}"
                                      for k, c in checked.items() if k not in good), "too few samples"))
    sys.exit()

names = [[n for _, n in c] for c in samples.values() if c]
expected = ["leaf", "callback", "lib_inner", "lib_outer", "run"]
expected = [f"{build}_{name}" for name in expected] + ["main"]
leaves = [c for c in names if c[0] == expected[0]]
if mode == "signal":
    # The name of the signal trampoline depends on the libc's symbols.
    expected = [f"{build}_leaf", f"{build}_handler", "(signal frame)", f"{build}_run", "main"]
    good = [c for c in leaves if c[:2] == expected[:2] and c[3:5] == expected[3:]]
else:
    good = [c for c in leaves if c[:len(expected)] == expected]
print(f"{label}: {len(good)}/{len(leaves)} leaf samples unwind as expected")
if len(leaves) < 20:
    sys.exit(f"{label}: too few of the {len(samples)} samples start in {expected[0]}")
if len(good) < 0.95 * len(leaves):
    sys.exit(f"{label}: expected {expected}, got {next(c for c in leaves if c not in good)}")
PY
}

"$root/scripts/build-container-app.sh" "$tmp/a" a gcc
"$root/scripts/build-container-app.sh" "$tmp/b" b gcc -DPADDED
"$root/scripts/build-container-app.sh" "$tmp/m" m musl-gcc
record=(-e cpu-clock:u -F 499 --call-graph dwarf,16384 -m 512)

# Host perf, container workloads
pid_a=$(start a "$image" "$tmp/a" -- /app/app chain 60)
pid_b=$(start b "$image" "$tmp/b" -- /app/app chain 60)
host_perf "$rust_lib" --buildid-dir "$tmp/cache" record -q "${record[@]}" \
    -p "$pid_a,$pid_b" -o "$tmp/host.data" -- sleep 1 2>"$tmp/record.err"
# The build-ID cache also gets the separate debuginfo from inside the containers.
cache=$tmp/cache
check "host perf, container a running" "$tmp/host.data" a chain --pid "$pid_a"
check "host perf, container b running" "$tmp/host.data" b chain --pid "$pid_b"
report "$tmp/host.data" a_lib_inner b_lib_inner
export_root a "$tmp/root-a"
export_root b "$tmp/root-b"
docker rm -f "$prefix-a" "$prefix-b" >/dev/null
check "host perf, container a removed" "$tmp/host.data" a chain --pid "$pid_a"
check "host perf, container b removed" "$tmp/host.data" b chain --pid "$pid_b"

# The same recording without the cache
cache=$tmp/no-cache
check "exported root of a" "$tmp/host.data" a chain --pid "$pid_a" --symfs "$tmp/root-a"
cp "$tmp/script.rust" "$tmp/complete"
check "exported root of b" "$tmp/host.data" b chain --pid "$pid_b" --symfs "$tmp/root-b"
check "a with the files of b" "$tmp/host.data" a partial --pid "$pid_a" --symfs "$tmp/root-b"
mv "$tmp/root-a/app/libwork.so" "$tmp/root-a/usr/lib/debug" "$tmp/"
check "a without its library and debuginfo" "$tmp/host.data" a partial --pid "$pid_a" --symfs "$tmp/root-a"

# perf inside the container
bundle=$tmp/bundle
mkdir -p "$bundle/lib"
cp "$perf" "$bundle/perf"
LD_LIBRARY_PATH=$rust_lib ldd "$perf" | awk '$2 == "=>" { print $3 } $1 ~ /^\// { print $1 }' |
    sort -u | xargs cp -L -t "$bundle/lib"
cat >"$bundle/run.sh" <<'SH'
set -e
perf() { /perf/lib/ld-linux-x86-64.so.2 --library-path /perf/lib /perf/perf "$@"; }
export LC_ALL=C PERF_CONFIG=/dev/null DEBUGINFOD_URLS= HOME=/tmp
perf record -N -e cpu-clock:u -F 499 --call-graph dwarf,16384 -m 512 -o /tmp/own.data -- /app/app chain 1
perf script --ns --unwind-style=libunwind --no-inline -F pid,time,ip,sym -i /tmp/own.data >/tmp/own.script
perf report --stdio --unwind-style=libunwind --no-inline --no-children -g graph,0.5,callee,function \
    -i /tmp/own.data >/tmp/own.report
SH
# Without IPC_LOCK the ring buffers count against a limit shared with the host's root.
start c "$image" "$tmp/a" --cap-add PERFMON --cap-add SYS_PTRACE --cap-add IPC_LOCK \
    --security-opt seccomp=unconfined -v "$bundle:/perf:ro" -- sh /perf/run.sh >/dev/null
status=$(docker wait "$prefix-c")
if [ "$status" != 0 ]; then
    docker logs "$prefix-c" >&2
    echo "perf inside the container failed with status $status" >&2
    exit 1
fi
for f in data script report; do docker cp -q "$prefix-c:/tmp/own.$f" "$tmp/own.$f"; done
export_root c "$tmp/root-c"
docker rm "$prefix-c" >/dev/null
check_script "container perf, inside" "$tmp/own.script" a chain
grep -qw a_lib_inner "$tmp/own.report"
check "container perf, replayed on the host" "$tmp/own.data" a chain --symfs "$tmp/root-c"
if ! diff <(sed 's/[[:space:]]*$//' "$tmp/own.script") <(sed 's/[[:space:]]*$//' "$tmp/script.rust") >"$tmp/own.diff"; then
    echo "The host replay differs from perf script inside the container:" >&2
    head -20 "$tmp/own.diff" >&2
    exit 1
fi

# One container from the host by cgroup. perf uses the perf_event hierarchy of cgroup v1
# or, without one, the cgroup v2 mount.
start d "$image" "$tmp/b" -- /app/app chain 60 >/dev/null
pid_e=$(start e "$image" "$tmp/a" -- sh -c 'until [ -e /go ]; do sleep 0.05; done; /app/app forks 1.5; sleep 60')
v1=$(awk '$3 == "cgroup" && $4 ~ /(^|,)perf_event(,|$)/ { print $2; exit }' /proc/mounts)
v2=$(awk '$3 == "cgroup2" { print $2; exit }' /proc/mounts)
if [ -n "$v1" ]; then
    path=$(sed -n 's/^[0-9]*:\([^:]*,\)*perf_event\(,[^:]*\)*://p' "/proc/$pid_e/cgroup")
else
    path=$(sed -n 's/^0:://p' "/proc/$pid_e/cgroup")
fi
if [ "$path" = / ]; then
    # Docker manages other v1 hierarchies only: put the container in a v2 group.
    path=/$prefix
    cgroup=$v2$path
    mkdir "$cgroup"
    echo "$pid_e" >"$cgroup/cgroup.procs"
fi
host_perf "$rust_lib" --buildid-dir "$tmp/cache" record -q "${record[@]}" -a --cgroup "${path#/}" \
    -o "$tmp/cgroup.data" -- sh -c "docker exec $prefix-e touch /go; sleep 2" 2>>"$tmp/record.err"
cache=$tmp/cache
check "cgroup, workers that fork and exec" "$tmp/cgroup.data" a chain
python3 -I - "$tmp/script.rust" <<'PY'
import re
import sys

with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
    pids = set(re.findall(r"^\s*(\d+)\s+\d+\.\d+:", f.read(), re.MULTILINE))
print(f"cgroup: samples from {len(pids)} processes")
if len(pids) < 5:
    sys.exit("cgroup: the forked workers are missing")
PY

# musl: a shared library and a signal handler in an Alpine container
for mode in chain signal; do
    pid=$(start "m-$mode" "$musl_image" "$tmp/m" -- /app/app "$mode" 60)
    host_perf "$rust_lib" --buildid-dir "$tmp/cache" record -q "${record[@]}" \
        -p "$pid" -o "$tmp/musl-$mode.data" -- sleep 1 2>>"$tmp/record.err"
    docker rm -f "$prefix-m-$mode" >/dev/null
    check "musl container, $mode" "$tmp/musl-$mode.data" m "$mode"
done
