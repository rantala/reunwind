#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

"""Record PPC64 stacks on a guest kernel and compare native and remote replay."""

import argparse
import os
from pathlib import Path
import runpy
import subprocess
import sys


TRIPLES = {"ppc64": "powerpc64-linux-gnu", "ppc64le": "powerpc64le-linux-gnu"}


def check(compare, scenario, sampled, remote, native):
    for expected in compare["expected_chains"](compare["SCENARIOS"][scenario]):
        leaf = expected[0]
        keys = compare["scenario_sample_keys"](scenario, sampled, leaf)
        name = f"{scenario}/{leaf}"
        # Every required clock sample must reach check_vdso(), even if
        # other vDSO symbols were also sampled during libc startup.
        if scenario == "c_vdso":
            for key in keys:
                if sampled[key][0][1] != "[vdso]":
                    raise SystemExit(f"{name} {key}: expected [vdso], got {sampled[key][0]}")
        # Check the C scenarios through main because libc startup frames
        # vary across sysroots. The assembly workloads end at _start.
        exact = scenario not in ("c_shlib", "c_vdso")
        if not compare["check_scenario"](name, "remote", remote, keys, expected, exact=exact):
            raise SystemExit(f"unexpected remote chains for {leaf}")
        # ppc64-gpr-helpers: native perf can discard the entire chain on a
        # failed restore step. Still require the timestamp and compare every
        # nonempty chain, including the instruction addresses.
        if any(key not in native for key in keys):
            raise SystemExit(f"missing native sample for {leaf}")
        stop = None if exact else len(expected)
        empty = 0
        for key in keys:
            if leaf == "_restgpr0_29" and not native[key]:
                empty += 1
            elif native[key][:stop] != remote[key][:stop]:
                raise SystemExit(f"{name} {key}: native {native[key]}, remote {remote[key]}")
        print(f"{name} native: {len(keys) - empty}/{len(keys)} identical, {empty} empty")


def check_vdso(scenario, sampled, remote, native):
    # Select by mapping before unwinding. With the wrong vDSO, even the
    # symbol name can be missing and perf can print just a timestamp.
    keys = [key for key, frames in sampled.items() if frames and frames[0][1] == "[vdso]"]
    for key in keys:
        chain = remote.get(key, [])
        if not chain or chain[0] != sampled[key][0] or chain != native.get(key):
            raise SystemExit(f"{scenario}/vdso {key}: native {native.get(key)}, remote {chain}")
        if not any(dso != "[vdso]" for _, dso, _ in chain):
            raise SystemExit(f"{scenario}/vdso {key}: missing vDSO caller in {chain}")
    if keys:
        print(f"{scenario}/vdso: {len(keys)} complete chains matched")


def replay(compare, command, data, option, env=None):
    # Compare physical frames. A distro vDSO can include debug info, but
    # the guest initramfs has no addr2line for expanding inline functions.
    result = subprocess.run(
        [*command, "script", option, "--no-inline", "--ns", "-i", data, "-F", "tid,time,ip,sym,dso"],
        cwd=Path(__file__).resolve().parents[1], env=env, text=True, capture_output=True)
    # Native perf can print the same unsupported accessor warning per sample.
    for line in dict.fromkeys(result.stderr.splitlines()):
        print(line, file=sys.stderr)
    result.check_returncode()
    return compare["parse"](result.stdout, strict=True, keep_ip=True)


def workloads(arch, progs, out):
    cc = f"{TRIPLES[arch]}-gcc"
    # Both pinned assembly workloads specify .abiversion 2. They have
    # no libc dependencies, so the BE compiler can also link them.
    for name, scenario in (("edge", "ppc_local"), ("savegpr", "ppc_savegpr")):
        binary = out / name
        subprocess.run([cc, "-mabi=elfv2", "-nostdlib", "-static", "-Wl,--eh-frame-hdr",
                        "-o", binary, progs / f"src/ppc64le/{name}.S"], check=True)
        yield binary, scenario, []

    abi = "elfv1" if arch == "ppc64" else "elfv2"
    flags = [cc, f"-mabi={abi}", "-O2", "-fasynchronous-unwind-tables", "-Wl,--eh-frame-hdr"]
    if arch == "ppc64":
        # Exercise ELFv1 function descriptors with the pinned C callback
        # workload and a real shared library in the recording directory.
        binary = out / "workload"
        subprocess.run([*flags, "-shared", "-fPIC", progs / "src/c/libwork.c",
                        "-o", out / "libwork.so"], check=True)
        subprocess.run([*flags, "-pthread", progs / "src/c/workload.c", f"-L{out}", "-lwork",
                        "-Wl,-rpath,$ORIGIN", "-o", binary], check=True)
        yield binary, "c_shlib", ["20", "c_shlib"]

    # One round of corner.c loads plugin A before scenario_vdso calls
    # clock_gettime. No dependency on sampling a short libc startup call.
    binary = out / "corner"
    subprocess.run([*flags, "-shared", "-fPIC", "-DPLUGIN_A", progs / "src/c/plugin.c",
                    "-o", out / "libplugin-a.so"], check=True)
    subprocess.run([*flags, "-pthread", progs / "src/c/corner.c", "-ldl",
                    "-Wl,-rpath,$ORIGIN", "-o", binary], check=True)
    yield binary, "c_vdso", ["1"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=TRIPLES, default="ppc64le")
    parser.add_argument("perf", type=Path, help="host perf linked with the remote backend")
    parser.add_argument("libdir", type=Path, help="host remote libraries")
    parser.add_argument("guest", type=Path, help="guest perf build and libraries")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    progs = Path(os.environ.get("PROGS", root / "vendor/perf-backtrace-test-progs"))
    compare = runpy.run_path(str(progs / "tools/compare.py"))
    # PowerPC exports __kernel_clock_gettime. The private helpers it
    # calls vary across kernels and are checked against native replay.
    compare["SCENARIOS"]["c_vdso"] = (
        "__kernel_clock_gettime", "clock_gettime", "scenario_vdso", "main")
    arch = args.arch
    guest = args.guest.resolve()
    out = guest / "recordings"
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, LD_LIBRARY_PATH=str(args.libdir.resolve()), PERF_CONFIG="/dev/null")
    loaded = subprocess.check_output(["ldd", args.perf.resolve()], env=env, text=True)
    library = args.libdir.resolve() / "libunwind-ppc64.so.11"
    if f"libunwind-ppc64.so.11 => {library} (" not in loaded:
        raise SystemExit(f"perf did not load {library}")

    def vm(command, *args):
        return [root / "scripts/qemu-vm.sh", command, arch, *args]

    # The runner exposes the host tree read-only under /host.
    tools = Path("/host") / guest.relative_to("/")
    libs = f"{tools}/lib:{tools}/root/usr/lib/{TRIPLES[arch]}"
    # Store the guest kernel's vDSO alongside the recordings. Without
    # its build ID and cached ELF, host perf can open its own x86 vDSO.
    cache = ["--buildid-dir", out / ".debug"]
    host = [args.perf.resolve(), *cache]
    native = vm("run", "-E", f"LD_LIBRARY_PATH={libs}", "-E", "PERF_CONFIG=/dev/null",
                tools / "out/perf", *cache)
    subprocess.run(vm("start", out), cwd=root, check=True)
    try:
        machine = subprocess.check_output(vm("run", "/bin/busybox", "uname", "-m"),
                                          cwd=root, text=True).strip()
        if machine != arch:
            raise SystemExit(f"expected a {arch} guest, got {machine}")
        for binary, scenario, argv in workloads(arch, progs, out):
            data = binary.with_suffix(".data")
            # Some 9p kernels reject writes directly from the perf mmap
            # buffer. Record to guest tmpfs and copy the finished file.
            local = Path("/tmp") / data.name
            expected = compare["expected_chains"](compare["SCENARIOS"][scenario])
            for attempt in range(3):
                # The anonymous [vdso] MMAP2 has no file build ID. Cache
                # every image without unwinding to find the sampled DSOs.
                subprocess.run([*native, "record", "-e", "cpu-clock:u", "-c", "250000",
                                "--call-graph", "dwarf,1024", "--no-buildid-mmap", "--buildid-all",
                                "-o", local, binary, *argv],
                               cwd=root, check=True)
                subprocess.run(vm("run", "/bin/busybox", "cp", local, data), cwd=root, check=True)
                # Select by raw IP before either unwind. A short helper can
                # escape periodic sampling. Never retry a failed unwind.
                sampled = replay(compare, host, data, "--hide-call-graph", env)
                leaves = {frames[0][0] for frames in sampled.values() if frames}
                missing = {chain[0] for chain in expected} - leaves
                if not missing:
                    break
                print(f"{scenario} recording {attempt + 1} missed {sorted(missing)}")
            else:
                raise SystemExit(f"missing samples for {sorted(missing)}")

            remote = replay(compare, host, data, "--unwind-style=libunwind", env)
            reference = replay(compare, native, local, "--unwind-style=libunwind")
            check(compare, scenario, sampled, remote, reference)
            check_vdso(scenario, sampled, remote, reference)
    finally:
        subprocess.run(vm("stop"), cwd=root, check=True)


if __name__ == "__main__":
    main()
