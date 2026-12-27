#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

"""Replay fixed perf recordings with libdw, pinned libunwind, and reunwind."""

import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time


VARIANTS = {"libdw": ("libdw", "pinned"), "pinned": ("libunwind", "pinned"),
            "rust": ("libunwind", "rust")}
UNWIND_LIBS = ("libunwind.so.11", "libunwind-x86_64.so.11")
SAMPLE = re.compile(r"^\s*(\d+)\s+(\d+\.\d+):[ \t]*(.*)$")
FRAME = re.compile(r"^\s*([0-9a-fA-F]+)\s+.+?\s+\((.*)\)\s*$")
RUN_FIELDS = (
    "recording", "variant", "block", "position", "user_seconds", "system_seconds",
    "wall_seconds", "peak_rss_kib", "minor_faults", "major_faults",
    "voluntary_switches", "involuntary_switches",
)
MEMORY_FIELDS = (
    "recording", "variant", "elapsed_seconds", "rss_kib", "pss_kib",
    "pss_anon_kib", "pss_file_kib", "private_dirty_kib", "rss_anon_kib", "vmhwm_kib",
)
STAT_EVENTS = "task-clock,cycles:u,instructions:u,branches:u,branch-misses:u"


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def fingerprint(path):
    path = Path(path).absolute()
    with path.open("rb") as file:
        return {"path": str(path), "sha256": hashlib.file_digest(file, "sha256").hexdigest()}


def replay_env(libdir):
    env = os.environ.copy()
    for name in ("LD_PRELOAD", "LD_AUDIT", "LD_DEBUG", "LD_DEBUG_OUTPUT", "LD_PROFILE"):
        env.pop(name, None)
    env.update(LC_ALL="C", PERF_CONFIG="/dev/null", DEBUGINFOD_URLS="", LD_LIBRARY_PATH=libdir)
    return env


def loaded_libraries(perf, libdir):
    result = subprocess.run(["ldd", perf], env=replay_env(libdir), check=True,
                            capture_output=True, text=True)
    loaded = {}
    for line in result.stdout.splitlines():
        name, sep, location = line.strip().partition(" => ")
        if not sep:
            continue
        if location == "not found":
            raise ValueError(f"{perf} cannot load {name} with libraries in {libdir}")
        loaded[name] = location.rsplit(" (", 1)[0]
    for name in UNWIND_LIBS:
        expected = Path(libdir, name).resolve(strict=True)
        if name not in loaded or Path(loaded[name]).resolve() != expected:
            raise ValueError(f"{perf} resolves {name} to {loaded.get(name)}, expected {expected}")
    if "libdw.so.1" not in loaded:
        raise ValueError(f"{perf} does not load libdw.so.1")
    return {name: fingerprint(path) for name, path in sorted(loaded.items())}


def revision(directory):
    # In an uninitialized submodule, git would report the commit of the parent repository.
    if not (directory / ".git").exists():
        return None
    result = subprocess.run(["git", "-C", directory, "rev-parse", "HEAD"],
                            capture_output=True, text=True)
    if result.returncode:
        return None
    status = subprocess.check_output(
        ["git", "-C", directory, "status", "--porcelain", "--untracked-files=no"], text=True
    )
    return {"path": str(directory.resolve()), "commit": result.stdout.strip(), "dirty": bool(status)}


def prepare_manifest(argv):
    parser = argparse.ArgumentParser(description="Write the prepared perf replay manifest.")
    for name in ("output", "perf", "linux", "workloads"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("perf", "pinned", "rust"):
        parser.add_argument(f"--built-{name}", action="store_true")
        parser.add_argument(f"--{name}-revision")
    parser.add_argument("--asset", action="append", type=Path, default=[])
    parser.add_argument("--symfs", type=Path)
    parser.add_argument("recordings", type=Path, nargs="+")
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parents[1]
    perf = args.perf.resolve(strict=True)
    output = args.output.resolve()
    symfs = args.symfs.resolve(strict=True) if args.symfs else None
    if symfs and not symfs.is_dir():
        raise ValueError(f"Symbol root is not a directory: {symfs}")
    if not os.access(perf, os.X_OK):
        raise ValueError(f"perf is not executable: {perf}")
    libdirs = {name: str(output / name / "lib") for name in ("pinned", "rust")}
    libraries = {name: loaded_libraries(perf, directory) for name, directory in libdirs.items()}
    if all(libraries["pinned"][name]["sha256"] == libraries["rust"][name]["sha256"]
           for name in UNWIND_LIBS):
        raise ValueError("Both variants contain the same libunwind libraries")
    for name in ("libelf.so.1", "libdw.so.1"):
        if libraries["pinned"].get(name) != libraries["rust"].get(name):
            raise ValueError(f"The variants resolve {name} differently")
    env = replay_env(libdirs["pinned"])
    build_options = subprocess.check_output([perf, "version", "--build-options"], env=env, text=True)
    for name in ("libdw-dwarf-unwind", "libunwind"):
        if not re.search(rf"^\s*{name}:\s*\[\s*on\s*\]", build_options, re.MULTILINE):
            raise ValueError(f"{perf} does not report {name} support in version --build-options")

    sources = {}
    for name, directory in (("perf", args.linux), ("pinned", root / "vendor/libunwind"),
                            ("rust", root)):
        supplied = getattr(args, f"{name}_revision")
        built = getattr(args, f"built_{name}")
        if built and supplied:
            raise ValueError(f"--{name}-revision is for a supplied build")
        sources[name] = revision(directory) if built else {"commit": supplied, "supplied": True}
    sources["workloads"] = revision(args.workloads)

    cache = output / "buildid-cache"
    cache.mkdir(exist_ok=True)
    assets = {str(path.absolute()): fingerprint(path) for path in args.asset}
    recordings = []
    seen_paths = set()
    for data in args.recordings:
        data = data.resolve(strict=True)
        if data in seen_paths:
            raise ValueError(f"Recording appears twice: {data}")
        seen_paths.add(data)
        ids = subprocess.check_output(
            [perf, "--buildid-dir", cache, "buildid-list", "-i", data], env=env, text=True
        )
        unavailable = []
        for line in ids.splitlines():
            fields = line.split(maxsplit=1)
            if len(fields) != 2 or not fields[1].startswith("/"):
                continue
            name = fields[1]
            path = symfs / name.lstrip("/") if symfs else Path(name)
            if not path.is_file():
                unavailable.append(str(path))
            elif str(path) not in assets:
                assets[str(path)] = fingerprint(path)
        events = subprocess.check_output(
            [perf, "--buildid-dir", cache, "evlist", "-v", "-i", data], env=env, text=True
        )
        recordings.append({
            "id": f"{len(recordings) + 1:02d}-{data.stem}",
            **fingerprint(data),
            "size_bytes": data.stat().st_size,
            "build_ids": ids.splitlines(),
            "events": events.splitlines(),
            "unavailable_images": sorted(set(unavailable)),
        })

    save_json(output / "manifest.json", {
        "version": 1, "perf": fingerprint(perf), "sources": sources, "build_options": build_options,
        "usage_launcher": fingerprint(output / "perf-bench-usage"),
        "libdirs": libdirs, "libraries": libraries, "buildid_cache": str(cache),
        "symfs": str(symfs) if symfs else None, "assets": list(assets.values()),
        "recordings": recordings,
    })
    print(output / "manifest.json")


def command_for(manifest, recording, style, max_stack):
    command = [manifest["perf"]["path"], "--buildid-dir", manifest["buildid_cache"], "script",
               "--ns", "-i", recording["path"], "-F", "tid,time,ip,sym,symoff,dso",
               "--max-stack", str(max_stack)]
    if manifest["symfs"]:
        command.extend(["--symfs", manifest["symfs"]])
    command.append(f"--unwind-style={style}" if style else "--hide-call-graph")
    return command


def read_chains(path):
    chains, occurrences = {}, Counter()
    current = None
    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            if match := SAMPLE.match(line):
                key = match.group(1, 2)
                current = chains[(*key, occurrences[key])] = []
                occurrences[key] += 1
                line = match[3]
            elif not line.strip():
                current = None
            if current is not None and (frame := FRAME.match(line)):
                current.append((int(frame[1], 16), frame[2]))
    return chains


def validate_case(directory, commands, envs, input_command):
    chains, info, digests = {}, {}, {}
    for name, command in (("input", input_command), *commands.items()):
        destination = directory / f"{name}.txt"
        with destination.open("wb") as out, (directory / f"{name}.err").open("wb") as err:
            result = subprocess.run(command, env=envs.get(name, envs["pinned"]), stdout=out, stderr=err)
        if result.returncode:
            raise ValueError(f"{name} validation exited with {result.returncode} in {directory}")
        chains[name] = read_chains(destination)
        depths = [len(chain) for chain in chains[name].values()]
        digests[name] = fingerprint(destination)["sha256"]
        info[name] = {
            "samples": len(depths), "frames": sum(depths), "no_frames": depths.count(0),
            "no_caller": sum(depth < 2 for depth in depths),
            "median_depth": statistics.median(depths) if depths else None,
            "max_depth": max(depths, default=0), "output_bytes": destination.stat().st_size,
        }
    if not chains["input"]:
        raise ValueError(f"No input sample headers were decoded in {directory}")

    pairs = {}
    for a, b in (("pinned", "libdw"), ("rust", "libdw"), ("rust", "pinned")):
        keys_a, keys_b, inputs = chains[a].keys(), chains[b].keys(), chains["input"].keys()
        common = keys_a & keys_b
        differences = sum(chains[a][key] != chains[b][key] for key in common)
        pairs[f"{a}/{b}"] = {
            "same_output": digests[a] == digests[b],
            "only_first": len(keys_a - keys_b), "only_second": len(keys_b - keys_a),
            "different_chains": differences, "first_shorter": sum(
                len(chains[a][key]) < len(chains[b][key]) for key in common
            ), "second_shorter": sum(
                len(chains[b][key]) < len(chains[a][key]) for key in common
            ),
            "comparable": (
                keys_a == keys_b == inputs and differences == 0 and
                info[a]["max_depth"] > 1 and info[b]["max_depth"] > 1
            ),
        }
    return {"variants": info, "pairs": pairs}


def proc_fields(path):
    fields = {}
    for line in path.read_text().splitlines():
        name, _, value = line.partition(":")
        if value.strip().endswith(" kB"):
            fields[name] = int(value.split()[0])
    return fields


def memory_sample(pid):
    proc = Path("/proc") / str(pid)
    try:
        status = proc_fields(proc / "status")
        rollup = proc_fields(proc / "smaps_rollup")
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    return {**{field: rollup.get(key) for field, key in (
        ("rss_kib", "Rss"), ("pss_kib", "Pss"), ("pss_anon_kib", "Pss_Anon"),
        ("pss_file_kib", "Pss_File"), ("private_dirty_kib", "Private_Dirty"),
    )}, "rss_anon_kib": status.get("RssAnon"), "vmhwm_kib": status.get("VmHWM")}


def timed_replay(launcher, command, env, cpu, log):
    original_affinity = os.sched_getaffinity(0)
    with log.open("wb") as err:
        os.sched_setaffinity(0, {cpu})
        try:
            result = subprocess.run([launcher, *command], env=env, stdout=subprocess.PIPE,
                                    stderr=err, text=True)
        finally:
            os.sched_setaffinity(0, original_affinity)
    if result.returncode:
        raise ValueError(f"perf script exited with {result.returncode}; see {log}")
    return json.loads(result.stdout)


def monitored_replay(command, env, cpu, log, *, interval=None):
    original_affinity = os.sched_getaffinity(0)
    with open(os.devnull, "wb") as null, log.open("wb") as err:
        actions = [(os.POSIX_SPAWN_DUP2, null.fileno(), 1), (os.POSIX_SPAWN_DUP2, err.fileno(), 2)]
        os.sched_setaffinity(0, {cpu})
        try:
            start = time.monotonic_ns()
            pid = os.posix_spawn(command[0], command, env, file_actions=actions)
        finally:
            os.sched_setaffinity(0, original_affinity)
        samples = []
        try:
            while True:
                finished, status = os.waitpid(pid, 0 if interval is None else os.WNOHANG)
                if finished:
                    break
                elapsed = (time.monotonic_ns() - start) / 1e9
                sample = memory_sample(pid)
                if sample is not None:
                    samples.append({"elapsed_seconds": elapsed, **sample})
                time.sleep(interval)
        except BaseException:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
            raise
    status = os.waitstatus_to_exitcode(status)
    if status:
        raise ValueError(f"perf exited with {status}; see {log}")
    return samples


def verify_manifest(manifest):
    if manifest["version"] != 1:
        raise ValueError("Unsupported manifest version")
    for asset in (manifest["perf"], manifest["usage_launcher"], *manifest["recordings"], *manifest["assets"]):
        if fingerprint(asset["path"])["sha256"] != asset["sha256"]:
            raise ValueError(f"File has changed since preparation: {asset['path']}")
    for recording in manifest["recordings"]:
        for path in recording.get("unavailable_images", ()):
            if Path(path).is_file():
                raise ValueError(f"A previously unavailable image is now present: {path}")
    for variant, libdir in manifest["libdirs"].items():
        if loaded_libraries(manifest["perf"]["path"], libdir) != manifest["libraries"][variant]:
            raise ValueError(f"Resolved {variant} libraries have changed since preparation")


def host_cpu_info(cpu):
    cpu_sysfs = Path(f"/sys/devices/system/cpu/cpu{cpu}")
    result = {}
    for label, path in (
        ("thread_siblings", cpu_sysfs / "topology/thread_siblings_list"),
        ("governor", cpu_sysfs / "cpufreq/scaling_governor"),
    ):
        try:
            result[label] = path.read_text().strip()
        except OSError:
            result[label] = None
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            result["model"] = line.partition(":")[2].strip()
            break
    return result


def positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def run_benchmark(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="new directory for run artifacts")
    parser.add_argument("--cpu", type=int, help="replay CPU (default first allowed CPU)")
    parser.add_argument("--sampler-cpu", type=int,
                        help="memory sampler CPU (default a different core when available)")
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--repeats", type=positive_int, default=12)
    parser.add_argument("--seed", type=int, default=0)
    # perf script(1) defaults --max-stack to the kernel perf_event_max_stack default.
    parser.add_argument("--max-stack", type=positive_int, default=127)
    parser.add_argument("--memory-interval-ms", type=positive_int, default=50)
    parser.add_argument("--stat-perf", help="optionally run this perf stat executable in a separate pass")
    args = parser.parse_args(argv)
    if args.warmups < 0:
        parser.error("--warmups must be nonnegative")
    allowed = os.sched_getaffinity(0)
    cpu = min(allowed) if args.cpu is None else args.cpu
    if cpu not in allowed:
        parser.error(f"replay CPU {cpu} is outside the affinity mask")
    cpu_info = host_cpu_info(cpu)
    other_cpus = sorted(allowed - {cpu})
    sampler = args.sampler_cpu
    if sampler is None:
        sampler = next((other for other in other_cpus if host_cpu_info(other)["thread_siblings"]
                        != cpu_info["thread_siblings"]), (other_cpus or [cpu])[0])
    if sampler not in allowed:
        parser.error(f"sampler CPU {sampler} is outside the affinity mask")
    stat_perf = shutil.which(args.stat_perf) if args.stat_perf else None
    if args.stat_perf and not stat_perf:
        parser.error(f"cannot find counter executable {args.stat_perf}")

    manifest = json.loads(args.manifest.read_text())
    verify_manifest(manifest)
    launcher = manifest["usage_launcher"]["path"]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    metadata = {
        "manifest": manifest, "kernel": os.uname().release, "cpu_info": cpu_info,
        "cpu": cpu, "sampler_cpu": sampler, "seed": args.seed, "warmups": args.warmups,
        "repeats": args.repeats, "max_stack": args.max_stack,
        "memory_interval_ms": args.memory_interval_ms,
        "stat_perf": fingerprint(stat_perf) if stat_perf else None,
    }
    save_json(output / "run.json", metadata)
    envs = {name: replay_env(manifest["libdirs"][library]) for name, (_, library) in VARIANTS.items()}
    rng = random.Random(args.seed)
    validation, counters = {}, {}

    with (output / "runs.csv").open("w", newline="") as run_file, \
            (output / "memory.csv").open("w", newline="") as memory_file:
        runs = csv.DictWriter(run_file, fieldnames=RUN_FIELDS)
        memory = csv.DictWriter(memory_file, fieldnames=MEMORY_FIELDS)
        runs.writeheader()
        memory.writeheader()
        for data in manifest["recordings"]:
            name = data["id"]
            directory = output / name
            directory.mkdir()
            print(f"Replaying {name}", flush=True)
            commands = {variant: command_for(manifest, data, style, args.max_stack)
                        for variant, (style, _) in VARIANTS.items()}
            save_json(directory / "commands.json", commands)
            validation[name] = validate_case(
                directory, commands, envs, command_for(manifest, data, None, args.max_stack)
            )
            save_json(output / "validation.json", validation)

            for block in range(-args.warmups, args.repeats):
                order = list(VARIANTS)
                rng.shuffle(order)
                for position, variant in enumerate(order):
                    numbers = timed_replay(launcher, commands[variant], envs[variant], cpu,
                                           directory / f"{variant}.{block}.err")
                    if block >= 0:
                        runs.writerow({"recording": name, "variant": variant, "block": block,
                                       "position": position, **numbers})
            run_file.flush()

            os.sched_setaffinity(0, {sampler})
            try:
                for variant in VARIANTS:
                    samples = monitored_replay(commands[variant], envs[variant], cpu,
                                               directory / f"{variant}.memory.err",
                                               interval=args.memory_interval_ms / 1000)
                    memory.writerows({"recording": name, "variant": variant, **sample}
                                     for sample in samples)
            finally:
                os.sched_setaffinity(0, allowed)
            memory_file.flush()

            if stat_perf:
                counters[name] = {}
                for variant in VARIANTS:
                    stats = directory / f"{variant}.perf-stat.csv"
                    counter_command = [str(Path(stat_perf).absolute()), "stat", "--no-big-num", "-x", ",", "-o",
                                       str(stats), "-e", STAT_EVENTS, "--", *commands[variant]]
                    try:
                        monitored_replay(counter_command, envs[variant], cpu, directory / f"{variant}.stat.err")
                        counters[name][variant] = {"csv": str(stats.relative_to(output))}
                    except ValueError as error:
                        print(f"Counter pass unavailable for {name} {variant}: {error}", file=sys.stderr)
                        counters[name][variant] = {"csv": None, "error_log": f"{name}/{variant}.stat.err"}
    save_json(output / "counters.json", counters)
    save_json(output / "run.json", {**metadata, "complete": True})
    print(output)


if __name__ == "__main__":
    try:
        if sys.argv[1:2] == ["prepare-manifest"]:
            prepare_manifest(sys.argv[2:])
        else:
            run_benchmark(sys.argv[1:])
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"perf benchmark: {error}")
