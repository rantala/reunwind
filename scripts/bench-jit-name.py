#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

"""Measure registered name lookup with the local and generic x86-64 APIs."""

import argparse
import os
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
LENGTHS = (8, 32, 128)


def build(source, target):
    subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "--target-dir",
            target,
            "-p",
            "libunwind-cabi",
            "-p",
            "libunwind-cabi-x86_64",
        ],
        cwd=source,
        check=True,
    )
    lib = target / "release"
    (lib / "libunwind.so.11").symlink_to("libunwind.so")
    (lib / "libunwind-x86_64.so.11").symlink_to("libunwind_x86_64.so")
    return lib


def baseline(revision, work):
    # Build the old libraries in isolation. Use today's headers and benchmark
    # executable for both measurements, without switching the user's checkout.
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"],
        cwd=ROOT,
        text=True,
    ).strip()
    source = work / "source"
    source.mkdir()
    archive = subprocess.check_output(
        ["git", "archive", commit, "Cargo.toml", "Cargo.lock", "crates", "tools"],
        cwd=ROOT,
    )
    subprocess.run(["tar", "-xf", "-"], cwd=source, input=archive, check=True)
    return build(source, work / "baseline")


def measure(exe, lib):
    output = subprocess.check_output(
        [exe],
        env={**os.environ, "LD_LIBRARY_PATH": str(lib)},
        text=True,
    )
    values = {}
    for line in output.splitlines():
        length, _, value, _ = line.split()
        values[int(length)] = float(value)
    if tuple(values) != LENGTHS:
        raise ValueError(f"Unexpected benchmark output: {output!r}")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", help="compare against a Git revision")
    parser.add_argument("--stage", type=Path, help="reuse a staged release build")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="jit-name-") as tmp:
        work = Path(tmp)
        if args.stage:
            current = args.stage.resolve() / "lib"
            include = args.stage.resolve() / "include"
        else:
            current = build(ROOT, work / "current")
            include = ROOT / "crates/libunwind-cabi/include"
        builds = {}
        if args.baseline:
            builds["baseline"] = baseline(args.baseline, work)
        builds["current"] = current

        print("Median thread CPU time, five runs (ns/lookup)")
        print("API       Bytes  " + "  ".join(f"{label:>10}" for label in builds))
        for api in ("local", "generic"):
            exe = work / api
            flag = (
                "-DUNW_LOCAL_ONLY"
                if api == "local"
                else current / "libunwind-x86_64.so.11"
            )
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I",
                    include,
                    ROOT / "tests/c-abi/bench_jit_name.c",
                    flag,
                    current / "libunwind.so.11",
                    "-o",
                    exe,
                ],
                check=True,
            )
            # Alternate builds to spread frequency and load changes across both.
            runs = {label: [] for label in builds}
            for _ in range(5):
                for label, lib in builds.items():
                    runs[label].append(measure(exe, lib))
            for length in LENGTHS:
                times = [
                    median(run[length] for run in samples) for samples in runs.values()
                ]
                print(
                    f"{api:<8}  {length:5}  " + "  ".join(f"{t:10.1f}" for t in times)
                )


if __name__ == "__main__":
    main()
