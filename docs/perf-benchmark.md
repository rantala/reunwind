<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Benchmark perf replay

On x86-64 Linux, use one optimized `perf` executable with both unwind styles
enabled. The benchmark replays each saved recording with libdw, pinned
libunwind, and reunwind. It checks which shared libraries the loader
resolved and uses the same symbol files and script options for every replay.
The libdw run also loads pinned libunwind because they share the same perf
executable.

## Prepare the recordings and builds

Run the commands from the reunwind checkout on x86-64 Linux. You need
a C compiler and Python 3.11 or later. To build all three components from
source, initialize `vendor/libunwind` and install Rust, Meson, Ninja and the
build dependencies for a Linux perf checkout with libdw and libunwind enabled.

Record a workload once with `perf record --call-graph dwarf`, or reuse files
from the [Ubuntu replay matrix](../scripts/perf-ubuntu-matrix.sh) with
`KEEP=1`. Retain the recorded executables, DSOs, and separate debug files at
their original paths or provide a shared `--symfs` root. Preparation hashes
the recorded images it can locate via `perf buildid-list`. Pass `--asset FILE`
for additional debuginfo and any images missing from the build-ID list.
Keep the manifest and staged directories together for reruns.

```sh
scripts/prepare-perf-bench.sh --output target/perf-bench --linux ../linux \
    -- /path/to/indexed.data /path/to/long.data /path/to/unindexed.data
```

[Preparation](../scripts/prepare-perf-bench.sh) builds any omitted component
and records the resolved libraries and their hashes. To reuse existing
builds, pass `--perf`, `--pinned-lib` or `--rust-lib` before the `--` separator.
Supply the corresponding `--perf-revision`, `--pinned-revision` or
`--rust-revision` for provenance.

## Run the benchmark and generate the report

```sh
scripts/bench-perf-replay.py target/perf-bench/manifest.json \
    --output target/perf-bench/baseline
scripts/perf-bench-report.py target/perf-bench/baseline
```

Reuse the manifest for subsequent runs and give each run a new output
directory. To regenerate a report, rerun only the last command.
Use `--cpu` and `--sampler-cpu` on the benchmark command to select allowed
CPUs, preferably on separate physical cores. The driver selects CPUs from
the host affinity mask when the flags are omitted.

## Interpret the results

Each measured block visits all three backends in seeded shuffle order.
The default is two warm-up blocks and twelve measured blocks per recording,
with a fresh process for every replay. The report shows CPU per input sample
and publishes paired CPU ratios only when the sample IDs and callchains
agree. Replays with differing callchains still appear with their measured
time and frame counts. Use longer recordings to reduce the contribution of
process startup and capture useful memory curves.

The run directory contains `run.json`, `runs.csv`, validation output and
diagnostics, and `memory.csv`. The timing pass uses a small launcher to collect
CPU time, elapsed time, peak RSS, page faults and context switches for perf.
A separate replay samples RSS, PSS and private dirty memory from `/proc` at
50 ms intervals by default. Set `--memory-interval-ms` for shorter workloads
or more detailed curves. Use `--stat-perf /usr/bin/perf` for an optional
hardware counter pass. Open `report.html` for the comparisons and memory
curves or read `summary.md` for the tables.

See the [Ubuntu replay results](perf-ubuntu-replay.md) for a comparison
of callchains across toolchains and releases.
