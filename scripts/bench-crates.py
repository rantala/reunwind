#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

"""Run Criterion crate benchmarks, save JSON snapshots, and gate regressions."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PACKAGES = (
    "reunwind-dwarf",
    "reunwind-elf",
    "reunwind-cabi-common",
    "reunwind-os",
    "reunwind-arch-x86_64",
    "reunwind-arch-aarch64",
)


def bench_env(target_dir: Path | None, criterion_home: Path) -> dict[str, str]:
    env = os.environ.copy()
    flags = env.get("RUSTFLAGS", "").strip()
    if "force-unwind-tables" not in flags:
        flags = f"{flags} -Cforce-unwind-tables=yes".strip()
    env["RUSTFLAGS"] = flags
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CRITERION_HOME"] = str(criterion_home)
    return env


def git_rev(cwd: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=cwd,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def rustc_version() -> str:
    try:
        return subprocess.check_output(["rustc", "--version"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(errors="replace").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def build_benches(
    source: Path,
    packages: list[str],
    target_dir: Path | None,
    criterion_home: Path,
) -> list[tuple[str, Path]]:
    cmd = [
        "cargo",
        "bench",
        "--locked",
        "--no-run",
        "--message-format=json",
    ]
    for pkg in packages:
        cmd.extend(["-p", pkg])
    proc = subprocess.run(
        cmd,
        cwd=source,
        env=bench_env(target_dir, criterion_home),
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        check=True,
    )
    executables: list[tuple[str, Path]] = []
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        if "bench" not in (target.get("kind") or []):
            continue
        exe = msg.get("executable")
        if exe:
            pkg_name = (msg.get("package_id") or "").split("#", 1)[0]
            if " " in pkg_name:
                pkg_name = pkg_name.split(" ", 1)[0]
            name = target.get("name") or Path(exe).name
            executables.append((f"{pkg_name}:{name}", Path(exe)))
    executables.sort(key=lambda item: item[0])
    return executables


def wrap_taskset(cmd: list[str], cpu: int | None) -> list[str]:
    if cpu is not None and shutil.which("taskset"):
        return ["taskset", "-c", str(cpu), *cmd]
    return cmd


def criterion_args(args: argparse.Namespace) -> list[str]:
    out = ["--bench", "--noplot"]
    if args.verbose:
        out.append("--verbose")
    if args.exact:
        out.append("--exact")
    if args.quick:
        out.append("--quick")
    if args.sample_size is not None:
        out.extend(["--sample-size", str(args.sample_size)])
    if args.warm_up_time is not None:
        out.extend(["--warm-up-time", str(args.warm_up_time)])
    if args.measurement_time is not None:
        out.extend(["--measurement-time", str(args.measurement_time)])
    if args.save_baseline is not None:
        out.extend(["--save-baseline", args.save_baseline])
    if args.baseline is not None:
        out.extend(["--baseline", args.baseline])
    if args.filter is not None:
        out.extend(["--", args.filter])
    return out


def collect_criterion_results(
    criterion_home: Path, min_mtime_ns: int | None
) -> dict[str, dict]:
    results: dict[str, dict] = {}
    for est_path in sorted(criterion_home.rglob("estimates.json")):
        if est_path.parent.name != "new":
            continue
        bench_path = est_path.with_name("benchmark.json")
        if not bench_path.is_file():
            continue
        if min_mtime_ns is not None and est_path.stat().st_mtime_ns < min_mtime_ns:
            continue
        estimates = json.loads(est_path.read_text())
        bench_meta = json.loads(bench_path.read_text())
        full_id = bench_meta["full_id"]
        throughput = bench_meta.get("throughput")
        elements = 1
        if isinstance(throughput, dict) and "Elements" in throughput:
            raw_elements = int(throughput["Elements"])
            if raw_elements > 0:
                elements = raw_elements
        denom = float(elements)
        median = estimates["median"]
        ci = median["confidence_interval"]
        mad = estimates["median_abs_dev"]
        typical = estimates.get("slope") or estimates["mean"]
        results[full_id] = {
            "median_ns": float(median["point_estimate"]) / denom,
            "mad_ns": float(mad["point_estimate"]) / denom,
            "ci_low_ns": float(ci["lower_bound"]) / denom,
            "ci_high_ns": float(ci["upper_bound"]) / denom,
            "typical_ns": float(typical["point_estimate"]) / denom,
            "elements": elements,
        }
    return results


def run_benches(
    executables: list[tuple[str, Path]],
    args: argparse.Namespace,
    criterion_home: Path,
    stream_output: bool,
) -> None:
    env = os.environ.copy()
    env["CRITERION_HOME"] = str(criterion_home)
    c_args = criterion_args(args)
    for _label, exe in executables:
        cmd = wrap_taskset([str(exe), *c_args], args.cpu)
        subprocess.run(
            cmd,
            env=env,
            stdout=sys.stdout if stream_output else subprocess.DEVNULL,
            stderr=sys.stderr,
            check=True,
        )


def resolve_criterion_home(args: argparse.Namespace, target_dir: Path | None) -> Path:
    if args.criterion_home is not None:
        return args.criterion_home.resolve()
    env_home = os.environ.get("CRITERION_HOME")
    if env_home:
        return Path(env_home).resolve()
    return (target_dir or (ROOT / "target")) / "criterion"


def benchmark_checkout(
    source: Path,
    packages: list[str],
    target_dir: Path | None,
    args: argparse.Namespace,
    rev_label: str,
    criterion_home: Path,
    stream_output: bool,
    filter_by_mtime: bool,
) -> dict:
    executables = build_benches(source, packages, target_dir, criterion_home)
    if not executables:
        raise RuntimeError(f"Revision {rev_label} has no [[bench]] targets.")
    start_ns = time.time_ns() if filter_by_mtime else None
    run_benches(executables, args, criterion_home, stream_output)
    results = collect_criterion_results(criterion_home, start_ns)
    if not results:
        raise RuntimeError("No Criterion benchmark results collected.")
    return {
        "git_rev": rev_label,
        "rustc": rustc_version(),
        "arch": platform.machine(),
        "cpu_model": cpu_model(),
        "results": results,
    }


def benchmark_revision(
    revision: str, packages: list[str], args: argparse.Namespace
) -> dict:
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
        cwd=ROOT,
        text=True,
    ).strip()
    with TemporaryDirectory(prefix="reunwind-bench-base-") as tmp:
        work = Path(tmp)
        source = work / "source"
        source.mkdir()
        archive = subprocess.check_output(
            ["git", "archive", commit, "Cargo.toml", "Cargo.lock", "crates", "tools"],
            cwd=ROOT,
        )
        subprocess.run(["tar", "-xf", "-"], cwd=source, input=archive, check=True)
        return benchmark_checkout(
            source,
            packages,
            work / "target",
            args,
            commit[:12],
            work / "criterion",
            stream_output=args.verbose,
            filter_by_mtime=False,
        )


def fmt_ns(ns: float) -> str:
    if ns < 1_000.0:
        return f"{ns:.2f} ns"
    if ns < 1_000_000.0:
        return f"{ns / 1_000.0:.2f} us"
    return f"{ns / 1_000_000.0:.2f} ms"


def md_cell(value: object) -> str:
    return str(value).replace("|", r"\|")


def print_snapshot(snapshot: dict, markdown: bool = False) -> None:
    results = snapshot["results"]
    if markdown:
        print(
            f"### Crate benchmarks (`{md_cell(snapshot['arch'])}`, "
            f"`{md_cell(snapshot['git_rev'])}`)\n"
        )
        print(f"- CPU: `{md_cell(snapshot['cpu_model'])}`")
        print(f"- Compiler: `{md_cell(snapshot['rustc'])}`\n")
        print("| Benchmark | Median | MAD | 95% CI |")
        print("| --- | ---: | ---: | ---: |")
        for key in sorted(results):
            e = results[key]
            ci = f"[{fmt_ns(e['ci_low_ns'])}, {fmt_ns(e['ci_high_ns'])}]"
            print(
                f"| `{md_cell(key)}` | `{fmt_ns(e['median_ns'])}` "
                f"| `{fmt_ns(e['mad_ns'])}` | `{ci}` |"
            )
        return
    print(f"# rev={snapshot['git_rev']} arch={snapshot['arch']} cpu={snapshot['cpu_model']}")
    print(f"{'benchmark':<62} {'median':>11} {'mad':>10} {'95% CI':>25}")
    for key in sorted(results):
        e = results[key]
        ci = f"[{fmt_ns(e['ci_low_ns'])}, {fmt_ns(e['ci_high_ns'])}]"
        print(
            f"{key:<62} {fmt_ns(e['median_ns']):>11} {fmt_ns(e['mad_ns']):>10} {ci:>25}"
        )


def compare_snapshots(
    baseline: dict,
    current: dict,
    threshold_pct: float,
    min_delta_ns: float,
    markdown: bool = False,
) -> int:
    base_res = baseline["results"]
    cur_res = current["results"]
    keys = sorted(set(base_res) & set(cur_res))
    if not keys:
        print("No overlapping benchmarks between baseline and current.", file=sys.stderr)
        return 1
    if markdown:
        print(f"### Crate benchmark comparison (`{md_cell(current.get('arch', '?'))}`)\n")
        print(
            f"- Baseline: `{md_cell(baseline.get('git_rev', '?'))}` vs "
            f"current: `{md_cell(current.get('git_rev', '?'))}` "
            f"(threshold `{threshold_pct:.1f}%`, min `{min_delta_ns:.2f} ns`)"
        )
        print(f"- CPU: `{md_cell(current.get('cpu_model', '?'))}`\n")
        print("| Benchmark | Baseline | Current | Delta | Status |")
        print("| --- | ---: | ---: | ---: | --- |")
    else:
        print(
            f"# baseline={baseline.get('git_rev', '?')} vs current={current.get('git_rev', '?')} "
            f"(threshold={threshold_pct:.1f}% min={min_delta_ns:.2f} ns)"
        )
        print(f"{'benchmark':<60} {'baseline':>10} {'current':>10} {'delta':>8}  status")
    regressions = 0
    for key in keys:
        b_ns = float(base_res[key]["median_ns"])
        c_ns = float(cur_res[key]["median_ns"])
        diff_ns = c_ns - b_ns
        pct = ((c_ns - b_ns) / b_ns * 100.0) if b_ns > 0.0 else 0.0
        status = "ok"
        if pct > threshold_pct and diff_ns >= min_delta_ns:
            status = "REGRESSION"
            regressions += 1
        elif pct < -threshold_pct and -diff_ns >= min_delta_ns:
            status = "faster"
        if markdown:
            print(
                f"| `{md_cell(key)}` | `{fmt_ns(b_ns)}` | `{fmt_ns(c_ns)}` "
                f"| `{pct:+0.1f}%` | `{status}` |"
            )
        else:
            print(
                f"{key:<60} {fmt_ns(b_ns):>10} {fmt_ns(c_ns):>10} {pct:+7.1f}%  {status}"
            )
    if regressions:
        print(f"\nFAIL: {regressions} benchmark regression(s) detected.", file=sys.stderr)
        return 1
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-p",
        "--package",
        action="append",
        dest="packages",
        help="package to benchmark (repeatable; defaults to all 6 benchmarked crates)",
    )
    parser.add_argument("--filter", help="regex filter forwarded to Criterion")
    parser.add_argument(
        "--exact",
        action="store_true",
        help="match --filter against exact Criterion benchmark names",
    )
    parser.add_argument("--cpu", type=int, help="pin runs to CPU via taskset -c")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="forward --quick to Criterion (stop once significance is reached)",
    )
    parser.add_argument(
        "--warm-up-time",
        type=float,
        help="Criterion warm-up time per benchmark in seconds",
    )
    parser.add_argument(
        "--measurement-time",
        type=float,
        help="Criterion measurement time per benchmark in seconds",
    )
    parser.add_argument(
        "--sample-size",
        type=int,
        help="Criterion sample count per benchmark (must be >= 10)",
    )
    parser.add_argument(
        "--save-baseline",
        help="forward --save-baseline NAME to Criterion",
    )
    parser.add_argument(
        "--baseline",
        help="forward --baseline NAME to Criterion",
    )
    parser.add_argument(
        "--criterion-home",
        type=Path,
        help="override CRITERION_HOME directory",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="stream verbose Criterion output",
    )
    parser.add_argument("--save", type=Path, help="write current JSON snapshot to FILE")
    parser.add_argument("--compare", type=Path, help="compare against saved JSON baseline")
    parser.add_argument(
        "--baseline-rev",
        help="build and benchmark a baseline Git revision via git archive",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=15.0,
        help="timing regression threshold in percent (default: 15.0)",
    )
    parser.add_argument(
        "--min-delta-ns",
        type=float,
        default=1.0,
        help="minimum absolute timing increase in ns to fail (default: 1.0)",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="emit snapshot or comparison output as a GitHub-flavored Markdown table",
    )
    parser.add_argument("--target-dir", type=Path, help="CARGO_TARGET_DIR for current build")
    return parser.parse_args()


def validate_args(args: argparse.Namespace) -> int | None:
    if args.compare and args.baseline_rev:
        print("Pass at most one of --compare or --baseline-rev.", file=sys.stderr)
        return 2
    if args.save_baseline and (args.baseline or args.baseline_rev):
        print(
            "--save-baseline cannot be combined with --baseline or --baseline-rev.",
            file=sys.stderr,
        )
        return 2
    if args.quick and args.sample_size is not None:
        print("--quick cannot be combined with --sample-size.", file=sys.stderr)
        return 2
    if args.sample_size is not None and args.sample_size < 10:
        print("--sample-size must be >= 10.", file=sys.stderr)
        return 2
    if args.warm_up_time is not None and args.warm_up_time <= 0.0:
        print("--warm-up-time must be > 0.", file=sys.stderr)
        return 2
    if args.measurement_time is not None and args.measurement_time <= 0.0:
        print("--measurement-time must be > 0.", file=sys.stderr)
        return 2
    return None


def main() -> int:
    args = parse_args()
    err = validate_args(args)
    if err is not None:
        return err

    packages = args.packages or list(DEFAULT_PACKAGES)
    target_dir = args.target_dir.resolve() if args.target_dir else None
    criterion_baseline_mode = (
        args.save_baseline is not None or args.baseline is not None
    )
    snapshot_requested = bool(args.save or args.compare or args.baseline_rev)

    if criterion_baseline_mode and not snapshot_requested:
        criterion_home = resolve_criterion_home(args, target_dir)
        criterion_home.mkdir(parents=True, exist_ok=True)
        executables = build_benches(ROOT, packages, target_dir, criterion_home)
        if not executables:
            print("No [[bench]] targets found for selected packages.", file=sys.stderr)
            return 1
        run_benches(executables, args, criterion_home, stream_output=True)
        return 0

    try:
        if criterion_baseline_mode or args.criterion_home is not None:
            criterion_home = resolve_criterion_home(args, target_dir)
            criterion_home.mkdir(parents=True, exist_ok=True)
            current = benchmark_checkout(
                ROOT,
                packages,
                target_dir,
                args,
                git_rev(ROOT),
                criterion_home,
                stream_output=args.verbose,
                filter_by_mtime=True,
            )
        else:
            with TemporaryDirectory(prefix="reunwind-criterion-") as tmp:
                current = benchmark_checkout(
                    ROOT,
                    packages,
                    target_dir,
                    args,
                    git_rev(ROOT),
                    Path(tmp),
                    stream_output=args.verbose,
                    filter_by_mtime=False,
                )
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.save:
        args.save.parent.mkdir(parents=True, exist_ok=True)
        args.save.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")

    if args.compare:
        baseline = json.loads(args.compare.read_text())
        return compare_snapshots(
            baseline,
            current,
            args.threshold,
            args.min_delta_ns,
            markdown=args.markdown,
        )
    if args.baseline_rev:
        try:
            baseline = benchmark_revision(args.baseline_rev, packages, args)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return compare_snapshots(
            baseline,
            current,
            args.threshold,
            args.min_delta_ns,
            markdown=args.markdown,
        )
    print_snapshot(current, markdown=args.markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
