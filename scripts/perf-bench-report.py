#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

"""Render a perf replay comparison from saved benchmark artifacts."""

import argparse
from collections import defaultdict
import csv
from html import escape
import json
from pathlib import Path
import statistics
import sys


VARIANTS = {"libdw": "libdw", "pinned": "Pinned libunwind", "rust": "reunwind"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_groups(path):
    groups = defaultdict(list)
    with path.open(newline="") as file:
        for row in csv.DictReader(file):
            groups[row["recording"], row["variant"]].append(row)
    return groups


def table(headers, rows, *, html):
    if html:
        head = "".join(f'<th scope="col">{escape(header)}</th>' for header in headers)
        body = []
        for label, *values in rows:
            row = f'<th scope="row">{escape(str(label))}</th>'
            row += "".join(f"<td>{escape(str(value))}</td>" for value in values)
            body.append(f"<tr>{row}</tr>")
        return f'<div class="table"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'

    def line(values):
        return "| " + " | ".join(str(value).replace("|", r"\|").replace("\n", " ") for value in values) + " |"

    return "\n".join([line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)])


def number(value, digits=2):
    return "—" if value is None else f"{value:,.{digits}f}"


def cpu_seconds(run):
    return float(run["user_seconds"]) + float(run["system_seconds"])


def median_field(rows, field):
    return statistics.median(float(row[field]) for row in rows)


def peak_mib(rows, field):
    return max((float(row[field]) / 1024 for row in rows if row[field]), default=None)


def stat_rows(root, stats):
    rows = []
    for variant, result in stats.items():
        if not result["csv"]:
            rows.append((VARIANTS[variant], "Unavailable", "—", "—"))
            continue
        with (root / result["csv"]).open(newline="") as file:
            events = [row for row in csv.reader(file) if len(row) >= 5 and not row[0].startswith("#")]
        for value, units, event, _, running, *_ in events:
            rows.append((VARIANTS[variant], event, f"{value} {units}".strip(), running))
        if not events:
            rows.append((VARIANTS[variant], "No counters reported", "—", "—"))
    return rows


def case_sections(name, checks, runs, memory, stats):
    work, timing, memory_rows = [], [], []
    by_block = {}
    for variant, label in VARIANTS.items():
        info, rows, samples = checks["variants"][variant], runs[name, variant], memory[name, variant]
        if not rows:
            raise ValueError(f"No measured runs for {name} {variant}")
        work.append((label, info["samples"], info["frames"], info["no_frames"], info["no_caller"],
                     number(info["median_depth"], 1), info["max_depth"], info["output_bytes"]))
        by_block[variant] = {row["block"]: cpu_seconds(row) for row in rows}
        cpus = list(by_block[variant].values())
        median = statistics.median(cpus)
        quartiles = statistics.quantiles(cpus, n=4, method="inclusive") if len(cpus) > 1 else [median] * 3
        timing.append((
            label, number(median * 1000), f"{number(quartiles[0] * 1000)}–{number(quartiles[2] * 1000)}",
            number(median * 1e6 / checks["variants"]["input"]["samples"]),
            number(median_field(rows, "user_seconds") * 1000),
            number(median_field(rows, "system_seconds") * 1000),
            number(median_field(rows, "wall_seconds") * 1000),
            number(median_field(rows, "minor_faults"), 0), number(median_field(rows, "major_faults"), 0),
        ))
        memory_rows.append((
            label, number(median_field(rows, "peak_rss_kib") / 1024),
            number(peak_mib(rows, "peak_rss_kib")), number(peak_mib(samples, "pss_kib")),
            number(peak_mib(samples, "pss_anon_kib")), number(peak_mib(samples, "pss_file_kib")),
            number(peak_mib(samples, "private_dirty_kib")), len(samples),
        ))

    pairs = []
    for names, info in checks["pairs"].items():
        first, second = names.split("/")
        a, b = by_block[first], by_block[second]
        if a.keys() != b.keys():
            raise ValueError(f"Unpaired measurements for {name} {names}")
        ratios = [a[block] / b[block] for block in a if b[block] > 0] if info["comparable"] else []
        ratio = f"{statistics.median(ratios):.3f}×" if ratios else "—"
        pairs.append((f"{VARIANTS[first]} / {VARIANTS[second]}", ratio, info["different_chains"],
                      f'{info["only_first"]} / {info["only_second"]}',
                      f'{info["first_shorter"]} / {info["second_shorter"]}',
                      "yes" if info["same_output"] else "no"))

    sections = [
        ("Replay work", ("Backend", "Samples", "Frames", "No frames", "Fewer than 2 frames",
                         "Median depth", "Max depth", "Output bytes"), work),
        ("CPU", ("Backend", "Median CPU (ms)", "CPU p25–p75 (ms)", "CPU (µs/input sample)",
                 "User (ms)", "System (ms)", "Elapsed (ms)", "Minor faults", "Major faults"), timing),
        ("Paired comparisons", ("Pair", "CPU ratio (first / second)", "Different chains",
                                "Samples only on either side", "Shorter chains on either side",
                                "Byte-identical"), pairs),
        ("Memory", ("Backend", "Median peak RSS (MiB)", "Max peak RSS (MiB)",
                    "Sampled peak PSS (MiB)", "Sampled peak anonymous PSS (MiB)",
                    "Sampled peak file PSS (MiB)", "Sampled peak private dirty (MiB)",
                    "Snapshots"), memory_rows),
    ]
    if stats:
        sections.append(("Perf stat", ("Backend", "Event", "Value", "Running (%)"), stats))
    return sections


def memory_series(name, memory, field):
    return {
        label: [[round(float(row["elapsed_seconds"]), 6), round(float(row[field]) / 1024, 3)]
                for row in memory[name, key] if row[field]]
        for key, label in VARIANTS.items()
    }


def render(root):
    run = read_json(root / "run.json")
    if not run.get("complete"):
        raise ValueError(f"Incomplete benchmark run: {root}")
    runs = read_groups(root / "runs.csv")
    memory = read_groups(root / "memory.csv")
    validation = read_json(root / "validation.json")
    counters = read_json(root / "counters.json")
    manifest = run["manifest"]
    details = (
        f'Replay CPU {run["cpu"]}, memory sampler CPU {run["sampler_cpu"]}, '
        f'{run["repeats"]} measured blocks, shuffle seed {run["seed"]}, kernel {run["kernel"]}.'
    )
    note = (
        "CPU ratios use paired blocks and require matching sample IDs, frame IPs, and DSOs. "
        "Peak RSS comes from process exit accounting. PSS and private dirty peaks are sampled "
        "during a separate replay."
    )
    attribution = [
        (name, (source or {}).get("commit") or "unrecorded") for name, source in manifest["sources"].items()
    ]
    md = ["# perf script replay benchmark", details, note, table(("Source", "Revision"), attribution, html=False)]
    html = [
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>perf script replay benchmark</title>"
        "<style>body{font:15px/1.5 system-ui,sans-serif;max-width:90rem;margin:auto;padding:2rem;color:#1b2330}"
        "h1,h2,h3{line-height:1.2}.table{overflow-x:auto;margin-bottom:1.4rem}"
        "table{border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{border-bottom:1px solid #d6dde5;"
        "text-align:left;padding:.4rem .8rem}thead th{background:#edf1f6}canvas{width:100%;max-width:56rem;height:auto}"
        "figure{margin:0 0 1.4rem}figcaption{font-weight:600}</style><main><h1>perf script replay benchmark</h1>",
        f"<p>{escape(details)}</p><p>{escape(note)}</p>",
        table(("Source", "Revision"), attribution, html=True),
    ]
    for recording in manifest["recordings"]:
        name = recording["id"]
        md.append(f"## {name}")
        html.append(f"<section><h2>{escape(name)}</h2>")
        if unavailable := recording.get("unavailable_images"):
            message = f"Recorded image files unavailable at preparation: {len(unavailable)}."
            md.append(message)
            html.append(f"<p>{escape(message)}</p>")
        for title, headers, rows in case_sections(
            name, validation[name], runs, memory, stat_rows(root, counters.get(name, {}))
        ):
            md.extend([f"### {title}", table(headers, rows, html=False)])
            html.extend([f"<h3>{escape(title)}</h3>", table(headers, rows, html=True)])
        for title, field in (("Resident memory (MiB)", "rss_kib"), ("Proportional memory (MiB)", "pss_kib")):
            series = memory_series(name, memory, field)
            if any(series.values()):
                payload = escape(json.dumps(series), quote=True)
                html.append(f'<figure><figcaption>{title}</figcaption><canvas width="840" height="270" '
                            f'role="img" aria-label="{title} over time" data-series="{payload}"></canvas></figure>')
        html.append("</section>")
    html.append('''
</main><script>
for (const canvas of document.querySelectorAll("canvas[data-series]")) {
  const series = Object.entries(JSON.parse(canvas.dataset.series));
  let scaleX = 0.001;
  let scaleY = 1;
  for (const [, values] of series) {
    for (const [x, y] of values) {
      scaleX = Math.max(scaleX, x);
      scaleY = Math.max(scaleY, y);
    }
  }
  const colors = ["#2455a4", "#9d3e1f", "#13745d"];
  const ctx = canvas.getContext("2d");
  const [left, top, width, height] = [62, 33, 755, 200];
  ctx.font = "13px system-ui";
  for (let tick = 0; tick <= 4; ++tick) {
    const y = top + height * (1 - tick / 4);
    ctx.strokeStyle = "#d6dde5";
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(left + width, y);
    ctx.stroke();
    ctx.fillStyle = "#1b2330";
    ctx.fillText((scaleY * tick / 4).toFixed(1), 8, y + 4);
    ctx.fillText((scaleX * tick / 4).toFixed(3) + " s", left + (width - 30) * tick / 4, 254);
  }
  series.forEach(([label, values], index) => {
    ctx.fillStyle = ctx.strokeStyle = colors[index];
    ctx.lineWidth = 2;
    ctx.fillText(label, left + index * 190, 18);
    ctx.beginPath();
    values.forEach(([x, y], position) => {
      const px = left + x / scaleX * width;
      const py = top + (1 - y / scaleY) * height;
      if (position === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
      ctx.fillRect(px - 1.5, py - 1.5, 3, 3);
    });
    ctx.stroke();
  });
}
</script></html>
''')
    (root / "summary.md").write_text("\n\n".join(md) + "\n", encoding="utf-8")
    (root / "report.html").write_text("\n".join(html), encoding="utf-8")
    print(root / "report.html")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    try:
        render(parser.parse_args().run_directory.resolve(strict=True))
    except (OSError, ValueError) as error:
        sys.exit(f"perf benchmark report: {error}")
