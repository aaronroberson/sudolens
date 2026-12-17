"""Live System Health. Reads only the sources needed by the selected view."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sudolens.command import setup_completion
from sudolens.schemas.records import HealthSample
from sudolens.health_jobs import VERDICTS, jobs
from sudolens.health_sources import Observation, directories, disk, history, memory, resources

MAX_INTERVAL = 3600
MAX_DURATION = 7 * 24 * 3600
EXIT = {"healthy": 0, "warning": 1, "unavailable": 1, "critical": 2}


def summary() -> dict:
    obs = Observation()
    counters = resources(obs)
    totals = Counter(row["verdict"] for row in jobs(obs))
    return obs.report(
        memory={k: v for k, v in counters.items() if k not in {"top_processes", "top_cpu", "applications"}},
        disk=disk(obs), job_totals={verdict: totals[verdict] for verdict in VERDICTS},
    )


def collect(args: argparse.Namespace) -> dict:
    if not args.action:
        return summary()
    obs = Observation()
    if args.action == "memory":
        data = resources(obs)
        samples = obs.get("swap history", lambda: history(Path.home() / "Documents/thrash-logs")) or []
        return obs.report(**data, history=samples)
    if args.action == "jobs":
        rows = jobs(obs)
        if args.verdict:
            rows = [row for row in rows if row["verdict"] == args.verdict]
        if args.domain:
            rows = [row for row in rows if row["domain"] == args.domain]
        return obs.report(jobs=rows)
    volume = disk(obs)
    candidates = []
    if args.path:
        candidates = obs.get("directory sizes", lambda: directories(Path(args.path), obs)) or []
    return obs.report(volume=volume, candidates=candidates)


def sample() -> dict:
    obs = Observation()
    data = memory(obs)
    report = obs.report()
    return dict(timestamp=obs.timestamp, source="live", status=report["status"],
                pressure=data["pressure"], swap_mb=data.get("swap_used_mb"),
                available_pct=data.get("available_pct"), errors=obs.errors)


def display(report: dict, console: Console) -> None:
    def line(text):
        console.print(text, markup=False, highlight=False)

    def table(title, rows, columns):
        output = Table(title=title, title_justify="left")
        for label in columns.values():
            output.add_column(label)
        for row in rows:
            output.add_row(*[str(row[k]) if row.get(k) is not None else "—" for k in columns])
        console.print(output)

    line(f'System health · {report["status"]} · {report["timestamp"]}')
    mem = report.get("memory", report)
    if "pressure" in mem:
        table("Memory and load", [mem], {"pressure": "Pressure", "available_pct": "Available %",
              "swap_used_mb": "Swap MiB", "load": "Load 1/5/15m", "cores": "CPUs"})
    for key, title in (("top_processes", "Largest processes"), ("top_cpu", "Highest CPU")):
        if key in report:
            table(title, report[key], {"label": "Process", "pid": "PID", "rss_mb": "RSS MiB",
                                       "memory_pct": "Memory %", "cpu_pct": "CPU %"})
    if report.get("applications"):
        table("Application totals", report["applications"], {"label": "Application", "processes": "Processes", "rss_mb": "RSS MiB"})
    if report.get("history"):
        table("Recent samples", report["history"], {"timestamp": "Time", "free_pct": "Free pages %", "swap_mb": "Swap MiB"})
    if "job_totals" in report:
        line("Jobs · " + " · ".join(f"{k} {v}" for k, v in report["job_totals"].items()))
    if "jobs" in report:
        table("Launch jobs", report["jobs"], {"label": "Label", "domain": "Domain", "pid": "PID",
              "last_exit_status": "Exit", "verdict": "State", "error": "Error"})
    volume = report.get("disk") or report.get("volume")
    if volume:
        table("Root disk", [volume], {"mount": "Mount", "filesystem": "Format", "free_gb": "Free GiB",
              "total_gb": "Total GiB", "purgeable_bytes": "Purgeable bytes"})
    if report.get("candidates"):
        table("Largest directories", report["candidates"], {"path": "Directory", "bytes": "Bytes"})
    for finding in report["findings"]:
        line(f'{finding["check_id"]} · {finding["severity"]} · {finding["title"]}')
    for error in report["errors"]:
        line(error["message"])


def watch(interval: int, duration: int | None, as_json: bool) -> int:
    end = time.monotonic() + duration if duration else None
    code = 0
    try:
        while True:
            row = sample()
            code = max(code, EXIT[row["status"]])
            if as_json:
                print(json.dumps(row), flush=True)
            else:
                print(HealthSample.model_validate(row).display_text(), flush=True)
            if end is not None and time.monotonic() + interval >= end:
                return code
            time.sleep(interval)
    except KeyboardInterrupt:
        return code
    except BrokenPipeError:
        # The reader went away (for example `| head -1`). Silence the flush at exit.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return code


def interactive_menu() -> None:
    from sudolens.command import interactive_menu as choose, pause_for_enter

    while True:
        selection = choose([
            ("summary", "Summary", "Live resource and job status"),
            ("memory", "Memory", "Processes, load and swap"),
            ("jobs", "Launch jobs", "User and system job states"),
            ("disk", "Disk", "Root volume space"),
            ("watch", "Watch", "Follow memory until Ctrl+C"),
        ], title="System health")
        if not selection:
            return
        main([] if selection == "summary" else [selection])
        pause_for_enter()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sudolens system check", description="Show fresh, read-only system check.")
    common = argparse.ArgumentParser(add_help=False)
    for options in (parser, common):
        options.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON (one object per watch sample)")
        options.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="Show source status")
    sub = parser.add_subparsers(dest="action")
    sub.add_parser("memory", parents=[common], help="Memory, CPU, load and processes")
    launch = sub.add_parser("jobs", parents=[common], help="Inspect launchd services")
    launch.add_argument("--domain", choices=["system", "user"])
    launch.add_argument("--verdict", choices=VERDICTS)
    volume = sub.add_parser("disk", parents=[common], help="Root disk space")
    volume.add_argument("--path", help="Also measure the largest direct subdirectories here")
    stream = sub.add_parser("watch", parents=[common], help="Live memory samples until Ctrl+C")
    stream.add_argument("--interval", type=int, default=5, help="Seconds between samples")
    stream.add_argument("--duration", type=int, help="Maximum seconds to sample")
    setup_completion(parser)
    args = parser.parse_args(argv)
    as_json = getattr(args, "json", False)
    if args.action == "watch":
        if not 1 <= args.interval <= MAX_INTERVAL or (
                args.duration is not None and not 1 <= args.duration <= MAX_DURATION):
            parser.error(f"interval must be 1-{MAX_INTERVAL} seconds and duration 1-{MAX_DURATION} seconds")
        return watch(args.interval, args.duration, as_json)
    report = collect(args)
    if as_json:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        console = Console(markup=False, highlight=False)
        display(report, console)
        if getattr(args, "verbose", False):
            for name, state in report["sources"].items():
                console.print(f"{name} · {state}")
    return EXIT[report["status"]]
