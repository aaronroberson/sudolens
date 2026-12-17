"""Passive macOS resource readings. No elevation, shell pipelines or command arguments."""
from __future__ import annotations

import csv
import math
import os
import plistlib
import re
import shutil
import subprocess
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from sudolens.errors import load_config
from sudolens.schema import FindingV2

MIB = 1024 ** 2
GIB = 1024 ** 3
DEFAULTS = {
    "swap_warning_mb": 1024, "swap_high_mb": 2048,
    "available_warning_pct": 10, "available_high_pct": 5,
    "disk_warning_gb": 40, "disk_high_gb": 20,
    "process_mb": 1536, "short_interval_seconds": 60,
    "zombie_count": 10, "process_depth": 32,
}


def thresholds() -> dict[str, int]:
    values = DEFAULTS.copy()
    for key, raw in load_config().get("health", {}).items():
        if key in values:
            try:
                number = int(raw)
            except (ValueError, TypeError):
                continue
            if 0 < number <= (100 if key.endswith("_pct") else 2**31 - 1):
                values[key] = number
    for low, high in (("swap_warning_mb", "swap_high_mb"),
                      ("available_high_pct", "available_warning_pct"),
                      ("disk_high_gb", "disk_warning_gb")):
        if values[low] >= values[high]:
            values[low], values[high] = DEFAULTS[low], DEFAULTS[high]
    return values


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read(*argv: str, timeout: int = 5, partial_ok: bool = False) -> str:
    """Run one fixed command. With partial_ok, a nonzero exit caused only by
    unreadable paths still returns stdout (stderr is kept in ``read.stderr``)."""
    result = subprocess.run(argv, capture_output=True, timeout=timeout, text=True, errors="replace",
                            env={**os.environ, "LC_ALL": "C"}, stdin=subprocess.DEVNULL)
    read.stderr = result.stderr
    if result.returncode:
        denied = "operation not permitted" in result.stderr.lower() or "permission denied" in result.stderr.lower()
        if partial_ok and denied and result.stdout.strip():
            return result.stdout
        if any(s in result.stderr.lower() for s in ("operation not permitted", "permission denied")):
            raise PermissionError("access denied")
        raise ValueError(f"{Path(argv[0]).name} exited with status {result.returncode}")
    return result.stdout


read.stderr = ""


class Observation:
    """One collection, including any source failures and canonical findings."""

    def __init__(self):
        self.timestamp = now()
        self.limits = thresholds()
        self.errors: list[dict] = []
        self.sources: dict[str, str] = {}
        self.findings: list[dict] = []

    def unavailable(self, source: str, reason: str) -> None:
        self.sources[source] = "unavailable"
        self.errors.append({"source": source, "message": f"{source}: {reason}"})

    def partial(self, source: str, reason: str) -> None:
        """Some rows could not be checked. Recorded in errors[] but the source still counts as read."""
        self.sources.setdefault(source, "partial")
        self.errors.append({"source": source, "message": f"{source}: {reason}", "kind": "partial"})

    def info(self, source: str, message: str) -> None:
        """An informational note. Recorded in errors[] with kind "info"; it never changes the status."""
        self.errors.append({"source": source, "message": f"{source}: {message}", "kind": "info"})

    def get(self, source: str, collect: Callable):
        try:
            value = collect()
        except PermissionError:
            self.unavailable(source, "access denied. Check permissions and Full Disk Access.")
        except subprocess.TimeoutExpired:
            self.unavailable(source, "timed out")
        except (ValueError, OSError, KeyError, IndexError, TypeError, csv.Error, plistlib.InvalidFileException) as exc:
            self.unavailable(source, exc.strerror if isinstance(exc, OSError) and exc.strerror else "unavailable or unexpected output")
        else:
            self.sources[source] = "available"
            return value

    def finding(self, code: str, severity: str, title: str, **facts) -> None:
        self.findings.append(FindingV2(
            title=title, category="system", check_id=code, severity=severity, evidence=facts,
            provenance={"collector": "system.health", "timestamp": self.timestamp},
        ).to_dict())

    def report(self, **fields) -> dict:
        levels = {f["severity"] for f in self.findings}
        if levels & {"high", "critical"}:
            status = "critical"
        elif any(e.get("kind") not in ("partial", "info") for e in self.errors):
            status = "unavailable"
        elif levels & {"medium", "low"}:
            status = "warning"
        else:
            status = "healthy"
        return dict(timestamp=self.timestamp, status=status, sources=self.sources,
                    errors=self.errors, findings=self.findings, **fields)


def parse_vm(raw: str) -> dict:
    match = re.search(r"page size of (\d+) bytes", raw)
    if not match or int(match[1]) == 0:
        raise ValueError("missing page size")
    size = int(match[1])
    pages = {key: int(value) for key, value in re.findall(r"^([^:\n]+):\s*(\d+)\.", raw, re.M)}
    # vm_stat prints "Pages free" as free minus speculative, so speculative pages are
    # separate and reclaimable. Purgeable pages overlap active/inactive, so they are not added.
    compressed = pages["Pages occupied by compressor"]
    return dict(page_size=size, compressed_pages=compressed, compressed_bytes=compressed * size,
                available_bytes=(pages["Pages free"] + pages["Pages inactive"] + pages.get("Pages speculative", 0)) * size)


def parse_swap(raw: str) -> dict:
    amounts = {name: float(number) * 1024 ** ("KMGT".index(unit) - 1)
               for name, number, unit in re.findall(r"(total|used)\s*=\s*(\d+(?:\.\d+)?)\s*([KMGT])", raw)}
    return {"swap_used_mb": amounts["used"], "swap_total_mb": amounts["total"]}


def memory(obs: Observation) -> dict:
    vm = obs.get("vm_stat", lambda: parse_vm(read("/usr/bin/vm_stat"))) or {}
    swap = obs.get("swap", lambda: parse_swap(read("/usr/sbin/sysctl", "-n", "vm.swapusage"))) or {}
    total = obs.get("physical memory", lambda: int(read("/usr/sbin/sysctl", "-n", "hw.memsize")))
    if total is not None and (total <= 0 or vm.get("available_bytes", 0) > total):
        obs.unavailable("physical memory", "inconsistent counters")
        total = None
    pct = 100 * vm["available_bytes"] / total if vm and total else None
    used = swap.get("swap_used_mb")
    limits = obs.limits
    pressure = "normal" if pct is not None and used is not None else "unknown"
    if used is not None and pct is not None and used > limits["swap_high_mb"] and pct < limits["available_high_pct"]:
        pressure = "high"
        obs.finding("PERF-MEM-001", "high", "High swap and little available memory", swap_mb=used, available_pct=pct)
    elif ((used is not None and used > limits["swap_warning_mb"]) or
          (pct is not None and pct < limits["available_warning_pct"])):
        pressure = "warning"
        obs.finding("PERF-MEM-002", "medium", "High swap or low available memory", swap_mb=used, available_pct=pct)
    return {**vm, **swap, "physical_bytes": total, "available_pct": round(pct, 2) if pct is not None else None,
            "pressure": pressure}


def processes(raw: str, obs: Observation) -> dict:
    rows = {}
    groups = defaultdict(list)
    zombies = 0
    for line in raw.splitlines():
        parts = line.split(None, 6)
        if len(parts) != 7:
            continue
        parent, pid, mem, rss, cpu, state, executable = parts
        pid = int(pid)
        if pid < 1:
            continue
        label = Path(executable).name
        app, separator, _ = executable.partition(".app/")
        kind = "unknown"
        if separator:
            kind = "helper" if "Helper" in label or executable.count(".app/") > 1 else "app"
            groups[app].append(pid)
        elif int(parent) == 1:
            kind = "daemon"
        zombies += state.startswith("Z")
        rows[pid] = dict(id=str(pid), pid=pid, parent_pid=int(parent), label=label, kind=kind,
                         rss_bytes=int(rss) * 1024, rss_mb=round(int(rss) / 1024, 1),
                         memory_pct=float(mem), cpu_pct=float(cpu))
    if not rows:
        raise ValueError("empty process list")
    top = sorted(rows.values(), key=lambda row: -row["rss_bytes"])[:8]
    cpu_top = sorted(rows.values(), key=lambda row: -row["cpu_pct"])[:8]
    apps = [dict(label=Path(app).name, processes=len(pids),
                 rss_mb=round(sum(rows[pid]["rss_bytes"] for pid in pids) / MIB, 1))
            for app, pids in groups.items() if len(pids) > 1]
    if top[0]["rss_bytes"] > obs.limits["process_mb"] * MIB:
        obs.finding("PERF-PROC-001", "info", f'{top[0]["label"]} uses {top[0]["rss_mb"]} MiB', pid=top[0]["pid"])
    if zombies >= obs.limits["zombie_count"]:
        obs.finding("PERF-PROC-002", "medium", f"{zombies} zombie processes")
    for pid in rows:
        seen = set()
        while pid in rows and pid not in seen and len(seen) < obs.limits["process_depth"]:
            seen.add(pid)
            pid = rows[pid]["parent_pid"]
        if len(seen) >= obs.limits["process_depth"]:
            obs.finding("PERF-PROC-003", "medium", f"Process tree reaches {len(seen)} levels")
            break
    return dict(top_processes=top, top_cpu=cpu_top, applications=sorted(apps, key=lambda a: -a["rss_mb"])[:8])


def resources(obs: Observation) -> dict:
    data = memory(obs)
    data.update(obs.get("processes", lambda: processes(
        read("/bin/ps", "-axo", "ppid=,pid=,pmem=,rss=,pcpu=,state=,comm="), obs)) or {})
    data["load"] = obs.get("load", lambda: [round(v, 2) for v in os.getloadavg()])
    data["cores"] = os.cpu_count()
    # Thermal reporting is optional and not present on every Mac.
    try:
        thermal = read("/usr/bin/pmset", "-g", "therm")
        limit = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", thermal)
        data["cpu_speed_limit_pct"] = int(limit[1]) if limit else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        data["cpu_speed_limit_pct"] = None
    obs.sources["thermal"] = "available" if data["cpu_speed_limit_pct"] is not None else "unavailable"
    return data


def history(folder: Path, limit: int = 20) -> list[dict]:
    try:
        files = sorted(folder.iterdir(), key=lambda p: p.name, reverse=True)
    except FileNotFoundError:
        return []
    samples = []
    for path in files:
        if path.suffix.lower() != ".csv" or path.is_symlink() or not path.is_file():
            continue
        with path.open(encoding="utf-8-sig", newline="") as stream:
            for row in reversed(deque(csv.DictReader(stream), maxlen=limit)):
                # Recorded by the thrash monitor: time, free_pct (free pages, not "available"), swap_used_mb.
                swap = float(row.get("swap_used_mb") or row["swap_mb"])
                pct = float(row["free_pct"])
                if not math.isfinite(swap) or swap < 0 or not 0 <= pct <= 100:
                    raise ValueError("invalid sample")
                samples.append(dict(timestamp=row.get("time") or row["timestamp"], swap_mb=swap,
                                    available_pct=None, free_pct=pct, source="history"))
                if len(samples) >= limit:
                    return samples[::-1]
    return samples[::-1]


def disk(obs: Observation) -> dict:
    space = obs.get("root disk", lambda: shutil.disk_usage("/"))
    def info():
        data = plistlib.loads(read("/usr/sbin/diskutil", "info", "-plist", "/").encode())
        return data["FilesystemType"], data.get("APFSContainerFree"), data.get("APFSContainerSize"), data.get("PurgeableSpace")
    filesystem, free, total, purgeable = obs.get("volume metadata", info) or (None, None, None, None)
    if free is None or not total:
        free, total = (space.free, space.total) if space else (None, None)
    if free is not None and free < obs.limits["disk_warning_gb"] * GIB:
        level = "high" if free < obs.limits["disk_high_gb"] * GIB else "medium"
        obs.finding("PERF-DISK-001", level, f"Root disk has {free / GIB:.1f} GiB free", free_bytes=free)
    return dict(mount="/", filesystem=filesystem, free_bytes=free, total_bytes=total,
                free_gb=round(free / GIB, 1) if free is not None else None,
                total_gb=round(total / GIB, 1) if total is not None else None,
                purgeable_bytes=purgeable, available=free is not None)


def directories(folder: Path, obs: Observation | None = None) -> list[dict]:
    root = folder.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("not a directory")
    # du exits 1 when any subdirectory is unreadable. Keep what it measured and mark
    # the affected rows. Large trees need more than the default 5 seconds.
    raw = read("/usr/bin/du", "-kx", "-d", "1", str(root), timeout=60, partial_ok=True)
    denied = [m.group(1) for m in re.finditer(r"^du: (.+): (?:Permission denied|Operation not permitted)$",
                                              read.stderr, re.M)]
    candidates = {}
    for line in raw.splitlines():
        size, _, name = line.partition("\t")
        if size.isdigit() and Path(name).parent == root and Path(name) != root:
            candidates[name] = dict(path=name, bytes=int(size) * 1024, depth=1, status="available")
    for path in denied:
        child = next((c for c in candidates if path == c or path.startswith(c + "/")), None)
        if child:
            candidates[child]["status"] = "unavailable"
        elif Path(path).parent == root:
            candidates[path] = dict(path=path, bytes=0, depth=1, status="unavailable")
    if denied and obs is not None:
        obs.partial("directory sizes", f"{len(denied)} unreadable paths; affected rows are incomplete")
    return sorted(candidates.values(), key=lambda row: -row["bytes"])[:20]
