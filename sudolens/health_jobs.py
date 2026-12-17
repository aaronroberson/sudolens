"""Unprivileged launchd observations. Absence of a PID alone is inconclusive."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from sudolens.health_sources import Observation, read
from sudolens.startup import StartupManager

VERDICTS = ("CRASH-LOOPING", "DEAD-PIDFILE", "NOT-RUNNING", "RUNNING", "ONESHOT-OK", "UNKNOWN")


def service_states(raw: str, system: bool) -> dict:
    """Keep only service rows. Reject unknown launchctl print layouts."""
    if system:
        section = re.search(r"^\s*services = \{\s*\n(.*?)^\s*\}", raw, re.M | re.S)
        if not section:
            raise ValueError("unknown launchctl service table")
        raw = section[1]
    states = {}
    for line in raw.splitlines():
        columns = line.split(None, 2)
        if len(columns) != 3 or not re.fullmatch(r"\d+|-", columns[0]):
            continue
        pid, exit_status, label = columns
        states[label] = (int(pid) if pid not in ("-", "0") else None,
                         int(exit_status) if re.fullmatch(r"-?\d+", exit_status) else None)
    if not states:
        raise ValueError("no launchd service states")
    return states


def pidfile_state(path: str) -> tuple[float | None, bool]:
    """Read a bounded regular pidfile and probe liveness without sending a signal."""
    if not os.path.isabs(path):
        raise ValueError("relative pidfile")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None, False
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink > 1 or meta.st_size > 32:
            raise ValueError("invalid pidfile")
        raw = stream.read(33).strip()
    if not raw.isdigit() or not 0 < int(raw) < 2**31:
        raise ValueError("invalid PID")
    try:
        os.kill(int(raw), 0)
    except ProcessLookupError:
        return meta.st_mtime, True
    except PermissionError:
        pass  # a process exists, but belongs to another user
    return meta.st_mtime, False


def job(metadata: dict, domain: str, state: tuple | None, short: int) -> dict:
    pid, code = state or (None, None)
    interval = metadata.get("start_interval")
    if type(interval) is not int or interval <= 0:
        interval = None
    path = metadata.get("pidfile")
    path = path if isinstance(path, str) and path else None
    error = "Cannot read launch configuration" if metadata.get("read_error") else None
    mtime, stale = None, False
    if path:
        try:
            mtime, stale = pidfile_state(path)
        except (OSError, ValueError):
            error = "Cannot verify pidfile"
    verdict = "UNKNOWN"
    if pid:
        verdict = "RUNNING"
    elif stale:
        verdict = "DEAD-PIDFILE"
    elif code is not None and code != 0 and interval and interval <= short:
        verdict = "CRASH-LOOPING"
    elif state and not metadata.get("disabled") and not metadata["label"].startswith("com.apple.") and (
            metadata.get("keep_alive") is True or (metadata.get("run_at_load") is True and code != 0)):
        # Loaded, expected to stay up (or to start at load and failed), and not running.
        # Conditional KeepAlive dictionaries, clean one-shot exits and Apple's own on-demand
        # services (which routinely stop between uses) are not flagged.
        verdict = "NOT-RUNNING"
    elif code == 0 and not metadata.get("keep_alive") and not error:
        verdict = "ONESHOT-OK"
    return dict(label=metadata["label"], domain=domain, pid=pid, last_exit_status=code,
                start_interval=interval, pidfile=path, pidfile_mtime=mtime, verdict=verdict,
                source="launchctl" if state else "plist", error=error)


def _describe(failed: list, limit: int = 5) -> str:
    """Name the labels and the reason for each, bounded so the message stays short."""
    parts = [f"{label} ({detail or error})" for label, error, detail in failed[:limit]]
    if len(failed) > limit:
        parts.append(f"and {len(failed) - limit} more")
    return ", ".join(parts)


def jobs(obs: Observation) -> list[dict]:
    manager = StartupManager()
    rows = []
    for domain, folders, args in (
        ("user", manager.LAUNCH_AGENT_PATHS, ("list",)),
        ("system", manager.LAUNCH_DAEMON_PATHS, ("print", "system")),
    ):
        states = obs.get(f"{domain} launchd", lambda: service_states(
            read("/bin/launchctl", *args), domain == "system")) or {}
        configs = {}
        for folder in folders:
            def plists():
                try:
                    return sorted(p for p in Path(folder).iterdir() if p.suffix == ".plist" and p.is_file())
                except FileNotFoundError:
                    return []
            for path in obs.get(str(folder).replace(str(Path.home()), "~"), plists) or []:
                data = manager._read_plist_metadata(str(path))
                if isinstance(data.get("label"), str):
                    configs.setdefault(data["label"], data)
        for label in configs.keys() | states.keys():
            # Only persisted services and loaded labels. No launchctl environment,
            # arguments, or arbitrary plist values are copied to the report.
            row = job(configs.get(label, {"label": label}), domain, states.get(label),
                      obs.limits["short_interval_seconds"])
            rows.append(row)
        failed = [(row["label"], row["error"], configs.get(row["label"], {}).get("read_error"))
                  for row in rows if row["domain"] == domain and row["error"]]
        apple = [item for item in failed if item[0].startswith("com.apple.")]
        other = [item for item in failed if not item[0].startswith("com.apple.")]
        if apple:
            # Apple's own SIP-protected plists are sometimes malformed or unreadable; not actionable.
            obs.info(f"{domain} launch configurations",
                     f"{len(apple)} Apple system configuration(s) could not be read ({_describe(apple)}); "
                     "these are managed by macOS and not a finding")
        if other:
            obs.partial(f"{domain} launch configurations",
                        f"{len(other)} could not be verified: {_describe(other)}")
    for verdict, code, level, message in (
        ("DEAD-PIDFILE", "PERF-JOB-001", "medium", "stale pidfiles"),
        ("CRASH-LOOPING", "PERF-JOB-002", "high", "short-interval jobs with failed exits"),
        ("NOT-RUNNING", "PERF-JOB-003", "medium", "loaded jobs that should be running but are not"),
    ):
        count = sum(r["verdict"] == verdict for r in rows)
        if count:
            obs.finding(code, level, f"{count} {message}", count=count)
    return sorted(rows, key=lambda row: (VERDICTS.index(row["verdict"]), row["domain"], row["label"]))
