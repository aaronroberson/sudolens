#!/usr/bin/env python3
"""Shell startup timing: profile an interactive zsh start and rank the slow spots.

Runs ``zsh -i -x -c exit`` with a timestamped ``PS4``, parses the xtrace in
memory, and attributes the time between consecutive trace events to the
command that ran. The raw trace is never written to disk or printed, because
xtrace echoes variable assignments (and therefore secrets loaded from the
keychain or environment files). Command text is redacted before it is kept.

Mitigation is advisory: findings describe the cause and the recommended
pattern (for example lazy-loading keychain secrets); no startup file is edited.
"""

import json
import re
import resource
import subprocess
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence

from sudolens.shell_audit import AuditFinding

PS4 = "+%D{%H:%M:%S.%3.} %N:%i> "

SLOW_NOTICE_S = 1.0
SLOW_WARNING_S = 3.0
SLOW_ERROR_S = 10.0
REPEAT_MIN_CALLS = 5
REPEAT_MIN_TOTAL_S = 1.0
REPEAT_TOP_COMMANDS = ("security", "git", "brew", "pyenv", "rbenv", "nvm", "op", "aws", "gcloud", "kubectl")

_EVENT_RE = re.compile(r"^\++(\d{2}):(\d{2}):(\d{2})\.(\d+) (\S+):(\d+)> ?(.*)$")
_ASSIGN_RE = re.compile(r"(?<![\w$])([A-Za-z_][A-Za-z0-9_]*)=(\S+)")
_ASSIGN_ONLY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SECRET_FLAG_RE = re.compile(r"(\s(?:-w|--password|--token|-p)\s+)\S+")


@dataclass(frozen=True)
class TraceEvent:
    timestamp: float
    source: str
    line: int
    command: str  # already redacted


@dataclass(frozen=True)
class Hotspot:
    key: str
    seconds: float
    calls: int


@dataclass
class TimingReport:
    wall_seconds: float
    cpu_seconds: float
    exit_code: int
    timed_out: bool
    events: int
    by_location: List[Hotspot] = field(default_factory=list)
    by_command: List[Hotspot] = field(default_factory=list)
    findings: List[AuditFinding] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def blocked_seconds(self) -> float:
        return max(0.0, self.wall_seconds - self.cpu_seconds)

    def to_dict(self) -> Dict[str, object]:
        data = asdict(self)
        data["blocked_seconds"] = round(self.blocked_seconds, 3)
        # Keep the original fields for CLI consumers and expose partial data
        # through the same notice facet as other TUI reads.
        if self.error:
            data["errors"] = [{"message": self.error}]
        elif self.timed_out:
            data["errors"] = [{"message": "Startup timed out. Timings are partial."}]
        elif self.exit_code:
            data["errors"] = [{"message": f"zsh exited with code {self.exit_code}. Timings are partial."}]
        return data


def redact_command(command: str) -> str:
    """Hide assignment values and secret-bearing flags in a traced command."""
    command = _ASSIGN_RE.sub(lambda m: f"{m.group(1)}=<redacted>", command)
    return _SECRET_FLAG_RE.sub(r"\1<redacted>", command)


def parse_trace(text: str) -> List[TraceEvent]:
    """Parse timestamped xtrace lines; continuation lines are ignored."""
    events: List[TraceEvent] = []
    day_offset = 0.0
    previous = None
    for raw in text.splitlines():
        match = _EVENT_RE.match(raw)
        if not match:
            continue
        hh, mm, ss, frac, source, line, command = match.groups()
        stamp = int(hh) * 3600 + int(mm) * 60 + int(ss) + int(frac) / (10 ** len(frac))
        if previous is not None and stamp + day_offset < previous:
            day_offset += 86400.0  # crossed midnight
        stamp += day_offset
        previous = stamp
        events.append(TraceEvent(stamp, source, int(line), redact_command(command.strip())))
    return events


def _command_head(command: str) -> str:
    words = command.split()
    if not words:
        return ""
    if words[0] == "security" and len(words) > 1:
        return f"security {words[1]}"
    return words[0]


def attribute(events: Sequence[TraceEvent]):
    """Charge each inter-event gap to the event that preceded it."""
    by_location: Dict[str, List[float]] = defaultdict(lambda: [0.0, 0])
    by_command: Dict[str, List[float]] = defaultdict(lambda: [0.0, 0])
    last_head: Dict[str, str] = {}
    for current, following in zip(events, events[1:]):
        delta = max(0.0, following.timestamp - current.timestamp)
        where = f"{current.source}:{current.line}"
        loc = by_location[where]
        loc[0] += delta
        loc[1] += 1
        head = _command_head(current.command)
        if _ASSIGN_ONLY_RE.match(head):
            # `x=$(cmd)` is traced after cmd returns; charge the wait to cmd.
            head = last_head.get(where, "")
        elif head:
            last_head[where] = head
        if head:
            cmd = by_command[head]
            cmd[0] += delta
            cmd[1] += 1

    def ranked(table):
        return [
            Hotspot(key, round(v[0], 3), int(v[1]))
            for key, v in sorted(table.items(), key=lambda kv: kv[1][0], reverse=True)
        ]

    return ranked(by_location), ranked(by_command)


def _total_finding(wall: float, cpu: float) -> Optional[AuditFinding]:
    if wall < SLOW_NOTICE_S:
        return None
    severity = "ERROR" if wall >= SLOW_ERROR_S else "WARNING" if wall >= SLOW_WARNING_S else "NOTICE"
    blocked = max(0.0, wall - cpu)
    io_bound = wall > 0 and blocked / wall >= 0.5
    return AuditFinding(
        id="PERF-SHELL-001",
        category="startup_performance",
        severity=severity,
        title="Slow interactive shell startup",
        summary=(
            f"`zsh -i` took {wall:.1f}s ({cpu:.1f}s CPU). "
            + ("Most of it is spent waiting on subprocesses or I/O, not computing."
               if io_bound else "Most of it is CPU time inside startup files.")
        ),
        evidence=f"wall={wall:.2f}s cpu={cpu:.2f}s blocked={blocked:.2f}s",
        source_file="",
        line_numbers=(),
        current_state=f"{wall:.1f}s",
        recommended_state="under 1s",
        risk="low",
        repairability="ADVISORY_ONLY",
    )


def _repeat_findings(by_command: Sequence[Hotspot]) -> List[AuditFinding]:
    findings = []
    for spot in by_command:
        if spot.calls < REPEAT_MIN_CALLS or spot.seconds < REPEAT_MIN_TOTAL_S:
            continue
        name = spot.key.split()[0]
        if name not in REPEAT_TOP_COMMANDS:
            continue
        keychain = spot.key.startswith("security")
        advice = (
            "Load each secret lazily (a wrapper function or on-demand loader) "
            "instead of reading every keychain item at shell start; `security` "
            "has no bulk read, so each lookup is a separate round trip."
            if keychain else
            f"Defer or cache `{name}` output instead of invoking it repeatedly during startup."
        )
        findings.append(AuditFinding(
            id="PERF-SHELL-002",
            category="startup_performance",
            severity="WARNING" if spot.seconds < SLOW_ERROR_S else "ERROR",
            title=f"Repeated `{spot.key}` calls during startup",
            summary=f"{spot.calls} calls account for {spot.seconds:.1f}s of startup. {advice}",
            evidence=f"{spot.calls} calls, {spot.seconds:.2f}s total",
            source_file="",
            line_numbers=(),
            current_state=f"{spot.calls} sequential calls",
            recommended_state="lazy or cached",
            risk="medium" if keychain else "low",
            repairability="ADVISORY_ONLY",
            repair_action="Back up the startup files, then replace the loop with lazy wrappers.",
            requires_confirmation=True,
        ))
    return findings


def _hotspot_findings(by_location: Sequence[Hotspot]) -> List[AuditFinding]:
    findings = []
    for spot in by_location[:3]:
        if spot.seconds < SLOW_NOTICE_S:
            continue
        source, _, line = spot.key.rpartition(":")
        findings.append(AuditFinding(
            id="PERF-SHELL-003",
            category="startup_performance",
            severity="NOTICE",
            title=f"Slow startup line {spot.key}",
            summary=f"This line (run {spot.calls}x) accounts for {spot.seconds:.1f}s.",
            evidence=f"{spot.key}: {spot.seconds:.2f}s over {spot.calls} runs",
            source_file=source,
            line_numbers=(int(line),) if line.isdigit() else (),
            current_state=f"{spot.seconds:.1f}s",
            recommended_state="under 0.5s",
            risk="low",
            repairability="ADVISORY_ONLY",
        ))
    return findings


def build_report(trace_text: str, wall: float, cpu: float, exit_code: int = 0,
                 timed_out: bool = False, top: int = 10) -> TimingReport:
    events = parse_trace(trace_text)
    by_location, by_command = attribute(events)
    findings = [f for f in [_total_finding(wall, cpu)] if f]
    findings += _repeat_findings(by_command)
    findings += _hotspot_findings(by_location)
    return TimingReport(
        wall_seconds=round(wall, 3),
        cpu_seconds=round(cpu, 3),
        exit_code=exit_code,
        timed_out=timed_out,
        events=len(events),
        by_location=by_location[:top],
        by_command=by_command[:top],
        findings=findings,
    )


def profile_zsh(timeout: int = 120, top: int = 10, zsh: str = "zsh") -> TimingReport:
    """Run one interactive zsh startup and return the timing report."""
    env_cmd = [zsh, "-i", "-x", "-c", "exit"]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            env_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env={**_environ(), "PS4": PS4},
            timeout=timeout,
            text=True,
            errors="replace",
        )
        stderr, code, timed_out = proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        raw = exc.stderr or ""
        stderr = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        code, timed_out = -1, True
    except FileNotFoundError:
        return TimingReport(0.0, 0.0, 127, False, 0, error=f"{zsh} not found")
    wall = time.perf_counter() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return build_report(stderr, wall, cpu, code, timed_out, top)


def _environ() -> Dict[str, str]:
    import os
    return dict(os.environ)


def render(report: TimingReport) -> str:
    if report.error:
        return f"Shell timing unavailable: {report.error}"
    lines = [
        "Shell startup timing (zsh -i)",
        f"  wall {report.wall_seconds:.1f}s | cpu {report.cpu_seconds:.1f}s | "
        f"blocked {report.blocked_seconds:.1f}s | {report.events} traced commands",
    ]
    if report.timed_out:
        lines.append("  ! profile hit the timeout; figures are partial")
    lines.append("\nSlowest commands")
    lines += [f"  {h.seconds:7.2f}s  x{h.calls:<4} {h.key}" for h in report.by_command[:5]]
    lines.append("\nSlowest startup-file lines")
    lines += [f"  {h.seconds:7.2f}s  x{h.calls:<4} {h.key}" for h in report.by_location[:5]]
    if report.findings:
        lines.append("\nFindings")
        for f in report.findings:
            lines.append(f"  [{f.severity}] {f.title}\n      {f.summary}")
    else:
        lines.append("\nNo startup slowness detected.")
    lines.append("\nNo files were changed. Raw trace output was not saved (it can contain secrets).")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None, as_json: bool = False) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="sudolens system check shell-timing", description="Profile interactive zsh startup time.")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--top", type=int, default=10, help="Hotspots to list (default 10)")
    parser.add_argument("--timeout", type=int, default=120, help="Seconds before the profile is abandoned")
    args = parser.parse_args(list(argv or []))
    if args.timeout < 1 or args.top < 1:
        parser.error("--timeout and --top must be positive integers")
    report = profile_zsh(timeout=args.timeout, top=args.top)
    if args.json or as_json:
        payload = report.to_dict()
        print(json.dumps(payload, indent=2, default=str))
    else:
        print(render(report))
    return 1 if report.error else 0
