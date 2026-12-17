"""Shared plumbing for the read-only identity collectors.

Everything here is unprivileged. A collector that needs root or Full Disk Access
records the source as unavailable with a hint; it never prompts and never
elevates (see docs/tech-spec.md, privilege broker). Commands go through ``Context.runner`` so tests inject
recorded text, and the filesystem is read through ``Context.root``/``home`` so
tests use a throwaway tree.

``scrub`` is the last line of defence for the output rule: no key material,
password hash or secret ever reaches JSON or text, whatever a parser let through.
"""
from __future__ import annotations

import grp
import os
import pwd
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from sudolens.schema import FindingV2

# (returncode, stdout, stderr). Tests inject one so nothing runs on the host.
Runner = Callable[[Sequence[str], float], Tuple[int, str, str]]

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def default_runner(argv: Sequence[str], timeout: float = 15) -> Tuple[int, str, str]:
    """Run one fixed argv with no shell, no stdin and a C locale."""
    try:
        result = subprocess.run(list(argv), capture_output=True, text=True, errors="replace", timeout=timeout,
                                check=False, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError as exc:
        return 127, "", str(exc)
    return result.returncode, result.stdout or "", result.stderr or ""


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OverflowError):
        return str(gid)


@dataclass
class Context:
    """Where a collector reads from. Defaults are the live machine."""

    runner: Runner = default_runner
    root: Path = Path("/")
    home: Path = field(default_factory=Path.home)
    user: str = ""
    uid: int = field(default_factory=os.getuid)
    lstat: Callable[[Path], os.stat_result] = os.lstat
    stat: Callable[[Path], os.stat_result] = os.stat
    owner_name: Callable[[int], str] = _owner_name
    group_name: Callable[[int], str] = _group_name
    redact_ips: bool = False
    # Test seam for the one administrator door (sudolens/privilege.py); None runs the real thing, only after approval.
    privileged_runner: Optional[Callable[[List[str]], Tuple[int, str, str]]] = None

    def __post_init__(self) -> None:
        if not self.user:
            self.user = _owner_name(self.uid)  # the real uid, not $USER (which sudo and su can change)

    def at(self, absolute: str) -> Path:
        """An absolute system path (``/etc/sudoers``) under this context's root."""
        return self.root / absolute.lstrip("/")

    def shown(self, path: Path) -> str:
        """A path as shown to the user: ``~/...`` under the home folder, absolute otherwise."""
        try:
            rel = path.relative_to(self.home)
            return "~" if str(rel) == "." else "~/" + str(rel)
        except ValueError:
            pass
        try:
            return "/" + str(path.relative_to(self.root)) if self.root != Path("/") else str(path)
        except ValueError:
            return str(path)

    def run(self, argv: Sequence[str], timeout: float = 15) -> Tuple[int, str, str]:
        return self.runner(argv, timeout)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Report:
    """One collection: per-source status, errors with hints, and canonical findings."""

    def __init__(self, collector: str) -> None:
        self.collector = collector
        self.timestamp = now()
        self.sources: Dict[str, str] = {}
        self.errors: List[Dict[str, Any]] = []
        self.findings: List[Dict[str, Any]] = []
        self.has_findings = False  # for views whose rows carry the findings (permissions show)

    def available(self, source: str) -> None:
        self.sources.setdefault(source, "available")

    def unavailable(self, source: str, reason: str, hint: str = "") -> None:
        self.sources[source] = "unavailable"
        error = {"source": source, "message": f"{source}: {reason}"}
        if hint:
            error["hint"] = hint
        self.errors.append(error)

    def needs_elevation(self, source: str, reason: str, hint: str = "") -> None:
        """A source that only an administrator can read and the caller has not asked to elevate for: not a failure."""
        self.sources[source] = "needs-elevation"
        error = {"source": source, "message": f"{source}: elevation needed ({reason})", "kind": "elevation-needed"}
        if hint:
            error["hint"] = hint
        self.errors.append(error)

    def partial(self, source: str, reason: str, hint: str = "") -> None:
        self.sources.setdefault(source, "partial")
        error = {"source": source, "message": f"{source}: {reason}", "kind": "partial"}
        if hint:
            error["hint"] = hint
        self.errors.append(error)

    def finding(self, code: str, severity: str, title: str, subject: str = "", description: str = "",
                recommendation: str = "", **evidence: Any) -> None:
        category = self.collector.split(".")[0] if "." in self.collector else self.collector
        self.findings.append(FindingV2(
            title=title, category=category, severity=severity, description=description,
            recommendation=recommendation, control_id=code,
            check_id=f"{code}:{subject}" if subject else code,
            evidence={k: v for k, v in evidence.items() if v not in (None, "", [])},
            provenance={"collector": self.collector, "timestamp": self.timestamp},
        ).to_dict())

    @property
    def status(self) -> str:
        if any(state == "unavailable" for state in self.sources.values()) and not any(
                state == "available" for state in self.sources.values()):
            return "unavailable"
        if any(state == "needs-elevation" for state in self.sources.values()) and not any(
                state == "available" for state in self.sources.values()):
            return "elevation-needed"
        if self.errors:
            return "partial"
        return "findings" if self.findings or self.has_findings else "ok"

    def facets(self) -> Dict[str, Any]:
        return dict(timestamp=self.timestamp, status=self.status, sources=self.sources, errors=self.errors)


def worst(findings: Sequence[Dict[str, Any]]) -> str:
    return max((f["severity"] for f in findings), key=lambda s: SEVERITY_RANK.get(s, -1), default="")


# --------------------------------------------------------------------- redaction

_BLOCKS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE|PGP)[A-Z0-9 ]*-----.*?(?:-----END [A-Z0-9 ]*-----|\Z)",
                re.S), "[redacted key block]"),
    # an SSH public-key blob (base64 of a length-prefixed type string always starts "AAAA")
    (re.compile(r"AAAA[A-Za-z0-9+/]{40,}={0,3}"), "[redacted key]"),
    (re.compile(r"\$(?:ml|[0-9a-z]{1,2})\$[A-Za-z0-9./$+=,]{16,}"), "[redacted hash]"),
    (re.compile(r"(?i)\b(?:SALTED-SHA512(?:-PBKDF2)?|entropy|iterations|salt)\b\s*[:=]?\s*[A-Fa-f0-9+/=]{24,}"),
     "[redacted hash]"),
    (re.compile(r"\b[0-9A-Fa-f]{64,}\b"), "[redacted hash]"),
]


_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")
_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def scrub_text(text: str) -> str:
    """Remove key material and hashes, then terminal escapes and control characters (a file name can carry them)."""
    for pattern, replacement in _BLOCKS:
        text = pattern.sub(replacement, text)
    return _CONTROL.sub(" ", _CSI.sub("", _OSC.sub("", text)))


def scrub(value: Any) -> Any:
    """Recursively redact key material and hashes from anything about to be printed."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item) for item in value]
    return value


def mode_text(mode: int) -> str:
    return format(mode & 0o7777, "04o")


def iso(timestamp: Optional[float]) -> Optional[str]:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")
