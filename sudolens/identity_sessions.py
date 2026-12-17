"""Logins and remote-access sessions from ``who``, ``last`` and ``netstat``."""
from __future__ import annotations

import re
from typing import Any, Dict, List

from sudolens.identity_base import Context, Report

LAST_LINE = re.compile(
    r"^(?P<user>\S+)\s+(?P<tty>\S+)\s+(?:(?P<host>\S+)\s+)?(?P<start>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2})"
    r"\s*(?P<rest>.*)$")
WHO_LINE = re.compile(
    r"^(?P<user>\S+)\s+(?P<tty>\S+)\s+(?P<start>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2})\s*(?:\((?P<host>[^)]*)\))?\s*$")
REMOTE_PORTS = {"5900": "screen-sharing", "3283": "remote-management"}
SKIP_USERS = {"reboot", "shutdown", "wtmp"}


def _kind(tty: str, host: str) -> str:
    if tty == "console":
        return "console"
    return "ssh" if host else "terminal"


def parse_who(text: str) -> List[Dict[str, Any]]:
    rows = []
    for line in text.splitlines():
        match = WHO_LINE.match(line.strip())
        if match:
            host = match["host"] or ""
            rows.append(dict(user=match["user"], kind=_kind(match["tty"], host), tty=match["tty"], host=host,
                             started=" ".join(match["start"].split()), ended="", active=True, remote=bool(host)))
    return rows


def parse_last(text: str) -> List[Dict[str, Any]]:
    rows = []
    for line in text.splitlines():
        match = LAST_LINE.match(line.strip())
        if not match or match["user"] in SKIP_USERS:
            continue
        rest = match["rest"]
        end = re.match(r"-\s+(\S+)", rest)
        host = match["host"] or ""
        rows.append(dict(user=match["user"], kind=_kind(match["tty"], host), tty=match["tty"], host=host,
                         started=" ".join(match["start"].split()[1:]), ended=end[1] if end else "",
                         active="still logged in" in rest, remote=bool(host)))
    return rows


def parse_remote_connections(text: str) -> List[Dict[str, Any]]:
    """Established connections to the screen-sharing (5900) and remote-management (3283) ports."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or not parts[0].startswith("tcp") or "ESTABLISHED" not in parts[-1]:
            continue
        port = parts[3].rsplit(".", 1)[-1]
        if port in REMOTE_PORTS:
            rows.append(dict(user="", kind=REMOTE_PORTS[port], tty="", host=parts[4].rsplit(".", 1)[0],
                             started="", ended="", active=True, remote=True))
    return rows


def collect_sessions(ctx: Context, report: Report, limit: int = 20) -> List[Dict[str, Any]]:
    from sudolens.network import mask_ip

    rows: List[Dict[str, Any]] = []
    for source, argv, parser in (("who", ["/usr/bin/who"], parse_who),
                                 ("last", ["/usr/bin/last", "-n", str(limit)], parse_last),
                                 ("remote", ["/usr/sbin/netstat", "-an", "-p", "tcp"], parse_remote_connections)):
        code, out, _ = ctx.run(argv, 15)
        if code != 0:
            report.unavailable(source, f"{argv[0].rsplit('/', 1)[-1]} exited {code}",
                               "Login history is read from the system accounting files.")
            continue
        report.available(source)
        rows += parser(out)
    seen, merged = set(), []
    for row in rows:  # `who` lists what `last` also shows as still logged in: keep one
        if row["tty"]:
            key = (row["user"], row["tty"], row["started"])
            if key in seen:
                continue
            seen.add(key)
        merged.append(row)
    if ctx.redact_ips:
        for row in merged:
            if re.match(r"^[\d.:a-fA-F%]+$", row["host"] or ""):
                row["host"] = mask_ip(row["host"])
    return merged
