#!/usr/bin/env python3
"""sudolens network: sockets, connections, bandwidth, LAN discovery, traffic capture, hosts blocking.

Grammar (``sudolens network <verb> <target>``):

    list     ports | connections | bandwidth | devices | hosts
    show     process --pid N | traffic | dns | http
    check    domain --host NAME
    kill     process --pid N
    run      scan | camera-sweep
    capture  traffic          watch  traffic
    block | reset | restore  hosts

Reads and passive views need no privilege. ``kill process`` and ``block|reset|restore hosts`` change
state: they confirm first, show the exact command with ``--dry-run``, and do any
privileged step through ``sudolens.privilege``. ``run scan`` and ``run camera-sweep`` send packets to
other hosts, so they ask first too. Packet capture needs administrator rights;
it only asks for them when ``--elevate`` is passed.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import shlex
import shutil
import signal as signal_module
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from sudolens import hostsfile, privilege
from sudolens.command import (
    interactive_menu as cmd_interactive_menu,
    pause_for_enter,
    setup_completion,
)

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - rich is a declared dependency
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None

# (returncode, stdout, stderr). Tests inject one so nothing runs on the host.
Runner = Callable[[Sequence[str], float], Tuple[int, str, str]]

SORT_CHOICES = ["port", "process", "pid", "user", "protocol", "local", "remote", "total", "in", "out", "ip", "host", "source", "destination"]
ACTIVE_PROBE_NOTE = "sends packets to other hosts on your network"


def default_runner(argv: Sequence[str], timeout: float = 60) -> Tuple[int, str, str]:
    try:
        result = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, check=False,
                                env={**os.environ, "LC_ALL": "C"})  # same locale as the root kill guard
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError as exc:
        return 127, "", str(exc)
    return result.returncode, result.stdout or "", result.stderr or ""


def mask_ip(ip: str) -> str:
    """Mask the host part of an IP address. The one masking rule for every network view."""
    if not ip or ip in ["*", "-", "::1", "localhost"]:
        return ip
    if ":" in ip:
        parts = ip.split(":")
        return f"{parts[0]}:***" if len(parts) >= 2 else ip
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.*" if len(parts) == 4 else ip


def mask_mac(mac: str) -> str:
    """Keep the vendor prefix of a MAC address and hide the device part."""
    parts = (mac or "").split(":")
    return ":".join(parts[:3] + ["**"] * (len(parts) - 3)) if len(parts) == 6 else mac


_IPV4 = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


def mask_sensitive(data: str) -> str:
    """Hide credentials and cookies, and mask every IPv4 address with ``mask_ip``."""
    data = re.sub(r"Bearer [^\s]+", "Bearer ***", data)
    data = re.sub(r"Authorization: [^\s]+", "Authorization: ***", data)
    data = re.sub(r"cookie[=:][^\s;]+", "cookie=***", data, flags=re.IGNORECASE)
    return _IPV4.sub(lambda m: mask_ip(m.group(0)), data)


_SECRET_OPTION = re.compile(
    r"(?i)(--?[\w.-]*(?:key|token|secret|passw(?:or)?d|passwd|pwd|auth|credential)[\w.-]*)(=|\s+)(\S+)")
_SECRET_ASSIGN = re.compile(r"(?i)\b([\w.-]*(?:key|token|secret|passw(?:or)?d|pwd|auth)[\w.-]*)=(\S+)")
_LONG_BLOB = re.compile(r"\b[A-Za-z0-9+/_-]{32,}={0,2}")


def mask_command(text: str) -> str:
    """Hide credential-looking values in a command line (--api-key=..., --token X, password=..., long blobs)."""
    text = _SECRET_OPTION.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)
    text = _SECRET_ASSIGN.sub(lambda m: f"{m.group(1)}=***", text)
    return _LONG_BLOB.sub("***", text)


def kill_target(pid: int, signal_name: str, identity: str) -> str:
    """The gate target for one kill: this pid, this signal, this process identity."""
    digest = hashlib.sha256(parse_ps_identity(identity).encode()).hexdigest()
    return f"network kill pid={pid} sig={signal_name} identity={digest}"


def hosts_target(action: str, path: str, domains: Sequence[str]) -> str:
    """The gate target for one hosts edit: this file and exactly these domains."""
    return f"network hosts {action} path={hostsfile.canonical_path(path)} domains={','.join(sorted(set(domains)))}"


def redact_devices(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """LAN device rows with the host part of every IP and MAC hidden (``--redact-ips``)."""
    return [{**d, **({"ip": mask_ip(d["ip"])} if "ip" in d else {}), **({"mac": mask_mac(d["mac"])} if d.get("mac") else {})}
            for d in devices]


KILL_GUARD = ('now=$(LC_ALL=C /bin/ps -p "$1" -o lstart=,command= | LC_ALL=C /usr/bin/awk \'{$1=$1; print}\'); '
              '[ "$now" = "$2" ] || { echo "process identity changed; nothing was sent" >&2; exit 3; }; '
              'exec /bin/kill "-$3" "$1"')
PROTECTED_PREFIXES = ("/System/", "/usr/libexec/")
PROTECTED_PROCESSES = {"WindowServer", "loginwindow", "coreaudiod", "launchd", "kernel_task"}


def kill_guard_argv(pid: int, signal_name: str, identity: str) -> List[str]:
    """Fixed-argument command that signals the pid only if it is still the same process."""
    return ["/bin/sh", "-c", KILL_GUARD, "sudolens-kill", str(pid), parse_ps_identity(identity), signal_name]


def _print_table(title: str, columns: List[str], rows: List[List[Any]]) -> None:
    if RICH_AVAILABLE and console:
        table = Table(title=title)
        for column in columns:
            table.add_column(column)
        for row in rows:
            table.add_row(*[str(cell) for cell in row])
        console.print(table)
        return
    print(title)
    for row in rows:
        print("  " + "  ".join(str(cell) for cell in row))


def fmt_bytes(count: int) -> str:
    for limit, unit in ((1_000_000_000, "GB"), (1_000_000, "MB"), (1_000, "KB")):
        if count > limit:
            return f"{count / limit:.1f}{unit}"
    return f"{count}B"


# ---------------------------------------------------------------- parsers (pure)

def parse_lsof_sockets(text: str) -> List[Dict[str, Any]]:
    """Rows of ``lsof -i -nP``: process, pid, user, local, remote, protocol, state."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 9 or parts[0] == "COMMAND" or not parts[1].isdigit():
            continue
        local, _, remote = parts[8].partition("->")
        rows.append({
            "process": parts[0].replace("\\x20", " "),
            "pid": int(parts[1]),
            "user": parts[2],
            "local": local,
            "remote": remote,
            "protocol": "TCP6" if parts[4] == "IPv6" else "TCP",
            "state": parts[9].strip("()") if len(parts) > 9 else "",
        })
    return rows


def parse_listening_ports(netstat_output: str) -> set:
    """Local TCP ports in LISTEN state from ``netstat -an -p tcp`` (all users, no root)."""
    ports = set()
    for line in netstat_output.splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[0].startswith("tcp") and fields[-1] == "LISTEN":
            port = fields[3].rsplit(".", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
    return ports


def listening_ports(runner: Runner = default_runner) -> Optional[set]:
    """Ports with a TCP listener on this host, or None when ``netstat`` failed.

    The shared reader for ``network`` and ``security sharing``.
    """
    code, out, _ = runner(["netstat", "-an", "-p", "tcp"], 30)
    return parse_listening_ports(out) if code == 0 else None


def parse_nettop(text: str) -> List[Dict[str, Any]]:
    """Per-process byte counters from ``nettop -P -L 1 -x`` (CSV with a header row)."""
    lines = text.splitlines()
    if not lines:
        return []
    header = lines[0].split(",")
    if "bytes_in" not in header or "bytes_out" not in header:
        return []
    i_in, i_out = header.index("bytes_in"), header.index("bytes_out")
    rows = []
    for line in lines[1:]:
        cells = line.split(",")
        if len(cells) <= max(i_in, i_out, 1):
            continue
        name, _, pid = cells[1].rpartition(".")
        if not name:
            name, pid = cells[1], ""
        try:
            b_in, b_out = int(cells[i_in] or 0), int(cells[i_out] or 0)
        except ValueError:
            continue
        if b_in or b_out:
            rows.append({"process": name.strip(), "pid": int(pid) if pid.isdigit() else None,
                         "bytes_in": b_in, "bytes_out": b_out, "total": b_in + b_out})
    return rows


def collect_bandwidth(runner: Runner = default_runner) -> Tuple[List[Dict[str, Any]], str]:
    """The one bandwidth collector (``network list bandwidth`` and ``network show traffic``)."""
    code, out, err = runner(["nettop", "-P", "-L", "1", "-x"], 30)
    if code != 0:
        return [], (err or out).strip() or f"nettop failed (exit {code})"
    return parse_nettop(out), ""


_ARP = re.compile(r"\(([\d.]+)\)\s+at\s+([0-9a-f:]+)\s+on\s+(\w+)")


def parse_arp(text: str) -> List[Dict[str, str]]:
    rows = []
    for line in text.splitlines():
        match = _ARP.search(line)
        if match:
            ip, mac, interface = match.groups()
            rows.append({"ip": ip, "mac": mac, "interface": interface, "status": "reachable"})
    return rows


_NMAP_HOST = re.compile(r"^Nmap scan report for (?:\S+ \(([\d.]+)\)|([\d.]+))\s*$")
_NMAP_PORT = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)")
_NMAP_MAC = re.compile(r"^MAC Address: ([0-9A-F:]{17})(?: \((.*)\))?")


def parse_nmap(output: str) -> List[Dict[str, Any]]:
    """Hosts from nmap normal output as LanDevice dicts."""
    devices: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for raw in output.splitlines():
        line = raw.strip()
        host = _NMAP_HOST.match(line)
        if host:
            current = {"ip": host.group(1) or host.group(2), "status": "", "open_ports": [], "services": []}
            devices.append(current)
        elif current is not None:
            if line.startswith("Host is up"):
                current["status"] = "alive"
            port = _NMAP_PORT.match(line)
            if port:
                current["open_ports"].append(int(port.group(1)))
                current["services"].append(port.group(2))
            mac = _NMAP_MAC.match(line)
            if mac:
                current["mac"], current["vendor"] = mac.group(1), mac.group(2) or ""
    return devices


def parse_ps_identity(output: str) -> str:
    """Collapse runs of space, tab and newline only (what awk's ``$1=$1`` does), never Unicode whitespace."""
    return " ".join(part for part in re.split(r"[ \t\n]+", output) if part)


_TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./:_,-]*$")
_PORTS = re.compile(r"^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _sort_key(sort_by: str) -> Optional[Tuple[Callable[[Dict[str, Any]], Any], bool]]:
    def port(row: Dict[str, Any]) -> int:
        tail = str(row.get("local", "")).rsplit(":", 1)[-1]
        return int(tail) if tail.isdigit() else 0

    keys: Dict[str, Tuple[Callable[[Dict[str, Any]], Any], bool]] = {
        "port": (port, False),
        "process": (lambda r: str(r.get("process", "")).lower(), False),
        "pid": (lambda r: r.get("pid") or 0, False),
        "user": (lambda r: str(r.get("user", "")).lower(), False),
        "protocol": (lambda r: str(r.get("protocol", "")), False),
        "local": (lambda r: str(r.get("local", "")).lower(), False),
        "remote": (lambda r: str(r.get("remote", "")).lower(), False),
        "total": (lambda r: r.get("total", 0), True),
        "in": (lambda r: r.get("bytes_in", 0), True),
        "out": (lambda r: r.get("bytes_out", 0), True),
        "ip": (lambda r: tuple(int(p) if p.isdigit() else 0 for p in str(r.get("ip", "")).split(".")), False),
    }
    return keys.get(sort_by)


def sort_rows(rows: List[Dict[str, Any]], sort_by: Optional[str]) -> List[Dict[str, Any]]:
    spec = _sort_key(sort_by or "")
    return sorted(rows, key=spec[0], reverse=spec[1]) if spec else rows


class NetworkMonitor:
    """Sockets, processes, bandwidth, LAN discovery."""

    def __init__(self, verbose: bool = False, runner: Runner = default_runner,
                 priv_runner: Optional[privilege.PrivilegedRunner] = None,
                 send_signal: Callable[[int, int], None] = os.kill):
        self.verbose = verbose
        self.run = runner
        self.priv_runner = priv_runner
        self.send_signal = send_signal

    # -- reads ---------------------------------------------------------------

    def collect_listening(self, identities: bool = False) -> Tuple[List[Dict[str, Any]], str]:
        """Listening TCP sockets as rows, and an error message ("" on success). Prints nothing."""
        code, out, err = self.run(["lsof", "-iTCP", "-sTCP:LISTEN", "-nP"], 60)
        if code != 0 and not out.strip():
            return [], err.strip() or "lsof failed"
        rows = [{k: r[k] for k in ("process", "pid", "user", "local", "state", "protocol")}
                for r in parse_lsof_sockets(out)]
        return (self._with_identities(rows) if identities else rows), ""

    def _with_identities(self, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Add each row's process identity (start time plus command), so a kill can name the exact process."""
        pids = sorted({int(r["pid"]) for r in rows})
        identities: Dict[int, str] = {}
        if pids:
            code, out, _ = self.run(["ps", "-p", ",".join(map(str, pids)), "-o", "pid=,lstart=,command="], 20)
            for line in out.splitlines() if code == 0 else []:
                head, _, rest = line.strip().partition(" ")
                if head.isdigit():
                    identities[int(head)] = parse_ps_identity(rest)
        return [{**r, "identity": identities.get(int(r["pid"]), "")} for r in rows]

    def collect_established(self, identities: bool = False) -> Tuple[List[Dict[str, Any]], str]:
        """Established TCP connections as rows (remote address masked), and an error message."""
        code, out, err = self.run(["lsof", "-iTCP", "-sTCP:ESTABLISHED", "-nP"], 60)
        if code != 0 and not out.strip():
            return [], err.strip() or "lsof failed"
        rows = [{"process": r["process"], "pid": r["pid"], "user": r["user"], "local": r["local"],
                 "remote": mask_ip(r["remote"])} for r in parse_lsof_sockets(out)]
        return (self._with_identities(rows) if identities else rows), ""

    def list_listening(self, json_output: bool = False, sort_by: str = "port", identity: bool = False) -> int:
        rows, error = self.collect_listening(identity)
        if error:
            print(f"Could not list listening ports: {error}", file=sys.stderr)
            return 1
        rows = sort_rows(rows, sort_by or "port")
        if json_output:
            print(json.dumps(rows, indent=2))
        else:
            _print_table("Listening Ports", ["Port", "Process", "PID", "User", "Protocol"],
                         [[r["local"].rsplit(":", 1)[-1], r["process"], r["pid"], r["user"], r["protocol"]] for r in rows])
        return 0

    def list_established(self, json_output: bool = False, sort_by: str = "process", identity: bool = False) -> int:
        rows, error = self.collect_established(identity)
        if error:
            print(f"Could not list connections: {error}", file=sys.stderr)
            return 1
        rows = sort_rows(rows, sort_by or "process")
        if json_output:
            print(json.dumps(rows, indent=2))
        else:
            _print_table("Established Connections", ["Process", "PID", "Local", "Remote"],
                         [[r["process"], r["pid"], r["local"], r["remote"]] for r in rows])
        return 0

    def bandwidth_top(self, limit: int = 10, json_output: bool = False, sort_by: str = "total") -> int:
        rows, error = collect_bandwidth(self.run)
        if error:
            print(f"Could not read bandwidth: {error}", file=sys.stderr)
            return 1
        rows = sort_rows(rows, sort_by if sort_by in {"total", "in", "out", "process"} else "total")[:limit]
        if json_output:
            print(json.dumps(rows, indent=2))
        else:
            _print_table(f"Top {limit} Bandwidth Consumers", ["Process", "In", "Out", "Total"],
                         [[r["process"], fmt_bytes(r["bytes_in"]), fmt_bytes(r["bytes_out"]), fmt_bytes(r["total"])] for r in rows])
        return 0

    def process_identity(self, pid: int) -> str:
        """Start time plus full command line: what makes a PID this process and not a reused one."""
        code, out, _ = self.run(["ps", "-p", str(pid), "-o", "lstart=,command="], 10)
        return parse_ps_identity(out) if code == 0 else ""

    def inspect_process(self, pid: int, json_output: bool = False) -> int:
        if pid <= 0:
            print("PID must be positive", file=sys.stderr)
            return 2
        code, out, _ = self.run(["ps", "-p", str(pid), "-o", "pid=,ppid=,user=,state=,etime=,command="], 10)
        if code != 0 or not out.strip():
            print(f"No process with PID {pid}", file=sys.stderr)
            return 1
        details: Dict[str, Any] = {"pid": pid, "process": mask_command(out.strip()), "identity": self.process_identity(pid), "open_files": []}
        code, files, _ = self.run(["lsof", "-nP", "-p", str(pid)], 8)
        if code == 0 and files.strip():
            details["open_files"] = files.strip().splitlines()[:100]
        print(json.dumps(details, indent=2))
        return 0

    def lookup(self, host: str) -> int:
        if not _HOST.match(host):
            print(f"Not a host name: {host!r}", file=sys.stderr)
            return 2
        code, out, err = self.run(["dig", "+short", host], 20)
        answers = [line.strip() for line in out.splitlines() if line.strip()]
        if code != 0:
            print(f"Lookup failed: {err.strip() or 'dig failed'}", file=sys.stderr)
            return 1
        if not answers:
            print(f"No DNS records for {host}")
            return 0
        for answer in answers:
            print(f"{host} -> {answer}")
        return 0

    def list_devices_arp(self, limit: int = 20, json_output: bool = False) -> int:
        code, out, err = self.run(["arp", "-a"], 20)
        if code != 0:
            print(f"Could not read the ARP cache: {err.strip() or 'arp failed'}", file=sys.stderr)
            return 1
        rows = sort_rows(parse_arp(out), "ip")[:limit]
        rows = [{**r, "ip": mask_ip(r["ip"])} for r in rows]
        if json_output:
            print(json.dumps(rows, indent=2))
        else:
            _print_table("Network Devices (ARP Cache)", ["IP", "MAC", "Interface", "Status"],
                         [[r["ip"], r["mac"], r["interface"], r["status"]] for r in rows])
        return 0

    # -- kill ----------------------------------------------------------------

    def process_owner_and_path(self, pid: int) -> Tuple[Optional[int], str]:
        """(uid, executable path) of a process, or (None, "") if it cannot be read."""
        code, out, _ = self.run(["ps", "-p", str(pid), "-o", "uid=,comm="], 10)
        head, _, path = out.strip().partition(" ")
        return (int(head), path.strip()) if code == 0 and head.isdigit() else (None, "")

    def kill_process(self, pid: int, signal_name: str = "TERM", expected_identity: str = "",
                     token: Optional[str] = None, dry_run: bool = False, json_output: bool = False,
                     wait_seconds: float = 5.0, elevate: bool = False, allow_system: bool = False) -> int:
        """Send SIGTERM or SIGKILL to one process after confirming who it is.

        The request names the process (``--expected-identity`` from ``inspect``: start time plus command
        line); the approval token is bound to pid, signal and that identity. Administrator rights are only
        used with ``--elevate``, and the privileged command re-checks the identity itself. A PID can still be
        reused between that check and the signal; the window is a few milliseconds and the identity check
        narrows it, but it cannot be closed from userspace.

        Exit codes: 0 sent (or dry-run), 1 failed, 2 refused (invalid request or no approval).
        """
        if pid <= 1 or signal_name not in {"TERM", "KILL"} or pid == os.getpid():
            print("PID must be greater than 1, not this process, and the signal TERM or KILL", file=sys.stderr)
            return 2
        if not expected_identity and not dry_run:
            print("Pass --expected-identity (the start time and command from `sudolens network show process`) so the "
                  "approval names the exact process.", file=sys.stderr)
            return 2
        identity = self.process_identity(pid)
        if not identity:
            print(f"No process with PID {pid}", file=sys.stderr)
            return 1
        if expected_identity and parse_ps_identity(expected_identity) != identity:
            print(f"PID {pid} no longer identifies the process you chose; nothing was sent.\n"
                  f"  expected: {parse_ps_identity(expected_identity)}\n  found:    {identity}", file=sys.stderr)
            return 1
        uid, path = self.process_owner_and_path(pid)
        name = os.path.basename(path)
        if not allow_system and (pid == os.getppid() or name in PROTECTED_PROCESSES or uid == 0
                                 or path.startswith(PROTECTED_PREFIXES)):
            print(f"Refusing to signal {name or pid}: it is the parent of this command, a root process or part of "
                  "macOS (/System, /usr/libexec). Pass --allow-system if you really mean it.", file=sys.stderr)
            return 2
        argv = ["/bin/kill", f"-{signal_name}", str(pid)]
        guarded = kill_guard_argv(pid, signal_name, identity)
        if dry_run:
            print(f"Would run: {shlex.join(argv)}  (as the current user)")
            print(f"If that is denied and --elevate is given, as administrator: {shlex.join(guarded)}")
            print(f"Target: PID {pid}: {identity}")
            return 0
        from sudolens.main import approval_gate
        gate_args = ["--yes", token] if token else []
        if not approval_gate(gate_args, control_id="network.kill", target=kill_target(pid, signal_name, identity),
                             prompt=f"Send SIG{signal_name} to PID {pid} ({identity})? [y/N]: "):
            return 2
        if self.process_identity(pid) != identity:  # re-check after the prompt: the PID may have been reused
            print(f"PID {pid} changed while waiting for approval; nothing was sent.", file=sys.stderr)
            return 1
        sent, detail = self._deliver(pid, signal_name, guarded, elevate)
        if not sent:
            print(f"Failed to send SIG{signal_name} to PID {pid}: {detail}", file=sys.stderr)
            return 1
        still = False
        if signal_name == "TERM":
            time.sleep(max(0.0, min(wait_seconds, 5.0)))
            still = self.process_identity(pid) == identity
        result = {"pid": pid, "signal": signal_name, "sent": True, "still_running": still, "identity": identity}
        print(json.dumps(result, indent=2) if json_output else
              f"Sent SIG{signal_name} to PID {pid}" + (" (still running; send KILL to force)" if still else ""))
        return 0

    def _deliver(self, pid: int, signal_name: str, guarded: List[str], elevate: bool = False) -> Tuple[bool, str]:
        try:
            self.send_signal(pid, getattr(signal_module, f"SIG{signal_name}"))
            return True, ""
        except ProcessLookupError:
            return False, "process not found"
        except PermissionError:
            if not elevate:
                return False, "this process belongs to another user; re-run with --elevate to ask for administrator rights"
            code, out, err = privilege.run_privileged(guarded, control_id="network.kill", runner=self.priv_runner)
            return code == 0, (err or out).strip() or f"exit {code}"

    # -- active probes -------------------------------------------------------

    def get_local_subnet(self) -> str:
        code, out, _ = self.run(["route", "get", "default"], 10)
        match = re.search(r"interface:\s*(\S+)", out) if code == 0 else None
        iface = match.group(1) if match else "en0"
        code, out, _ = self.run(["ipconfig", "getifaddr", iface], 10)
        parts = out.strip().split(".") if code == 0 else []
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 else "10.0.0.0/24"

    def nmap_scan(self, target: Optional[str] = None, ports: str = "554,80,8080,8899",
                  scan_type: str = "default", ping_scan: bool = False, check_http: bool = False,
                  elevate: bool = False, json_output: bool = False, redact: bool = False) -> int:
        if scan_type == "cameras":
            ports = "554,80,8080,8899,5541,8000,8554,8888,9000,1900"
        scan_target = target or self.get_local_subnet()
        if not _TARGET.match(scan_target) or (not ping_scan and not _PORTS.match(ports)):
            print("Invalid target or port list", file=sys.stderr)
            return 2
        nmap = shutil.which("nmap")
        if not nmap:
            print("nmap is not installed (brew install nmap)", file=sys.stderr)
            return 1
        argv = [nmap, "-sn", scan_target] if ping_scan else [nmap, "-p", ports, "--open", scan_target]
        if elevate:
            trusted, reason = privilege.trusted_binary(nmap)
            if not trusted:
                print(f"Not running nmap as administrator: {reason}. A scan without --elevate still works for "
                      "ping scans and connect scans.", file=sys.stderr)
                return 1
            code, out, err = privilege.run_privileged(argv, control_id="network.nmap", runner=self.priv_runner)
        else:
            code, out, err = self.run(argv, 300)
        if code != 0:
            print(f"nmap failed: {(err or out).strip() or f'exit {code}'}", file=sys.stderr)
            return 1
        devices = parse_nmap(out)
        if check_http:
            for device in devices:
                http_code, status, _ = self.run(["curl", "-s", "--connect-timeout", "2", "-o", "/dev/null",
                                                 "-w", "%{http_code}", f"http://{device['ip']}/"], 10)
                device["http_status"] = status.strip() if http_code == 0 and status.strip() not in ("", "000") else "none"
        if redact:
            devices = redact_devices(devices)
        if json_output:
            print(json.dumps(devices, indent=2))
        else:
            _print_table(f"Nmap results ({scan_target})", ["IP", "Status", "Open ports", "Services"],
                         [[d["ip"], d["status"], ",".join(map(str, d["open_ports"])) or "-", ",".join(d["services"]) or "-"]
                          for d in devices])
        return 0

    # Camera hardware vendors by MAC prefix (curated, verified subset).
    CAMERA_OUIS: Dict[str, str] = {
        "4C:37:DE": "AltoBeam (Wi-Fi camera module)", "30:BE:29": "AltoBeam (Wi-Fi camera module)",
        "00:25:90": "Hikvision", "44:19:B6": "Hikvision", "C0:56:E3": "Hikvision",
        "00:40:8C": "Axis", "B8:A4:4F": "Axis", "AC:CC:8E": "Axis",
        "3C:EF:8C": "Dahua", "90:02:A9": "Dahua", "E0:50:8B": "Dahua",
        "00:12:12": "Foscam", "00:62:6E": "Foscam", "EC:71:DB": "Reolink",
        "50:C7:BF": "TP-Link", "AC:84:C6": "TP-Link", "24:5A:4C": "Ubiquiti", "78:8A:20": "Ubiquiti",
        "44:65:0D": "Amazon (Ring/Cloud Cam)", "28:6C:07": "Xiaomi (Yi/Ezviz class)",
        "B0:B9:8A": "NETGEAR", "3C:37:86": "NETGEAR", "A0:40:A0": "NETGEAR",
    }
    INFRA_OUIS: Dict[str, str] = {
        "3C:37:86": "NETGEAR (extender/AP)", "B0:B9:8A": "NETGEAR", "A0:40:A0": "NETGEAR",
        "24:5A:4C": "Ubiquiti", "78:8A:20": "Ubiquiti",
    }
    CAMERA_PORTS = [554, 80, 443, 8080, 8000, 8899, 8554, 5000, 34567, 345, 9100, 34900, 81, 20000]
    ONVIF_PROBE = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        '<e:Header><w:MessageID xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
        'urn:uuid:sudolens-camsweep-probe</w:MessageID>'
        '<w:Action xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
        'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>'
        '<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>'
        '</e:Envelope>'
    )

    @staticmethod
    def _is_randomized_mac(mac: str) -> bool:
        """Locally-administered (privacy-randomized) MAC: 2nd hex digit in {2,6,A,E}."""
        return len(mac) >= 2 and mac[1].upper() in {"2", "6", "A", "E"}

    def _camsweep_ping(self, ip: str) -> Optional[str]:
        code, _, _ = self.run(["ping", "-c", "1", "-W", "800", ip], 5)
        return ip if code == 0 else None

    @staticmethod
    def _camsweep_tcp(target: tuple) -> Optional[tuple]:
        sock = socket.socket()
        sock.settimeout(0.8)
        try:
            sock.connect(target)
            return target
        except OSError:
            return None
        finally:
            sock.close()

    def _camsweep_onvif(self, timeout: float = 4.0) -> List[str]:
        """WS-Discovery probe for ONVIF NetworkVideoTransmitters."""
        responders: List[str] = []
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(self.ONVIF_PROBE.encode(), ("239.255.255.250", 3702))
            try:
                while True:
                    _data, addr = sock.recvfrom(4096)
                    if addr[0] not in responders:
                        responders.append(addr[0])
            except socket.timeout:
                pass
            finally:
                sock.close()
        except OSError:
            pass
        return responders

    def _camsweep_mdns(self, seconds: float = 2.0) -> List[str]:
        """Browse mDNS for camera-ish service types via dns-sd; returns '<svc> <instance>' hits."""
        hits: List[str] = []
        for svc in ["_rtsp._tcp", "_onvif._tcp", "_axis-video._tcp", "_hap._tcp"]:
            try:
                proc = subprocess.Popen(["dns-sd", "-B", svc, "local"], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True)
                try:  # dns-sd never exits on its own: take what it wrote in the window, then kill and reap
                    out, _err = proc.communicate(timeout=seconds)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, _err = proc.communicate()
                hits += [f"{svc} {line.strip()}" for line in (out or "").splitlines() if "instance" in line.lower()]
            except OSError:
                continue
        return hits

    def camera_sweep(self, subnet: Optional[str] = None, json_output: bool = False, redact: bool = False) -> int:
        """Ping sweep, ARP vendor lookup, camera-port TCP scan, ONVIF discovery and mDNS browse."""
        subnet = subnet or self.get_local_subnet()
        if not _TARGET.match(subnet):
            print("Invalid subnet", file=sys.stderr)
            return 2
        base = ".".join(subnet.split("/")[0].split(".")[:3])
        with cf.ThreadPoolExecutor(max_workers=128) as pool:
            live = [ip for ip in pool.map(self._camsweep_ping, [f"{base}.{i}" for i in range(1, 255)]) if ip]
        _, arp_out, _ = self.run(["arp", "-a"], 20)
        mac_map = {r["ip"]: r["mac"].upper() for r in parse_arp(arp_out)}
        with cf.ThreadPoolExecutor(max_workers=200) as pool:
            open_ports = [r for r in pool.map(self._camsweep_tcp, [(ip, p) for ip in live for p in self.CAMERA_PORTS]) if r]
        ports_by_ip: Dict[str, List[int]] = {}
        for ip, port in open_ports:
            ports_by_ip.setdefault(ip, []).append(port)
        onvif = self._camsweep_onvif()
        mdns_hits = self._camsweep_mdns()

        devices: List[Dict[str, Any]] = []
        for ip in live:
            mac = mac_map.get(ip, "")
            oui = mac[:8]
            vendor = self.CAMERA_OUIS.get(oui, self.INFRA_OUIS.get(oui, ""))
            ports = sorted(ports_by_ip.get(ip, []))
            is_onvif = ip in onvif
            if (bool(vendor) and "extender" not in vendor.lower()) or 554 in ports or is_onvif:
                verdict = "CAMERA"
            elif vendor and any(p in ports for p in (80, 443, 8080, 34567)):
                verdict = "CAMERA-SUSPECT"
            elif oui in self.INFRA_OUIS or ip.endswith(".1"):
                verdict = "INFRA"
            else:
                verdict = "CLIENT"
            devices.append({
                "ip": ip, "mac": mac or "(unresolved)",
                "vendor": vendor or ("(randomized)" if self._is_randomized_mac(mac) else "(unknown OUI)"),
                "randomized_mac": self._is_randomized_mac(mac), "open_ports": ports,
                "onvif": is_onvif, "status": "alive", "verdict": verdict,
            })
        if redact:
            devices, onvif = redact_devices(devices), [mask_ip(i) for i in onvif]
            mdns_hits = [mask_sensitive(str(hit)) for hit in mdns_hits]
        cameras = [d for d in devices if d["verdict"] in ("CAMERA", "CAMERA-SUSPECT")]
        if json_output:
            print(json.dumps({"subnet": subnet, "scanned": len(live), "onvif_responders": onvif,
                              "mdns_hits": mdns_hits, "devices": devices, "cameras_found": cameras}, indent=2))
            return 0
        _print_table(f"Camera Sweep: {subnet} ({len(live)} live hosts)", ["IP", "MAC", "Vendor", "Open Ports", "ONVIF", "Verdict"],
                     [[d["ip"], d["mac"], d["vendor"], ",".join(map(str, d["open_ports"])) or "-",
                       "yes" if d["onvif"] else "-", d["verdict"]] for d in devices])
        if mdns_hits:
            print(f"mDNS camera services: {mdns_hits}")
        if not cameras:
            print("No cameras or camera-like devices found.")
        return 0


# ------------------------------------------------------------------ hosts file

def _confirm_hosts(action: str, target: str, token: Optional[str], prompt: str) -> bool:
    from sudolens.main import approval_gate
    return approval_gate((["--yes", token] if token else []), control_id=f"network.hosts.{action}", target=target, prompt=prompt)


def _hosts_diff(before: str, after: str) -> str:
    import difflib
    return "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), "hosts (now)", "hosts (after)"))


def hosts_list(path: str, json_output: bool) -> int:
    try:
        rules = hostsfile.parse_hosts(hostsfile.read_hosts(path))
    except OSError as exc:
        print(f"Could not read {path}: {exc}", file=sys.stderr)
        return 1
    if json_output:
        print(json.dumps(rules, indent=2))
    else:
        _print_table(f"Hosts file ({path})", ["Line", "Address", "Names", "Managed"],
                     [[r["line"], r["address"], " ".join(r["hostnames"]), "sudolens" if r["managed"] else ""] for r in rules])
    return 0


def _edit_hosts(action: str, path: str, build: Callable[[str], str], domains: Sequence[str], dry_run: bool,
                token: Optional[str], json_output: bool, priv_runner: Optional[privilege.PrivilegedRunner],
                summary: str, target: Optional[str] = None) -> int:
    """Edit the hosts file: compute the change, show it, confirm it, then recompute from the file as it is."""
    try:
        current = hostsfile.read_hosts(path)
        new = build(current)
    except OSError as exc:
        print(f"Could not read {path}: {exc}", file=sys.stderr)
        return 1
    except hostsfile.HostsError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    privileged = hostsfile.needs_privilege(path)
    if privileged and hostsfile.canonical_path(path) != hostsfile.DEFAULT_PATH:
        print(f"{path} is not writable by you, and administrator rights are only used for {hostsfile.DEFAULT_PATH}.", file=sys.stderr)
        return 2
    if new == current:
        print("The hosts file already matches; nothing to change.")
        return 0
    target = target or hosts_target(action, path, domains)
    if dry_run:
        print(f"Would {summary}")
        print(_hosts_diff(current, new), end="")
        print("Managed block would become:\n" + "\n".join(f"  {d}" for d in hostsfile.managed_domains(new)) if hostsfile.managed_domains(new)
              else "Managed block would be removed.")
        if privileged:
            print(f"Would run (as administrator): {shlex.join(hostsfile.install_argv(hostsfile.DEFAULT_PATH))}")
        else:
            print(f"Would write {path} directly (it is writable by you)")
        return 0
    sys.stderr.write(_hosts_diff(current, new))
    if not _confirm_hosts(action, target, token, f"{summary[0].upper()}{summary[1:]} in {path}? [y/N]: "):
        return 2
    try:  # the file may have changed while the prompt was open: build from what is there now
        current_now = hostsfile.read_hosts(path)
        new = build(current_now)
    except (OSError, hostsfile.HostsError) as exc:
        print(f"Could not re-read {path}: {exc}", file=sys.stderr)
        return 1
    ok, message = hostsfile.write_hosts(path, new, runner=priv_runner, control_id=f"network.hosts.{action}")
    if not ok:
        print(f"Failed: {message}", file=sys.stderr)
        return 1
    subprocess.run(["/usr/bin/dscacheutil", "-flushcache"], capture_output=True, check=False)
    if json_output:
        print(json.dumps({"ok": True, "message": message}))
    else:
        print(message)
        print("Some apps cache lookups; restart them to pick up the change.")
    return 0


def hosts_block(domains: List[str], path: str, dry_run: bool, token: Optional[str], json_output: bool,
                priv_runner: Optional[privilege.PrivilegedRunner] = None) -> int:
    try:
        cleaned = sorted({hostsfile.validate_domain(d) for d in domains})
    except hostsfile.HostsError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return _edit_hosts("block", path, lambda text: hostsfile.with_blocked(text, cleaned), cleaned, dry_run, token,
                       json_output, priv_runner, f"block {', '.join(cleaned)} (0.0.0.0)")


def hosts_reset(path: str, dry_run: bool, token: Optional[str], json_output: bool,
                priv_runner: Optional[privilege.PrivilegedRunner] = None) -> int:
    try:
        current = hostsfile.managed_domains(hostsfile.read_hosts(path))
    except OSError as exc:
        print(f"Could not read {path}: {exc}", file=sys.stderr)
        return 1
    return _edit_hosts("reset", path, hostsfile.without_block, current, dry_run, token, json_output, priv_runner,
                       "remove the sudolens-managed block")


def hosts_restore(path: str, backup: Optional[str], dry_run: bool, token: Optional[str], json_output: bool,
                  priv_runner: Optional[privilege.PrivilegedRunner] = None) -> int:
    """Put a backup taken by block/reset/restore back as the hosts file (the current file is backed up first)."""
    try:
        chosen = hostsfile.resolve_backup(backup)
        text = chosen.read_text(encoding="utf-8")
    except (hostsfile.HostsError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    target = f"network hosts restore path={hostsfile.canonical_path(path)} backup={chosen.name} sha256={hostsfile.sha256_text(text)}"
    return _edit_hosts("restore", path, lambda _current: text, [], dry_run, token, json_output, priv_runner,
                       f"restore the hosts file from {chosen.name}", target=target)


def gate_target(argv: Sequence[str]) -> Optional[str]:
    """The gate target a ``sudolens network <argv>`` mutation will ask for, or None if it is not a gated mutation.

    The TUI uses this to mint a token bound to exactly what will run; the CLI computes the same string
    from the live process or file.
    """
    try:
        args = build_parser().parse_args(list(argv))
    except SystemExit:
        return None
    if args.action == "kill" and args.expected_identity:
        return kill_target(args.pid, args.signal, args.expected_identity)
    if args.action == "hosts":
        try:
            if args.hosts_action == "block":
                return hosts_target("block", args.path, [hostsfile.validate_domain(d) for d in args.domains])
            if args.hosts_action == "reset":
                return hosts_target("reset", args.path, hostsfile.managed_domains(hostsfile.read_hosts(args.path)))
            if args.hosts_action == "restore":
                chosen = hostsfile.resolve_backup(args.backup)
                return (f"network hosts restore path={hostsfile.canonical_path(args.path)} backup={chosen.name} "
                        f"sha256={hostsfile.sha256_text(chosen.read_text(encoding='utf-8'))}")
        except (hostsfile.HostsError, OSError):
            return None
    return None


# --------------------------------------------------------------------- parser

MAX_DURATION = 100  # seconds; an elevated command is cut off at 120 s, so stay under it
MAX_COUNT = 10000


def _bounded_int(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{value!r} is not a whole number")
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return number
    return parse


# (verb, noun) -> (internal action, internal sub-action). The handlers below keep their internal names.
FORMS = {
    ("list", "ports"): ("list", None), ("list", "connections"): ("established", None),
    ("list", "bandwidth"): ("top", None), ("list", "devices"): ("arp", None),
    ("list", "hosts"): ("hosts", "list"),
    ("show", "process"): ("inspect", None), ("show", "traffic"): ("traffic", "summary"),
    ("show", "dns"): ("traffic", "dns"), ("show", "http"): ("traffic", "http"),
    ("check", "domain"): ("lookup", None), ("kill", "process"): ("kill", None),
    ("run", "scan"): ("nmap", None), ("run", "camera-sweep"): ("camsweep", None),
    ("capture", "traffic"): ("traffic", "capture"), ("watch", "traffic"): ("traffic", "stream"),
    ("block", "hosts"): ("hosts", "block"), ("reset", "hosts"): ("hosts", "reset"),
    ("restore", "hosts"): ("hosts", "restore"),
}


class _Parser(argparse.ArgumentParser):
    """Maps the verb-first words onto the internal action names after parsing."""

    def parse_args(self, args=None, namespace=None):
        ns = super().parse_args(args, namespace)
        verb = getattr(ns, "verb", None)
        if verb is None:
            ns.action = None
            return ns
        ns.action, sub = FORMS[(verb, ns.noun)]
        if ns.action == "traffic":
            ns.traffic_action = sub
        elif ns.action == "hosts":
            ns.hosts_action = sub
        return ns


def build_parser() -> argparse.ArgumentParser:
    sup = argparse.SUPPRESS
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=sup)
    common.add_argument("-v", "--verbose", action="store_true", default=sup)
    common.add_argument("--redact-ips", action="store_true", default=sup, help="Hide the host part of IP and MAC addresses")
    sortable = argparse.ArgumentParser(add_help=False)
    sortable.add_argument("--sort", choices=SORT_CHOICES, default=sup, help="Sort rows by this column")
    dry = argparse.ArgumentParser(add_help=False)
    dry.add_argument("--dry-run", action="store_true", default=sup, help="Print the exact command and change nothing")
    approval = argparse.ArgumentParser(add_help=False)
    approval.add_argument("--yes", default=sup, metavar="TOKEN", help="Approval token (without one you are asked)")
    probe = argparse.ArgumentParser(add_help=False)
    probe.add_argument("--yes", action="store_true", default=sup, help="Confirm that this probes other hosts")
    elevate = argparse.ArgumentParser(add_help=False)
    elevate.add_argument("--elevate", action="store_true", default=sup, help="Ask macOS for administrator rights for this command")

    parser = _Parser(prog="sudolens network", description="sudolens network <verb> <target> (omit the verb for the interactive menu)", parents=[common])
    parser.add_argument("--sort", choices=SORT_CHOICES, help="Sort rows by this column")
    sub = parser.add_subparsers(dest="verb")

    def verb(name: str, help_text: str):
        return sub.add_parser(name, help=help_text).add_subparsers(dest="noun", required=True)

    ident = argparse.ArgumentParser(add_help=False)
    ident.add_argument("--identity", action="store_true", default=sup,
                       help="Include each process's exact start time and command line (needed to approve a kill; may contain secrets)")

    lst = verb("list", "List ports, connections, bandwidth, devices, hosts-file entries")
    lst.add_parser("ports", help="Listening TCP ports", parents=[common, sortable, ident])
    lst.add_parser("connections", help="Established TCP connections", parents=[common, sortable, ident])
    top = lst.add_parser("bandwidth", help="Processes by bytes sent and received", parents=[common, sortable])
    top.add_argument("--limit", type=_bounded_int(1, 1000), default=10)
    arp = lst.add_parser("devices", help="Devices in the ARP cache", parents=[common])
    arp.add_argument("--limit", type=int, default=20)
    hl = lst.add_parser("hosts", help="Entries in the hosts file", parents=[common])
    hl.add_argument("--path", default=hostsfile.DEFAULT_PATH)

    show = verb("show", "Show one process, or traffic seen on this Mac")
    inspect = show.add_parser("process", help="Details and open files of one process", parents=[common])
    inspect.add_argument("--pid", type=int, required=True)
    summary = show.add_parser("traffic", help="Bytes in and out per process", parents=[common, sortable])
    summary.add_argument("--limit", type=_bounded_int(1, 1000), default=10)
    dns = show.add_parser("dns", help="DNS questions seen on the wire (needs capture rights)", parents=[common, elevate])
    dns.add_argument("--count", type=_bounded_int(1, MAX_COUNT), default=20)
    dns.add_argument("--duration", type=_bounded_int(1, MAX_DURATION), default=30)
    http = show.add_parser("http", help="HTTP hosts and TLS names seen on the wire (needs tshark and capture rights)", parents=[common, elevate, sortable])
    http.add_argument("--count", type=_bounded_int(1, MAX_COUNT), default=50)
    http.add_argument("--duration", type=_bounded_int(1, MAX_DURATION), default=30)

    check = verb("check", "Check live state")
    lookup = check.add_parser("domain", help="DNS lookup (dig +short)", parents=[common])
    lookup.add_argument("--host", required=True)

    kv = verb("kill", "Stop a process")
    kill = kv.add_parser("process", help="Send SIGTERM (default) or SIGKILL to one process", parents=[common, dry, approval])
    kill.add_argument("--pid", type=int, required=True)
    kill.add_argument("--signal", choices=["TERM", "KILL"], default="TERM")
    kill.add_argument("--expected-identity", default="", help="Start time and command line from `show process`; required to run, and the approval is bound to it")
    kill.add_argument("--elevate", action="store_true", default=sup, help="Ask macOS for administrator rights if the process belongs to another user")
    kill.add_argument("--allow-system", action="store_true", default=sup, help="Allow signalling core macOS processes and this command's parent")

    run_v = verb("run", "Probe other hosts on the local network")
    nmap = run_v.add_parser("scan", help=f"Port or ping scan with nmap ({ACTIVE_PROBE_NOTE})", parents=[common, elevate, probe])
    nmap.add_argument("--target", help="Subnet or host (default: your local /24)")
    nmap.add_argument("--ports", default="554,80,8080,8899")
    nmap.add_argument("--scan-type", choices=["default", "cameras"], default="default")
    nmap.add_argument("--ping-scan", action="store_true", help="Host discovery only (nmap -sn)")
    nmap.add_argument("--check-http", action="store_true", help="Also request / from each host found")
    cam = run_v.add_parser("camera-sweep", help=f"Sweep the LAN for cameras ({ACTIVE_PROBE_NOTE})", parents=[common, probe])
    cam.add_argument("--target", help="Subnet (default: your local /24)")

    cap = verb("capture", "Record packets")
    capture = cap.add_parser("traffic", help="Write packets to a pcap file (needs capture rights)", parents=[common, elevate])
    capture.add_argument("--count", type=_bounded_int(1, MAX_COUNT), default=100)
    capture.add_argument("--duration", type=_bounded_int(1, MAX_DURATION), default=60)
    capture.add_argument("--output", help="pcap path (default: a new file under ~/.sudolens)")

    wat = verb("watch", "Stream live events")
    stream = wat.add_parser("traffic", help="Live packet lines (needs capture rights)", parents=[common, elevate])
    stream.add_argument("--duration", type=_bounded_int(1, MAX_DURATION), default=30)
    stream.add_argument("--filter", default="", help="BPF filter expression")

    blk = verb("block", "Block domains in the hosts file")
    block = blk.add_parser("hosts", help="Point domains at 0.0.0.0 in the managed block", parents=[common, dry, approval])
    block.add_argument("domains", nargs="+")
    block.add_argument("--path", default=hostsfile.DEFAULT_PATH, help="Hosts file; administrator rights are only used for /etc/hosts")
    rst = verb("reset", "Remove sudolens's hosts-file block")
    reset = rst.add_parser("hosts", help="Remove the managed block; other lines are untouched", parents=[common, dry, approval])
    reset.add_argument("--path", default=hostsfile.DEFAULT_PATH)
    rsr = verb("restore", "Put a saved backup back")
    restore = rsr.add_parser("hosts", help="Put a saved hosts backup back (the newest by default)", parents=[common, dry, approval])
    restore.add_argument("--backup", help="Backup file name from the sudolens backups folder")
    restore.add_argument("--path", default=hostsfile.DEFAULT_PATH)
    setup_completion(parser)
    _no_abbreviations(parser)
    return parser


def _no_abbreviations(parser: argparse.ArgumentParser) -> None:
    """``--y`` must not mean ``--yes``: switch prefix matching off on this parser and every sub-parser."""
    parser.allow_abbrev = False
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                _no_abbreviations(child)


def _confirm_probe(args: argparse.Namespace, what: str) -> bool:
    """Active probes ask first; a TTY gets a y/N prompt, a script must pass --yes."""
    if getattr(args, "yes", False):
        return True
    if sys.stdin.isatty():
        return input(f"{what} {ACTIVE_PROBE_NOTE}. Continue? [y/N]: ").strip().lower() in {"y", "yes"}
    print(f"{what} {ACTIVE_PROBE_NOTE}; pass --yes to confirm.", file=sys.stderr)
    return False


def run(args: argparse.Namespace, monitor: Optional[NetworkMonitor] = None,
        priv_runner: Optional[privilege.PrivilegedRunner] = None) -> int:
    as_json = getattr(args, "json", False)
    sort_by = getattr(args, "sort", None)
    monitor = monitor or NetworkMonitor(verbose=getattr(args, "verbose", False), priv_runner=priv_runner)
    action = args.action
    if action == "list":
        return monitor.list_listening(as_json, sort_by or "port", getattr(args, "identity", False))
    if action == "established":
        return monitor.list_established(as_json, sort_by or "process", getattr(args, "identity", False))
    if action == "top":
        return monitor.bandwidth_top(args.limit, as_json, sort_by or "total")
    if action == "inspect":
        return monitor.inspect_process(args.pid, as_json)
    if action == "kill":
        return monitor.kill_process(args.pid, args.signal, args.expected_identity, getattr(args, "yes", None),
                                    getattr(args, "dry_run", False), as_json, elevate=getattr(args, "elevate", False),
                                    allow_system=getattr(args, "allow_system", False))
    if action == "lookup":
        return monitor.lookup(args.host)
    if action == "arp":
        return monitor.list_devices_arp(args.limit, as_json)
    if action == "nmap":
        if not _confirm_probe(args, "nmap"):
            return 2
        return monitor.nmap_scan(args.target, args.ports, args.scan_type, args.ping_scan, args.check_http,
                                 getattr(args, "elevate", False), as_json, getattr(args, "redact_ips", False))
    if action == "camsweep":
        if not _confirm_probe(args, "camsweep"):
            return 2
        return monitor.camera_sweep(args.target, as_json, getattr(args, "redact_ips", False))
    if action == "traffic":
        from sudolens.traffic import run_traffic
        return run_traffic(args, runner=monitor.run, priv_runner=priv_runner)
    if action == "hosts":
        token, dry_run = getattr(args, "yes", None), getattr(args, "dry_run", False)
        if args.hosts_action == "list":
            return hosts_list(args.path, as_json)
        if args.hosts_action == "block":
            return hosts_block(args.domains, args.path, dry_run, token, as_json, priv_runner)
        if args.hosts_action == "restore":
            return hosts_restore(args.path, args.backup, dry_run, token, as_json, priv_runner)
        return hosts_reset(args.path, dry_run, token, as_json, priv_runner)
    return 2


# ------------------------------------------------------------ interactive menu

MENU = [
    ("1", "list ports", "Listening ports"), ("2", "list connections", "Established connections"),
    ("3", "list bandwidth", "Top bandwidth consumers"), ("4", "show process", "Inspect a process"),
    ("5", "kill process", "Stop a process"), ("6", "check domain", "DNS lookup"), ("7", "list devices", "ARP cache"),
    ("8", "run scan", "Scan the network with nmap"), ("9", "run camera-sweep", "Sweep the LAN for cameras"),
    ("a", "show traffic", "Traffic by process"), ("b", "show dns", "Watch DNS questions"),
    ("c", "list hosts", "Hosts file entries"),
]


def interactive_menu(json_output: bool = False) -> int:
    parser = build_parser()
    while True:
        action = cmd_interactive_menu(MENU, title="Network - Interactive Mode")
        if action is None:
            print("Goodbye!")
            return 0
        argv = action.split()
        if action in {"show process", "kill process"}:
            pid = input("PID: ").strip()
            if not pid.isdigit():
                print("Invalid PID")
                continue
            argv += ["--pid", pid]
            if action == "kill process":
                identity = NetworkMonitor().process_identity(int(pid))
                if not identity:
                    print(f"No process with PID {pid}")
                    continue
                argv += ["--expected-identity", identity]
        elif action == "check domain":
            host = input("Host: ").strip()
            if not host:
                continue
            argv += ["--host", host]
        elif action in {"run scan", "run camera-sweep"}:
            target = input("Target subnet (blank for local): ").strip()
            argv += ["--target", target] if target else []
        if json_output:
            argv.append("--json")
        try:
            run(parser.parse_args(argv))
        except SystemExit:
            pass
        pause_for_enter()


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if not args.action:
        return interactive_menu(getattr(args, "json", False))
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
