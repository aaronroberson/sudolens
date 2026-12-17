"""Traffic views for ``sudolens network show traffic|dns|http``, ``capture traffic`` and ``watch traffic``: bandwidth, DNS, HTTP hosts, packet capture.

Bandwidth comes from the one collector in ``sudolens.network``. DNS, HTTP, capture and
stream read packets, which macOS only allows with administrator rights. They run
as the current user and report the denial; with ``--elevate`` they run through
``sudolens.privilege``. Nothing here sends traffic, and nothing builds a ``sudo`` command.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from sudolens import privilege, state
from sudolens.network import (MAX_COUNT, MAX_DURATION, Runner, _print_table, collect_bandwidth, default_runner, fmt_bytes,
                         mask_sensitive, sort_rows)

TCPDUMP = "/usr/sbin/tcpdump"
_ALARM = ["/usr/bin/perl", "-e", "alarm shift; exec @ARGV"]  # macOS has no timeout(1)
_ELEVATE_HINT = "Packet capture needs administrator rights; re-run with --elevate."


# mask_sensitive is the one masking function (sudolens.network); it is imported above.

_FILTER_OK = re.compile(r"[A-Za-z0-9_.:/\[\]()&|!<>=+*%,-]+")


def validate_filter(expression: str) -> List[str]:
    """BPF expression tokens, or ValueError. No token may start with "-" (that would be a tcpdump option such
    as -w, -z or -C reaching a root process), and only expression characters are allowed."""
    tokens = (expression or "").split()
    for token in tokens:
        if token.startswith("-"):
            raise ValueError(f"filter token {token!r} starts with '-'; options are not allowed in a filter")
        if not _FILTER_OK.fullmatch(token):
            raise ValueError(f"filter token {token!r} contains characters a capture filter does not need")
    return tokens


def capture_user() -> str:
    """The user tcpdump drops to after opening the capture device (never root)."""
    user = pwd.getpwuid(os.getuid()).pw_name  # the account, not an environment variable
    return "nobody" if user == "root" else user


_DNS = re.compile(r"^(?P<time>\S+)\s+IP6?\s+(?P<client>\S+)\s+>\s+(?P<server>[^:\s]+):.*?\b(?P<type>[A-Z0-9]+)\?\s+(?P<name>\S+?)\.?\s+\(\d+\)")


def parse_dns(output: str) -> List[Dict[str, str]]:
    """DNS questions from ``tcpdump -n port 53`` lines (``... A? example.com. (28)``)."""
    rows = []
    for line in output.splitlines():
        match = _DNS.match(line.strip())
        if match:
            rows.append({"domain": match["name"], "query_type": match["type"], "time": match["time"],
                         "client": mask_sensitive(match["client"]), "server": mask_sensitive(match["server"])})
    return rows


def parse_tshark_http(output: str) -> List[Dict[str, str]]:
    """Rows of ``tshark -T fields -e ip.src -e ip.dst -e http.host -e tls...server_name``."""
    rows = []
    for line in output.splitlines():
        cells = line.split("\t")
        if len(cells) >= 2 and cells[0] and cells[1]:
            host = (cells[2] if len(cells) > 2 else "") or (cells[3] if len(cells) > 3 else "")
            rows.append({"source": mask_sensitive(cells[0]), "destination": mask_sensitive(cells[1]),
                         "host": mask_sensitive(host or f"{cells[1]}:443")})
    return rows


_PACKET = re.compile(r"^(?P<time>\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<proto>\S+)\s+(?P<rest>.*)$")
_FLOW = re.compile(r"^(?P<src>\S+)\s+>\s+(?P<dst>[^:\s]+):\s*(?P<info>.*)$")


def parse_packet_line(line: str) -> Dict[str, Any]:
    """One ``tcpdump -n`` line as a CaptureEvent dict (summary is always set)."""
    line = line.strip()
    event: Dict[str, Any] = {"summary": mask_sensitive(line)}
    match = _PACKET.match(line)
    if not match:
        return event
    event["time"], event["protocol"] = match["time"], match["proto"]
    flow = _FLOW.match(match["rest"])
    if flow:
        event["source"], event["destination"] = mask_sensitive(flow["src"]), mask_sensitive(flow["dst"])
        event["summary"] = mask_sensitive(flow["info"]) or event["summary"]
    length = re.search(r"length (\d+)", line)
    if length:
        event["length"] = int(length.group(1))
    return event


def parse_capture(output: str) -> List[Dict[str, Any]]:
    return [parse_packet_line(line) for line in output.splitlines() if line.strip()]


def _bounded(argv: List[str], seconds: int) -> List[str]:
    return [*_ALARM, str(max(1, seconds)), *argv]


class TrafficAnalyzer:
    def __init__(self, runner: Runner = default_runner, priv_runner: Optional[privilege.PrivilegedRunner] = None,
                 elevate: bool = False, popen: Any = subprocess.Popen):
        self.popen = popen
        self.run = runner
        self.priv_runner = priv_runner
        self.elevate = elevate

    def _tcpdump(self, *options: str) -> List[str]:
        """tcpdump argv; every elevated run drops root with -Z as soon as the device is open."""
        return [TCPDUMP, *(["-Z", capture_user()] if self.elevate else []), *options]

    def _capture(self, argv: List[str], seconds: int) -> Tuple[int, str, str]:
        """Run a bounded capture command; SIGALRM (142) is the normal end of a timed capture."""
        seconds = min(max(1, seconds), MAX_DURATION)
        bounded = _bounded(argv, seconds)
        if self.elevate:
            ok, reason = privilege.trusted_binary(argv[0])
            if not ok:
                return 1, "", f"not running {argv[0]} as administrator: {reason}"
            return privilege.run_privileged(bounded, control_id="network.traffic", runner=self.priv_runner)
        return self.run(bounded, seconds + 15)

    @staticmethod
    def _failure(code: int, out: str, err: str) -> str:
        text = (err or out).strip()
        if re.search(r"permission denied|not permitted|no suitable device|cannot open bpf", text, re.IGNORECASE):
            return f"{text.splitlines()[-1] if text else 'permission denied'}\n{_ELEVATE_HINT}"
        return text or f"capture failed (exit {code})"

    def summary(self, limit: int, sort_by: str) -> Tuple[List[Dict[str, Any]], str]:
        rows, error = collect_bandwidth(self.run)
        order = sort_by if sort_by in {"total", "in", "out", "process"} else "total"
        return sort_rows(rows, order)[:limit], error

    def dns(self, count: int, seconds: int) -> Tuple[List[Dict[str, str]], str]:
        code, out, err = self._capture(self._tcpdump("-n", "-l", "-c", str(min(max(1, count), MAX_COUNT)), "port", "53"), seconds)
        rows = parse_dns(out)
        if not rows and code not in (0, 142):
            return [], self._failure(code, out, err)
        return rows, ""

    def http(self, count: int, seconds: int, sort_by: str) -> Tuple[List[Dict[str, str]], str]:
        """Capture web traffic with tcpdump (the only elevated program), then read it with tshark as you."""
        tshark = shutil.which("tshark")
        if not tshark:
            return [], "tshark is not installed (brew install wireshark). `sudolens network list ports connections` lists live connections without it."
        folder, pcap = self._private_pcap()
        try:
            code, out, err = self._capture(self._tcpdump("-n", "-c", str(min(max(1, count), MAX_COUNT)), "-w", pcap,
                                                         "tcp", "port", "80", "or", "tcp", "port", "443"), seconds)
            read_code, text, read_err = self.run([tshark, "-r", pcap, "-Y", "http or tls", "-T", "fields", "-e", "ip.src",
                                                  "-e", "ip.dst", "-e", "http.host", "-e", "tls.handshake.extensions_server_name"], 60)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        rows = parse_tshark_http(text if read_code == 0 else "")
        if not rows and code not in (0, 142):
            return [], self._failure(code, out, err)
        if not rows and read_code != 0:
            return [], (read_err or text).strip() or f"tshark failed (exit {read_code})"
        key = {"host": "host", "source": "source", "destination": "destination"}.get(sort_by or "host", "host")
        return sorted(rows, key=lambda r: r[key].lower()), ""

    @staticmethod
    def _private_pcap() -> Tuple[str, str]:
        """A 0700 temp folder and a pcap path in it that tcpdump (running as you after -Z) can create."""
        folder = tempfile.mkdtemp(prefix="sudolens-http-")
        path = os.path.join(folder, "web.pcap")
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        return folder, path

    def capture(self, count: int, seconds: int, output: Optional[str]) -> Tuple[List[Dict[str, Any]], str, str]:
        """Write a pcap, then read it back as events. Returns (events, path, error)."""
        if output:
            path = os.path.abspath(output)
            if os.path.lexists(path):
                return [], path, f"{path} already exists; sudolens does not overwrite capture files. Choose a new name."
            if not path.startswith(str(state.state_dir()) + os.sep):
                print(f"Note: {path} is outside {state.state_dir()}; the capture holds raw traffic, so keep it somewhere private.",
                      file=sys.stderr)
        else:
            folder = state.state_dir() / "captures"
            folder.mkdir(parents=True, exist_ok=True)
            folder.chmod(0o700)
            path = str(folder / f"capture-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns()}.pcap")
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600))
        except OSError as exc:
            return [], path, f"cannot create {path}: {exc}"
        code, out, err = self._capture(self._tcpdump("-n", "-c", str(min(max(1, count), MAX_COUNT)), "-w", path), seconds)
        read_code, text, read_err = self.run([TCPDUMP, "-n", "-r", path], 30)
        if read_code != 0:
            return [], path, self._failure(code, out + text, err or read_err)
        return parse_capture(text), path, ""

    def stream(self, seconds: int, filter_expr: str, max_lines: int = 100) -> Iterator[str]:
        """Yield masked packet lines. Unprivileged capture is live; elevated capture arrives at the end.

        Raises RuntimeError with the reason when nothing could be captured.
        """
        try:
            tokens = validate_filter(filter_expr)
        except ValueError as exc:
            raise RuntimeError(str(exc))
        argv = self._tcpdump("-n", "-l", "-i", "any", "-c", str(max_lines), "--", *tokens)
        if self.elevate:
            code, out, err = self._capture(argv, seconds)
            lines = [line for line in out.splitlines() if line.strip()]
            if not lines and code not in (0, 142):
                raise RuntimeError(self._failure(code, out, err))
            yield from (mask_sensitive(line) for line in lines)
            return
        try:
            proc = self.popen(_bounded(argv, seconds), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except OSError as exc:
            raise RuntimeError(str(exc))
        seen = 0
        try:
            for line in proc.stdout:
                if line.strip():
                    seen += 1
                    yield mask_sensitive(line.strip())
        finally:
            proc.terminate() if proc.poll() is None else None
            _, err = proc.communicate()
        if not seen and proc.returncode not in (0, 142):
            raise RuntimeError(self._failure(proc.returncode, "", err))


def run_traffic(args: Any, runner: Runner = default_runner,
                priv_runner: Optional[privilege.PrivilegedRunner] = None) -> int:
    as_json = getattr(args, "json", False)
    analyzer = TrafficAnalyzer(runner, priv_runner, getattr(args, "elevate", False))
    action = args.traffic_action

    def fail(message: str) -> int:
        print(message, file=sys.stderr)
        return 1

    if action == "summary":
        rows, error = analyzer.summary(args.limit, getattr(args, "sort", None) or "total")
        if error:
            return fail(f"Could not read bandwidth: {error}")
        if as_json:
            print(json.dumps(rows, indent=2))
        else:
            _print_table(f"Top {args.limit} Bandwidth Consumers", ["Process", "In", "Out", "Total"],
                         [[r["process"], fmt_bytes(r["bytes_in"]), fmt_bytes(r["bytes_out"]), fmt_bytes(r["total"])] for r in rows])
        return 0
    if action == "dns":
        rows, error = analyzer.dns(args.count, args.duration)
        if error:
            return fail(error)
        print(json.dumps(rows, indent=2)) if as_json else _print_table(
            "DNS Queries", ["Domain", "Type"], [[r["domain"], r["query_type"]] for r in rows])
        return 0
    if action == "http":
        rows, error = analyzer.http(args.count, args.duration, getattr(args, "sort", None) or "host")
        if error:
            return fail(error)
        print(json.dumps(rows, indent=2)) if as_json else _print_table(
            "HTTP/HTTPS Requests", ["Source", "Destination", "Host"], [[r["source"], r["destination"], r["host"]] for r in rows])
        return 0
    if action == "capture":
        events, path, error = analyzer.capture(args.count, args.duration, args.output)
        if error:
            return fail(error)
        if as_json:
            print(json.dumps({"file": path, "packets": len(events), "events": events}, indent=2))
        else:
            print(f"Capture saved to {path} ({len(events)} packets)")
            print("It holds raw traffic. sudolens never deletes captures; remove it with `rm` when you are done.")
            for event in events[:20]:
                print(f"  {event.get('time', '')} {event.get('protocol', '')} {event.get('source', '')} > {event.get('destination', '')} {event['summary']}")
        return 0
    try:
        for line in analyzer.stream(args.duration, args.filter):
            print(line, flush=True)
    except RuntimeError as exc:
        return fail(str(exc))
    return 0
