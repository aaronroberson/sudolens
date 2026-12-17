#!/usr/bin/env python3
"""File system watcher for sudolens (``sudolens forensics fswatch``).

Actions: ``watch`` (live events from fswatch(1)), ``recent`` (files changed in a
window), ``new`` (files created in a window), ``audit`` (recent changes in
persistence and tool folders) and ``diff`` (a file against its saved baseline).
Everything reads; the only writes are ``diff --update-baseline`` (a copy under
``~/.sudolens/baselines``). Nothing elevates on its own: ``recent --trace`` asks for
approval, then runs ``fs_usage`` through the privilege broker (administrator password
prompt) with a built-in deadline.
"""

import datetime
import difflib
import hashlib
import json
import os
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sudolens.command import (
    setup_completion,
    interactive_menu as cmd_interactive_menu,
    interactive_select,
)
from sudolens.command import pause_for_enter
from sudolens.state import baselines_dir

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None


class PersistentDirectoryMonitor:
    """Monitors system persistence directories for tamper detection.

    Watches critical system directories for unauthorized changes,
    comparing against stored baselines and alerting on modifications.
    """

    DEFAULT_WATCH_DIRS = [
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/Library/Application Support",
        "/Library/Extensions",
        "/Library/StartupItems",
        "/Library/PrivilegedHelperTools",
        "/Library/PreferencePanes",
        "/Library/PreferenceBundles",
        "/System/Library/LaunchDaemons",
        "/System/Library/LoginItems",
        "/Library/HTTPd",
        "/Library/Internet Plug-Ins",
        "/Library/ColorSync/Profiles",
        "/Library/Fonts",
    ]

    def __init__(self, watch_dirs: Optional[List[str]] = None, interval: int = 300):
        self.watch_dirs = watch_dirs or self.DEFAULT_WATCH_DIRS
        self.interval = interval  # seconds between scans
        self._running = False
        self._baseline: Dict[str, str] = {}
        self._callbacks: List[Callable] = []

    def set_callback(self, callback: Callable[[str, str, str], None]) -> None:
        """Set a callback for tamper events."""
        self._callbacks.append(callback)

    def _compute_baseline(self) -> Dict[str, str]:
        """Compute a SHA-256 baseline of all files in watch directories."""
        baseline = {}
        for d in self.watch_dirs:
            if not os.path.exists(d):
                continue
            for root, dirs, files in os.walk(d):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, "rb") as f:
                            baseline[fpath] = hashlib.sha256(f.read()).hexdigest()
                    except (PermissionError, OSError):
                        pass
        return baseline

    def start(self) -> None:
        """Start continuous monitoring."""
        if self._running:
            return
        self._running = True
        self._baseline = self._compute_baseline()
        
        def _monitor_loop():
            while self._running:
                try:
                    current = self._compute_baseline()
                    for fpath, old_hash in self._baseline.items():
                        if fpath not in current:
                            # File deleted
                            self._notify(fpath, "deleted", old_hash)
                        elif current[fpath] != old_hash:
                            # File modified
                            self._notify(fpath, "modified", old_hash)
                    self._baseline = current
                except Exception as e:
                    pass
                time.sleep(self.interval)

        self._thread = threading.Thread(target=_monitor_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop monitoring."""
        self._running = False
        if hasattr(self, "_thread"):
            self._thread.join(timeout=5)

    def _notify(self, path: str, event: str, old_hash: str) -> None:
        """Notify all registered callbacks of a tamper event."""
        short_hash = old_hash[:12]
        for cb in self._callbacks:
            try:
                cb(path, event, short_hash)
            except Exception:
                pass
        # Also print to stderr for visibility
        import sys
        print(f"[TAMPER] {path} - {event} (hash: {short_hash})", file=sys.stderr)

    def _log_tamper(self, path: str, event: str, old_hash: str) -> None:
        """Log tamper event to a persistent ledger."""
        import json
        import datetime
        from sudolens import state
        ledger_path = state.tamper_ledger_file()
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        if not ledger_path.exists():
            ledger_path.write_text("")
        record = {
            "path": path,
            "event": event,
            "old_hash": old_hash,
        }
        with ledger_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

    def __enter__(self) -> "PersistentDirectoryMonitor":
        self.start()
        return self

    def __exit__(self, *args) -> None:
        self.stop()


@dataclass
class FileEvent:
    path: str
    event_type: str
    timestamp: str
    process: Optional[str] = None


# Event names fswatch(1) prints with -x. Anything after the path that is not one of
# these belongs to the path (paths may contain spaces).
FSWATCH_FLAGS = frozenset({
    "NoOp", "PlatformSpecific", "Created", "Updated", "Removed", "Renamed", "OwnerModified",
    "AttributeModified", "MovedFrom", "MovedTo", "IsFile", "IsDir", "IsSymLink", "Link", "Overflow",
})

# Persistence locations worth watching: launch items, command-line tools, system config.
SYSTEM_DIRS = [
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/Application Support",
    "/usr/local/bin",
    "/etc",
]

# `fswatch new` searches these when no folder is named.
NEW_FILE_DIRS = [
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Applications",
    "/usr/local/bin",
]

LAUNCH_DIR_NAMES = ("LaunchAgents", "LaunchDaemons")
# Folders `recent` does not descend into: noisy, regenerated constantly, or someone else's.
RECENT_PRUNE = frozenset({".git", "node_modules", ".Trash", "__pycache__", ".cache"})
RECENT_LIMIT = 500
# A recent-files scan stops here and says so, so one view of a huge folder cannot run for minutes.
RECENT_MAX_ENTRIES = 200_000
RECENT_TIME_BUDGET = 15.0
DIFF_LIMIT = 500
WRITABLE_PROGRAM_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")

TRACE_CONTROL_ID = "fswatch.trace"
TRACE_MAX_SECONDS = 100  # the privilege door gives up at 120 s; a root trace must end well before that


def trace_argv(seconds: int) -> List[str]:
    """The administrator command for a trace of ``seconds`` (capped); it carries its own deadline."""
    from sudolens import privilege

    return privilege.bounded(["/usr/bin/fs_usage", "-w", "-f", "filesys"], min(max(1, int(seconds)), TRACE_MAX_SECONDS))


def trace_target(seconds: int) -> str:
    """What an approval for a trace is bound to: the exact command, duration included."""
    return shlex.join(trace_argv(seconds))


def _iso(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).isoformat()


def _birth_or_mtime(st: os.stat_result) -> float:
    return getattr(st, "st_birthtime", st.st_mtime)


def default_audit_dirs() -> List[str]:
    return [
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        str(Path.home() / "Library" / "LaunchAgents"),
        "/usr/local/bin",
        "/tmp",
    ]


def parse_fswatch_line(line: str) -> Optional[Dict[str, str]]:
    """``/some path/file Created IsFile`` -> a FileEvent row; None for blank lines."""
    tokens = line.rstrip("\n").split(" ")
    flags: List[str] = []
    while len(tokens) > 1 and tokens[-1] in FSWATCH_FLAGS:
        flags.insert(0, tokens.pop())
    path = " ".join(tokens).strip()
    if not path:
        return None
    return {
        "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
        "call": ",".join(flags),
        "process": "",
        "path": path,
    }


def parse_fs_usage_line(line: str) -> Optional[Dict[str, str]]:
    """One `fs_usage -f filesys` line -> a FileEvent row (None when it names no path).

    Columns vary by call, so only the stable parts are read: the leading time, the
    call name, the first absolute path, and the trailing ``process.thread``.
    """
    parts = line.split()
    if len(parts) < 3:
        return None
    path = next((p for p in parts[2:] if p.startswith("/")), "")
    if not path:
        return None
    process = parts[-1].rsplit(".", 1)[0] if "." in parts[-1] else ""
    return {"timestamp": parts[0], "call": parts[1], "process": process, "path": path}


class FileWatcher:
    """Watch, list and audit file activity. Collectors never elevate."""

    SYSTEM_DIRS = SYSTEM_DIRS

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.access_errors: List[Dict[str, str]] = []

    # ------------------------------------------------------------- helpers

    def _note(self, source: str, kind: str, message: str) -> None:
        self.access_errors.append({"source": source, "kind": kind, "message": message})

    def _walk(self, root: str, prune: frozenset = frozenset(), skip_top: frozenset = frozenset()):
        """os.walk that records unreadable folders instead of hiding them.

        ``prune`` names are skipped at every depth, ``skip_top`` only directly under ``root``.
        """
        def on_error(exc: OSError) -> None:
            kind = "permission-denied" if isinstance(exc, PermissionError) else "unreadable"
            self._note(str(exc.filename or root), kind,
                       "permission denied; Full Disk Access may be required"
                       if kind == "permission-denied" else str(exc))

        for dirpath, dirs, files in os.walk(root, followlinks=False, onerror=on_error):
            dirs[:] = sorted(d for d in dirs if d not in prune and not (dirpath == root and d in skip_top))
            yield dirpath, sorted(files)

    def _report_errors(self) -> None:
        for err in self.access_errors:
            print(f"Unavailable: {err['source']} ({err['kind']}): {err['message']}", file=sys.stderr)

    # --------------------------------------------------------------- watch

    def watch(
        self,
        path: Optional[str] = None,
        system: bool = False,
        recursive: bool = True,
        seconds: Optional[int] = None,
        json_output: bool = False,
        popen: Callable[..., Any] = subprocess.Popen,
        out: Any = None,
    ) -> int:
        """Stream live file events from fswatch(1) until interrupted (or ``seconds`` elapse)."""
        out = out or sys.stdout
        if system and path:
            print("Error: give a path or --system, not both", file=sys.stderr)
            return 2
        targets = [d for d in SYSTEM_DIRS if os.path.exists(d)] if system else [path] if path else []
        if not targets:
            print("Error: a path is required (or --system)", file=sys.stderr)
            return 2
        missing = [t for t in targets if not os.path.exists(t)]
        if missing:
            print(f"Path does not exist: {missing[0]}", file=sys.stderr)
            return 1
        binary = shutil.which("fswatch")
        if not binary:
            print("fswatch is not installed (brew install fswatch)", file=sys.stderr)
            return 1

        argv = [binary, "-x", *(["-r"] if recursive else []), *targets]
        print(f"Watching: {', '.join(targets)} (Ctrl+C to stop)", file=sys.stderr)
        proc = popen(argv, stdout=subprocess.PIPE, text=True)
        timer = None
        if seconds:
            timer = threading.Timer(seconds, proc.terminate)
            timer.daemon = True
            timer.start()
        try:
            for line in proc.stdout:
                event = parse_fswatch_line(line)
                if event is None:
                    continue
                if json_output:
                    print(json.dumps(event), file=out, flush=True)
                else:
                    print(f"{event['timestamp'][11:19]} {event['call'] or '-':<28} {event['path']}", file=out, flush=True)
        except KeyboardInterrupt:
            print("\nStopped.", file=sys.stderr)
        finally:
            if timer:
                timer.cancel()
            proc.terminate()
        return 0

    # -------------------------------------------------------------- recent

    def _sort_events(self, events: List, sort_by: str, event_type: str = "recent") -> List:
        """Sort events by the specified key."""
        if event_type == "recent" and sort_by in ("timestamp", "call", "process", "path"):
            return sorted(events, key=lambda x: x[sort_by])
        if event_type == "new" and sort_by == "path":
            return sorted(events)
        if event_type == "audit" and sort_by in ("path", "directory", "warning"):
            return sorted(events, key=lambda x: x.get(sort_by, ""))
        return events

    def recent(
        self,
        path: Optional[str] = None,
        seconds: int = 60,
        json_output: bool = False,
        sort_by: str = "timestamp",
        trace: bool = False,
        yes: Optional[str] = None,
        now: Optional[float] = None,
        broker: Any = None,
    ) -> List[Dict[str, str]]:
        """Files changed in the last ``seconds``.

        Default: read modification times under ``path`` (home when omitted); needs
        no privileges and names no process. ``trace=True`` runs ``fs_usage`` through
        the privilege broker after approval, which names the calling process.
        """
        now = time.time() if now is None else now
        if trace:
            events = self._recent_trace(seconds, yes, broker, json_output)
        else:
            events = self._recent_mtime(path or str(Path.home()), seconds, now)
        events = self._sort_events(events, sort_by, "recent")
        self._emit_recent(events, seconds, json_output)
        self._report_errors()
        return events

    def _recent_mtime(self, root: str, seconds: int, now: float) -> List[Dict[str, str]]:
        if not os.path.isdir(root):
            self._note(root, "volume-unavailable" if not os.path.exists(root) else "not-a-directory",
                       f"{root} is not a readable folder")
            return []
        cutoff = now - seconds
        events: List[Dict[str, str]] = []
        started, seen, stopped = time.monotonic(), 0, False
        # Library is app data that changes constantly; name it explicitly to include it
        skip_top = frozenset({"Library"}) if os.path.realpath(root) == os.path.realpath(Path.home()) else frozenset()
        for dirpath, files in self._walk(root, RECENT_PRUNE, skip_top):
            for name in files:
                seen += 1
                if seen > RECENT_MAX_ENTRIES or (
                        seen % 512 == 0 and time.monotonic() - started > RECENT_TIME_BUDGET):
                    stopped = True
                    break
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if st.st_mtime >= cutoff and not stat.S_ISLNK(st.st_mode):
                    events.append({"timestamp": _iso(st.st_mtime), "call": "modified", "process": "", "path": full})
            if stopped:
                break
        if stopped:
            self._note(root, "scan-truncated",
                       f"stopped after {seen - 1} files (limit: {RECENT_MAX_ENTRIES} files or "
                       f"{RECENT_TIME_BUDGET:.0f}s); results are incomplete, so narrow the folder")
        events.sort(key=lambda e: e["timestamp"])
        if len(events) > RECENT_LIMIT:
            print(f"Showing the newest {RECENT_LIMIT} of {len(events)} files; narrow the folder or window.",
                  file=sys.stderr)
            events = events[-RECENT_LIMIT:]
        return events

    def _recent_trace(self, seconds: int, yes: Optional[str], broker: Any,
                      json_output: bool = False) -> List[Dict[str, str]]:
        """fs_usage via the privilege broker. Needs explicit approval; never elevates silently."""
        from sudolens.main import approval_gate
        if seconds > TRACE_MAX_SECONDS:
            print(f"--trace is limited to {TRACE_MAX_SECONDS}s; tracing {TRACE_MAX_SECONDS}s.", file=sys.stderr)
        seconds = min(max(1, int(seconds)), TRACE_MAX_SECONDS)
        if json_output and not yes:
            # a y/N prompt would corrupt the JSON on stdout; machine callers pass a token
            self._note("fs_usage", "approval-required", "--trace with --json needs an approval token (--yes TOKEN)")
            return []
        if not approval_gate(["--yes", yes] if yes else [], control_id=TRACE_CONTROL_ID, target=trace_target(seconds),
                             stream=sys.stderr,
                             prompt=(f"Run fs_usage for {seconds}s to name processes? This asks for your administrator "
                                     "password. [y/N]: ")):
            self._note("fs_usage", "approval-required", "approval was not granted; no trace was run")
            return []
        from sudolens import privilege
        broker = broker or privilege.get_broker()
        # approval_gate has consumed the user's approval; the broker records the run (no token is passed on)
        argv = trace_argv(seconds)
        code, output, err = broker.execute(argv, control_id=TRACE_CONTROL_ID, token_id="approved", risk="medium")
        ok = code in (0, 142)  # 142: the built-in deadline ended the trace
        events = [e for e in (parse_fs_usage_line(line) for line in output.splitlines()) if e]
        if not ok and not events:
            self._note("fs_usage", "needs-root",
                       f"fs_usage failed (exit {code}): {(err or '').strip()[:200] or 'administrator authorization was not granted'}")
        return events

    def _emit_recent(self, events: List[Dict[str, str]], seconds: int, json_output: bool) -> None:
        if json_output:
            print(json.dumps(events, indent=2))
            return
        if RICH_AVAILABLE and console:
            table = Table(title=f"File events (last {seconds}s)")
            table.add_column("Time", style="cyan")
            table.add_column("Call", style="yellow")
            table.add_column("Process", style="green")
            table.add_column("Path", style="magenta", overflow="fold")
            for e in events[-50:]:
                table.add_row(e["timestamp"], e["call"], e["process"], e["path"])
            console.print(table)
        else:
            for e in events[-30:]:
                print(f"{e['timestamp']} {e['call']:<10} {e['process']:<15} {e['path']}")

    # ----------------------------------------------------------------- new

    def find_new(self, directory: Optional[str] = None, days: int = 1, json_output: bool = False,
                 sort_by: str = "path", now: Optional[float] = None) -> List[str]:
        """Files created in the last ``days`` days (creation time where the filesystem has it)."""
        now = time.time() if now is None else now
        directories = [directory] if directory else NEW_FILE_DIRS
        cutoff = now - days * 86400
        found: List[tuple] = []
        for d in directories:
            if not os.path.exists(d):
                if directory:
                    self._note(d, "volume-unavailable", f"{d} does not exist")
                continue
            for dirpath, files in self._walk(d):
                for name in files:
                    full = os.path.join(dirpath, name)
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode) and _birth_or_mtime(st) >= cutoff:
                        found.append((_birth_or_mtime(st), full))
        if sort_by == "age":
            found.sort(key=lambda item: -item[0])   # newest first
            new_files = [full for _, full in found]
        else:
            new_files = self._sort_events([full for _, full in found], "path", "new")

        if json_output:
            print(json.dumps(new_files, indent=2))
        elif new_files:
            if RICH_AVAILABLE and console:
                table = Table(title=f"Recently created files (last {days} day(s))")
                table.add_column("Path", style="cyan", overflow="fold")
                for f in new_files:
                    table.add_row(f)
                console.print(table)
            else:
                print(f"Recent files (last {days} day(s)):")
                for f in new_files:
                    print(f"  {f}")
        else:
            print(f"No files created in the last {days} day(s).")
        self._report_errors()
        return new_files

    # ---------------------------------------------------------------- diff

    @staticmethod
    def baseline_path(file_path: str) -> Path:
        # a hash of the resolved path keeps /etc/hosts and /etc_hosts apart; the name part is for people
        resolved = os.path.realpath(file_path)
        digest = hashlib.sha256(resolved.encode("utf-8", "surrogateescape")).hexdigest()[:16]
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in os.path.basename(resolved))[:40]
        return baselines_dir() / f"{safe}-{digest}.baseline"

    def diff_config(self, file_path: str, update_baseline: bool = False, json_output: bool = False) -> int:
        """Compare a file with its saved baseline. Read-only unless ``update_baseline``."""
        target = os.path.abspath(os.path.expanduser(file_path))
        if not os.path.isfile(target):
            print(f"File not found: {file_path}", file=sys.stderr)
            return 1
        baseline = self.baseline_path(target)
        try:
            current = Path(target).read_text(errors="replace")
        except OSError as exc:
            print(f"Could not read file: {exc}", file=sys.stderr)
            return 1

        changes: List[Dict[str, Any]] = []
        truncated = False
        if baseline.exists():
            old_lines = baseline.read_text(errors="replace").splitlines()
            new_lines = current.splitlines()
            matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag == "equal":
                    continue
                for i in range(i1, i2):
                    changes.append({"path": target, "change": "removed", "line": i + 1, "text": old_lines[i]})
                for j in range(j1, j2):
                    changes.append({"path": target, "change": "added", "line": j + 1, "text": new_lines[j]})
            if len(changes) > DIFF_LIMIT:
                truncated, changes = True, changes[:DIFF_LIMIT]
            state_name = "changed" if changes else "unchanged"
        else:
            state_name = "missing"

        if update_baseline:
            baseline.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, baseline)
            state_name = "updated" if baseline.exists() and state_name != "missing" else "created"

        payload = {"path": target, "baseline": state_name, "baseline_file": str(baseline),
                   "truncated": truncated, "changes": changes}
        if json_output:
            print(json.dumps(payload, indent=2))
            return 0
        if state_name == "missing":
            print(f"No baseline for {target}. Record one with: sudolens forensics show file-diff {shlex.quote(target)} --update-baseline")
        elif state_name == "created":
            print(f"Baseline created at {baseline}")
        elif changes:
            print(f"Changes since the baseline ({len(changes)}{'+' if truncated else ''}):")
            for row in changes:
                print(f"  {'+' if row['change'] == 'added' else '-'}{row['line']:>5}  {row['text']}")
            if state_name == "updated":
                print("Baseline updated.")
        else:
            print("No changes since the baseline." + (" Baseline refreshed." if state_name == "updated" else ""))
        return 0

    # --------------------------------------------------------------- audit

    def _audit_item(self, path: str, directory: str, st: os.stat_result, now: float) -> Optional[Dict[str, Any]]:
        age = round(max(0.0, now - st.st_mtime) / 86400.0, 2)
        item: Dict[str, Any] = {"path": path, "directory": directory, "age_days": age}
        in_launch = os.path.basename(directory.rstrip("/")) in LAUNCH_DIR_NAMES
        if in_launch and not path.endswith(".plist"):
            item.update(severity="medium", warning="Non-plist file in a launch directory")
        elif in_launch:
            item.update(self._judge_launch_plist(path))
        elif directory.rstrip("/") in ("/tmp", "/private/tmp"):
            if not (st.st_mode & 0o111):
                return None
            item.update(severity="medium", warning="Executable file in a temporary folder")
        else:
            item.update(severity="low", warning="Recently changed command-line tool")
        return item

    @staticmethod
    def _judge_launch_plist(path: str) -> Dict[str, str]:
        try:
            with open(path, "rb") as handle:
                data = plistlib.load(handle)
        except (OSError, plistlib.InvalidFileException, ValueError, Exception):
            return {"severity": "medium", "warning": "Launch item that cannot be read as a property list"}
        program = data.get("Program") or (data.get("ProgramArguments") or [""])[0]
        if isinstance(program, str) and program:
            if program.startswith(WRITABLE_PROGRAM_PREFIXES) or "/Downloads/" in program:
                return {"severity": "high", "warning": "Launch item runs a program from a writable location"}
            if os.path.isabs(program) and not os.path.exists(program):
                return {"severity": "medium", "warning": "Launch item points to a program that does not exist"}
        return {"severity": "low", "warning": "Recently changed launch item"}

    def audit(self, json_output: bool = False, sort_by: str = "path", days: int = 7,
              directories: Optional[List[str]] = None, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Persistence and tool folders: files changed in the last ``days`` days, rated by what they are."""
        now = time.time() if now is None else now
        cutoff = now - days * 86400
        suspicious: List[Dict[str, Any]] = []
        for directory in directories or default_audit_dirs():
            if not os.path.isdir(directory):
                continue
            for dirpath, files in self._walk(directory):
                for name in files:
                    full = os.path.join(dirpath, name)
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or st.st_mtime < cutoff:
                        continue
                    item = self._audit_item(full, directory, st, now)
                    if item:
                        suspicious.append(item)
        suspicious = self._sort_events(suspicious, sort_by, "audit")

        if json_output:
            print(json.dumps(suspicious, indent=2))
        elif suspicious:
            if RICH_AVAILABLE and console:
                table = Table(title="Recent changes in persistence and tool folders")
                table.add_column("Severity", style="yellow")
                table.add_column("Path", style="red", overflow="fold")
                table.add_column("Warning", style="magenta")
                for item in suspicious:
                    table.add_row(item["severity"], item["path"], item["warning"])
                console.print(table)
            else:
                print("Recent changes:")
                for item in suspicious:
                    print(f"  [{item['severity']}] {item['path']}: {item['warning']}")
        else:
            print(f"No changes in the last {days} day(s).")
        self._report_errors()
        return suspicious


def interactive_menu(watcher: FileWatcher, json_output: bool = False):
    """Interactive menu for file system watcher."""
    sort_options = {
        "recent": ["timestamp", "call", "process", "path"],
        "new": ["path", "age"],
        "audit": ["path", "directory", "warning"],
    }
    current_sort = {"recent": "timestamp", "new": "path", "audit": "path"}
    actions = [
        ("1", "watch", "Watch a directory for changes"),
        ("2", "recent", "Show recently changed files"),
        ("3", "system", "Watch system directories"),
        ("4", "new", "Find recently created files"),
        ("5", "diff", "Diff config file from baseline"),
        ("6", "audit", "Audit persistence folders for recent changes"),
    ]

    while True:
        action = cmd_interactive_menu([*actions, ("s", "sort", "Change sort order")],
                                      title="File System Watcher - Interactive Mode")
        if action is None:
            print("Goodbye!")
            break

        if action == "s":
            cmd_items = [(a[1], f"{a[2]} (current: {current_sort[a[1]]})", None) for a in actions if a[1] in sort_options]
            cmd_val = interactive_select(cmd_items, title="Select command to change sort for")
            if cmd_val:
                cmd = cmd_val[0]
                opt_items = [(o, o + (" *" if o == current_sort[cmd] else ""), None) for o in sort_options[cmd]]
                sort_val = interactive_select(opt_items, title="Sort options")
                if sort_val:
                    current_sort[cmd] = sort_val[0]
                    print(f"Sort set to: {current_sort[cmd]}")
            continue

        if action == "watch":
            path = input("Path to watch: ").strip()
            if path:
                watcher.watch(path)
            else:
                print("Path required")
        elif action == "recent":
            folder = input("Folder (default: home): ").strip() or None
            seconds = input("Seconds to look back [60]: ").strip()
            watcher.recent(path=folder, seconds=int(seconds) if seconds.isdigit() else 60,
                           json_output=json_output, sort_by=current_sort["recent"])
        elif action == "system":
            watcher.watch(system=True)
        elif action == "new":
            directory = input("Directory to search (default: system dirs): ").strip() or None
            days = input("Days back [1]: ").strip()
            watcher.find_new(directory=directory, days=int(days) if days.isdigit() else 1,
                             json_output=json_output, sort_by=current_sort["new"])
        elif action == "diff":
            path = input("File path to diff: ").strip()
            if path:
                watcher.diff_config(path, json_output=json_output)
            else:
                print("Path required")
        elif action == "audit":
            watcher.audit(json_output=json_output, sort_by=current_sort["audit"])

        pause_for_enter()


def build_parser():
    import argparse
    parser = argparse.ArgumentParser(
        prog="sudolens forensics fswatch",
        allow_abbrev=False,
        description="sudolens File System Watcher",
        epilog="""
Examples:
  sudolens forensics list recent-files ~/Downloads --seconds 300   Files changed in the last 5 minutes
  sudolens forensics list recent-files --trace                     Name the process (needs sudolens to run as root)
  sudolens forensics list new-files /Applications --days 2         Files created in the last 2 days
  sudolens forensics audit files --days 14                    Recent changes in launch and tool folders
  sudolens forensics audit files ~/Library/LaunchAgents       Audit one folder instead
  sudolens forensics show file-diff /etc/hosts                    Compare with the saved baseline
  sudolens forensics show file-diff /etc/hosts --update-baseline  Save the current file as the baseline
  sudolens forensics watch files ~/Documents                  Stream live events (needs fswatch)
  sudolens forensics watch files --system --seconds 60        Watch persistence folders for a minute
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("action", nargs="?", choices=["watch", "recent", "new", "diff", "audit"],
                        help="Action to perform (omit for interactive mode)")
    parser.add_argument("path", nargs="?", help="Folder to watch, search, list or audit; file to diff")
    parser.add_argument("--seconds", type=int, help="recent: look-back window (default 60); watch: stop after this long")
    parser.add_argument("--days", type=int, help="new: look-back days (default 1); audit: default 7")
    parser.add_argument("--system", action="store_true", help="watch: watch the persistence and system folders")
    parser.add_argument("--trace", action="store_true",
                        help="recent: use fs_usage to name the process; asks for approval, then for your administrator password")
    parser.add_argument("--update-baseline", action="store_true", help="diff: save the current file as the baseline")
    parser.add_argument("--yes", metavar="TOKEN", help="Approval token for --trace (the TUI supplies it)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--sort", choices=["timestamp", "call", "process", "path", "age", "directory", "warning"],
                        help="Sort by: timestamp, call, process, path, age, directory, warning")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    setup_completion(parser)
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    watcher = FileWatcher(verbose=args.verbose)
    if args.path:
        args.path = os.path.expanduser(args.path)   # the TUI passes argv without a shell

    if not args.action:
        interactive_menu(watcher, args.json)
        return 0

    if args.action == "watch":
        return watcher.watch(args.path, system=args.system, seconds=args.seconds, json_output=args.json)
    if args.action == "recent":
        # the earlier `recent 60` form passed seconds positionally; it no longer does
        if args.trace and args.path:
            parser.error("--trace watches the whole system and cannot be limited to a folder; drop the folder")
        if args.path and args.path.isdigit():
            parser.error("recent takes a folder; give the window as --seconds (for example --seconds 60)")
        seconds = args.seconds if args.seconds is not None else 60
        watcher.recent(path=args.path, seconds=seconds, json_output=args.json,
                       sort_by=args.sort or "timestamp", trace=args.trace, yes=args.yes)
        return 1 if watcher.access_errors and args.trace else 0
    if args.action == "new":
        watcher.find_new(directory=args.path, days=args.days if args.days is not None else 1,
                         json_output=args.json, sort_by=args.sort or "path")
        return 1 if args.path and watcher.access_errors and any(
            e["kind"] == "volume-unavailable" for e in watcher.access_errors) else 0
    if args.action == "diff":
        if not args.path:
            parser.error("diff needs a file path")
        return watcher.diff_config(args.path, update_baseline=args.update_baseline, json_output=args.json)
    if args.action == "audit":
        watcher.audit(json_output=args.json, sort_by=args.sort or "path",
                      days=args.days if args.days is not None else 7,
                      directories=[args.path] if args.path else None)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
