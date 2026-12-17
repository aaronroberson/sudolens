#!/usr/bin/env python3
"""The one door for administrator rights (see docs/tech-spec.md, privilege broker).

Every elevation in sudolens goes through ``run_privileged`` (or ``PrivilegeBroker.elevate``, which validates an
approval token and then takes the same path). Nothing else builds a ``sudo`` or ``osascript`` command line.
The door:

  1. refuses under CI and test runs unless a test runner is injected,
  2. requires an absolute argv[0] that ``trusted_binary`` accepts (root-owned along its whole path,
     not group/other-writable),
  3. runs it with ``env -i`` and a fixed PATH, through ``sudo -A -k`` (password from the TUI askpass helper,
     never cached) or the native macOS administrator prompt, or directly when already root,
  4. appends one ledger entry per attempt: what ran, how it was authorized, the exit status. The ledger
     never holds a password, an approval token, the command's output or the environment.

Layout (version 1):
    ~/.sudolens/state/privilege_ledger.jsonl   (mode 0600)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from sudolens import state

RISK_LEVELS = ("low", "medium", "high", "critical")
MAX_TARGET_CHARS = 1000


def privilege_ledger_file() -> Path:
    """Append-only JSONL ledger for privilege elevations."""
    return state.state_dir() / "privilege_ledger.jsonl"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_SECRET_FLAG = re.compile(r"(pass(word|wd|phrase)?|secret|token|credential|api[-_]?key)", re.IGNORECASE)


def redact_argv(argv: List[str]) -> List[str]:
    """argv with the value of any secret-looking option masked (``--password X``, ``--token=X``).

    Callers must not put secrets in argv at all; this is the last line of defence for the ledger."""
    out: List[str] = []
    mask_next = False
    for part in argv:
        if mask_next:
            out.append("<redacted>")
            mask_next = False
        elif part.startswith("-") and "=" in part and _SECRET_FLAG.search(part.split("=", 1)[0]):
            out.append(part.split("=", 1)[0] + "=<redacted>")
        elif part.startswith("-") and _SECRET_FLAG.search(part):
            out.append(part)
            mask_next = True
        else:
            out.append(part)
    return out


def ledger_target(argv: List[str]) -> str:
    text = shlex.join(redact_argv([str(part) for part in argv]))
    return text if len(text) <= MAX_TARGET_CHARS else text[:MAX_TARGET_CHARS] + "...<truncated>"


@dataclass(frozen=True)
class ElevationRecord:
    """A single elevation attempt recorded in the privilege ledger."""

    id: str
    at: str
    token_id: str
    control_id: str
    target: str
    risk: str
    exit_code: Optional[int] = None
    success: bool = False
    session_hash: str = ""
    via: str = ""
    outcome: str = "ran"  # ran | refused
    reason: str = ""


# A runner takes the final argv and returns (returncode, stdout, stderr); tests
# inject one so no elevation ever happens under test.
PrivilegedRunner = Callable[[List[str]], Tuple[int, str, str]]

CLEAN_ENV = ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"]
MAX_PRIVILEGED_SECONDS = 120  # _subprocess_runner's timeout; callers keep their own work well under it


class PrivilegeBroker:
    """Owns the privilege ledger and the single execution path for administrator commands."""

    def __init__(self, ledger_path: Optional[Path] = None) -> None:
        self.ledger_path = Path(ledger_path) if ledger_path else privilege_ledger_file()
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        os.close(self._open_ledger())

    def _open_ledger(self) -> int:
        """Open the ledger for appending: never through a symlink, always mode 0600, and never a file that another
        user owns when running as root (a HOME that points at someone else's folder)."""
        fd = os.open(self.ledger_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PermissionError(f"{self.ledger_path} is not a regular file")
            if os.geteuid() == 0 and os.getuid() == 0 and info.st_uid != 0:
                raise PermissionError(f"{self.ledger_path} is owned by another user")
            if stat.S_IMODE(info.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
        return fd

    # -- the door -------------------------------------------------------------

    def execute(
        self,
        argv: List[str],
        *,
        control_id: str,
        token_id: str = "cli",
        risk: str = "high",
        runner: Optional[PrivilegedRunner] = None,
    ) -> Tuple[int, str, str]:
        """Run one fixed argv as administrator and record the attempt. Returns (returncode, stdout, stderr)."""
        if risk not in RISK_LEVELS:
            raise ValueError(f"Unknown risk level: {risk}")
        argv = [str(part) for part in argv]
        if not argv:
            return self._refuse(argv, control_id, token_id, risk, "empty command")
        if runner is None and under_automation():
            return self._refuse(argv, control_id, token_id, risk,
                                "refusing to elevate under CI or a test run (set no CI/PYTEST_CURRENT_TEST, or inject a runner)")
        try:
            os.close(self._open_ledger())  # refuse before running anything we could not record
        except OSError as exc:
            return 1, "", f"not elevating: the privilege ledger cannot be written ({exc.strerror or exc})"
        ok, reason = trusted_binary(argv[0])
        if not ok:
            return self._refuse(argv, control_id, token_id, risk, f"not running {argv[0]} as administrator: {reason}")
        argv[0] = os.path.realpath(argv[0])  # run exactly the file that was checked, not a path that can be re-pointed
        try:
            via = elevation_method()
            code, out, err = self._do_elevate(argv, runner)
        except RuntimeError as exc:
            return self._refuse(argv, control_id, token_id, risk, str(exc))
        self._record_elevation(token_id=token_id, control_id=control_id, argv=argv, risk=risk,
                               exit_code=code, success=code == 0, via=via)
        return code, out, err

    def _do_elevate(self, argv: List[str], runner: Optional[PrivilegedRunner] = None) -> Tuple[int, str, str]:
        """Build the administrator argv for this host and run it (raises RuntimeError when it cannot be built)."""
        final = privileged_argv(argv)
        return (runner or _subprocess_runner)(final)

    def elevate(self, *, token: str, control_id: str, target: Any, risk: str = "high",
                runner: Optional[PrivilegedRunner] = None) -> Tuple[bool, str, Optional[int]]:
        """Validate an approval token bound to (control_id, target) and then run ``target`` through the door.

        ``target`` is an argv list (or a string split with shlex; never run through a shell). Returns
        ``(success, output, exit_code)``; the exit code is None when approval was refused and nothing ran.
        """
        argv = shlex.split(target) if isinstance(target, str) else [str(part) for part in target]
        from sudolens.gate import Gate

        decision = Gate().validate(token, control_id, shlex.join(argv))
        token_id = "tok:" + _sha256(token)[:12]
        if not decision.allowed:
            self._record_refusal(argv, control_id, token_id, risk, decision.message)
            return False, decision.message, None
        code, out, err = self.execute(argv, control_id=control_id, token_id=token_id, risk=risk, runner=runner)
        return code == 0, out if code == 0 else (err or out), code

    # -- ledger ---------------------------------------------------------------

    def _refuse(self, argv: List[str], control_id: str, token_id: str, risk: str, reason: str) -> Tuple[int, str, str]:
        self._record_refusal(argv, control_id, token_id, risk, reason)
        return 1, "", reason

    def _record_refusal(self, argv: List[str], control_id: str, token_id: str, risk: str, reason: str) -> None:
        self._record_elevation(token_id=token_id, control_id=control_id, argv=argv, risk=risk, exit_code=None,
                               success=False, via="", outcome="refused", reason=reason)

    def _record_elevation(
        self,
        *,
        token_id: str,
        control_id: str,
        argv: List[str],
        risk: str,
        exit_code: Optional[int],
        success: bool,
        via: str = "",
        outcome: str = "ran",
        reason: str = "",
    ) -> None:
        """Append an ``ElevationRecord`` to the JSONL ledger (never output, environment or secrets)."""
        target = ledger_target(argv)
        record = ElevationRecord(
            id=str(uuid.uuid4()), at=_utcnow_iso(), token_id=token_id, control_id=control_id, target=target,
            risk=risk, exit_code=exit_code, success=success,
            session_hash=_sha256(f"{token_id}:{control_id}:{target}"), via=via, outcome=outcome,
            reason=reason[:300],
        )
        entry = {
            "id": record.id, "at": record.at, "token_id": record.token_id, "control_id": record.control_id,
            "target": record.target, "risk": record.risk, "exit_code": record.exit_code,
            "success": record.success, "session_hash": record.session_hash, "via": record.via,
            "outcome": record.outcome, "reason": record.reason,
        }
        fd = self._open_ledger()
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def read_ledger(self) -> List[Dict[str, Any]]:
        """Read the full privilege ledger."""
        if not self.ledger_path.exists():
            return []
        events: List[Dict[str, Any]] = []
        with self.ledger_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict):
                    events.append(entry)
        return events

    def last_elevation(self) -> Optional[Dict[str, Any]]:
        """Return the most recent ledger entry, or ``None`` if empty."""
        events = self.read_ledger()
        return events[-1] if events else None


_broker: Optional[PrivilegeBroker] = None


def get_broker() -> PrivilegeBroker:
    """Lazily return the singleton ``PrivilegeBroker`` instance."""
    global _broker
    if _broker is None:
        _broker = PrivilegeBroker()
    return _broker


def _runner_env() -> Dict[str, str]:
    """The environment of the sudo/osascript process itself: only what authorization needs."""
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
    for key in ("HOME", "USER", "LOGNAME", "TMPDIR"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    if os.environ.get("SUDO_ASKPASS"):
        env["SUDO_ASKPASS"] = os.path.realpath(os.environ["SUDO_ASKPASS"])  # the file askpass_problem checked
    return env


def _subprocess_runner(argv: List[str]) -> Tuple[int, str, str]:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=MAX_PRIVILEGED_SECONDS, check=False,
                                stdin=subprocess.DEVNULL, env=_runner_env())
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError as exc:
        return 127, "", str(exc)
    return result.returncode, result.stdout or "", result.stderr or ""


def under_automation() -> bool:
    """CI and test runs never elevate for real (see docs/tech-spec.md, privilege broker)."""
    return bool(os.environ.get("CI") or os.environ.get("PYTEST_CURRENT_TEST") or "pytest" in sys.modules)


def _unsafe_entry(path: str, info: os.stat_result, is_link: bool) -> str:
    if info.st_uid != 0:
        return f"{path} is not owned by root, so it is not run with administrator rights"
    if not is_link and info.st_mode & 0o022:
        return f"{path} is writable by group or others"
    return ""


def trusted_binary(path: str) -> Tuple[bool, str]:
    """Whether ``path`` is safe to run as root: absolute, an executable file, and root-owned and not group/other-writable
    on every component of the path as given (symlinks themselves are lstat-ed) and of the resolved file's ancestry.
    Callers then run ``realpath(path)``, so what was checked is what runs. Returns (ok, reason)."""
    if not os.path.isabs(path):
        return False, f"{path} is not an absolute path"
    real = os.path.realpath(path)
    if not os.path.isfile(real) or not os.access(real, os.X_OK):
        return False, f"{path} is not an executable file"
    parts = [part for part in os.path.normpath(path).split(os.sep) if part]
    current = os.sep
    for part in parts:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except OSError as exc:
            return False, f"{current}: {exc.strerror or exc}"
        problem = _unsafe_entry(current, info, stat.S_ISLNK(info.st_mode))
        if problem:
            return False, problem
    current = real
    while True:
        problem = _unsafe_entry(current, os.stat(current), False)
        if problem:
            return False, problem
        parent = os.path.dirname(current)
        if parent == current:
            return True, ""
        current = parent


def bounded(argv: List[str], seconds: int) -> List[str]:
    """``argv`` that ends itself after ``seconds`` (SIGALRM, exit 142). Use it for any long-running administrator
    command: a root process cannot be signalled by the user, so it must carry its own deadline."""
    return ["/usr/bin/perl", "-e", "alarm shift; exec @ARGV", str(max(1, int(seconds))), *argv]


def askpass_problem(path: str) -> str:
    """Why ``path`` must not be used as SUDO_ASKPASS, or ``""`` when it is fine.

    The helper runs as the invoking user and hands the password to sudo, so a replaceable one could steal it:
    after resolving symlinks it must be an executable regular file that only its owner (or root) can modify, and every
    folder above it up to ``/`` must be owned by root or you and not writable by group or others."""
    if not os.path.isabs(path):
        return "SUDO_ASKPASS is not an absolute path"
    real = os.path.realpath(path)
    try:
        info = os.stat(real)
    except OSError as exc:
        return f"SUDO_ASKPASS is not usable: {exc.strerror or exc}"
    if not stat.S_ISREG(info.st_mode) or not os.access(real, os.X_OK):
        return "SUDO_ASKPASS is not an executable file"
    owners = (0, os.geteuid())
    current = real
    while True:
        entry = os.stat(current)
        if entry.st_uid not in owners:
            return f"SUDO_ASKPASS: {current} is owned by another user"
        if entry.st_mode & 0o022:
            return f"SUDO_ASKPASS: {current} is writable by group or others"
        parent = os.path.dirname(current)
        if parent == current:
            return ""
        current = parent


def elevation_method() -> str:
    """How an administrator command would run on this host: root | sudo-askpass | osascript. Raises RuntimeError."""
    if os.geteuid() == 0:
        return "root"
    if sys.platform != "darwin":
        raise RuntimeError("administrator authorization is only implemented for macOS")
    askpass = os.environ.get("SUDO_ASKPASS")
    if askpass:
        problem = askpass_problem(askpass)
        if problem:
            raise RuntimeError(problem)
        return "sudo-askpass"
    return "osascript"


def privileged_argv(argv: List[str]) -> List[str]:
    """The argv that runs ``argv`` as administrator on this host, or raises RuntimeError.

    Already root: run directly. ``SUDO_ASKPASS`` set (the TUI): ``sudo -A -k``, where ``-k`` neither reuses nor
    refreshes a cached sudo ticket, so one approval authorizes one operation. Otherwise the native macOS
    administrator prompt. This is the only place the tool builds a ``sudo`` command line.
    """
    # Strip the caller's environment (PERL5OPT, DYLD_*, PATH...) before the root process starts.
    argv = [*CLEAN_ENV, *(str(part) for part in argv)]
    method = elevation_method()
    if method == "root":
        return argv
    if method == "sudo-askpass":
        return ["/usr/bin/sudo", "-A", "-k", "--", *argv]
    command = shlex.join(argv)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in command):
        raise RuntimeError("a control character in the command cannot be passed to the administrator dialog")
    # AppleScript string syntax is JSON's for \" and \\; non-ASCII stays literal (JSON's \uXXXX is not AppleScript)
    script = f"do shell script {json.dumps(command, ensure_ascii=False)} with administrator privileges"
    return ["/usr/bin/osascript", "-e", script]


def run_privileged(
    argv: List[str],
    *,
    control_id: str,
    token: Optional[str] = None,
    runner: Optional[PrivilegedRunner] = None,
    risk: str = "high",
) -> Tuple[int, str, str]:
    """Run one fixed argv as administrator and record it in the privilege ledger.

    Callers pass an argv list (never a shell string) and confirm with the user first (``main.approval_gate``).
    With ``token`` the door itself validates an approval token bound to ``(control_id, shlex.join(argv))``
    and consumes it. Returns ``(returncode, stdout, stderr)``; a refused or cancelled authorization is a
    nonzero return code.
    """
    argv = [str(part) for part in argv]
    try:
        broker = get_broker()
    except OSError as exc:
        return 1, "", f"not elevating: the privilege ledger cannot be used ({exc.strerror or exc})"
    token_id = "cli"
    if token:
        from sudolens.gate import Gate

        decision = Gate().validate(token, control_id, shlex.join(argv))
        token_id = "tok:" + _sha256(token)[:12]
        if not decision.allowed:
            return broker._refuse(argv, control_id, token_id, risk, decision.message)
    return broker.execute(argv, control_id=control_id, token_id=token_id, risk=risk, runner=runner)


def elevate(*, token: str, control_id: str, target: Any, risk: str = "high",
            runner: Optional[PrivilegedRunner] = None) -> Tuple[bool, str, Optional[int]]:
    """Module-level convenience: elevate through the singleton broker."""
    return get_broker().elevate(token=token, control_id=control_id, target=target, risk=risk, runner=runner)


if __name__ == "__main__":
    # Minimal smoke: ensure the ledger dir exists and the broker initializes
    get_broker()
    print("Privilege broker initialized")
