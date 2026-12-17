"""Re-check this Mac after `sudolens tools fix` applies an action.

A command that exits 0 has not necessarily fixed anything: ``socketfilterfw`` can succeed while a
configuration profile keeps the firewall off, and ``defaults write`` can land in a domain the setting
is not read from. After an action is applied, :func:`verify_action` reads again the state that action
was meant to change and reports a :class:`Verification`:

* ``verified=True``: the state now matches what the action set, so the problem is gone.
* ``verified=False``: the action ran but the problem is still there.
* ``verified=None``: the state could not be read (a failed command, a missing key, a missing
  permission such as Full Disk Access for TCC) or no trustworthy check exists. Unknown is never
  reported as fixed.

Each check reads its one setting directly and treats a failed read as unknown. The shared fact
collectors are not used for simple settings because they fill in ``False``/``0`` when a read fails,
which would turn "could not read" into a verdict.

Reads only, never elevates. In-process fixers (shell, permissions, terminal) are re-checked in
``sudolens.remediate`` by running their previewer again, because the planner already holds those previewers.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from sudolens.rules import _list_count, get_path

Facts = Mapping[str, Any]
Collect = Callable[[Sequence[str]], Facts]
Run = Callable[[Sequence[str]], Tuple[bool, str]]
DepInstalled = Callable[[str], Optional[bool]]

SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


@dataclass(frozen=True)
class Verification:
    verified: Optional[bool]
    detail: str
    observed: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------- live readers (injectable for tests)

def _run_live(argv: Sequence[str]) -> Tuple[bool, str]:
    from sudolens.command import list_command

    result = list_command(list(argv), timeout=15)
    return result.success, (result.stdout or "") + (result.stderr or "")


def _collect_live(sections: Sequence[str]) -> Facts:
    from sudolens.facts import collect_facts

    return collect_facts(sections=list(sections), redact=False)


def _dep_installed_live(name: str) -> Optional[bool]:
    from sudolens.doctor import DepStatus as Status, DependencyManager

    status = DependencyManager().check_dep(name)
    if status == Status.UNKNOWN:
        return None
    return status == Status.INSTALLED


# ---------------------------------------------------------------- readers: value, or None when unread

def _firewall_on(run: Run) -> Optional[bool]:
    ok, out = run([SOCKETFILTERFW, "--getglobalstate"])
    if not ok:
        return None
    state = re.search(r"State\s*=\s*(\d)", out)
    if state:
        return state.group(1) != "0"
    low = out.lower()
    if "disabled" in low:
        return False
    return True if "enabled" in low else None


def _stealth_on(run: Run) -> Optional[bool]:
    ok, out = run([SOCKETFILTERFW, "--getstealthmode"])
    if not ok:
        return None
    low = out.lower()
    if "is off" in low or "disabled" in low:
        return False
    if "is on" in low or "enabled" in low:
        return True
    return None


def _gatekeeper_on(run: Run) -> Optional[bool]:
    ok, out = run(["spctl", "--status"])
    low = out.lower()
    # spctl exits 1 for "assessments disabled", so read the text whatever the exit code
    if "assessments disabled" in low:
        return False
    if "assessments enabled" in low:
        return True
    return None


def _host_int(run: Run, key: str) -> Optional[int]:
    ok, out = run(["defaults", "-currentHost", "read", "com.apple.screensaver", key])
    if not ok:
        return None
    try:
        return int(out.strip())
    except ValueError:
        return None


def _bool_check(reader: Callable[[Run], Optional[bool]], key: str):
    def check(action: Any, run: Run, collect: Collect) -> Verification:
        value = reader(run)
        return _verdict(None if value is None else value is True, {key: value})
    return check


def _screen_lock(action: Any, run: Run, collect: Collect) -> Verification:
    seconds = _host_int(run, "idleTime")
    if seconds is None:
        return _verdict(None, {}, "the screen saver idle time could not be read")
    target = int(action.metadata.get("minutes", 15))
    return _verdict(0 < seconds <= target * 60, {"screen_lock_minutes": seconds // 60})


def _global_screensaver_write(action: Any, run: Run, collect: Collect) -> Verification:
    # SEC-001/SEC-002 write the global com.apple.screensaver domain, while sudolens's audit reads the
    # per-host (-currentHost) domain. Reading either back would not tell whether the finding is gone,
    # so this stays unconfirmed until the fix and the audit agree on one mechanism (backlog).
    return Verification(None, "could not re-check: this fix writes the global screen saver settings, but the "
                              "audit reads the per-host ones")


def _tcc_cleared(service: str):
    def check(action: Any, run: Run, collect: Collect) -> Verification:
        facts = collect(("tcc",))
        errors = list(get_path(facts, "tcc.errors", []) or []) + [
            e for e in (facts.get("errors") or []) if isinstance(e, Mapping) and e.get("section") == "tcc"]
        if errors:
            hint = " (grant Full Disk Access to the terminal)" if any(
                isinstance(e, Mapping) and e.get("type") == "permission_denied" for e in errors) else ""
            return _verdict(None, {"service": service}, _error_text(errors[0]) + hint)
        allowed = get_path(facts, "tcc.allowed")
        if not isinstance(allowed, Mapping):
            return _verdict(None, {"service": service}, "the permission database could not be read")
        grants = _list_count(allowed.get(service)) + _list_count(allowed.get(f"kTCCService{service}"))
        return _verdict(grants == 0, {"service": service, "remaining_grants": grants})
    return check


def _remote_login_off(action: Any, run: Run, collect: Collect) -> Verification:
    # netstat sees the root-owned sshd listener; an unprivileged lsof does not
    listening = get_path(collect(("sharing",)), "sharing.remote_access.ssh")
    if listening is None:
        return _verdict(None, {}, "the SSH port could not be read")
    return _verdict(listening is False, {"ssh_listening": listening})


Check = Callable[[Any, Run, Collect], Verification]

CHECKS: Dict[str, Check] = {
    "enable_firewall": _bool_check(_firewall_on, "firewall.enabled"),
    "enable_stealth": _bool_check(_stealth_on, "firewall.stealth"),
    "enable_gatekeeper": _bool_check(_gatekeeper_on, "gatekeeper.enabled"),
    "enable_password_after_sleep": _global_screensaver_write,
    "password_delay_zero": _global_screensaver_write,
    "screen_lock_timeout": _screen_lock,
    "remote_login_off": _remote_login_off,
    "reset_screen_capture": _tcc_cleared("ScreenCapture"),
}


def _verdict(ok: Optional[bool], observed: Dict[str, Any], unread: str = "the setting could not be read") -> Verification:
    if ok is None:
        return Verification(None, f"could not re-check: {unread}", observed)
    if ok:
        return Verification(True, "re-check passed: the problem is gone", observed)
    return Verification(False, "re-check failed: the problem is still there", observed)


def _error_text(error: Any) -> str:
    """A short reason without file paths: ``permission_denied (system database)``."""
    if not isinstance(error, Mapping):
        return "the permission database could not be read"
    kind = str(error.get("type") or "").strip()
    source = str(error.get("source") or "").strip()
    if kind:
        return f"{kind} ({source} database)" if source else kind
    return "the permission database could not be read"


def _kind(action: Any) -> str:
    """The action kind: its id without the rule prefix (``fw_001_enable_firewall`` -> ``enable_firewall``)."""
    prefix = str(action.finding_id).lower().replace("-", "_") + "_"
    action_id = str(action.id)
    if action_id.startswith(prefix):
        action_id = action_id[len(prefix):]
    if action_id.startswith("reset_") and action.metadata.get("service"):
        return "reset_tcc_service"
    return action_id


def verify_action(
    action: Any,
    *,
    run: Run = _run_live,
    collect: Collect = _collect_live,
    dep_installed: DepInstalled = _dep_installed_live,
) -> Verification:
    """Read the state ``action`` changed and say whether the problem is gone. Never raises."""
    try:
        if str(action.id).startswith("deps.install."):
            name = str(action.id)[len("deps.install."):]
            installed = dep_installed(name)
            if installed is None:
                return Verification(None, f"could not re-check: {name} is not a known dependency")
            return _verdict(installed, {"installed": installed})
        kind = _kind(action)
        check = _tcc_cleared(str(action.metadata["service"])) if kind == "reset_tcc_service" else CHECKS.get(kind)
        if check is None:
            return Verification(None, f"no re-check is defined for {action.id}")
        return check(action, run, collect)
    except Exception as exc:  # a re-check must never turn an applied fix into a crash
        return Verification(None, f"could not re-check: {exc}")
