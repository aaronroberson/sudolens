"""sudolens identity fix: plan, and with --apply perform, the remediations for identity audit findings.

Dry-run is the default. Only two kinds of change are ever made, both as the current user:

* ``chmod`` that removes group/other access (never adds a bit) on a regular file or directory the
  user owns under their real home folder, never through a symlink;
* ``security set-keychain-settings -l -u -t 3600`` on a regular keychain file the user owns under
  ``~/Library/Keychains`` (lock on sleep, lock after an hour).

Nothing here uses sudo or prompts for a password. Every other finding becomes a manual step with the
exact command or setting to use, so each audit finding has a remediation. ``--apply`` is gated by
``main.approval_gate`` (the caller), bound to :func:`digest` of the planned actions; before any change
the previous modes and keychain settings are written to a restore list (:func:`apply`). After
``--apply`` the audit for the same target is run again and the findings still open are reported.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from sudolens import identity_keychain as kc
from sudolens import identity_perms as perms
from sudolens import state
from sudolens.identity_base import Context, Report

AUTO, MANUAL = "auto", "manual"
KEYCHAIN_TIMEOUT = 3600
KEYCHAIN_RUN_SECONDS = 120  # a keychain password dialog can take a while
CLEARABLE = 0o077           # the only bits a fix may ever clear: group and other access
SECURITY = "/usr/bin/security"
ROOT_ONLY = {"sudo": "Edit sudoers with `sudo visudo` (or a file in /etc/sudoers.d with `sudo visudo -f`).",
             "groups": "Change group membership as an administrator with `sudo dseditgroup -o edit -d USER -t user GROUP`.",
             "users": "Review the account in System Settings > Users & Groups, or as an administrator with `sudo sysadminctl`."}


def _real(ctx: Context, shown: str) -> Path:
    """The path a finding's subject names: ``~`` is the home folder, ``~/x`` is under it."""
    if shown == "~":
        return ctx.home
    return ctx.home / shown[2:] if shown.startswith("~/") else Path(shown)


def _under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip(os.sep) + os.sep)


def _check_target(ctx: Context, path: Path, *, keychain: bool = False) -> Tuple[Optional[os.stat_result], str]:
    """(lstat, "") when ``path`` may be changed, else (None, why not). Used at plan time and again at apply."""
    if not path.is_absolute():
        return None, "the path is not absolute"
    if keychain and path.name.startswith("-"):
        return None, "the file name starts with '-'"
    try:
        info = ctx.lstat(path)
    except OSError as exc:
        return None, exc.strerror or "cannot read it"
    if stat.S_ISLNK(info.st_mode):
        return None, "it is a symlink"
    if info.st_uid != ctx.uid:
        return None, "it is not owned by you"
    if keychain and not stat.S_ISREG(info.st_mode):
        return None, "it is not a regular file"
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        return None, "it is not a regular file or folder"
    home = os.path.realpath(ctx.home)
    resolved = os.path.realpath(path)
    allowed = os.path.join(home, "Library", "Keychains") if keychain else home
    if not _under(resolved, allowed):
        return None, f"it resolves outside {'~/Library/Keychains' if keychain else 'your home folder'}"
    return info, ""


def _action(target: str, finding: Dict[str, Any], kind: str, summary: str, **extra: Any) -> Dict[str, Any]:
    subject = finding["check_id"].split(":", 1)[1] if ":" in finding["check_id"] else ""
    return {"target": target, "finding": finding["control_id"], "subject": subject, "severity": finding["severity"],
            "kind": kind, "summary": summary, "status": "planned", **extra}


def _manual(target: str, finding: Dict[str, Any], note: str = "") -> Dict[str, Any]:
    step = finding.get("recommendation") or note or ROOT_ONLY.get(target) or "Review it and decide; there is no safe automatic change."
    where = finding["check_id"].split(":", 1)[1] if ":" in finding["check_id"] else ""
    return _action(target, finding, MANUAL, f"{where}: {step}" if where else step)


def _chmod_action(target: str, finding: Dict[str, Any], ctx: Context, path: Path, clear: int) -> Dict[str, Any]:
    info, why = _check_target(ctx, path)
    shown = ctx.shown(path)
    if info is None:
        return _manual(target, finding, f"Not changed automatically ({why}); as its owner review `{shown}`.")
    before = stat.S_IMODE(info.st_mode)
    clear &= before & CLEARABLE
    if not clear:
        return _manual(target, finding, f"Nothing to remove automatically; review the mode of `{shown}`.")
    return _action(target, finding, AUTO, f"chmod {before & ~clear:o} {shown} (was {before:o}; removes access only)",
                   path=str(path), _path=str(path), _clear=clear)


def plan(target: str, findings: List[Dict[str, Any]], ctx: Context) -> List[Dict[str, Any]]:
    """One action per finding at low severity or above (info findings need no change)."""
    actions: List[Dict[str, Any]] = []
    modes = {r["path"]: r.get("_fix_mode") for r in perms.collect(ctx, Report("identity.fix"), with_acl=False)} \
        if target == "permissions" and any(f["control_id"].startswith("identity.permissions.") for f in findings) else {}
    for finding in findings:
        if finding["severity"] == "info":
            continue
        code, subject = finding["control_id"], (finding["check_id"].split(":", 1) + [""])[1]
        if code.startswith("identity.permissions.") and modes.get(subject) is not None:
            path = _real(ctx, subject)
            try:
                current = stat.S_IMODE(ctx.lstat(path).st_mode)
            except OSError:
                actions.append(_manual(target, finding))
                continue
            actions.append(_chmod_action(target, finding, ctx, path, current & ~modes[subject]))
        elif code == "identity.ssh.private-key-permissions":
            actions.append(_chmod_action(target, finding, ctx, _real(ctx, subject), 0o077))
        elif code == "identity.keychain.writable":
            actions.append(_chmod_action(target, finding, ctx, _real(ctx, subject), 0o022))
        elif code in {"identity.keychain.no-autolock", "identity.keychain.long-timeout"}:
            real = _real(ctx, subject)
            info, why = _check_target(ctx, real, keychain=True)
            if info is None:
                actions.append(_manual(target, finding, f"Not changed automatically ({why}); in Keychain Access use "
                                       f"Edit > Change Settings for Keychain \"{real.name}\"."))
                continue
            argv = [SECURITY, "set-keychain-settings", "-l", "-u", "-t", str(KEYCHAIN_TIMEOUT), str(real)]
            actions.append(_action(target, finding, AUTO,
                                   f"Lock {subject} on sleep and after {KEYCHAIN_TIMEOUT // 60} minutes (may ask for the keychain password)",
                                   path=str(real), argv=argv, _path=str(real), _argv=argv, _keychain=True))
        else:
            actions.append(_manual(target, finding))
    return actions


def dedupe(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One automatic action per file: two audits flagging the same path merge into one chmod."""
    seen: Dict[Tuple[str, bool], Dict[str, Any]] = {}
    out: List[Dict[str, Any]] = []
    for action in actions:
        if action["kind"] != AUTO:
            out.append(action)
            continue
        key = (action["_path"], "_keychain" in action)
        kept = seen.get(key)
        if kept is None:
            seen[key] = action
            out.append(action)
            continue
        kept["finding"] += "," + action["finding"]
        if "_clear" in kept:
            kept["_clear"] |= action["_clear"]
    return out


def automatic(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [a for a in actions if a["kind"] == AUTO]


def digest(actions: List[Dict[str, Any]]) -> str:
    """The approval target: a hash of exactly what would change (not of the current modes)."""
    items = sorted([a["_path"], a.get("_clear", 0), a.get("_argv", [])] for a in automatic(actions))
    return "identity fix sha256:" + hashlib.sha256(json.dumps(items, separators=(",", ":")).encode()).hexdigest()


def prompt_lines(actions: List[Dict[str, Any]]) -> List[str]:
    """What will be changed, with the exact paths, for the confirmation."""
    lines = []
    for action in automatic(actions):
        if "_argv" in action:
            lines.append("  " + shlex.join(action["_argv"]))
        else:
            lines.append(f"  remove group/other access (clear {action['_clear']:o}) on {action['_path']}")
    return lines


def _before_settings(ctx: Context, path: str) -> Dict[str, Any]:
    code, out, err = ctx.run([SECURITY, "show-keychain-info", path], 15)
    text = out + err
    if code == 0 and "Keychain" in text:
        info = kc.parse_keychain_info(text)
        return {"lock_on_sleep": info["lock_on_sleep"], "lock_timeout_seconds": info["lock_timeout_seconds"]}
    return {}


def _restore_command(entry: Dict[str, Any]) -> List[str]:
    if "before_mode" in entry:
        return ["chmod", entry["before_mode"], entry["path"]]
    settings = entry.get("before_settings") or {}
    argv = [SECURITY, "set-keychain-settings"]
    if settings.get("lock_on_sleep"):
        argv.append("-l")
    if settings.get("lock_timeout_seconds"):
        argv += ["-u", "-t", str(settings["lock_timeout_seconds"])]
    return argv + [entry["path"]]


def write_restore_list(entries: List[Dict[str, Any]]) -> Path:
    """Save the previous state of every item about to change under ~/.sudolens/state (mode 0600)."""
    directory = state.identity_fix_restore_dir()
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = directory / f"restore-{stamp}.json"
    body = {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "note": "Run the `restore` command of an entry to put it back as it was.",
            "entries": [{**e, "restore": shlex.join(_restore_command(e))} for e in entries]}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(body, handle, indent=2)
        handle.write("\n")
    return path


def apply(actions: List[Dict[str, Any]], ctx: Context, chmod: Optional[Callable[..., None]] = None) -> Optional[Path]:
    """Perform the automatic actions; return the restore list path (None when nothing was to change).

    Every target is checked again here (symlink, owner, real location) and its current mode is read; the
    restore list is written before the first change, and a failure to write it aborts everything.
    """
    chmod = chmod or os.chmod  # looked up now so a test can patch os.chmod
    ready: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for action in automatic(actions):
        info, why = _check_target(ctx, Path(action["_path"]), keychain="_keychain" in action)
        if info is None:
            action["status"], action["error"] = "refused", f"not changed: {why}"
            continue
        entry: Dict[str, Any] = {"path": action["_path"]}
        if "_clear" in action:
            before = stat.S_IMODE(info.st_mode)
            action["before_mode"] = entry["before_mode"] = f"{before:o}"
            action["_new_mode"] = before & ~action["_clear"]  # never adds a bit
        else:
            entry["before_settings"] = action["before_settings"] = _before_settings(ctx, action["_path"])
        ready.append((action, entry))
    restore: Optional[Path] = None
    if ready:
        try:
            restore = write_restore_list([e for _, e in ready])
        except OSError as exc:
            for action, _ in ready:
                action["status"], action["error"] = "refused", f"restore list not written: {exc.strerror or exc}"
            return None
    for action, _ in ready:
        try:
            if "_clear" in action:
                chmod(action["_path"], action["_new_mode"], follow_symlinks=False)
                action["after_mode"] = f"{action['_new_mode']:o}"
                action["status"] = "applied" if action["after_mode"] != action["before_mode"] else "unchanged"
            else:
                code, _, err = ctx.run(action["_argv"], KEYCHAIN_RUN_SECONDS)
                action["status"] = "applied" if code == 0 else "failed"
                if code != 0:
                    action["error"] = (err or f"exit {code}").strip().splitlines()[0][:200]
        except (OSError, NotImplementedError) as exc:
            action["status"], action["error"] = "failed", getattr(exc, "strerror", None) or str(exc)
    return restore


def public(action: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in action.items() if not k.startswith("_")}
