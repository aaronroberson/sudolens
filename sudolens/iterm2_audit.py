#!/usr/bin/env python3
"""iTerm2 configuration: your preferences vs. iTerm2's actual settings.

* ``sudolens terminal`` shows each setting's actual value next to your preference
  and lets you change the preference (``set`` / ``reset``) or push your
  preferences into iTerm2 (``apply``).
* ``sudolens tools run scan`` records one health check per setting (via
  :func:`collect_checks`); ``sudolens tools check environment`` shows every mismatch and
  ``sudolens tools fix --scope terminal`` applies the same remedies as ``apply``.

Preferences live in ``~/.sudolens/preferences.json`` under ``iterm2`` and hold
only what you changed; everything else uses the secure default in
:data:`SETTINGS`.

Nothing here runs unless iTerm2 is installed. Settings are read straight from
``~/Library/Preferences/com.googlecode.iterm2.plist`` (the `it2*` utilities
can't read preferences) and changed through ``defaults`` (cfprefsd), never by
rewriting the plist; iTerm2 picks up some values only after a restart. Each
apply first exports a backup that ``defaults import`` can restore.

Key names and values follow iTerm2's source (iTermPreferences.m,
iTermAdvancedSettingsModel.m, PasteboardReporter.swift,
SecureUserDefaults.swift) and its Python API reference: AI permission keys
are integers where 0 = ask each time, 1 = always allow, 2 = never allow.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

DOMAIN = "com.googlecode.iterm2"
BUNDLE_ID = DOMAIN
CHECK_DOMAIN = "terminal"
PREFS_NAMESPACE = "iterm2"
CONTROL_ID = "terminal.apply"
CONTROL_TARGET = "terminal apply"

APP_CANDIDATES = (
    Path("/Applications/iTerm.app"),
    Path.home() / "Applications" / "iTerm.app",
)

AI_ASK, AI_ALWAYS, AI_NEVER = 0, 1, 2

# AI chat permissions that expose terminal contents or act on the system.
# These aren't user preferences in sudolens: doctor always expects "ask".
SENSITIVE_AI_PERMISSIONS = {
    "AIPermissionCheckTerminalState": "check terminal state",
    "AIPermissionRunCommands": "run commands",
    "AIPermissionViewHistory": "view command history",
    "AIPermissionWriteToClipboard": "write to the clipboard",
    "AIPermissionTypeForYou": "type into the terminal",
    "AIPermissionWriteToFilesystem": "write to the filesystem",
    "AIPermissionActInWebBrowser": "act in the web browser",
}

# Presence of this file disables per-app approval for the Python API.
API_AUTH_BYPASS_FILE = "disable-automation-auth"
# Root-owned file iTerm2 writes (after an admin prompt) for "always allow
# clipboard reads". Deleting it needs no admin rights: the folder is the user's.
ALLOW_PASTE_SECURE_FILE = "AllowPaste.secureSetting"


# ── environment ────────────────────────────────────────────────

def find_app() -> Optional[Path]:
    """Locate an installed iTerm2 app bundle, or None.

    Checks the usual install locations first, then asks Spotlight by bundle
    id (covers renamed or relocated copies). Leftover preferences from an
    uninstalled iTerm2 don't count as installed.
    """
    for candidate in APP_CANDIDATES:
        if (candidate / "Contents" / "Info.plist").exists():
            return candidate
    try:
        r = subprocess.run(
            ["mdfind", f"kMDItemCFBundleIdentifier == '{BUNDLE_ID}'"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in r.stdout.splitlines():
        p = Path(line.strip())
        if p.suffix == ".app" and p.exists():
            return p
    return None


def prefs_path() -> Path:
    return Path.home() / "Library" / "Preferences" / f"{DOMAIN}.plist"


def support_dir() -> Path:
    return Path.home() / "Library" / "Application Support" / "iTerm2"


def load_prefs(path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Return the iTerm2 preferences, or None when iTerm2 has none saved."""
    path = path or prefs_path()
    try:
        with path.open("rb") as fh:
            data = plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return bool(value)


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def read_secure_setting(path: Path) -> Optional[str]:
    """Value of an iTerm2 ``.secureSetting`` file (line 2, hex-encoded), or None."""
    try:
        lines = path.read_text().splitlines()
        return bytes.fromhex(lines[1].strip()).decode("utf-8") if len(lines) > 1 else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


# ── remedies ───────────────────────────────────────────────────

@dataclass
class Fix:
    """One ``defaults`` change: ``value`` None means delete the key."""
    key: str
    value: Optional[Any] = None

    def argv(self) -> List[str]:
        if self.value is None:
            return ["defaults", "delete", DOMAIN, self.key]
        if isinstance(self.value, bool):
            return ["defaults", "write", DOMAIN, self.key, "-bool", "true" if self.value else "false"]
        return ["defaults", "write", DOMAIN, self.key, "-int", str(int(self.value))]

    def describe(self) -> str:
        return f"delete {self.key}" if self.value is None else f"{self.key} = {self.value!r}"


@dataclass
class DeleteFile:
    """Remove a file (e.g. a secure setting, to restore iTerm2's default)."""
    path: Path

    def describe(self) -> str:
        return f"remove {self.path.name}"


Op = Any  # Fix | DeleteFile


@dataclass
class Remedy:
    """How to reach a value: automatic ``ops``, or ``manual`` guidance when
    sudolens can't (or shouldn't) make the change itself."""
    ops: List[Op] = field(default_factory=list)
    manual: str = ""


@dataclass
class Context:
    prefs: Dict[str, Any]
    support: Path


# ── settings ───────────────────────────────────────────────────

@dataclass(frozen=True)
class Setting:
    """A preference sudolens manages. ``choices`` run most secure → least secure."""
    id: str
    label: str
    description: str
    choices: Tuple[str, ...]
    default: str
    severity: str  # when iTerm2 is less secure than your preference
    read: Callable[[Context], str]
    remedy: Callable[[str, Context], Remedy]

    def risk_rank(self, value: str) -> int:
        return self.choices.index(value) if value in self.choices else len(self.choices)


def _bool_setting(key: str, on_when_true: bool = True) -> Tuple[Callable[[Context], str], Callable[[str, Context], Remedy]]:
    """read/remedy for a plain boolean ``defaults`` key."""
    def read(ctx: Context) -> str:
        return "on" if _truthy(ctx.prefs.get(key)) == on_when_true else "off"

    def remedy(value: str, ctx: Context) -> Remedy:
        return Remedy([Fix(key, (value == "on") == on_when_true)])
    return read, remedy


def _paste_warning(key: str, label: str) -> Tuple[Callable[[Context], str], Callable[[str, Context], Remedy]]:
    """Warnings are on unless the user chose "don't warn again" (stored as
    ``key`` plus the remembered button in ``key_selection``)."""
    def read(ctx: Context) -> str:
        return "off" if _truthy(ctx.prefs.get(key)) else "on"

    def remedy(value: str, ctx: Context) -> Remedy:
        if value == "on":
            ops: List[Op] = [Fix(key)]
            if f"{key}_selection" in ctx.prefs:
                ops.append(Fix(f"{key}_selection"))
            return Remedy(ops)
        # The remembered button's meaning differs per warning; let iTerm2 record it.
        return Remedy(manual=f"Paste something that triggers the {label} warning in iTerm2 and choose "
                             "\"Don't ask again\".")
    return read, remedy


def _read_clipboard_reads(ctx: Context) -> str:
    if _truthy(ctx.prefs.get("NoSyncNeverAllowPaste")):
        return "never"
    if read_secure_setting(ctx.support / ALLOW_PASTE_SECURE_FILE) == "true":
        return "always"
    return "ask"


def _remedy_clipboard_reads(value: str, ctx: Context) -> Remedy:
    secure = ctx.support / ALLOW_PASTE_SECURE_FILE
    if value == "never":
        return Remedy([Fix("NoSyncNeverAllowPaste", True)])  # "never" outranks the secure setting
    if value == "ask":
        ops: List[Op] = [Fix("NoSyncNeverAllowPaste", False)]
        if secure.exists():
            ops.append(DeleteFile(secure))
        return Remedy(ops)
    # "always" is a root-owned secure setting iTerm2 writes after an admin prompt.
    return Remedy(manual="When a program next asks to read the clipboard, choose \"Always Allow\" in "
                         "iTerm2's prompt (it asks for your administrator password).")


_PASTE_MULTI = _paste_warning("NoSyncDoNotWarnBeforeMultilinePaste", "multi-line paste")
_PASTE_NEWLINE = _paste_warning(
    "NoSyncDoNotWarnBeforePastingOneLineEndingInNewlineAtShellPrompt", "newline-terminated paste")
_CLIP_WRITE = _bool_setting("AllowClipboardAccess")
_SECURE_KB = _bool_setting("Secure Input")
_API = _bool_setting("EnableAPIServer")
_PROFILE = _bool_setting("PreventEscapeSequenceFromChangingProfile", on_when_true=False)

SETTINGS: Tuple[Setting, ...] = (
    Setting("warn_multiline_paste", "Warn before multi-line paste",
            "Ask before pasting several lines into the shell.",
            ("on", "off"), "on", "medium", *_PASTE_MULTI),
    Setting("warn_newline_paste", "Warn before pasting a line that ends in a newline",
            "Ask before pasting a command that would run immediately (pastejacking).",
            ("on", "off"), "on", "medium", *_PASTE_NEWLINE),
    Setting("clipboard_write", "Programs may write the clipboard",
            "Let programs, including remote SSH hosts, replace your clipboard (OSC 52).",
            ("off", "on"), "off", "medium", *_CLIP_WRITE),
    Setting("clipboard_read", "Programs may read the clipboard",
            "Whether programs can read what you copied: ask each time, always, or never.",
            ("never", "ask", "always"), "ask", "medium", _read_clipboard_reads, _remedy_clipboard_reads),
    Setting("secure_keyboard_entry", "Secure Keyboard Entry",
            "Stop other apps from reading what you type in iTerm2.",
            ("on", "off"), "on", "low", *_SECURE_KB),
    Setting("python_api", "Python API server",
            "Let approved apps and scripts read and type into every session.",
            ("off", "on"), "off", "medium", *_API),
    Setting("escape_profile_change", "Programs may change the profile",
            "Let control sequences in program output switch your iTerm2 profile.",
            ("off", "on"), "off", "low", *_PROFILE),
)
SETTINGS_BY_ID = {s.id: s for s in SETTINGS}


# ── preferences ────────────────────────────────────────────────

def _preferences_path(path: Optional[Path] = None) -> Path:
    if path is not None:
        return path
    from sudolens.state import preferences_file
    return preferences_file()


def _read_preferences_doc(path: Optional[Path] = None) -> Dict[str, Any]:
    try:
        doc = json.loads(_preferences_path(path).read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def load_preferences(path: Optional[Path] = None) -> Dict[str, str]:
    """Your preference per setting: saved choices over defaults; invalid entries ignored."""
    saved = _read_preferences_doc(path).get(PREFS_NAMESPACE, {})
    saved = saved if isinstance(saved, dict) else {}
    return {
        s.id: saved[s.id] if saved.get(s.id) in s.choices else s.default
        for s in SETTINGS
    }


def _save_overrides(overrides: Dict[str, str], path: Optional[Path] = None) -> None:
    target = _preferences_path(path)
    doc = _read_preferences_doc(path)
    if overrides:
        doc[PREFS_NAMESPACE] = overrides
    else:
        doc.pop(PREFS_NAMESPACE, None)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    tmp.replace(target)


def set_preference(setting_id: str, value: str, path: Optional[Path] = None) -> Dict[str, str]:
    """Save one preference; a value equal to the default is stored as "no override"."""
    setting = SETTINGS_BY_ID.get(setting_id)
    if setting is None:
        raise ValueError(f"Unknown setting '{setting_id}'. Choose from: {', '.join(SETTINGS_BY_ID)}")
    if value not in setting.choices:
        raise ValueError(f"'{value}' isn't valid for {setting_id}. Choose from: {', '.join(setting.choices)}")
    saved = _read_preferences_doc(path).get(PREFS_NAMESPACE, {})
    overrides = {k: v for k, v in (saved if isinstance(saved, dict) else {}).items() if k in SETTINGS_BY_ID}
    if value == setting.default:
        overrides.pop(setting_id, None)
    else:
        overrides[setting_id] = value
    _save_overrides(overrides, path)
    return load_preferences(path)


def reset_preferences(setting_id: Optional[str] = None, path: Optional[Path] = None) -> Dict[str, str]:
    if setting_id is None:
        _save_overrides({}, path)
        return load_preferences(path)
    return set_preference(setting_id, SETTINGS_BY_ID[setting_id].default if setting_id in SETTINGS_BY_ID
                          else setting_id, path)


# ── evaluation ─────────────────────────────────────────────────

@dataclass
class Evaluation:
    setting: Setting
    actual: str
    preferred: str
    remedy: Remedy

    @property
    def in_sync(self) -> bool:
        return self.actual == self.preferred

    @property
    def less_secure(self) -> bool:
        return self.setting.risk_rank(self.actual) > self.setting.risk_rank(self.preferred)

    @property
    def severity(self) -> str:
        if self.in_sync:
            return "ok"
        return self.setting.severity if self.less_secure else "low"


def evaluate(ctx: Context, preferences: Dict[str, str]) -> List[Evaluation]:
    out = []
    for s in SETTINGS:
        actual, preferred = s.read(ctx), preferences[s.id]
        remedy = Remedy() if actual == preferred else s.remedy(preferred, ctx)
        out.append(Evaluation(s, actual, preferred, remedy))
    return out


def _ai_fixes(prefs: Dict[str, Any]) -> List[Fix]:
    return [Fix(key, AI_ASK) for key in SENSITIVE_AI_PERMISSIONS if _as_int(prefs.get(key)) == AI_ALWAYS]


# ── canonical health checks (scan bundle → doctor) ─────────────

def _ops_cmd(ops: List[Op]) -> str:
    parts = []
    for op in ops:
        parts.append(" ".join(op.argv()) if isinstance(op, Fix) else f"rm {op.path}")
    return "; ".join(parts)


def _entry(name: str, status: str, title: str, detail: str, ops: Optional[List[Op]] = None) -> Dict[str, Any]:
    ops = ops or []
    return {
        "domain": CHECK_DOMAIN,
        "name": name,
        "status": status,
        "title": title,
        "detail": detail,
        "fixable": bool(ops),
        "fix_cmd": _ops_cmd(ops),
    }


def _setting_entry(ev: Evaluation) -> Dict[str, Any]:
    s = ev.setting
    name = f"iTerm2: {s.label}"
    if ev.in_sync:
        detail = f"{ev.actual} — matches your preference"
        if ev.preferred != s.default:
            detail += f" (you changed it from the default, {s.default})"
        return _entry(name, "ok", name, detail)
    detail = f"iTerm2 has {ev.actual}; your preference is {ev.preferred}."
    if not ev.remedy.ops:
        detail += f" {ev.remedy.manual}"
    detail += " To keep iTerm2's value instead, change your preference: sudolens terminal set."
    return _entry(name, ev.severity, f"iTerm2: {s.label} is {ev.actual} (you prefer {ev.preferred})",
                  detail, ev.remedy.ops)


def _ai_entry(prefs: Dict[str, Any], support: Path) -> Dict[str, Any]:
    name = "iTerm2: AI permissions"
    fixes = _ai_fixes(prefs)
    if not fixes:
        detail = "AI chat asks before reading terminal contents or acting"
        if (support / "EnableAI.secureSetting").exists():
            detail += " (AI is admin-locked on)"
        return _entry(name, "ok", name, detail)
    labels = ", ".join(SENSITIVE_AI_PERMISSIONS[f.key] for f in fixes)
    vendor = prefs.get("AitermURL") or "the configured AI provider"
    return _entry(name, "medium", "iTerm2: AI can act without asking",
                  f"Always allowed: {labels}. Terminal contents can go to {vendor} without a prompt.", fixes)


def _api_bypass_entry(support: Path) -> Optional[Dict[str, Any]]:
    bypass = support / API_AUTH_BYPASS_FILE
    if not bypass.exists():
        return None
    return _entry("iTerm2: Python API approval", "high", "iTerm2: Python API accepts any app without approval",
                  f"{bypass} turns off per-app approval: any local process can read and type into every "
                  "session. Delete that file.")


AppFinder = Callable[[], Optional[Path]]


def _context(prefs_file: Optional[Path], support: Optional[Path],
             app_finder: Optional[AppFinder]) -> Tuple[Optional[Context], str]:
    """(context, reason-if-unavailable)."""
    if (app_finder or find_app)() is None:
        return None, "iTerm2 not installed — skipped"
    prefs = load_prefs(prefs_file)
    if prefs is None:
        return None, "iTerm2 has no saved preferences yet — skipped"
    return Context(prefs, support or support_dir()), ""


def collect_checks(prefs_file: Optional[Path] = None, support: Optional[Path] = None,
                   app_finder: Optional[AppFinder] = None,
                   preferences_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """One canonical entry per setting plus the fixed AI/API checks; a single
    n/a entry when iTerm2 isn't installed or has never been launched."""
    ctx, reason = _context(prefs_file, support, app_finder)
    if ctx is None:
        return [_entry("iTerm2", "n/a", "iTerm2", reason)]
    entries = [_setting_entry(ev) for ev in evaluate(ctx, load_preferences(preferences_path))]
    entries.append(_ai_entry(ctx.prefs, ctx.support))
    bypass = _api_bypass_entry(ctx.support)
    if bypass:
        entries.append(bypass)
    return entries


def status(prefs_file: Optional[Path] = None, support: Optional[Path] = None,
           app_finder: Optional[AppFinder] = None,
           preferences_path: Optional[Path] = None) -> Dict[str, Any]:
    """Every setting with its default, your preference and iTerm2's actual value."""
    ctx, reason = _context(prefs_file, support, app_finder)
    preferences = load_preferences(preferences_path)
    evaluations = evaluate(ctx, preferences) if ctx else []
    by_id = {ev.setting.id: ev for ev in evaluations}
    rows = []
    for s in SETTINGS:
        ev = by_id.get(s.id)
        rows.append({
            "name": s.id,
            "label": s.label,
            "description": s.description,
            "choices": list(s.choices),
            "default": s.default,
            "state": preferences[s.id],          # your preference (what the TUI toggles)
            "actual": ev.actual if ev else "unknown",
            "in_sync": ev.in_sync if ev else None,
            "severity": ev.severity if ev else "n/a",
            "remedy": ("none" if ev is None or ev.in_sync
                       else "automatic" if ev.remedy.ops else "manual"),
            "guidance": ev.remedy.manual if ev and not ev.remedy.ops else "",
        })
    return {"installed": ctx is not None, "reason": reason, "settings": rows}


# ── applying ───────────────────────────────────────────────────

Runner = Callable[[List[str]], Tuple[int, str]]
# (name, ok, message); ok None = needs you (not a failure)
Result = Tuple[str, Optional[bool], str]


def _run(argv: List[str]) -> Tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(e)


def _apply_op(op: Op, runner: Runner) -> Tuple[bool, str]:
    if isinstance(op, DeleteFile):
        try:
            op.path.unlink(missing_ok=True)
            return True, "applied"
        except OSError as e:
            return False, str(e)
    code, out = runner(op.argv())
    return code == 0, "applied" if code == 0 else (out or "failed")


def fix_iterm2_issues(dry: bool = False, *, prefs_file: Optional[Path] = None,
                      support: Optional[Path] = None,
                      backup_dir: Optional[Path] = None,
                      runner: Optional[Runner] = None,
                      app_finder: Optional[AppFinder] = None,
                      preferences_path: Optional[Path] = None,
                      only: Optional[Sequence[str]] = None) -> List[Result]:
    """Make iTerm2 match your preferences (and AI permissions "ask").

    No-op unless iTerm2 is installed. Exports a backup first; if that fails
    nothing changes. Stops at the first failed change. Settings sudolens can't
    change itself are reported with what to do (ok None).
    """
    ctx, _ = _context(prefs_file, support, app_finder)
    if ctx is None:
        return []
    runner = runner or _run
    planned: List[Tuple[str, Op]] = []
    manual: List[Result] = []
    for ev in evaluate(ctx, load_preferences(preferences_path)):
        if ev.in_sync:
            continue
        if ev.remedy.ops:
            planned.extend((ev.setting.label, op) for op in ev.remedy.ops)
        else:
            manual.append((f"iTerm2: {ev.setting.label} → {ev.preferred}", None, ev.remedy.manual))
    planned.extend(("AI permissions", f) for f in _ai_fixes(ctx.prefs))
    if only is not None:  # apply just the steps that were approved, named as the dry run names them
        planned = [(label, op) for label, op in planned if f"iTerm2: {label}: {op.describe()}" in only]
    if not planned:
        return manual
    if dry:
        return [(f"iTerm2: {label}: {op.describe()}", True, "would apply") for label, op in planned] + manual

    if backup_dir is None:
        from sudolens.state import backups_dir
        backup_dir = backups_dir()
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup = backup_dir / f"{DOMAIN}.{datetime.now():%Y%m%d-%H%M%S}.plist"
    code, out = runner(["defaults", "export", DOMAIN, str(backup)])
    if code != 0:
        return [("iTerm2: backup preferences", False, out or "defaults export failed — nothing changed")]

    results: List[Result] = [("iTerm2: backup preferences", True, str(backup))]
    for label, op in planned:
        ok, msg = _apply_op(op, runner)
        results.append((f"iTerm2: {label}: {op.describe()}", ok, msg))
        if not ok:
            results.append(("iTerm2: restore", False, f"stopped; restore with: defaults import {DOMAIN} {backup}"))
            return results
    return results + manual


# ── CLI ────────────────────────────────────────────────────────

def _print_status(report: Dict[str, Any]) -> None:
    if not report["installed"]:
        print(report["reason"])
        return
    print("iTerm2 settings (your preference vs. iTerm2):\n")
    for row in report["settings"]:
        mark = "✓" if row["in_sync"] else "✗"
        line = f"  {mark} {row['label']}: preference {row['state']}"
        if row["state"] != row["default"]:
            line += f" (default {row['default']})"
        if not row["in_sync"]:
            line += f" — iTerm2 has {row['actual']}"
        print(line)
        if row["guidance"]:
            print(f"      {row['guidance']}")
    out_of_sync = [r for r in report["settings"] if not r["in_sync"]]
    if out_of_sync:
        print("\nRun 'sudolens terminal apply' (or 'sudolens tools fix --scope terminal --apply') to make iTerm2 match.")


def print_results(results: List[Result]) -> None:
    for name, ok, msg in results:
        mark = "–" if ok is None else "✓" if ok else "✗"
        print(f"  {mark} {name}: {msg}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sudolens terminal", description="iTerm2 settings vs. your preferences")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--verbose", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("action", nargs="?", choices=["status", "set", "reset", "apply"],
                        help="status (default) | set SETTING VALUE | reset [SETTING] | apply")
    parser.add_argument("setting", nargs="?", choices=list(SETTINGS_BY_ID), help="setting to change")
    parser.add_argument("value", nargs="?", help="new preference (see 'status' for choices)")
    parser.add_argument("--dry-run", action="store_true", help="apply: show what would change")
    parser.add_argument("--yes", metavar="TOKEN", help="apply: approval token")
    return parser


def _emit(payload: Any, json_output: bool, text: Callable[[], None]) -> None:
    if json_output:
        print(json.dumps(payload, indent=2))
    else:
        text()


def interactive_menu(json_output: bool = False) -> int:
    from sudolens.command import interactive_select, pause_for_enter

    while True:
        report = status()
        _print_status(report)
        if not report["installed"]:
            return 0
        items = [(r["name"], f"{r['label']}: {r['state']}", r["description"]) for r in report["settings"]]
        items += [
            ("__apply", "⚡  Apply preferences to iTerm2", "Make iTerm2 match (backs up first)"),
            ("__reset", "↺  Reset all to defaults", "Forget every preference you changed"),
        ]
        picked = interactive_select(items, title="sudolens terminal — change a preference")
        if not picked:
            return 0
        choice = picked[0]
        if choice == "__apply":
            from sudolens.main import approval_gate
            if approval_gate([], control_id=CONTROL_ID, target=CONTROL_TARGET,
                             prompt="Change iTerm2 settings to match your preferences? [y/N]: "):
                print_results(fix_iterm2_issues())
            pause_for_enter()
            continue
        if choice == "__reset":
            reset_preferences()
            continue
        setting = SETTINGS_BY_ID[choice]
        values = interactive_select([(c, c, "default" if c == setting.default else None) for c in setting.choices],
                                    title=setting.description)
        if values:
            set_preference(choice, values[0])
        print()


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    args = _build_parser().parse_args(raw)
    if args.action is None and not args.json and sys.stdin.isatty():
        return interactive_menu()
    action = args.action or "status"

    if action == "status":
        report = status()
        _emit(report, args.json, lambda: _print_status(report))
        return 0

    if action in ("set", "reset"):
        try:
            if action == "set":
                if not args.setting or args.value is None:
                    print("Usage: sudolens terminal set SETTING VALUE", file=sys.stderr)
                    return 2
                prefs = set_preference(args.setting, args.value)
            else:
                prefs = reset_preferences(args.setting)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
        report = status()
        _emit({"ok": True, "preferences": prefs, "settings": report["settings"]}, args.json,
              lambda: _print_status(report))
        return 0

    # apply: confirm-class, through the same approval gate as `tools fix`
    from sudolens.main import approval_gate
    gate_args = (["--dry-run"] if args.dry_run else []) + (["--yes", args.yes] if args.yes else [])
    if not approval_gate(gate_args, control_id=CONTROL_ID, target=CONTROL_TARGET,
                         prompt="Change iTerm2 settings to match your preferences? [y/N]: "):
        return 2
    results = fix_iterm2_issues(dry=args.dry_run)
    ok = all(r[1] is not False for r in results)
    payload = {"ok": ok, "dry_run": args.dry_run,
               "results": [{"name": n, "ok": s, "message": m} for n, s, m in results]}

    def text() -> None:
        if not results:
            print("iTerm2 already matches your preferences.")
            return
        print_results(results)
        if not args.dry_run and ok and any(r[1] for r in results[1:]):
            print("Restart iTerm2 for these to take effect.")
    _emit(payload, args.json, text)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
