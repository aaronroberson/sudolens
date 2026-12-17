"""iTerm2 settings vs. user preferences: checks (sudolens scan/doctor), preferences,
fixes (sudolens doctor fix / sudolens terminal apply) and the CLI."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest

from sudolens import iterm2_audit as ia

INSTALLED = lambda: Path("/Applications/iTerm.app")  # noqa: E731
NOT_INSTALLED = lambda: None  # noqa: E731

# Matches the secure defaults in ia.SETTINGS.
SECURE = {
    "AllowClipboardAccess": False,
    "Secure Input": True,
    "EnableAPIServer": False,
    "PreventEscapeSequenceFromChangingProfile": True,
}

RISKY = {
    "NoSyncDoNotWarnBeforeMultilinePaste": True,
    "NoSyncDoNotWarnBeforeMultilinePaste_selection": 0,
    "NoSyncDoNotWarnBeforePastingOneLineEndingInNewlineAtShellPrompt": True,
    "AllowClipboardAccess": True,
    "AIPermissionCheckTerminalState": 1,
    "AIPermissionViewManpages": 1,
    "AIPermissionRunCommands": 0,
    "EnableAPIServer": True,
    "Secure Input": True,
    "AitermURL": "https://api.openai.com/v1/responses",
}


@pytest.fixture
def env(tmp_path):
    support = tmp_path / "support"
    support.mkdir()

    class Env:
        root = tmp_path
        support_dir = support
        preferences = tmp_path / "preferences.json"

        def prefs(self, data):
            path = tmp_path / "p.plist"
            with path.open("wb") as fh:
                plistlib.dump(data, fh)
            return path

        def checks(self, data, finder=INSTALLED):
            return {c["name"]: c for c in ia.collect_checks(
                self.prefs(data), support, finder, preferences_path=self.preferences)}

        def fix(self, data, runner, **kw):
            kw.setdefault("app_finder", INSTALLED)
            return ia.fix_iterm2_issues(prefs_file=self.prefs(data), support=support,
                                        backup_dir=tmp_path / "bk", runner=runner,
                                        preferences_path=self.preferences, **kw)
    return Env()


class Recorder:
    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on

    def __call__(self, argv):
        self.calls.append(argv)
        if self.fail_on and self.fail_on in argv:
            return 1, "boom"
        return 0, ""


def _secure_file(path, value):
    path.write_text(f"{'00' * 4} {'ab' * 32}\n{value.encode().hex()}\n")


# ── install detection ──────────────────────────────────────────

def test_not_installed_is_single_na_even_with_leftover_prefs(env):
    checks = list(env.checks(RISKY, NOT_INSTALLED).values())
    assert len(checks) == 1
    assert checks[0]["status"] == "n/a" and "not installed" in checks[0]["detail"]


def test_installed_without_prefs_is_single_na(env):
    checks = ia.collect_checks(env.root / "absent.plist", env.support_dir, INSTALLED,
                               preferences_path=env.preferences)
    assert [c["status"] for c in checks] == ["n/a"]


def test_fix_is_noop_when_not_installed(env):
    rec = Recorder()
    assert env.fix(RISKY, rec, app_finder=NOT_INSTALLED) == []
    assert rec.calls == []


def test_find_app_prefers_known_locations(tmp_path, monkeypatch):
    app = tmp_path / "iTerm.app"
    (app / "Contents").mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_text("x")
    monkeypatch.setattr(ia, "APP_CANDIDATES", (tmp_path / "missing.app", app))
    assert ia.find_app() == app


def test_find_app_returns_none_when_spotlight_finds_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(ia, "APP_CANDIDATES", (tmp_path / "missing.app",))

    class R:
        stdout = ""
    monkeypatch.setattr(ia.subprocess, "run", lambda *a, **k: R())
    assert ia.find_app() is None


# ── preferences ────────────────────────────────────────────────

def test_preferences_default_to_secure_values(env):
    prefs = ia.load_preferences(env.preferences)
    assert prefs == {s.id: s.default for s in ia.SETTINGS}
    assert prefs["clipboard_write"] == "off" and prefs["python_api"] == "off"


def test_set_stores_only_overrides_and_keeps_other_namespaces(env):
    env.preferences.write_text(json.dumps({"other": {"x": 1}}))
    ia.set_preference("python_api", "on", env.preferences)
    ia.set_preference("clipboard_write", "off", env.preferences)  # equals default → not stored
    doc = json.loads(env.preferences.read_text())
    assert doc == {"other": {"x": 1}, "iterm2": {"python_api": "on"}}


def test_set_rejects_unknown_setting_and_value(env):
    with pytest.raises(ValueError):
        ia.set_preference("nope", "on", env.preferences)
    with pytest.raises(ValueError):
        ia.set_preference("clipboard_read", "on", env.preferences)


def test_reset_one_and_all(env):
    ia.set_preference("python_api", "on", env.preferences)
    ia.set_preference("clipboard_read", "never", env.preferences)
    assert ia.reset_preferences("python_api", env.preferences)["python_api"] == "off"
    assert ia.load_preferences(env.preferences)["clipboard_read"] == "never"
    ia.reset_preferences(path=env.preferences)
    assert "iterm2" not in json.loads(env.preferences.read_text())


def test_invalid_saved_values_fall_back_to_default(env):
    env.preferences.write_text(json.dumps({"iterm2": {"clipboard_read": "sometimes"}}))
    assert ia.load_preferences(env.preferences)["clipboard_read"] == "ask"


# ── checks against preferences ─────────────────────────────────

def test_secure_config_with_default_preferences_is_all_ok(env):
    assert all(c["status"] == "ok" for c in env.checks(SECURE).values())


def test_risky_config_flags_drift_from_defaults(env):
    checks = env.checks(RISKY)
    paste = checks["iTerm2: Warn before multi-line paste"]
    assert paste["status"] == "medium" and paste["fixable"]
    assert "NoSyncDoNotWarnBeforeMultilinePaste_selection" in paste["fix_cmd"]
    assert checks["iTerm2: Programs may write the clipboard"]["status"] == "medium"
    api = checks["iTerm2: Python API server"]
    assert api["status"] == "medium" and "you prefer off" in api["title"]
    ai = checks["iTerm2: AI permissions"]
    assert ai["status"] == "medium" and "check terminal state" in ai["detail"]
    assert "man pages" not in ai["detail"]


def test_a_chosen_risk_is_ok_and_says_it_differs_from_default(env):
    ia.set_preference("python_api", "on", env.preferences)
    api = env.checks({**SECURE, "EnableAPIServer": True})["iTerm2: Python API server"]
    assert api["status"] == "ok"
    assert "default, off" in api["detail"]


def test_drift_toward_more_secure_is_low(env):
    ia.set_preference("python_api", "on", env.preferences)
    api = env.checks(SECURE)["iTerm2: Python API server"]
    assert api["status"] == "low" and api["fixable"]


def test_turning_paste_warning_off_is_manual(env):
    ia.set_preference("warn_multiline_paste", "off", env.preferences)
    entry = env.checks(SECURE)["iTerm2: Warn before multi-line paste"]
    assert entry["status"] == "low" and not entry["fixable"]
    assert "Don't ask again" in entry["detail"]


def test_clipboard_read_states(env):
    read = lambda data: ia._read_clipboard_reads(ia.Context(data, env.support_dir))  # noqa: E731
    assert read({}) == "ask"
    assert read({"NoSyncNeverAllowPaste": True}) == "never"
    _secure_file(env.support_dir / ia.ALLOW_PASTE_SECURE_FILE, "true")
    assert read({}) == "always"
    assert read({"NoSyncNeverAllowPaste": True}) == "never"  # never outranks the secure setting


def test_clipboard_read_always_preference_is_manual(env):
    ia.set_preference("clipboard_read", "always", env.preferences)
    entry = env.checks(SECURE)["iTerm2: Programs may read the clipboard"]
    assert not entry["fixable"] and "Always Allow" in entry["detail"]


def test_api_auth_bypass_is_high(env):
    (env.support_dir / ia.API_AUTH_BYPASS_FILE).write_text("x")
    entry = env.checks(SECURE)["iTerm2: Python API approval"]
    assert entry["status"] == "high" and not entry["fixable"]


def test_status_rows_carry_preference_and_actual(env, monkeypatch):
    ia.set_preference("python_api", "on", env.preferences)
    report = ia.status(env.prefs(SECURE), env.support_dir, INSTALLED, preferences_path=env.preferences)
    row = {r["name"]: r for r in report["settings"]}["python_api"]
    assert report["installed"]
    assert row["state"] == "on" and row["actual"] == "off" and row["default"] == "off"
    assert row["in_sync"] is False and row["remedy"] == "automatic"


def test_status_when_not_installed(env):
    report = ia.status(env.prefs(SECURE), env.support_dir, NOT_INSTALLED, preferences_path=env.preferences)
    assert not report["installed"] and all(r["actual"] == "unknown" for r in report["settings"])


# ── fixes ──────────────────────────────────────────────────────

def test_fix_argv_shapes():
    assert ia.Fix("K").argv() == ["defaults", "delete", ia.DOMAIN, "K"]
    assert ia.Fix("K", False).argv()[-2:] == ["-bool", "false"]
    assert ia.Fix("K", 0).argv()[-2:] == ["-int", "0"]


def test_fix_backs_up_then_converges_to_preferences(env):
    rec = Recorder()
    results = env.fix(RISKY, rec)
    assert rec.calls[0][:3] == ["defaults", "export", ia.DOMAIN]
    applied = rec.calls[1:]
    assert ["defaults", "delete", ia.DOMAIN, "NoSyncDoNotWarnBeforeMultilinePaste"] in applied
    assert ["defaults", "write", ia.DOMAIN, "AllowClipboardAccess", "-bool", "false"] in applied
    assert ["defaults", "write", ia.DOMAIN, "EnableAPIServer", "-bool", "false"] in applied
    assert ["defaults", "write", ia.DOMAIN, "AIPermissionCheckTerminalState", "-int", "0"] in applied
    assert not any("AIPermissionViewManpages" in c for c in applied)
    assert all(ok for _, ok, _ in results)


def test_fix_respects_chosen_risk(env):
    ia.set_preference("python_api", "on", env.preferences)
    rec = Recorder()
    env.fix(RISKY, rec)
    assert not any("EnableAPIServer" in c for c in rec.calls)


def test_fix_clipboard_read_ask_removes_secure_setting(env):
    secure = env.support_dir / ia.ALLOW_PASTE_SECURE_FILE
    _secure_file(secure, "true")
    rec = Recorder()
    results = env.fix(SECURE, rec)
    assert not secure.exists()
    assert ["defaults", "write", ia.DOMAIN, "NoSyncNeverAllowPaste", "-bool", "false"] in rec.calls
    assert all(ok for _, ok, _ in results)


def test_manual_only_drift_needs_no_backup(env):
    ia.set_preference("clipboard_read", "always", env.preferences)
    rec = Recorder()
    results = env.fix(SECURE, rec)
    assert rec.calls == []
    assert len(results) == 1 and results[0][1] is None


def test_fix_dry_run_changes_nothing(env):
    rec = Recorder()
    results = env.fix(RISKY, rec, dry=True)
    assert rec.calls == []
    assert results and all(msg == "would apply" for _, _, msg in results)


def test_fix_aborts_when_backup_fails(env):
    rec = Recorder(fail_on="export")
    results = env.fix(RISKY, rec)
    assert len(rec.calls) == 1
    assert results == [("iTerm2: backup preferences", False, "boom")]


def test_fix_stops_at_first_failure(env):
    rec = Recorder(fail_on="AllowClipboardAccess")
    results = env.fix(RISKY, rec)
    assert rec.calls[-1][3] == "AllowClipboardAccess"
    assert results[-1][0] == "iTerm2: restore" and "defaults import" in results[-1][2]


def test_nothing_to_fix_returns_empty(env):
    rec = Recorder()
    assert env.fix(SECURE, rec) == []
    assert rec.calls == []


# ── CLI ────────────────────────────────────────────────────────

@pytest.fixture
def cli(env, monkeypatch):
    """Route the CLI at a temp plist, preferences file and backup dir."""
    import sudolens.state
    plist = env.prefs(SECURE)
    monkeypatch.setattr(sudolens.state, "preferences_file", lambda: env.preferences)
    monkeypatch.setattr(sudolens.state, "backups_dir", lambda: env.root / "bk")
    monkeypatch.setattr(ia, "prefs_path", lambda: plist)
    monkeypatch.setattr(ia, "support_dir", lambda: env.support_dir)
    monkeypatch.setattr(ia, "find_app", INSTALLED)
    monkeypatch.setattr(ia, "_run", Recorder())
    return env


def test_cli_status_json(cli, capsys):
    assert ia.main(["--json", "status"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["installed"] and len(report["settings"]) == len(ia.SETTINGS)


def test_cli_set_validates(cli, capsys):
    assert ia.main(["set", "clipboard_read", "on"]) == 2
    assert "isn't valid" in capsys.readouterr().err
    assert ia.main(["--json", "set", "python_api", "on"]) == 0
    assert json.loads(capsys.readouterr().out)["preferences"]["python_api"] == "on"


def test_cli_apply_requires_approval_without_tty(cli, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert ia.main(["apply"]) == 2
    assert "requires_approval" in capsys.readouterr().out


def test_cli_apply_dry_run_is_not_gated(cli, capsys):
    ia.set_preference("python_api", "on")
    assert ia.main(["--json", "apply", "--dry-run"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] and payload["ok"]
