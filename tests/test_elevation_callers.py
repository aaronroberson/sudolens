"""Every former direct-sudo caller now goes through sudolens.privilege.run_privileged (stubbed here; nothing elevates)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import firewall, privilege  # noqa: E402
from sudolens.privacy_settings import PrivacySetting, PrivacySettingsManager  # noqa: E402


@pytest.fixture
def door(monkeypatch):
    calls = []

    def run_privileged(argv, *, control_id, **_):
        calls.append((list(argv), control_id))
        return 0, "", ""

    monkeypatch.setattr(privilege, "run_privileged", run_privileged)
    return calls


def test_firewall_set_goes_through_the_door_and_dry_run_does_not(door):
    result = firewall.set_option("stealth_mode", True, dry_run=True)
    assert result["ok"] and result["dry_run"] and result["would_run"].endswith("--setstealthmode on") and door == []
    assert firewall.set_option("stealth_mode", True)["ok"]
    assert door == [([firewall.SOCKETFILTERFW, "--setstealthmode", "on"], "firewall.set")]


def test_firewall_app_rules_use_their_own_control_id(door, tmp_path):
    app = tmp_path / "X.app"
    app.mkdir()
    assert firewall.app_action("block", str(app), dry_run=True)["dry_run"] and door == []
    assert firewall.app_action("block", str(app))["ok"]
    assert door[0][1] == "firewall.app" and door[0][0][1] == "--blockapp"


def test_firewall_cli_has_dry_run():
    parser_help = []
    import io
    import contextlib

    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit):
        firewall.main(["set", "--help"])
    assert "--dry-run" in out.getvalue()


def _setting(name):
    return PrivacySetting(name=name, category=None, description="", command="", check_command="", enable_value="", disable_value="")


def test_privacy_settings_mutations_use_argv_through_the_door(door):
    manager = PrivacySettingsManager()
    assert manager.enable_setting(_setting("Application Firewall"))
    assert manager.disable_setting(_setting("Firewall Stealth Mode"))
    assert manager.enable_setting(_setting("Captive Portal Probe"))
    assert [c for c, _ in door] == [
        [firewall.SOCKETFILTERFW, "--setglobalstate", "on"], ["/usr/bin/pkill", "-HUP", "socketfilterfw"],
        [firewall.SOCKETFILTERFW, "--setstealthmode", "off"], ["/usr/bin/pkill", "-HUP", "socketfilterfw"],
        ["/usr/bin/defaults", "write", "/Library/Preferences/SystemConfiguration/com.apple.captive.control",
         "Active", "-bool", "false"]]
    assert {cid for _, cid in door} == {"privacy.setting"}
    assert not manager.enable_setting(_setting("Bluetooth"))  # nothing privileged here: no call, no success
    assert len(door) == 5


def test_snapshot_restore_elevates_only_when_interactive(door, tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens.snapshot import SnapshotManager

    manager = SnapshotManager()
    manager._allow_elevation = False   # what `snapshot watch --auto-restore` passes
    assert manager._apply_setting("firewall", True) is False and door == []
    manager._allow_elevation = True
    assert manager._apply_setting("firewall", True) is True
    assert door[0] == ([firewall.SOCKETFILTERFW, "--setglobalstate", "on"], "snapshot.restore")
    assert door[1][0] == ["/usr/bin/pkill", "-HUP", "socketfilterfw"]
    manager._apply_setting("captive_portal", False)
    assert door[-1][0][:4] == ["/usr/bin/defaults", "write", "/Library/Preferences/SystemConfiguration/com.apple.captive.control", "Active"]


def test_auto_restore_in_watch_never_elevates():
    import inspect
    from sudolens import snapshot

    source = inspect.getsource(snapshot.SnapshotManager.watch)
    assert "allow_elevation=False" in source


def test_the_tui_never_wraps_a_command_in_sudo(monkeypatch):
    from sudolens.tui_v2 import CommandBroker

    monkeypatch.setattr("sudolens.tui_v2.os.geteuid", lambda: 501)
    argv = CommandBroker("security set firewall enabled on", needs_root=True).argv()
    assert not any(part == "sudo" or part.endswith("/sudo") for part in argv)
