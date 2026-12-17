"""Persistence CLI contracts, using disposable plists and a stubbed macOS runner."""
import json
import os
import plistlib
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from sudolens import main, persistence
from sudolens.schemas.records import StartupRisk
from sudolens.startup import StartupItem, StartupManager
from sudolens.tui_manifest import load_commands
from sudolens.tui_pages.runtime import build_argv
from sudolens.tui_v2 import _approval_token, _command_spec_for_tokens, _requires_confirmation


@pytest.fixture
def agent(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / ".sudolens"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    folder = tmp_path / "Library" / "LaunchAgents"
    folder.mkdir(parents=True)
    for label in ["test.agent", "test.other"]:
        (folder / f"{label}.plist").write_bytes(plistlib.dumps({"Label": label}))
    return folder / "test.agent.plist"


@pytest.fixture
def commands(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        assert not kwargs.get("shell")
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    return calls


@pytest.mark.parametrize("args", [
    ["startup", "list"], ["persistence", "list"], ["system", "persistence", "agent-enable", "test.agent"],
    ["system", "persistence", "agent-disable", "test.agent"],
    ["system", "disable", "agent", "test.agent", "--force"],
])
def test_retired_names_and_bypasses_rejected(monkeypatch, args):
    monkeypatch.setattr(sys, "argv", ["sudolens", *args])
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("args", [
    ["--sort", "label", "--json", "system", "list", "agents", "-v"],
    ["system", "list", "agents", "--json", "-v", "--sort", "label"],
])
def test_global_flags(monkeypatch, capsys, args):
    monkeypatch.setattr(sys, "argv", ["sudolens", *args])
    monkeypatch.setattr(StartupManager, "_collect_agents", lambda self: [
        StartupItem(key, key, "", "agent", "unknown") for key in ("z", "a")])
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 0
    assert [item["label"] for item in json.loads(capsys.readouterr().out)] == ["a", "z"]


@pytest.mark.parametrize("action", persistence.CHANGES)
def test_preview_gate_and_approved_execution(agent, commands, capsys, action):
    spec = load_commands()[f"persistence.{action}"]
    args = {"label": "new.agent" if action == "agent-add" else "test.agent",
            "path": sys.executable, "name": "My App", "program_arg": ["two words", "--help", "--dry-run"]}
    tokens = build_argv(spec, args)
    from sudolens.routing import resolve
    handler = list(resolve(tokens).dispatch_argv[1:])
    assert _requires_confirmation(tokens)
    assert _command_spec_for_tokens(tokens, load_commands()) == spec
    assert persistence.main([*handler, "--dry-run", "--json"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["dry_run"] and preview["commands"]
    assert commands == [] and agent.exists() and not agent.with_name("new.agent.plist").exists()
    assert persistence.main(handler) == 2
    assert commands == [] and agent.exists() and not agent.with_name("new.agent.plist").exists()
    capsys.readouterr()
    token = _approval_token(spec, tokens)
    assert token
    assert persistence.main([*handler, "--yes", token, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and token not in str(result)
    if action == "agent-add":
        assert plistlib.loads(Path(result["path"]).read_bytes()) == preview["plist"]
    else:
        assert commands == [shlex.split(line) for line in preview["commands"]]
    if action == "agent-remove":
        assert not agent.exists() and Path(result["backup"]).exists()


def test_single_use_approval_cannot_change_target(agent, commands):
    spec = load_commands()["persistence.disable"]
    token = _approval_token(spec, [*spec.argv, "test.agent"])
    assert persistence.main(["disable", "test.other", "--yes", token]) == 2
    assert not commands
    assert persistence.main(["disable", "test.agent", "--yes", token]) == 0
    assert persistence.main(["disable", "test.agent", "--yes", token]) == 2
    assert commands == [["/bin/launchctl", action, f"gui/{os.getuid()}/test.agent"]
                        for action in ("disable", "bootout")]


def test_failed_bootout_keeps_plist_and_never_elevates(agent, monkeypatch, capsys):
    calls = []

    def deny(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "Access denied")

    monkeypatch.setattr(subprocess, "run", deny)
    spec = load_commands()["persistence.agent-remove"]
    token = _approval_token(spec, [*spec.argv, "test.agent"])
    assert persistence.main(["agent-remove", "test.agent", "--yes", token, "--json"]) == 1
    assert "Access denied" in json.loads(capsys.readouterr().out)["error"]
    assert agent.exists() and len(calls) == 1 and calls[0][2].startswith("gui/")


def test_wrong_label_missing_or_symlinked_agent_is_rejected(agent, commands):
    agent.write_bytes(plistlib.dumps({"Label": "wrong"}))
    assert persistence.main(["enable", "test.agent", "--dry-run"]) == 1
    agent.unlink()
    assert persistence.main(["enable", "test.agent", "--dry-run"]) == 1
    agent.symlink_to(agent.with_name("test.other.plist"))
    assert persistence.main(["disable", "test.agent", "--dry-run"]) == 1
    assert persistence.main(["disable", "../test.agent", "--dry-run"]) == 1
    assert not commands


def test_explicit_disabled_override_only(agent, monkeypatch):
    manager = StartupManager()
    output = 'disabled services = {\n "test.agent" => disabled\n "test.other" => enabled\n}'
    monkeypatch.setattr(manager, "_run_cmd", lambda argv: (True, output))
    assert [row.label for row in manager.list_disabled(True)] == ["test.agent"]
    monkeypatch.setattr(manager, "_run_cmd", lambda argv: (False, "denied"))
    with pytest.raises(RuntimeError):
        manager.list_disabled(True)


def test_summary_is_one_json_document_and_accepts_medium(monkeypatch, capsys):
    finding = {"item": "test.agent", "risk": "MEDIUM"}
    monkeypatch.setattr(StartupManager, "audit", lambda self, quiet: [finding] if quiet else [])
    assert persistence.main(["summary", "--json"]) == 0
    assert StartupRisk.model_validate(json.loads(capsys.readouterr().out)[0]).severity == "medium"


def test_background_timeout_is_bounded_and_reported(monkeypatch):
    def timeout(argv, **kwargs):
        assert argv == ["/usr/bin/sfltool", "dumpbtm"] and not kwargs.get("shell")
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", timeout)
    manager = StartupManager()
    assert manager.collect_background_item_inventory() == []
    assert "unavailable" in manager.inventory_errors[0]["error"]


def test_unavailable_login_items_keep_agent_rows(agent, monkeypatch, capsys):
    monkeypatch.setattr(StartupManager, "_run_cmd", lambda self, cmd: (False, "denied"))

    def unavailable(*args):
        raise RuntimeError("access denied")

    monkeypatch.setattr(StartupManager, "login_item_action", unavailable)
    assert persistence.main(["managed", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert {item["label"] for item in result["items"]} == {"test.agent", "test.other"}
    assert {item["status"] for item in result["items"]} == {"unknown"}
    assert len(result["errors"]) == 2


def test_inventory_receives_login_rows_without_using_system_events_rows_property(monkeypatch):
    manager = StartupManager()

    def run(argv, **kwargs):
        assert "set rows to" not in argv[-1]
        return True, "Example\t/Applications/Example.app\ttrue\n"

    monkeypatch.setattr(manager, "_command_exists", lambda name: True)
    monkeypatch.setattr(manager, "_run_cmd", run)
    assert manager.collect_login_items()[0]["hidden"] is True


def test_capture_strips_identifiers_and_command_data():
    from scripts.capture_fixtures import persistence_fixture

    secret = "private-value"
    record = {"name": secret, "path": secret, "label": secret, "type": "agent",
              "program_arguments": [secret], "entry": secret, "metadata": {"program": secret}}
    cleaned = persistence_fixture({"id": "persistence.inventory", "json": {"launch_plists": [record]},
                                   "text": secret, "stderr": secret})
    assert secret not in json.dumps(cleaned)
    assert cleaned["json"]["launch_plists"][0]["type"] == "agent"
