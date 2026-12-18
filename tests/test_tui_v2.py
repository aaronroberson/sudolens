"""Focused acceptance coverage for live TUI interactions and CLI adapters."""
import asyncio
import os
import subprocess
from pathlib import Path
from textual.widgets import Button

from sudolens.startup import StartupManager
from sudolens.tui_v2 import CommandBroker, SudoLensTUI, REPO_ROOT, RUNNABLES, _requires_confirmation


async def wait_for_page_idle(app, pilot, page_id):
    """Let worker callbacks and any resulting refresh runs reach the UI thread."""
    page = app.query_one(f"#page-{page_id}")
    stable_turns = 0
    for _ in range(100):
        await app.workers.wait_for_complete()
        await pilot.pause(0.05)
        if not page.pending:
            stable_turns += 1
            if stable_turns == 3:
                return
        else:
            stable_turns = 0
    raise AssertionError(f"page {page_id!r} did not become idle; pending={page.pending}")


async def wait_until(pilot, condition, timeout=10.0):
    """Poll a UI condition instead of sleeping a fixed time (the suite is slow under load)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not condition():
        if loop.time() > deadline:
            raise AssertionError("condition not reached before the timeout")
        await pilot.pause(0.02)


def test_catalog_and_command_confirmations():
    assert RUNNABLES
    assert _requires_confirmation(["network", "kill", "process", "--pid", "22"])
    assert _requires_confirmation(["network", "block", "hosts", "ads.example.com"])
    assert _requires_confirmation(["network", "reset", "hosts"])
    assert _requires_confirmation(["network", "run", "scan"]) and _requires_confirmation(["network", "run", "camera-sweep"])
    assert not _requires_confirmation(["network", "list", "hosts"])
    assert not _requires_confirmation(["network", "show", "traffic"])
    assert _requires_confirmation(["firewall", "set", "enabled", "off"])
    assert _requires_confirmation(["system", "remove", "agent", "example.agent"])
    assert not _requires_confirmation(["firewall", "status"])
    assert not _requires_confirmation(["scan", "quick"])


def test_command_broker_argv_and_env():
    broker = CommandBroker("network show process --pid 10 --json")
    assert broker.argv()[-6:] == ["network", "show", "process", "--pid", "10", "--json"]
    env = broker.env()
    assert "PYTHONPATH" not in env  # the child runs from the package root, not from an inherited path


def test_command_broker_sends_secret_over_stdin_without_adding_it_to_argv(monkeypatch):
    class CapturingInput:
        def __init__(self):
            self.value = ""
            self.closed = False

        def write(self, value):
            self.value += value

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self):
            self.stdin = CapturingInput()
            self.stdout = ["configured\n"]

        def wait(self):
            return 0

    process = FakeProcess()
    captured = {}

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return process

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    broker = CommandBroker("ai configure --provider groq --api-key-stdin")
    broker.stdin_data = b"secret-token\n"

    output = list(broker.run())

    assert captured["kwargs"]["stdin"] == subprocess.PIPE
    assert "secret-token" not in captured["argv"]
    assert process.stdin.value == "secret-token\n"
    assert process.stdin.closed
    assert broker.stdin_data is None
    assert output[0][0] == "configured"


def test_privileged_command_broker_hands_the_child_the_askpass_but_never_wraps_it_in_sudo(monkeypatch):
    monkeypatch.setattr("sudolens.tui_v2.os.geteuid", lambda: 501)
    monkeypatch.setattr("sudolens.tui_v2.sys.platform", "darwin")
    broker = CommandBroker("firewall set --option enabled --value on", needs_root=True)
    assert broker.argv()[0] == os.sys.executable and not any(part == "sudo" or part.endswith("/sudo") for part in broker.argv())
    assert broker.argv()[-6:] == ["firewall", "set", "--option", "enabled", "--value", "on"]
    assert broker.env()["SUDO_ASKPASS"] == str(REPO_ROOT / "sudolens" / "tui_askpass.sh")
    assert "SUDO_ASKPASS" not in CommandBroker("firewall status").env()


def test_privacy_page_renders_firewall_rules_and_links_to_firewall():
    from textual.widgets import DataTable

    from sudolens.tui_pages.runtime import run_replay

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause(0.1)  # allow on_mount to select the initial dashboard
            app.switch_view_id("privacy")
            await wait_for_page_idle(app, pilot, "privacy-settings")
            assert app.query_one("#nav-privacy").has_class("-active")
            page = app.query_one("#page-privacy-settings")
            rules = page.query_one("#table-workspace-main-2", DataTable)
            assert rules.row_count == 8
            assert [str(c) for c in rules.get_row_at(0)] == ["DeviceHub", "Allowed"]
            # rules are summarised in the heading and listed readably, never dumped as JSON
            heading = " ".join(str(label.render()) for label in page.query(".eyebrow"))
            assert "FIREWALL APP RULES 1 allowed · 7 blocked" in heading
            assert not any("{" in str(rules.get_row_at(i)) for i in range(rules.row_count))
            page.query_one("#link-workspace-main-2", Button).press()
            await pilot.pause(0.2)
            assert app._current_id == "firewall"
            assert app.query_one("#nav-firewall").has_class("-active")

    asyncio.run(exercise())


def test_firewall_mutations_use_fixed_argument_vectors(monkeypatch, tmp_path):
    import sudolens.firewall as firewall

    calls = []

    def fake_run(argv, privileged=False):
        calls.append((argv, privileged))
        return subprocess.CompletedProcess(argv, 0, "ok", "")

    monkeypatch.setattr(firewall, "_run", fake_run)
    assert firewall.set_option("stealth_mode", True)["ok"]
    stale_path = tmp_path / "uninstalled.app"
    assert firewall.app_action("remove", str(stale_path))["ok"]
    assert calls[0] == ([firewall.SOCKETFILTERFW, "--setstealthmode", "on"], True)
    assert calls[1] == ([firewall.SOCKETFILTERFW, "--remove", str(stale_path)], True)


def test_startup_agent_add_and_recoverable_remove(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    executable = tmp_path / "app"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    manager = StartupManager()
    created = manager.add_agent("test.example", str(executable), ["--flag"])
    plist_path = Path(created["path"])
    assert plist_path.exists()
    monkeypatch.setattr(
        "sudolens.startup.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "", ""),
    )
    removed = manager.remove_agent("test.example")
    backup = Path(removed["backup"])
    assert not plist_path.exists()
    assert backup.exists()
    assert executable.exists()
    assert removed["executable_preserved"] is True


def test_app_exposes_firewall_and_startup_controls(monkeypatch):
    import sudolens.tui_v2 as tui_v2
    from sudolens.tui_pages.runtime import run_replay

    class QuietBroker:
        def __init__(self, line):
            self.line = line

        def run(self):
            yield ("{}", False, None, 0.0)
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", QuietBroker)

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)  # allow on_mount to compose the page views
            await wait_for_page_idle(app, pilot, "overview-dashboard")
            assert app.query_one("#nav-dashboard", Button).label == "Dashboard"
            assert app.query_one("#open-config", Button)
            app.switch_view_id("firewall")
            await wait_for_page_idle(app, pilot, "security-firewall")
            page = app.query_one("#page-security-firewall")
            assert page.query("Switch")                         # firewall toggles
            assert page.query_one("#form-workspace-aside-2-path")  # add-app path field
            assert app.query_one("#nav-firewall").has_class("-active")
            await pilot.press("7")
            await wait_until(pilot, lambda: app._current_id == "repair.health")   # D2: 7 = Tools
            app.switch_view_id("startup")
            await wait_for_page_idle(app, pilot, "system-startup")
            startup = app.query_one("#page-system-startup")
            assert startup.query_one("#submit-workspace-aside-2", Button).label.plain == "Add Login Item"
            assert startup.query_one("#submit-workspace-aside-3", Button).label.plain == "Add LaunchAgent"
            # the managed list's first row is a current-user LaunchAgent: it can be disabled and removed
            visible = {b.id for b in startup.query(Button) if b.display}
            assert {"act-agent_disable-agent_disable", "act-agent_remove-agent_remove"} <= visible
            assert "act-login_remove-login_remove" not in visible

    asyncio.run(exercise())


def test_page_actions_confirm_run_then_refresh(monkeypatch):
    """In the shell a page action asks for confirmation, runs the exact argv
    through the command rail, then re-runs only the action's ``refreshes``."""
    import sudolens.tui_v2 as tui_v2
    from sudolens.tui_pages.runtime import run_replay

    lines, executed = [], []

    class RecordingBroker:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    def executor(run_id, command, args):
        executed.append(run_id)
        return run_replay(run_id, command, args)

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)  # allow on_mount to compose the page views
            await wait_for_page_idle(app, pilot, "overview-dashboard")
            executed.clear()                               # the dashboard opened first
            app.switch_view_id("firewall")
            await wait_for_page_idle(app, pilot, "security-firewall")
            assert executed == ["fw"]
            page = app.query_one("#page-security-firewall")
            page.query_one("#form-workspace-aside-2-path").value = "/Applications/My App.app"
            page.query_one("#submit-workspace-aside-2", Button).press()
            await pilot.pause(0.1)
            confirm = app.screen
            assert "security set firewall-app add '/Applications/My App.app'" in str(confirm.query_one("#confirm-command").render())
            assert "administrator password" in str(confirm.query_one("#confirm-description").render())
            assert confirm.query_one("#accept-confirm", Button).label.plain == "Run"
            assert confirm.query_one("#accept-confirm", Button).variant == "primary"
            await pilot.press("escape")                    # cancel: nothing runs
            await pilot.pause(0.1)
            assert lines == []
            page.query_one("#submit-workspace-aside-2", Button).press()
            await pilot.pause(0.1)
            await pilot.press("y")
            await wait_for_page_idle(app, pilot, "security-firewall")
            assert lines == ["security set firewall-app add '/Applications/My App.app' --json"]
            assert executed == ["fw", "fw"]                # refreshed exactly its read

    asyncio.run(exercise())


def test_destructive_confirmation_is_distinct_from_regular_changes():
    import sudolens.tui_v2 as tui_v2

    async def exercise():
        app = SudoLensTUI()
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.pause(0.1)
            app.push_screen(tui_v2.ConfirmScreen("forensics clean --path /tmp/archive", dangerous=True))
            await pilot.pause()
            confirm = app.screen
            assert "destructive" in str(confirm.query_one(".screen-title").render()).lower()
            assert confirm.query_one("#accept-confirm", Button).label.plain == "Run anyway"
            assert confirm.query_one("#accept-confirm", Button).variant == "error"
            await pilot.press("escape")

    asyncio.run(exercise())


def test_iterm2_choice_changes_save_without_confirmation(monkeypatch):
    import sudolens.tui_v2 as tui_v2
    from textual.widgets import Select

    from sudolens.tui_pages.runtime import run_replay

    lines = []

    class RecordingBroker:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            await app.workers.wait_for_complete()
            app.switch_view_id("security.terminal")
            await app.workers.wait_for_complete()
            await pilot.pause(0.5)
            page = app.query_one("#page-security-terminal")
            picker = page.query_one("#choice-workspace-main-1-0", Select)
            assert picker.value == "ask"
            picker.value = "never"
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)
            assert lines == ["security set terminal clipboard_read never --json"]
            assert not isinstance(app.screen, tui_v2.ConfirmScreen)

    asyncio.run(exercise())


def test_iterm2_reset_restores_selected_preference_and_refreshes_status(monkeypatch):
    import sudolens.tui_v2 as tui_v2
    from textual.widgets import Select

    from sudolens.tui_pages.runtime import run_replay

    lines, executed = [], []

    class RecordingBroker:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)

    def executor(run_id, command, args):
        executed.append(run_id)
        return run_replay(run_id, command, args)

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            await app.workers.wait_for_complete()
            app.switch_view_id("security.terminal")
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            executed.clear()
            page = app.query_one("#page-security-terminal")
            picker = page.query_one("#form-workspace-aside-2-setting", Select)
            picker.value = "clipboard_read"
            page.query_one("#submit-workspace-aside-2", Button).press()
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)
            assert lines == ["security reset terminal clipboard_read --json"]
            assert executed == ["status"]
            assert not isinstance(app.screen, tui_v2.ConfirmScreen)

    asyncio.run(exercise())


def test_live_stream_page_start_shows_output_in_the_dock():
    from sudolens.tui_pages.runtime import RunResult, run_replay

    executed = []

    def executor(run_id, command, args):
        executed.append(run_id)
        if run_id == "stream":
            return RunResult(run_id, command, data=["sample network event"], argv=["network", "watch", "traffic"], returncode=0)
        return run_replay(run_id, command, args)

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            await app.workers.wait_for_complete()
            app.switch_view_id("monitoring.network")
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            page = app.query_one("#page-monitoring-network")
            assert [tab.id for tab in page.page.tabs] == ["listening", "established", "neighbours", "traffic", "stream", "capture", "hosts"]
            page.query_one("#tab-stream", Button).press()
            await pilot.pause(0.1)
            page.query_one("#run-stream", Button).press()
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            stream = page.slots["dock#1"]
            assert stream.data == ["sample network event"]
            assert "stream" in executed  # page refreshes may run after it

    asyncio.run(exercise())


def test_live_stream_runner_delivers_lines_and_stops_its_process_group(monkeypatch, tmp_path):
    import threading

    from sudolens.tui_manifest import load_commands
    import sudolens.tui_pages.runtime as runtime

    src_dir = tmp_path / "sudolens"
    src_dir.mkdir()
    (src_dir / "main.py").write_text("import time\nprint('first event', flush=True)\ntime.sleep(60)\n")
    monkeypatch.setattr(runtime, "REPO", tmp_path)
    command = load_commands()["fswatch.watch"]
    seen = []
    first_line = threading.Event()
    result = []

    def on_line(line):
        seen.append(line)
        first_line.set()

    worker = threading.Thread(
        target=lambda: result.append(runtime.run_live("watch-test", command, {}, on_line=on_line)),
        daemon=True,
    )
    worker.start()
    assert first_line.wait(5), "stream did not deliver its first line"
    assert runtime.stop_run("watch-test")
    worker.join(5)
    assert not worker.is_alive(), "stopped stream process did not exit"
    assert seen == ["first event"]
    assert result[0].data == [{"text": "first event"}]
    assert result[0].returncode is not None and result[0].returncode < 0
    assert "watch-test" not in runtime._RUNNING_BY_ID


def test_live_stream_dock_stops_process_on_button_and_keeps_tail(monkeypatch, tmp_path):
    import sudolens.tui_pages.runtime as runtime
    from sudolens.tui_pages.page import PageView
    from sudolens.tui_pages.preview import PagePreviewApp

    src_dir = tmp_path / "sudolens"
    src_dir.mkdir()
    (src_dir / "main.py").write_text(
        "import sys, time\n"
        "if 'watch' in sys.argv:\n"
        " print('live event', flush=True)\n"
        " time.sleep(60)\n"
        "else:\n"
        " print('[]', flush=True)\n"
    )
    monkeypatch.setattr(runtime, "REPO", tmp_path)

    async def exercise():
        app = PagePreviewApp("monitoring.network", executor=runtime.run_live)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            await app.workers.wait_for_complete()
            page = app.query_one(PageView)
            page.show_tab("stream")
            await pilot.pause(0.2)
            page.query_one("#run-stream", Button).press()
            await pilot.pause(0.3)
            stream = page.slots["dock#1"]
            assert stream.data == ["live event"]
            page.query_one("#stop-stream", Button).press()
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            assert not runtime._RUNNING
            assert "stream" not in runtime._RUNNING_BY_ID
            assert stream.data == [{"text": "live event"}]

    asyncio.run(exercise())


def test_confirmed_iterm2_apply_uses_token_without_logging_it(monkeypatch):
    import sudolens.gate as gate
    import sudolens.tui_v2 as tui_v2
    from textual.widgets import Button

    from sudolens.tui_pages.runtime import run_replay

    token = "private-test-token"
    lines = []

    class RecordingBroker:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)
    monkeypatch.setattr(gate.Gate, "approve", lambda self, *args, **kwargs: {"token": token})

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            await app.workers.wait_for_complete()
            app.switch_view_id("security.terminal")
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            page = app.query_one("#page-security-terminal")
            page.query_one("#submit-workspace-aside-1", Button).press()
            await pilot.pause(0.1)
            assert isinstance(app.screen, tui_v2.ConfirmScreen)
            await pilot.press("y")
            await app.workers.wait_for_complete()
            assert lines == [f"security apply terminal --json --yes {token}"]
            assert token not in str(app.query_one("#command-head").render())
            assert all(token not in entry[0] for entry in app.command_history)

    asyncio.run(exercise())


def test_typed_approval_command_mints_and_redacts_token(monkeypatch):
    import sudolens.gate as gate
    import sudolens.tui_v2 as tui_v2
    from textual.widgets import Input
    from sudolens.tui_pages.runtime import run_replay

    token = "typed-private-token"
    lines = []

    class RecordingBroker:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)
    monkeypatch.setattr(gate.Gate, "approve", lambda self, *args, **kwargs: {"token": token})

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)
            command = app.query_one("#command-input", Input)
            command.value = "security apply terminal"
            app.submit_command()
            await pilot.pause(0.1)
            assert isinstance(app.screen, tui_v2.ConfirmScreen)
            await pilot.press("y")
            await app.workers.wait_for_complete()
            assert lines == [f"security apply terminal --yes {token}"]
            assert token not in str(app.query_one("#command-head").render())
            assert all(token not in entry[0] for entry in app.command_history)

    asyncio.run(exercise())


def test_private_command_output_is_hidden_from_execution_logs(monkeypatch):
    import sudolens.tui_v2 as tui_v2
    from sudolens.tui_pages.runtime import run_replay

    secret_payload = '{"token":"private-approval-value"}'
    logs = []
    captured = {}

    class PrivateOutputBroker:
        def __init__(self, line):
            self.line = line
            self.stdin_data = None
            self.needs_root = False

        def run(self):
            yield (secret_payload, False, None, 0.0)
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", PrivateOutputBroker)

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        app._append_output = lambda message: logs.append(str(message))
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)
            app.execute_commands(
                ["tools fix --approve action --plan-file - --plan-stdin"],
                update_view=False,
                private_output=True,
                on_complete=lambda results: captured.update(results),
            )
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)

    asyncio.run(exercise())
    assert secret_payload not in "\n".join(logs)
    assert secret_payload in str(captured)


def test_remediation_review_applies_only_selected_plan_action(tmp_path, monkeypatch):
    import asyncio
    import json
    from sudolens.remediate import RemediationPlan, RemediationPlanner
    import sudolens.tui_v2 as tui_v2
    from sudolens.tui_v2 import ConfirmScreen, RemediationReviewScreen
    from sudolens.tui_pages.runtime import run_replay
    from textual.widgets import Input

    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens-home"))
    # a plan file may only hold actions the registry produces; the privileged apply is refused under pytest
    planner = RemediationPlanner()
    plan = RemediationPlan(actions=[planner.plan_from_findings([{"rule_id": "FW-001"}]).actions[0],
                                    planner.plan_from_findings([{"rule_id": "SEC-003"}]).actions[0]])
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(plan.to_json(), encoding="utf-8")
    bundles = []

    class RecordingBroker(tui_v2.CommandBroker):
        def run(self):
            if "--approval-bundle-stdin" in self.line and self.stdin_data:
                bundles.append(json.loads(self.stdin_data.decode("utf-8")))
            yield from super().run()

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        logs = []
        append_output = app._append_output
        app._append_output = lambda message: (logs.append(str(message)), append_output(message))
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            app.switch_view_id("repair.remediate")
            await pilot.pause(0.2)
            app.query_one("#form-workspace-main-1-path", Input).value = str(plan_path)
            await pilot.click("#submit-workspace-main-1")
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            assert isinstance(app.screen, RemediationReviewScreen)
            await pilot.click("#remediation-action-0")
            await pilot.click("#continue-remediation")
            assert isinstance(app.screen, ConfirmScreen)
            apply_log_start = len(logs)
            await pilot.press("y")
            for _ in range(6):
                await app.workers.wait_for_complete()
                await pilot.pause(0.1)
            assert not app._command_busy
            commands = [item[0] for item in app.command_history]
            assert any("--approval-bundle-stdin" in command for command in commands)
            apply_command = next(command for command in commands if "--approval-bundle-stdin" in command)
            # The plan sent to apply contains the original snapshot and explicit selection.
            # The execution output is visible; approval credentials are absent from command history.
            assert "selected_action_ids" not in apply_command
            assert all("token" not in command for command in commands)
            assert len(bundles) == 1
            assert bundles[0]["selected_action_ids"] == ["fw_001_enable_firewall"]
            assert set(bundles[0]["approvals"]) == {"fw_001_enable_firewall"}
            apply_logs = "\n".join(logs[apply_log_start:])
            assert "fw_001_enable_firewall" in apply_logs
            assert "sec_003_screen_lock_timeout" not in apply_logs

    asyncio.run(exercise())


def test_cancelled_remediation_confirmation_mints_no_approval_or_apply_command():
    import asyncio
    from sudolens.tui_v2 import ConfirmScreen
    from sudolens.tui_pages.runtime import run_replay

    action = {
        "id": "cancelled_action",
        "finding_id": "FW-001",
        "title": "Cancelled action",
        "safety": "medium",
        "command": ["echo", "would-change"],
        "requires_sudo": False,
    }

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)
            app._confirm_remediation_apply(
                {"actions": [action]},
                '{"actions": []}',
                [action],
                [action["id"]],
            )
            assert isinstance(app.screen, ConfirmScreen)
            await pilot.press("n")
            await pilot.pause(0.1)
            assert not app._command_busy
            assert app.command_history == []

    asyncio.run(exercise())


def test_palette_lists_sidebar_screens_and_opens_the_firewall_add_form():
    from textual.widgets import Input

    from sudolens.tui_pages.runtime import run_replay

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.2)
            app.open_palette()
            await pilot.pause(0.1)
            entries = app.screen.entries
            assert ("VIEW", "Privacy settings", "Open privacy settings screen", "view:privacy") in entries
            index = next(i for i, e in enumerate(entries) if e[3] == "form:firewall-app")
            app.screen.dismiss(index)
            await pilot.pause(0.3)
            assert app._current_id == "firewall"
            assert isinstance(app.focused, Input) and app.focused.id == "form-workspace-aside-2-path"

    asyncio.run(exercise())


def test_shell_confirms_outbound_reads_then_runs_them_inside_the_page():
    from textual.widgets import DataTable

    from sudolens.tui_pages.runtime import run_replay

    calls = []

    def executor(run_id, command, args):
        calls.append((run_id, dict(args)))
        return run_replay(run_id, command, args)

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(170, 50)) as pilot:
            app.switch_view_id("listening")
            await pilot.pause(0.3)
            await app.workers.wait_for_complete()
            page = app.query_one("#page-monitoring-network")
            page.query_one("#form-workspace-aside-3-host").value = "example.com"
            page.query_one("#submit-workspace-aside-3", Button).press()
            await pilot.pause(0.1)
            assert "sends network traffic" in str(app.screen.query_one("#confirm-description").render())
            await pilot.press("escape")
            await pilot.pause(0.1)
            assert "lookup" not in [c[0] for c in calls]
            page.query_one("#submit-workspace-aside-3", Button).press()
            await pilot.pause(0.1)
            await pilot.press("y")
            await pilot.pause(0.3)
            await app.workers.wait_for_complete()
            assert ("lookup", {"host": "example.com"}) in calls
            answers = page.query_one("#table-workspace-aside-4", DataTable)
            assert answers.row_count == 2

    asyncio.run(exercise())


def test_every_command_is_reachable_and_fallback_pages_render_every_output(monkeypatch):
    """Generated pages (D14) list every command without a curated page; each
    replayable read renders with its envelope's default component; mutations
    confirm; and fallback pages never count as coverage."""
    from sudolens.tui_manifest import coverage, load_commands, load_pages
    from sudolens.tui_pages.fallback import fallback_pages
    from sudolens.tui_pages.page import PageView
    from sudolens.tui_pages.runtime import run_replay
    import sudolens.tui_v2 as tui_v2

    commands, curated = load_commands(), load_pages()
    generated = fallback_pages(commands, curated)
    reachable = {run.command for page in [*curated.values(), *generated.values()] for run in page.runs}
    assert reachable == set(commands)
    assert all(r["status"] == "fallback-only" for r in coverage(commands, {**curated, **generated})
               if not any(run.command == r["id"] for p in curated.values() for run in p.runs))

    lines = []

    class RecordingBroker:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    monkeypatch.setattr(tui_v2, "CommandBroker", RecordingBroker)

    async def exercise():
        app = SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(170, 50)) as pilot:
            await pilot.pause(0.2)
            first = sorted(generated)[0]
            assert app.query_one("#nav-" + first.replace(".", "-")).label == generated[first].page.title
            failures = []
            for page_id, spec in generated.items():
                app.switch_view_id(page_id)
                await pilot.pause(0.05)
                page = app._panes[page_id]
                assert isinstance(page, PageView) and "NOT YET DESIGNED" in str(page.query_one("#page-meta").render())
                for run in spec.runs:
                    command = commands[run.command]
                    if command.risk != "read" or page.scheduler.outbound(run.id) or command.envelope_kind == "stream":
                        continue
                    page.request(run.id, {})
                await app.workers.wait_for_complete()
                await pilot.pause(0.05)
                for slot in spec.slots:
                    if slot.run:
                        widget = page.slots[f"{slot.region}#{slot.order}"]
                        result = page.scheduler.results.get(slot.run)
                        if result and not result.failure and not widget.loaded:
                            failures.append(f"{page_id} {slot.run}: did not render")
            assert failures == []
            # a mutation on a fallback page confirms before anything runs
            page_id, run = next((pid, r) for pid, spec in generated.items() for r in spec.runs
                                if commands[r.command].risk != "read")
            app.switch_view_id(page_id)
            await pilot.pause(0.1)
            command = commands[run.command]
            values = {}
            for arg in command.args:
                if arg.required:
                    values[arg.name] = arg.choices[0] if arg.choices else ("1" if arg.kind == "int" else "test")
            app._panes[page_id].request(run.id, values)
            await pilot.pause(0.1)
            expected = " ".join(command.argv)
            assert expected in str(app.screen.query_one("#confirm-command").render())
            await pilot.press("escape")
            assert lines == []

    asyncio.run(exercise())


def test_every_curated_page_and_tab_renders_its_runs():
    """Open every manifest page, visit every tab, and check each panel whose run
    succeeded actually rendered (replayed fixtures; nothing outbound runs)."""
    from sudolens.tui_manifest import load_pages
    from sudolens.tui_pages.page import PageView
    from sudolens.tui_pages.runtime import run_replay

    pages = load_pages()
    executed = []

    def executor(run_id, command, args):
        assert not (command.active_network or command.llm), f"{run_id} ran without asking"
        executed.append(run_id)
        return run_replay(run_id, command, args)

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(180, 50)) as pilot:
            await pilot.pause(0.2)
            problems = []
            for page_id, spec in pages.items():
                app.switch_view_id(page_id)
                await pilot.pause(0.1)
                page = app._panes[app._current_id]
                assert isinstance(page, PageView)
                for tab in [t.id for t in spec.tabs] or [None]:
                    if tab:
                        page.show_tab(tab)
                    await wait_for_page_idle(app, pilot, page_id.replace(".", "-"))
                for slot in spec.slots:
                    result = page.scheduler.results.get(slot.run or "")
                    widget = page.slots[f"{slot.region}#{slot.order}"]
                    if result and not result.failure and not widget.loaded:
                        problems.append(f"{page_id} {slot.region}#{slot.order}: {slot.run} did not render")
                    if result and result.failure and not result.failure.startswith("needs "):
                        problems.append(f"{page_id} {slot.run}: {result.failure}")
            assert problems == []

    asyncio.run(exercise())


def test_data_containing_markup_never_crashes_the_tui():
    """Live data such as 'kworker [/sbin/init]' crashed the app (Rich MarkupError):
    every page, tab, table and inspector must render CLI data as plain text."""
    from textual.widgets import DataTable

    from sudolens.tui_manifest import load_pages
    from sudolens.tui_pages.page import PageView
    from sudolens.tui_pages.runtime import run_replay

    POISON = " [/sbin/init] [bold"

    def poison(value):
        if isinstance(value, str):
            return value + POISON
        if isinstance(value, list):
            return [poison(v) for v in value]
        if isinstance(value, dict):
            return {k: poison(v) for k, v in value.items()}
        return value

    def executor(run_id, command, args):
        result = run_replay(run_id, command, args)
        result.data = poison(result.data)
        result.errors = poison(result.errors)
        return result

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(180, 50)) as pilot:
            await pilot.pause(0.2)
            for page_id, spec in load_pages().items():
                app.switch_view_id(page_id)
                await pilot.pause(0.1)
                page = app._panes[app._current_id]
                assert isinstance(page, PageView)
                for tab in [t.id for t in spec.tabs] or [None]:
                    if tab:
                        page.show_tab(tab)
                    await pilot.pause(0.1)
                    await app.workers.wait_for_complete()
                    for table in page.query(DataTable):
                        if table.display and table.row_count > 1:
                            table.focus()
                            await pilot.press("down")
                    await pilot.pause(0.4)                  # debounced selection runs
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                assert app._exception is None, f"{page_id} crashed"
            # the poison shows literally rather than being eaten as markup
            app.switch_view_id("firewall")
            await pilot.pause(0.2)
            table = app._panes["firewall"].query(DataTable).first()
            assert "[/sbin/init]" in str(table.get_row_at(0)[0])

    asyncio.run(exercise())


def test_privacy_runner_confirms_both_command_paths():
    for action in ("reset", "capture", "restore"):
        assert _requires_confirmation(["privacy", action, "permissions"])
    for action in ("enable", "disable"):
        assert _requires_confirmation(["--json", "privacy", action, "setting", "-v", "Bluetooth"])
    assert not _requires_confirmation(["privacy", "list", "settings", "--json"])
    assert not _requires_confirmation(["privacy", "audit", "permissions"])
    assert _requires_confirmation(["privacy", "reset", "permissions", "--scope", "user", "Camera"])
    assert _requires_confirmation(["tools", "apply", "preset", "basic"])
    assert not _requires_confirmation(["tools", "list", "presets"])
    assert all(not item["verb"].startswith("tcc ") for item in RUNNABLES)


def test_shell_timing_is_explicit_and_renders_both_rankings():
    from textual.widgets import DataTable
    from sudolens.tui_pages.runtime import run_replay

    calls = []

    def executor(run_id, command, args):
        if command.id == "shell.timing":
            calls.append(dict(args))
        return run_replay(run_id, command, args)

    async def exercise():
        app = SudoLensTUI(executor=executor)
        async with app.run_test(size=(160, 50)) as pilot:
            output = []
            app._append_output = output.append
            app.switch_view_id("system.shell")
            await wait_for_page_idle(app, pilot, "system-shell")
            page = app.query_one("#page-system-shell")
            page.query_one("#tab-timing", Button).press()
            await pilot.pause()
            assert not calls
            page.query_one("#form-workspace-aside-3-top").value = "5"
            page.query_one("#form-workspace-aside-3-timeout").value = "30"
            submit = page.query_one("#submit-workspace-aside-3", Button)
            submit.press()
            await pilot.pause()
            assert "startup files" in str(app.screen.query_one("#confirm-description").render())
            assert "system check shell-timing --top 5 --timeout 30" in str(app.screen.query_one("#confirm-command").render())
            await pilot.press("escape")
            assert not calls
            submit.press()
            await pilot.pause()
            await pilot.press("y")
            await wait_for_page_idle(app, pilot, "system-shell")
            assert calls == [{"top": "5", "timeout": "30"}]
            assert "$ sudolens system check shell-timing --top 5 --timeout 30" in output
            for order in (2, 3, 4):
                table = page.query_one(f"#table-workspace-main-{order}", DataTable)
                assert table.row_count and table.is_on_screen
            page.refresh_page()
            await wait_for_page_idle(app, pilot, "system-shell")
            assert len(calls) == 1
            from textual.widgets import Input
            app.query_one("#command-input", Input).value = "sudolens --json system check shell-timing --top 3"
            app.submit_command()
            await pilot.pause()
            assert "startup files" in str(app.screen.query_one("#confirm-description").render())
            await pilot.press("escape")
            assert len(calls) == 1


    asyncio.run(exercise())


def test_persistence_selection_cancel_approve_and_refresh(tmp_path, monkeypatch):
    import shlex
    from sudolens import persistence
    from sudolens.gate import Gate
    from sudolens.tui_pages.runtime import run_replay

    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    reads, lines = [], []

    def replay(run_id, command, args):
        reads.append(command.id)
        return run_replay(run_id, command, args)

    def execute(self, commands, **options):
        lines.append((commands, options["secret_values"]))
        assert not options["needs_root"]
        options["on_complete"]({})

    monkeypatch.setattr(SudoLensTUI, "execute_commands", execute)

    async def exercise():
        app = SudoLensTUI(executor=replay)
        async with app.run_test(size=(140, 42)) as pilot:
            await pilot.pause(0.1)
            await wait_for_page_idle(app, pilot, "overview-dashboard")
            reads.clear()
            app.switch_view_id("startup")
            await wait_for_page_idle(app, pilot, "system-startup")
            page = app.query_one("#page-system-startup")
            for key in ("escape", "y"):
                page.query_one("#act-agent_disable-agent_disable", Button).press()
                await pilot.pause(0.15)
                preview = str(app.screen.query_one("#confirm-command").render())
                assert "system disable agent com.example.item1" in preview
                assert "--yes" not in preview
                await pilot.press(key)
                await wait_for_page_idle(app, pilot, "system-startup")
                if key == "escape":
                    assert not lines and reads == ["persistence.managed"]
            assert reads == ["persistence.managed", "persistence.managed"]
            assert len(lines) == 1
            (line,), (token,) = lines[0]
            argv = shlex.split(line)
            assert argv[:4] == ["system", "disable", "agent", "com.example.item1"]
            from sudolens.routing import resolve
            args = persistence.parser().parse_args(list(resolve(argv).dispatch_argv[1:]))
            assert args.yes == token
            assert Gate().validate(token, "persistence.disable", persistence.approval_target(args)).allowed
            page.show_tab("daemons")
            await wait_for_page_idle(app, pilot, "system-startup")
            assert not any(b.display for b in page.query(Button) if (b.id or "").startswith("act-"))

    asyncio.run(exercise())


def test_forensics_clean_is_confirmed_only_when_applying():
    base = ["forensics", "remove", "artifacts", "/Volumes/X"]
    assert not _requires_confirmation(base)
    assert not _requires_confirmation([*base, "--dry-run"])
    assert _requires_confirmation([*base, "--apply", "--confirm", "/Volumes/X"])
    assert not _requires_confirmation(["forensics", "list", "artifacts", "/Volumes/X"])
    assert not _requires_confirmation(["forensics", "audit", "volume", "/Volumes/X"])


def test_fswatch_confirms_only_state_changing_options():
    assert not _requires_confirmation(["forensics", "list", "recent-files", "--seconds", "60"])
    assert not _requires_confirmation(["forensics", "show", "file-diff", "/etc/hosts"])
    assert _requires_confirmation(["forensics", "list", "recent-files", "--trace"])
    assert _requires_confirmation(["forensics", "show", "file-diff", "/etc/hosts", "--update-baseline"])


# ------------------------------------------------------------------ D2: domain hotkeys

DOMAIN_LANDINGS = {
    "1": ("security", "security.posture"),
    "2": ("privacy", "privacy.settings"),
    "3": ("system", "system.health"),
    "4": ("network", "monitoring.network"),
    "5": ("identity", "identity.access"),
    "6": ("forensics", "forensics.snapshots"),
    "7": ("tools", "repair.health"),
}


def _domain_app():
    from sudolens.tui_pages.runtime import run_replay
    return SudoLensTUI(executor=run_replay)


def test_number_keys_land_on_their_domain_in_order():
    from sudolens.routing.routes import DOMAINS
    from sudolens.tui_pages.shell import DOMAIN_KEYS, nav_key
    assert [d for _, d in DOMAIN_KEYS] == list(DOMAINS) == [d for d, _ in DOMAIN_LANDINGS.values()]

    async def exercise():
        app = _domain_app()
        async with app.run_test(size=(170, 50)) as pilot:
            await wait_until(pilot, lambda: app._current_id is not None)
            for key, (domain, page_id) in DOMAIN_LANDINGS.items():
                await pilot.press(key)
                await wait_until(pilot, lambda: app._current_id == nav_key(page_id))
                assert app._nav_by_key[app._current_id].concern == domain
                # the tab row shown is this domain's, with the landing page active
                row = app.query_one(f"#dtabs-{domain}")
                assert row.display
                assert sum(1 for r in app.query(".domain-tab-row") if r.display) == 1
                assert any(b.has_class("-active") for b in row.query(".domain-tab"))

    asyncio.run(exercise())


def test_old_flat_view_numeric_bindings_are_gone():
    keys = {b.key: b.action for b in SudoLensTUI.BINDINGS}
    assert all(keys[str(i)].startswith("domain(") for i in range(1, 8))
    assert "8" not in keys and "9" not in keys
    assert not any(action.startswith("view(") and k.isdigit() and k != "0" for k, action in keys.items())

    async def exercise():
        app = _domain_app()
        async with app.run_test(size=(170, 50)) as pilot:
            await wait_until(pilot, lambda: app._current_id == "dashboard")
            for key in ("8", "9"):
                await pilot.press(key)
                await pilot.pause(0.1)
                assert app._current_id == "dashboard"      # nothing is bound to 8 / 9 any more
            await pilot.press("2")                           # old meaning: Findings
            await wait_until(pilot, lambda: app._current_id == "privacy")

    asyncio.run(exercise())


def test_in_domain_page_switching_by_tab_and_by_keys():
    async def exercise():
        app = _domain_app()
        async with app.run_test(size=(170, 50)) as pilot:
            await wait_until(pilot, lambda: app._current_id is not None)
            await pilot.press("3")
            await wait_until(pilot, lambda: app._current_id == "system.health")
            pages = app._domain_pages("system")
            assert len(pages) >= 3 and pages[0] == "system.health"
            await pilot.press("right_square_bracket")
            await wait_until(pilot, lambda: app._current_id == pages[1])
            await pilot.press("left_square_bracket")
            await wait_until(pilot, lambda: app._current_id == pages[0])
            await pilot.press("left_square_bracket")                  # wraps to the last page
            await wait_until(pilot, lambda: app._current_id == pages[-1])
            await pilot.press("right_square_bracket")
            await wait_until(pilot, lambda: app._current_id == pages[0])
            # pressing a tab opens that page
            app.query_one(f"#dtab-{pages[2].replace('.', '-')}", Button).press()
            await wait_until(pilot, lambda: app._current_id == pages[2])
            # leaving the domain and coming back returns to the page last used there
            await pilot.press("1")
            await wait_until(pilot, lambda: app._current_id == "security.posture")
            await pilot.press("3")
            await wait_until(pilot, lambda: app._current_id == pages[2])

    asyncio.run(exercise())


def test_domain_hotkeys_do_not_fire_while_typing_in_inputs():
    async def exercise():
        app = _domain_app()
        async with app.run_test(size=(170, 50)) as pilot:
            await wait_until(pilot, lambda: app._current_id == "dashboard")
            box = app.query_one("#command-input")
            box.focus()
            await wait_until(pilot, lambda: app.focused is box)
            await pilot.press("1", "2", "3", "4", "5", "6", "7", "left_square_bracket", "right_square_bracket")
            await wait_until(pilot, lambda: box.value == "1234567[]")
            assert app._current_id == "dashboard"
            chat = app.query_one("#chat-input")
            chat.focus()
            await wait_until(pilot, lambda: app.focused is chat)
            await pilot.press("3")
            await wait_until(pilot, lambda: chat.value == "3")
            assert app._current_id == "dashboard"
            # a modal's search box is an input too
            await pilot.press("ctrl+p")
            await wait_until(pilot, lambda: app.screen.query("#palette-search"))
            await pilot.press("5")
            await wait_until(pilot, lambda: app.screen.query_one("#palette-search").value == "5")
            assert app._current_id == "dashboard"

    asyncio.run(exercise())


def test_every_domain_has_pages_and_each_page_has_one_home():
    from sudolens.routing.routes import DOMAINS
    app = _domain_app()
    for domain in DOMAINS:
        assert app._domain_pages(domain), domain
    keys = [entry.key for entry in app.nav]
    assert len(keys) == len(set(keys))
    assert {entry.concern for entry in app.nav} <= {"overview", *DOMAINS}
    # D2 homes: health under System, firewall under Security
    assert app._nav_by_key["firewall"].concern == "security"
    assert app._nav_by_key["system.health"].concern == "system"


def test_ctrl_c_copies_selected_text_instead_of_stopping(monkeypatch):
    copied = []
    app = SudoLensTUI()

    async def scenario():
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.1)
            monkeypatch.setattr(type(app.screen), "get_selected_text", lambda self: "sudolens fix thing")
            monkeypatch.setattr(app, "copy_to_clipboard", copied.append)
            await pilot.press("ctrl+c")
            await pilot.pause(0.05)

    asyncio.run(scenario())
    assert copied == ["sudolens fix thing"]
