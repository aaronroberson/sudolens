"""Snapshot hardening: names, private files, argv-only networksetup, safe restore and watch (all stubbed)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import types

import pytest

from sudolens import snapshot as snap
from sudolens.snapshot import SnapshotManager


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    m = SnapshotManager()
    # No host commands anywhere: every probe is stubbed.
    monkeypatch.setattr(m, "_run_cmd", lambda cmd: (False, ""))
    monkeypatch.setattr(m, "_run_argv", lambda argv: (False, ""))
    return m


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _write(m, name, settings):
    path = m._snapshot_path(name)
    with open(path, "w") as fh:
        json.dump({"timestamp": "t", "hostname": "h", "settings": settings}, fh)


def _state(monkeypatch, m, **values):
    for key, fn in (("firewall", "_check_firewall"), ("firewall_stealth", "_check_stealth"),
                    ("gatekeeper", "_check_gatekeeper"), ("filevault", "_check_filevault"),
                    ("captive_portal", "_check_captive_portal"), ("bluetooth", "_check_bluetooth")):
        monkeypatch.setattr(m, fn, (lambda v: lambda: v)(values.get(key, False)))


# ---- names -----------------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "../x", "a/b", ".hidden", "-x", "a" * 65, "a b", "a\x00b", "..", "x/../../y", "é"])
def test_bad_names_rejected(mgr, bad):
    with pytest.raises(ValueError):
        mgr._snapshot_path(bad)
    assert mgr.load(bad) is None
    assert mgr.delete(bad) is False
    with pytest.raises(ValueError):
        mgr.capture(name=bad)


@pytest.mark.parametrize("good", ["default", "20260101_120000", "pre-restore-20260101_120000", "a.b_c-d", "A" * 64])
def test_good_names_accepted(mgr, good):
    assert mgr._snapshot_path(good).endswith(f"{good}.json")


def test_symlinked_snapshot_dir_escape_rejected(mgr, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.json").write_text("{}")
    link = tmp_path / "snapshots" / "evil.json"
    link.symlink_to(outside / "evil.json")
    with pytest.raises(ValueError):
        mgr._snapshot_path("evil")


# ---- private files ----------------------------------------------------------

def test_snapshot_dir_and_file_are_private(mgr):
    os.chmod(mgr.SNAPSHOT_DIR, 0o755)
    again = SnapshotManager()
    assert _mode(again.SNAPSHOT_DIR) == 0o700
    path = mgr.capture(name="private")
    assert _mode(path) == 0o600 and json.load(open(path))["version"]


# ---- networksetup argv ------------------------------------------------------

def test_networksetup_calls_are_argv_lists_and_survive_odd_service_names(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    m = SnapshotManager()
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        out = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Weird \"; touch /tmp/x; \" Svc\n-evil\n" \
            if argv[1] == "-listallnetworkservices" else "ok\n"
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    monkeypatch.setattr(snap.subprocess, "run", fake_run)
    m._capture_dns()
    m._capture_proxy()
    nets = [(a, k) for a, k in calls if a[0] == "networksetup"]
    assert nets
    for argv, kw in nets:
        assert isinstance(argv, list) and not kw.get("shell")
    services = {a[-1] for a, _ in nets if a[1] != "-listallnetworkservices"}
    assert services == {"Wi-Fi", 'Weird "; touch /tmp/x; " Svc'}


# ---- restore ----------------------------------------------------------------

def _approve(monkeypatch, answer=True):
    seen = []
    monkeypatch.setattr("sudolens.main.approval_gate", lambda raw, **kw: (seen.append(kw), answer)[1])
    return seen


def test_restore_has_no_force_flag(mgr):
    import inspect
    assert "force" not in inspect.signature(mgr.restore).parameters


def test_restore_prints_plan_asks_once_and_snapshots_first(mgr, monkeypatch, capsys):
    _write(mgr, "base", {"firewall": True, "captive_portal": False, "bluetooth": True})
    _state(monkeypatch, mgr, firewall=False, captive_portal=True, bluetooth=False)
    order = []
    seen = _approve(monkeypatch)
    monkeypatch.setattr(mgr, "capture", lambda name=None, **kw: order.append(("capture", name)) or name)
    monkeypatch.setattr(mgr, "_apply_setting", lambda s, v: order.append((s, v)) or True)
    assert mgr.restore("base") is True
    out = capsys.readouterr().out
    assert "firewall: change False -> True" in out and "captive_portal: change True -> False" in out
    assert len(seen) == 1 and seen[0]["control_id"] == "snapshot.restore"
    assert order[0][0] == "capture" and order[0][1].startswith("pre-restore-")
    assert [o[0] for o in order[1:]] == ["firewall", "captive_portal", "bluetooth"]


def test_restore_declined_changes_nothing(mgr, monkeypatch):
    _write(mgr, "base", {"firewall": True})
    _state(monkeypatch, mgr, firewall=False)
    _approve(monkeypatch, False)
    monkeypatch.setattr(mgr, "capture", lambda *a, **k: pytest.fail("no snapshot when declined"))
    monkeypatch.setattr(mgr, "_apply_setting", lambda *a: pytest.fail("must not apply"))
    assert mgr.restore("base") is False


def test_restore_refuses_weakening_without_flag(mgr, monkeypatch, capsys):
    _write(mgr, "base", {"firewall": False, "bluetooth": True})
    _state(monkeypatch, mgr, firewall=True, bluetooth=False)
    seen = _approve(monkeypatch)
    monkeypatch.setattr(mgr, "_apply_setting", lambda *a: pytest.fail("must not apply"))
    assert mgr.restore("base") is False
    assert "--allow-weaken" in capsys.readouterr().out and not seen
    applied = []
    monkeypatch.setattr(mgr, "_apply_setting", lambda s, v: applied.append((s, v)) or True)
    monkeypatch.setattr(mgr, "capture", lambda *a, **k: "x")
    assert mgr.restore("base", allow_weaken=True) is True
    assert ("firewall", False) in applied


def test_restore_dry_run_changes_nothing_and_still_refuses_weakening(mgr, monkeypatch):
    _write(mgr, "base", {"firewall_stealth": False})
    _state(monkeypatch, mgr, firewall_stealth=True)
    monkeypatch.setattr(mgr, "capture", lambda *a, **k: pytest.fail("no snapshot on dry run"))
    assert mgr.restore("base", dry_run=True) is False
    _write(mgr, "base2", {"bluetooth": True})
    _state(monkeypatch, mgr, bluetooth=False)
    assert mgr.restore("base2", dry_run=True) is True


@pytest.mark.parametrize("value", ["false", 0, 1, None, "off"])
def test_restore_rejects_non_boolean_values(mgr, monkeypatch, value, capsys):
    _write(mgr, "bad", {"firewall": value})
    _state(monkeypatch, mgr, firewall=True)
    monkeypatch.setattr(mgr, "_apply_setting", lambda *a: pytest.fail("must not apply"))
    assert mgr.restore("bad") is False
    assert "non-boolean" in capsys.readouterr().out


def test_filevault_and_gatekeeper_reported_not_restorable_and_not_failure(mgr, monkeypatch, capsys):
    _write(mgr, "base", {"filevault": True, "gatekeeper": True})
    _state(monkeypatch, mgr, filevault=False, gatekeeper=False)
    monkeypatch.setattr(mgr, "_apply_setting", lambda *a: pytest.fail("must not apply"))
    assert mgr.restore("base") is True
    out = capsys.readouterr().out
    assert out.count("not restorable here") == 2


def test_unattended_restore_does_not_ask_or_elevate_flag(mgr, monkeypatch):
    _write(mgr, "base", {"bluetooth": True})
    _state(monkeypatch, mgr, bluetooth=False)
    monkeypatch.setattr("sudolens.main.approval_gate", lambda *a, **k: pytest.fail("unattended never prompts"))
    monkeypatch.setattr(mgr, "capture", lambda *a, **k: "x")
    monkeypatch.setattr(mgr, "_apply_setting", lambda s, v: True)
    assert mgr.restore("base", allow_elevation=False) is True


# ---- watch ------------------------------------------------------------------

def _run_watch(mgr, monkeypatch, diffs, **kw):
    monkeypatch.setattr(mgr, "diff", lambda name, **k: diffs)
    restores = []
    monkeypatch.setattr(mgr, "restore", lambda name, **k: restores.append(k) or True)
    slept = []

    def fake_sleep(sec):
        slept.append(sec)
        raise KeyboardInterrupt

    monkeypatch.setattr(snap, "time", types.SimpleNamespace(sleep=fake_sleep))
    _write(mgr, "base", {"bluetooth": True})
    mgr.watch("base", **kw)
    return restores, slept


def test_watch_clamps_interval_to_30s(mgr, monkeypatch):
    _, slept = _run_watch(mgr, monkeypatch, [], interval=1)
    assert slept == [30]


def test_watch_restores_only_on_settings_drift(mgr, monkeypatch):
    other = [{"setting": "dns.x", "section": "dns"}]
    restores, _ = _run_watch(mgr, monkeypatch, other, interval=60, on_drift="restore")
    assert restores == []
    drift = [{"setting": "settings.bluetooth", "section": "settings"}]
    restores, _ = _run_watch(mgr, monkeypatch, drift, interval=60, on_drift="restore")
    assert restores == [{"allow_elevation": False, "safety_state": {}}]
    restores, _ = _run_watch(mgr, monkeypatch, drift, interval=60, auto_restore=True)  # the alias
    assert restores == [{"allow_elevation": False, "safety_state": {}}]


def test_watch_pid_file_is_exclusive_and_cleaned(mgr, monkeypatch, tmp_path):
    from sudolens.state import snapshot_watch_pid_file

    pid = snapshot_watch_pid_file()
    held = mgr._claim_pid_file(str(pid))  # a live watcher
    restores, slept = _run_watch(mgr, monkeypatch, [], interval=60)
    assert slept == [] and pid.read_text() == str(os.getpid())  # refused, file untouched
    os.close(held)
    pid.write_text("999999999")  # stale
    _run_watch(mgr, monkeypatch, [], interval=60)
    assert not pid.exists()


def test_claim_pid_file_is_private_and_locked_while_held(mgr, tmp_path):
    path = str(tmp_path / "w.pid")
    fd = mgr._claim_pid_file(path)
    assert fd is not None and _mode(path) == 0o600 and open(path).read() == str(os.getpid())
    assert mgr._claim_pid_file(path) is None  # held: a second claim (another open file) is refused
    os.close(fd)
    again = mgr._claim_pid_file(path)  # released: the leftover file does not block
    assert again is not None
    os.close(again)


def test_pid_file_lock_is_held_by_a_live_process_and_released_when_it_dies(mgr, tmp_path):
    """A real second process holds the lock; a pid that merely looks alive or recycled does not matter."""
    import sys as _sys
    import time as _time

    path = str(tmp_path / "w.pid")
    code = ("import fcntl, os, sys, time\n"
            "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            "os.write(fd, b'1')\nprint('locked', flush=True)\ntime.sleep(60)\n")
    proc = subprocess.Popen([_sys.executable, "-c", code, path], stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "locked"
        # the file contains pid 1 (alive, owned by root): the old kill-0 probe and the lock agree it is taken
        assert mgr._claim_pid_file(path) is None
        # our own live pid in the file would have fooled the old probe; the lock decides
    finally:
        proc.kill()
        proc.wait()
    deadline = _time.time() + 5
    fd = None
    while fd is None and _time.time() < deadline:
        fd = mgr._claim_pid_file(path)
    assert fd is not None  # SIGKILL released the lock; the stale file was taken over
    os.close(fd)


def test_stale_pid_file_with_our_own_live_pid_does_not_block(mgr, tmp_path):
    path = tmp_path / "w.pid"
    path.write_text(str(os.getpid()))  # nobody holds the lock: a recycled pid must not block a new watcher
    fd = mgr._claim_pid_file(str(path))
    assert fd is not None
    os.close(fd)


def test_watch_removes_only_its_own_pid_and_config_files(mgr, monkeypatch):
    from sudolens.state import snapshot_watch_config_file, snapshot_watch_pid_file

    pid_file, cfg = snapshot_watch_pid_file(), snapshot_watch_config_file()
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [])

    def takeover(sec):
        # another watcher took over the files (they were removed and rewritten behind our back)
        pid_file.write_text("424242")
        cfg.write_text(json.dumps({"pid": 424242}))
        raise KeyboardInterrupt

    monkeypatch.setattr(snap, "time", types.SimpleNamespace(sleep=takeover))
    _write(mgr, "base", {"bluetooth": True})
    mgr.watch("base", interval=60)
    assert pid_file.read_text() == "424242" and json.loads(cfg.read_text()) == {"pid": 424242}


def test_watch_holds_the_lock_for_its_whole_life_and_cleans_up(mgr, monkeypatch):
    from sudolens.state import snapshot_watch_config_file, snapshot_watch_pid_file

    pid_file = snapshot_watch_pid_file()
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [])
    seen = {}

    def sleeping(sec):
        seen["second"] = mgr._claim_pid_file(str(pid_file))  # a second watcher mid-run
        seen["cfg"] = json.loads(snapshot_watch_config_file().read_text())
        raise KeyboardInterrupt

    monkeypatch.setattr(snap, "time", types.SimpleNamespace(sleep=sleeping))
    _write(mgr, "base", {"bluetooth": True})
    mgr.watch("base", interval=60)
    assert seen["second"] is None and seen["cfg"]["pid"] == os.getpid()
    assert not pid_file.exists() and not snapshot_watch_config_file().exists()


# ---- unattended restore through the real restore path (only the host runner is stubbed) ---------

class FakeHost:
    """A host runner answering the setting probes from a dict and recording every command."""

    def __init__(self, **state):
        self.state = {"firewall": False, "firewall_stealth": False, "gatekeeper": True, "filevault": True,
                      "captive_portal": False, "bluetooth": False, **state}
        self.commands: list = []

    def __call__(self, cmd):
        self.commands.append(cmd)
        st = self.state
        if "--getglobalstate" in cmd:
            return True, "Firewall is enabled." if st["firewall"] else "Firewall is disabled."
        if "--getstealthmode" in cmd:
            return True, "Stealth mode is on" if st["firewall_stealth"] else "Stealth mode is off"
        if cmd.startswith("spctl"):
            return True, "assessments enabled" if st["gatekeeper"] else "assessments disabled"
        if cmd.startswith("fdesetup"):
            return True, "FileVault is On." if st["filevault"] else "FileVault is Off."
        if "captive.control" in cmd:
            return True, "true" if st["captive_portal"] else "false"
        if cmd == "blueutil power":
            return True, "1" if st["bluetooth"] else "0"
        if cmd.startswith("blueutil --power"):
            st["bluetooth"] = cmd.endswith("1")
            return True, ""
        return False, ""

    def mutations(self):
        return [c for c in self.commands if c.startswith("blueutil --power")]


@pytest.fixture
def host(mgr, monkeypatch):
    fake = FakeHost()
    monkeypatch.setattr(mgr, "_run_cmd", fake)
    monkeypatch.setattr("sudolens.privilege.run_privileged",
                        lambda *a, **k: pytest.fail("an unattended restore must never elevate"))
    import sudolens.main

    fake.real_gate = sudolens.main.approval_gate
    monkeypatch.setattr("sudolens.main.approval_gate", lambda *a, **k: pytest.fail("unattended never prompts"))
    return fake


def _snapshot_names(mgr):
    return sorted(f[:-5] for f in os.listdir(mgr.SNAPSHOT_DIR) if f.endswith(".json"))


def test_unattended_restore_with_only_admin_settings_creates_no_snapshot(mgr, host, capsys):
    _write(mgr, "base", {"firewall": True, "firewall_stealth": True, "captive_portal": True, "bluetooth": False})
    host.state.update(firewall=False, firewall_stealth=False, captive_portal=False)
    assert mgr.restore("base", allow_elevation=False) is True
    out = capsys.readouterr().out
    assert "Not restored unattended: firewall, firewall_stealth, captive_portal" in out
    assert "Nothing to restore" in out
    assert _snapshot_names(mgr) == ["base"] and host.mutations() == []


def test_unattended_restore_applies_the_rest_and_reports_the_admin_part(mgr, host, capsys):
    _write(mgr, "base", {"firewall": True, "bluetooth": False})
    host.state.update(firewall=False, bluetooth=True)
    assert mgr.restore("base", allow_elevation=False) is True
    out = capsys.readouterr().out
    assert "Not restored unattended: firewall" in out and "bluetooth: restored to False" in out
    assert host.state["bluetooth"] is False and len(host.mutations()) == 1
    assert len([n for n in _snapshot_names(mgr) if n.startswith("pre-restore-")]) == 1


def test_unattended_restore_never_turns_bluetooth_on(mgr, host, capsys):
    _write(mgr, "base", {"bluetooth": True})
    host.state.update(bluetooth=False)
    assert mgr.restore("base", allow_elevation=False) is True
    assert host.state["bluetooth"] is False and host.mutations() == []
    assert "Not restored unattended: bluetooth" in capsys.readouterr().out
    assert _snapshot_names(mgr) == ["base"]


def _cycles(monkeypatch, mgr, n, between=None):
    """Run watch for ``n`` sleeps; ``between(i)`` can change the host after each check."""
    count = []

    def fake_sleep(sec):
        count.append(sec)
        if between:
            between(len(count))
        if len(count) >= n:
            raise KeyboardInterrupt

    # patch only snapshot.py's clock: collectors that capture() calls must keep the real time.sleep
    monkeypatch.setattr(snap, "time", types.SimpleNamespace(sleep=fake_sleep))
    return count


def _pre_restore(mgr):
    return [n for n in _snapshot_names(mgr) if n.startswith("pre-restore-")]


def test_watch_restore_takes_one_pre_restore_snapshot_per_drift_episode(mgr, host, monkeypatch):
    _write(mgr, "base", {"bluetooth": False})
    host.state.update(bluetooth=True)
    drifting = iter([True, True, True, False, True])  # episode one: cycles 1-3; match; episode two: cycle 5
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [{"setting": "settings.bluetooth", "section": "settings"}]
                        if next(drifting) else [])
    captured = []
    real_capture = mgr.capture
    monkeypatch.setattr(mgr, "capture", lambda name=None, **k: (captured.append(name), real_capture(name=name, **k))[1])
    _cycles(monkeypatch, mgr, 5, lambda i: host.state.update(bluetooth=True))
    mgr.watch("base", interval=60, on_drift="restore")
    assert len(host.mutations()) == 4  # restored in every drifting cycle
    assert len(captured) == 2 and all(n.startswith("pre-restore-") for n in captured)


def test_watch_auto_restore_that_cannot_act_never_snapshots(mgr, host, monkeypatch):
    _write(mgr, "base", {"firewall": True, "captive_portal": True, "bluetooth": True})
    host.state.update(firewall=False, captive_portal=False, bluetooth=False)
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [{"setting": "settings.firewall", "section": "settings"}])
    cycles = []

    def fake_sleep(sec):
        cycles.append(sec)
        if len(cycles) >= 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(snap, "time", types.SimpleNamespace(sleep=fake_sleep))
    mgr.watch("base", interval=60, on_drift="restore")
    assert len(cycles) == 3 and _snapshot_names(mgr) == ["base"] and host.mutations() == []


# ---- approval: target in the payload, token-only weakening, a token path from the TUI -------------

def test_requires_approval_payload_names_the_target(tmp_path, monkeypatch, capsys):
    import io
    from sudolens.main import approval_gate

    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    out = io.StringIO()
    assert approval_gate([], control_id="snapshot.restore", target="base:abc", prompt="?", stream=out) is False
    payload = json.loads(out.getvalue())
    assert payload["status"] == "requires_approval" and payload["target"] == "base:abc"
    out = io.StringIO()
    assert approval_gate(["--yes", "sudolens_bogus"], control_id="snapshot.restore", target="base:abc",
                         prompt="?", stream=out) is False
    assert json.loads(out.getvalue())["target"] == "base:abc"


def _weaken_setup(mgr, host):
    _write(mgr, "base", {"firewall": False})
    host.state.update(firewall=True)
    applied = []
    mgr._apply_setting = lambda s, v: applied.append((s, v)) or True  # the privileged door, not the host runner
    return applied


def test_weakening_restore_needs_a_token_a_yes_is_not_enough(mgr, host, monkeypatch, capsys):
    monkeypatch.setattr("sudolens.main.approval_gate", host.real_gate)
    applied = _weaken_setup(mgr, host)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert mgr.restore("base", allow_weaken=True, gate_args=[]) is False
    assert applied == [] and "requires_approval" in capsys.readouterr().out
    assert _snapshot_names(mgr) == ["base"]


def test_a_token_for_the_previewed_plan_authorizes_exactly_that_restore(mgr, host, monkeypatch):
    from sudolens.gate import Gate

    monkeypatch.setattr("sudolens.main.approval_gate", host.real_gate)
    applied = _weaken_setup(mgr, host)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    info = mgr.plan_restore("base")
    assert info["count"] == 1 and info["weakening"] == ["firewall"]
    token = Gate().approve("snapshot.restore", info["target"])["token"]
    assert mgr.restore("base", allow_weaken=True, gate_args=["--yes", token]) is True
    assert applied == [("firewall", False)]
    # the token is single use, and a plan for a different host state does not match it
    applied.clear()
    host.state.update(firewall=True)
    assert mgr.restore("base", allow_weaken=True, gate_args=["--yes", token]) is False and applied == []
    stale = Gate().approve("snapshot.restore", info["target"])["token"]
    host.state.update(firewall=True, firewall_stealth=True)
    _write(mgr, "base", {"firewall": False, "firewall_stealth": False})
    assert mgr.restore("base", allow_weaken=True, gate_args=["--yes", stale]) is False and applied == []


def test_plain_restore_still_accepts_a_terminal_yes(mgr, host, monkeypatch):
    monkeypatch.setattr("sudolens.main.approval_gate", host.real_gate)
    _write(mgr, "base", {"bluetooth": True})
    host.state.update(bluetooth=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert mgr.restore("base", gate_args=[]) is True and host.state["bluetooth"] is True


def test_plan_restore_reports_unusable_snapshots(mgr):
    assert "error" in mgr.plan_restore("missing")
    with open(mgr._snapshot_path("list"), "w") as fh:
        json.dump([1], fh)
    assert "error" in mgr.plan_restore("list") and mgr.restore("list") is False


def test_tui_mints_a_token_bound_to_the_restore_plan(mgr, host, monkeypatch):
    """The TUI runs restore without a terminal: its preview must yield the target the CLI will ask for."""
    from sudolens import tui_v2
    from sudolens.gate import Gate
    from sudolens.tui_manifest import load_commands

    command = load_commands()["snapshot.restore"]
    assert command.risk == "confirm" and command.control_id == "snapshot.restore" and command.target
    _write(mgr, "base", {"firewall": False, "bluetooth": True})
    host.state.update(firewall=True, bluetooth=False)

    class Stub:
        shown: list = []

        def run_worker(self, work, **kw):
            work()

        def call_from_thread(self, fn, *a):
            fn(*a)

        def _append_output(self, text):
            self.shown.append(text)

    monkeypatch.setattr("sudolens.snapshot.SnapshotManager", lambda *a, **k: mgr)
    got = {}
    tui_v2.SudoLensTUI._with_restore_target(
        Stub(), command, ["system", "restore", "snapshot", "base", "--allow-weaken"],
        lambda target, lines: got.update(target=target, lines=lines))
    assert got["target"] == mgr.plan_restore("base")["target"]
    assert any("lowers protection: firewall" in line for line in got["lines"])
    # a dry run needs no approval and mints nothing
    got.clear()
    tui_v2.SudoLensTUI._with_restore_target(
        Stub(), command, ["system", "restore", "snapshot", "base", "--dry-run"],
        lambda target, lines: got.update(target=target, lines=lines))
    assert got == {"target": None, "lines": []}
    token = Gate().approve(command.control_id, mgr.plan_restore("base")["target"])["token"]
    monkeypatch.setattr("sudolens.main.approval_gate", host.real_gate)
    mgr._apply_setting = lambda s, v: True
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert mgr.restore("base", allow_weaken=True, gate_args=["--yes", token]) is True


# ---- existing files, list flags, non-object JSON --------------------------------------------------

def test_existing_snapshot_files_are_tightened_on_init(mgr, tmp_path):
    loose = os.path.join(mgr.SNAPSHOT_DIR, "old.json")
    with open(loose, "w") as fh:
        json.dump({"settings": {}}, fh)
    os.chmod(loose, 0o644)
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    outside.chmod(0o644)
    os.symlink(outside, os.path.join(mgr.SNAPSHOT_DIR, "link.json"))
    SnapshotManager()
    assert _mode(loose) == 0o600
    assert _mode(outside) == 0o644  # a symlink is never followed to change someone else's file


def test_list_flags_invalid_names_and_skips_non_objects(mgr, capsys):
    _write(mgr, "good", {"firewall": True})
    for bad in ("has space", ".hidden", "a;b"):
        with open(os.path.join(mgr.SNAPSHOT_DIR, f"{bad}.json"), "w") as fh:
            json.dump({"timestamp": "t", "hostname": "h", "settings": {}}, fh)
    with open(os.path.join(mgr.SNAPSHOT_DIR, "array.json"), "w") as fh:
        json.dump([1, 2], fh)
    rows = {r["name"]: r for r in mgr.list_snapshots(json_output=True)}
    captured = capsys.readouterr()
    assert rows["good"]["invalid_name"] is False
    assert all(rows[n]["invalid_name"] for n in ("has space", ".hidden", "a;b")) and "array" not in rows
    assert captured.err.count("not a valid snapshot name") == 3
    assert json.loads(captured.out)  # stdout stays machine readable


@pytest.mark.parametrize("content", ["[1, 2]", '"text"', "42", "null", "{broken"])
def test_non_object_snapshot_json_is_rejected_everywhere(mgr, monkeypatch, content, capsys):
    with open(mgr._snapshot_path("odd"), "w") as fh:
        fh.write(content)
    monkeypatch.setattr(mgr, "_apply_setting", lambda *a: pytest.fail("must not apply"))
    assert mgr.load("odd") is None
    assert mgr.restore("odd") is False
    assert mgr.diff("odd") == []
    assert "error" in mgr.plan_restore("odd")
    assert "Error" in capsys.readouterr().out


def test_restore_validation_rejects_a_non_object_even_if_loaded_directly(mgr):
    settings, problem = mgr._validated_settings(["firewall"])
    assert settings is None and "not a JSON object" in problem


# ---- watch --on-drift ask (default): alert, or prompt on a terminal ---------------------------------

def _drift_setup(mgr, host, monkeypatch):
    _write(mgr, "base", {"bluetooth": False})
    host.state.update(bluetooth=True)
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [{"setting": "settings.bluetooth", "section": "settings"}])


def test_default_watch_only_alerts_without_a_terminal(mgr, host, monkeypatch, capsys):
    _drift_setup(mgr, host, monkeypatch)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("no prompt without a terminal"))
    _cycles(monkeypatch, mgr, 3)
    mgr.watch("base", interval=60)
    out = capsys.readouterr().out
    assert "On drift: ask" in out and "Drift alert: 1 setting(s) differ" in out
    assert out.count("Drift alert") == 1 and "Still drifting" in out  # alerted once per episode
    assert host.mutations() == [] and _snapshot_names(mgr) == ["base"]


def test_ask_on_a_terminal_restores_only_after_the_user_agrees(mgr, host, monkeypatch, capsys):
    _drift_setup(mgr, host, monkeypatch)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    answers = iter(["n"])
    monkeypatch.setattr("builtins.input", lambda *a: next(answers))
    _cycles(monkeypatch, mgr, 2)
    mgr.watch("base", interval=60, on_drift="ask")
    assert "Not restoring; still watching" in capsys.readouterr().out
    assert host.mutations() == [] and _snapshot_names(mgr) == ["base"]


def test_ask_yes_goes_through_the_approval_gate_with_one_pre_restore_snapshot(mgr, host, monkeypatch):
    _drift_setup(mgr, host, monkeypatch)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    gated = []
    monkeypatch.setattr("sudolens.main.approval_gate", lambda raw, **kw: (gated.append(kw), True)[1])
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    _cycles(monkeypatch, mgr, 3)
    mgr.watch("base", interval=60, on_drift="ask")
    assert len(gated) == 1 and gated[0]["control_id"] == "snapshot.restore" and gated[0]["risk_class"] == "confirm"
    assert host.state["bluetooth"] is False and len(_pre_restore(mgr)) == 1


def test_ask_with_nothing_restorable_only_alerts(mgr, host, monkeypatch, capsys):
    _write(mgr, "base", {"filevault": True})
    host.state.update(filevault=False)
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [{"setting": "settings.filevault", "section": "settings"}])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("nothing to offer"))
    _cycles(monkeypatch, mgr, 1)
    mgr.watch("base", interval=60)
    assert "nothing here can be restored" in capsys.readouterr().out
    assert _snapshot_names(mgr) == ["base"]


def test_watch_never_snapshots_when_nothing_drifts(mgr, host, monkeypatch):
    _write(mgr, "base", {"bluetooth": False})
    monkeypatch.setattr(mgr, "diff", lambda name, **k: [])
    _cycles(monkeypatch, mgr, 4)
    mgr.watch("base", interval=60, on_drift="restore")
    assert _snapshot_names(mgr) == ["base"]


def test_drift_policy_validation():
    pol = SnapshotManager.drift_policy
    assert pol() == "ask" and pol(on_drift="restore") == "restore" and pol(auto_restore=True) == "restore"
    assert pol(auto_restore=True, on_drift="restore") == "restore"
    with pytest.raises(ValueError):
        pol(auto_restore=True, on_drift="ask")
    with pytest.raises(ValueError):
        pol(on_drift="nuke")


def test_symlinked_pid_file_is_refused_not_a_crash(mgr, tmp_path, monkeypatch, capsys):
    from sudolens.state import snapshot_watch_pid_file

    target = tmp_path / "elsewhere"
    target.write_text("keep")
    pid = snapshot_watch_pid_file()
    pid.symlink_to(target)
    assert mgr._claim_pid_file(str(pid)) is None
    _write(mgr, "base", {"bluetooth": True})
    mgr.watch("base", interval=60)  # returns instead of raising
    assert "pid file is unusable" in capsys.readouterr().out and target.read_text() == "keep"


def test_snapshot_chmod_never_follows_a_symlink(mgr, tmp_path):
    outside = tmp_path / "o.json"
    outside.write_text("{}")
    outside.chmod(0o644)
    os.symlink(outside, os.path.join(mgr.SNAPSHOT_DIR, "l.json"))
    SnapshotManager()
    assert _mode(outside) == 0o644


def test_claim_pid_file_refuses_hard_links_and_non_regular_files(mgr, tmp_path):
    target = tmp_path / "precious"
    target.write_text("keep me")
    linked = tmp_path / "w.pid"
    os.link(target, linked)  # a second name for a file that is not ours
    assert mgr._claim_pid_file(str(linked)) is None
    assert target.read_text() == "keep me"
    fifo = tmp_path / "w.fifo"
    os.mkfifo(fifo)
    assert mgr._claim_pid_file(str(fifo)) is None
    ok = tmp_path / "ok.pid"
    fd = mgr._claim_pid_file(str(ok))
    assert fd is not None
    os.close(fd)


def test_health_pidfile_state_refuses_hard_links(tmp_path):
    from sudolens import health_jobs

    real = tmp_path / "a.pid"
    real.write_text(str(os.getpid()))
    link = tmp_path / "b.pid"
    os.link(real, link)
    with pytest.raises(ValueError):
        health_jobs.pidfile_state(str(link))
