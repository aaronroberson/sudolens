"""Snapshot hardening: names, private files, argv-only networksetup, safe restore and watch (all stubbed)."""
from __future__ import annotations

import json
import os
import stat
import subprocess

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

    monkeypatch.setattr(snap.time, "sleep", fake_sleep)
    _write(mgr, "base", {"bluetooth": True})
    mgr.watch("base", **kw)
    return restores, slept


def test_watch_clamps_interval_to_30s(mgr, monkeypatch):
    _, slept = _run_watch(mgr, monkeypatch, [], interval=1)
    assert slept == [30]


def test_watch_restores_only_on_settings_drift(mgr, monkeypatch):
    other = [{"setting": "dns.x", "section": "dns"}]
    restores, _ = _run_watch(mgr, monkeypatch, other, interval=60, auto_restore=True)
    assert restores == []
    drift = [{"setting": "settings.bluetooth", "section": "settings"}]
    restores, _ = _run_watch(mgr, monkeypatch, drift, interval=60, auto_restore=True)
    assert restores == [{"allow_elevation": False}]


def test_watch_pid_file_is_exclusive_and_cleaned(mgr, monkeypatch, tmp_path):
    from sudolens.state import snapshot_watch_pid_file

    pid = snapshot_watch_pid_file()
    pid.write_text(str(os.getpid()))  # a live watcher
    restores, slept = _run_watch(mgr, monkeypatch, [], interval=60)
    assert slept == [] and pid.read_text() == str(os.getpid())  # refused, file untouched
    pid.write_text("999999999")  # stale
    _run_watch(mgr, monkeypatch, [], interval=60)
    assert not pid.exists()


def test_claim_pid_file_is_private_and_o_excl(mgr, tmp_path):
    path = str(tmp_path / "w.pid")
    assert mgr._claim_pid_file(path) is True
    assert _mode(path) == 0o600
    assert mgr._claim_pid_file(path) is False  # we are alive and hold it
