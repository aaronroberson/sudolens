#!/usr/bin/env python3
"""Sharing mutations use the real `sharing` flags, report failures, and honor dry-run.

macOS `sharing`: -e/-r take the share NAME; guest off is `-g 000` (bare -g enables);
a share is created with `-a <path>`. Nothing here runs a privileged command.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import privilege  # noqa: E402
from sudolens.sharing import SharingManager  # noqa: E402

SHARE = {"name": "Public", "path": "/Users/x/Public", "guest_access": "1"}


def _manager(shares, ok=True, output="", monkeypatch=None):
    m = SharingManager()
    m.calls = []
    m.list_share_points = lambda: shares
    m.approvals = []
    m._approve = lambda yes, control_id, target, prompt: m.approvals.append((yes, control_id, target)) or True

    def run_privileged(argv, *, control_id, **_):
        m.calls.append((list(argv), control_id))
        return (0 if ok else 1), "", output
    privilege.run_privileged = run_privileged
    return m


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _restore_door():
    original = privilege.run_privileged
    yield
    privilege.run_privileged = original


def test_disable_guest_uses_name_and_000():
    m = _manager([SHARE])
    assert m.disable_guest_access() is True
    assert m.calls == [(["/usr/sbin/sharing", "-e", "Public", "-g", "000"], "sharing.mutate")]


def test_disable_guest_failure_is_reported(capsys):
    m = _manager([SHARE], ok=False, output="denied")
    assert m.disable_guest_access() is False
    out = capsys.readouterr().out
    assert "Failed" in out and "denied" in out and "Guest disabled" not in out


def test_dry_run_runs_nothing(capsys):
    m = _manager([SHARE])
    assert m.disable_guest_access(dry_run=True) is True
    assert m.calls == []
    assert "Would run as administrator: /usr/sbin/sharing -e Public -g 000" in capsys.readouterr().out


def test_no_guest_shares_says_so(capsys):
    m = _manager([{**SHARE, "guest_access": "0"}])
    assert m.disable_guest_access() is True
    assert "No shares have guest access" in capsys.readouterr().out


def test_disable_share_removes_by_name():
    m = _manager([SHARE])
    assert m.disable_share("public") is True
    assert m.calls == [(["/usr/sbin/sharing", "-r", "Public"], "sharing.mutate")]


def test_enable_share_uses_add_and_never_a_shell_string(tmp_path):
    path = tmp_path / "it's here"
    path.mkdir()
    m = _manager([])
    assert m.enable_share(str(path)) is True
    argv, control_id = m.calls[0]
    assert argv[:3] == ["/usr/sbin/sharing", "-a", os.path.realpath(path)] and argv[-2:] == ["-g", "000"] and control_id == "sharing.mutate"


def test_cli_grammar_and_old_names_removed():
    import pytest
    from sudolens.sharing import build_parser
    p = build_parser()
    assert p.parse_args(["disable", "guest", "--dry-run"]).dry_run is True
    assert p.parse_args(["disable", "all"]).target == "all"
    assert p.parse_args(["remove", "Public"]).name == "Public"
    for old in (["disable-guest"], ["stop-all"], ["enable", "/tmp"]):
        with pytest.raises(SystemExit):
            p.parse_args(old)


def test_add_resolves_the_path_and_binds_the_approval_to_it(tmp_path, monkeypatch):
    real = tmp_path / "real dir"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    monkeypatch.chdir(tmp_path)
    m = _manager([])
    assert m.enable_share("link", name="Docs", guest=False, yes="tok") is True   # a relative path, through a symlink
    argv, _ = m.calls[0]
    assert argv[2] == os.path.realpath(real) and os.path.isabs(argv[2])
    from sudolens.sharing import approval_target
    assert m.approvals == [("tok", "sharing.add", approval_target("add", os.path.realpath(real), "Docs", False))]


def test_add_refuses_a_name_that_could_be_an_option_and_asks_before_anything_else(tmp_path):
    folder = tmp_path / "-rf"
    folder.mkdir()
    m = _manager([])
    assert m.enable_share(str(folder)) is False and m.calls == []        # name defaults to "-rf"
    assert m.enable_share(str(folder), name="--evil") is False and m.calls == []


def test_unapproved_add_and_disable_all_change_nothing(tmp_path, capsys):
    folder = tmp_path / "ok"
    folder.mkdir()
    m = _manager([SHARE])
    m._approve = lambda *a: False
    assert m.enable_share(str(folder)) is False and m.disable_all_sharing() is False and m.calls == []
    assert m.disable_all_sharing(dry_run=True) is True  # a dry run never asks


def test_disable_all_binds_the_approval_to_its_own_target():
    m = _manager([])
    assert m.disable_all_sharing() is True
    assert m.approvals[0][1:] == ("sharing.disable.all", "sharing disable all")
