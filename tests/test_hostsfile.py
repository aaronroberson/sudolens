"""hosts file parsing and the sudolens-managed block; writes use a stubbed privileged runner."""
import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import hostsfile, privilege  # noqa: E402

BASE = "##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1 localhost # loop\n"


def test_parse_lists_entries_and_comments():
    rules = hostsfile.parse_hosts(BASE)
    assert [r["address"] for r in rules] == ["127.0.0.1", "255.255.255.255", "::1"]
    assert rules[2]["hostnames"] == ["localhost"] and rules[2]["comment"] == "loop"
    assert not any(r["managed"] for r in rules)


def test_block_adds_a_marked_block_and_keeps_the_rest():
    out = hostsfile.with_blocked(BASE, ["Ads.Example.com", "track.example.org"])
    assert out.startswith(BASE.rstrip("\n"))
    assert "0.0.0.0 ads.example.com" in out and "0.0.0.0 track.example.org" in out
    assert hostsfile.managed_domains(out) == ["ads.example.com", "track.example.org"]
    assert [r["managed"] for r in hostsfile.parse_hosts(out)] == [False, False, False, True, True]


def test_block_merges_with_existing_block_without_duplicates():
    once = hostsfile.with_blocked(BASE, ["a.example.com"])
    twice = hostsfile.with_blocked(once, ["b.example.com", "a.example.com"])
    assert hostsfile.managed_domains(twice) == ["a.example.com", "b.example.com"]
    assert twice.count("0.0.0.0 a.example.com") == 1


def test_reset_removes_only_the_block():
    out = hostsfile.with_blocked(BASE, ["a.example.com"])
    assert hostsfile.without_block(out) == BASE
    assert hostsfile.without_block(BASE) == BASE


@pytest.mark.parametrize("bad", ["", "localhost", "10.0.0.1", "*.example.com", "a b.com", "exa_mple.com", "-x.com", "x" * 64 + ".com", "single"])
def test_invalid_domains_are_rejected(bad):
    with pytest.raises(hostsfile.HostsError):
        hostsfile.validate_domain(bad)


def test_unbalanced_markers_refuse_to_edit():
    broken = BASE + hostsfile.MARK_BEGIN + "\n0.0.0.0 a.example.com\n"
    with pytest.raises(hostsfile.HostsError):
        hostsfile.with_blocked(broken, ["b.example.com"])


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    monkeypatch.setattr(privilege, "_broker", privilege.PrivilegeBroker(tmp_path / "ledger.jsonl"))
    return tmp_path


def test_writable_file_is_written_directly_after_a_backup(home):
    path = home / "hosts"
    path.write_text(BASE)
    new = hostsfile.with_blocked(BASE, ["a.example.com"])
    ok, message = hostsfile.write_hosts(str(path), new, runner=lambda argv: pytest.fail("must not elevate"))
    assert ok and path.read_text() == new and "backup" in message
    backups = list((home / "sudolens").rglob("hosts-*"))
    assert backups and backups[0].read_text() == BASE


def test_unwritable_file_goes_through_the_privileged_runner(home, monkeypatch):
    path = home / "hosts"
    path.write_text(BASE)
    monkeypatch.setattr(os, "access", lambda p, mode: False)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(privilege, "trusted_binary", lambda p: (True, ""))  # os.access is faked above
    monkeypatch.setattr(hostsfile, "PRIVILEGED_PATHS", (os.path.realpath(path),))  # stands in for /etc/hosts
    seen = []
    ok, _ = hostsfile.write_hosts(str(path), "NEW\n", runner=lambda argv: seen.append(argv) or (0, "", ""))
    assert ok and len(seen) == 1
    argv = seen[0][len(privilege.CLEAN_ENV):]
    assert argv[:4] == ["/bin/sh", "-c", hostsfile.INSTALL_SCRIPT, "sudolens-hosts-install"]
    assert argv[5] == hostsfile.sha256_text("NEW\n") and argv[6] == "/etc/hosts"
    assert not Path(argv[4]).exists()  # the private staging folder is removed afterwards
    assert path.read_text() == BASE  # the stub installed nothing


def test_failed_elevation_is_a_failure_with_the_reason(home, monkeypatch):
    path = home / "hosts"
    path.write_text(BASE)
    monkeypatch.setattr(os, "access", lambda p, mode: False)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(privilege, "trusted_binary", lambda p: (True, ""))  # os.access is faked above
    monkeypatch.setattr(hostsfile, "PRIVILEGED_PATHS", (os.path.realpath(path),))
    ok, message = hostsfile.write_hosts(str(path), "NEW\n", runner=lambda argv: (1, "", "User canceled."))
    assert not ok and "canceled" in message


def test_privileged_writes_only_touch_etc_hosts(home, monkeypatch):
    path = home / "hosts"
    path.write_text(BASE)
    monkeypatch.setattr(os, "access", lambda p, mode: False)
    ok, message = hostsfile.write_hosts(str(path), "NEW\n", runner=lambda argv: pytest.fail("must not elevate"))
    assert not ok and "only used for /etc/hosts" in message


def test_the_install_script_checks_the_hash_and_destination_as_root():
    script = hostsfile.INSTALL_SCRIPT
    assert '[ "$3" = /etc/hosts ]' in script and '[ ! -L "$1" ]' in script
    assert script.index("shasum") < script.index("install -S -m 644")  # hash the root-owned copy, then install atomically
    assert '[ ! -L "$3" ]' in script and '[ -f "$1" ]' in script and "/bin/cat -- " in script


def test_staging_folder_is_private_and_backups_are_0600_with_unique_names(home, monkeypatch):
    path = home / "hosts"
    path.write_text(BASE)
    for text in ("one\n", "two\n"):
        assert hostsfile.write_hosts(str(path), text)[0]
    backups = hostsfile.list_backups()
    assert len(backups) == 2 and len({b.name for b in backups}) == 2
    assert all(oct(b.stat().st_mode & 0o777) == "0o600" for b in backups)
    assert oct(backups[0].parent.stat().st_mode & 0o777) == "0o700"


def test_restore_picks_only_backups_inside_the_backups_folder(home):
    path = home / "hosts"
    path.write_text(BASE)
    hostsfile.write_hosts(str(path), "changed\n")
    newest = hostsfile.resolve_backup(None)
    assert newest.read_text() == BASE
    with pytest.raises(hostsfile.HostsError):
        hostsfile.resolve_backup("../../etc/hosts")
    outside = home / "hosts-evil"
    outside.write_text("x")
    with pytest.raises(hostsfile.HostsError):
        hostsfile.resolve_backup(str(outside))


def test_trailing_newline_is_not_part_of_a_valid_domain():
    with pytest.raises(hostsfile.HostsError):
        hostsfile.validate_domain("evil.example\nfoo")
    with pytest.raises(hostsfile.HostsError):
        hostsfile.validate_domain("evil.example\n127.0.0.1 bank.com")


def test_legacy_managed_block_marker_is_still_recognised_and_removable():
    legacy = BASE + "# BEGIN msp managed block (network hosts block); remove with: msp network hosts reset\n0.0.0.0 old.example.com\n# END msp managed block\n"
    assert hostsfile.managed_domains(legacy) == ["old.example.com"]
    assert hostsfile.without_block(legacy) == BASE
    updated = hostsfile.with_blocked(legacy, ["new.example.com"])
    assert "msp managed block" not in updated
    assert hostsfile.managed_domains(updated) == ["new.example.com", "old.example.com"]
