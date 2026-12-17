"""One-time migrations from the tool's earlier name. Stubs and temp dirs only; the real host is never touched."""
import json
from types import SimpleNamespace

import pytest

from sudolens import ai, state


def _populate(old):
    (old / "scans").mkdir(parents=True)
    (old / "scans" / "latest.json").write_text('{"v": "old"}')
    (old / "settings.json").write_text('{"a": 1}')
    (old / "snapshot_watch.pid").write_text("123")


def test_state_migration_copies_without_deleting_or_overwriting(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    _populate(old)
    new.mkdir()
    (new / "settings.json").write_text('{"a": "keep-me"}')
    assert state.migrate_legacy_home(legacy=old, target=new) == "migrated"
    assert (new / "scans" / "latest.json").read_text() == '{"v": "old"}'
    assert (new / "settings.json").read_text() == '{"a": "keep-me"}'  # never overwritten
    assert not (new / "snapshot_watch.pid").exists()  # stale runtime files are not carried over
    assert (old / "scans" / "latest.json").exists() and (old / "settings.json").exists()  # old dir untouched
    assert json.loads((new / ".migrated_from_msp.json").read_text())["copied"] == 1


def test_state_migration_runs_once(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    _populate(old)
    assert state.migrate_legacy_home(legacy=old, target=new) == "migrated"
    (new / "scans" / "latest.json").unlink()
    assert state.migrate_legacy_home(legacy=old, target=new) == "already"
    assert not (new / "scans" / "latest.json").exists()


def test_state_migration_does_nothing_without_an_old_dir_and_never_follows_links(tmp_path):
    assert state.migrate_legacy_home(legacy=tmp_path / "missing", target=tmp_path / "new") == "skipped"
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    secret = tmp_path / "outside.txt"
    secret.write_text("x")
    (old / "link").symlink_to(secret)
    assert state.migrate_legacy_home(legacy=old, target=new) == "migrated"
    assert not (new / "link").exists()


def test_default_migration_is_skipped_under_overrides(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    assert state.migrate_legacy_home() == "skipped"
    monkeypatch.delenv("SUDOLENS_HOME")
    monkeypatch.setenv("SUDOLENS_NO_MIGRATE", "1")
    assert state.migrate_legacy_home() == "skipped"


@pytest.fixture
def stubs(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SUDOLENS_NO_MIGRATE")
    calls, saved = [], []

    def run(argv, **kw):
        calls.append(argv)
        found = argv[3] == "msp-openai"
        return SimpleNamespace(returncode=0 if found else 44, stdout="old-key\n" if found else "")

    def save(provider, key):
        saved.append((provider, key))
        return True

    return calls, saved, run, save


def test_keychain_migration_reads_old_service_writes_new_and_leaves_old(stubs):
    calls, saved, run, save = stubs
    assert ai.migrate_legacy_keychain_key("openai", run=run, save=save) == "old-key"
    assert saved == [("openai", "old-key")]
    assert all(argv[1] == "find-generic-password" for argv in calls)  # read-only: the old item is never deleted
    assert ai.migrate_legacy_keychain_key("openai", run=run, save=save) is None  # checked once
    assert len(calls) == 1


def test_keychain_migration_records_a_miss_and_retries_after_a_failed_save(stubs):
    calls, saved, run, save = stubs
    assert ai.migrate_legacy_keychain_key("anthropic", run=run, save=save) is None
    assert ai.migrate_legacy_keychain_key("anthropic", run=run, save=save) is None
    assert len(calls) == 1
    assert ai.migrate_legacy_keychain_key("openai", run=run, save=lambda p, k: False) == "old-key"
    assert ai.migrate_legacy_keychain_key("openai", run=run, save=save) == "old-key"  # failed save is retried


def test_keychain_migration_honours_opt_out(stubs, monkeypatch):
    calls, saved, run, save = stubs
    monkeypatch.setenv("SUDOLENS_NO_MIGRATE", "1")
    assert ai.migrate_legacy_keychain_key("openai", run=run, save=save) is None
    assert calls == []


def test_executor_reports_a_failing_step_instead_of_raising(tmp_path, monkeypatch):
    """Regression: a failed step used to raise NameError (undefined step_id and checkpoint)."""
    from sudolens import executor

    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    monkeypatch.setattr(executor, "execute_step", lambda step, gate=None: (False, "boom", 1))
    result = executor.run_workflow({"id": "wf", "steps": [{"id": "s1", "command": ["true"], "checkpoint": True}]})
    assert result["status"] == "failed" and "s1" in result["error"]
