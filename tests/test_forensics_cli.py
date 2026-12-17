"""Forensics CLI: typed outputs, committed fixtures, and the safety rules of `clean`.

Every test builds its own throwaway volume under ``tmp_path`` (see
``forensics_volume.py``). HOME and SUDOLENS_HOME point into ``tmp_path`` so the Trash,
the approval ledger and the cleanup ledger never touch the real ones.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import forensics_fixtures  # noqa: E402
import forensics_volume as fv  # noqa: E402

from sudolens import forensics, forensics_clean as fc  # noqa: E402
from sudolens import main as main_module  # noqa: E402
from sudolens.gate import Gate  # noqa: E402
from sudolens.schemas import validate_output  # noqa: E402
from sudolens.tui_manifest import load_commands  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures" / "cli"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    return home


@pytest.fixture
def volume(tmp_path, home):
    return fv.build_volume(tmp_path, time.time())


def run_cli(monkeypatch, capsys, *argv):
    """Run `sudolens ...` in-process; returns (exit code, stdout, stderr)."""
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    try:
        main_module.main()
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    out = capsys.readouterr()
    return code, out.out, out.err


def token(control_id="forensics.clean", target="forensics clean"):
    return Gate().approve(control_id, target, risk="dangerous")["token"]


def plan_token(volume, types=fc.DEFAULT_TYPES, permanent=False, older_than=None):
    """An approval token bound to the exact plan a preview of ``volume`` shows."""
    root = str(Path(volume).resolve())
    plan, _ = fc.plan_cleanup(root, types, older_than, disposal="permanent" if permanent else "trash")
    target = fc.gate_target(root, fc.plan_hash(root, plan, "permanent" if permanent else "trash"))
    return Gate().approve("forensics.clean", target, risk="dangerous")["token"]


@pytest.fixture(autouse=True)
def volumes_are_mount_points(monkeypatch):
    """Temp folders are not mount points; Spotlight stores are only cleaned at one."""
    monkeypatch.setattr(fc, "is_mount_point", lambda _p: True)


def names(directory):
    return sorted(p.name for p in Path(directory).iterdir())


# --------------------------------------------------------------- committed fixtures


def test_committed_fixtures_match_the_synthetic_volume(tmp_path):
    payloads = forensics_fixtures.build_fixture_payloads(tmp_path)
    assert set(payloads) == {"forensics.scan", "forensics.inspect", "forensics.correlate",
                             "forensics.spotlight", "forensics.artifacts", "forensics.clean",
                             "fswatch.recent", "fswatch.new", "fswatch.audit", "fswatch.diff"}
    for fixture_id, payload in payloads.items():
        assert json.loads((FIXTURES / f"{fixture_id}.json").read_text()) == payload, fixture_id


def test_fixtures_hold_no_host_paths():
    for path in [*FIXTURES.glob("forensics.*.json"), *FIXTURES.glob("fswatch.*.json")]:
        text = path.read_text()
        for leak in (str(Path.home()), "/private/", "/var/folders", "/tmp/", "/Users/"):
            assert leak not in text, f"{path.name} mentions {leak}"


@pytest.mark.parametrize("command_id", [
    "forensics.scan", "forensics.inspect", "forensics.correlate", "forensics.spotlight",
    "forensics.artifacts", "forensics.clean", "fswatch.recent", "fswatch.new", "fswatch.audit",
    "fswatch.diff"])
def test_forensics_commands_have_typed_verified_contracts(command_id):
    from sudolens.tui_manifest import command_envelope
    command = load_commands()[command_id]
    assert "Unverified" not in command.emits
    envelope, status = command_envelope(command, FIXTURES)
    assert status == "verified", f"{command_id}: {status}"


def test_every_scan_row_validates_as_an_appledouble_file(tmp_path):
    payload = forensics_fixtures.build_fixture_payloads(tmp_path)["forensics.scan"]["json"]
    envelope = validate_output(payload, "Collection[AppleDoubleFile]", encoding="wrapped", data_key="files")
    rows = {Path(row.path).name: row for row in envelope.data}
    assert rows["._clip.avi"].valid and rows["._clip.avi"].xattr_names == [
        "com.apple.quarantine", "com.apple.provenance"]
    assert not rows["._readme.txt"].valid
    assert rows["._gone.avi"].data_file_exists is False


# ------------------------------------------------------------------ read commands


def test_scan_finds_sidecars_and_ignores_index_folders(volume):
    (volume / ".Spotlight-V100" / "._index").write_bytes(fv.appledouble({"com.apple.quarantine": fv.QUARANTINE}))
    result = forensics.ForensicScanner.scan(volume)
    found = {Path(f["path"]).name for f in result["files"]}
    assert found == {"._clip.avi", "._gone.avi", "._readme.txt"}
    assert result["appledouble_count"] == 3 and result["access_errors"] == []
    quarantine = next(f for f in result["files"] if f["path"].endswith("._clip.avi"))["parsed_xattrs"]["quarantine"]
    assert quarantine["agent_app"] == "ExampleApp"


def test_scan_does_not_follow_symlinks(volume, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "._secret").write_bytes(fv.appledouble({"com.apple.quarantine": fv.QUARANTINE}))
    (volume / "link").symlink_to(outside, target_is_directory=True)
    result = forensics.ForensicScanner.scan(volume)
    assert all("outside" not in f["path"] for f in result["files"])


def test_missing_volume_is_reported_not_swallowed(monkeypatch, capsys, tmp_path, home):
    missing = tmp_path / "NOT MOUNTED"
    for sub in (("audit", "volume"), ("show", "spotlight"), ("check", "correlation")):
        code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", *sub, str(missing))
        data = json.loads(out)
        assert code == 1, sub
        assert data["access_errors"][0]["kind"] == "volume-unavailable", sub
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "show", "file", str(missing / "x"))
    assert code == 1 and json.loads(out)["exists"] is False


def test_unreadable_volume_is_reported_as_a_full_disk_access_problem(volume, monkeypatch):
    def deny(_path):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(forensics.os, "scandir", deny)
    problem = forensics.check_volume(volume)
    assert problem["kind"] == "permission-denied" and "Full Disk Access" in problem["message"]


def test_correlate_reports_unreadable_host_sources(volume, monkeypatch, home):
    sfl = home / "Library" / "Application Support" / "com.apple.sharedfilelist"
    sfl.mkdir(parents=True)
    (sfl / "a.sfl3").write_bytes(b"x")
    real_read = Path.read_bytes

    def read_bytes(self):
        if self.name == "a.sfl3":
            raise PermissionError(1, "Operation not permitted")
        return real_read(self)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(forensics, "INSTALL_HISTORY_PATH", home / "missing.plist")
    report = forensics.HostCorrelator.correlate(volume)
    assert report["score"] == "NO_LOCAL_CORRELATION"
    assert [e["kind"] for e in report["access_errors"]] == ["permission-denied"]


def test_inspect_covers_sidecar_and_data_file(volume, monkeypatch):
    monkeypatch.setattr(forensics.ExifToolInspector, "available", staticmethod(lambda: False))
    sidecar = forensics.inspect_file(volume / "VIDEO" / "._clip.avi")
    assert sidecar["kind"] == "appledouble" and sidecar["valid"]
    assert sidecar["paired_data_file"].endswith("clip.avi")
    data = forensics.inspect_file(volume / "VIDEO" / "clip.avi")
    assert data["kind"] == "file" and data["appledouble_sidecar"]["valid"]
    assert data["exiftool_available"] is False


def test_spotlight_reads_the_volume_configuration(volume):
    info = forensics.SpotlightInspector.inspect(volume)
    assert info["spotlight_configured"] and info["creation_version"] == "99A111"
    assert info["fsevents_uuid"] == "FFFFFFFF-0000-1111-2222-333333333333"


# ----------------------------------------------------------- clean: safety rules


@pytest.mark.parametrize("target", ["/", "/System", "/usr", "/Users", "/Library", "/Applications",
                                    "/private", "/etc", "/var", "/Volumes", "/System/Library"])
def test_protected_roots_are_refused_in_every_mode(monkeypatch, capsys, target):
    for extra in ([], ["--apply", "--confirm", target]):
        code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", target, *extra)
        assert code == 2 and "refusing to clean" in err, (target, extra)


def test_home_and_other_user_homes_are_refused(monkeypatch, capsys, home):
    for target in (str(home), "~", "/Users/someone"):
        code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", target)
        assert code == 2 and "Refused" in err, target


def test_a_symlink_to_a_system_folder_is_refused(monkeypatch, capsys, tmp_path, home):
    link = tmp_path / "Macintosh HD"
    link.symlink_to("/", target_is_directory=True)
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(link))
    assert code == 2 and "protected" in err


def test_missing_and_non_directory_targets_are_refused(monkeypatch, capsys, volume, tmp_path):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(tmp_path / "gone"))
    assert code == 2 and "does not exist" in err
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume / "notes" / "readme.txt"))
    assert code == 2 and "not a directory" in err


def test_default_is_a_dry_run_that_changes_nothing(monkeypatch, capsys, volume):
    before = sorted(str(p) for p in volume.rglob("*"))
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume))
    result = json.loads(out)
    assert code == 0 and result["dry_run"] is True and result["outcomes"] == []
    assert {Path(c["path"]).name for c in result["candidates"]} == {"._gone.avi", ".DS_Store"}
    assert sorted(str(p) for p in volume.rglob("*")) == before


def test_preview_text_shows_what_would_be_removed_and_how_to_apply(monkeypatch, capsys, volume):
    code, out, _ = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume))
    assert code == 0
    assert "._gone.avi" in out and ".DS_Store" in out and "Preview" in out and "--confirm" in out


def test_paired_sidecars_and_data_files_are_never_candidates(volume):
    candidates, _ = fc.plan_cleanup(str(volume.resolve()), fc.ARTIFACT_TYPES[:3])
    paths = {Path(c["path"]).name for c in candidates}
    assert "._clip.avi" not in paths and "._readme.txt" not in paths and "clip.avi" not in paths


def test_apply_without_confirm_or_with_the_wrong_confirm_is_refused(monkeypatch, capsys, volume, tmp_path):
    for confirm in ([], ["--confirm", str(volume.parent)], ["--confirm", str(volume / "VIDEO")]):
        code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply", *confirm)
        assert code == 2 and "--confirm" in err
    assert (volume / "VIDEO" / "._gone.avi").exists()


def test_apply_without_approval_changes_nothing(monkeypatch, capsys, volume):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    code, out, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume),
                             "--apply", "--confirm", str(volume))
    assert code == 2 and "approval" in err
    assert (volume / "VIDEO" / "._gone.avi").exists() and (volume / "VIDEO" / ".DS_Store").exists()


def test_a_token_for_another_action_does_not_authorize_clean(monkeypatch, capsys, volume):
    wrong = token("terminal.apply", "terminal apply")
    code, out, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume),
                             "--apply", "--confirm", str(volume), "--yes", wrong)
    assert code == 2 and "approval was not granted" in err
    assert (volume / "VIDEO" / "._gone.avi").exists()


def test_apply_moves_artifacts_to_the_trash_and_records_them(monkeypatch, capsys, volume, home, tmp_path):
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume),
                           "--apply", "--confirm", str(volume), "--yes", plan_token(volume))
    result = json.loads(out)
    assert code == 0 and result["dry_run"] is False and result["failed"] == 0
    assert {o["status"] for o in result["outcomes"]} == {"trashed"}
    assert not (volume / "VIDEO" / "._gone.avi").exists() and not (volume / "VIDEO" / ".DS_Store").exists()
    # untouched: paired sidecar, data files, index folders
    assert (volume / "VIDEO" / "._clip.avi").exists() and (volume / "VIDEO" / "clip.avi").exists()
    assert (volume / ".Spotlight-V100").exists()
    assert names(home / ".Trash") == sorted(["._gone.avi", ".DS_Store"])
    ledger = [json.loads(line) for line in fc.ledger_file().read_text().splitlines()]
    assert {Path(e["path"]).name for e in ledger} == {"._gone.avi", ".DS_Store"}
    assert all(e["status"] == "trashed" and e["destination"] for e in ledger)


def test_confirm_may_repeat_the_target_as_typed(monkeypatch, capsys, volume, tmp_path):
    relative = os.path.relpath(volume, Path.cwd())
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", relative,
                           "--apply", "--confirm", relative, "--yes", plan_token(volume))
    assert code == 0 and json.loads(out)["dry_run"] is False


def test_permanent_removal_is_explicit_and_only_with_apply(monkeypatch, capsys, volume, home):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--permanent")
    assert code == 2 and "--permanent" in err
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--permanent", "--yes", plan_token(volume, permanent=True))
    result = json.loads(out)
    assert code == 0 and {o["status"] for o in result["outcomes"]} == {"deleted"}
    assert not (volume / "VIDEO" / "._gone.avi").exists()
    assert not (home / ".Trash").exists()


def test_apply_and_dry_run_contradict(monkeypatch, capsys, volume):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply", "--dry-run",
                           "--confirm", str(volume))
    assert code == 2 and "contradict" in err


def test_old_force_flag_is_gone(monkeypatch, capsys, volume):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--force")
    assert code == 2 and "unrecognized arguments: --force" in err
    assert (volume / "VIDEO" / "._gone.avi").exists()


def test_older_than_filters_by_age(volume):
    root = str(volume.resolve())
    old, _ = fc.plan_cleanup(root, fc.DEFAULT_TYPES, 30)
    assert {Path(c["path"]).name for c in old} == {"._gone.avi"}
    assert fc.plan_cleanup(root, fc.DEFAULT_TYPES, 90)[0] == []


def test_type_selection_and_spotlight_store(volume):
    root = str(volume.resolve())
    spot, _ = fc.plan_cleanup(root, ["spotlight"])
    assert [Path(c["path"]).name for c in spot] == [".Spotlight-V100"]
    assert spot[0]["size_bytes"] > 0 and spot[0]["action"] == "trash" and spot[0]["reversible"]
    only_ds, _ = fc.plan_cleanup(root, ["ds-store"])
    assert [c["kind"] for c in only_ds] == ["ds-store"]


def test_spotlight_store_moves_to_the_trash_as_a_folder(volume, tmp_path):
    root = str(volume.resolve())
    plan, _ = fc.plan_cleanup(root, ["spotlight"])
    trash = tmp_path / "trash"
    outcomes = fc.apply_cleanup(root, plan, trash_dir=trash)
    assert outcomes[0]["status"] == "trashed"
    assert (trash / ".Spotlight-V100" / "VolumeConfiguration.plist").exists()
    assert not (volume / ".Spotlight-V100").exists()


def test_xattr_candidates_are_stripped_and_not_reversible(volume):
    root = str(volume.resolve())
    target = os.path.join(root, "notes", "readme.txt")
    plan, _ = fc.plan_cleanup(
        root, ["xattr"],
        xattr_lister=lambda _v: ({target: ["com.apple.lastuseddate#PS"],
                                  os.path.join(root, ".fseventsd", "x"): ["com.apple.lastuseddate#PS"]}, []))
    assert [c["path"] for c in plan] == [target]
    assert plan[0]["action"] == "strip-xattr" and plan[0]["reversible"] is False
    removed = []
    outcomes = fc.apply_cleanup(root, plan, xattr_remover=lambda p, n: (removed.append((p, n)) or (True, "")))
    assert removed == [(target, "com.apple.lastuseddate#PS")] and outcomes[0]["status"] == "stripped"


def test_xattr_failures_are_reported(volume):
    root = str(volume.resolve())
    target = os.path.join(root, "notes", "readme.txt")
    plan, _ = fc.plan_cleanup(root, ["xattr"], xattr_lister=lambda _v: ({target: ["com.apple.lastuseddate#PS"]}, []))
    outcomes = fc.apply_cleanup(root, plan, xattr_remover=lambda p, n: (False, "Operation not permitted"))
    assert outcomes[0]["status"] == "failed" and "Operation not permitted" in outcomes[0]["message"]


@pytest.mark.skipif(sys.platform != "darwin", reason="uses the macOS xattr tool")
def test_real_xattr_roundtrip_on_a_temp_file(volume):
    root = str(volume.resolve())
    target = volume / "notes" / "readme.txt"
    subprocess.run(["xattr", "-w", "com.apple.quarantine", "0081;5f000000;Example;", str(target)], check=True)
    plan, _ = fc.plan_cleanup(root, ["quarantine"])
    assert [Path(c["path"]).name for c in plan if "quarantine" in " ".join(c["xattr_names"])] == ["readme.txt"]
    assert fc.apply_cleanup(root, plan)[0]["status"] in {"stripped", "failed"}
    listed = subprocess.run(["xattr", str(target)], capture_output=True, text=True).stdout
    assert "com.apple.quarantine" not in listed


def test_candidates_are_rechecked_before_acting(volume, tmp_path):
    """A plan can go stale or be tampered with: anything outside the target or a symlink is skipped."""
    root = str(volume.resolve())
    outside = tmp_path / "keep-me.txt"
    outside.write_text("important")
    link = volume / "VIDEO" / "._link"
    link.symlink_to(outside)
    forged = [
        {"path": str(outside), "kind": "ds-store", "action": "trash", "xattr_names": []},
        {"path": str(link), "kind": "appledouble", "action": "trash", "xattr_names": []},
        {"path": os.path.join(root, "VIDEO", "._never-existed"), "kind": "appledouble", "action": "trash", "xattr_names": []},
    ]
    outcomes = fc.apply_cleanup(root, forged, trash_dir=tmp_path / "trash")
    assert [o["status"] for o in outcomes] == ["skipped", "skipped", "skipped"]
    assert outside.read_text() == "important" and link.is_symlink()


def test_symlinks_are_never_candidates(volume, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".DS_Store").write_text("x")
    (volume / "escape").symlink_to(outside, target_is_directory=True)
    (volume / "._dangling").symlink_to(tmp_path / "nowhere")
    plan, _ = fc.plan_cleanup(str(volume.resolve()), fc.DEFAULT_TYPES)
    assert all("outside" not in c["path"] and "dangling" not in c["path"] for c in plan)


def test_trash_name_collisions_do_not_overwrite(volume, tmp_path):
    root = str(volume.resolve())
    trash = tmp_path / "trash"
    trash.mkdir()
    (trash / ".DS_Store").write_text("earlier")
    plan, _ = fc.plan_cleanup(root, ["ds-store"])
    assert fc.apply_cleanup(root, plan, trash_dir=trash)[0]["status"] == "trashed"
    assert (trash / ".DS_Store").read_text() == "earlier" and len(names(trash)) == 2


def test_trash_failure_is_reported_with_a_full_disk_access_hint(volume, monkeypatch, tmp_path):
    root = str(volume.resolve())
    plan, _ = fc.plan_cleanup(root, ["ds-store"])

    def deny(*_a):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(fc.os, "rename", deny)
    outcome = fc.apply_cleanup(root, plan, trash_dir=tmp_path / "trash")[0]
    assert outcome["status"] == "failed" and "Full Disk Access" in outcome["message"]
    assert (volume / "VIDEO" / ".DS_Store").exists()


def test_failed_items_give_a_nonzero_exit(monkeypatch, capsys, volume):
    monkeypatch.setattr(fc.os, "rename", lambda *_a: (_ for _ in ()).throw(OSError(5, "I/O error")))
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes", plan_token(volume))
    result = json.loads(out)
    assert code == 1 and result["failed"] == 2


def test_clean_results_validate_against_the_typed_contract(monkeypatch, capsys, volume):
    _, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume), "--apply",
                        "--confirm", str(volume), "--yes", plan_token(volume))
    envelope = validate_output(json.loads(out), "Item[CleanupResult]", encoding="object")
    assert envelope.data.count == 2 and len(envelope.data.outcomes) == 2


def test_artifacts_lists_candidates_without_changing_anything(monkeypatch, capsys, volume):
    before = sorted(str(p) for p in volume.rglob("*"))
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "list", "artifacts", str(volume), "--older-than", "30")
    data = json.loads(out)
    assert code == 0 and [Path(c["path"]).name for c in data["candidates"]] == ["._gone.avi"]
    assert sorted(str(p) for p in volume.rglob("*")) == before
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "list", "artifacts", "/")
    assert code == 2 and json.loads(out)["access_errors"][0]["kind"] == "refused"


def test_domain_route_reaches_the_same_handler(monkeypatch, capsys, volume):
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "audit", "volume", str(volume))
    assert code == 0 and json.loads(out)["appledouble_count"] == 3


def test_trash_dir_is_on_the_same_filesystem(volume, home):
    assert fc.trash_dir_for(str(volume)) == home / ".Trash"
