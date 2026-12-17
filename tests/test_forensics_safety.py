"""Safety regressions for `forensics clean` and `fswatch`: protected paths, plan-bound approval,
re-checks at apply time, content matching, the quarantine opt-in and honest wording.

All volumes are throwaway folders under ``tmp_path``; HOME and SUDOLENS_HOME point into it.
"""
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import forensics_volume as fv  # noqa: E402

from sudolens import forensics, forensics_clean as fc, fswatch  # noqa: E402
from sudolens import main as main_module  # noqa: E402
from sudolens.gate import Gate  # noqa: E402
from sudolens.tui_manifest import load_commands  # noqa: E402


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    return home


@pytest.fixture
def volume(tmp_path, home, monkeypatch):
    monkeypatch.setattr(fc, "is_mount_point", lambda _p: True)
    return fv.build_volume(tmp_path, time.time())


def run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    try:
        main_module.main()
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    out = capsys.readouterr()
    return code, out.out, out.err


def plan_token(volume, types=fc.DEFAULT_TYPES, permanent=False):
    root = str(Path(volume).resolve())
    disposal = "permanent" if permanent else "trash"
    plan, _ = fc.plan_cleanup(root, types, None, disposal=disposal)
    return Gate().approve("forensics.clean", fc.gate_target(root, fc.plan_hash(root, plan, disposal)),
                          risk="dangerous")["token"]


# ------------------------------------------------------------------ B1: --yes=--dry-run


def test_a_yes_value_of_dry_run_does_not_skip_the_gate(monkeypatch, capsys, volume):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes=--dry-run")
    assert code == 2 and "approval was not granted" in err
    assert (volume / "VIDEO" / "._gone.avi").exists() and (volume / "VIDEO" / ".DS_Store").exists()
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes", "--dry-run")
    assert code == 2 and (volume / "VIDEO" / ".DS_Store").exists()


def test_a_yes_value_of_dry_run_does_not_authorize_a_trace(home):
    calls = []

    class Broker:
        def elevate(self, **kwargs):
            calls.append(kwargs)
            return True, "", 0

    watcher = fswatch.FileWatcher()
    assert watcher.recent(trace=True, yes="--dry-run", broker=Broker(), json_output=True) == []
    assert calls == []
    assert any(e["kind"] == "approval-required" for e in watcher.access_errors)


# ------------------------------------------------------------------ B2: protected paths


@pytest.mark.parametrize("target", [
    "/users", "/USERS", "/Users/", "/SYSTEM/Library", "/system", "/library/Caches", "/LIBRARY",
    "/volumes", "/VOLUMES", "/applications", "/Usr/local", "/ETC", "/private/VAR/folders",
    "/private/var/root", "/private/var/folders", "/System/Volumes/Data", "/system/volumes/data/users",
    "/tmp", "/TMP", "/Users/../System", "/System/../", "//System///Library/", "/Volumes/../Users",
])
def test_protected_locations_are_refused_in_any_letter_case_or_spelling(target):
    resolved, reason = fc.validate_target(target)
    assert resolved is None and reason and "refusing to clean" in reason, target


def test_home_and_its_parents_are_protected_whatever_the_case(home, tmp_path):
    for spelling in (str(home), str(home).upper(), str(home).lower(), str(home) + "/", str(home / "x" / ".."),
                     str(home.parent), str(tmp_path)):
        resolved, reason = fc.validate_target(spelling)
        assert resolved is None and reason, spelling
    (home / "Drive").mkdir()
    assert fc.validate_target(str(home / "Drive"))[0] == str((home / "Drive").resolve())


def test_a_symlink_or_firmlink_style_alias_of_a_protected_folder_is_refused(tmp_path, home):
    (tmp_path / "alias").symlink_to("/System", target_is_directory=True)
    (tmp_path / "usersalias").symlink_to("/Users", target_is_directory=True)
    (tmp_path / "chain").symlink_to(tmp_path / "usersalias", target_is_directory=True)
    for name in ("alias", "usersalias", "chain", "alias/Library", "chain/"):
        assert fc.validate_target(str(tmp_path / name))[0] is None, name


def test_per_user_temp_folders_stay_usable_but_not_their_parent(tmp_path, home):
    work = tmp_path / "vol"
    work.mkdir()
    assert fc.validate_target(str(work))[0] == str(work.resolve())
    assert fc.validate_target("/private/var/folders")[0] is None


# ------------------------------------------------------------------ S1: approval is bound to the plan


def test_a_token_for_one_preview_cannot_apply_a_changed_plan(monkeypatch, capsys, volume):
    token = plan_token(volume)
    (volume / "notes" / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")  # appears after the preview
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes", token)
    assert code == 2 and "does not match" in err
    assert (volume / "notes" / ".DS_Store").exists() and (volume / "VIDEO" / ".DS_Store").exists()


def test_the_constant_manifest_target_no_longer_authorizes_a_cleanup(monkeypatch, capsys, volume):
    token = Gate().approve("forensics.clean", "forensics clean", risk="dangerous")["token"]
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes", token)
    assert code == 2 and "does not match" in err and (volume / "VIDEO" / "._gone.avi").exists()


def test_a_token_is_single_use(monkeypatch, capsys, volume):
    token = plan_token(volume)
    args = ("forensics", "remove", "artifacts", str(volume), "--apply", "--confirm", str(volume), "--yes", token)
    assert run_cli(monkeypatch, capsys, *args)[0] == 0
    (volume / "VIDEO" / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")
    assert run_cli(monkeypatch, capsys, *args)[0] == 2


def test_the_preview_prints_the_plan_id(monkeypatch, capsys, volume):
    _, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume))
    plan = json.loads(out)["plan"]
    assert plan and plan == fc.plan_hash(str(volume.resolve()), fc.plan_cleanup(str(volume.resolve()))[0])
    _, text, _ = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume))
    assert plan in text


def test_manifest_risk_and_code_agree_that_clean_is_dangerous():
    spec = load_commands()["forensics.clean"]
    assert spec.risk == "dangerous" and spec.control_id == "forensics.clean"


def test_a_person_at_a_terminal_must_type_the_target_path(monkeypatch, capsys, volume):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    args = ("forensics", "remove", "artifacts", str(volume), "--apply", "--confirm", str(volume))
    monkeypatch.setattr("builtins.input", lambda *_a: "y")
    code, _, err = run_cli(monkeypatch, capsys, *args)
    assert code == 2 and "did not match" in err and (volume / "VIDEO" / ".DS_Store").exists()
    monkeypatch.setattr("builtins.input", lambda *_a: str(volume.resolve()))
    code, _, _ = run_cli(monkeypatch, capsys, *args)
    assert code == 0 and not (volume / "VIDEO" / ".DS_Store").exists()


def test_json_mode_never_prompts_even_on_a_terminal(monkeypatch, capsys, volume):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def no_prompt(*_a):
        raise AssertionError("must not prompt in --json mode")
    monkeypatch.setattr("builtins.input", no_prompt)
    code, out, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume))
    result = json.loads(out)  # stdout is still one JSON document
    assert code == 2 and "approval" in result["refused"] and (volume / "VIDEO" / ".DS_Store").exists()


def test_a_denied_approval_prints_its_own_result(monkeypatch, capsys, volume):
    code, out, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                             "--confirm", str(volume))
    assert code == 2 and "Refused" in err and "approval" in err and out.count("{") == 0


# ------------------------------------------------------------------ S2: re-check at apply time


def _plan(volume, types=fc.DEFAULT_TYPES, **kw):
    root = str(volume.resolve())
    return root, fc.plan_cleanup(root, types, **kw)[0]


def test_a_candidate_swapped_for_a_symlink_is_skipped(volume, tmp_path):
    root, plan = _plan(volume)
    target = volume / "VIDEO" / "._gone.avi"
    keep = tmp_path / "keep.txt"
    keep.write_text("keep")
    target.unlink()
    target.symlink_to(keep)
    outcomes = {Path(o["path"]).name: o for o in fc.apply_cleanup(root, plan, trash_dir=tmp_path / "trash")}
    assert outcomes["._gone.avi"]["status"] == "skipped" and keep.read_text() == "keep"


def test_a_sidecar_that_gets_its_data_file_back_is_kept(volume, tmp_path):
    root, plan = _plan(volume)
    (volume / "VIDEO" / "gone.avi").write_text("data arrived")
    outcomes = {Path(o["path"]).name: o for o in fc.apply_cleanup(root, plan, trash_dir=tmp_path / "trash")}
    assert outcomes["._gone.avi"]["status"] == "skipped" and (volume / "VIDEO" / "._gone.avi").exists()


def test_a_ds_store_replaced_by_a_directory_is_not_removed(volume, tmp_path):
    root, plan = _plan(volume, ["ds-store"])
    ds = volume / "VIDEO" / ".DS_Store"
    ds.unlink()
    ds.mkdir()
    (ds / "precious.txt").write_text("keep")
    for disposal in ("trash", "permanent"):
        outcome = fc.apply_cleanup(root, plan, disposal=disposal, trash_dir=tmp_path / "trash")[0]
        assert outcome["status"] == "skipped"
    assert (ds / "precious.txt").read_text() == "keep"


def test_permanent_removal_only_ever_removes_a_verified_spotlight_folder(volume, tmp_path):
    root = str(volume.resolve())
    folder = volume / "important"
    folder.mkdir()
    (folder / "file.txt").write_text("keep")
    forged = [
        {"path": str(folder), "kind": "spotlight", "action": "delete", "xattr_names": []},
        {"path": str(folder), "kind": "ds-store", "action": "delete", "xattr_names": []},
        {"path": str(volume / "notes"), "kind": "appledouble", "action": "delete", "xattr_names": []},
    ]
    assert [o["status"] for o in fc.apply_cleanup(root, forged, disposal="permanent")] == ["skipped"] * 3
    assert (folder / "file.txt").exists() and (volume / "notes" / "readme.txt").exists()
    plan = fc.plan_cleanup(root, ["spotlight"], disposal="permanent")[0]
    assert fc.apply_cleanup(root, plan, disposal="permanent")[0]["status"] == "deleted"
    assert not (volume / ".Spotlight-V100").exists()


def test_a_spotlight_candidate_is_refused_when_the_target_stops_being_a_mount_point(volume, monkeypatch):
    root, plan = _plan(volume, ["spotlight"])
    monkeypatch.setattr(fc, "is_mount_point", lambda _p: False)
    assert fc.apply_cleanup(root, plan, trash_dir=volume.parent / "t")[0]["status"] == "skipped"
    assert (volume / ".Spotlight-V100").exists()


def test_a_name_that_does_not_match_the_kind_is_skipped(volume, tmp_path):
    root = str(volume.resolve())
    forged = [{"path": str(volume / "notes" / "readme.txt"), "kind": "ds-store", "action": "trash", "xattr_names": []},
              {"path": str(volume / "notes" / "readme.txt"), "kind": "appledouble", "action": "trash", "xattr_names": []},
              {"path": str(volume / "notes" / "readme.txt"), "kind": "nonsense", "action": "trash", "xattr_names": []}]
    assert [o["status"] for o in fc.apply_cleanup(root, forged, trash_dir=tmp_path / "t")] == ["skipped"] * 3
    assert (volume / "notes" / "readme.txt").exists()


def test_older_than_is_checked_again_at_apply_time(volume, tmp_path):
    root = str(volume.resolve())
    plan = fc.plan_cleanup(root, ["appledouble"], 30)[0]
    assert [Path(c["path"]).name for c in plan] == ["._gone.avi"]
    os.utime(volume / "VIDEO" / "._gone.avi", None)  # touched after the preview
    outcome = fc.apply_cleanup(root, plan, trash_dir=tmp_path / "t", older_than_days=30)[0]
    assert outcome["status"] == "skipped" and "newer" in outcome["message"]
    assert (volume / "VIDEO" / "._gone.avi").exists()


def test_a_candidate_that_moved_outside_the_target_is_skipped(volume, tmp_path):
    root, plan = _plan(volume)
    other = tmp_path / "other"
    other.mkdir()
    forged = [dict(plan[0], path=str(other / ".DS_Store"), kind="ds-store")]
    (other / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")
    assert fc.apply_cleanup(root, forged, trash_dir=tmp_path / "t")[0]["status"] == "skipped"
    assert (other / ".DS_Store").exists()


# ------------------------------------------------------------------ S3: content, not names


def test_files_are_matched_by_content(volume):
    (volume / "VIDEO" / "._fake.avi").write_bytes(b"just some text")
    (volume / "VIDEO" / "._empty.avi").write_bytes(b"")
    (volume / "notes" / ".DS_Store").write_text("not a finder file")
    root, plan = _plan(volume)
    names = sorted(Path(c["path"]).name for c in plan)
    assert names == [".DS_Store", "._gone.avi"] and str(volume / "notes") not in " ".join(c["path"] for c in plan)


def test_spotlight_stores_count_only_at_a_mount_point(volume, monkeypatch):
    root = str(volume.resolve())
    monkeypatch.setattr(fc, "is_mount_point", lambda _p: False)
    plan, problems = fc.plan_cleanup(root, ["spotlight"])
    assert plan == [] and problems[0]["kind"] == "not-a-mount-point"
    monkeypatch.setattr(fc, "is_mount_point", lambda _p: True)
    assert [c["kind"] for c in fc.plan_cleanup(root, ["spotlight"])[0]] == ["spotlight"]


def test_a_nested_spotlight_folder_is_not_a_store(volume):
    nested = volume / "notes" / ".Spotlight-V100"
    nested.mkdir()
    root = str(volume.resolve())
    assert [c["path"] for c in fc.plan_cleanup(root, ["spotlight"])[0]] == [os.path.join(root, ".Spotlight-V100")]


# ------------------------------------------------------------------ S4: quarantine and xattr


def test_quarantine_is_never_part_of_a_default_or_xattr_selection(volume):
    root = str(volume.resolve())
    target = os.path.join(root, "notes", "readme.txt")
    listing = {target: ["com.apple.quarantine", "com.apple.provenance", "com.apple.lastuseddate#PS"]}
    default, _ = fc.plan_cleanup(root, fc.DEFAULT_TYPES, xattr_lister=lambda _v: (listing, []))
    assert all(c["kind"] != "quarantine" and c["action"] != "strip-xattr" for c in default)
    only, _ = fc.plan_cleanup(root, ["xattr"], xattr_lister=lambda _v: (listing, []))
    assert [c["xattr_names"] for c in only] == [["com.apple.lastuseddate#PS"]]
    assert "com.apple.provenance" not in fc.STRIPPABLE_XATTRS


def test_quarantine_is_a_separate_opt_in_with_a_visible_warning(monkeypatch, capsys, volume):
    root = str(volume.resolve())
    target = os.path.join(root, "notes", "readme.txt")
    monkeypatch.setattr(fc, "list_xattrs", lambda _v: ({target: ["com.apple.quarantine"]}, []))
    code, out, _ = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--type", "quarantine")
    assert code == 0 and "Gatekeeper" in out and "readme.txt" in out
    plan, _ = fc.plan_cleanup(root, ["quarantine"], xattr_lister=lambda _v: ({target: ["com.apple.quarantine"]}, []))
    assert plan[0]["kind"] == "quarantine" and "Gatekeeper" in plan[0]["reason"] and plan[0]["reversible"] is False
    assert any("Gatekeeper" in line for line in fc.preview_lines(plan))


def test_an_attribute_outside_the_allowed_set_is_never_removed(volume):
    root = str(volume.resolve())
    path = os.path.join(root, "notes", "readme.txt")
    removed = []
    forged = [{"path": path, "kind": "xattr", "action": "strip-xattr", "xattr_names": ["com.apple.quarantine"]},
              {"path": path, "kind": "xattr", "action": "strip-xattr", "xattr_names": ["com.apple.provenance"]},
              {"path": path, "kind": "quarantine", "action": "strip-xattr", "xattr_names": ["com.apple.lastuseddate#PS"]}]
    out = fc.apply_cleanup(root, forged, xattr_remover=lambda p, n: (removed.append(n) or (True, "")))
    assert [o["status"] for o in out] == ["skipped"] * 3 and removed == []


def test_xattr_removal_does_not_follow_symlinks():
    with mock.patch.object(fc.shutil, "which", return_value="/usr/bin/xattr"), \
            mock.patch.object(fc.subprocess, "run") as run:
        run.return_value = mock.Mock(returncode=0, stderr="")
        fc.remove_xattr("/x/file", "com.apple.quarantine")
    assert run.call_args[0][0] == ["/usr/bin/xattr", "-s", "-d", "com.apple.quarantine", "/x/file"]


# ------------------------------------------------------------------ nits: ledger


def test_an_unwritable_ledger_blocks_the_apply(monkeypatch, capsys, volume, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, not a folder")
    monkeypatch.setattr(fc, "ledger_file", lambda: blocker / "ledger.jsonl")
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes", plan_token(volume))
    assert code == 2 and "ledger" in err and (volume / "VIDEO" / ".DS_Store").exists()


def test_a_ledger_failure_after_a_move_is_reported_not_swallowed(volume, tmp_path, monkeypatch):
    root, plan = _plan(volume, ["ds-store"])
    monkeypatch.setattr(fc, "_log", lambda _e: (False, "disk full"))
    outcome = fc.apply_cleanup(root, plan, trash_dir=tmp_path / "trash")[0]
    assert outcome["status"] == "trashed" and outcome["ledger_written"] is False
    assert "NOT recorded" in outcome["message"] and str(tmp_path / "trash") in outcome["message"]


def test_the_cli_exit_code_and_text_flag_a_ledger_failure(monkeypatch, capsys, volume):
    monkeypatch.setattr(fc, "_log", lambda _e: (False, "disk full"))
    code, out, _ = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--apply",
                           "--confirm", str(volume), "--yes", plan_token(volume))
    assert code == 1 and "NOT recorded" in out and "->" in out


# ------------------------------------------------------------------ S6 and fswatch nits


def test_trace_wording_says_it_asks_for_the_administrator_password(capsys):
    prompts = []

    def deny(raw_args, *, control_id, target, prompt, stream=None):
        prompts.append(prompt)
        return False

    with mock.patch.object(main_module, "approval_gate", deny):
        fswatch.FileWatcher().recent(trace=True, seconds=5)
    assert prompts and "administrator password" in prompts[0] and "already runs as root" not in prompts[0]
    help_text = " ".join(fswatch.build_parser().format_help().split())
    assert "then for your administrator password" in help_text and "only when sudolens runs as root" not in help_text


def test_trace_failure_reports_the_exit_status_and_reason(home):
    class Broker:
        def execute(self, argv, **_kw):
            return 1, "", "User canceled."

    with mock.patch.object(main_module, "approval_gate", lambda *a, **k: True):
        watcher = fswatch.FileWatcher()
        watcher.recent(trace=True, yes="t", broker=Broker(), json_output=True)
    note = [e for e in watcher.access_errors if e["kind"] == "needs-root"][0]
    assert "exit 1" in note["message"] and "User canceled." in note["message"]


def test_trace_with_json_and_no_token_does_not_prompt(home, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda *_a: (_ for _ in ()).throw(AssertionError("prompted")))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    watcher = fswatch.FileWatcher()
    watcher.recent(trace=True, json_output=True)
    assert capsys.readouterr().out.strip() == "[]"


def test_trace_rejects_a_folder_instead_of_ignoring_it(capsys, tmp_path):
    with pytest.raises(SystemExit) as exc:
        fswatch.main(["recent", str(tmp_path), "--trace"])
    assert exc.value.code == 2 and "cannot be limited to a folder" in capsys.readouterr().err


def test_recent_scan_is_bounded(tmp_path, home, monkeypatch, capsys):
    for index in range(40):
        (tmp_path / f"f{index}.txt").write_text("x")
    monkeypatch.setattr(fswatch, "RECENT_MAX_ENTRIES", 10)
    watcher = fswatch.FileWatcher()
    events = watcher.recent(path=str(tmp_path), seconds=3600, json_output=True)
    note = [e for e in watcher.access_errors if e["kind"] == "scan-truncated"]
    assert len(events) <= 10 and note and "narrow the folder" in note[0]["message"]
    capsys.readouterr()


def test_recent_scan_stops_at_its_time_budget(tmp_path, home, monkeypatch, capsys):
    for index in range(1100):
        (tmp_path / f"f{index}.txt").write_text("x")
    monkeypatch.setattr(fswatch, "RECENT_TIME_BUDGET", -1.0)
    watcher = fswatch.FileWatcher()
    watcher.recent(path=str(tmp_path), seconds=3600, json_output=True)
    assert any(e["kind"] == "scan-truncated" for e in watcher.access_errors)
    capsys.readouterr()


# ------------------------------------------------------------------ S1 in the TUI


def test_clean_apply_preview_binds_the_token_target_to_the_plan(volume):
    root = str(volume.resolve())
    info = forensics.clean_apply_preview(["forensics", "remove", "artifacts", str(volume), "--apply", "--confirm", str(volume)])
    assert info["count"] == 2
    assert info["target"] == fc.gate_target(root, fc.plan_hash(root, fc.plan_cleanup(root)[0]))
    assert any("._gone.avi" in line for line in info["lines"]) and any(".DS_Store" in line for line in info["lines"])
    assert forensics.clean_apply_preview(["forensics", "remove", "artifacts", str(volume)]) is None
    assert forensics.clean_apply_preview(["forensics", "audit", "volume", str(volume)]) is None
    assert "refusing" in forensics.clean_apply_preview(["forensics", "remove", "artifacts", "/", "--apply"])["error"]


def test_the_tui_shows_the_plan_and_binds_the_token_to_it(volume, monkeypatch):
    import sudolens.gate as gate
    import sudolens.tui_v2 as tui_v2
    from sudolens.tui_pages.runtime import run_replay

    minted, lines = [], []

    class Recording:
        def __init__(self, line):
            lines.append(line)

        def run(self):
            yield ("[exit 0 · 0.0s]", True, 0, 0.0)

        def kill(self):
            pass

    real_approve = gate.Gate.approve

    def approve(self, control_id, target, **kwargs):
        minted.append((control_id, target, kwargs.get("risk")))
        return real_approve(self, control_id, target, **kwargs)

    monkeypatch.setattr(tui_v2, "CommandBroker", Recording)
    monkeypatch.setattr(gate.Gate, "approve", approve)
    command = load_commands()["forensics.clean"]
    args = {"path": str(volume), "apply": True, "confirm": str(volume)}

    class View:
        def refreshable(self, _run_id):
            return []

        def rerender(self):
            pass

    async def exercise():
        app = tui_v2.SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)
            app._page_action(View(), "clean", command, args)
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            assert isinstance(app.screen, tui_v2.ConfirmScreen)
            assert "._gone.avi" in app.screen.detail and ".DS_Store" in app.screen.detail
            assert not minted  # nothing is approved before the person confirms
            await pilot.press("y")
            await app.workers.wait_for_complete()

    asyncio.run(exercise())
    root = str(volume.resolve())
    expected = fc.gate_target(root, fc.plan_hash(root, fc.plan_cleanup(root)[0]))
    assert minted == [("forensics.clean", expected, "dangerous")]
    assert lines and "--yes" in lines[0] and "forensics remove artifacts" in lines[0]


def test_the_tui_does_not_start_a_cleanup_that_has_nothing_to_clean(volume, monkeypatch):
    import sudolens.tui_v2 as tui_v2
    from sudolens.tui_pages.runtime import run_replay

    command = load_commands()["forensics.clean"]
    (volume / "empty").mkdir()
    args = {"path": str(volume / "empty"), "apply": True, "confirm": str(volume / "empty")}

    class View:
        def refreshable(self, _run_id):
            return []

        def rerender(self):
            pass

    async def exercise():
        app = tui_v2.SudoLensTUI(executor=run_replay)
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause(0.1)
            app._page_action(View(), "clean", command, args)
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            assert not isinstance(app.screen, tui_v2.ConfirmScreen)

    asyncio.run(exercise())


# ------------------------------------------------------------------ last review round


def test_an_attribute_candidate_with_a_file_action_never_touches_the_file(volume, tmp_path):
    root = str(volume.resolve())
    victim = volume / "notes" / "readme.txt"
    ds = str(volume / "VIDEO" / ".DS_Store")
    forged = [
        {"path": str(victim), "kind": "xattr", "action": "trash", "xattr_names": ["com.apple.lastuseddate#PS"]},
        {"path": str(victim), "kind": "quarantine", "action": "delete", "xattr_names": ["com.apple.quarantine"]},
        {"path": ds, "kind": "ds-store", "action": "strip-xattr", "xattr_names": []},
        {"path": ds, "kind": "ds-store", "action": "anything", "xattr_names": []},
        {"path": str(volume / "VIDEO" / "._gone.avi"), "kind": "appledouble", "xattr_names": []},
    ]
    for disposal in ("trash", "permanent"):
        outcomes = fc.apply_cleanup(root, forged, disposal=disposal, trash_dir=tmp_path / "trash")
        assert [o["status"] for o in outcomes] == ["skipped"] * 5
    assert victim.exists() and Path(ds).exists() and (volume / "VIDEO" / "._gone.avi").exists()
    assert not (tmp_path / "trash").exists()


def test_flag_abbreviations_cannot_hide_apply(monkeypatch, capsys, volume):
    for abbreviation in ("--app", "--appl"):
        code, _, err = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), abbreviation,
                               "--confirm", str(volume))
        assert code == 2 and "unrecognized arguments" in err
        assert (volume / "VIDEO" / ".DS_Store").exists()
    with pytest.raises(SystemExit):
        forensics.build_parser().parse_args(["clean", str(volume), "--perm", "--apply"])
    with pytest.raises(SystemExit):
        fswatch.build_parser().parse_args(["recent", "--trac"])
    with pytest.raises(SystemExit):
        fswatch.build_parser().parse_args(["diff", "f", "--update-base"])


def test_the_apply_hint_reproduces_what_was_previewed(monkeypatch, capsys, volume):
    _, out, _ = run_cli(monkeypatch, capsys, "forensics", "remove", "artifacts", str(volume), "--older-than", "30",
                        "--type", "appledouble")
    hint = [line for line in out.splitlines() if line.startswith("To apply:")][0]
    assert "--older-than 30" in hint and "--type appledouble" in hint and "--apply" in hint
    assert "--permanent" not in hint
    # the permanent flag is previewed only together with --apply, so it appears in the printed plan header
    result = {"target": str(volume), "dry_run": True, "types": ["ds-store"], "older_than_days": 5,
              "disposal": "permanent", "count": 1, "total_bytes": 0, "plan": "x", "candidates": [],
              "access_errors": []}
    forensics._print_clean(result)
    hint = [line for line in capsys.readouterr().out.splitlines() if line.startswith("To apply:")][0]
    assert "--older-than 5" in hint and "--permanent" in hint
