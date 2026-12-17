"""fswatch: typed results, no privileges by default, read-only diff, explicit approval for --trace.

Every test works in ``tmp_path``; HOME and SUDOLENS_HOME are redirected there so
baselines and ledgers never touch the real ones. The fswatch binary and the
privilege broker are stubbed.
"""
import io
import json
import os
import plistlib
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sudolens import fswatch  # noqa: E402
from sudolens import main as main_module  # noqa: E402
from sudolens.gate import Gate  # noqa: E402
from sudolens.schemas import validate_output  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    return home


def touch(path: Path, age_days: float = 0.0, content: str = "x", now=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    stamp = (now or time.time()) - age_days * 86400
    os.utime(path, (stamp, stamp))
    return path


def run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    try:
        main_module.main()
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    out = capsys.readouterr()
    return code, out.out, out.err


# ------------------------------------------------------------------- parsing


@pytest.mark.parametrize("line, path, call", [
    ("/tmp/a.txt Created IsFile", "/tmp/a.txt", "Created,IsFile"),
    ("/Users/x/My Documents/a b.txt Updated AttributeModified", "/Users/x/My Documents/a b.txt", "Updated,AttributeModified"),
    ("/tmp/Created folder/file", "/tmp/Created folder/file", ""),
    ("/tmp/odd Created", "/tmp/odd", "Created"),
])
def test_fswatch_lines_split_flags_from_paths_with_spaces(line, path, call):
    event = fswatch.parse_fswatch_line(line)
    assert (event["path"], event["call"]) == (path, call)
    assert fswatch.parse_fswatch_line("\n") is None


def test_fs_usage_lines_yield_time_call_path_and_process():
    event = fswatch.parse_fs_usage_line(
        "12:00:01.123456  open   F=5   /Users/example/Documents/a.txt   0.000021   Finder.12345")
    assert event == {"timestamp": "12:00:01.123456", "call": "open", "process": "Finder",
                     "path": "/Users/example/Documents/a.txt"}
    assert fswatch.parse_fs_usage_line("no path here at all") is None


# --------------------------------------------------------------------- watch


class FakeProc:
    def __init__(self, lines):
        self.stdout = iter(lines)
        self.terminated = False

    def terminate(self):
        self.terminated = True


def test_watch_streams_typed_json_events(tmp_path, monkeypatch):
    monkeypatch.setattr(fswatch.shutil, "which", lambda _n: "/usr/local/bin/fswatch")
    started = {}

    def popen(argv, **kwargs):
        started["argv"] = argv
        started["proc"] = FakeProc(["/w/a b.txt Created IsFile\n", "\n", "/w/c.txt Removed\n"])
        return started["proc"]
    target = tmp_path / "w"
    target.mkdir()
    out = io.StringIO()
    code = fswatch.FileWatcher().watch(str(target), json_output=True, popen=popen, out=out)
    rows = [json.loads(line) for line in out.getvalue().splitlines()]
    assert code == 0 and started["proc"].terminated
    assert started["argv"] == ["/usr/local/bin/fswatch", "-x", "-r", str(target)]   # argv list, never a shell string
    assert [(r["call"], os.path.basename(r["path"])) for r in rows] == [("Created,IsFile", "a b.txt"), ("Removed", "c.txt")]
    validate_output(rows, "Collection[FileEvent]", encoding="list")


def test_watch_does_not_pass_the_path_through_a_shell(tmp_path, monkeypatch):
    monkeypatch.setattr(fswatch.shutil, "which", lambda _n: "/usr/local/bin/fswatch")
    hostile = tmp_path / "a; touch pwned"
    hostile.mkdir()
    seen = {}

    def popen(argv, **kwargs):
        seen["argv"], seen["kwargs"] = argv, kwargs
        return FakeProc([])
    fswatch.FileWatcher().watch(str(hostile), popen=popen, out=io.StringIO())
    assert seen["argv"][-1] == str(hostile) and "shell" not in seen["kwargs"]
    assert not (tmp_path / "pwned").exists()


def test_watch_errors_are_reported_with_exit_codes(tmp_path, monkeypatch, capsys):
    watcher = fswatch.FileWatcher()
    assert watcher.watch() == 2 and "path is required" in capsys.readouterr().err
    assert watcher.watch("/x", system=True) == 2
    monkeypatch.setattr(fswatch.shutil, "which", lambda _n: None)
    (tmp_path / "w").mkdir()
    assert watcher.watch(str(tmp_path / "w")) == 1 and "brew install fswatch" in capsys.readouterr().err
    monkeypatch.setattr(fswatch.shutil, "which", lambda _n: "/bin/fswatch")
    assert watcher.watch(str(tmp_path / "missing")) == 1 and "does not exist" in capsys.readouterr().err


def test_watch_system_watches_the_persistence_folders(monkeypatch):
    monkeypatch.setattr(fswatch.shutil, "which", lambda _n: "/bin/fswatch")
    monkeypatch.setattr(fswatch.os.path, "exists", lambda p: True)
    seen = {}

    def popen(argv, **kwargs):
        seen["argv"] = argv
        return FakeProc([])
    fswatch.FileWatcher().watch(system=True, popen=popen, out=io.StringIO())
    assert seen["argv"][2:] == ["-r", *fswatch.SYSTEM_DIRS]


# -------------------------------------------------------------------- recent


def test_recent_lists_files_changed_in_the_window_without_privileges(tmp_path, home, capsys):
    now = time.time()
    root = tmp_path / "w"
    touch(root / "new.txt", 0, now=now)
    touch(root / "sub" / "older.txt", 0.5, now=now)
    touch(root / "ancient.txt", 30, now=now)
    touch(root / ".git" / "objects" / "x", 0, now=now)
    events = fswatch.FileWatcher().recent(str(root), seconds=86400, json_output=True, now=now)
    assert [os.path.basename(e["path"]) for e in events] == ["older.txt", "new.txt"]
    assert all(e["call"] == "modified" and e["process"] == "" for e in events)
    validate_output(json.loads(capsys.readouterr().out), "Collection[FileEvent]", encoding="list")


def test_recent_skips_library_under_home_but_not_when_named(tmp_path, home):
    now = time.time()
    touch(home / "Library" / "Caches" / "c.dat", 0, now=now)
    touch(home / "Documents" / "d.txt", 0, now=now)
    watcher = fswatch.FileWatcher()
    assert [os.path.basename(e["path"]) for e in watcher.recent(None, 60, json_output=True, now=now)] == ["d.txt"]
    named = fswatch.FileWatcher().recent(str(home / "Library"), 60, json_output=True, now=now)
    assert [os.path.basename(e["path"]) for e in named] == ["c.dat"]


def test_recent_reports_a_missing_folder(tmp_path, home, monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, "--json", "forensics", "list", "recent-files", str(tmp_path / "gone"))
    assert json.loads(out) == [] and "volume-unavailable" in err


def test_recent_unreadable_folders_are_reported(tmp_path, home, monkeypatch):
    root = tmp_path / "w"
    root.mkdir()
    real_walk = os.walk

    def walk(top, **kw):
        kw["onerror"](PermissionError(1, "Operation not permitted", str(root / "locked")))
        return real_walk(top, **kw)
    monkeypatch.setattr(fswatch.os, "walk", walk)
    watcher = fswatch.FileWatcher()
    watcher.recent(str(root), 60, json_output=True)
    assert watcher.access_errors[0]["kind"] == "permission-denied"
    assert "Full Disk Access" in watcher.access_errors[0]["message"]


def test_old_positional_seconds_form_is_rejected(monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "list", "recent-files", "60")
    assert code == 2 and "--seconds" in err


def test_old_system_action_is_gone(monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, "forensics", "fswatch", "system")
    assert code == 2 and "fswatch" not in (out + err).split("Commands:")[-1]


class StubBroker:
    def __init__(self, ok=True, output="", code=0):
        self.calls, self.result = [], (ok, output, code)

    def execute(self, argv, **kwargs):
        self.calls.append({"argv": argv, **kwargs})
        ok, output, code = self.result
        return code, output, ""


def test_trace_needs_approval_and_does_not_elevate_without_it(home, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    broker = StubBroker()
    watcher = fswatch.FileWatcher()
    assert watcher.recent(seconds=5, trace=True, json_output=True, broker=broker) == []
    assert broker.calls == []
    assert watcher.access_errors[0]["kind"] == "approval-required"


def test_trace_with_approval_goes_through_the_broker_only(home):
    approval = Gate().approve(fswatch.TRACE_CONTROL_ID, fswatch.trace_target(5), risk="confirm")["token"]
    broker = StubBroker(output="12:00:01.1  open  /tmp/a.txt  0.1  Finder.99\n")
    events = fswatch.FileWatcher().recent(seconds=5, trace=True, yes=approval, json_output=True, broker=broker)
    assert [(e["call"], e["process"], e["path"]) for e in events] == [("open", "Finder", "/tmp/a.txt")]
    (call,) = broker.calls
    assert call["control_id"] == fswatch.TRACE_CONTROL_ID and "/usr/bin/fs_usage" in call["argv"]
    assert call["argv"][:2] == ["/usr/bin/perl", "-e"]   # carries its own deadline
    assert approval not in json.dumps(call)   # the raw token is never handed on or recorded


def test_trace_reports_when_root_was_not_obtained(home):
    approval = Gate().approve(fswatch.TRACE_CONTROL_ID, fswatch.trace_target(5), risk="confirm")["token"]
    watcher = fswatch.FileWatcher()
    events = watcher.recent(seconds=5, trace=True, yes=approval, json_output=True,
                            broker=StubBroker(ok=False, output="", code=1))
    assert events == [] and watcher.access_errors[0]["kind"] == "needs-root"


def test_fswatch_never_builds_sudo_itself():
    text = (REPO / "sudolens" / "fswatch.py").read_text()
    assert not re.search(r"\bsudo\b", text) and "shell=True" not in text


# ----------------------------------------------------------------------- new


def test_new_lists_files_created_in_the_window(tmp_path, capsys):
    now = time.time()
    root = tmp_path / "w"
    touch(root / "fresh.txt", 0, now=now)
    touch(root / "dir" / "also.txt", 0, now=now)
    watcher = fswatch.FileWatcher()
    found = watcher.find_new(str(root), days=1, json_output=True, now=now + 10)
    assert sorted(os.path.basename(p) for p in found) == ["also.txt", "fresh.txt"]
    assert json.loads(capsys.readouterr().out) == found
    # nothing was created in a window that ended before these files existed
    assert fswatch.FileWatcher().find_new(str(root), days=1, json_output=True, now=now - 3 * 86400) == found


def test_new_with_a_missing_folder_is_an_error(tmp_path, home, monkeypatch, capsys):
    code, out, err = run_cli(monkeypatch, capsys, "--json", "forensics", "list", "new-files", str(tmp_path / "gone"))
    assert code == 1 and json.loads(out) == [] and "does not exist" in err


# --------------------------------------------------------------------- audit


def test_audit_rates_launch_items_by_what_they_do(tmp_path, capsys):
    now = time.time()
    launch = tmp_path / "LaunchAgents"
    (launch).mkdir()

    def plist(name, **keys):
        path = launch / name
        path.write_bytes(plistlib.dumps({"Label": name, **keys}))
        return path
    plist("tmp.plist", Program="/tmp/payload")
    plist("downloads.plist", ProgramArguments=["/Users/x/Downloads/run"])
    plist("missing.plist", ProgramArguments=["/Applications/Gone.app/run"])
    plist("fine.plist", ProgramArguments=["/bin/ls"])
    (launch / "broken.plist").write_text("not a plist")
    touch(launch / "readme.txt", 0, now=now)
    touch(launch / "old.plist", 30, now=now)

    items = fswatch.FileWatcher().audit(json_output=True, directories=[str(launch)], now=time.time())
    by_name = {os.path.basename(i["path"]): i for i in items}
    assert by_name["tmp.plist"]["severity"] == "high"
    assert by_name["downloads.plist"]["severity"] == "high"
    assert by_name["missing.plist"]["severity"] == "medium"
    assert by_name["broken.plist"]["severity"] == "medium"
    assert by_name["readme.txt"]["warning"] == "Non-plist file in a launch directory"
    assert by_name["fine.plist"]["severity"] == "low"
    assert "old.plist" not in by_name
    envelope = validate_output(json.loads(capsys.readouterr().out), "Findings[FileChange]", encoding="list")
    assert {f.severity for f in envelope.data} == {"high", "medium", "low"}


def test_audit_treats_other_folders_as_tool_folders(tmp_path):
    tmp = tmp_path / "tmp"
    touch(tmp / "data.txt", 0)
    script = touch(tmp / "run.sh", 0)
    script.chmod(0o755)
    items = fswatch.FileWatcher().audit(json_output=True, directories=[str(tmp)])
    # only the real /tmp folders get the executable rule; a differently named folder is a tool folder
    assert {os.path.basename(i["path"]) for i in items} == {"data.txt", "run.sh"}
    assert {i["severity"] for i in items} == {"low"}


# ---------------------------------------------------------------------- diff


def test_diff_is_read_only_and_says_when_there_is_no_baseline(tmp_path, home, capsys):
    target = touch(tmp_path / "app.conf", content="a\nb\n")
    assert fswatch.FileWatcher().diff_config(str(target), json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline"] == "missing" and payload["changes"] == []
    assert not Path(payload["baseline_file"]).exists()


def test_update_baseline_then_diff_shows_changed_lines(tmp_path, home, capsys):
    target = touch(tmp_path / "app.conf", content="alpha\nbeta\ngamma\n")
    watcher = fswatch.FileWatcher()
    watcher.diff_config(str(target), update_baseline=True, json_output=True)
    assert json.loads(capsys.readouterr().out)["baseline"] == "created"
    watcher.diff_config(str(target), json_output=True)
    assert json.loads(capsys.readouterr().out)["baseline"] == "unchanged"

    target.write_text("alpha\nBETA\ngamma\ndelta\n")
    watcher.diff_config(str(target), json_output=True)
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline"] == "changed"
    assert [(c["change"], c["line"], c["text"]) for c in payload["changes"]] == [
        ("removed", 2, "beta"), ("added", 2, "BETA"), ("added", 4, "delta")]
    envelope = validate_output(payload, "Diff[FileChange]", encoding="wrapped", data_key="changes")
    assert [row.id for row in envelope.data] == [f"{payload['path']}:{n}" for n in (2, 2, 4)]

    # a diff never rewrites the baseline; only --update-baseline does
    watcher.diff_config(str(target), json_output=True)
    assert json.loads(capsys.readouterr().out)["baseline"] == "changed"
    watcher.diff_config(str(target), update_baseline=True, json_output=True)
    assert json.loads(capsys.readouterr().out)["baseline"] == "updated"


def test_diff_never_prompts(tmp_path, home, monkeypatch):
    target = touch(tmp_path / "app.conf", content="a\n")
    fswatch.FileWatcher().diff_config(str(target), update_baseline=True, json_output=True)
    target.write_text("b\n")
    monkeypatch.setattr("builtins.input", lambda *_a: pytest.fail("diff must not prompt"))
    assert fswatch.FileWatcher().diff_config(str(target), json_output=True) == 0


def test_diff_missing_file_is_an_error(tmp_path, home, monkeypatch, capsys):
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "show", "file-diff", str(tmp_path / "gone.conf"))
    assert code == 1 and "File not found" in err
    code, _, err = run_cli(monkeypatch, capsys, "forensics", "show", "file-diff")
    assert code == 2 and "diff needs a file path" in err


def test_baseline_names_do_not_collide(tmp_path, home):
    """/etc/hosts and /etc_hosts used to share one baseline file (both became _etc_hosts)."""
    first = fswatch.FileWatcher.baseline_path("/etc/hosts")
    second = fswatch.FileWatcher.baseline_path("/etc_hosts")
    third = fswatch.FileWatcher.baseline_path("/etc/hosts.")
    assert len({first, second, third}) == 3
    assert first.name.startswith("hosts-") and first.name.endswith(".baseline")
    # the same file reached through a symlink or a dotted path maps to one baseline
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    (tmp_path / "f.conf").write_text("x")
    assert (fswatch.FileWatcher.baseline_path(str(link / "f.conf"))
            == fswatch.FileWatcher.baseline_path(str(tmp_path / "x" / ".." / "f.conf")))


def test_two_files_with_look_alike_names_keep_separate_baselines(tmp_path, home, capsys):
    a, b = tmp_path / "a_b", tmp_path / "a" / "b"
    b.parent.mkdir()
    a.write_text("one\n")
    b.write_text("two\n")
    watcher = fswatch.FileWatcher()
    assert watcher.diff_config(str(a), update_baseline=True) == 0
    assert watcher.diff_config(str(b), update_baseline=True) == 0
    capsys.readouterr()
    assert fswatch.FileWatcher.baseline_path(str(a)).read_text() == "one\n"
    assert fswatch.FileWatcher.baseline_path(str(b)).read_text() == "two\n"


# --------------------------------------------------------------------- misc


def test_routed_and_flat_forms_reach_the_same_handler(tmp_path, home, monkeypatch, capsys):
    root = tmp_path / "w"
    touch(root / "a.txt")
    _, routed, _ = run_cli(monkeypatch, capsys, "--json", "forensics", "list", "new-files", str(root))
    _, flat, _ = run_cli(monkeypatch, capsys, "--json", "fswatch", "new", str(root))
    assert json.loads(routed) == json.loads(flat) and len(json.loads(routed)) == 1


def test_file_event_is_a_dataclass_and_the_monitor_is_not():
    import dataclasses
    assert dataclasses.is_dataclass(fswatch.FileEvent)
    assert not dataclasses.is_dataclass(fswatch.PersistentDirectoryMonitor)
    assert fswatch.FileEvent("/p", "Created", "t").process is None


def test_trace_is_capped_and_the_approval_is_bound_to_the_exact_duration(home):
    assert fswatch.trace_argv(5000)[3] == str(fswatch.TRACE_MAX_SECONDS)
    # a token for a 5 s trace does not authorize a 100 s one
    approval = Gate().approve(fswatch.TRACE_CONTROL_ID, fswatch.trace_target(5), risk="confirm")["token"]
    broker = StubBroker()
    watcher = fswatch.FileWatcher()
    assert watcher.recent(seconds=5000, trace=True, yes=approval, json_output=True, broker=broker) == []
    assert broker.calls == [] and watcher.access_errors[0]["kind"] == "approval-required"
    approval = Gate().approve(fswatch.TRACE_CONTROL_ID, fswatch.trace_target(5000), risk="confirm")["token"]
    fswatch.FileWatcher().recent(seconds=5000, trace=True, yes=approval, json_output=True, broker=broker)
    assert broker.calls[0]["argv"][3] == str(fswatch.TRACE_MAX_SECONDS)
