"""Negative tests for the privilege door (security review of the elevation slice). Nothing here elevates."""
import ast
import os
import re
import shlex
import stat
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import command, privilege  # noqa: E402
from sudolens.gate import Gate  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
ASKPASS = REPO / "sudolens" / "tui_askpass.sh"


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    monkeypatch.setattr(privilege, "_broker", privilege.PrivilegeBroker(tmp_path / "ledger.jsonl"))
    monkeypatch.delenv("SUDO_ASKPASS", raising=False)


# ------------------------------------------------------------------ M1: what was checked is what runs

def test_a_symlink_in_a_user_owned_folder_is_not_trusted(tmp_path):
    link = tmp_path / "kill"
    link.symlink_to("/bin/kill")  # the target is fine; the link itself (and its folder) belongs to the user
    ok, reason = privilege.trusted_binary(str(link))
    assert not ok and "not owned by root" in reason


def test_the_door_runs_the_resolved_file_not_the_path_it_was_given(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    link = tmp_path / "t"
    link.symlink_to("/usr/bin/true")
    monkeypatch.setattr(privilege, "trusted_binary", lambda p: (True, ""))  # the folder is the test user's
    seen = []
    privilege.run_privileged([str(link)], control_id="c", runner=lambda a: seen.append(a) or (0, "", ""))
    assert seen[0][-1] == os.path.realpath("/usr/bin/true")
    assert privilege.get_broker().last_elevation()["target"] == os.path.realpath("/usr/bin/true")


def test_a_root_owned_group_writable_folder_is_rejected():
    class Info:
        st_uid, st_mode = 0, stat.S_IFDIR | 0o775

    assert "writable by group or others" in privilege._unsafe_entry("/opt/x", Info, False)
    Info.st_mode = stat.S_IFDIR | 0o755
    assert privilege._unsafe_entry("/opt/x", Info, False) == ""
    Info.st_uid = 501
    assert "not owned by root" in privilege._unsafe_entry("/opt/x", Info, False)


# ---------------------------------------------------------------------- L1: askpass

def test_askpass_through_a_symlink_is_judged_by_its_real_file_and_ancestors(tmp_path):
    link = tmp_path / "ask"
    link.symlink_to(ASKPASS)
    assert privilege.askpass_problem(str(link)) == ""
    world_writable = tmp_path / "evil.sh"
    world_writable.write_text("#!/bin/sh\n")
    world_writable.chmod(0o777)
    bad = tmp_path / "ask2"
    bad.symlink_to(world_writable)
    assert "writable" in privilege.askpass_problem(str(bad))


def test_askpass_in_a_group_writable_ancestor_is_refused(tmp_path):
    folder = tmp_path / "shared"
    folder.mkdir()
    helper = folder / "ask.sh"
    helper.write_text("#!/bin/sh\n")
    helper.chmod(0o700)
    assert privilege.askpass_problem(str(helper)) == ""
    folder.chmod(0o775)
    problem = privilege.askpass_problem(str(helper))
    assert str(folder) in problem and "writable" in problem
    folder.chmod(0o755)


def test_the_authorization_process_gets_the_resolved_askpass(tmp_path, monkeypatch):
    link = tmp_path / "ask"
    link.symlink_to(ASKPASS)
    monkeypatch.setenv("SUDO_ASKPASS", str(link))
    assert privilege._runner_env()["SUDO_ASKPASS"] == os.path.realpath(ASKPASS)


def test_the_askpass_script_never_uses_sudos_prompt_or_writes_anywhere():
    text = ASKPASS.read_text()
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"\$[1-9@*#]", code)               # sudo's prompt text ($1) is never interpolated
    assert "2>/dev/null" in code and "set -x" not in code   # stderr discarded, no tracing
    assert not re.search(r"\b(tee|echo|printf|cat)\b|>>|[^2]>[^&]", code.replace("2>/dev/null", ""))  # no files, no echo
    assert os.access(ASKPASS, os.X_OK)


# ----------------------------------------------------------- L2: AppleScript quoting

def _applescript_literal(script):
    match = re.fullmatch(r'do shell script "(.*)" with administrator privileges', script, re.S)
    assert match, script
    out, chars, i = [], match.group(1), 0
    while i < len(chars):
        if chars[i] == "\\":
            assert chars[i + 1] in '\\"'   # the only escapes AppleScript and our encoder share
            out.append(chars[i + 1])
            i += 2
        else:
            assert chars[i] != '"'          # an unescaped quote would end the AppleScript string
            out.append(chars[i])
            i += 1
    return "".join(out)


@pytest.mark.parametrize("arg", ['a"b', "a\\b", "$(touch /tmp/x)", "`id`", "a;b", "it's", "über ✓ 名前", "'; rm -rf / #", "a b"])
def test_osascript_command_round_trips_hostile_and_non_ascii_arguments(monkeypatch, arg):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    monkeypatch.setattr(sys, "platform", "darwin")
    argv = privilege.privileged_argv(["/bin/echo", arg])
    assert argv[:2] == ["/usr/bin/osascript", "-e"]
    shell_text = _applescript_literal(argv[2])
    assert shlex.split(shell_text) == [*privilege.CLEAN_ENV, "/bin/echo", arg]


@pytest.mark.parametrize("arg", ["a\nb", "a\tb", "a\x00b", "a\x1b[2Jb"])
def test_control_characters_never_reach_the_administrator_dialog(monkeypatch, arg):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(RuntimeError, match="control character"):
        privilege.privileged_argv(["/bin/echo", arg])


# -------------------------------------------------------------------- L3: the ledger

def test_a_symlinked_ledger_is_refused(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("")
    link = tmp_path / "linked.jsonl"
    link.symlink_to(target)
    with pytest.raises(OSError):
        privilege.PrivilegeBroker(link)
    assert target.read_text() == ""


def test_a_loose_ledger_is_tightened_to_0600_on_every_append(tmp_path, monkeypatch):
    path = tmp_path / "loose.jsonl"
    path.write_text("")
    path.chmod(0o644)
    broker = privilege.PrivilegeBroker(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.chmod(0o666)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    broker.execute(["/bin/true"], control_id="c", runner=lambda a: (0, "", ""))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_root_refuses_a_ledger_owned_by_someone_else(tmp_path, monkeypatch):
    path = tmp_path / "theirs.jsonl"
    path.write_text("")  # owned by the test user, who is not root
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    with pytest.raises(PermissionError, match="another user"):
        privilege.PrivilegeBroker(path)


def test_nothing_runs_when_the_ledger_cannot_be_written(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    broker = privilege.get_broker()
    broker.ledger_path.unlink()
    broker.ledger_path.symlink_to(tmp_path / "nowhere")
    ran = []
    code, _, err = broker.execute(["/bin/true"], control_id="c", runner=lambda a: ran.append(a) or (0, "", ""))
    assert code == 1 and not ran and "ledger" in err


# ------------------------------------------------------------- L4: one token, one use

def test_a_token_can_be_spent_only_once_across_concurrent_validations():
    gate = Gate()
    token = gate.approve("c.race", "/bin/true", risk="confirm")["token"]
    results, barrier = [], threading.Barrier(8)

    def spend():
        barrier.wait()
        results.append(Gate().validate(token, "c.race", "/bin/true").allowed)

    threads = [threading.Thread(target=spend) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1 and len(results) == 8


# ---------------------------------------------------------------- L9 and M4: guards

def test_pytest_in_sys_modules_counts_as_automation(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    assert privilege.under_automation() is True


@pytest.mark.parametrize("cmd", [["sudo", "ls"], ["/usr/bin/sudo", "ls"], ["su", "-c", "id"], ["doas", "id"],
                                 ["env", "FOO=1", "sudo", "id"], "sudo ls", "FOO=1 sudo ls"])
def test_run_command_refuses_privilege_wrappers(cmd):
    result = command.run_command(cmd, shell=isinstance(cmd, str))
    assert result.returncode == 126 and "sudolens/privilege.py" in (result.error or "") and not result.success


def test_run_command_still_runs_ordinary_commands():
    assert command.run_command(["/bin/echo", "hi"]).stdout.strip() == "hi"
    assert command.run_command(["/bin/echo", "sudo"]).success  # the word as an argument is fine


SUDO_STRING = re.compile(r"^(?:/usr/bin/)?(?:sudo|su|doas)\s+\S|with administrator privileges")


# The sudoers audit titles ("sudo stays unlocked for 30 minutes") are prose about the sudo policy, not commands.
PROSE_ONLY = {"identity_accounts.py"}


def sudo_constructs(source, prose_ok=False):
    """Line numbers of code that builds a sudo/su/doas command or an administrator osascript."""
    hits = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.List, ast.Tuple)) and node.elts and isinstance(node.elts[0], ast.Constant) \
                and node.elts[0].value in {"sudo", "su", "doas", "/usr/bin/sudo"}:
            hits.append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value not in {"sudo", "sudo "} \
                and not (prose_ok and "administrator privileges" not in node.value) \
                and SUDO_STRING.search(node.value) and not node.value.startswith(("sudolens ", "  ")):
            hits.append(node.lineno)
        elif isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant) \
                and re.match(r"(?:/usr/bin/)?(?:sudo|su|doas)\b", str(node.values[0].value)):
            hits.append(node.lineno)
    return hits


def test_the_ast_scan_catches_every_common_way_to_build_a_sudo_command():
    assert sudo_constructs('x = ["sudo", "ls"]')
    assert sudo_constructs('x = ("/usr/bin/sudo", "-A")')
    assert sudo_constructs('x = "sudo launchctl list"')
    assert sudo_constructs('x = f"sudo {cmd}"')
    assert sudo_constructs('x = ["/usr/bin/sudo", "-A", "--", *argv]')
    assert sudo_constructs('s = "do shell script x with administrator privileges"')
    assert sudo_constructs('self.run_command("sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on")')
    assert not sudo_constructs('names = {"sudo", "su"}; hint = "run `sudo visudo` yourself"; ok = line.startswith("sudo ")')


def test_no_module_but_the_privilege_door_builds_sudo_or_administrator_commands():
    offenders = {}
    for path in sorted((REPO / "sudolens").rglob("*.py")):
        if path.name == "privilege.py":
            continue
        lines = sudo_constructs(path.read_text(), prose_ok=path.name in PROSE_ONLY)
        if lines:
            offenders[str(path.relative_to(REPO))] = lines
    assert offenders == {}


# ------------------------------------------------------------------ M2: display sleep

def test_display_sleep_is_validated_and_goes_through_the_door(monkeypatch):
    from sudolens.security import SecuritySettings

    calls = []
    monkeypatch.setattr(privilege, "run_privileged", lambda argv, *, control_id, **_: calls.append((argv, control_id)) or (0, "", ""))
    ss = SecuritySettings()
    assert ss.set_setting("display-sleep", "10") is True
    assert calls == [(["/usr/bin/pmset", "-a", "displaysleep", "10"], "security.set")]
    for bad in ("10; rm -rf /", "-1", "abc", "", None, "99999999"):
        assert ss.set_setting("display-sleep", bad) is False
    assert len(calls) == 1
