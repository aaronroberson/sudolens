"""The one administrator door: argv building, trust checks, approval tokens, ledger. Never runs sudo under test."""
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import privilege  # noqa: E402
from sudolens.gate import Gate  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASKPASS = os.path.join(REPO, "sudolens", "tui_askpass.sh")


@pytest.fixture(autouse=True)
def _isolated_broker(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    monkeypatch.setattr(privilege, "_broker", privilege.PrivilegeBroker(tmp_path / "ledger.jsonl"))
    monkeypatch.delenv("SUDO_ASKPASS", raising=False)


def _as_user(monkeypatch, uid=501):
    monkeypatch.setattr(os, "geteuid", lambda: uid)
    monkeypatch.setattr(sys, "platform", "darwin")


def ledger():
    return privilege.get_broker().read_ledger()


def test_root_runs_the_argv_directly(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert privilege.privileged_argv(["/bin/kill", "-TERM", "5"]) == [*privilege.CLEAN_ENV, "/bin/kill", "-TERM", "5"]


def test_askpass_uses_sudo_dash_a_dash_k_so_nothing_is_cached(monkeypatch):
    _as_user(monkeypatch)
    monkeypatch.setenv("SUDO_ASKPASS", ASKPASS)
    assert privilege.privileged_argv(["/bin/kill", "5"]) == [
        "/usr/bin/sudo", "-A", "-k", "--", *privilege.CLEAN_ENV, "/bin/kill", "5"]


def test_a_replaceable_askpass_is_refused(monkeypatch, tmp_path):
    _as_user(monkeypatch)
    helper = tmp_path / "askpass.sh"
    helper.write_text("#!/bin/sh\necho x\n")
    helper.chmod(0o777)  # anyone could swap its contents and read the password
    monkeypatch.setenv("SUDO_ASKPASS", str(helper))
    assert "writable" in privilege.askpass_problem(str(helper))
    code, _, err = privilege.run_privileged(["/bin/kill", "5"], control_id="c", runner=lambda a: (0, "", ""))
    assert code == 1 and "writable" in err
    assert ledger()[-1]["outcome"] == "refused"
    assert privilege.askpass_problem("relative") and privilege.askpass_problem(str(tmp_path / "missing"))
    helper.chmod(0o700)
    assert privilege.askpass_problem(str(helper)) == ""


def test_default_is_the_native_admin_prompt_with_a_quoted_command(monkeypatch):
    _as_user(monkeypatch)
    argv = privilege.privileged_argv(["/bin/cp", "a b", "/etc/hosts"])
    assert argv[:2] == ["/usr/bin/osascript", "-e"]
    assert "with administrator privileges" in argv[2] and "'a b'" in argv[2]


def test_run_privileged_uses_the_runner_and_records_the_ledger(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    seen = []

    def runner(argv):
        seen.append(argv)
        return 0, "ok", ""

    assert privilege.run_privileged(["/bin/kill", "-TERM", "9"], control_id="network.kill", runner=runner) == (0, "ok", "")
    assert seen == [[*privilege.CLEAN_ENV, "/bin/kill", "-TERM", "9"]]
    last = privilege.get_broker().last_elevation()
    assert last["control_id"] == "network.kill" and last["success"] is True and last["exit_code"] == 0
    assert last["via"] == "root" and last["outcome"] == "ran" and last["target"] == "/bin/kill -TERM 9"


def test_failed_authorization_is_nonzero_and_recorded_with_its_exit_status(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    code, _, err = privilege.run_privileged(["/bin/kill", "1"], control_id="c", runner=lambda a: (1, "", "User canceled."))
    assert code == 1 and "canceled" in err
    last = privilege.get_broker().last_elevation()
    assert last["success"] is False and last["exit_code"] == 1


def test_unsupported_platform_fails_without_running(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    monkeypatch.setattr(sys, "platform", "linux")
    called = []
    code, _, err = privilege.run_privileged(["/bin/kill", "1"], control_id="c", runner=lambda a: called.append(a) or (0, "", ""))
    assert code == 1 and not called and "macOS" in err


def test_elevated_argv_starts_from_a_clean_environment(monkeypatch):
    _as_user(monkeypatch)
    argv = privilege.privileged_argv(["/usr/bin/perl", "-e", "1"])
    assert "env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/perl" in argv[2]
    assert privilege.CLEAN_ENV[:2] == ["/usr/bin/env", "-i"]


def test_the_authorization_process_gets_a_minimal_environment(monkeypatch):
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
    monkeypatch.setenv("PERL5OPT", "-Mevil")
    monkeypatch.setenv("SUDO_ASKPASS", ASKPASS)
    env = privilege._runner_env()
    assert set(env) <= {"PATH", "LC_ALL", "HOME", "USER", "LOGNAME", "TMPDIR", "SUDO_ASKPASS"}
    assert env["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin"


@pytest.mark.parametrize("var", ["CI", "PYTEST_CURRENT_TEST"])
def test_run_privileged_refuses_under_ci_or_tests_without_a_runner(monkeypatch, var):
    monkeypatch.setenv(var, "1")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    code, _, err = privilege.run_privileged(["/bin/true"], control_id="c")
    assert code == 1 and "refusing to elevate" in err
    assert ledger()[-1]["outcome"] == "refused" and ledger()[-1]["exit_code"] is None


def test_an_untrusted_or_relative_binary_never_reaches_the_runner(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    called = []
    exe = tmp_path / "tool"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    for argv in (["tool"], [str(exe)]):
        code, _, err = privilege.run_privileged(argv, control_id="c", runner=lambda a: called.append(a) or (0, "", ""))
        assert code == 1 and "not running" in err
    assert not called and [e["outcome"] for e in ledger()] == ["refused", "refused"]


def test_trusted_binary_requires_root_ownership_and_no_group_other_write(tmp_path):
    exe = tmp_path / "tool"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    ok, reason = privilege.trusted_binary(str(exe))
    assert not ok and "not owned by root" in reason  # the test user owns it
    assert not privilege.trusted_binary("tool")[0]
    assert privilege.trusted_binary("/usr/bin/perl")[0]


# ------------------------------------------------------------- approval tokens

def test_a_token_is_bound_to_control_and_exact_command_and_is_single_use(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    gate = Gate()
    argv = ["/bin/kill", "-TERM", "9"]
    token = gate.approve("network.kill", "/bin/kill -TERM 9", risk="confirm")["token"]
    ran = []

    def runner(a):
        ran.append(a)
        return 0, "", ""

    # wrong control, then wrong command: refused, nothing runs, and the token survives (a mismatch does not consume it)
    assert privilege.run_privileged(argv, control_id="other", token=token, runner=runner)[0] == 1
    assert privilege.run_privileged(["/bin/kill", "-KILL", "9"], control_id="network.kill", token=token, runner=runner)[0] == 1
    assert not ran
    assert privilege.run_privileged(argv, control_id="network.kill", token=token, runner=runner)[0] == 0
    assert len(ran) == 1
    code, _, err = privilege.run_privileged(argv, control_id="network.kill", token=token, runner=runner)
    assert code == 1 and "already used" in err and len(ran) == 1


def test_elevate_validates_the_token_then_takes_the_same_path(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    token = Gate().approve("c.x", "/usr/bin/true --flag", risk="confirm")["token"]
    seen = []
    broker = privilege.get_broker()
    ok, out, code = broker.elevate(token=token, control_id="c.x", target="/usr/bin/true --flag",
                                   runner=lambda a: seen.append(a) or (0, "out", ""))
    assert (ok, out, code) == (True, "out", 0) and seen == [[*privilege.CLEAN_ENV, "/usr/bin/true", "--flag"]]
    entry = ledger()[-1]
    assert entry["control_id"] == "c.x" and entry["outcome"] == "ran" and entry["token_id"].startswith("tok:")
    # a wrong token runs nothing and is recorded as refused, with no exit code
    ok, out, code = broker.elevate(token="sudolens_wrong", control_id="c.x", target="/usr/bin/true --flag",
                                   runner=lambda a: seen.append(a) or (0, "", ""))
    assert (ok, code) == (False, None) and len(seen) == 1 and ledger()[-1]["outcome"] == "refused"


# ------------------------------------------------------------------ the ledger

def test_the_ledger_never_holds_a_token_password_output_or_environment(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SECRET_ENV", "hunter2-env")
    token = Gate().approve("c.y", "/usr/bin/true", risk="confirm")["token"]
    privilege.run_privileged(["/usr/bin/true"], control_id="c.y", token=token,
                             runner=lambda a: (0, "stdout-secret hunter2-out", "stderr-secret"))
    privilege.run_privileged(["/usr/bin/true", "--password", "hunter2-arg", "--api-key=hunter2-key", "x"], control_id="c.z",
                             runner=lambda a: (0, "", ""))
    text = privilege.get_broker().ledger_path.read_text()
    for needle in (token, "hunter2", "stdout-secret", "stderr-secret"):
        assert needle not in text
    assert "tok:" in text and "<redacted>" in text
    assert json.loads(text.splitlines()[-1])["target"] == "/usr/bin/true --password '<redacted>' '--api-key=<redacted>' x"


def test_the_ledger_file_is_private(tmp_path):
    path = tmp_path / "fresh" / "ledger.jsonl"
    privilege.PrivilegeBroker(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_bounded_commands_carry_their_own_deadline():
    assert privilege.bounded(["/usr/bin/fs_usage", "-w"], 5) == ["/usr/bin/perl", "-e", "alarm shift; exec @ARGV", "5",
                                                                "/usr/bin/fs_usage", "-w"]
