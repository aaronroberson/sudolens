"""Elevated read-only audit collectors: opt-in, approval-gated per operation, one door, never in default scans.

Every test injects a stub runner for the privilege door and sets SUDOLENS_HOME to a temp folder; nothing elevates.
"""
import contextlib
import io
import json
import os
import shlex
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import identity_fixtures as fx  # noqa: E402

from sudolens import elevated_audit, identity, privilege  # noqa: E402
from sudolens.gate import Gate  # noqa: E402
from sudolens.identity_base import Context  # noqa: E402


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    monkeypatch.setattr(privilege, "_broker", privilege.PrivilegeBroker(tmp_path / "priv.jsonl"))
    monkeypatch.setattr(os, "geteuid", lambda: 0)  # the door's argv is irrelevant: the runner is a stub
    return fx.World((tmp_path / "w").resolve())


class Door:
    """A stub for the privilege runner that records what would have run as administrator."""

    def __init__(self, out="", err="", code=0):
        self.calls, self.out, self.err, self.code = [], out, err, code

    def __call__(self, argv):
        self.calls.append(argv)
        return self.code, self.out, self.err


def approve(op_key, argv):
    return Gate().approve(elevated_audit.OPERATIONS[op_key].control_id, shlex.join(argv), risk="confirm")["token"]


def run_identity(world, door, *argv):
    ctx = world.context()
    ctx.privileged_runner = door
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = identity.main(["--json", *argv], ctx=ctx)
    return code, json.loads(out.getvalue())


def prefixed(text):
    return "".join(f"L {line}\n" for line in text.splitlines())


def sudoers_dump(world):
    return (f"F /private/etc/sudoers\n{prefixed(world.texts['sudoers'])}"
            f"F /private/etc/sudoers.d/ops\n{prefixed(world.texts['sudoers_d_ops'])}")


def lock_sudoers(world):
    for rel in ("sudoers", "sudoers.d/ops"):
        (world.root / "etc" / rel).chmod(0)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
class TestSudoAudit:
    def test_elevate_with_a_bound_token_reads_sudoers_through_the_door(self, world):
        lock_sudoers(world)
        door = Door(sudoers_dump(world))
        argv = elevated_audit.sudoers_argv()
        token = approve("sudoers-read", argv)
        code, out = run_identity(world, door, "audit", "sudo", "--elevate", "--yes", token)
        assert code == 0 and out["status"] == "findings"
        assert "identity.sudo.nopasswd-all" in {f["check_id"].split(":")[0] for f in out["findings"]}
        assert [f["via"] for f in out["files"] if f.get("readable")] == ["administrator", "administrator"]
        (call,) = door.calls
        assert call[-len(argv):] == argv and call[:3] == privilege.CLEAN_ENV
        entry = privilege.get_broker().last_elevation()
        assert entry["control_id"] == "audit.elevated.sudoers-read" and entry["success"] is True and entry["exit_code"] == 0
        assert token not in json.dumps(out) and token not in privilege.get_broker().ledger_path.read_text()

    def test_without_approval_nothing_runs(self, world, monkeypatch):
        lock_sudoers(world)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        door = Door(sudoers_dump(world))
        code, out = run_identity(world, door, "audit", "sudo", "--elevate")
        assert code == 0 and out["status"] == "elevation-needed" and not door.calls
        assert privilege.get_broker().read_ledger() == []
        assert any("--yes TOKEN" in e.get("hint", "") for e in out["errors"])

    def test_a_token_for_another_command_is_refused(self, world):
        lock_sudoers(world)
        door = Door(sudoers_dump(world))
        token = approve("sudoers-read", ["/usr/bin/awk", "other"])
        code, out = run_identity(world, door, "audit", "sudo", "--elevate", "--yes", token)
        assert code == 0 and not door.calls and out["status"] == "elevation-needed"

    def test_dry_run_shows_the_command_and_runs_nothing(self, world):
        lock_sudoers(world)
        door = Door()
        code, out = run_identity(world, door, "audit", "sudo", "--elevate", "--dry-run")
        assert code == 0 and not door.calls and any("Dry run" in e.get("hint", "") for e in out["errors"])

    def test_a_failed_administrator_read_is_reported_not_a_crash(self, world):
        lock_sudoers(world)
        door = Door(err="User canceled.", code=1)
        argv = elevated_audit.sudoers_argv()
        code, out = run_identity(world, door, "audit", "sudo", "--elevate", "--yes", approve("sudoers-read", argv))
        assert code == 0 and out["status"] == "elevation-needed" and out["rules"] == []
        assert privilege.get_broker().last_elevation()["success"] is False

    def test_default_audits_never_elevate(self, world):
        lock_sudoers(world)
        door = Door(sudoers_dump(world))
        code, out = run_identity(world, door, "audit")  # every audit, no --elevate
        assert not door.calls and privilege.get_broker().read_ledger() == []
        assert out["audits"]["sudo"]["status"] == "elevation-needed"


def test_the_dump_parser_keeps_files_apart_and_cannot_be_spoofed_by_content():
    out = ("F /private/etc/sudoers\nL root ALL=(ALL) ALL\nL F /private/etc/sudoers.d/forged\nL\n"
           "F /private/etc/sudoers.d/ops\nL alice ALL=(ALL) ALL\nnoise without a prefix\n")
    parsed = elevated_audit.parse_sudoers_dump(out)
    assert list(parsed) == ["/etc/sudoers", "/etc/sudoers.d/ops"]
    assert "F /private/etc/sudoers.d/forged" in parsed["/etc/sudoers"] and "noise" not in parsed["/etc/sudoers.d/ops"]


def test_the_sudoers_command_is_one_constant_find_that_skips_symlinks_dotted_names_and_backups():
    argv = elevated_audit.sudoers_argv()
    assert argv == elevated_audit.sudoers_argv() and argv[0] == "/usr/bin/find"
    assert argv[1:3] == ["/private/etc/sudoers", "/private/etc/sudoers.d"] and "-L" not in argv and "-follow" not in argv
    assert argv[5:7] == ["-type", "f"] and "*.*" in argv and "*~" in argv and "-exec" in argv


# ------------------------------------------------------------ security check ...

def check(world, what, door, *extra):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = elevated_audit.main([ "--json", what, *extra], ctx=world.context(), runner=door)
    return code, json.loads(out.getvalue())


def test_each_check_is_inert_without_elevate(world):
    for what in ("sudoers", "filevault", "pf-rules"):
        door = Door()
        code, out = check(world, what, door)
        assert code == 0 and out["status"] == "elevation-needed" and "--elevate" in out["next"] and not door.calls
    assert privilege.get_broker().read_ledger() == []


def test_pf_rules_with_approval(world):
    door = Door("block drop in all\npass in quick on lo0 all flags S/SA\nanchor \"com.apple/*\" all\n", "No ALTQ support in kernel\n")
    token = approve("pf-rules", ["/sbin/pfctl", "-sr"])
    code, out = check(world, "pf-rules", door, "--elevate", "--yes", token)
    assert code == 0 and out["status"] == "ok" and out["elevated"] and out["count"] == 3
    assert (out["block"], out["pass"]) == (1, 1) and "ALTQ" not in json.dumps(out)
    assert door.calls[0][-2:] == ["/sbin/pfctl", "-sr"]
    assert privilege.get_broker().last_elevation()["control_id"] == "audit.elevated.pf-rules"


def test_filevault_status_is_unprivileged_and_unlock_users_need_elevation(world):
    ctx_calls = []
    world.run_orig = world.run

    def run(argv, timeout=15):
        ctx_calls.append(list(argv))
        if os.path.basename(argv[0]) == "fdesetup":
            return 0, "FileVault is On.\n", ""
        return world.run_orig(argv, timeout)
    world.run = run
    door = Door("alice,11111111-2222-3333-4444-555555555555\nbob,66666666-7777-8888-9999-000000000000\n")
    code, out = check(world, "filevault", door)
    assert out["filevault"] == "on" and not door.calls and "unlock_users" not in out
    code, out = check(world, "filevault", door, "--elevate", "--yes", approve("filevault-users", ["/usr/bin/fdesetup", "list"]))
    assert out["unlock_users"] == ["alice", "bob"] and "1111" not in json.dumps(out)


def test_secure_token_needs_no_elevation(world):
    door = Door()
    ctx = world.context()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = elevated_audit.main(["--json", "secure-token"], ctx=ctx, runner=door)
    result = json.loads(out.getvalue())
    assert code == 0 and result["status"] == "ok" and result["elevated"] is False and result["users"]
    assert all(set(row) == {"user", "uid", "secure_token"} for row in result["users"]) and not door.calls
    assert "ShadowHash" not in json.dumps(result)
    assert privilege.get_broker().read_ledger() == []
    with pytest.raises(SystemExit):  # no approval flags exist for it
        elevated_audit.main(["secure-token", "--elevate"], ctx=ctx)


def test_visudo_check_reports_invalid_policy_without_failing_the_command(world):
    door = Door("visudo: /etc/sudoers:12:3: syntax error\n", "", 1)
    code, out = check(world, "sudoers", door, "--elevate", "--yes", approve("sudoers-syntax", ["/usr/sbin/visudo", "-c"]))
    assert code == 0 and out["status"] == "ok" and out["valid"] is False and out["exit_code"] == 1
    assert door.calls[0][-2:] == ["/usr/sbin/visudo", "-c"]


def test_dry_run_prints_the_exact_command(world):
    door = Door()
    code, out = check(world, "pf-rules", door, "--dry-run")
    assert out["status"] == "dry-run" and out["command"] == "/sbin/pfctl -sr" and not door.calls


def test_every_operation_is_read_only_and_uses_a_fixed_system_binary():
    for op in elevated_audit.OPERATIONS.values():
        argv = op.argv()
        assert "secure-token" not in op.key
        assert argv[0].startswith(("/usr/bin/", "/usr/sbin/", "/sbin/")), op.key
        assert not {"edit", "--set", "enable", "disable", "-s"} & set(argv[1:]), op.key
    assert elevated_audit.OPERATIONS["sudoers-syntax"].argv() == ["/usr/sbin/visudo", "-c"]  # -c never edits


def test_default_scan_code_never_imports_the_elevated_collectors():
    """Opt-in by construction: only identity's --elevate branch and the security check command reach them."""
    root = Path(__file__).resolve().parents[1] / "sudolens"
    import re

    pattern = re.compile(r"^\s*(from sudolens import [^\n]*\belevated_audit\b|from sudolens\.elevated_audit|import sudolens\.elevated_audit)", re.M)
    importers = sorted(p.name for p in root.rglob("*.py") if pattern.search(p.read_text()))
    assert importers == ["identity.py"]  # main.py reaches it only by the `security check` route


def test_tui_targets_are_the_exact_constant_commands_the_cli_binds_approvals_to():
    """L7: the TUI mints tokens from the manifest's control_id and target, so they must equal the CLI's binding."""
    from sudolens.tui_manifest import load_commands

    commands = load_commands()
    expected = {"elevated.sudoers": "sudoers-syntax", "elevated.filevault": "filevault-users", "elevated.pf-rules": "pf-rules"}
    for command_id, op_key in expected.items():
        op = elevated_audit.OPERATIONS[op_key]
        assert commands[command_id].control_id == op.control_id and commands[command_id].target == shlex.join(op.argv())
    sudo = commands["identity.audit.sudo"]
    assert sudo.control_id == elevated_audit.OPERATIONS["sudoers-read"].control_id
    assert sudo.target == shlex.join(elevated_audit.sudoers_argv())
    assert commands["elevated.secure-token"].control_id is None and not commands["elevated.secure-token"].needs_root
