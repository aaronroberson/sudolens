"""Identity (read-only): parsers on recorded text, stubbed runner, unavailable paths, redaction.

Every test uses the synthetic machine from ``identity_fixtures.py``; nothing reads
this host's accounts, keys or keychains.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import identity_fixtures as fx  # noqa: E402

from sudolens import identity, identity_accounts as acc, identity_keychain as kc, identity_perms as perms  # noqa: E402
from sudolens import identity_sessions as ses, identity_ssh as sshmod  # noqa: E402
from sudolens.identity_base import Context, Report, scrub, scrub_text  # noqa: E402
from sudolens.routing.resolve import resolve  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def world(tmp_path):
    return fx.World(tmp_path.resolve())


def run_cli(world_or_ctx, *argv):
    ctx = world_or_ctx.context() if hasattr(world_or_ctx, "context") else world_or_ctx
    out = io.StringIO()
    with mock.patch("sudolens.identity_base.now", return_value=fx.FIXED_STAMP), contextlib.redirect_stdout(out):
        code = identity.main(list(argv), ctx=ctx)
    return code, out.getvalue()


def run_json(world, *argv):
    code, text = run_cli(world, "--json", *argv)
    return code, json.loads(text)


# ------------------------------------------------------------ committed fixtures

def test_committed_fixtures_match_the_builder():
    result = subprocess.run([sys.executable, str(REPO / "scripts" / "build_identity_fixtures.py"), "--check"],
                            capture_output=True, text=True, cwd=REPO, env={**os.environ, "PYTHONPATH": str(REPO)})
    assert result.returncode == 0, result.stderr


def test_recorded_texts_are_synthetic():
    blob = json.dumps(fx.recorded_texts())
    for real in (os.environ.get("USER", "-"), os.path.expanduser("~")):
        assert real not in blob


# ----------------------------------------------------------------------- users

def test_users_parse_recorded_directory(world):
    code, out = run_json(world, "list", "users", "--all")
    assert code == 0
    users = {u["name"]: u for u in out["users"]}
    assert users["alice"]["admin"] is True and users["alice"]["secure_token"] is True
    assert users["alice"]["current"] is True and users["alice"]["groups"] == ["admin", "com.apple.access_ssh", "staff"]
    assert users["bob"]["admin"] is False and users["bob"]["secure_token"] is False
    assert users["carol"]["hidden"] is True
    assert users["_example"]["system"] is True and users["_example"]["interactive_shell"] is True
    assert users["daemon"]["interactive_shell"] is False
    assert out["filevault"] == "on" and out["status"] == "ok"


def test_users_list_hides_service_accounts_unless_asked(world):
    _, out = run_json(world, "list", "users")
    assert {u["name"] for u in out["users"]} == {"root", "alice", "bob", "carol"}


def test_users_show_reports_effective_groups_and_unknown_user(world):
    _, out = run_json(world, "show", "user", "alice")
    assert out["name"] == "alice" and "everyone" in out["groups"]
    code, out = run_json(world, "show", "user", "nobody-here")
    assert code == 1 and out["errors"][0]["hint"]


def test_users_audit_findings(world):
    _, out = run_json(world, "audit", "users")
    titles = {f["check_id"].split(":")[0] for f in out["findings"]}
    assert {"identity.users.hidden", "identity.users.service-shell", "identity.users.admins"} <= titles
    assert out["findings"]
    assert all(f["severity"] in {"critical", "high", "medium", "low", "info"} for f in out["findings"])


def test_uid0_and_enabled_root_are_flagged():
    records = [
        {"RecordName": ["root"], "UniqueID": ["0"], "PrimaryGroupID": ["0"], "UserShell": ["/bin/sh"],
         "AuthenticationAuthority": [";ShadowHash;"]},
        {"RecordName": ["toor"], "UniqueID": ["0"], "PrimaryGroupID": ["0"], "UserShell": ["/bin/sh"]},
    ]
    from plistlib import dumps

    def runner(argv, timeout=15):
        return 0, dumps([{f"dsAttrTypeStandard:{k}": v for k, v in r.items()} for r in records]).decode(), ""

    ctx = Context(runner=runner)
    report = Report("identity.users")
    users = acc.build_users(ctx, report, check_admin=False)
    acc.audit_users(users, ctx, report)
    codes = {f["check_id"].split(":")[0]: f["severity"] for f in report.findings}
    assert codes["identity.users.uid0"] == "critical" and codes["identity.users.root-enabled"] == "high"


# ---------------------------------------------------------------------- groups

def test_groups_members_follow_nested_groups_and_guids(world):
    _, out = run_json(world, "list", "members", "admin")
    rows = {(m["member"], m["kind"], m["via"]) for m in out["members"]}
    assert ("alice", "user", "direct") in rows and ("ops", "group", "direct") in rows
    assert ("carol", "user", "nested") in rows and ("bob", "user", "nested") in rows


def test_groups_audit_and_show(world):
    _, out = run_json(world, "audit", "groups")
    codes = {f["check_id"].split(":")[0] for f in out["findings"]}
    assert {"identity.groups.wheel-extra", "identity.groups.dangling-member", "identity.groups.duplicate-gid",
            "identity.groups.remote-access"} <= codes
    _, shown = run_json(world, "show", "group", "admin")
    assert shown["admin_equivalent"] is True and shown["nested_groups"] == ["ops"]
    code, _ = run_json(world, "show", "group", "missing")
    assert code == 1


def test_directory_failure_is_unavailable_not_a_crash(tmp_path):
    ctx = Context(runner=lambda argv, timeout=15: (1, "", "dscl: boom"), root=tmp_path, home=tmp_path)
    code, out = run_json(ctx, "list", "users")
    assert code == 1 and out["status"] == "unavailable" and out["users"] == []
    assert out["errors"][0]["hint"]


# ------------------------------------------------------------------------ sudo

def test_sudoers_parser_rules_defaults_and_includes():
    parsed = acc.parse_sudoers("sudoers", "Defaults:bob !authenticate, timestamp_timeout=30\n"
                                          "bob, %wheel ALL = (root) NOPASSWD: /bin/ls, /bin/cat \\\n   , PASSWD: /bin/rm\n"
                                          "#includedir /etc/sudoers.d\n# a comment\nUser_Alias ADMINS = a, b\n")
    assert parsed["includes"] == [("includedir", "/etc/sudoers.d")]
    assert [d["setting"] for d in parsed["defaults"]] == ["!authenticate", "timestamp_timeout=30"]
    rules = parsed["rules"]
    subjects = {(r["subject"], r["subject_kind"]) for r in rules}
    assert subjects == {("bob", "user"), ("%wheel", "group")}
    first = next(r for r in rules if r["subject"] == "bob" and r["nopasswd"])
    assert first["runas"] == "(root)" and first["commands"] == ["/bin/ls", "/bin/cat"]
    assert any(r for r in rules if not r["nopasswd"] and r["commands"] == ["/bin/rm"])


def test_sudo_audit_on_synthetic_policy(world):
    code, out = run_json(world, "audit", "sudo")
    assert code == 0
    codes = {f["check_id"].split(":")[0] for f in out["findings"]}
    assert {"identity.sudo.nopasswd-all", "identity.sudo.nopasswd-shell", "identity.sudo.no-authenticate",
            "identity.sudo.long-timeout", "identity.sudo.env-keep-loader", "identity.sudo.setenv",
            "identity.sudo.wildcard", "identity.sudo.shared-tickets", "identity.sudo.full-access"} <= codes
    paths = {f["path"] for f in out["files"]}
    assert "/etc/sudoers" in paths and "/etc/sudoers.d/ops" in paths
    # the drop-in whose name has a dot is ignored by sudo, so its NOPASSWD grant is not a rule
    assert not any(r["source"].endswith("old.bak") for r in out["rules"])


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_unreadable_sudoers_reports_elevation_needed_and_never_prompts(world):
    (world.root / "etc" / "sudoers").chmod(0)
    (world.root / "etc" / "sudoers.d" / "ops").chmod(0)
    code, out = run_json(world, "audit", "sudo")
    try:
        # not a failure: exit 0, a clear status and the exact next step
        assert code == 0 and out["status"] == "elevation-needed" and out["rules"] == []
        assert any("elevation needed" in e["message"] and "--elevate" in e.get("hint", "") for e in out["errors"])
        assert not any("sudo" == c[0].split("/")[-1] for c in world.calls)
    finally:
        (world.root / "etc" / "sudoers").chmod(0o440)
        (world.root / "etc" / "sudoers.d" / "ops").chmod(0o440)


def test_sudoers_files_writable_by_others_are_findings(world):
    (world.root / "etc" / "sudoers.d" / "ops").chmod(0o666)
    _, out = run_json(world, "audit", "sudo")
    assert "identity.sudo.file-writable" in {f["check_id"].split(":")[0] for f in out["findings"]}


# ----------------------------------------------------------------- permissions

def test_permissions_audit_flags_world_writable_home_and_loose_keys(world):
    _, out = run_json(world, "audit", "permissions")
    by_title = " | ".join(f["title"] for f in out["findings"])
    assert "/Users/bob" in by_title and "world-writable" in by_title
    assert "~/.netrc" in by_title and "~/.ssh/id_rsa" in by_title and "ACL entry grants write" in by_title
    assert next(f for f in out["findings"] if "/Users/bob" in f["title"])["severity"] == "high"


def test_permissions_show_has_acl_owner_and_missing_paths(world):
    _, out = run_json(world, "show", "permissions")
    rows = {p["path"]: p for p in out["paths"]}
    assert rows["/etc/passwd"]["status"] == "ok" and rows["/etc/passwd"]["owner"] == "root"
    assert rows["/etc/shadow"]["status"] == "missing"
    assert rows["~/.ssh"]["acl"] and rows["~/.ssh"]["acl_checked"] is True
    assert not any(k.startswith("_") for row in rows.values() for k in row)


def test_permissions_show_for_one_path(world):
    _, out = run_json(world, "show", "permissions", str(world.home / ".netrc"))
    assert out["paths"][0]["mode"] == "0644" and out["paths"][0]["path"] == "~/.netrc"


def test_wrong_owner_is_a_finding(world):
    ctx = world.context()
    spec = next(s for s in perms.USER_SPECS if s.path == ".netrc")
    real = ctx.lstat

    def stranger(path):
        fields = list(real(path))
        fields[4] = 999 if path.name == ".netrc" else fields[4]
        return os.stat_result(fields)

    ctx.lstat = stranger
    row = perms.evaluate(spec, ctx, with_acl=False)
    assert any("owned by 999" in issue for issue in row["issues"]) and row["severity"] == "high"


def test_scanner_uses_the_shared_permission_code(monkeypatch, tmp_path):
    from sudolens.scanner import SecurityScanner

    called = {}
    real = perms.scan_checks

    def spy(home, ctx=None):
        called["home"] = home
        return real(home, Context(home=tmp_path, root=tmp_path))

    monkeypatch.setattr(perms, "scan_checks", spy)
    scanner = SecurityScanner.__new__(SecurityScanner)
    scanner.findings = []
    scanner._check_file_permissions()
    assert "home" in called
    assert all(c["domain"] == "permissions" for c in scanner.permission_results)


def test_scan_checks_keep_the_scanner_shapes(world):
    found, checks = perms.scan_checks(world.home, world.context())
    names = {c["name"]: c for c in checks}
    assert names["Protected: ~/.netrc"]["status"] == "medium" and names["Protected: ~/.netrc"]["fixable"] is True
    assert names["Protected: ~/.netrc"]["fix_cmd"] == f"chmod 600 {world.home / '.netrc'}"  # absolute: fix_permission_issues parses it
    assert names["Protected: ~/.kube/config"]["status"] == "n/a"
    assert {"severity", "category", "item", "description", "recommendation"} <= set(found[0])


# ------------------------------------------------------------------------- ssh

def test_ssh_keys_are_fingerprints_only(world):
    _, out = run_json(world, "list", "ssh-keys")
    keys = {k["path"]: k for k in out["keys"]}
    ed = keys["~/.ssh/id_ed25519"]
    assert ed["kind"] == "private" and ed["encrypted"] is False and ed["fingerprint"].startswith("SHA256:")
    assert ed["key_type"] == "ed25519" and ed["bits"] == 256
    rsa = keys["~/.ssh/id_rsa"]
    assert rsa["key_type"] == "rsa" and rsa["bits"] == 1024 and rsa["mode"] == "0644"
    assert keys["~/.ssh/id_ed25519.pub"]["comment"] == "[redacted]"


def test_authorized_keys_options_are_names_only(world):
    _, out = run_json(world, "list", "authorized-keys")
    rows = out["keys"]
    assert [r["line"] for r in rows] == [2, 3, 4]
    assert rows[0]["options"] == ["command", "from", "no-pty"] and rows[0]["restricted"] is True
    assert rows[1]["restricted"] is False and rows[2]["key_type"] == "dsa"


def test_ssh_audit_findings(world):
    _, out = run_json(world, "audit", "ssh")
    codes = {f["check_id"].split(":")[0] for f in out["findings"]}
    assert {"identity.ssh.weak-key", "identity.ssh.private-key-permissions", "identity.ssh.unencrypted-private-key",
            "identity.ssh.authorized-keys", "identity.ssh.unrestricted-authorized-key"} <= codes


def test_missing_ssh_folder_is_empty_not_an_error(tmp_path):
    ctx = Context(runner=lambda a, t=15: (127, "", ""), root=tmp_path, home=tmp_path)
    code, out = run_json(ctx, "list", "ssh-keys")
    assert code == 0 and out["keys"] == [] and out["errors"] == []


def test_fingerprint_algorithm_matches_the_openssh_format():
    # sha256 of the blob, base64, no padding: the format `ssh-keygen -l` prints
    line, b64 = fx.public_key("ed25519", "x")
    info = sshmod.parse_public_line(line)
    import base64
    import hashlib
    expected = base64.b64encode(hashlib.sha256(base64.b64decode(b64)).digest()).decode().rstrip("=")
    assert info["fingerprint"] == "SHA256:" + expected and info["bits"] == 256


def test_private_key_probe_discards_the_public_output(world):
    ctx = world.context()
    path = world.home / ".ssh" / "id_ed25519"
    state = sshmod.private_key_state(ctx, path)
    assert set(state) <= {"key_type", "bits", "fingerprint", "encrypted"} and state["encrypted"] is False


# -------------------------------------------------------------------- keychain

def test_keychain_parsers():
    assert kc.parse_keychain_list('    "/a/b.keychain-db"\n    "/c d/e.keychain"\n') == ["/a/b.keychain-db", "/c d/e.keychain"]
    assert kc.parse_keychain_info('Keychain "x" no-timeout\n')["lock_timeout_seconds"] is None
    info = kc.parse_keychain_info('Keychain "x" lock-on-sleep timeout=300s\n')
    assert info["lock_on_sleep"] is True and info["lock_timeout_seconds"] == 300


def test_keychain_list_and_audit(world):
    _, out = run_json(world, "list", "keychains", "--credentials")
    items = {i["name"]: i for i in out["items"]}
    assert items["login.keychain-db"]["default"] is True and items["login.keychain-db"]["lock_timeout_seconds"] is None
    assert items["work.keychain-db"]["lock_timeout_seconds"] == 7200
    assert items[".netrc"]["kind"] == "credential-file" and items[".netrc"]["holds_token"] is True
    assert items["config.json"]["holds_token"] is False
    _, audit = run_json(world, "audit", "keychain")
    codes = {f["check_id"].split(":")[0] for f in audit["findings"]}
    assert {"identity.keychain.no-autolock", "identity.keychain.writable", "identity.keychain.plaintext-credentials",
            "identity.keychain.long-timeout"} <= codes


def test_keychain_without_security_tool_is_unavailable(tmp_path):
    ctx = Context(runner=lambda a, t=15: (127, "", "no such file"), root=tmp_path, home=tmp_path)
    code, out = run_json(ctx, "list", "keychains")
    assert code == 1 and out["status"] == "unavailable" and out["items"] == []


def test_security_dump_and_secret_flags_are_never_used(world):
    for argv in (["list", "keychains", "--credentials"], ["audit", "keychain"]):
        run_cli(world, "--json", *argv)
    secured = [c for c in world.calls if os.path.basename(c[0]) == "security"]
    assert secured, "the security tool was never called"
    for call in secured:
        assert call[1] in {"list-keychains", "default-keychain", "show-keychain-info"}
        assert not {"-d", "-g", "dump-keychain", "find-generic-password", "find-internet-password"} & set(call)


# -------------------------------------------------------------------- sessions

def test_sessions_parse_who_last_and_screen_sharing(world):
    _, out = run_json(world, "list", "sessions")
    rows = out["sessions"]
    kinds = {(r["user"], r["kind"], r["tty"]) for r in rows}
    assert ("alice", "console", "console") in kinds and ("alice", "ssh", "ttys001") in kinds
    assert any(r["kind"] == "screen-sharing" and r["host"] == "198.51.100.4" and r["active"] for r in rows)
    assert not any(r["user"] in {"reboot", "wtmp"} for r in rows)
    still = [r for r in rows if r["tty"] == "ttys000" and r["user"] == "alice"]
    assert len(still) == 1  # `who` and `last` agree: one row


def test_sessions_redact_ips(world):
    _, out = run_json(world, "--redact-ips", "list", "sessions")
    hosts = {r["host"] for r in out["sessions"]}
    assert "203.0.113.*" in hosts and "198.51.100.*" in hosts and not any(h.endswith(".7") for h in hosts)


def test_parse_last_forms():
    rows = ses.parse_last("bob  ttys003  10.1.2.3   Mon Jan  5 03:04 - 03:09  (00:05)\n"
                          "bob  ttys004               Tue Jan  6 03:04   still logged in\n")
    assert rows[0]["host"] == "10.1.2.3" and rows[0]["ended"] == "03:09" and rows[0]["kind"] == "ssh"
    assert rows[1]["active"] is True and rows[1]["host"] == ""


# ------------------------------------------------------------------- redaction

SECRETS = ["SYNTHETIC-NOT-A-KEY", fx.FAKE_HASH, "cdcdcdcdcdcd", "abababababab", "not-a-real-password",
           "alice@example.invalid", "ci-bot", "second-laptop", "old-laptop", "198.51.100.0/24", "/usr/bin/true",
           "SALTED-SHA512", "SYNTHETIC-KEYCHAIN"]


def all_outputs(world):
    texts = []
    for argv in fx.fixture_commands().values():
        for flag in (["--json"], []):
            code, text = run_cli(world, *flag, *argv)
            texts.append(text)
    return "\n".join(texts)


def test_no_key_material_hash_or_secret_in_any_output(world):
    blob_texts = [fx.public_key("ed25519", "alice-ed25519")[1], fx.public_key("rsa1024", "alice-rsa")[1],
                  fx.public_key("dsa", "alice-dsa")[1], fx.public_key("ed25519", "bastion")[1],
                  fx.public_key("rsa4096", "laptop")[1]]
    text = all_outputs(world)
    for secret in SECRETS + blob_texts:
        assert secret not in text, f"leaked {secret[:24]}"
    assert "BEGIN OPENSSH" not in text


def test_committed_fixtures_hold_no_secrets():
    text = "".join(p.read_text() for p in (REPO / "tests" / "fixtures" / "cli").glob("identity.*.json"))
    for secret in SECRETS:
        assert secret not in text


def test_scrub_removes_blobs_hashes_and_pem():
    pub = fx.public_key("ed25519", "z")[0]
    dirty = {"a": pub, "b": ["-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"],
             "c": fx.FAKE_HASH, "d": "e" * 130, "ok": "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}
    cleaned = scrub(dirty)
    assert "AAAA" not in json.dumps(cleaned) and "MIIB" not in json.dumps(cleaned)
    assert fx.FAKE_HASH not in json.dumps(cleaned) and "e" * 130 not in json.dumps(cleaned)
    assert cleaned["ok"] == dirty["ok"]  # fingerprints and ordinary text stay
    assert scrub_text("/System/Library/Frameworks/Some.framework") == "/System/Library/Frameworks/Some.framework"


def test_collectors_only_run_read_only_tools(world):
    all_outputs(world)
    allowed = {"dscl", "dseditgroup", "id", "fdesetup", "ssh-keygen", "security", "who", "last", "netstat", "ls"}
    used = {os.path.basename(c[0]) for c in world.calls}
    assert used <= allowed
    assert not any("sudo" in c[0] for c in world.calls)
    sec = [c for c in world.calls if os.path.basename(c[0]) == "security"]
    assert {c[1] for c in sec} <= {"list-keychains", "default-keychain", "show-keychain-info"}
    keygen = [c for c in world.calls if os.path.basename(c[0]) == "ssh-keygen"]
    assert all(c[1:4] == ["-y", "-P", ""] for c in keygen)


# ---------------------------------------------------------------------- wiring

def test_route_and_command_surface():
    route = resolve(["identity", "list", "users"])
    assert route.handler == "identity" and route.rest == ("users",)
    assert resolve(["identity"]).handler == "identity"
    from sudolens.main import COMMAND_MODULES
    assert COMMAND_MODULES["identity"] == "identity"


def test_every_manifest_command_parses():
    from sudolens.tui_manifest import load_commands

    parser = identity.build_parser()
    for command in load_commands().values():
        if command.group == "identity":
            argv = [a for a in command.argv[1:]]
            argv += ["x"] if any(a.required and not a.option for a in command.args) else []
            assert parser.parse_args(argv).verb == command.argv[1]


def test_flags_work_before_and_after_the_action(world):
    for argv in (["--json", "list", "users"], ["list", "users", "--json"]):
        code, text = run_cli(world, *argv)
        assert json.loads(text)["status"] == "ok"


def test_bare_identity_without_a_terminal_prints_help(capsys):
    with mock.patch("sys.stdin.isatty", return_value=False):
        assert identity.main([]) == 2
    assert "audit" in capsys.readouterr().out


def test_old_flat_names_do_not_exist():
    assert resolve(["users"]) is None and resolve(["ssh"]) is None
    with pytest.raises(SystemExit):
        identity.build_parser().parse_args(["users", "list"])
    assert resolve(["identity", "users", "list"]).rest == ("users", "list")  # reaches the parser, which rejects it


# ------------------------------------------------------- review regressions

def _openssh_key(cipher: bytes) -> str:
    import base64
    import struct
    raw = b"openssh-key-v1\x00" + struct.pack(">I", len(cipher)) + cipher + b"\x00" * 40
    body = base64.b64encode(raw).decode()
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"


def test_padded_authorized_keys_cannot_hide_a_key(world):
    key, _ = fx.public_key("ed25519", "hidden")
    path = world.home / ".ssh" / "authorized_keys"
    path.write_text("#pad\n" * 40_000 + key + "\n")  # ~200 KiB, key on the last line
    assert path.stat().st_size > 64 * 1024
    _, out = run_json(world, "list", "authorized-keys")
    assert [k["line"] for k in out["keys"]] == [40_001]


def test_authorized_keys_line_limit_is_reported_as_partial(world, monkeypatch):
    monkeypatch.setattr(sshmod, "MAX_AUTHORIZED_LINES", 2)
    code, out = run_json(world, "list", "authorized-keys")
    assert code == 0 and out["status"] == "partial"
    assert any(e.get("kind") == "partial" and "more than 2 lines" in e["message"] for e in out["errors"])


def test_oversized_non_key_files_are_reported_not_silently_skipped(world):
    (world.home / ".ssh" / "huge").write_text("x" * (70 * 1024))
    _, out = run_json(world, "list", "ssh-keys")
    assert any("huge skipped" in e["message"] for e in out["errors"]) and out["status"] == "partial"


def test_permission_fix_never_widens_access(world):
    ctx = world.context()
    bob = world.root / "Users" / "bob"
    home_spec = perms.Spec("/Users/bob", "Home folder", "system", 0o755, "no-write", "any")
    bob.chmod(0o770)
    row = perms.evaluate(home_spec, ctx, with_acl=False, base=bob)
    assert row["fix"].startswith("chmod 750 ") and row["severity"] == "medium"
    bob.chmod(0o750)  # a stock default: accepted
    assert perms.evaluate(home_spec, ctx, with_acl=False, base=bob)["status"] == "ok"
    spec = next(s for s in perms.USER_SPECS if s.path == ".netrc")
    (world.home / ".netrc").chmod(0o444)  # tighten to 400, never "chmod 600"
    assert perms.evaluate(spec, ctx, with_acl=False)["fix"].startswith("chmod 400 ")


def test_owner_check_ignores_user_env_and_follows_the_home_owner(world):
    ctx = world.context()
    ctx.user, ctx.uid = "root", 0  # what `sudo sudolens scan` looks like to a $USER-based check
    spec = next(s for s in perms.USER_SPECS if s.path == ".netrc")
    row = perms.evaluate(spec, ctx, with_acl=False)
    assert not any("owned by" in i for i in row["issues"])
    found, _ = perms.scan_checks(world.home, ctx)
    assert not any("owned by" in f["description"] for f in found)


def test_default_context_user_comes_from_the_uid_not_the_environment(monkeypatch):
    import pwd
    monkeypatch.setenv("USER", "someone-else")
    monkeypatch.setenv("LOGNAME", "someone-else")
    assert Context().user == pwd.getpwuid(os.getuid()).pw_name


def test_stock_mac_noise_is_not_reported(world):
    ctx = world.context()
    users = [dict(name=n, uid=270, system=True, interactive_shell=True, shell="/bin/bash", hidden=False, admin=False,
                  secure_token=None, home="", groups=[]) for n in ("_mbsetupuser", "_uucp")]
    report = Report("identity.users")
    acc.audit_users(users, ctx, report)
    assert report.findings == []
    _, out = run_json(world, "audit", "keychain")
    login = next(f for f in out["findings"] if f["check_id"].startswith("identity.keychain.no-autolock"))
    assert login["severity"] == "low"  # the default login keychain
    paths = {r["path"] for r in run_json(world, "show", "permissions")[1]["paths"]}
    assert "~/.docker/config.json" not in paths


def test_credential_files_are_flagged_only_with_a_token(world):
    secret = "ghp_examplenotarealtoken0123456789"
    (world.home / ".docker" / "config.json").write_text('{"auths": {"r.example": {"auth": "%s"}}}' % secret)
    (world.home / ".npmrc").write_text("registry=https://r.example/\n")
    (world.home / ".config" / "gh").mkdir(parents=True)
    (world.home / ".config" / "gh" / "hosts.yml").write_text("github.com:\n  oauth_token: %s\n" % secret)
    _, text = run_cli(world, "--json", "audit", "keychain")
    by_id = {f["check_id"]: f["severity"] for f in json.loads(text)["findings"]}
    assert by_id["identity.keychain.plaintext-credentials:~/.docker/config.json"] == "low"
    assert by_id["identity.keychain.plaintext-credentials:~/.config/gh/hosts.yml"] == "low"
    assert by_id["identity.keychain.credential-file:~/.npmrc"] == "info"
    assert secret not in text and secret not in run_cli(world, "audit", "keychain")[1]
    assert secret not in run_cli(world, "--json", "list", "keychains", "--credentials")[1]


def test_include_of_the_same_folder_by_two_spellings_is_parsed_once(world):
    (world.root / "private").mkdir()
    (world.root / "private" / "etc").symlink_to(world.root / "etc")
    sudoers = world.root / "etc" / "sudoers"
    sudoers.chmod(0o640)
    sudoers.write_text(sudoers.read_text() + "#includedir /private/etc/sudoers.d\n")
    _, out = run_json(world, "audit", "sudo")
    assert len([r for r in out["rules"] if r["subject"] == "%ops"]) == 1


def test_control_characters_never_reach_the_terminal(world):
    assert scrub_text("a\x1b]0;evil\x07b\x1b[31mred\nline\rend\x00") == "abred line end "
    nasty = world.home / "evil\x1b]0;pwn\x07name\nsecond"
    nasty.write_text("x")
    nasty.chmod(0o666)
    for flags in (["--json"], []):
        _, text = run_cli(world, *flags, "show", "permissions", str(nasty))
        assert "\x1b" not in text and "\x07" not in text and "\x00" not in text
        assert "evil" in text  # still shown, just defanged


def test_unprotected_private_key_still_gets_the_passphrase_finding(world):
    key = world.home / ".ssh" / "id_loose"
    ctx = world.context()
    base = ctx.runner
    ctx.runner = lambda argv, timeout=15: (255, "", 'Permissions 0644 for "k" are too open.\nLoad key "k": bad permissions') \
        if os.path.basename(argv[0]) == "ssh-keygen" and argv[-1].endswith("id_loose") else base(argv, timeout)
    for cipher, expected in ((b"none", False), (b"aes256-ctr", True)):
        key.write_text(_openssh_key(cipher))
        key.chmod(0o644)
        assert sshmod.private_key_state(ctx, key)["encrypted"] is expected
    key.write_text(_openssh_key(b"none"))
    report = Report("identity.ssh")
    sshmod.audit_keys(sshmod.collect_keys(ctx, report), ctx, report)
    assert "identity.ssh.unencrypted-private-key:~/.ssh/id_loose" in {f["check_id"] for f in report.findings}


def test_tilde_user_that_does_not_exist_does_not_crash(world):
    code, out = run_json(world, "show", "permissions", "~nosuchuser_xyz/file")
    assert code == 1 and out["errors"] and "paths" not in out


def test_sticky_directories_and_devices_are_not_high_findings(world):
    tmp = world.root / "tmpdir"
    tmp.mkdir()
    tmp.chmod(0o1777)
    _, out = run_json(world, "show", "permissions", str(tmp))
    assert out["paths"][0]["status"] == "ok" and out["status"] == "ok"
    ctx = Context(runner=lambda a, t=15: (0, "", ""), root=world.root, home=world.home)
    _, text = run_cli(ctx, "--json", "show", "permissions", "/dev/null")
    row = json.loads(text)["paths"][0]
    assert row["status"] == "ok" and row["severity"] is None


def test_row_status_and_top_level_status_agree(world):
    loose = world.home / "loose"
    loose.write_text("x")
    loose.chmod(0o666)
    _, out = run_json(world, "show", "permissions", str(loose))
    assert out["paths"][0]["status"] == "finding" and out["status"] == "findings"
    _, out = run_json(world, "show", "permissions")
    assert out["status"] == "findings"


def test_ls_arguments_end_option_parsing_and_hide_odd_names(world):
    run_cli(world, "--json", "show", "permissions")
    ls_calls = [c for c in world.calls if os.path.basename(c[0]) == "ls"]
    assert ls_calls and all(c[1:3] == ["-ledq", "--"] for c in ls_calls)


def test_owners_own_acl_entry_is_not_a_finding():
    assert perms.acl_grants_write("user:alice allow write,append", "alice") is False
    assert perms.acl_grants_write("user:bob allow write,append", "alice") is True
    assert perms.parse_acl("-rw------- 1 a b 1 Jan 1 f\n 0: user:bob allow write\nnot an acl\n") == ["user:bob allow write"]


def test_partial_errors_change_the_status():
    report = Report("identity.x")
    report.available("a")
    assert report.status == "ok"
    report.partial("a", "one folder skipped")
    assert report.status == "partial"


def test_visiblepw_is_reported():
    report = Report("identity.sudo")
    parsed = acc.parse_sudoers("sudoers", "Defaults visiblepw\nDefaults !requiretty\n")
    acc.audit_sudo(dict(rules=parsed["rules"], defaults=parsed["defaults"], files=[]), report)
    assert [f["check_id"] for f in report.findings] == ["identity.sudo.visiblepw:sudoers:1"]



# ------------------------------------------------------------------------ fix

from sudolens import identity_fix as fixer  # noqa: E402
from sudolens.gate import Gate  # noqa: E402


@pytest.fixture(autouse=True)
def sudolens_home(tmp_path, monkeypatch):
    """The approval ledger and the restore list live under SUDOLENS_HOME: never the real ~/.sudolens."""
    home = tmp_path / "sudolens-home"
    monkeypatch.setenv("SUDOLENS_HOME", str(home))
    return home


def _mode(path):
    return os.stat(path).st_mode & 0o777


def approved_apply(ctx, *args):
    """`identity fix ARGS --apply --yes TOKEN` with a token bound to exactly the planned changes."""
    preview = identity.fix_apply_preview(["fix", *args, "--apply"], ctx)
    token = Gate().approve("identity.fix", preview["target"], risk="confirm")["token"]
    code, text = run_cli(ctx, "--json", "fix", *args, "--apply", "--yes", token)
    return code, json.loads(text)


def keychain_finding(subject, code="identity.keychain.no-autolock"):
    return {"check_id": f"{code}:{subject}", "control_id": code, "severity": "medium"}


def test_fix_is_routed_and_runs_through_src_main(world, monkeypatch, capsys):
    """`sudolens identity fix` once resolved to the bare domain route and printed help, exit 0."""
    import sudolens.main as main_module

    assert resolve(["identity", "fix", "ssh"]).dispatch_argv == ["identity", "fix", "ssh"]
    monkeypatch.setattr(identity, "Context", world.context)
    monkeypatch.setattr(sys, "argv", ["sudolens", "--json", "identity", "fix", "ssh"])
    with mock.patch("sudolens.identity_base.now", return_value=fx.FIXED_STAMP):
        try:
            main_module.main()  # a dry run: exits 0 or returns
        except SystemExit as exc:
            assert exc.code in (0, None)
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True and out["automatic"] >= 1
    assert _mode(world.home / ".ssh" / "id_rsa") == 0o644


def test_fix_requires_a_target_and_defaults_to_a_dry_run(world):
    with pytest.raises(SystemExit):
        identity.main(["fix"], ctx=world.context())
    before = _mode(world.home / ".ssh" / "id_rsa")
    code, out = run_json(world, "fix", "ssh")
    assert out["dry_run"] is True and _mode(world.home / ".ssh" / "id_rsa") == before
    kinds = {(a["finding"], a["kind"]) for a in out["actions"]}
    assert ("identity.ssh.private-key-permissions", "auto") in kinds
    assert ("identity.ssh.unencrypted-private-key", "manual") in kinds


def test_fix_dry_run_accepts_the_tui_approval_token(world):
    """The TUI appends `--yes TOKEN` to every non-dry-run line, dry runs included."""
    code, out = run_json(world, "fix", "ssh", "--yes", "sudolens_whatever")
    assert code == 0 and out["dry_run"] is True


def test_fix_apply_without_a_token_changes_nothing(world):
    ctx = world.context()
    code, out = run_json(ctx, "fix", "--all", "--apply")
    assert code == 2 and out["approval"] == "requires_approval" and out["applied"] == 0
    assert _mode(world.home / ".ssh" / "id_rsa") == 0o644 and _mode(world.home / ".netrc") == 0o644
    assert not any(c[1:2] == ["set-keychain-settings"] for c in world.calls)


def test_fix_apply_with_a_token_bound_to_another_plan_changes_nothing(world):
    ctx = world.context()
    other = identity.fix_apply_preview(["fix", "keychain", "--apply"], ctx)["target"]
    token = Gate().approve("identity.fix", other, risk="confirm")["token"]
    code, text = run_cli(ctx, "--json", "fix", "ssh", "--apply", "--yes", token)
    assert code == 2 and json.loads(text)["approval"] == "requires_approval"
    assert _mode(world.home / ".ssh" / "id_rsa") == 0o644


def test_fix_apply_with_a_bound_token_applies_and_reports_what_is_left(world):
    _, before = run_json(world, "audit", "ssh")
    assert any(f["control_id"] == "identity.ssh.private-key-permissions" for f in before["findings"])
    code, out = approved_apply(world.context(), "ssh")
    assert out["applied"] >= 1 and out["failed"] == 0 and code == 0
    assert _mode(world.home / ".ssh" / "id_rsa") & 0o077 == 0
    _, after = run_json(world, "audit", "ssh")
    assert not any(f["control_id"] == "identity.ssh.private-key-permissions" for f in after["findings"])
    assert out["still_open_after_fix"] == len({f["check_id"] for f in after["findings"] if f["severity"] != "info"})


def test_fix_writes_a_restore_list_that_puts_modes_back(world, sudolens_home):
    _, out = approved_apply(world.context(), "ssh")
    restore = Path(out["restore_list"])
    assert sudolens_home in restore.parents and _mode(restore) == 0o600
    entries = {e["path"]: e for e in json.loads(restore.read_text())["entries"]}
    entry = entries[str(world.home / ".ssh" / "id_rsa")]
    assert entry["before_mode"] == "644" and entry["restore"].startswith("chmod 644 ")
    assert next(a for a in out["actions"] if a["path"] == entry["path"])["before_mode"] == "644"
    os.chmod(entry["path"], int(entry["before_mode"], 8))
    assert _mode(entry["path"]) == 0o644


def test_fix_never_adds_a_permission_bit(world):
    key = world.home / ".ssh" / "id_rsa"
    os.chmod(key, 0o440)  # readable by the group, and 0o600 would have added owner write
    paths = [p for p in [*world.home.rglob("*"), world.home] if not p.is_symlink()]
    before = {p: _mode(p) for p in paths}
    _, out = approved_apply(world.context(), "--all")
    assert out["applied"] >= 1 and _mode(key) == 0o400
    for path, mode in before.items():
        assert _mode(path) & ~mode == 0, path


def test_fix_permissions_only_narrows_and_never_touches_other_accounts(world):
    _, out = approved_apply(world.context(), "permissions")
    netrc = world.home / ".netrc"
    assert _mode(netrc) & 0o077 == 0
    assert _mode(world.root / "Users" / "bob") == 0o777
    assert all(a["kind"] == "manual" for a in out["actions"] if "/Users/bob" in a["subject"] or a["subject"].startswith("/etc"))


def test_fix_refuses_a_symlink_at_plan_time(world):
    key = world.home / ".ssh" / "id_rsa"
    target = world.root / "elsewhere"
    target.write_text("x")
    os.chmod(target, 0o644)
    key.unlink()
    key.symlink_to(target)
    finding = {"check_id": "identity.ssh.private-key-permissions:~/.ssh/id_rsa",
               "control_id": "identity.ssh.private-key-permissions", "severity": "high"}
    (action,) = fixer.plan("ssh", [finding], world.context())
    assert action["kind"] == "manual"


def test_fix_refuses_a_path_swapped_for_a_symlink_before_apply(world):
    ctx = world.context()
    key = world.home / ".ssh" / "id_rsa"
    outside = world.root / "outside-file"
    outside.write_text("x")
    os.chmod(outside, 0o644)
    finding = {"check_id": "identity.ssh.private-key-permissions:~/.ssh/id_rsa",
               "control_id": "identity.ssh.private-key-permissions", "severity": "high"}
    actions = fixer.plan("ssh", [finding], ctx)
    assert actions[0]["kind"] == "auto"
    key.unlink()
    key.symlink_to(outside)  # between the plan and the apply
    chmod = mock.Mock()
    fixer.apply(actions, ctx, chmod=chmod)
    assert actions[0]["status"] == "refused" and "symlink" in actions[0]["error"]
    chmod.assert_not_called()
    assert _mode(outside) == 0o644


def test_fix_refuses_a_path_that_resolves_outside_the_home_folder(world):
    ctx = world.context()
    outside = world.root / "Users" / "shared"
    outside.mkdir()
    link = world.home / "linked"
    link.symlink_to(outside)
    victim = outside / "secret"
    victim.write_text("x")
    os.chmod(victim, 0o644)
    info, why = fixer._check_target(ctx, link / "secret")
    assert info is None and "outside" in why


def test_fix_chmod_does_not_follow_symlinks(world):
    ctx = world.context()
    finding = {"check_id": "identity.ssh.private-key-permissions:~/.ssh/id_rsa",
               "control_id": "identity.ssh.private-key-permissions", "severity": "high"}
    actions = fixer.plan("ssh", [finding], ctx)
    chmod = mock.Mock()
    fixer.apply(actions, ctx, chmod=chmod)
    assert chmod.call_args.kwargs == {"follow_symlinks": False}


def test_fix_subject_tilde_is_the_home_folder(world):
    ctx = world.context()
    assert fixer._real(ctx, "~") == world.home and fixer._real(ctx, "~/.ssh") == world.home / ".ssh"


def test_fix_keychain_runs_only_set_keychain_settings(world):
    ctx = world.context()
    calls = []
    base = ctx.runner

    def runner(argv, timeout=15):
        calls.append(list(argv))
        if argv[:2] == ["/usr/bin/security", "set-keychain-settings"]:
            return 0, "", ""
        return base(argv, timeout)

    ctx.runner = runner
    _, out = approved_apply(ctx, "keychain")
    changes = [c for c in calls if c[1:2] == ["set-keychain-settings"]]
    assert changes, "the fixture has keychains that never lock; nothing was changed"
    for c in changes:
        assert c[:6] == ["/usr/bin/security", "set-keychain-settings", "-l", "-u", "-t", "3600"]
        assert c[6].startswith(str(world.home / "Library" / "Keychains"))
    assert not any("sudo" in c[0] for c in calls)
    assert out["applied"] >= len(changes) and out["failed"] == 0


def test_fix_keychain_outside_the_user_keychains_becomes_manual(world):
    ctx = world.context()
    other = world.root / "Users" / "bob" / "x.keychain-db"
    other.write_text("x")
    elsewhere = world.home / "Documents" / "k.keychain-db"
    elsewhere.parent.mkdir()
    elsewhere.write_text("x")
    link = world.home / "Library" / "Keychains" / "link.keychain-db"
    link.symlink_to(other)
    subjects = [str(other), "~/Documents/k.keychain-db", "~/Library/Keychains/link.keychain-db",
                "-rf.keychain", "~/Library/Keychains/-x.keychain-db"]
    for subject in subjects:
        (action,) = fixer.plan("keychain", [keychain_finding(subject)], ctx)
        assert action["kind"] == "manual", subject
    (good,) = fixer.plan("keychain", [keychain_finding("~/Library/Keychains/login.keychain-db")], ctx)
    assert good["kind"] == "auto" and good["argv"][-1] == str(world.home / "Library" / "Keychains" / "login.keychain-db")


def test_fix_never_runs_for_root_only_targets(world):
    _, out = run_json(world, "fix", "sudo", "--apply")
    assert out["automatic"] == 0 and out["applied"] == 0 and "approval" not in out


def test_fix_exits_non_zero_when_an_action_failed(world):
    ctx = world.context()
    preview = identity.fix_apply_preview(["fix", "ssh", "--apply"], ctx)
    token = Gate().approve("identity.fix", preview["target"], risk="confirm")["token"]
    with mock.patch("os.chmod", side_effect=PermissionError(1, "Operation not permitted")):
        code, text = run_cli(ctx, "--json", "fix", "ssh", "--apply", "--yes", token)
    out = json.loads(text)
    assert code == 1 and out["failed"] >= 1 and out["applied"] == 0


def test_fix_merges_re_audit_errors_and_reports_unknown_remaining(world):
    real = identity.HANDLERS["ssh"]
    calls = []

    def flaky(args, ctx):
        payload, report = real(args, ctx)
        calls.append(1)
        if len(calls) == 2:  # the plan is the first audit inside the run; the second is the re-audit
            report.errors.append({"source": "ssh", "message": "boom after the fix", "kind": "partial"})
        return payload, report

    ctx = world.context()
    preview = identity.fix_apply_preview(["fix", "ssh", "--apply"], ctx)
    token = Gate().approve("identity.fix", preview["target"], risk="confirm")["token"]
    with mock.patch.dict(identity.HANDLERS, {"ssh": flaky}):
        _, text = run_cli(ctx, "--json", "fix", "ssh", "--apply", "--yes", token)
    out = json.loads(text)
    assert out["still_open_after_fix"] is None
    assert any("boom after the fix" in str(e) for e in out["errors"])


def test_fix_all_does_not_count_one_file_twice():
    def auto(finding, clear):
        return {"kind": "auto", "finding": finding, "_path": "/h/.ssh/id_rsa", "_clear": clear}

    merged = fixer.dedupe([auto("identity.permissions.a", 0o022), auto("identity.ssh.b", 0o077)])
    assert len(merged) == 1 and merged[0]["_clear"] == 0o077 and "identity.ssh.b" in merged[0]["finding"]


def test_fix_all_has_one_automatic_action_per_path(world):
    _, out = run_json(world, "fix", "--all")
    paths = [(a["path"], "argv" in a) for a in out["actions"] if a["kind"] == "auto"]  # a chmod and a keychain setting may share a file
    assert paths and len(paths) == len(set(paths))


def test_every_audit_finding_has_a_remediation(world):
    _, out = run_json(world, "fix", "--all")
    _, audits = run_json(world, "audit")
    wanted = sum(1 for a in audits["audits"].values() for f in a.get("findings", []) if f["severity"] != "info")
    covered = sum(1 + a["finding"].count(",") for a in out["actions"])  # one file flagged twice is one merged action
    assert covered == wanted
