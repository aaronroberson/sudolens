"""main.py forwards module arguments verbatim and in order."""
import contextlib
import io
import sys

import pytest

import sudolens.main as main_module


@pytest.fixture
def forwarded(monkeypatch):
    calls = []
    monkeypatch.setattr(main_module, "run_command", lambda module, command, args, global_args=None: calls.append((module, command, args)))

    def run(*argv):
        calls.clear()
        monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
        with contextlib.redirect_stdout(io.StringIO()):
            main_module.main()
        return calls[-1]

    return run


@pytest.mark.parametrize("argv, expected", [
    # option/value pairs used to be split when no positional preceded them
    (("audit", "--facts", "--output", "f.json"), ("facts", "", ["--output", "f.json"])),
    (("audit", "f.json", "--format", "json"), ("rules", "", ["f.json", "--format", "json"])),
    (("network", "show", "process", "--pid", "123"), ("network", "show", ["process", "--pid", "123"])),
    # global flags before the command are not forwarded as module args
    (("--json", "permissions", "list", "--service", "Camera"), ("tcc", "list", ["--service", "Camera"])),
    (("privacy", "audit", "permissions", "--sort", "client_name"), ("tcc", "audit", ["--sort", "client_name"])),
    # a module option sharing a global name reaches the module
    (("tools", "ask", "--evidence", "--provider", "local", "--facts", "f.json"),
     ("ai", "", ["ask", "--evidence", "--provider", "local", "--facts", "f.json"])),
    # main-only flags are dropped
    (("--redact-ips", "settings", "list", "--sort", "name"), ("privacy_settings", "list", ["--sort", "name"])),
])
def test_module_arguments_are_forwarded_verbatim(forwarded, argv, expected):
    assert forwarded(*argv) == expected


def test_ai_ask_still_validates_its_provider(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["sudolens", "tools", "ask", "--provider", "nope", "hello"])
    with contextlib.redirect_stderr(io.StringIO()), pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("argv", [("--json", "shell", "audit"), ("shell", "audit", "--json")])
def test_global_json_reaches_shell_audit_on_either_side(monkeypatch, argv):
    """'sudolens --json shell audit' printed a table: the shell dispatcher dropped the global flag."""
    import sudolens.shell_audit_cli as shell_cli
    received = []
    monkeypatch.setattr(shell_cli, "main", lambda argv=None: received.append(list(argv)))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    main_module.main()
    assert received and received[0].count("--json") == 1


def test_interrogate_is_no_longer_a_command():
    import sudolens.main as main_module
    assert "interrogate" not in main_module.COMMAND_MODULES


def test_iterm2_command_word_is_gone_and_terminal_routes_to_the_audit_module():
    from sudolens.main import COMMAND_MODULES
    assert "iterm2" not in COMMAND_MODULES
    assert COMMAND_MODULES["terminal"] == "iterm2_audit"


@pytest.mark.parametrize("argv", [
    ("privacy", "list", "settings", "--json", "--sort", "state"),
    ("--json", "--sort", "state", "privacy", "list", "settings"),
    ("privacy", "list", "settings", "--sort", "state", "--json"),
])
def test_settings_flags_reach_list_parser(monkeypatch, argv):
    from sudolens.privacy_settings import PrivacySettingsManager

    received = []
    monkeypatch.setattr(PrivacySettingsManager, "list_settings", lambda self, **kwargs: received.append(kwargs))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv, "--category", "Firewall"])
    main_module.main()
    assert received == [{"category": "Firewall", "json_output": True, "sort_by": "state"}]


@pytest.mark.parametrize("verb", ["grant", "revoke"])
def test_unsupported_permissions_verbs_are_rejected(monkeypatch, capsys, verb):
    monkeypatch.setattr(sys, "argv", ["sudolens", "privacy", verb, "permissions", "Camera", "example"])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2


def test_privacy_legacy_words_are_removed():
    words = set(main_module.COMMAND_MODULES) | set(main_module.COMMAND_ALIASES)
    assert words.isdisjoint({"tcc", "privacy_settings", "list", "status", "enable", "disable", "services"})


@pytest.mark.parametrize("argv, expected", [
    (("privacy", "list", "settings", "--help"), "sudolens settings list"),
    (("permissions", "--help"), "sudolens permissions"),
])
def test_privacy_help_uses_public_names(monkeypatch, capsys, argv, expected):
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 0
    assert expected in capsys.readouterr().out


def test_approval_gate_does_not_treat_a_yes_value_of_dry_run_as_a_dry_run(capsys, monkeypatch):
    from sudolens.main import approval_gate
    monkeypatch.setattr("sys.stdin", type("NoTty", (), {"isatty": lambda self: False})())
    kwargs = dict(control_id="terminal.apply", target="terminal apply", prompt="ok? ")
    assert approval_gate(["--dry-run"], **kwargs) is True
    assert approval_gate(["--yes", "--dry-run"], **kwargs) is False
    assert "requires_approval" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [("--redact-ips", "network", "run", "scan", "--ping-scan"), ("network", "run", "scan", "--ping-scan", "--redact-ips")])
def test_redact_ips_reaches_the_network_module_in_either_position(monkeypatch, argv):
    seen = []
    real_run_command = main_module.run_command
    monkeypatch.setattr(main_module, "run_command", lambda module, command, args, global_args=None: seen.append((module, command, args, global_args)))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    main_module.main()
    module, command, args, global_args = seen[-1]
    assert (module, command, args) == ("network", "run", ["scan", "--ping-scan"]) and global_args["redact_ips"] is True
    # and run_command turns it into the module's own flag
    captured = []
    fake = type("M", (), {"main": staticmethod(lambda: captured.append(list(sys.argv)) or 0)})
    monkeypatch.setitem(sys.modules, "sudolens.network", fake)
    monkeypatch.setattr(sys, "argv", ["sudolens"])
    with pytest.raises(SystemExit):
        real_run_command("network", "run", ["scan", "--ping-scan"], global_args)
    assert captured[-1] == ["sudolens-network", "--redact-ips", "run", "scan", "--ping-scan"]


def test_other_modules_do_not_receive_redact_ips(forwarded):
    assert forwarded("--redact-ips", "settings", "list") == ("privacy_settings", "list", [])


@pytest.mark.parametrize("word", ["chain", "deps", "reason", "tune", "remediate", "ask", "workflow", "report", "fix", "config"])
def test_retired_and_route_only_words_are_not_commands(monkeypatch, word):
    """Renames are clean: the old flat words, and handler words typed bare, are unknown commands."""
    assert word not in main_module.COMMAND_MODULES or word in main_module.ROUTE_ONLY_WORDS
    monkeypatch.setattr(sys, "argv", ["sudolens", word, "list"])
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()), pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("argv", [
    ("snapshot", "restore", "base", "--force"),
    ("system", "restore", "snapshot", "base", "--force"),
    ("snapshot", "capture", "x", "--include-everything"),
    ("snapshot", "list", "--forse"),
    ("snapshot", "watch", "base", "--auto-restor"),
    ("snapshot", "delete", "base", "--yes"),
    ("snapshot", "diff", "base", "--dry-run"),
])
def test_snapshot_commands_reject_unknown_flags_before_doing_anything(monkeypatch, tmp_path, capsys, argv):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    for name in ("restore", "capture", "watch", "delete", "diff", "list_snapshots"):
        monkeypatch.setattr(snap.SnapshotManager, name, lambda *a, **k: pytest.fail("ran with an unknown flag"))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2
    assert "unknown option" in capsys.readouterr().err


def test_snapshot_commands_still_accept_their_own_and_global_flags(monkeypatch, tmp_path):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    seen = []
    monkeypatch.setattr(snap.SnapshotManager, "restore", lambda self, name, **k: seen.append((name, k)) or True)
    monkeypatch.setattr(snap.SnapshotManager, "watch", lambda self, name, **k: seen.append((name, k)))
    for argv in (("snapshot", "restore", "base", "--dry-run", "--allow-weaken", "--json"),
                 ("system", "restore", "snapshot", "base", "--yes", "sudolens_tok"),
                 ("snapshot", "watch", "base", "--interval", "60", "--auto-restore")):
        monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
        main_module.main()
    assert [name for name, _ in seen] == ["base", "base", "base"]
    assert seen[0][1]["dry_run"] is True and seen[0][1]["allow_weaken"] is True
    assert seen[2][1] == {"interval": 60, "auto_restore": True, "on_drift": None}


@pytest.mark.parametrize("argv, expected", [
    (("snapshot", "watch", "base", "--on-drift", "restore"), {"interval": 300, "auto_restore": False, "on_drift": "restore"}),
    (("snapshot", "watch", "base", "--on-drift=ask"), {"interval": 300, "auto_restore": False, "on_drift": "ask"}),
    (("snapshot", "watch", "base"), {"interval": 300, "auto_restore": False, "on_drift": None}),
])
def test_snapshot_watch_policy_reaches_the_manager(monkeypatch, tmp_path, argv, expected):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    seen = []
    monkeypatch.setattr(snap.SnapshotManager, "watch", lambda self, name, **k: seen.append(k))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    main_module.main()
    assert seen == [expected]


@pytest.mark.parametrize("argv", [
    ("snapshot", "watch", "base", "--on-drift", "nuke"),
    ("snapshot", "watch", "base", "--auto-restore", "--on-drift", "ask"),
])
def test_snapshot_watch_rejects_a_bad_or_conflicting_policy(monkeypatch, tmp_path, capsys, argv):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2 and "--on-drift" in capsys.readouterr().err


def test_failed_snapshot_restore_exits_2(monkeypatch, tmp_path):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    for result, code in ((False, 2), (True, None)):
        monkeypatch.setattr(snap.SnapshotManager, "restore", lambda self, name, **k: result)
        monkeypatch.setattr(sys, "argv", ["sudolens", "snapshot", "restore", "base"])
        if code:
            with pytest.raises(SystemExit) as exc:
                main_module.main()
            assert exc.value.code == code
        else:
            main_module.main()


@pytest.mark.parametrize("argv, interval", [
    (("snapshot", "watch", "base", "--interval=10"), 10),
    (("snapshot", "watch", "base", "--interval", "45"), 45),
])
def test_snapshot_watch_interval_forms_are_honoured(monkeypatch, tmp_path, argv, interval):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    seen = []
    monkeypatch.setattr(snap.SnapshotManager, "watch", lambda self, name, **k: seen.append(k["interval"]))
    monkeypatch.setattr(sys, "argv", ["sudolens", *argv])
    main_module.main()
    assert seen == [interval]


def test_snapshot_watch_rejects_a_non_numeric_interval(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["sudolens", "snapshot", "watch", "base", "--interval=soon"])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2 and "--interval" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["soon", "-5", "٣٠", "²", "3.5", "", "9", "0", " 30", "30 "])
def test_snapshot_watch_interval_must_be_ascii_digits_and_at_least_10(monkeypatch, tmp_path, capsys, value):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    monkeypatch.setattr(snap.SnapshotManager, "watch", lambda self, name, **k: pytest.fail("must not start"))
    monkeypatch.setattr(sys, "argv", ["sudolens", "snapshot", "watch", "base", f"--interval={value}"])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2 and "--interval" in capsys.readouterr().err


def test_snapshot_restore_without_a_name_exits_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import snapshot as snap

    monkeypatch.setattr(snap.SnapshotManager, "restore", lambda self, *a, **k: pytest.fail("no name, no restore"))
    monkeypatch.setattr(sys, "argv", ["sudolens", "snapshot", "restore"])
    with pytest.raises(SystemExit) as exc:
        main_module.main()
    assert exc.value.code == 2 and "restore" in capsys.readouterr().err
    # the standalone entry point agrees
    monkeypatch.setattr(sys, "argv", ["snapshot", "restore"])
    with pytest.raises(SystemExit) as exc:
        snap.main()
    assert exc.value.code == 2


def test_standalone_snapshot_and_ai_watch_validate_interval(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path))
    from sudolens import ai, snapshot as snap

    monkeypatch.setattr(sys, "argv", ["snapshot", "watch", "base", "--interval", "3"])
    with pytest.raises(SystemExit) as exc:
        snap.main()
    assert exc.value.code == 2
    monkeypatch.setattr(sys, "argv", ["ai", "watch", "--interval", "٣٠"])
    with pytest.raises(SystemExit) as exc:
        ai.main()
    assert exc.value.code == 2
