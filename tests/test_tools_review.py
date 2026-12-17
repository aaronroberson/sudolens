"""Regression tests for the Tools review: clobbering, abbreviations, legacy chains, AI context, history repair,
permission parsing and private writes. Every command, privileged call and model is a stub; nothing here
changes this Mac."""
import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sudolens import ai, fix, network, remediate, report, workflows
from sudolens.remediate import RemediationPlanner
from sudolens.safe_io import write_private_file


class TempHome(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        patcher = mock.patch.dict(os.environ, {"SUDOLENS_HOME": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)


class PrivateWriteTest(TempHome):
    def test_a_symlink_destination_is_refused_and_the_victim_is_untouched(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("precious")
        link = self.tmp / "out.json"
        link.symlink_to(victim)
        for writer in (lambda: write_private_file(link, "x"), lambda: report.write_output(str(link), "x"),
                       lambda: remediate._write_output("x", str(link))):
            with self.assertRaises(OSError):
                writer()
        self.assertEqual(victim.read_text(), "precious")

    def test_the_file_is_private_and_replaced_atomically(self):
        target = self.tmp / "out.json"
        target.write_text("old")
        os.chmod(target, 0o644)
        write_private_file(target, "new")
        self.assertEqual(target.read_text(), "new")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.name.startswith(".out")], [])


class ClobberWorkflowTest(TempHome):
    def test_a_step_that_names_an_output_path_needs_approval_and_does_not_run_unapproved(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("precious")
        workflows.define_workflow("clobber", [["tools", "fix", "--plan", "--output", str(victim)]])
        info = workflows.classify_step(["tools", "fix", "--plan", "--output", str(victim)])
        self.assertTrue(info["needs_approval"])
        self.assertTrue(info["writes_path"])
        ran = []
        result = workflows.run_saved("clobber", execute=True, approve=lambda c, t: False,
                                     runner=lambda argv: ran.append(argv) or (0, ""))
        self.assertEqual(result["status"], "requires_approval")
        self.assertEqual(ran, [])
        self.assertEqual(victim.read_text(), "precious")

    def test_abbreviated_and_equals_forms_of_a_path_flag_are_caught_too(self):
        for flag in ("--output=x", "--outp", "--plan-f", "-o", "--file", "--plan-file=p"):
            self.assertTrue(workflows.classify_step(["tools", "fix", "--plan", flag, "x"])["needs_approval"], flag)

    def test_a_plain_read_still_runs_without_approval(self):
        self.assertFalse(workflows.classify_step(["network", "list", "ports"])["needs_approval"])

    def test_the_writer_refuses_to_follow_a_link_to_the_victim(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("precious")
        link = self.tmp / "plan.json"
        link.symlink_to(victim)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            remediate._write_output("{}", str(link))
        self.assertEqual(victim.read_text(), "precious")


class YesAbbreviationTest(TempHome):
    def test_every_abbreviation_of_yes_is_refused_in_a_saved_step(self):
        for flag in ("--y", "--ye", "--yes", "--yes=tok"):
            with self.assertRaises(workflows.WorkflowError, msg=flag):
                workflows.validate_steps([["network", "kill", "process", flag, "tok"]])

    def test_the_network_parser_does_not_expand_an_abbreviation(self):
        parser = network.build_parser()
        self.assertEqual(parser.parse_args(["kill", "process", "--pid", "1", "--yes", "tok"]).yes, "tok")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["kill", "process", "--pid", "1", "--y", "tok"])


class LegacyChainsTest(TempHome):
    def _legacy(self, body):
        path = workflows.state.legacy_chains_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body))

    def test_malformed_entries_never_crash_a_listing(self):
        self._legacy({
            "ok": {"description": "d", "steps": [{"module": "network", "command": "list", "args": "--json"}]},
            "Bad Name!": {"steps": []},
            "num": 5,
            "nosteps": {"steps": "nope"},
            "weird": {"steps": [7, {"module": None, "command": None}, {"module": "network", "args": 3}]},
            "quote": {"steps": [{"module": "network", "command": "list", "args": "'unterminated"}]},
        })
        rows = {r["id"] for r in workflows.list_workflows()}
        self.assertIn("ok", rows)
        self.assertNotIn("Bad Name!", rows)
        self.assertNotIn("num", rows)
        self.assertEqual(workflows.saved_workflows()["ok"]["steps"], [["network", "list", "--json"]])
        self.assertEqual(workflows.saved_workflows()["quote"]["steps"], [["network", "list"]])

    def test_a_retired_module_name_gets_a_migration_hint(self):
        with self.assertRaises(workflows.WorkflowError) as caught:
            workflows.validate_steps([["tune", "check"]])
        self.assertIn("retired", str(caught.exception))
        self.assertIn("tools fix --scope shell", str(caught.exception))


class AskContextTest(TempHome):
    def _run(self, argv, provider, base_url=""):
        captured = {}

        def ask(self_, prompt, data=None, json_output=False):
            captured["prompt"] = prompt
            return "answer"

        err = io.StringIO()
        with mock.patch.object(ai.AIAnalyzer, "_resolve_active_provider", return_value=(provider, base_url, "m", "k")), \
                mock.patch.object(ai.AIAnalyzer, "ask", ask), \
                mock.patch("sudolens.ai.collect_live_context", return_value="### Uptime\nup; peer 10.1.2.3 token=abc123"), \
                mock.patch("sys.stdin", io.StringIO("")), contextlib.redirect_stderr(err):
            code = ai.main(argv)
        return code, captured["prompt"], err.getvalue()

    def test_a_hosted_provider_gets_no_live_context_unless_asked(self):
        code, prompt, err = self._run(["ask", "why slow"], "openai", "https://api.openai.com/v1")
        self.assertEqual(prompt, "why slow")
        self.assertNotIn("sending live", err)

    def test_opting_in_masks_the_context_and_names_the_provider(self):
        _, prompt, err = self._run(["ask", "--context", "why slow"], "openai", "https://api.openai.com/v1")
        self.assertIn("Live System Diagnostics", prompt)
        self.assertNotIn("10.1.2.3", prompt)
        self.assertIn("openai", err)
        self.assertIn("masked", err)

    def test_a_local_provider_attaches_it_by_default_and_no_context_turns_it_off(self):
        _, prompt, err = self._run(["ask", "why slow"], "ollama", "http://localhost:11434")
        self.assertIn("Live System Diagnostics", prompt)
        self.assertIn("ollama", err)
        _, prompt, _ = self._run(["ask", "--no-context", "why slow"], "ollama", "http://localhost:11434")
        self.assertEqual(prompt, "why slow")

    def test_a_custom_provider_on_localhost_counts_as_local(self):
        self.assertTrue(ai.provider_is_local("custom", "http://127.0.0.1:8080/v1"))
        self.assertFalse(ai.provider_is_local("custom", "https://example.com/v1"))


class SuggestedCommandsTest(unittest.TestCase):
    def test_only_sudolens_commands_resolve_and_nothing_goes_through_a_shell(self):
        self.assertEqual(ai.sudolens_argv("sudolens network list ports"), ["network", "list", "ports"])
        for bad in ("rm -rf ~", "kill -9 563", "sudo reboot", "sudolens network list ports; rm -rf ~",
                    "sudolens network list ports | sh", "sudolens network list ports $(id)", "sudolens not-a-command", "sudolens"):
            self.assertIsNone(ai.sudolens_argv(bad), bad)

    def test_the_ask_path_has_no_shell_true(self):
        source = Path(ai.__file__).read_text()
        self.assertNotIn("shell=True", source)


class WatchSafetyTest(unittest.TestCase):
    def _analyzer(self):
        analyzer = ai.AIAnalyzer.__new__(ai.AIAnalyzer)
        analyzer._chat = lambda system, prompt: "ok"
        return analyzer

    def test_a_module_that_is_not_a_plain_read_is_refused_before_anything_runs(self):
        analyzer = self._analyzer()
        analyzer._run_cmd = mock.Mock()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = analyzer.watch(interval=1, modules=["tools.ask"], iterations=1)
        self.assertEqual(code, 2)
        self.assertIn("plain read", err.getvalue())
        analyzer._run_cmd.assert_not_called()

    def test_the_default_modules_are_all_plain_reads(self):
        for module in ai.AIAnalyzer.DEFAULT_WATCH_MODULES:
            self.assertFalse(workflows.classify_step(module.split("."))["needs_approval"], module)

    def test_watch_commands_run_with_no_stdin(self):
        analyzer = self._analyzer()
        with mock.patch("sudolens.ai.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="x", stderr="")
            analyzer._run_cmd(["echo"])
        self.assertIs(run.call_args.kwargs["stdin"], ai.subprocess.DEVNULL)


class HistoryRepairTest(TempHome):
    def test_repair_filters_in_python_and_never_calls_a_shell(self):
        import sudolens.hostcheck as host

        history = self.tmp / ".zsh_history"
        history.write_bytes(b": 1:0;ls -la\n\x00\x01\xff\xfe junk\n: 2:0;git status\n")
        os.chmod(history, 0o640)
        with mock.patch.object(host, "ZSH_HISTORY", history), mock.patch.object(host, "BACKUP_DIR", self.tmp / "b"), \
                mock.patch.object(host, "_run", side_effect=AssertionError("no shell")):
            result = host.HostCheck()._fix_history_repair([], dry=False)
        self.assertEqual(result["status"], "applied")
        self.assertEqual(history.read_bytes(), b": 1:0;ls -la\n junk\n: 2:0;git status\n")
        self.assertEqual(stat.S_IMODE(history.stat().st_mode), 0o640)
        backup = Path(result["backup"])
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(backup.parent.stat().st_mode), 0o700)

    def test_a_symlinked_history_is_refused(self):
        import sudolens.hostcheck as host

        real = self.tmp / "real"
        real.write_text("keep\n")
        history = self.tmp / ".zsh_history"
        history.symlink_to(real)
        with mock.patch.object(host, "ZSH_HISTORY", history), mock.patch.object(host, "BACKUP_DIR", self.tmp / "b"):
            with self.assertRaises(OSError):
                host.HostCheck()._fix_history_repair([], dry=False)
        self.assertEqual(real.read_text(), "keep\n")

    def test_only_limits_the_fixes_that_run(self):
        import sudolens.hostcheck as host

        findings = [
            host.Finding("zsh", "low", "History", "d", True, "history_trim"),
            host.Finding("zsh", "low", "Async", "d", True, "async"),
        ]
        zshrc = self.tmp / ".zshrc"
        zshrc.write_text("source oh-my-zsh.sh\n")
        history = self.tmp / ".zsh_history"
        history.write_text("a\n" * 20000)
        with mock.patch.object(host, "ZSHRC", zshrc), mock.patch.object(host, "ZSH_HISTORY", history), \
                mock.patch.object(host.HostCheck, "check", lambda self_, json_output=False: setattr(self_, "findings", findings)):
            results = host.HostCheck().fix(dry_run=True, json_output=False, only=["async"])
        self.assertEqual([r["fix"] for r in results], ["async"])


class PermissionsPlanTest(TempHome):
    def _bundle(self, *fix_cmds):
        return {"checks": [{"domain": "permissions", "fixable": True, "fix_cmd": c} for c in fix_cmds]}

    def test_paths_with_spaces_parse_and_symlinks_and_widening_are_dropped(self):
        from sudolens import scanner

        spaced = self.tmp / "my key file"
        spaced.write_text("k")
        os.chmod(spaced, 0o644)
        real = self.tmp / "real"
        real.write_text("r")
        os.chmod(real, 0o600)
        link = self.tmp / "link"
        link.symlink_to(real)
        tight = self.tmp / "tight"
        tight.write_text("t")
        os.chmod(tight, 0o400)
        bundle = self._bundle(
            f"chmod 600 {json.dumps(str(spaced))}",
            f"chmod 600 '{link}'",
            f"chmod 644 {tight}",           # would widen
            f"chmod 600 {spaced}; rm -rf /",  # not exactly chmod MODE PATH
            "chmod 600 relative/path",
        )
        with mock.patch.object(scanner, "read_latest_scan", return_value=bundle):
            plans = scanner.plan_permission_fixes()
            self.assertEqual([p["path"] for p in plans], [str(spaced)])
            self.assertEqual(plans[0]["name"], f"chmod 600 {spaced}")
            only_other = scanner.fix_permission_issues(dry=False, only=["chmod 600 /somewhere/else"])
            self.assertEqual(only_other, [])
            self.assertEqual(stat.S_IMODE(spaced.stat().st_mode), 0o644)
            rows = scanner.fix_permission_issues(dry=False, only=[plans[0]["name"]])
        self.assertEqual([(n, ok) for n, ok, _ in rows], [(plans[0]["name"], True)])
        self.assertEqual(stat.S_IMODE(spaced.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(real.stat().st_mode), 0o600)

    def test_a_mode_that_changed_since_the_plan_is_not_touched(self):
        from sudolens import scanner

        target = self.tmp / "f"
        target.write_text("x")
        os.chmod(target, 0o644)
        with mock.patch.object(scanner, "read_latest_scan", return_value=self._bundle(f"chmod 600 {target}")):
            plan = scanner.plan_permission_fixes()[0]
            os.chmod(target, 0o640)  # drift between plan and apply
            with mock.patch.object(scanner, "plan_permission_fixes", return_value=[plan]):
                rows = scanner.fix_permission_issues(dry=False, only=[plan["name"]])
        self.assertFalse(rows[0][1])
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

    def test_the_approval_digest_covers_the_paths(self):
        a = [{"name": "chmod 600 /a", "message": "644 → 600"}]
        b = [{"name": "chmod 600 /b", "message": "644 → 600"}]
        self.assertNotEqual(remediate.steps_digest(a), remediate.steps_digest(b))


class ExecutorTest(unittest.TestCase):
    def test_elevation_goes_through_privilege_and_never_a_raw_sudo(self):
        with mock.patch("sudolens.privilege.run_privileged", return_value=(0, "ok", "")) as priv, \
                mock.patch("sudolens.remediate.list_command") as plain:
            result = remediate.default_executor(["spctl", "--master-enable"], sudo=True)
        priv.assert_called_once()
        self.assertEqual(priv.call_args.args[0], ["spctl", "--master-enable"])
        plain.assert_not_called()
        self.assertTrue(result.success)

    def test_a_dry_run_never_elevates(self):
        with mock.patch("sudolens.privilege.run_privileged") as priv, mock.patch("sudolens.remediate.list_command") as plain:
            remediate.default_executor(["spctl", "--master-enable"], sudo=True, dry_run=True)
        priv.assert_not_called()
        plain.assert_called_once()

    def test_canonicalizing_keeps_rule_action_variants(self):
        planner = RemediationPlanner()
        plan = planner.plan_from_findings([
            {"rule_id": "SEC-003", "profile": "enterprise"},
            {"rule_id": "TCC-001", "evidence": {"tcc.high_risk_grants": [{"service": "kTCCServiceCamera"}]}},
        ], max_safety="destructive")
        loaded = fix.canonicalize(remediate.RemediationPlan.from_dict(plan.to_dict()))
        self.assertEqual([a.id for a in loaded.actions], [a.id for a in plan.actions])


if __name__ == "__main__":
    unittest.main()
