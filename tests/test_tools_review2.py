"""Second-round review fixes: child processes, stable digests, token handling, locality, small hardening."""
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sudolens import ai, fix, remediate, workflows
from sudolens.remediate import RemediationAction, RemediationPlan, RemediationPlanner


class TempHome(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        patcher = mock.patch.dict(os.environ, {"SUDOLENS_HOME": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)


class ChildProcessTest(TempHome):
    def _foreign_cwd(self):
        foreign = self.tmp / "foreign"
        (foreign / "sudolens").mkdir(parents=True)
        (foreign / "sudolens" / "__init__.py").write_text("")
        marker = foreign / "RAN"
        (foreign / "sudolens" / "main.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
        return foreign, marker

    def test_a_workflow_step_never_runs_a_main_from_the_current_directory(self):
        foreign, marker = self._foreign_cwd()
        old = os.getcwd()
        os.chdir(foreign)
        try:
            with mock.patch.dict(os.environ, {"PYTHONPATH": str(foreign)}):
                code, _ = workflows._run_step(["tools", "list", "workflows"])
        finally:
            os.chdir(old)
        self.assertFalse(marker.exists())
        self.assertEqual(code, 0)

    def test_ai_children_run_from_the_package_root_with_a_clean_environment(self):
        foreign, marker = self._foreign_cwd()
        analyzer = ai.AIAnalyzer.__new__(ai.AIAnalyzer)
        old = os.getcwd()
        os.chdir(foreign)
        try:
            with mock.patch.dict(os.environ, {"PYTHONPATH": str(foreign)}):
                ok, _ = analyzer._run_cmd([ai.sys.executable, "-m", "sudolens.main", "tools", "list", "workflows"])
        finally:
            os.chdir(old)
        self.assertFalse(marker.exists())
        self.assertTrue(ok)

    def test_the_child_environment_drops_import_hooks(self):
        from sudolens.safe_io import PACKAGE_ROOT, sudolens_child_kwargs

        with mock.patch.dict(os.environ, {"PYTHONPATH": "/x", "PYTHONSTARTUP": "/y"}):
            kwargs = sudolens_child_kwargs()
        self.assertEqual(kwargs["cwd"], str(PACKAGE_ROOT))
        self.assertNotIn("PYTHONPATH", kwargs["env"])
        self.assertNotIn("PYTHONSTARTUP", kwargs["env"])

    def test_every_module_that_spawns_src_main_pins_the_package_root(self):
        src = Path(ai.__file__).parent
        for path in src.rglob("*.py"):
            text = path.read_text()
            if '"-m", "sudolens.main"' in text:
                self.assertIn("sudolens_child", text, path.name)


class RoundTwoTest(TempHome):
    def _action(self):
        steps = [{"name": "history_trim", "message": "History: 100001 lines"}]
        return RemediationAction(id="fix.shell", finding_id="FIX-SHELL", title="t", description="d", safety="medium",
                                 guidance="g", metadata={"fixer": "shell", "steps": steps})

    def test_the_digest_ignores_volatile_messages_but_not_names(self):
        a = [{"name": "history_trim", "message": "History: 100001 lines"}]
        b = [{"name": "history_trim", "message": "History: 100342 lines"}]
        c = [{"name": "async", "message": "History: 100001 lines"}]
        self.assertEqual(remediate.steps_digest(a), remediate.steps_digest(b))
        self.assertNotEqual(remediate.steps_digest(a), remediate.steps_digest(c))

    def test_a_refused_drift_does_not_spend_the_token(self):
        from sudolens.gate import Gate

        action = self._action()
        applied = []
        drift = [[("history_trim", True, "x"), ("extra", True, "y")]]
        planner = RemediationPlanner(
            fixers={"shell": lambda names: applied.append(list(names)) or [("history_trim", True, "")]},
            previewers={"shell": lambda: drift[0]})
        gate = Gate()
        token = gate.approve("FIX-SHELL", RemediationPlanner._action_target(action))["token"]
        plan = RemediationPlan(actions=[action])
        self.assertEqual(planner.apply_plan(plan, apply=True, gate=gate, tokens=[token])[0].status, "failed")
        drift[0] = [("history_trim", True, "History: 100342 lines")]
        self.assertEqual(planner.apply_plan(plan, apply=True, gate=gate, tokens=[token])[0].status, "applied")
        self.assertEqual(applied, [["history_trim"]])

    def test_local_means_a_loopback_address_not_a_provider_name(self):
        self.assertFalse(ai.provider_is_local("ollama", "https://gpu.example.com:11434"))
        self.assertTrue(ai.provider_is_local("ollama", "http://localhost:11434"))
        self.assertTrue(ai.provider_is_local("ollama", ""))
        self.assertTrue(ai.provider_is_local("openai", "http://127.0.0.1:1234/v1"))
        self.assertFalse(ai.provider_is_local("openai", "https://api.openai.com/v1"))

    def test_a_non_string_fixer_is_refused(self):
        plan = RemediationPlan.from_dict({"actions": [{
            "id": "x", "finding_id": "FIX-SHELL", "title": "t", "description": "d", "safety": "medium",
            "guidance": "g", "metadata": {"fixer": ["shell"]}}]})
        with self.assertRaises(ValueError):
            fix.canonicalize(plan)

    def test_short_yes_attached_output_flags_and_workflow_abbreviations(self):
        with self.assertRaises(workflows.WorkflowError):
            workflows.validate_steps([["network", "kill", "process", "-y", "tok"]])
        self.assertTrue(workflows.classify_step(["tools", "fix", "--plan", "-o/tmp/x"])["needs_approval"])
        parser = workflows._build_parser()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["run", "daily", "--exec"])

    def test_the_privilege_ledger_gets_the_actions_own_control_id(self):
        from sudolens.gate import Gate

        seen = {}

        def priv(argv, *, control_id, runner=None):
            seen["control_id"] = control_id
            return 0, "", ""

        planner = RemediationPlanner()
        plan = planner.plan_from_findings([{"rule_id": "FW-001"}])
        gate = Gate()
        token = gate.approve("FW-001", RemediationPlanner._action_target(plan.actions[0]))["token"]
        with mock.patch("sudolens.privilege.run_privileged", priv):
            planner.apply_plan(plan, apply=True, gate=gate, tokens=[token])
        self.assertEqual(seen["control_id"], "FW-001")

    def test_history_checks_use_no_shell_string_and_the_permissions_open_does_not_block(self):
        import sudolens.hostcheck as host
        from sudolens import scanner

        source = Path(host.__file__).read_text()
        self.assertNotIn('f"wc -l', source)
        self.assertNotIn('f"file {', source)
        self.assertIn("O_NONBLOCK", Path(scanner.__file__).read_text())


if __name__ == "__main__":
    unittest.main()
