"""Saved (executable) workflows, the former chains. Nothing here runs a real sudolens command."""
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from sudolens import workflows


class SavedWorkflowTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"SUDOLENS_HOME": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)
        self.calls = []

    def _runner(self, code=0):
        def run(argv):
            self.calls.append(list(argv))
            return code, "output"
        return run

    def test_parse_steps_validates_against_the_route_table(self):
        self.assertEqual(workflows.parse_steps("network list ports | system check"),
                         [["network", "list", "ports"], ["system", "check"]])
        with self.assertRaises(workflows.WorkflowError):
            workflows.parse_steps("not-a-command now")
        with self.assertRaises(workflows.WorkflowError):
            workflows.parse_steps("   |  ")

    def test_steps_cannot_hold_tokens_or_nest_workflows(self):
        with self.assertRaises(workflows.WorkflowError):
            workflows.validate_steps([["tools", "fix", "--apply", "--yes", "tok"]])
        with self.assertRaises(workflows.WorkflowError):
            workflows.validate_steps([["tools", "list", "workflows"]])
        with self.assertRaises(workflows.WorkflowError):
            workflows.validate_steps([["network", "list", "ports"]] * (workflows.MAX_STEPS + 1))

    def test_classify_step_uses_the_manifest(self):
        self.assertFalse(workflows.classify_step(["network", "list", "ports"])["needs_approval"])
        self.assertTrue(workflows.classify_step(["tools", "fix", "--apply"])["needs_approval"])
        self.assertTrue(workflows.classify_step(["tools", "ask", "hi"])["needs_approval"])
        self.assertTrue(workflows.classify_step(["definitely", "unknown"])["needs_approval"])

    def test_gate_target_binds_the_exact_steps(self):
        a = workflows.gate_target("nightly", [["network", "list", "ports"]])
        b = workflows.gate_target("nightly", [["network", "list", "ports"], ["system", "check"]])
        self.assertNotEqual(a, b)
        self.assertEqual(a, workflows.gate_target("nightly", [["network", "list", "ports"]]))

    def test_define_delete_and_builtin_protection(self):
        workflows.define_workflow("nightly", [["network", "list", "ports"]], "d")
        self.assertIn("nightly", workflows.saved_workflows())
        with self.assertRaises(workflows.WorkflowError):
            workflows.define_workflow("nightly", [["network", "list", "ports"]], replace=False)
        with self.assertRaises(workflows.WorkflowError):
            workflows.define_workflow("daily", [["network", "list", "ports"]])
        with self.assertRaises(workflows.WorkflowError):
            workflows.delete_workflow("overview")
        workflows.delete_workflow("nightly")
        self.assertNotIn("nightly", workflows.saved_workflows())

    def test_preview_never_runs_anything(self):
        workflows.define_workflow("nightly", [["network", "list", "ports"], ["tools", "fix", "--apply"]])
        result = workflows.run_saved("nightly", runner=self._runner())
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["executed"])
        self.assertTrue(result["requires_approval"])
        self.assertEqual(self.calls, [])

    def test_read_only_workflow_runs_without_approval(self):
        workflows.define_workflow("reads", [["network", "list", "ports"], ["system", "check"]])
        result = workflows.run_saved("reads", execute=True, runner=self._runner())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(self.calls), 2)

    def test_mutating_workflow_needs_approval_bound_to_its_steps(self):
        steps = [["tools", "fix", "--apply", "--dry-run"]]
        workflows.define_workflow("fixer", steps)
        refused = workflows.run_saved("fixer", execute=True, approve=lambda c, t: False, runner=self._runner())
        self.assertEqual(refused["status"], "requires_approval")
        self.assertEqual(self.calls, [])
        seen = []
        ok = workflows.run_saved("fixer", execute=True,
                                 approve=lambda c, t: seen.append((c, t)) or True, runner=self._runner())
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(seen[0], ("workflow.run", workflows.gate_target("fixer", steps)))

    def test_stops_after_the_first_failing_step(self):
        workflows.define_workflow("reads", [["network", "list", "ports"], ["system", "check"]])
        result = workflows.run_saved("reads", execute=True, runner=self._runner(code=3))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(result["steps"][1]["status"], "skipped")

    def test_export_import_round_trip_is_private(self):
        workflows.define_workflow("nightly", [["network", "list", "ports"]], "d")
        target = Path(self._tmp.name) / "out.json"
        workflows.export_workflow("nightly", str(target))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        with self.assertRaises(workflows.WorkflowError):
            workflows.export_workflow("nightly", str(target))
        workflows.delete_workflow("nightly")
        self.assertEqual(workflows.import_workflow(str(target)), "nightly")

    def test_import_revalidates_steps(self):
        bad = Path(self._tmp.name) / "bad.json"
        bad.write_text(json.dumps({"name": "evil", "steps": [["tools", "fix", "--apply", "--yes", "tok"]]}))
        with self.assertRaises(workflows.WorkflowError):
            workflows.import_workflow(str(bad))

    def test_legacy_chain_file_is_still_readable(self):
        legacy = workflows.state.legacy_chains_file()
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text(json.dumps({"mine": {"description": "old", "steps": [
            {"module": "network", "command": "list", "args": []}]}}))
        self.assertEqual(workflows.saved_workflows()["mine"]["steps"], [["network", "list"]])

    def test_cli_execute_without_approval_exits_2(self):
        workflows.define_workflow("fixer", [["tools", "fix", "--apply", "--dry-run"]])
        stream = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("")), redirect_stdout(stream):
            code = workflows.main(["run", "fixer", "--execute", "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(stream.getvalue())["status"], "requires_approval")


if __name__ == "__main__":
    unittest.main()
