"""`sudolens tools ai`: providers, evidence reasoning (the former `reason`), and the watch event stream."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sudolens import ai
from sudolens.schemas import validate_output


def _run(argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin_text)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = ai.main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class ProvidersTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"SUDOLENS_HOME": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def test_old_providers_group_is_gone(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            ai.main(["providers", "list"])
        self.assertEqual(raised.exception.code, 2)

    def test_fixed_prompt_actions_are_gone(self):
        for action in ("analyze", "explain", "compare", "suggest"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                ai.main([action])
            self.assertEqual(raised.exception.code, 2)

    def test_list_matches_the_provider_contract_and_never_shows_keys(self):
        with mock.patch("sudolens.ai.get_resolved_api_key", return_value="sk-never-printed"):
            code, out, _ = _run(["list", "--json"])
        self.assertEqual(code, 0)
        self.assertNotIn("sk-never-printed", out)
        payload = json.loads(out)
        self.assertTrue(payload["providers"])
        validate_output(payload, "Definitions[Provider]", encoding="wrapped", data_key="providers")

    def test_test_a_hosted_provider_reports_a_key_without_showing_it(self):
        with mock.patch("sudolens.ai.get_resolved_api_key", return_value="sk-never-printed"):
            code, out, _ = _run(["test", "--provider", "openai", "--json"])
        self.assertEqual(code, 0)
        self.assertNotIn("sk-never-printed", out)
        self.assertTrue(json.loads(out)["available"])

    def test_test_without_a_key_exits_1(self):
        with mock.patch("sudolens.ai.get_resolved_api_key", return_value=None):
            code, out, _ = _run(["test", "--provider", "openai", "--json"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["available"])

    def test_a_key_cannot_be_given_as_an_argument(self):
        code, _, err = _run(["configure", "--provider", "openai", "--api-key", "sk-in-argv"])
        self.assertEqual(code, 2)
        self.assertIn("unrecognized", err)


class EvidenceTest(unittest.TestCase):
    def test_ask_evidence_reasons_over_saved_files_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            facts, findings = Path(tmp, "f.json"), Path(tmp, "g.json")
            facts.write_text(json.dumps({"facts": {}}))
            findings.write_text(json.dumps({"findings": [{"rule_id": "FW-001", "severity": "high", "title": "x"}]}))
            code, out, _ = _run(["ask", "--evidence", "--facts", str(facts), "--findings", str(findings),
                                 "--provider", "local", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["provider"], "local_heuristic")
        self.assertTrue(payload["response"])


class WatchTest(unittest.TestCase):
    def _analyzer(self):
        analyzer = ai.AIAnalyzer.__new__(ai.AIAnalyzer)
        analyzer._run_cmd = lambda cmd, timeout=60: (True, "line one\nline two\n")
        analyzer._chat = lambda system, prompt: "nothing unusual"
        return analyzer

    def test_events_are_json_lines_that_match_the_contract(self):
        events = []
        with mock.patch("time.sleep"):
            code = self._analyzer().watch(interval=1, modules=["network.list.connections"], iterations=2, emit=events.append)
        self.assertEqual(code, 0)
        kinds = [e["event"] for e in events]
        self.assertEqual(kinds[0], "started")
        self.assertEqual(kinds[-1], "stopped")
        self.assertEqual(kinds.count("analysis"), 2)
        validate_output("\n".join(json.dumps(e) for e in events), "Stream[AIEvent]", encoding="jsonl")
        for event in events:
            self.assertIn("at", event)

    def test_an_unknown_module_is_refused_before_anything_runs(self):
        analyzer = self._analyzer()
        analyzer._run_cmd = mock.Mock()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = analyzer.watch(interval=1, modules=["no.such.command"], iterations=1)
        self.assertEqual(code, 2)
        analyzer._run_cmd.assert_not_called()

    def test_a_model_failure_becomes_an_error_event(self):
        analyzer = self._analyzer()

        def boom(system, prompt):
            raise RuntimeError("provider down")

        analyzer._chat = boom
        events = []
        with mock.patch("time.sleep"):
            analyzer.watch(interval=1, modules=["network.list.connections"], iterations=1, emit=events.append)
        self.assertIn("error", [e["event"] for e in events])


if __name__ == "__main__":
    unittest.main()
