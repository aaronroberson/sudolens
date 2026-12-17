"""Integration tests: the approval gate wired into `tools fix` (plan actions and fixers)."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sudolens.command import CommandResult
from sudolens.gate import Gate, _sha256
from sudolens.fix import main as remediate_main
from sudolens.remediate import RemediationAction, RemediationPlan, RemediationPlanner


def _action(action_id, finding_id, safety, command):
    return RemediationAction(
        id=action_id,
        finding_id=finding_id,
        title=action_id,
        description=action_id,
        safety=safety,
        command=command,
    )


def _plan(actions):
    return RemediationPlan(actions=actions)


def _real(rule_id):
    """The action the registry itself produces for a rule (a plan file may not invent its own)."""
    return RemediationPlanner().plan_from_findings([{"rule_id": rule_id}]).actions[0]


def _target(action):
    return " ".join(action.command)


def _stub_planner(calls):
    def executor(command, sudo=False, dry_run=False, timeout=60, **_):
        calls.append(list(command))
        return CommandResult(command=list(command), returncode=0)

    return mock.patch("sudolens.fix.default_planner", lambda: RemediationPlanner(executor=executor))


class ApplyPlanGateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.ledger = Path(self._tmp.name) / "approval_ledger.jsonl"
        self.calls = []

    def tearDown(self):
        self._tmp.cleanup()

    def _executor(self, command, sudo=False, dry_run=False, timeout=60, **_):
        self.calls.append(list(command))
        return CommandResult(command=list(command), returncode=0)

    def _planner(self):
        return RemediationPlanner(executor=self._executor)

    def test_gateless_apply_is_legacy(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "fw"])])
        results = self._planner().apply_plan(plan, apply=True)
        self.assertEqual(results[0].status, "applied")
        self.assertEqual(self.calls, [["echo", "fw"]])

    def test_confirm_action_without_token_requires_approval(self):
        plan = _plan(
            [
                _action("lock_timeout", "SEC-003", "low", ["echo", "low"]),
                _action("fw_enable", "FW-001", "medium", ["echo", "confirm"]),
            ]
        )
        gate = Gate(ledger_path=self.ledger)
        results = self._planner().apply_plan(plan, apply=True, gate=gate)
        by_id = {r.action_id: r for r in results}
        # nothing runs unattended any more: a low-safety action is a confirm-class change too
        self.assertEqual(by_id["lock_timeout"].status, "requires_approval")
        self.assertEqual(by_id["fw_enable"].status, "requires_approval")
        self.assertIn("approval", by_id["fw_enable"].message.lower())
        self.assertEqual(self.calls, [])

    def test_valid_token_authorizes_confirm_action(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "confirm"])])
        gate = Gate(ledger_path=self.ledger)
        payload = gate.approve("FW-001", "echo confirm")
        results = self._planner().apply_plan(
            plan, apply=True, gate=gate, tokens=[payload["token"]]
        )
        self.assertEqual(results[0].status, "applied")
        self.assertEqual(self.calls, [["echo", "confirm"]])

    def test_expired_token_does_not_authorize(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "confirm"])])
        gate = Gate(ledger_path=self.ledger)
        payload = gate.approve("FW-001", "echo confirm", ttl_seconds=-1)
        results = self._planner().apply_plan(
            plan, apply=True, gate=gate, tokens=[payload["token"]]
        )
        self.assertEqual(results[0].status, "requires_approval")
        self.assertIn("expired", results[0].message)
        self.assertEqual(self.calls, [])

    def test_wrong_target_token_does_not_authorize(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "confirm"])])
        gate = Gate(ledger_path=self.ledger)
        payload = gate.approve("FW-001", "echo something-else")
        results = self._planner().apply_plan(
            plan, apply=True, gate=gate, tokens=[payload["token"]]
        )
        self.assertEqual(results[0].status, "requires_approval")
        self.assertEqual(self.calls, [])

    def test_prompt_yes_authorizes_confirm_action(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "confirm"])])
        gate = Gate(ledger_path=self.ledger)
        results = self._planner().apply_plan(
            plan, apply=True, gate=gate, prompt=lambda question: True
        )
        self.assertEqual(results[0].status, "applied")
        self.assertEqual(self.calls, [["echo", "confirm"]])

    def test_prompt_no_requires_approval(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "confirm"])])
        gate = Gate(ledger_path=self.ledger)
        results = self._planner().apply_plan(
            plan, apply=True, gate=gate, prompt=lambda question: False
        )
        self.assertEqual(results[0].status, "requires_approval")
        self.assertEqual(self.calls, [])

    def test_dangerous_action_requires_token_even_with_prompt(self):
        plan = _plan([_action("tcc_reset", "TCC-001", "high", ["echo", "dangerous"])])
        gate = Gate(ledger_path=self.ledger)
        results = self._planner().apply_plan(
            plan,
            apply=True,
            allow_high_risk=True,
            gate=gate,
            prompt=lambda question: True,
        )
        self.assertEqual(results[0].status, "requires_approval")
        self.assertEqual(self.calls, [])

    def test_dangerous_action_token_allows(self):
        plan = _plan([_action("tcc_reset", "TCC-001", "high", ["echo", "dangerous"])])
        gate = Gate(ledger_path=self.ledger)
        payload = gate.approve("TCC-001", "echo dangerous")
        results = self._planner().apply_plan(
            plan, apply=True, allow_high_risk=True, gate=gate, tokens=[payload["token"]]
        )
        self.assertEqual(results[0].status, "applied")
        self.assertEqual(self.calls, [["echo", "dangerous"]])

    def test_dry_run_is_never_gated(self):
        plan = _plan([_action("fw_enable", "FW-001", "medium", ["echo", "confirm"])])
        gate = Gate(ledger_path=self.ledger)
        results = self._planner().apply_plan(plan, apply=False, gate=gate)
        self.assertEqual(results[0].status, "dry_run")
        self.assertEqual(self.calls, [])


class RemediateCliGateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.ledger = Path(self._tmp.name) / "approval_ledger.jsonl"
        self._env_patch = mock.patch.dict("os.environ", {"SUDOLENS_HOME": self._tmp.name})
        self._env_patch.start()
        self.calls = []

    def tearDown(self):
        self._env_patch.stop()
        self._tmp.cleanup()

    def _ran(self):
        stub = _stub_planner(self.calls)
        stub.start()
        self.addCleanup(stub.stop)

    def _write_plan(self, actions):
        plan = _plan(actions)
        path = Path(self._tmp.name) / "plan.json"
        path.write_text(plan.to_json())
        return path

    def test_cli_apply_without_token_exits_2_on_confirm(self):
        path = self._write_plan(
            [_real("FW-001")]
        )
        with mock.patch.object(sys, "stdin") as fake_stdin:
            fake_stdin.isatty.return_value = False
            code = remediate_main(["--apply", "--plan-file", str(path)])
        self.assertEqual(code, 2)

    def test_cli_apply_bare_yes_exits_2_on_confirm(self):
        path = self._write_plan(
            [_real("FW-001")]
        )
        with mock.patch.object(sys, "stdin") as fake_stdin:
            fake_stdin.isatty.return_value = False
            code = remediate_main(["--apply", "--plan-file", str(path), "--yes"])
        self.assertEqual(code, 2)

    def test_cli_apply_with_token_exits_0(self):
        self._ran()
        path = self._write_plan(
            [_real("FW-001")]
        )
        gate = Gate()
        with mock.patch("sudolens.gate.secrets.token_urlsafe", return_value="-leading-dash"):
            payload = gate.approve("FW-001", _target(_real("FW-001")))
        with mock.patch.object(sys, "stdin") as fake_stdin:
            fake_stdin.isatty.return_value = False
            code = remediate_main(["--apply", "--plan-file", str(path), "--yes", payload["token"]])
        self.assertEqual(code, 0)

    def test_cli_apply_accepts_action_bound_approval_bundle_on_stdin(self):
        self._ran()
        actions = [
            _real("FW-001"),
            _real("SEC-003"),
        ]
        plan = _plan(actions)
        gate = Gate()
        approvals = {
            actions[0].id: gate.approve("FW-001", _target(actions[0]))["token"],
            actions[1].id: gate.approve("SEC-003", _target(actions[1]))["token"],
        }
        bundle = json.dumps({"plan": plan.to_dict(), "approvals": approvals})
        captured = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(bundle)), mock.patch("sys.stdout", captured):
            code = remediate_main(
                ["--apply", "--plan-file", "-", "--approval-bundle-stdin", "--json"]
            )
        self.assertEqual(code, 0)
        self.assertTrue(all(token not in captured.getvalue() for token in approvals.values()))

    def test_cli_apply_bundle_limits_execution_to_selected_action_ids(self):
        self._ran()
        actions = [
            _real("FW-001"),
            _real("SEC-003"),
        ]
        plan = _plan(actions)
        gate = Gate()
        token = gate.approve("FW-001", _target(_real("FW-001")))["token"]
        bundle = json.dumps({
            "plan": plan.to_dict(),
            "selected_action_ids": ["fw_001_enable_firewall"],
            "approvals": {"fw_001_enable_firewall": token},
        })
        with mock.patch("sys.stdin", io.StringIO(bundle)), mock.patch("sys.stdout", io.StringIO()):
            code = remediate_main(
                ["--apply", "--plan-file", "-", "--approval-bundle-stdin", "--json"]
            )
        self.assertEqual(code, 0)
        self.assertEqual([c[0] for c in self.calls], ["/usr/libexec/ApplicationFirewall/socketfilterfw"])

    def test_cli_apply_rejects_token_bound_to_another_action(self):
        action = _real("SEC-003")
        plan = _plan([action])
        foreign_token = Gate().approve("FW-001", _target(_real("FW-001")))["token"]
        bundle = json.dumps({
            "plan": plan.to_dict(),
            "selected_action_ids": [action.id],
            "approvals": {action.id: foreign_token},
        })
        captured = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(bundle)), mock.patch("sys.stdout", captured):
            code = remediate_main(
                ["--apply", "--plan-file", "-", "--approval-bundle-stdin", "--json"]
            )
        payload = json.loads(captured.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(payload["results"][0]["status"], "requires_approval")
        self.assertIsNone(payload["results"][0]["command_result"])

    def test_cli_apply_rejects_action_ids_outside_plan(self):
        plan = _plan([_real("FW-001")])
        bundle = json.dumps({"plan": plan.to_dict(), "selected_action_ids": ["unknown"]})
        stderr = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(bundle)), mock.patch("sys.stderr", stderr):
            code = remediate_main(
                ["--apply", "--plan-file", "-", "--approval-bundle-stdin", "--json"]
            )
        self.assertEqual(code, 2)
        self.assertIn("must belong to the supplied plan", stderr.getvalue())

    def test_cli_approve_accepts_plan_from_stdin(self):
        plan = _plan([_real("FW-001")])
        captured = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(plan.to_json())), mock.patch("sys.stdout", captured):
            code = remediate_main(["--approve", "fw_001_enable_firewall", "--plan-file", "-", "--plan-stdin"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(captured.getvalue())["action_id"], "fw_001_enable_firewall")

    def test_cli_dry_run_accepts_plan_from_stdin(self):
        plan = _plan([_real("FW-001")])
        captured = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(plan.to_json())), mock.patch("sys.stdout", captured):
            code = remediate_main(["--apply", "--dry-run", "--plan-file", "-", "--plan-stdin", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(captured.getvalue())["results"][0]["status"], "dry_run")

    def test_cli_apply_high_risk_without_token_exits_2(self):
        path = self._write_plan(
            [_real("TCC-002")]
        )
        with mock.patch.object(sys, "stdin") as fake_stdin:
            fake_stdin.isatty.return_value = False
            code = remediate_main(
                ["--apply", "--plan-file", str(path), "--allow-high-risk"]
            )
        self.assertEqual(code, 2)

    def test_cli_approve_mints_bound_token(self):
        path = self._write_plan(
            [_real("FW-001")]
        )
        captured = io.StringIO()
        with mock.patch("sys.stdout", captured):
            code = remediate_main(["--approve", "fw_001_enable_firewall", "--plan-file", str(path)])
        self.assertEqual(code, 0)
        payload = json.loads(captured.getvalue())
        self.assertEqual(payload["control_id"], "FW-001")
        self.assertEqual(payload["target"], _target(_real("FW-001")))
        self.assertTrue(payload["token"])
        ledger_text = (Path(self._tmp.name) / "state" / "approval_ledger.jsonl").read_text()
        self.assertNotIn(payload["token"], ledger_text)
        self.assertIn(_sha256(payload["token"]), ledger_text)
        self.assertIn("token_hash", ledger_text)


if __name__ == "__main__":
    unittest.main()
