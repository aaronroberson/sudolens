"""Post-apply re-checks for `sudolens tools fix` (sudolens/remediate_verify.py and the planner hook).

Every fact read and every command is a stub: nothing here reads or changes this Mac.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from sudolens import fix
from sudolens.command import CommandResult
from sudolens.gate import Gate
from sudolens.remediate import (
    RemediationAction,
    RemediationPlan,
    RemediationPlanner,
    _human_results,
    _results_to_dict,
)
from sudolens.remediate_verify import CHECKS, Verification, verify_action


def _real(rule_id, **finding):
    return RemediationPlanner().plan_from_findings([{"rule_id": rule_id, **finding}]).actions


def _facts(**sections):
    base = {"errors": [], "sharing": {"services": {}, "remote_access": {}},
            "tcc": {"high_risk_grants": [], "allowed": {}, "denied": {}, "errors": []}}
    base.update(sections)
    return base


def _collector(facts):
    seen = []

    def collect(sections):
        seen.append(tuple(sections))
        return facts

    collect.seen = seen
    return collect


def _runner(table):
    """argv (joined) -> (ok, output); anything else fails like a missing command."""
    calls = []

    def run(argv):
        calls.append(" ".join(argv))
        return table.get(" ".join(argv), (False, ""))

    run.calls = calls
    return run


FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


class VerifyActionTest(unittest.TestCase):
    def test_every_command_action_the_registry_makes_has_a_check(self):
        findings = [{"rule_id": r} for r in ("FW-001", "FW-002", "GK-001", "SEC-001", "SEC-002", "SEC-003", "NW-002",
                                             "TCC-002")]
        findings.append({"rule_id": "TCC-001", "evidence": {"tcc.high_risk_grants": [{"service": "Camera"}]}})
        for action in RemediationPlanner().plan_from_findings(findings).actions:
            if action.command:
                result = verify_action(action, run=_runner({}), collect=lambda s: _facts())
                self.assertNotIn("no re-check is defined", result.detail, action.id)

    def test_firewall_on_off_and_unread(self):
        action = _real("FW-001")[0]
        on = verify_action(action, run=_runner({f"{FW} --getglobalstate": (True, "Firewall is enabled. (State = 1)")}))
        off = verify_action(action, run=_runner({f"{FW} --getglobalstate": (True, "Firewall is disabled. (State = 0)")}))
        unread = verify_action(action, run=_runner({}))
        self.assertIs(on.verified, True)
        self.assertEqual(on.observed, {"firewall.enabled": True})
        self.assertIs(off.verified, False)
        self.assertIsNone(unread.verified)  # a failed read is never "fixed" and never "not fixed"

    def test_stealth_and_gatekeeper(self):
        stealth = _real("FW-002")[0]
        self.assertIs(verify_action(stealth, run=_runner(
            {f"{FW} --getstealthmode": (True, "Firewall stealth mode is on")})).verified, True)
        self.assertIs(verify_action(stealth, run=_runner(
            {f"{FW} --getstealthmode": (True, "Firewall stealth mode is off")})).verified, False)
        gk = _real("GK-001")[0]
        self.assertIs(verify_action(gk, run=_runner({"spctl --status": (True, "assessments enabled")})).verified, True)
        # spctl exits 1 when disabled; the text still decides
        self.assertIs(verify_action(gk, run=_runner({"spctl --status": (False, "assessments disabled")})).verified, False)
        self.assertIsNone(verify_action(gk, run=_runner({"spctl --status": (False, "")})).verified)

    def test_screen_lock_checks_the_value_written_not_the_personal_threshold(self):
        action = _real("SEC-003", profile="enterprise")[0]
        self.assertEqual(action.metadata["minutes"], 5)
        key = "defaults -currentHost read com.apple.screensaver idleTime"
        self.assertIs(verify_action(action, run=_runner({key: (True, "720\n")})).verified, False)  # 12 min
        self.assertIs(verify_action(action, run=_runner({key: (True, "300\n")})).verified, True)
        self.assertIs(verify_action(action, run=_runner({key: (True, "0\n")})).verified, False)  # never locks
        self.assertIsNone(verify_action(action, run=_runner({})).verified)  # key missing

    def test_global_screensaver_writes_are_never_confirmed(self):
        """SEC-001/002 write the global domain while the audit reads -currentHost: no honest verdict."""
        for action in _real("SEC-001") + _real("SEC-002"):
            result = verify_action(action, run=_runner({}))
            self.assertIsNone(result.verified, action.id)
            self.assertIn("per-host", result.detail)

    def test_remote_login(self):
        action = _real("NW-002")[0]

        def facts(value):
            return _collector(_facts(sharing={"services": {}, "remote_access": {"ssh": value}}))

        self.assertIs(verify_action(action, collect=facts(True)).verified, False)
        self.assertIs(verify_action(action, collect=facts(False)).verified, True)
        self.assertIsNone(verify_action(action, collect=facts(None)).verified)  # netstat failed
        collect = facts(False)
        verify_action(action, collect=collect)
        self.assertEqual(collect.seen, [("sharing",)])

    def test_nw002_fires_on_a_netstat_listener_that_lsof_cannot_see(self):
        from sudolens.rules import evaluate

        facts = _facts(sharing={"services": {}, "remote_access": {"ssh": True}})
        self.assertIn("NW-002", [f.rule_id for f in evaluate(facts, profile="personal")])
        facts["sharing"]["remote_access"]["ssh"] = False
        self.assertNotIn("NW-002", [f.rule_id for f in evaluate(facts, profile="personal")])

    def test_an_outbound_ssh_connection_is_not_a_local_ssh_service(self):
        from sudolens.facts import _network_services_from_privacy_settings

        services = _network_services_from_privacy_settings([
            {"process": "ssh", "pid": 1, "port": "22", "type": "established", "remote": "203.0.113.5:22"},
            {"process": "node", "pid": 2, "port": "3000", "type": "listening"},
        ])
        self.assertNotIn("ssh", services)
        self.assertIn("node", services)

    def test_tcc_reset_reads_the_grants_for_that_service(self):
        """Camera and ListenEvent are not in tcc.HIGH_RISK_SERVICES; the check must read tcc.allowed itself."""
        for service, key in (("Camera", "kTCCServiceCamera"), ("ListenEvent", "kTCCServiceListenEvent")):
            action = _real("TCC-001", evidence={"tcc.high_risk_grants": [{"service": key}]})[0]
            self.assertEqual(action.metadata["service"], service)
            still = _facts(tcc={"high_risk_grants": [], "allowed": {key: [{"client": "x"}], service: [{"client": "x"}]},
                                "errors": []})
            cleared = _facts(tcc={"high_risk_grants": [], "allowed": {"kTCCServiceMicrophone": [{}]}, "errors": []})
            self.assertIs(verify_action(action, collect=_collector(still)).verified, False, service)
            self.assertIs(verify_action(action, collect=_collector(cleared)).verified, True, service)

    def test_tcc_reset_needs_a_readable_database(self):
        action = _real("TCC-001", evidence={"tcc.high_risk_grants": [{"service": "kTCCServiceCamera"}]})[0]
        unreadable = _facts(tcc={"high_risk_grants": [], "allowed": {}, "errors": [
            {"source": "system", "db_path": "/Library/x/TCC.db", "type": "permission_denied", "message": "denied"}]})
        result = verify_action(action, collect=_collector(unreadable))
        self.assertIsNone(result.verified)  # empty because unreadable, not because reset
        self.assertIn("permission_denied (system database)", result.detail)
        self.assertIn("Full Disk Access", result.detail)
        self.assertNotIn("/", result.detail)  # no database paths in output

    def test_screen_capture_reset(self):
        action = _real("TCC-002")[0]
        granted = _facts(tcc={"allowed": {"ScreenCapture": [{"client": "x"}]}, "high_risk_grants": [], "errors": []})
        self.assertIs(verify_action(action, collect=_collector(granted)).verified, False)
        self.assertIs(verify_action(action, collect=_collector(_facts())).verified, True)

    def test_a_dependency_install_is_checked_by_name(self):
        action = RemediationAction(id="deps.install.nmap", finding_id="DEP-nmap", title="t", description="d",
                                   safety="medium", command=["brew", "install", "nmap"])
        self.assertIs(verify_action(action, dep_installed=lambda n: n == "nmap").verified, True)
        self.assertIs(verify_action(action, dep_installed=lambda n: False).verified, False)
        self.assertIsNone(verify_action(action, dep_installed=lambda n: None).verified)

    def test_a_reader_that_raises_gives_unknown_not_a_crash(self):
        def boom(_argv):
            raise RuntimeError("runner broke")

        result = verify_action(_real("FW-001")[0], run=boom)
        self.assertIsNone(result.verified)
        self.assertIn("runner broke", result.detail)

    def test_an_unknown_action_is_unknown(self):
        action = RemediationAction(id="xx_001_mystery", finding_id="XX-001", title="t", description="d",
                                   safety="low", command=["true"])
        self.assertIsNone(verify_action(action, run=_runner({})).verified)

    def test_checks_table_names_only_registry_action_kinds(self):
        self.assertIn("enable_firewall", CHECKS)
        self.assertNotIn("reset_tcc_service", CHECKS)  # per-service TCC is built from the action's metadata


def _ok_executor(*_a, **_k):
    return CommandResult(command=["x"], returncode=0, stdout="", stderr="")


class PlannerVerificationTest(unittest.TestCase):
    def _apply(self, verifier, executor=_ok_executor):
        planner = RemediationPlanner(executor=executor, verifier=verifier)
        return planner.apply_plan(RemediationPlan(actions=_real("FW-001")), apply=True)

    def test_a_command_that_exits_zero_but_did_not_fix_is_reported(self):
        result = self._apply(lambda a: Verification(False, "re-check failed: the problem is still there"))[0]
        self.assertEqual(result.status, "applied")
        self.assertIs(result.verified, False)
        self.assertIn("still there", result.message)
        summary = _results_to_dict([result])["summary"]
        self.assertEqual((summary["verified"], summary["not_fixed"], summary["unconfirmed"]), (0, 1, 0))
        self.assertIn("NOT fixed", _human_results([result]))

    def test_a_verified_fix(self):
        result = self._apply(lambda a: Verification(True, "ok", {"firewall.enabled": True}))[0]
        self.assertIs(result.verified, True)
        self.assertEqual(result.verification["observed"], {"firewall.enabled": True})
        self.assertIn("applied, verified", _human_results([result]))

    def test_a_verifier_that_raises_leaves_the_result_unconfirmed(self):
        def boom(_action):
            raise RuntimeError("nope")

        result = self._apply(boom)[0]
        self.assertEqual(result.status, "applied")
        self.assertIsNone(result.verified)
        self.assertIn("nope", result.verification["detail"])

    def test_no_verifier_means_no_claim(self):
        result = self._apply(None)[0]
        self.assertIsNone(result.verified)
        self.assertIsNone(result.verification)

    def test_failed_and_dry_run_actions_are_not_rechecked(self):
        calls = []

        def verifier(action):
            calls.append(action.id)
            return Verification(True, "ok")

        failing = lambda *a, **k: CommandResult(command=["x"], returncode=1, stdout="", stderr="e")
        self.assertEqual(self._apply(verifier, executor=failing)[0].status, "failed")
        planner = RemediationPlanner(executor=_ok_executor, verifier=verifier)
        planner.apply_plan(RemediationPlan(actions=_real("FW-001")), apply=False)
        self.assertEqual(calls, [])

    def _fixer_action(self):
        steps = [{"name": "a", "message": "m"}, {"name": "b", "message": "m"}]
        return RemediationAction(id="fix.shell", finding_id="FIX-SHELL", title="t", description="d", safety="medium",
                                 guidance="g", metadata={"fixer": "shell", "steps": steps})

    def _run_fixer(self, after_rows):
        state = {"applied": False}
        before = [("a", True, "m"), ("b", True, "m")]

        def preview():
            return after_rows if state["applied"] else before

        def apply(names):
            state["applied"] = True
            return [(n, True, "done") for n in names]

        action = self._fixer_action()
        planner = RemediationPlanner(fixers={"shell": apply}, previewers={"shell": preview})
        gate = Gate()
        token = gate.approve("FIX-SHELL", RemediationPlanner._action_target(action))["token"]
        return planner.apply_plan(RemediationPlan(actions=[action]), apply=True, gate=gate, tokens=[token])[0]

    def test_a_fixer_step_still_previewed_after_apply_is_not_fixed(self):
        with _isolated_home():
            result = self._run_fixer([("b", True, "m")])
        self.assertIs(result.verified, False)
        self.assertEqual(result.verification["observed"], {"still_needed": ["b"]})

    def test_a_fixer_whose_steps_are_gone_is_verified(self):
        with _isolated_home():
            result = self._run_fixer([])
        self.assertIs(result.verified, True)


@contextlib.contextmanager
def _isolated_home():
    with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"SUDOLENS_HOME": tmp}):
        yield


class ExitCodeTest(unittest.TestCase):
    def test_tools_fix_exits_1_when_an_applied_action_did_not_fix_the_problem(self):
        action = _real("FW-001")[0]
        planner = RemediationPlanner(executor=_ok_executor,
                                     verifier=lambda a: Verification(False, "re-check failed: the problem is still there"))
        with _isolated_home(), tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write(RemediationPlan(actions=[action]).to_json())
            plan_path = handle.name
        self.addCleanup(os.unlink, plan_path)
        with _isolated_home(), mock.patch("sudolens.fix.default_planner", lambda: planner):
            token = Gate().approve(action.finding_id, RemediationPlanner._action_target(action))["token"]
            out = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO("")), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()):
                code = fix.main(["--apply", "--plan-file", plan_path, "--yes", token, "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["summary"]["not_fixed"], 1)
        self.assertIs(payload["results"][0]["verified"], False)

    def test_the_default_planner_rechecks(self):
        from sudolens.remediate_verify import verify_action as live

        self.assertIs(fix.default_planner().verifier, live)


if __name__ == "__main__":
    unittest.main()
