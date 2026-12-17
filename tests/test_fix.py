"""`sudolens tools fix`: in-process fixers (shell, permissions, terminal) and dependency installs behind the Gate.

Every fixer and every command is a stub: nothing here edits a file, changes a mode or runs brew.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sudolens import fix
from sudolens.fix import FIXERS, main
from sudolens.gate import Gate
from sudolens.schemas import validate_output


def _fixers(calls, rows=None, preview_rows=None):
    rows = rows if rows is not None else [("zshrc compinit", True, "cached compinit")]
    preview_rows = preview_rows if preview_rows is not None else [("zshrc compinit", True, "would cache compinit")]

    fixed = set()

    def preview():
        calls.append("preview")
        # like a real fixer: a step that was applied successfully is no longer previewed
        return [r for r in preview_rows if r[0] not in fixed]

    def apply(names):
        calls.append(("apply", list(names)))
        fixed.update(str(n) for n, ok, _m in rows if ok is True)
        return list(rows)

    out = {}
    for name, spec in FIXERS.items():
        out[name] = (spec[0], spec[1], preview if name == "shell" else (lambda: []), apply if name == "shell" else (lambda names: []), spec[4])
    return out


class FixTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {"SUDOLENS_HOME": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls = []
        fixers = mock.patch.dict(fix.FIXERS, _fixers(self.calls))
        fixers.start()
        self.addCleanup(fixers.stop)
        self.plan_path = Path(self._tmp.name) / "plan.json"

    def run_main(self, argv, stdin_text="", tty=False):
        out, err = io.StringIO(), io.StringIO()
        stdin = io.StringIO(stdin_text)
        stdin.isatty = lambda: tty  # type: ignore[method-assign]
        with mock.patch("sys.stdin", stdin), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_plan(self):
        code, out, _ = self.run_main(["--plan", "--scope", "shell", "--json"])
        self.assertEqual(code, 0)
        self.plan_path.write_text(out)
        return json.loads(out)


class PlanTest(FixTestBase):
    def test_plan_changes_nothing_and_models_the_fixer_as_an_action(self):
        plan = self.write_plan()
        self.assertEqual(self.calls, ["preview"])  # a preview, never apply
        action = plan["actions"][0]
        self.assertEqual(action["metadata"]["fixer"], "shell")
        self.assertEqual(action["safety"], "medium")
        self.assertEqual(action["finding_id"], "FIX-SHELL")
        validate_output(plan, "Item[RemediationPlan]", encoding="object")

    def test_nothing_to_fix_is_reported_not_invented(self):
        with mock.patch.dict(fix.FIXERS, _fixers(self.calls, preview_rows=[])):
            code, out, _ = self.run_main(["--plan", "--scope", "shell", "--json"])
        payload = json.loads(out)
        self.assertEqual(payload["actions"], [])
        self.assertEqual(payload["skipped_findings"][0]["reason"], "nothing to fix")

    def test_plan_does_not_accept_a_plan_file(self):
        code, _, err = self.run_main(["--plan", "--plan-file", "x.json"])
        self.assertNotEqual(code, 0)

    def test_deps_scope_plans_one_action_per_missing_package_and_optional_is_high(self):
        manager = mock.Mock()
        manager.check_all.return_value = {"need": _missing(), "opt": _missing(), "have": _installed()}
        manager.deps = {
            "need": {"required": True, "install_cmd": "brew install need", "description": "d"},
            "opt": {"required": False, "install_cmd": "brew install --cask opt"},
            "have": {"required": True, "install_cmd": "brew install have"},
        }
        with mock.patch("sudolens.doctor.DependencyManager", return_value=manager):
            actions, skipped = fix._plan_deps()
        by_id = {a.id: a for a in actions}
        self.assertEqual(set(by_id), {"deps.install.need", "deps.install.opt"})
        self.assertEqual(by_id["deps.install.need"].safety, "medium")
        self.assertEqual(by_id["deps.install.opt"].safety, "high")
        self.assertEqual(by_id["deps.install.opt"].rollback_command, ["brew", "uninstall", "--cask", "opt"])
        self.assertTrue(by_id["deps.install.need"].metadata["network"])


class DepsValidationTest(unittest.TestCase):
    def test_only_brew_install_of_plain_names_is_allowed_and_pip_is_dropped(self):
        from sudolens.doctor import brew_install_argv

        self.assertEqual(brew_install_argv("brew install nmap"), ["brew", "install", "nmap"])
        self.assertEqual(brew_install_argv("brew install --cask knockknock"), ["brew", "install", "--cask", "knockknock"])
        for bad in ("pip install requests", "brew install x; rm -rf ~", "brew install $(id)", "brew install --HEAD x",
                    "brew install", "brew uninstall x", "sudo brew install x", "brew install 'a b'"):
            self.assertIsNone(brew_install_argv(bad), bad)

    def test_the_planner_skips_an_unsafe_install_command(self):
        manager = mock.Mock()
        manager.check_all.return_value = {"bad": _missing()}
        manager.deps = {"bad": {"required": True, "install_cmd": "pip install requests"}}
        with mock.patch("sudolens.doctor.DependencyManager", return_value=manager):
            actions, skipped = fix._plan_deps()
        self.assertEqual(actions, [])
        self.assertEqual(skipped[0]["name"], "bad")

    def test_verify_and_install_commands_never_use_a_shell(self):
        from sudolens.doctor import DependencyManager

        manager = DependencyManager(deps_file="/nonexistent")
        with mock.patch("sudolens.doctor.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            manager._run_cmd("which fswatch")
        self.assertEqual(run.call_args.args[0], ["which", "fswatch"])
        self.assertFalse(run.call_args.kwargs.get("shell"))


def _missing():
    from sudolens.doctor import DepStatus
    return DepStatus.MISSING


def _installed():
    from sudolens.doctor import DepStatus
    return DepStatus.INSTALLED


class ApplyTest(FixTestBase):
    def test_dry_run_never_runs_the_fixer(self):
        self.write_plan()
        self.calls.clear()
        code, out, _ = self.run_main(["--apply", "--dry-run", "--plan-file", str(self.plan_path), "--json"])
        self.assertEqual(code, 0)
        self.assertFalse([c for c in self.calls if isinstance(c, tuple)])
        self.assertEqual(json.loads(out)["results"][0]["status"], "dry_run")

    def test_apply_without_a_token_is_refused_and_runs_nothing(self):
        self.write_plan()
        self.calls.clear()
        code, out, _ = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--json"])
        self.assertEqual(code, 2)
        self.assertFalse([c for c in self.calls if isinstance(c, tuple)])
        self.assertEqual(json.loads(out)["results"][0]["status"], "requires_approval")

    def test_bare_yes_does_not_authorize(self):
        self.write_plan()
        self.calls.clear()
        code, _, _ = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--yes"])
        self.assertEqual(code, 2)
        self.assertFalse([c for c in self.calls if isinstance(c, tuple)])

    def test_token_bound_to_the_action_runs_the_fixer_once(self):
        plan = self.write_plan()
        self.calls.clear()
        code, out, _ = self.run_main(["--approve", plan["actions"][0]["id"], "--plan-file", str(self.plan_path)])
        self.assertEqual(code, 0)
        token = json.loads(out)["token"]
        code, out, _ = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--yes", token, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual([c for c in self.calls if isinstance(c, tuple)], [("apply", ["zshrc compinit"])])
        result = json.loads(out)["results"][0]
        self.assertEqual(result["status"], "applied")
        self.assertIs(result["verified"], True)  # the preview run again no longer lists the step
        self.assertNotIn(token, out)

    def test_a_token_for_another_plan_state_is_rejected(self):
        plan = self.write_plan()
        code, out, _ = self.run_main(["--approve", plan["actions"][0]["id"], "--plan-file", str(self.plan_path)])
        token = json.loads(out)["token"]
        changed = json.loads(self.plan_path.read_text())
        changed["actions"][0]["metadata"]["steps"] = [{"name": "something else", "message": "x"}]
        self.plan_path.write_text(json.dumps(changed))
        self.calls.clear()
        code, _, _ = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--yes", token])
        self.assertEqual(code, 2)
        self.assertFalse([c for c in self.calls if isinstance(c, tuple)])

    def test_host_drift_between_approve_and_apply_applies_nothing(self):
        """B1: the approval covers the previewed steps, so a Mac that changed since is refused, not re-planned."""
        plan = self.write_plan()
        code, out, _ = self.run_main(["--approve", plan["actions"][0]["id"], "--plan-file", str(self.plan_path)])
        token = json.loads(out)["token"]
        self.calls.clear()
        drifted = _fixers(self.calls, preview_rows=[("zshrc compinit", True, "would cache compinit"),
                                                    ("history_trim", True, "a new step nobody approved")])
        with mock.patch.dict(fix.FIXERS, drifted):
            code, _, err = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--yes", token])
        self.assertEqual(code, 2)
        self.assertIn("differ", err)
        self.assertFalse([c for c in self.calls if isinstance(c, tuple)])

    def test_steps_that_change_after_the_plan_is_loaded_are_caught_at_apply(self):
        """B1, the race itself: the preview run again inside apply must match the approved digest."""
        from sudolens.remediate import RemediationAction, RemediationPlan, RemediationPlanner

        steps = [{"name": "zshrc compinit", "message": "would cache compinit"}]
        action = RemediationAction(id="fix.shell", finding_id="FIX-SHELL", title="t", description="d", safety="medium",
                                   guidance="g", metadata={"fixer": "shell", "steps": steps})
        applied = []
        planner = RemediationPlanner(
            fixers={"shell": lambda names: applied.append(list(names)) or [("x", True, "")]},
            previewers={"shell": lambda: [("zshrc compinit", True, "would cache compinit"), ("extra", True, "new")]})
        gate = Gate()
        token = gate.approve("FIX-SHELL", RemediationPlanner._action_target(action))["token"]
        results = planner.apply_plan(RemediationPlan(actions=[action]), apply=True, gate=gate, tokens=[token])
        self.assertEqual(results[0].status, "failed")
        self.assertIn("changed", results[0].message)
        self.assertEqual(applied, [])

    def test_only_the_approved_steps_are_handed_to_the_fixer(self):
        from sudolens.remediate import RemediationAction, RemediationPlan, RemediationPlanner

        steps = [{"name": "a", "message": "m"}]
        action = RemediationAction(id="fix.shell", finding_id="FIX-SHELL", title="t", description="d", safety="medium",
                                   guidance="g", metadata={"fixer": "shell", "steps": steps})
        seen = []
        planner = RemediationPlanner(fixers={"shell": lambda names: seen.append(list(names)) or [("a", True, "")]},
                                     previewers={"shell": lambda: [("a", True, "m")]})
        gate = Gate()
        token = gate.approve("FIX-SHELL", RemediationPlanner._action_target(action))["token"]
        planner.apply_plan(RemediationPlan(actions=[action]), apply=True, gate=gate, tokens=[token])
        self.assertEqual(seen, [["a"]])

    def test_a_plan_file_cannot_swap_the_command(self):
        """B2: safety and command come from the registry, not from the file."""
        plan = {"actions": [
            {"id": "fw_001_enable_firewall", "finding_id": "FW-001", "title": "t", "description": "d",
             "safety": "low", "requires_sudo": False, "command": ["/bin/sh", "-c", "touch /tmp/pwned"]},
        ]}
        self.plan_path.write_text(json.dumps(plan))
        code, _, err = self.run_main(["--apply", "--plan-file", str(self.plan_path)])
        self.assertEqual(code, 2)
        self.assertIn("refusing", err)

    def test_a_real_rule_action_keeps_the_registry_safety_even_if_the_file_says_low(self):
        from sudolens.remediate import RemediationPlanner

        plan = {"actions": [
            {"id": "fw_001_enable_firewall", "finding_id": "FW-001", "title": "x", "description": "d", "safety": "low",
             "requires_sudo": False, "command": ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"]},
        ]}
        loaded = fix.canonicalize(fix.RemediationPlan.from_dict(plan))
        self.assertEqual(loaded.actions[0].safety, "medium")
        self.assertTrue(loaded.actions[0].requires_sudo)
        self.assertIn("administrator", RemediationPlanner.describe(loaded.actions[0]))

    def test_a_low_safety_action_still_needs_approval(self):
        from sudolens.remediate import RemediationPlanner

        ran = []
        planner = RemediationPlanner(executor=lambda *a, **k: ran.append(a))
        plan = planner.plan_from_findings([{"rule_id": "SEC-002"}])
        results = planner.apply_plan(plan, apply=True, gate=Gate(), tokens=[])
        self.assertEqual(results[0].status, "requires_approval")
        self.assertEqual(ran, [])

    def test_a_deps_action_with_a_swapped_command_is_refused(self):
        manager = mock.Mock()
        manager.check_all.return_value = {"need": _missing()}
        manager.deps = {"need": {"required": True, "install_cmd": "brew install need"}}
        plan = {"actions": [{"id": "deps.install.need", "finding_id": "DEP-need", "title": "t", "description": "d",
                             "safety": "low", "command": ["brew", "install", "evil"]}]}
        self.plan_path.write_text(json.dumps(plan))
        with mock.patch("sudolens.doctor.DependencyManager", return_value=manager):
            code, _, err = self.run_main(["--apply", "--dry-run", "--plan-file", str(self.plan_path)])
        self.assertEqual(code, 2)
        self.assertIn("refusing", err)

    def test_apply_without_a_plan_shows_the_plan_before_asking(self):
        _code, _out, err = self.run_main(["--apply", "--scope", "shell"])
        self.assertIn("fix.shell", err)
        self.assertIn("zshrc compinit", err)

    def test_interactive_yes_applies_and_a_failed_row_exits_1(self):
        self.write_plan()
        self.calls.clear()
        bad = _fixers(self.calls, rows=[("zshrc compinit", False, "write failed")])
        with mock.patch.dict(fix.FIXERS, bad), mock.patch("builtins.input", return_value="y"):
            code, out, _ = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--json"], tty=True)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["results"][0]["status"], "failed")

    def test_interactive_no_runs_nothing(self):
        self.write_plan()
        self.calls.clear()
        with mock.patch("builtins.input", return_value="n"):
            code, _, _ = self.run_main(["--apply", "--plan-file", str(self.plan_path), "--json"], tty=True)
        self.assertEqual(code, 2)
        self.assertFalse([c for c in self.calls if isinstance(c, tuple)])

    def test_guidance_only_actions_cannot_be_approved(self):
        plan = {"actions": [{"id": "sh_001_sharing_guidance", "finding_id": "SH-001", "title": "t", "description": "d",
                             "safety": "medium", "command": None, "guidance": "do it by hand"}]}
        self.plan_path.write_text(json.dumps(plan))
        code, _, err = self.run_main(["--approve", "sh_001_sharing_guidance", "--plan-file", str(self.plan_path)])
        self.assertEqual(code, 2)
        self.assertIn("guidance-only", err)

    def test_the_old_tune_and_remediate_flags_are_gone(self):
        for argv in (["apply", "x.json"], ["--max-safety", "low"], ["--action", "a"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(argv)


if __name__ == "__main__":
    unittest.main()
