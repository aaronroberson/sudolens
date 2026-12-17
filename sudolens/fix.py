#!/usr/bin/env python3
"""sudolens tools fix: plan and apply conservative fixes, always through the approval gate.

    sudolens tools fix [--plan] [--scope S]... [--safety L] [--findings FILE] [--output FILE]
    sudolens tools fix --apply [--dry-run] [--scope S]... | --plan-file FILE   [--yes TOKEN]
    sudolens tools fix --approve ACTION_ID --plan-file FILE

Scopes (what can be fixed):
  rules        audit findings with a conservative remediation (firewall, Gatekeeper, sharing, ...)
  shell        zsh startup, history and Homebrew shellenv fixes (formerly ``tune fix``)
  permissions  chmod of protected files found by the last scan (formerly ``doctor fix``)
  terminal     iTerm2 preferences to match your own (formerly ``doctor fix``)
  deps         install the Homebrew packages sudolens depends on (formerly ``deps fix``)

Planning reads and changes nothing. Applying needs approval for every action
(an interactive y/N or a token bound to that exact action) and ``--dry-run``
shows what would run without running it.

After an action is applied, sudolens reads the setting again (sudolens/remediate_verify.py) and
records ``verified`` on the result: true when the problem is gone, false when it is still
there, null when it could not be re-read. Exit status is 1 when an action failed or was
applied but did not fix the problem, 2 when an action still needs approval.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shlex
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from sudolens.command import setup_completion
from sudolens.doctor import brew_install_argv
from sudolens.gate import DEFAULT_TOKEN_TTL_SECONDS, Gate
from sudolens.remediate import (
    SAFETY_LEVELS,
    RemediationAction,
    RemediationPlan,
    RemediationPlanner,
    steps_digest,
    _extract_findings,
    _human_plan,
    _human_results,
    _read_json_file,
    _results_to_dict,
    _write_output,
)

SCOPES = ("rules", "shell", "permissions", "terminal", "deps")
Row = Tuple[str, Optional[bool], str]


# ---------------------------------------------------------------- in-process fixers

def _quiet(fn, *args, **kwargs):
    """Run a fixer that prints; its output is replaced by the structured result."""
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def preview_shell() -> List[Row]:
    from sudolens.hostcheck import HostCheck

    results = _quiet(HostCheck().fix, dry_run=True, json_output=False)
    return [(str(r.get("fix")), True, str(r.get("finding") or "would fix")) for r in results if r.get("status") == "dry-run"]


def apply_shell(names: Sequence[str]) -> List[Row]:
    from sudolens.hostcheck import HostCheck

    results = _quiet(HostCheck().fix, dry_run=False, json_output=True, only=list(names))
    rows: List[Row] = []
    for r in results:
        if r.get("status") == "skipped":
            continue
        detail = r.get("reason") or r.get("detail") or r.get("status", "")
        if r.get("backup"):
            detail = f"{detail}; backup {r['backup']}".lstrip("; ")
        rows.append((str(r.get("fix") or r.get("finding")), r.get("status") != "failed", str(detail)))
    return rows


def preview_permissions() -> List[Row]:
    from sudolens.scanner import fix_permission_issues

    return list(fix_permission_issues(dry=True))


def apply_permissions(names: Sequence[str]) -> List[Row]:
    from sudolens.scanner import fix_permission_issues

    return list(fix_permission_issues(dry=False, only=list(names)))


def preview_terminal() -> List[Row]:
    from sudolens.iterm2_audit import fix_iterm2_issues

    return list(fix_iterm2_issues(dry=True))


def apply_terminal(names: Sequence[str]) -> List[Row]:
    from sudolens.iterm2_audit import fix_iterm2_issues

    return list(fix_iterm2_issues(dry=False, only=list(names)))


FIXERS = {
    "shell": ("FIX-SHELL", "Fix zsh startup, history and Homebrew shellenv", preview_shell, apply_shell,
              "Edited files are backed up to the sudolens backups folder first; on failure every backup is restored."),
    "permissions": ("FIX-PERMISSIONS", "Tighten permissions on protected files", preview_permissions, apply_permissions,
                    "Restore a mode with chmod using the old mode listed in the steps."),
    "terminal": ("FIX-TERMINAL", "Make iTerm2 preferences match yours", preview_terminal, apply_terminal,
                 "iTerm2 preferences are exported to the sudolens backups folder first."),
}


def default_fixers() -> Dict[str, Any]:
    return {name: spec[3] for name, spec in FIXERS.items()}


def default_previewers() -> Dict[str, Any]:
    return {name: spec[2] for name, spec in FIXERS.items()}


def default_planner() -> RemediationPlanner:
    from sudolens.remediate_verify import verify_action

    return RemediationPlanner(fixers=default_fixers(), previewers=default_previewers(), verifier=verify_action)


# ---------------------------------------------------------------- planning

def _plan_fixer(scope: str) -> Tuple[Optional[RemediationAction], Optional[Dict[str, Any]]]:
    control, title, preview, _apply, rollback = FIXERS[scope]
    rows = preview()
    planned = [r for r in rows if r[1] is True]
    manual = [{"name": n, "message": m} for n, ok, m in rows if ok is None]
    if not planned:
        reason = "nothing to fix" if not manual else "only manual steps remain"
        return None, {"scope": scope, "reason": reason, "manual": manual}
    steps = [{"name": n, "message": m} for n, _ok, m in planned]
    return RemediationAction(
        id=f"fix.{scope}", finding_id=control, title=title,
        description=f"{len(steps)} change(s): " + "; ".join(s["name"] for s in steps[:5]),
        safety="medium", guidance=f"Applies {len(steps)} change(s) in process; see steps.",
        rollback_guidance=rollback, metadata={"fixer": scope, "steps": steps, "manual": manual},
    ), None


def _plan_deps(include_optional: bool = True) -> Tuple[List[RemediationAction], List[Dict[str, Any]]]:
    from sudolens.doctor import DepStatus, DependencyManager, brew_install_argv

    manager = DependencyManager()
    actions, skipped = [], []
    for name, status in sorted(manager.check_all().items()):
        if status == DepStatus.INSTALLED:
            continue
        dep = manager.deps[name]
        install = dep.get("install_cmd", "")
        required = bool(dep.get("required"))
        if not install:
            skipped.append({"scope": "deps", "name": name, "reason": "no install command"})
            continue
        argv = brew_install_argv(install)
        if argv is None:
            skipped.append({"scope": "deps", "name": name,
                            "reason": "only 'brew install [--cask] NAME' is allowed; install it yourself"})
            continue
        names = [a for a in argv[2:] if a != "--cask"]
        rollback = ["brew", "uninstall", *(["--cask"] if "--cask" in argv else []), *names]
        actions.append(RemediationAction(
            id=f"deps.install.{name}", finding_id=f"DEP-{name}",
            title=f"Install {name}", description=dep.get("description", ""),
            # optional packages count as high so they need --allow-high-risk
            safety="medium" if required else "high", command=argv, rollback_command=rollback,
            metadata={"network": True, "required": required},
        ))
    return actions, skipped


def build_plan(scopes: Sequence[str], max_safety: str, findings_path: Optional[str] = None) -> RemediationPlan:
    planner = default_planner()
    actions: List[RemediationAction] = []
    skipped: List[Dict[str, Any]] = []
    for scope in scopes:
        if scope == "rules":
            if findings_path:
                payload = _read_json_file(findings_path)
            else:
                from sudolens.facts import collect_facts
                from sudolens.rules import evaluate, findings_to_json

                payload = json.loads(findings_to_json(evaluate(collect_facts(redact=False), profile="personal")))
            part = planner.plan_from_findings(_extract_findings(payload), max_safety=max_safety)
            actions += part.actions
            skipped += part.skipped_findings
        elif scope == "deps":
            more, gone = _plan_deps()
            actions += [a for a in more if planner._safety_allows(a.safety, max_safety)]
            skipped += gone
        else:
            action, gone = _plan_fixer(scope)
            if action is not None and planner._safety_allows(action.safety, max_safety):
                actions.append(action)
            elif gone is not None:
                skipped.append(gone)
    return RemediationPlan(actions=actions, source="+".join(scopes), skipped_findings=skipped,
                           metadata={"max_safety": max_safety, "scopes": list(scopes)})


# ---------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sudolens tools fix", allow_abbrev=False,
        description="Plan and apply conservative fixes. Planning changes nothing; applying needs approval.")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="Build a plan and show it (the default; changes nothing)")
    mode.add_argument("--apply", action="store_true", help="Apply a plan; each action needs approval")
    mode.add_argument("--approve", metavar="ACTION_ID", help="Mint an approval token for one action of --plan-file")
    parser.add_argument("--scope", action="append", choices=SCOPES, help="What to fix; repeat for several (default: rules)")
    parser.add_argument("--safety", choices=SAFETY_LEVELS, default="destructive", help="Highest safety level to include and execute")
    parser.add_argument("--findings", help="Findings JSON for the rules scope (default: audit this Mac now)")
    parser.add_argument("--plan-file", help="Use this plan JSON instead of building one ('-' reads stdin)")
    parser.add_argument("--plan-stdin", action="store_true", help="Read a plan from stdin (a preview only; needs --plan-file -)")
    parser.add_argument("--approval-bundle-stdin", action="store_true",
                        help="Read {plan, approvals:{action_id:token}} from stdin (needs --apply and --plan-file -)")
    parser.add_argument("--dry-run", action="store_true", help="With --apply: show what would run, run nothing")
    parser.add_argument("--allow-high-risk", action="store_true", help="Allow high or destructive actions to run")
    parser.add_argument("--yes", nargs="?", const="", default=None, action="append", metavar="TOKEN",
                        help="Approval token (repeat for several actions); a bare --yes never authorizes")
    parser.add_argument("--ttl", type=int, default=DEFAULT_TOKEN_TTL_SECONDS, help="With --approve: token lifetime in seconds")
    parser.add_argument("--output", help="Write the result to a file")
    return parser


def canonicalize(plan: RemediationPlan, planner: Optional[RemediationPlanner] = None) -> RemediationPlan:
    """Re-derive every action from this Mac and the registry; a plan file is only a request.

    Safety, command, sudo and rollback come from the registry, never from the file. An action the registry
    would not produce, or an in-process fixer whose previewed steps no longer match, is refused.
    """
    planner = planner or default_planner()
    fixer_cache: Dict[str, Optional[RemediationAction]] = {}
    deps_cache: Dict[str, RemediationAction] = {}
    out: List[RemediationAction] = []
    for action in plan.actions:
        fixer = action.metadata.get("fixer")
        if fixer is not None and (not isinstance(fixer, str) or not fixer):
            raise ValueError(f"{action.id}: metadata.fixer must be a name")
        if fixer:
            if fixer not in FIXERS:
                raise ValueError(f"{action.id}: unknown fixer {fixer!r}")
            if fixer not in fixer_cache:
                fixer_cache[fixer] = _plan_fixer(str(fixer))[0]
            fresh = fixer_cache[fixer]
            if fresh is None or fresh.id != action.id:
                raise ValueError(f"{action.id}: nothing to fix there on this Mac now; plan again")
            if steps_digest(fresh.metadata["steps"]) != steps_digest(action.metadata.get("steps", [])):
                raise ValueError(f"{action.id}: the steps in the plan file differ from this Mac now; plan again")
            out.append(fresh)
        elif action.id.startswith("deps.install."):
            if not deps_cache:
                deps_cache.update({a.id: a for a in _plan_deps()[0]})
            fresh = deps_cache.get(action.id)
            if fresh is None or fresh.command != action.command:
                raise ValueError(f"{action.id}: not an install sudolens would plan on this Mac; refusing it")
            out.append(fresh)
        else:
            fresh = planner.canonical_action(action)
            if fresh is None:
                raise ValueError(f"{action.id}: not an action sudolens's rules produce; refusing it")
            out.append(fresh)
    return RemediationPlan(actions=out, source=plan.source, created_at=plan.created_at,
                           schema_version=plan.schema_version, skipped_findings=plan.skipped_findings,
                           metadata=plan.metadata)


def _interactive_prompt(question: str) -> bool:
    return input(f"{question} [y/N]: ").strip().lower() == "y"


def _load_plan(args: argparse.Namespace) -> Tuple[RemediationPlan, Any]:
    """The plan to act on and, for an approval bundle, the per-action tokens."""
    if args.approval_bundle_stdin:
        if not args.apply or args.plan_file != "-":
            raise ValueError("--approval-bundle-stdin requires --apply and --plan-file -.")
        if args.yes:
            raise ValueError("Do not combine --approval-bundle-stdin with --yes.")
        bundle = _read_json_file("-")
        if not isinstance(bundle, Mapping) or not isinstance(bundle.get("plan"), Mapping):
            raise ValueError("Approval bundle must contain a plan object.")
        approvals = bundle.get("approvals", {})
        if not isinstance(approvals, Mapping) or any(
            not isinstance(k, str) or not isinstance(v, str) or not v for k, v in approvals.items()
        ):
            raise ValueError("Approval bundle approvals must map action ids to tokens.")
        plan = canonicalize(RemediationPlan.from_dict(bundle["plan"]))
        selected = bundle.get("selected_action_ids")
        if selected is not None:
            if not isinstance(selected, list) or any(not isinstance(i, str) for i in selected) or len(selected) != len(set(selected)):
                raise ValueError("selected_action_ids must be a unique list of action ids.")
            by_id = {a.id: a for a in plan.actions}
            if any(i not in by_id for i in selected):
                raise ValueError("selected_action_ids must belong to the supplied plan.")
            plan = RemediationPlan(
                actions=[by_id[i] for i in selected], source=plan.source, created_at=plan.created_at,
                schema_version=plan.schema_version, skipped_findings=plan.skipped_findings, metadata=plan.metadata)
        return plan, dict(approvals)
    if args.plan_stdin and (args.apply and not args.dry_run or args.plan_file != "-"):
        raise ValueError("--plan-stdin requires a dry run and --plan-file -.")
    if args.plan_file == "-" and not args.plan_stdin and args.apply and not args.dry_run:
        raise ValueError("--plan-file - needs --approval-bundle-stdin to apply.")
    if args.plan_file:
        return canonicalize(RemediationPlan.from_dict(_read_json_file(args.plan_file))), []
    return build_plan(args.scope or ["rules"], args.safety, args.findings), []


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    setup_completion(parser)
    args = parser.parse_args(argv)
    planner = default_planner()

    try:
        if args.approve:
            if not args.plan_file:
                raise ValueError("--approve needs --plan-file")
            if args.plan_stdin and args.plan_file != "-":
                raise ValueError("--plan-stdin requires --plan-file -.")
            plan = canonicalize(RemediationPlan.from_dict(_read_json_file(args.plan_file)), planner)
            action = next((a for a in plan.actions if a.id == args.approve), None)
            if action is None:
                print(f"fix: no action named {args.approve} in plan.", file=sys.stderr)
                return 2
            if not action.command and not action.metadata.get("fixer"):
                print(f"fix: {args.approve} is guidance-only; nothing to approve.", file=sys.stderr)
                return 2
            payload = Gate().approve(action.finding_id, RemediationPlanner._action_target(action), ttl_seconds=args.ttl)
            payload["action_id"] = action.id
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0

        if not args.apply:
            if args.plan_file:
                raise ValueError("--plan-file is for --apply or --approve; --plan builds its own plan")
            plan = build_plan(args.scope or ["rules"], args.safety, args.findings)
            output = plan.to_json() if args.json or args.output else _human_plan(plan)
            _write_output(output, args.output)
            return 0

        plan, bundle_tokens = _load_plan(args)
        gate = None
        tokens: Any = bundle_tokens
        prompt = None
        real = not args.dry_run
        if real:
            gate = Gate()
            yes_values = args.yes or []
            if not args.approval_bundle_stdin:
                tokens = [t for t in yes_values if t]
            if sys.stdin.isatty() and "" not in yes_values:
                prompt = _interactive_prompt
        if real and not args.plan_file:
            # --apply with no plan file built the plan just now: show exactly what is about to be asked
            print(_human_plan(plan), file=sys.stderr)
            for action in plan.actions:
                print(RemediationPlanner.describe(action), file=sys.stderr)
        results = planner.apply_plan(
            plan, apply=real, allow_high_risk=args.allow_high_risk, max_safety=args.safety,
            gate=gate, tokens=tokens, prompt=prompt)
        payload = _results_to_dict(results)
        output = json.dumps(payload, indent=2, sort_keys=True) if args.json or args.output else _human_results(results)
        _write_output(output, args.output)
        if any(r.status == "requires_approval" for r in results):
            return 2
        return 1 if any(r.status == "failed" or (r.status == "applied" and r.verified is False) for r in results) else 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"fix: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
