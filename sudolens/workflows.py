#!/usr/bin/env python3
"""sudolens tools list|show|run|add|remove workflow: built-in workflow plans and saved (executable) workflows.

Built-in workflows are plans that name the commands to run. Saved workflows
(the former chains) are lists of sudolens commands that can be previewed and, behind
the approval gate when any step is not a plain local read, executed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from sudolens import state
from sudolens.safe_io import sudolens_child_kwargs
from sudolens.command import setup_completion
from sudolens.command import pause_for_enter

try:
    from .llm import LLMReasoner, LocalHeuristicProvider
except ImportError:  # pragma: no cover - direct script execution fallback
    from llm import LLMReasoner, LocalHeuristicProvider  # type: ignore


WORKFLOW_SCHEMA_VERSION = "2.0"


@dataclass(frozen=True)
class WorkflowStep:
    id: str
    concept: str
    title: str
    description: str
    command_hint: str
    destructive: bool = False
    inputs: Sequence[str] = field(default_factory=tuple)
    outputs: Sequence[str] = field(default_factory=tuple)


@dataclass(frozen=True)
class Workflow:
    id: str
    title: str
    description: str
    steps: Sequence[WorkflowStep]


def _step(
    step_id: str,
    concept: str,
    title: str,
    description: str,
    command_hint: str,
    inputs: Sequence[str] = (),
    outputs: Sequence[str] = (),
    destructive: bool = False,
) -> WorkflowStep:
    return WorkflowStep(
        id=step_id,
        concept=concept,
        title=title,
        description=description,
        command_hint=command_hint,
        inputs=tuple(inputs),
        outputs=tuple(outputs),
        destructive=destructive,
    )


BUILTIN_WORKFLOWS: Dict[str, Workflow] = {
    "daily": Workflow(
        id="daily",
        title="Daily Privacy Check",
        description="Fast recurring posture review for drift and newly exposed surfaces.",
        steps=(
            _step(
                "collect",
                "audit --facts",
                "Collect current facts",
                "Gather normalized host, network, sharing, TCC, startup, and settings facts.",
                "sudolens security audit --facts --output facts.json",
                outputs=("facts.json",),
            ),
            _step(
                "audit",
                "audit",
                "Evaluate baseline rules",
                "Run the personal profile against collected facts.",
                "sudolens security audit --profile personal < facts.json > findings.json",
                inputs=("facts.json",),
                outputs=("findings.json",),
            ),
            _step(
                "ai ask --evidence",
                "ai ask --evidence",
                "Summarize risk",
                "Use optional LLM reasoning or local heuristics to explain the highest-priority issues.",
                "sudolens tools ask --evidence --facts facts.json --findings findings.json",
                inputs=("facts.json", "findings.json"),
                outputs=("reasoning.json",),
            ),
            _step(
                "report",
                "report",
                "Write evidence report",
                "Generate a redacted report for daily history.",
                "sudolens tools show report --facts facts.json --findings findings.json --format md --output daily.md",
                inputs=("facts.json", "findings.json"),
                outputs=("daily.md",),
            ),
        ),
    ),
    "incident": Workflow(
        id="incident",
        title="Incident Triage",
        description="Evidence-first interrogation for suspected compromise or suspicious behavior.",
        steps=(
            _step(
                "collect",
                "audit --facts",
                "Collect expanded facts",
                "Capture broad system state including persistence, network exposure, TCC, and profiles.",
                "sudolens security audit --facts --output incident-facts.json",
                outputs=("incident-facts.json",),
            ),
            _step(
                "audit",
                "audit",
                "Run high-signal rules",
                "Evaluate high-security checks to prioritize risky exposure.",
                "sudolens security audit --profile high_security < incident-facts.json > incident-findings.json",
                inputs=("incident-facts.json",),
                outputs=("incident-findings.json",),
            ),
            _step(
                "ai ask --evidence",
                "ai ask --evidence",
                "Build triage narrative",
                "Explain likely risk areas, evidence gaps, and next investigative actions.",
                "sudolens tools ask --evidence --facts incident-facts.json --findings incident-findings.json",
                inputs=("incident-facts.json", "incident-findings.json"),
                outputs=("incident-reasoning.json",),
            ),
            _step(
                "remediate-plan",
                "fix --plan",
                "Prepare safe remediation plan",
                "Generate proposed actions without applying changes.",
                "sudolens tools fix --plan --findings incident-findings.json --output incident-plan.json",
                inputs=("incident-findings.json",),
                outputs=("incident-plan.json",),
            ),
            _step(
                "report",
                "report",
                "Export incident bundle",
                "Create redacted JSON evidence suitable for handoff.",
                "sudolens tools show report --facts incident-facts.json --findings incident-findings.json --plan incident-plan.json --format json --output incident-bundle.json",
                inputs=("incident-facts.json", "incident-findings.json", "incident-plan.json"),
                outputs=("incident-bundle.json",),
            ),
        ),
    ),
    "harden": Workflow(
        id="harden",
        title="Hardening Plan",
        description="Plan privacy and security hardening without applying destructive changes.",
        steps=(
            _step(
                "collect",
                "audit --facts",
                "Collect hardening facts",
                "Gather current state before recommending changes.",
                "sudolens security audit --facts --output harden-facts.json",
                outputs=("harden-facts.json",),
            ),
            _step(
                "audit",
                "audit",
                "Evaluate enterprise posture",
                "Use the enterprise profile to identify hardening candidates.",
                "sudolens security audit --profile enterprise < harden-facts.json > harden-findings.json",
                inputs=("harden-facts.json",),
                outputs=("harden-findings.json",),
            ),
            _step(
                "remediate-plan",
                "fix --plan",
                "Generate remediation plan",
                "Create an ordered, dry-run list of supported changes.",
                "sudolens tools fix --plan --findings harden-findings.json --output harden-plan.json",
                inputs=("harden-findings.json",),
                outputs=("harden-plan.json",),
            ),
            _step(
                "ai ask --evidence",
                "ai ask --evidence",
                "Explain tradeoffs",
                "Summarize privacy benefits, operational impact, and manual review points.",
                "sudolens tools ask --evidence --facts harden-facts.json --findings harden-findings.json --plan harden-plan.json",
                inputs=("harden-facts.json", "harden-findings.json", "harden-plan.json"),
                outputs=("harden-reasoning.json",),
            ),
            _step(
                "report",
                "report",
                "Write hardening report",
                "Export the plan and supporting evidence.",
                "sudolens tools show report --facts harden-facts.json --findings harden-findings.json --plan harden-plan.json --format md --output harden.md",
                inputs=("harden-facts.json", "harden-findings.json", "harden-plan.json"),
                outputs=("harden.md",),
            ),
        ),
    ),
    "evidence": Workflow(
        id="evidence",
        title="Evidence Bundle",
        description="Collect and package current posture evidence for audit or support.",
        steps=(
            _step(
                "collect",
                "audit --facts",
                "Collect evidence facts",
                "Capture normalized state for reporting.",
                "sudolens security audit --facts --output evidence-facts.json",
                outputs=("evidence-facts.json",),
            ),
            _step(
                "audit",
                "audit",
                "Evaluate findings",
                "Run a balanced profile to annotate evidence with rule outcomes.",
                "sudolens security audit --profile personal < evidence-facts.json > evidence-findings.json",
                inputs=("evidence-facts.json",),
                outputs=("evidence-findings.json",),
            ),
            _step(
                "report",
                "report",
                "Create evidence bundle",
                "Export redacted JSON evidence.",
                "sudolens tools show report --facts evidence-facts.json --findings evidence-findings.json --format json --output evidence-bundle.json",
                inputs=("evidence-facts.json", "evidence-findings.json"),
                outputs=("evidence-bundle.json",),
            ),
        ),
    ),
}



# ---------------------------------------------------------------------------
# Saved workflows (the former chains): executable lists of sudolens commands
# ---------------------------------------------------------------------------

# Shipped executable workflows. Steps are ordinary sudolens argv; each is checked
# against the route table and the command manifest before it runs.
DEFAULT_SAVED: Dict[str, Dict[str, Any]] = {
    "suspicious": {
        "description": "Detect suspicious activity",
        "steps": [["network", "list", "ports", "connections"], ["system", "audit", "autoruns"], ["tools", "run", "scan", "suspicious"]],
    },
    "overview": {
        "description": "Daily security overview",
        "steps": [["network", "list", "ports", "ports"], ["network", "list", "ports", "connections"], ["system", "list", "autoruns"],
                  ["network", "show", "traffic"]],
    },
    "audit": {
        "description": "Comprehensive security audit",
        "steps": [["tools", "run", "scan", "deep"], ["system", "audit", "autoruns"],
                  ["forensics", "audit", "files"]],
    },
}

NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
MAX_IMPORT_BYTES = 64 * 1024
MAX_STEPS = 20
STEP_OUTPUT_LIMIT = 2000
STEP_TIMEOUT_SECONDS = 120
RUN_CONTROL_ID = "workflow.run"


class WorkflowError(ValueError):
    """A workflow definition or request that cannot be accepted."""


def _read_saved_file() -> Dict[str, Any]:
    path = state.workflows_file()
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}
    legacy = state.legacy_chains_file()
    if not legacy.exists():
        return {}
    # Chains saved before the merge: [module, command, *args] steps become argv; they are
    # validated again at run time and refused if they no longer resolve.
    try:
        old = json.loads(legacy.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return _migrate_legacy(old)


def _migrate_legacy(old: Any) -> Dict[str, Any]:
    """Old chains.json -> workflows. Anything malformed is dropped, never allowed to crash a listing."""
    converted: Dict[str, Any] = {}
    if not isinstance(old, dict):
        return converted
    for name, body in old.items():
        if not isinstance(name, str) or not NAME_PATTERN.match(name) or not isinstance(body, dict):
            continue
        raw_steps = body.get("steps", [])
        if not isinstance(raw_steps, list):
            continue
        steps: List[List[str]] = []
        for entry in raw_steps:
            if not isinstance(entry, dict):
                continue
            args = entry.get("args", [])
            try:
                if isinstance(args, str):
                    args = shlex.split(args)
                elif not isinstance(args, list):
                    args = []
            except ValueError:
                args = []
            tokens = [str(t) for t in (entry.get("module"), entry.get("command"), *args) if t not in (None, "")]
            if tokens:
                steps.append(tokens)
        converted[name] = {"description": str(body.get("description", "")), "steps": steps}
    return converted


def _write_saved_file(data: Dict[str, Any]) -> None:
    from sudolens.safe_io import write_private_file

    path = state.workflows_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    write_private_file(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def saved_workflows() -> Dict[str, Dict[str, Any]]:
    """Shipped executable workflows plus the user's own (a user entry of the same name is ignored)."""
    result = {name: {**body, "kind": "default"} for name, body in DEFAULT_SAVED.items()}
    for name, body in _read_saved_file().items():
        if name in result or name in BUILTIN_WORKFLOWS or not isinstance(body, dict):
            continue
        raw = body.get("steps", [])
        result[name] = {"description": str(body.get("description", "")),
                        "steps": [list(map(str, s)) for s in (raw if isinstance(raw, list) else []) if isinstance(s, list)],
                        "kind": "saved"}
    return result


def parse_steps(text: str) -> List[List[str]]:
    """``"network list ports | tools run scan quick"`` -> argv lists, validated against the route table."""
    steps = [shlex.split(part) for part in text.split("|")]
    steps = [s for s in steps if s]
    if not steps:
        raise WorkflowError("no steps given; use --steps \"network list ports | system audit autoruns\"")
    return validate_steps(steps)


# Commands that were folded into the seven-domain layout; a saved step using one gets a pointer.
RETIRED_COMMANDS = {
    "tune": "use 'system check' or 'tools fix --scope shell'",
    "deps": "use 'tools check environment --deps' (installs: 'tools fix --scope deps')",
    "chain": "use 'tools workflow'",
    "reason": "use 'tools ask --evidence'",
    "remediate": "use 'tools fix'",
    "ask": "use 'tools ask'",
    "doctor": "use 'tools check environment'",
}
YES_ABBREVIATION = re.compile(r"^(--y(e(s)?)?(=|$)|-y)")


def migration_hint(argv: Sequence[str]) -> str:
    hint = RETIRED_COMMANDS.get(argv[0]) if argv else None
    return f" ({argv[0]} was retired: {hint})" if hint else ""


def validate_steps(steps: Sequence[Sequence[str]]) -> List[List[str]]:
    from sudolens.routing import resolve

    if not steps or len(steps) > MAX_STEPS:
        raise WorkflowError(f"a workflow needs 1 to {MAX_STEPS} steps")
    clean: List[List[str]] = []
    for index, step in enumerate(steps, start=1):
        argv = [str(t) for t in step]
        if any(YES_ABBREVIATION.match(t) for t in argv):
            raise WorkflowError(f"step {index}: approval tokens cannot be stored in a workflow")
        resolved = resolve(argv)
        if resolved is None:
            raise WorkflowError(
                f"step {index}: '{' '.join(argv)}' is not an sudolens command (use full paths such as 'network list ports')"
                + migration_hint(argv))
        if resolved.handler == "workflow":
            raise WorkflowError(f"step {index}: a workflow cannot run another workflow")
        clean.append(argv)
    return clean


@lru_cache(maxsize=1)
def _manifest_commands() -> List[Any]:
    from sudolens.routing import command_index, resolve
    from sudolens.tui_manifest import load_commands

    rows = []
    for command in load_commands().values():
        route = resolve(command.argv)
        tokens = route.dispatch_argv if route else list(command.argv)
        index = command_index(tokens)
        rows.append((tokens[index:] if index is not None else tokens, command))
    return rows


# Flags that make a command write (or read, which a workflow cannot tell apart) a path the user names.
# Any step carrying one, or an abbreviation of one, needs approval.
PATH_FLAGS = ("--output", "--out", "--outfile", "--output-file", "--file", "--plan-file", "--export", "--save",
              "--report-file", "--log-file", "--dest", "--destination", "--to-file", "-o", "-f")


def writes_a_path(argv: Sequence[str]) -> bool:
    for token in argv:
        if re.match(r"^-[of].", token) and not token.startswith("--"):
            return True  # attached short form such as -oFILE
        flag = token.split("=", 1)[0]
        if flag in PATH_FLAGS:
            return True
        if flag.startswith("--") and len(flag) >= 3 and any(f.startswith(flag) for f in PATH_FLAGS if f.startswith("--")):
            return True
    return False


def classify_step(argv: Sequence[str]) -> Dict[str, Any]:
    """What a step would do, from the command manifest. Unknown commands count as mutating."""
    from sudolens.routing import command_index, resolve

    resolved = resolve(argv)
    tokens = resolved.dispatch_argv if resolved else list(argv)
    index = command_index(tokens)
    tokens = tokens[index:] if index is not None else tokens
    best = None
    for prefix, command in _manifest_commands():
        if len(tokens) >= len(prefix) and all(
                (p.startswith("{") and p.endswith("}")) or a == p for p, a in zip(prefix, tokens)):
            if best is None or len(prefix) > len(best[0]):
                best = (prefix, command)
    if best is None:
        return {"risk": "unknown", "llm": False, "active_network": False, "command_id": None,
                "writes_path": writes_a_path(argv), "needs_approval": True}
    command = best[1]
    path_flag = writes_a_path(argv)
    return {
        "risk": "safe_write" if path_flag and command.risk == "read" else command.risk,
        "llm": command.llm, "active_network": command.active_network,
        "command_id": command.id, "writes_path": path_flag,
        "needs_approval": (command.risk != "read" or command.llm or command.active_network or command.needs_root
                           or path_flag),
    }


def gate_target(name: str, steps: Sequence[Sequence[str]]) -> str:
    """Approval target: the workflow name plus a digest of its exact steps."""
    digest = hashlib.sha256(json.dumps([list(s) for s in steps]).encode("utf-8")).hexdigest()[:16]
    return f"{name}:{digest}"


def _saved_steps(name: str) -> List[List[str]]:
    body = saved_workflows().get(name)
    if body is None:
        raise WorkflowError(f"unknown workflow: {name}")
    return validate_steps(body["steps"])


def list_workflows() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = [
        {"id": w.id, "title": w.title, "description": w.description, "steps": len(w.steps),
         "kind": "builtin", "executable": False}
        for w in BUILTIN_WORKFLOWS.values()
    ]
    for name, body in sorted(saved_workflows().items()):
        rows.append({"id": name, "title": name, "description": body["description"],
                     "steps": len(body["steps"]), "kind": body["kind"], "executable": True})
    return rows


def get_workflow(workflow_id: str) -> Workflow:
    try:
        return BUILTIN_WORKFLOWS[workflow_id]
    except KeyError as exc:
        raise ValueError(f"unknown workflow: {workflow_id}") from exc


def workflow_to_dict(workflow: Workflow) -> Dict[str, Any]:
    return {
        "schema_version": WORKFLOW_SCHEMA_VERSION,
        "id": workflow.id,
        "title": workflow.title,
        "description": workflow.description,
        "kind": "builtin",
        "executable": False,
        "steps": [
            {**asdict(step), "order": index, "status": "planned"}
            for index, step in enumerate(workflow.steps, start=1)
        ],
    }


def saved_to_dict(name: str) -> Dict[str, Any]:
    body = saved_workflows().get(name)
    if body is None:
        raise WorkflowError(f"unknown workflow: {name}")
    steps = []
    for index, argv in enumerate(body["steps"], start=1):
        info = classify_step(argv)
        steps.append({
            "id": f"step-{index}", "title": " ".join(argv), "order": index, "status": "saved",
            "argv": argv, "risk": info["risk"], "needs_approval": info["needs_approval"],
        })
    return {"schema_version": WORKFLOW_SCHEMA_VERSION, "id": name, "title": name,
            "description": body["description"], "kind": body["kind"], "executable": True, "steps": steps}


def define_workflow(name: str, steps: Sequence[Sequence[str]], description: str = "", *, replace: bool = True) -> None:
    if not NAME_PATTERN.match(name):
        raise WorkflowError("name must be 1-40 lowercase letters, digits, '-' or '_'")
    if name in BUILTIN_WORKFLOWS or name in DEFAULT_SAVED:
        raise WorkflowError(f"{name} is a built-in workflow and cannot be replaced")
    data = _read_saved_file()
    if name in data and not replace:
        raise WorkflowError(f"workflow {name} already exists (use --force to replace it)")
    data[name] = {"description": description, "steps": validate_steps(steps)}
    _write_saved_file(data)


def delete_workflow(name: str) -> None:
    if name in BUILTIN_WORKFLOWS or name in DEFAULT_SAVED:
        raise WorkflowError(f"{name} is built in and cannot be deleted")
    data = _read_saved_file()
    if name not in data:
        raise WorkflowError(f"unknown saved workflow: {name}")
    del data[name]
    _write_saved_file(data)


def export_workflow(name: str, path: str, *, force: bool = False) -> None:
    body = saved_workflows().get(name)
    if body is None:
        raise WorkflowError(f"unknown saved workflow: {name}")
    from sudolens.safe_io import write_private_file

    target = Path(path).expanduser()
    if (target.exists() or target.is_symlink()) and not force:
        raise WorkflowError(f"{target} already exists (use --force to overwrite)")
    payload = {"schema_version": WORKFLOW_SCHEMA_VERSION, "name": name,
               "description": body["description"], "steps": body["steps"]}
    write_private_file(target, json.dumps(payload, indent=2) + "\n")


def import_workflow(path: str, *, name: Optional[str] = None, force: bool = False) -> str:
    source = Path(path).expanduser()
    if source.stat().st_size > MAX_IMPORT_BYTES:
        raise WorkflowError("workflow file is larger than 64 KB")
    data = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        raise WorkflowError("workflow file needs a 'steps' list")
    final = name or str(data.get("name") or source.stem)
    define_workflow(final, [s if isinstance(s, list) else shlex.split(str(s)) for s in data["steps"]],
                    str(data.get("description", "")), replace=force)
    return final


def run_workflow(
    workflow_id: str,
    dry_run: bool = True,
    include_reasoning: bool = True,
    reasoner: Optional[LLMReasoner] = None,
    gate: Optional[Any] = None,
) -> Dict[str, Any]:
    """Return an execution plan for a built-in workflow. Built-ins are never executed."""

    workflow = get_workflow(workflow_id)
    steps: List[Dict[str, Any]] = []
    for index, step in enumerate(workflow.steps, start=1):
        steps.append(
            {
                **asdict(step),
                "order": index,
                "status": "planned" if dry_run else "not_executed",
                "will_execute": False,
                "reason": "built-in workflows are plans; run each step's command yourself",
            }
        )

    result: Dict[str, Any] = {
        "schema_version": WORKFLOW_SCHEMA_VERSION,
        "workflow": {
            "id": workflow.id,
            "title": workflow.title,
            "description": workflow.description,
        },
        "kind": "builtin",
        "dry_run": bool(dry_run),
        "executed": False,
        "destructive_actions_allowed": False,
        "steps": steps,
    }
    if include_reasoning:
        active_reasoner = reasoner or LLMReasoner()
        findings = [
            {
                "severity": "info",
                "category": "workflow",
                "title": f"Workflow {workflow.id} planned",
                "rule_id": f"WF-{workflow.id.upper()}",
            }
        ]
        reasoning_input = {
            "facts": {"workflow": workflow_to_dict(workflow)},
            "findings": findings,
            "plan": {"steps": steps},
        }
        try:
            result["reasoning"] = active_reasoner.analyze(**reasoning_input)
        except RuntimeError as exc:
            # Reasoning is advisory; a slow or unreachable model must not
            # discard the deterministic plan. Degrade to the offline summary.
            fallback = LLMReasoner(provider=LocalHeuristicProvider()).analyze(**reasoning_input)
            fallback["fallback_reason"] = f"{active_reasoner.provider.name} failed: {exc}"
            result["reasoning"] = fallback
    return result


Runner = Callable[[List[str]], Tuple[int, str]]


def _run_step(argv: List[str]) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "sudolens.main", *argv], capture_output=True, text=True,
            timeout=STEP_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL, **sudolens_child_kwargs())
        return proc.returncode, (proc.stdout + proc.stderr)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as exc:
        return 127, str(exc)


def run_saved(
    name: str,
    *,
    execute: bool = False,
    approve: Optional[Callable[[str, str], bool]] = None,
    runner: Runner = _run_step,
) -> Dict[str, Any]:
    """Preview (default) or execute a saved workflow.

    Previewing never runs a command. Executing runs the steps in order through
    ``sudolens`` itself with no stdin, so a step that needs its own approval is refused
    by its own gate. When any step is not a plain local read (mutation, AI
    provider, network probe, root, or a command the manifest does not know), the
    whole run needs approval first: ``approve(control_id, target)`` must return True.
    """
    steps = _saved_steps(name)
    body = saved_workflows()[name]
    rows: List[Dict[str, Any]] = []
    needs_approval = False
    for index, argv in enumerate(steps, start=1):
        info = classify_step(argv)
        needs_approval = needs_approval or info["needs_approval"]
        rows.append({
            "id": f"step-{index}", "title": " ".join(argv), "order": index,
            "status": "planned" if not execute else "pending", "argv": argv,
            "risk": info["risk"], "needs_approval": info["needs_approval"], "will_execute": execute,
        })
    result: Dict[str, Any] = {
        "schema_version": WORKFLOW_SCHEMA_VERSION,
        "workflow": {"id": name, "title": name, "description": body["description"]},
        "kind": body["kind"], "dry_run": not execute, "executed": False,
        "requires_approval": needs_approval, "steps": rows,
    }
    if not execute:
        return result
    if needs_approval and (approve is None or not approve(RUN_CONTROL_ID, gate_target(name, steps))):
        for row in rows:
            row["status"] = "requires_approval"
            row["will_execute"] = False
        result["status"] = "requires_approval"
        result["approval"] = {"control_id": RUN_CONTROL_ID, "target": gate_target(name, steps)}
        return result
    result["executed"] = True
    failed = False
    for row in rows:
        if failed:
            row["status"], row["will_execute"] = "skipped", False
            continue
        code, output = runner(row["argv"])
        row["exit_code"] = code
        row["output"] = output[:STEP_OUTPUT_LIMIT]
        row["status"] = "ok" if code == 0 else "failed"
        failed = code != 0
    result["status"] = "failed" if failed else "ok"
    return result


# ---------------------------------------------------------------------------
# Rendering and CLI
# ---------------------------------------------------------------------------

def render_text_workflow_list(rows: Sequence[Mapping[str, Any]]) -> str:
    lines = ["Available workflows:"]
    for row in rows:
        mark = "plan" if not row.get("executable") else "runs commands"
        lines.append(f"- {row['id']}: {row['title']} ({row['steps']} steps, {row.get('kind', 'builtin')}, {mark})")
    return "\n".join(lines) + "\n"


def render_text_workflow(workflow: Workflow) -> str:
    lines = [f"{workflow.title}", workflow.description, ""]
    for index, step in enumerate(workflow.steps, start=1):
        lines.append(f"{index}. {step.title} [{step.concept}]")
        lines.append(f"   {step.description}")
        lines.append(f"   {step.command_hint}")
    return "\n".join(lines) + "\n"


def render_text_saved(detail: Mapping[str, Any]) -> str:
    lines = [f"{detail['title']} ({detail['kind']})", detail.get("description", ""), ""]
    for step in detail["steps"]:
        flag = "  [needs approval]" if step.get("needs_approval") else ""
        lines.append(f"{step['order']}. sudolens {step['title']}   ({step.get('risk', '?')}){flag}")
    return "\n".join(lines) + "\n"


def render_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sudolens tools workflow", allow_abbrev=False,
        description="Built-in workflow plans and saved workflows (lists of sudolens commands).")
    parser.add_argument("--json", action="store_true", help="Emit JSON (also accepted after the subcommand)")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text, allow_abbrev=False)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit JSON")
        return p

    add("list", "List built-in and saved workflows")
    add("show", "Show a workflow's steps").add_argument("workflow", help="Workflow id")

    run = add("run", "Preview a workflow; --execute runs a saved one")
    run.add_argument("workflow", help="Workflow id")
    run.add_argument("--execute", action="store_true", help="Run the steps of a saved workflow (preview otherwise)")
    run.add_argument("--dry-run", action="store_true", help="Preview only, even with --execute")
    run.add_argument("--no-reason", action="store_true", help="Skip the reasoning summary (built-in workflows)")
    run.add_argument("--yes", nargs="?", const="", default=None, action="append", metavar="TOKEN",
                     help="Approval token for a run that needs approval")

    define = add("define", "Save a workflow")
    define.add_argument("name")
    define.add_argument("--steps", required=True, help='sudolens commands separated by "|", e.g. "network list ports | tools run scan quick"')
    define.add_argument("--description", default="")
    define.add_argument("--force", action="store_true", help="Replace an existing saved workflow")

    add("delete", "Delete a saved workflow").add_argument("name")

    export = add("export", "Write a saved workflow to a JSON file")
    export.add_argument("name")
    export.add_argument("--file", required=True)
    export.add_argument("--force", action="store_true")

    imp = add("import", "Read a workflow from a JSON file")
    imp.add_argument("--file", required=True)
    imp.add_argument("--name", help="Save under this name instead of the file's")
    imp.add_argument("--force", action="store_true")
    return parser


def interactive_menu() -> None:
    """Interactive menu for workflow management."""
    while True:
        print("\n" + "=" * 60)
        print("       Workflows")
        print("=" * 60)
        print("  1. List workflows")
        print("  2. Show a workflow")
        print("  q. Back")
        print("=" * 60)
        choice = input("\nSelect action [1-2, q]: ").strip().lower()
        if choice in ("q", "quit"):
            break
        if choice == "1":
            print(render_text_workflow_list(list_workflows()))
            pause_for_enter()
        elif choice == "2":
            rows = list_workflows()
            for i, row in enumerate(rows, 1):
                print(f"  {i}. {row['id']}")
            sel = input(f"\nSelect workflow [1-{len(rows)}]: ").strip()
            if sel.isdigit() and 1 <= int(sel) <= len(rows):
                main(["show", rows[int(sel) - 1]["id"]])
            pause_for_enter()
        else:
            print("Invalid choice")


def _show_steps(name: str) -> None:
    """Print exactly what an execute would run, to stderr, before anything asks for approval."""
    try:
        preview = run_saved(name, execute=False)
    except WorkflowError:
        return
    print(f"Workflow {name} will run, in order:", file=sys.stderr)
    for row in preview["steps"]:
        flag = "  [needs approval]" if row["needs_approval"] else ""
        print(f"  {row['order']}. sudolens {row['title']}   ({row['risk']}){flag}", file=sys.stderr)


def _approve_interactively(raw_args: List[str]) -> Callable[[str, str], bool]:
    def approve(control_id: str, target: str) -> bool:
        from sudolens.main import approval_gate

        return approval_gate(
            [a for a in raw_args if a != "--dry-run"], control_id=control_id, target=target,
            prompt="Run these workflow steps? [y/N]: ", stream=sys.stderr)
    return approve


def main(argv: Optional[Sequence[str]] = None) -> int:
    if (argv is None and len(sys.argv) <= 1) or (argv is not None and len(argv) == 0):
        interactive_menu()
        return 0
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    setup_completion(parser)
    args = parser.parse_args(raw)

    try:
        if args.command == "list":
            rows = list_workflows()
            if args.json:
                print(render_json({"schema_version": WORKFLOW_SCHEMA_VERSION, "workflows": rows}), end="")
            else:
                print(render_text_workflow_list(rows), end="")
            return 0

        if args.command == "show":
            if args.workflow in BUILTIN_WORKFLOWS:
                workflow = get_workflow(args.workflow)
                print(render_json(workflow_to_dict(workflow)) if args.json else render_text_workflow(workflow), end="")
            else:
                detail = saved_to_dict(args.workflow)
                print(render_json(detail) if args.json else render_text_saved(detail), end="")
            return 0

        if args.command == "run":
            if args.workflow in BUILTIN_WORKFLOWS:
                if args.execute:
                    print(f"sudolens tools workflow: {args.workflow} is a plan, not a runnable workflow; "
                          "run each step's command yourself.", file=sys.stderr)
                    return 2
                result = run_workflow(args.workflow, dry_run=True, include_reasoning=not args.no_reason)
                if args.json:
                    print(render_json(result), end="")
                else:
                    print(render_text_workflow(get_workflow(args.workflow)), end="")
                    reasoning = result.get("reasoning")
                    if isinstance(reasoning, dict):
                        print(f"Reasoning ({reasoning.get('provider', 'unknown')}): {reasoning.get('summary', '')}")
                        if reasoning.get("fallback_reason"):
                            print(f"  Note: {reasoning['fallback_reason']}; used offline summary instead.")
                    print("Dry run: no commands were executed.")
                return 0
            execute = args.execute and not args.dry_run
            if execute:
                _show_steps(args.workflow)
            result = run_saved(args.workflow, execute=execute, approve=_approve_interactively(raw))
            if args.json:
                print(render_json(result), end="")
            else:
                print(render_text_saved(saved_to_dict(args.workflow)), end="")
                if not execute:
                    print("Preview only: nothing ran. Add --execute to run these steps.")
                elif result.get("status") == "requires_approval":
                    print("Not run: approval is required for this workflow.")
                else:
                    for row in result["steps"]:
                        print(f"  {row['order']}. {row['status']}: sudolens {row['title']}")
            if result.get("status") == "requires_approval":
                return 2
            return 1 if result.get("status") == "failed" else 0

        if args.command == "define":
            define_workflow(args.name, parse_steps(args.steps), args.description, replace=args.force)
            message = f"Saved workflow {args.name}"
        elif args.command == "delete":
            delete_workflow(args.name)
            message = f"Deleted workflow {args.name}"
        elif args.command == "export":
            export_workflow(args.name, args.file, force=args.force)
            message = f"Exported {args.name} to {args.file}"
        else:
            message = f"Imported workflow {import_workflow(args.file, name=args.name, force=args.force)}"
        print(json.dumps({"ok": True, "message": message}) if args.json else message)
        return 0
    except (WorkflowError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"sudolens tools workflow: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
