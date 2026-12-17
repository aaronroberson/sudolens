#!/usr/bin/env python3
"""Conservative remediation planning and execution primitives (the engine behind `sudolens tools fix`).

The remediation layer turns rule findings into explicit actions. It defaults to
planning and dry-runs; callers must opt in to applying commands. When a gate is
supplied, every executable action must be authorized by
``sudolens.gate.Gate.decide``/``validate`` before the executor runs it.
"""

from __future__ import annotations
import hashlib
import json
import sys
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence
from sudolens.controls import get_control
from sudolens.gate import DEFAULT_TOKEN_TTL_SECONDS, Gate

from sudolens.command import CommandResult, list_command


SAFETY_LEVELS = ("low", "medium", "high", "destructive")
SAFETY_RANK = {level: index for index, level in enumerate(SAFETY_LEVELS)}

# Gate risk class for each remediation safety level (sudolens.gate.RISK_CLASSES).
SAFETY_TO_RISK = {
    # `tools fix` never auto-runs anything: even a low-safety action is a confirm-class change.
    "low": "confirm",
    "medium": "confirm",
    "high": "dangerous",
    "destructive": "dangerous",
}


Executor = Callable[..., CommandResult]


def default_executor(command: Sequence[str], *, sudo: bool = False, dry_run: bool = False,
                     timeout: float = 60, control_id: str = "fix.apply", **_ignored: Any) -> CommandResult:
    """Run an argv with shell=False. Elevation goes through sudolens/privilege.py (see docs/tech-spec.md, privilege broker), never a raw sudo."""
    argv = [str(part) for part in command]
    if not sudo or dry_run:
        return list_command(argv, dry_run=dry_run, timeout=timeout)
    from sudolens.privilege import run_privileged

    code, out, err = run_privileged(argv, control_id=control_id)
    return CommandResult(command=argv, returncode=code, stdout=out, stderr=err)


def steps_digest(steps: Sequence[Mapping[str, Any]]) -> str:
    """Digest of the step names only. Names are stable (``chmod 600 /path``, ``history_trim``); messages carry
    volatile counts and would make an approval impossible to use."""
    return hashlib.sha256(json.dumps([str(s.get("name")) for s in steps]).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class RemediationAction:
    """A single proposed remediation step."""

    id: str
    finding_id: str
    title: str
    description: str
    safety: str
    requires_sudo: bool = False
    command: Optional[List[str]] = None
    guidance: Optional[str] = None
    rollback_command: Optional[List[str]] = None
    rollback_guidance: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.safety not in SAFETY_RANK:
            raise ValueError(f"Unknown safety level: {self.safety}")
        if not self.command and not self.guidance:
            raise ValueError("RemediationAction needs either command or guidance")

    @property
    def executable(self) -> bool:
        return bool(self.command)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RemediationAction":
        return cls(
            id=str(data["id"]),
            finding_id=str(data["finding_id"]),
            title=str(data["title"]),
            description=str(data["description"]),
            safety=str(data["safety"]),
            requires_sudo=bool(data.get("requires_sudo", False)),
            command=list(data["command"]) if data.get("command") is not None else None,
            guidance=data.get("guidance"),
            rollback_command=list(data["rollback_command"])
            if data.get("rollback_command") is not None
            else None,
            rollback_guidance=data.get("rollback_guidance"),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(frozen=True)
class RemediationPlan:
    """A serializable remediation plan."""

    actions: List[RemediationAction]
    source: str = "findings"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    schema_version: str = "1.0"
    skipped_findings: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["actions"] = [action.to_dict() for action in self.actions]
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RemediationPlan":
        return cls(
            actions=[
                RemediationAction.from_dict(action)
                for action in data.get("actions", [])
            ],
            source=str(data.get("source", "findings")),
            created_at=str(data.get("created_at", "")) or datetime.now(timezone.utc).isoformat(),
            schema_version=str(data.get("schema_version", "1.0")),
            skipped_findings=list(data.get("skipped_findings", [])),
            metadata=dict(data.get("metadata", {})),
        )

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)


@dataclass(frozen=True)
class RemediationResult:
    """Execution result for a remediation action."""

    action_id: str
    finding_id: str
    status: str
    dry_run: bool = True
    command_result: Optional[Dict[str, Any]] = None
    message: str = ""
    rollback: Optional[Dict[str, Any]] = None
    # Set only for an applied action: True when a re-check found the problem gone, False when it is
    # still there, None when it could not be re-checked (see sudolens/remediate_verify.py).
    verified: Optional[bool] = None
    verification: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


Verifier = Callable[["RemediationAction"], Any]


class RemediationPlanner:
    """Map rule findings to conservative remediation actions."""

    def __init__(
        self,
        executor: Executor = default_executor,
        fixers: Optional[Mapping[str, Callable[[Sequence[str]], Sequence[tuple]]]] = None,
        previewers: Optional[Mapping[str, Callable[[], Sequence[tuple]]]] = None,
        verifier: Optional[Verifier] = None,
    ) -> None:
        # fixers: name -> callable(approved step names) returning (label, ok, message) rows, for actions
        # that edit files in-process (shell config, protected-file modes, iTerm2) instead of running a command.
        # previewers: name -> callable() returning the rows a fixer would act on; run again at apply time.
        self.fixers: Mapping[str, Callable[[Sequence[str]], Sequence[tuple]]] = dict(fixers or {})
        self.previewers: Mapping[str, Callable[[], Sequence[tuple]]] = dict(previewers or {})
        self.executor = executor
        # verifier: callable(action) -> object with verified/detail/observed, run after a command action
        # succeeds (sudolens.remediate_verify.verify_action). None leaves applied results unverified.
        self.verifier = verifier

    def plan_from_findings(
        self,
        findings: Iterable[Mapping[str, Any]],
        *,
        max_safety: str = "destructive",
    ) -> RemediationPlan:
        self._validate_safety(max_safety)
        actions: List[RemediationAction] = []
        skipped: List[Dict[str, Any]] = []

        for finding in findings:
            rule_id = str(finding.get("rule_id", ""))
            if not rule_id or get_control(rule_id) is None:
                skipped.append(
                    {
                        "rule_id": rule_id,
                        "reason": (
                            "Unknown control id (not in controls registry)."
                            if rule_id
                            else "No control id on finding."
                        ),
                    }
                )
                continue
            mapped = self._actions_for_finding(finding)
            if not mapped:
                skipped.append(
                    {
                        "rule_id": rule_id,
                        "reason": "No conservative remediation is available.",
                    }
                )
                continue

            for action in mapped:
                if self._safety_allows(action.safety, max_safety):
                    actions.append(action)
                else:
                    skipped.append(
                        {
                            "rule_id": rule_id,
                            "action_id": action.id,
                            "reason": f"Action exceeds max safety {max_safety}.",
                            "safety": action.safety,
                        }
                    )

        return RemediationPlan(
            actions=actions,
            skipped_findings=skipped,
            metadata={"max_safety": max_safety},
        )

    def plan_from_findings_json(
        self,
        payload: str,
        *,
        max_safety: str = "destructive",
    ) -> RemediationPlan:
        return self.plan_from_findings(
            _extract_findings(json.loads(payload)),
            max_safety=max_safety,
        )

    def apply_plan(
        self,
        plan: RemediationPlan,
        *,
        apply: bool = False,
        allow_high_risk: bool = False,
        max_safety: str = "destructive",
        timeout: float = 60,
        gate: Optional[Gate] = None,
        tokens: Optional[Sequence[str] | Mapping[str, str]] = None,
        prompt: Optional[Callable[[str], bool]] = None,
    ) -> List[RemediationResult]:
        self._validate_safety(max_safety)
        results: List[RemediationResult] = []

        for action in plan.actions:
            if not self._safety_allows(action.safety, max_safety):
                results.append(
                    self._skipped(
                        action,
                        f"Skipped because safety {action.safety} exceeds {max_safety}.",
                        dry_run=not apply,
                    )
                )
                continue

            if action.safety in {"high", "destructive"} and not allow_high_risk:
                results.append(
                    self._skipped(
                        action,
                        "High-risk actions require --allow-high-risk.",
                        dry_run=not apply,
                    )
                )
                continue

            fixer = action.metadata.get("fixer")
            if fixer is not None and not isinstance(fixer, str):
                results.append(self._skipped(action, "metadata.fixer must be a name.", dry_run=not apply))
                continue
            if fixer:
                results.append(self._apply_fixer(action, str(fixer), apply, gate, tokens, prompt))
                continue

            if not action.command:
                results.append(
                    RemediationResult(
                        action_id=action.id,
                        finding_id=action.finding_id,
                        status="guidance",
                        dry_run=not apply,
                        message=action.guidance or "Manual review required.",
                        rollback=self._rollback_payload(action),
                    )
                )
                continue

            if not apply:
                results.append(
                    RemediationResult(
                        action_id=action.id,
                        finding_id=action.finding_id,
                        status="dry_run",
                        dry_run=True,
                        command_result={
                            "command": list(action.command),
                            "requires_sudo": action.requires_sudo,
                        },
                        message="Dry run only. Re-run apply with --apply to execute.",
                        rollback=self._rollback_payload(action),
                    )
                )
                continue

            if gate is not None:
                decision = self._gate_decision(gate, action, tokens)
                if decision.status == "requires_interactive" and prompt is not None:
                    if prompt(self.describe(action) + "\nApply this?"):
                        decision = gate.decide(
                            risk_class=SAFETY_TO_RISK[action.safety],
                            control_id=action.finding_id,
                            target=self._action_target(action),
                            interactive=True,
                        )
                if not decision.allowed:
                    results.append(
                        self._requires_approval(action, decision.message)
                    )
                    continue

            command_result = self.executor(
                action.command,
                sudo=action.requires_sudo,
                dry_run=False,
                timeout=timeout,
                control_id=action.finding_id,  # the privilege ledger names the action that asked
            )
            result = RemediationResult(
                action_id=action.id,
                finding_id=action.finding_id,
                status="applied" if command_result.success else "failed",
                dry_run=False,
                command_result=command_result.to_dict(),
                message="Command completed." if command_result.success else "Command failed.",
                rollback=self._rollback_payload(action),
            )
            if command_result.success:
                result = self._with_verification(result, self._verify_command(action))
            results.append(result)

        return results

    def _verify_command(self, action: RemediationAction) -> Optional[Dict[str, Any]]:
        if self.verifier is None:
            return None
        try:
            outcome = self.verifier(action)
        except Exception as exc:  # a re-check must never turn an applied fix into a crash
            return {"verified": None, "detail": f"could not re-check: {exc}", "observed": {}}
        return {
            "verified": getattr(outcome, "verified", None),
            "detail": str(getattr(outcome, "detail", "")),
            "observed": dict(getattr(outcome, "observed", None) or {}),
        }

    def _verify_fixer(self, fixer: str, rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
        """Run the fixer's preview again: a step that still shows up was not fixed."""
        preview = self.previewers.get(fixer)
        if preview is None:
            return {"verified": None, "detail": f"could not re-check: no preview for fixer {fixer}", "observed": {}}
        try:
            remaining = {str(n) for n, ok, _m in preview() if ok is True}
        except Exception as exc:
            return {"verified": None, "detail": f"could not re-check: {exc}", "observed": {}}
        still = sorted({str(row["name"]) for row in rows if row.get("ok") is True} & remaining)
        if still:
            return {"verified": False, "detail": "re-check failed: still needed: " + ", ".join(still),
                    "observed": {"still_needed": still}}
        return {"verified": True, "detail": "re-check passed: no applied step is needed any more", "observed": {}}

    @staticmethod
    def _with_verification(result: RemediationResult, verification: Optional[Dict[str, Any]]) -> RemediationResult:
        if verification is None:
            return result
        message = result.message
        if verification["verified"] is False:
            message = f"{message} But {verification['detail']}."
        elif verification["verified"] is None:
            message = f"{message} Not confirmed: {verification['detail']}."
        return replace(result, verified=verification["verified"], verification=verification, message=message)

    def _actions_for_finding(
        self,
        finding: Mapping[str, Any],
    ) -> List[RemediationAction]:
        rule_id = str(finding.get("rule_id", ""))
        action_id = rule_id.lower().replace("-", "_")

        if rule_id == "FW-001":
            return [
                RemediationAction(
                    id=f"{action_id}_enable_firewall",
                    finding_id=rule_id,
                    title="Enable application firewall",
                    description="Turns on the macOS application firewall.",
                    safety="medium",
                    requires_sudo=True,
                    command=[
                        "/usr/libexec/ApplicationFirewall/socketfilterfw",
                        "--setglobalstate",
                        "on",
                    ],
                    rollback_command=[
                        "/usr/libexec/ApplicationFirewall/socketfilterfw",
                        "--setglobalstate",
                        "off",
                    ],
                    rollback_guidance="Disabling the firewall reduces network protection.",
                )
            ]

        if rule_id == "FW-002":
            return [
                RemediationAction(
                    id=f"{action_id}_enable_stealth",
                    finding_id=rule_id,
                    title="Enable firewall stealth mode",
                    description="Suppresses responses to unsolicited network probes.",
                    safety="low",
                    requires_sudo=True,
                    command=[
                        "/usr/libexec/ApplicationFirewall/socketfilterfw",
                        "--setstealthmode",
                        "on",
                    ],
                    rollback_command=[
                        "/usr/libexec/ApplicationFirewall/socketfilterfw",
                        "--setstealthmode",
                        "off",
                    ],
                )
            ]

        if rule_id == "GK-001":
            return [
                RemediationAction(
                    id=f"{action_id}_enable_gatekeeper",
                    finding_id=rule_id,
                    title="Enable Gatekeeper",
                    description="Enables app assessment enforcement with spctl.",
                    safety="medium",
                    requires_sudo=True,
                    command=["spctl", "--master-enable"],
                    rollback_command=["spctl", "--master-disable"],
                    rollback_guidance="Only disable Gatekeeper temporarily for controlled testing.",
                )
            ]

        if rule_id == "SEC-001":
            return [
                RemediationAction(
                    id=f"{action_id}_enable_password_after_sleep",
                    finding_id=rule_id,
                    title="Require password after sleep",
                    description="Requires a password after sleep or screen saver.",
                    safety="low",
                    command=[
                        "defaults",
                        "write",
                        "com.apple.screensaver",
                        "askForPassword",
                        "-int",
                        "1",
                    ],
                    rollback_command=[
                        "defaults",
                        "write",
                        "com.apple.screensaver",
                        "askForPassword",
                        "-int",
                        "0",
                    ],
                ),
                self._password_delay_zero_action(rule_id, action_id),
            ]

        if rule_id == "SEC-002":
            return [self._password_delay_zero_action(rule_id, action_id)]

        if rule_id == "SEC-003":
            minutes = _screen_lock_minutes(finding)
            return [
                RemediationAction(
                    id=f"{action_id}_screen_lock_timeout",
                    finding_id=rule_id,
                    title="Reduce screen lock timeout",
                    description=f"Sets screen saver idle timeout to {minutes} minutes.",
                    safety="low",
                    command=[
                        "defaults",
                        "-currentHost",
                        "write",
                        "com.apple.screensaver",
                        "idleTime",
                        "-int",
                        str(minutes * 60),
                    ],
                    rollback_guidance="Restore the previous screen saver idleTime value if needed.",
                    metadata={"minutes": minutes},
                )
            ]

        if rule_id == "NW-002":
            return [
                RemediationAction(
                    id=f"{action_id}_remote_login_off",
                    finding_id=rule_id,
                    title="Disable remote login",
                    description="Disables macOS Remote Login/SSH.",
                    safety="medium",
                    requires_sudo=True,
                    command=["systemsetup", "-setremotelogin", "off"],
                    rollback_command=["systemsetup", "-setremotelogin", "on"],
                )
            ]

        if rule_id in {"SH-001", "SH-002"}:
            return [
                RemediationAction(
                    id=f"{action_id}_sharing_guidance",
                    finding_id=rule_id,
                    title="Review sharing configuration",
                    description="Sharing changes can disrupt expected access, so this is guidance-only.",
                    safety="medium",
                    guidance=(
                        "Review enabled sharing services and share points in System Settings > "
                        "General > Sharing, then disable anything not explicitly required."
                    ),
                    rollback_guidance="Re-enable required sharing services from System Settings.",
                )
            ]

        if rule_id == "TCC-001":
            return self._tcc_actions(finding, action_id)

        if rule_id == "TCC-002":
            return [
                RemediationAction(
                    id=f"{action_id}_reset_screen_capture",
                    finding_id=rule_id,
                    title="Reset Screen Recording permissions",
                    description="Resets all Screen Recording grants through tccutil.",
                    safety="high",
                    command=["tccutil", "reset", "ScreenCapture"],
                    guidance=(
                        "After reset, apps that legitimately need Screen Recording must request it again."
                    ),
                    rollback_guidance="There is no command-line rollback for TCC resets; re-grant in System Settings.",
                )
            ]

        if rule_id in {"ST-001", "ST-002"}:
            return [
                RemediationAction(
                    id=f"{action_id}_startup_guidance",
                    finding_id=rule_id,
                    title="Investigate startup persistence",
                    description="Startup item removal is guidance-only to avoid destructive deletion.",
                    safety="high",
                    guidance=(
                        "Inspect each startup item, verify ownership and signature, then unload or "
                        "remove only entries confirmed to be unauthorized."
                    ),
                    rollback_guidance="Keep a copy of any removed plist or executable before changing it.",
                )
            ]

        return []

    def _tcc_actions(
        self,
        finding: Mapping[str, Any],
        action_id: str,
    ) -> List[RemediationAction]:
        services = _tcc_services_from_finding(finding)
        if not services:
            return [
                RemediationAction(
                    id=f"{action_id}_tcc_review_guidance",
                    finding_id="TCC-001",
                    title="Review high-risk TCC grants",
                    description="Specific TCC service reset could not be inferred from the finding.",
                    safety="high",
                    guidance=(
                        "Review Privacy & Security grants for Camera, Microphone, Screen Recording, "
                        "Accessibility, Full Disk Access, and Input Monitoring. Reset only unnecessary grants."
                    ),
                    rollback_guidance="There is no command-line rollback for TCC resets.",
                )
            ]

        return [
            RemediationAction(
                id=f"{action_id}_reset_{service.lower()}",
                finding_id="TCC-001",
                title=f"Reset {service} permissions",
                description=f"Resets {service} grants through tccutil.",
                safety="high",
                command=["tccutil", "reset", service],
                guidance=f"Apps that need {service} access must request it again after reset.",
                rollback_guidance="There is no command-line rollback for TCC resets; re-grant in System Settings.",
                metadata={"service": service},
            )
            for service in sorted(services)
        ]

    def _password_delay_zero_action(
        self,
        rule_id: str,
        action_id: str,
    ) -> RemediationAction:
        return RemediationAction(
            id=f"{action_id}_password_delay_zero",
            finding_id=rule_id,
            title="Set password-after-sleep delay to zero",
            description="Requires a password immediately after sleep or screen saver.",
            safety="low",
            command=[
                "defaults",
                "write",
                "com.apple.screensaver",
                "askForPasswordDelay",
                "-int",
                "0",
            ],
            rollback_guidance="Restore the previous askForPasswordDelay value if needed.",
        )

    def _skipped(
        self,
        action: RemediationAction,
        message: str,
        *,
        dry_run: bool,
    ) -> RemediationResult:
        return RemediationResult(
            action_id=action.id,
            finding_id=action.finding_id,
            status="skipped",
            dry_run=dry_run,
            message=message,
            rollback=self._rollback_payload(action),
        )

    def _requires_approval(
        self,
        action: RemediationAction,
        message: str,
    ) -> RemediationResult:
        return RemediationResult(
            action_id=action.id,
            finding_id=action.finding_id,
            status="requires_approval",
            dry_run=False,
            message=message or "Requires approval.",
            rollback=self._rollback_payload(action),
        )

    def canonical_action(self, action: RemediationAction) -> Optional[RemediationAction]:
        """The registry's own version of a rule action, or None if this planner could not have made it.

        A plan file is data anyone can edit. Safety, command, sudo and rollback therefore always come from
        here, never from the file, and an action whose id or command the registry does not produce is refused.
        """
        finding: Dict[str, Any] = {"rule_id": action.finding_id}
        service = action.metadata.get("service")
        if action.finding_id == "TCC-001" and service:
            finding["evidence"] = {"tcc.high_risk_grants": [{"service": str(service)}]}
        if action.finding_id == "SEC-003":
            finding["profile"] = "enterprise" if action.metadata.get("minutes") == 5 else "personal"
        for candidate in self._actions_for_finding(finding):
            if candidate.id == action.id and candidate.command == action.command:
                return candidate
        return None

    @staticmethod
    def describe(action: RemediationAction) -> str:
        """What a person is asked to approve: the title, the exact command or every step."""
        lines = [f"{action.id}: {action.title} [{action.safety}]"]
        if action.command:
            lines.append("  command: " + " ".join(action.command) + ("  (as administrator)" if action.requires_sudo else ""))
        for step in action.metadata.get("steps", []):
            lines.append(f"  step: {step.get('name')} - {step.get('message')}")
        return "\n".join(lines)

    @staticmethod
    def _action_target(action: RemediationAction) -> str:
        """The gate target for an action: the exact command it would run.

        An in-process fixer has no command, so its target names the fixer and a digest of the
        steps previewed, which means an approval covers exactly what the user saw.
        """
        if action.command:
            return " ".join(action.command)
        fixer = action.metadata.get("fixer")
        if fixer:
            return f"fixer {fixer}:{steps_digest(action.metadata.get('steps', []))}"
        return ""

    def _apply_fixer(
        self,
        action: RemediationAction,
        fixer: str,
        apply: bool,
        gate: Optional[Gate],
        tokens: Optional[Sequence[str] | Mapping[str, str]],
        prompt: Optional[Callable[[str], bool]],
    ) -> RemediationResult:
        steps = list(action.metadata.get("steps", []))
        if not apply:
            return RemediationResult(
                action_id=action.id, finding_id=action.finding_id, status="dry_run", dry_run=True,
                command_result={"fixer": fixer, "steps": steps},
                message="Dry run only. Re-run with --apply (without --dry-run) to make these changes.",
                rollback=self._rollback_payload(action),
            )
        run = self.fixers.get(fixer)
        if run is None:
            return RemediationResult(
                action_id=action.id, finding_id=action.finding_id, status="failed", dry_run=False,
                message=f"No fixer named {fixer}.", rollback=self._rollback_payload(action),
            )
        # compare with this Mac first: a refused plan must not spend the approval token
        preview = self.previewers.get(fixer)
        if preview is None:
            return RemediationResult(
                action_id=action.id, finding_id=action.finding_id, status="failed", dry_run=False,
                message=f"No preview for fixer {fixer}; refusing to apply.", rollback=self._rollback_payload(action))
        fresh = [{"name": str(n), "message": str(m)} for n, ok, m in preview() if ok is True]
        if steps_digest(fresh) != steps_digest(steps):
            return RemediationResult(
                action_id=action.id, finding_id=action.finding_id, status="failed", dry_run=False,
                message="This Mac changed since the plan was made (the steps differ); nothing was applied. Plan again.",
                rollback=self._rollback_payload(action))
        if gate is not None:
            decision = self._gate_decision(gate, action, tokens)
            if decision.status == "requires_interactive" and prompt is not None:
                if prompt(self.describe(action) + "\nApply this?"):
                    decision = gate.decide(
                        risk_class=SAFETY_TO_RISK[action.safety],
                        control_id=action.finding_id,
                        target=self._action_target(action),
                        interactive=True,
                    )
            if not decision.allowed:
                return self._requires_approval(action, decision.message)
        rows = [{"name": str(n), "ok": ok, "message": str(m)} for n, ok, m in run([s["name"] for s in steps])]
        failed = any(row["ok"] is False for row in rows)
        result = RemediationResult(
            action_id=action.id, finding_id=action.finding_id,
            status="failed" if failed else "applied", dry_run=False,
            command_result={"fixer": fixer, "steps": rows},
            message="A fix failed; see steps." if failed else "Fixes applied.",
            rollback=self._rollback_payload(action),
        )
        if failed:
            return result
        return self._with_verification(result, self._verify_fixer(fixer, rows))

    @staticmethod
    def _gate_decision(
        gate: Gate,
        action: RemediationAction,
        tokens: Optional[Sequence[str] | Mapping[str, str]],
    ) -> Any:
        """Authorize ``action``: try supplied tokens first; a supplied token
        that fails validation is a refusal (never a fallback to prompting)."""
        target = RemediationPlanner._action_target(action)
        if isinstance(tokens, Mapping):
            token = tokens.get(action.id)
            if not token:
                return gate.decide(
                    risk_class=SAFETY_TO_RISK[action.safety],
                    control_id=action.finding_id,
                    target=target,
                )
            return gate.validate(token, action.finding_id, target)

        refused = None
        for token in tokens or ():
            decision = gate.validate(token, action.finding_id, target)
            if decision.allowed:
                return decision
            refused = decision
        if refused is not None:
            return refused
        return gate.decide(
            risk_class=SAFETY_TO_RISK[action.safety],
            control_id=action.finding_id,
            target=target,
        )

    @staticmethod
    def _rollback_payload(action: RemediationAction) -> Optional[Dict[str, Any]]:
        if not action.rollback_command and not action.rollback_guidance:
            return None
        return {
            "command": action.rollback_command,
            "guidance": action.rollback_guidance,
        }

    @staticmethod
    def _safety_allows(action_safety: str, max_safety: str) -> bool:
        return SAFETY_RANK[action_safety] <= SAFETY_RANK[max_safety]

    @staticmethod
    def _validate_safety(level: str) -> None:
        if level not in SAFETY_RANK:
            raise ValueError(f"Unknown safety level: {level}")


def _extract_findings(payload: Any) -> List[Mapping[str, Any]]:
    if isinstance(payload, Mapping):
        findings = payload.get("findings", [])
    else:
        findings = payload
    if not isinstance(findings, list):
        raise ValueError("Findings JSON must contain a list or a {'findings': [...]} object")
    return [finding for finding in findings if isinstance(finding, Mapping)]


def _screen_lock_minutes(finding: Mapping[str, Any]) -> int:
    profile = str(finding.get("profile", "personal"))
    if profile in {"enterprise", "high_security"}:
        return 5
    return 15


def _tcc_services_from_finding(finding: Mapping[str, Any]) -> set[str]:
    evidence = finding.get("evidence", {})
    if not isinstance(evidence, Mapping):
        return set()

    grants = evidence.get("tcc.high_risk_grants", [])
    services: set[str] = set()
    if isinstance(grants, Mapping):
        grants = grants.values()
    if not isinstance(grants, Sequence) or isinstance(grants, (str, bytes)):
        return services

    for grant in grants:
        if not isinstance(grant, Mapping):
            continue
        service = grant.get("service") or grant.get("tcc_service") or grant.get("name")
        normalized = _normalize_tcc_service(str(service)) if service else None
        if normalized:
            services.add(normalized)
    return services


def _normalize_tcc_service(service: str) -> Optional[str]:
    cleaned = service.replace("kTCCService", "").replace("SystemPolicyAllFiles", "AllFiles")
    aliases = {
        "camera": "Camera",
        "microphone": "Microphone",
        "screen": "ScreenCapture",
        "screencapture": "ScreenCapture",
        "accessibility": "Accessibility",
        "allfiles": "SystemPolicyAllFiles",
        "fulldisk": "SystemPolicyAllFiles",
        "inputmonitoring": "ListenEvent",
        "listenevent": "ListenEvent",
    }
    return aliases.get(cleaned.lower(), cleaned or None)


def _read_json_file(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_output(payload: str, output: Optional[str]) -> None:
    if output:
        from sudolens.safe_io import write_private_file

        write_private_file(output, payload + "\n")
    else:
        print(payload)


def _results_to_dict(results: Sequence[RemediationResult]) -> Dict[str, Any]:
    return {
        "results": [result.to_dict() for result in results],
        "summary": {
            "total": len(results),
            "applied": sum(1 for result in results if result.status == "applied"),
            "failed": sum(1 for result in results if result.status == "failed"),
            "skipped": sum(1 for result in results if result.status == "skipped"),
            "dry_run": sum(1 for result in results if result.status == "dry_run"),
            "guidance": sum(1 for result in results if result.status == "guidance"),
            "requires_approval": sum(
                1 for result in results if result.status == "requires_approval"
            ),
            # applied actions only: did a re-check find the problem gone?
            "verified": sum(1 for result in results if result.status == "applied" and result.verified is True),
            "not_fixed": sum(1 for result in results if result.status == "applied" and result.verified is False),
            "unconfirmed": sum(1 for result in results if result.status == "applied" and result.verified is None),
        },
    }


def _human_plan(plan: RemediationPlan) -> str:
    lines = [
        f"Remediation plan: {len(plan.actions)} action(s)",
        f"Schema: {plan.schema_version}",
    ]
    for action in plan.actions:
        mode = "command" if action.command else "guidance"
        lines.append(
            f"- {action.id} [{action.safety}, {mode}]: {action.title}"
        )
    if plan.skipped_findings:
        lines.append(f"Skipped findings: {len(plan.skipped_findings)}")
    return "\n".join(lines)


def _human_results(results: Sequence[RemediationResult]) -> str:
    lines = [f"Remediation results: {len(results)} action(s)"]
    for result in results:
        status = result.status
        if status == "applied":
            status = {True: "applied, verified", False: "applied, NOT fixed"}.get(result.verified, "applied, unconfirmed")
        lines.append(f"- {result.action_id}: {status} - {result.message}")
    return "\n".join(lines)
