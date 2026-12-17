#!/usr/bin/env python3
"""Regenerate the synthetic `tools` CLI fixtures.

Every payload here is hand-built: no real account, path, host, key or application name from
a developer machine. The manifest contract check validates each one against the record the
command declares in `sudolens/tui_manifest/commands/tools.toml`.

    .venv/bin/python scripts/build_tools_fixtures.py [--check]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CLI = REPO / "tests" / "fixtures" / "cli"
SYNTHETIC = "Synthetic: hand-built by scripts/build_tools_fixtures.py; no host data."

STALE = [  # old command names removed by the tools slice
    "chain.list", "deps.check", "deps.status", "tune.check", "remediate.apply_preview",
    "remediate.plan", "scan.report",
]


def _fixture(fid: str, argv: list, *, json_=None, text=None, code: int = 0, artifact: dict | None = None) -> dict:
    payload = {
        "id": fid, "argv": ["sudolens", "--json", *argv], "returncode": code, "duration_s": 0.0,
        "json": json_, "text": text, "stdout_has_preamble": False, "stderr": "", "synthetic": SYNTHETIC,
    }
    if artifact is not None:
        payload["artifact"] = artifact
    return payload


def _dep(name: str, status: str, required: bool, description: str, install: str) -> dict:
    return {"name": name, "status": status, "required": required, "description": description, "install_cmd": install}


def _check(name: str, status: str, title: str, detail: str, domain: str) -> dict:
    return {"domain": domain, "name": name, "status": status, "title": title, "detail": detail,
            "fixable": False, "fix_cmd": ""}


EXAMPLE_APP = "/Applications/Example.app"

PLAN = {
    "schema_version": "1.0",
    "created_at": "2026-01-01T00:00:00+00:00",
    "source": "shell",
    "metadata": {"max_safety": "destructive", "scopes": ["shell", "deps"]},
    "skipped_findings": [],
    "actions": [
        {
            "id": "fix.shell", "finding_id": "FIX-SHELL",
            "title": "Fix zsh startup, history and Homebrew shellenv", "safety": "medium",
            "description": "1 change(s): nvm_lazy",
            "command": None, "requires_sudo": False, "guidance": "Applies 1 change(s) in process; see steps.",
            "rollback_command": None,
            "rollback_guidance": "Edited files are backed up to the sudolens backups folder first; on failure every backup is restored.",
            "metadata": {"fixer": "shell", "manual": [],
                         "steps": [{"name": "nvm_lazy", "message": "nvm is loaded eagerly in the zsh startup file"}]},
        },
        {
            "id": "deps.install.example-tool", "finding_id": "DEP-example-tool",
            "title": "Install example-tool", "safety": "high",
            "description": "Example tool used by sudolens",
            "command": ["brew", "install", "example-tool"], "requires_sudo": False,
            "rollback_command": ["brew", "uninstall", "example-tool"], "rollback_guidance": None,
            "metadata": {"network": True, "required": False},
        },
    ],
}

REPORT_MD = """# macOS Privacy Evidence Report

- Generated at: `2026-01-01T00:00:00+00:00`
- Bundle schema: `1.0`
- Host: `example-host`
- Platform: `Darwin 99.0.0`
- Total findings: `2`

## Findings By Severity

| Name | Count |
| --- | ---: |
| high | 1 |
| medium | 1 |

## Top Findings

| Severity | Rule | Category | Finding | Remediation |
| --- | --- | --- | --- | --- |
| HIGH | SH-002 | sharing | Guest sharing access is enabled | Disable guest access for all share points. |
| MEDIUM | NW-001 | network | Public listening services are present | Restrict each listener to localhost where possible. |
"""


def _providers() -> list:
    rows = [
        ("openai", "OpenAI", "openai_compatible", "example-model-large", "env"),
        ("groq", "Groq", "openai_compatible", "example-model-fast", None),
        ("ollama", "Ollama (Local)", "ollama", "example-local-model", None),
        ("apfel", "Apple Intelligence (apfel)", "apfel", "apple-intelligence", None),
    ]
    return [
        {"id": i, "name": n, "type": t, "model": m, "configured": False, "key_source": k, "default": False}
        for i, n, t, m, k in rows
    ]


def _steps() -> list:
    return [
        {"id": "collect", "order": 1, "title": "Collect current facts", "status": "planned",
         "concept": "audit --facts", "command_hint": "sudolens security audit --facts --output facts.json",
         "description": "Gather normalized host facts.", "destructive": False, "inputs": [], "outputs": ["facts.json"]},
        {"id": "audit", "order": 2, "title": "Evaluate baseline rules", "status": "planned",
         "concept": "audit", "command_hint": "sudolens security audit --profile personal < facts.json > findings.json",
         "description": "Run the personal profile against collected facts.", "destructive": False,
         "inputs": ["facts.json"], "outputs": ["findings.json"]},
    ]


def build() -> dict:
    out: dict = {}
    out["scan.verify"] = _fixture(
        "scan.verify", ["security", "verify", EXAMPLE_APP],
        json_={"path": EXAMPLE_APP, "verified": True,
               "assessment": f"{EXAMPLE_APP}: accepted\nsource=Notarized Developer ID"},
    )
    out["scan.signature"] = _fixture(
        "scan.signature", ["security", "check", "signature", EXAMPLE_APP],
        json_={"path": EXAMPLE_APP, "valid": True, "signed": True, "authority": "Example Developer",
               "details": f"Executable={EXAMPLE_APP}/Contents/MacOS/Example\nIdentifier=com.example.app\n"
                          "Authority=Developer ID Application: Example Developer (EXAMPLE123)\n"
                          "TeamIdentifier=EXAMPLE123\nTotal signatures=1"},
    )
    out["fix.plan"] = _fixture(
        "fix.plan", ["tools", "fix", "--plan", "--scope", "shell", "--output", "plan.json"],
        artifact={"path": "plan.json", "json": PLAN, "text": None},
    )
    out["fix.apply_preview"] = _fixture(
        "fix.apply_preview", ["tools", "fix", "--apply", "--dry-run", "--plan-file", "plan.json", "--allow-high-risk"],
        json_={
            "results": [
                {"action_id": "fix.shell", "finding_id": "FIX-SHELL", "status": "dry_run",
                 "dry_run": True, "message": "Dry run only. Re-run with --apply (without --dry-run) to make these changes.",
                 "command_result": {"fixer": "shell", "steps": [
                     {"name": "nvm_lazy", "message": "nvm is loaded eagerly in the zsh startup file"}]},
                 "rollback": {"command": None, "guidance": "Edited files are backed up to the sudolens backups folder first; on failure every backup is restored."}},
                {"action_id": "deps.install.example-tool", "finding_id": "DEP-example-tool", "status": "dry_run",
                 "dry_run": True, "message": "Dry run only. Re-run apply with --apply to execute.",
                 "command_result": {"command": ["brew", "install", "example-tool"], "requires_sudo": False},
                 "rollback": {"command": ["brew", "uninstall", "example-tool"], "guidance": None}},
            ],
            "summary": {"applied": 0, "dry_run": 2, "failed": 0, "guidance": 0, "requires_approval": 0,
                        "skipped": 0, "total": 2},
        },
    )
    out["doctor"] = _fixture(
        "doctor", ["tools", "check", "environment"],
        json_={
            "ok": False, "sections": ["dependencies", "health"],
            "dependencies": [
                _dep("fswatch", "installed", True, "File system watcher for real-time monitoring", "brew install fswatch"),
                _dep("example-tool", "missing", False, "Optional example dependency", "brew install example-tool"),
            ],
            "missing_required": [], "missing_optional": ["example-tool"],
            "environment_checks": [
                _check("shell_startup", "ok", "Shell startup time", "0.12s", "environment"),
            ],
            "path_checks": [
                _check("path_duplicates", "low", "PATH duplicates", "2 directories listed more than once", "paths"),
                _check("path_world_writable", "ok", "World-writable PATH directories", "none", "paths"),
            ],
            "scan": {
                "timestamp": "2026-01-01T00:00:00",
                "path": "~/.sudolens/scans/latest.json",
                "checks": [
                    {**_check("shell_startup_time", "high", "Startup: 900ms (target <150ms)",
                              "Interactive zsh is slow.", "shell"), "control_id": "shell_startup_time"},
                    {**_check("nvm_loading", "ok", "NVM loading", "nvm not sourced eagerly", "shell"),
                     "control_id": "nvm_loading"},
                ],
            },
        },
    )
    out["report"] = _fixture(
        "report", ["tools", "show", "report", "--facts", "facts.json", "--findings", "findings.json",
                   "--format", "md", "--output", "report.md"],
        artifact={"path": "report.md", "json": None, "text": REPORT_MD},
    )
    out["workflow.list"] = _fixture(
        "workflow.list", ["tools", "list", "workflows"],
        json_={"schema_version": "2.0", "workflows": [
            {"id": "daily", "title": "Daily Privacy Check", "description": "Fast recurring posture review.",
             "steps": 2, "kind": "builtin", "executable": False},
            {"id": "overview", "title": "overview", "description": "Daily security overview",
             "steps": 3, "kind": "default", "executable": True},
        ]},
    )
    out["workflow.show"] = _fixture(
        "workflow.show", ["tools", "show", "workflow", "daily"],
        json_={"schema_version": "2.0", "id": "daily", "title": "Daily Privacy Check", "kind": "builtin",
               "executable": False, "description": "Fast recurring posture review.", "steps": _steps()},
    )
    out["workflow.run_dry"] = _fixture(
        "workflow.run_dry", ["tools", "run", "workflow", "daily", "--dry-run", "--no-reason"],
        json_={"schema_version": "2.0", "dry_run": True, "destructive_actions_allowed": False,
               "steps": [{**s, "will_execute": False,
                          "reason": "built-in workflows are plans and never execute"} for s in _steps()]},
    )
    out["ai.list"] = _fixture(
        "ai.list", ["tools", "list", "providers"],
        json_={"default_provider": None, "providers": _providers()},
    )
    out["ai.test"] = _fixture(
        "ai.test", ["tools", "test", "provider", "--provider", "ollama"],
        json_={**_providers()[2], "available": True, "detail": "Ollama server on this Mac"},
    )
    out["config.list"] = _fixture(
        "config.list", ["tools", "list", "config"],
        json_={"ai": {"default_provider": "ollama"}},
    )
    return out


def _retarget(path: Path, argv: list) -> str:
    data = json.loads(path.read_text())
    data["argv"] = ["sudolens", "--json", *argv]
    return json.dumps(data, indent=2) + "\n"


RETARGET = {
    "scan.quick": ["tools", "run", "scan", "quick"],
    "scan.suspicious": ["tools", "run", "scan", "suspicious"],
    "ai.devices": ["tools", "list", "devices"],
    "privacy.preset_list": ["tools", "list", "presets"],
}


def main(argv=None) -> int:
    check = "--check" in (sys.argv[1:] if argv is None else argv)
    wanted: dict = {f"{k}.json": json.dumps(v, indent=2) + "\n" for k, v in build().items()}
    for fid, argv_ in RETARGET.items():
        wanted[f"{fid}.json"] = _retarget(CLI / f"{fid}.json", argv_)
    stale = []
    for name, text in wanted.items():
        path = CLI / name
        if check:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            path.write_text(text)
    for fid in STALE:
        path = CLI / f"{fid}.json"
        if path.exists():
            if check:
                stale.append(f"{path.name} (should be removed)")
            else:
                path.unlink()
    if stale:
        print("stale tools fixtures: " + ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
