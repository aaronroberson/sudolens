#!/usr/bin/env python3
"""Manifest gate: contracts, bindings, page links, seed drift, coverage drift.

    .venv/bin/python scripts/check_domain_contracts.py [--json]

Runs the existing manifest checks as one gate so CI and slice agents call a
single command. Prints a JSON report; exits 1 when any problem is found.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from sudolens.tui_manifest import (  # noqa: E402
    check_bindings, check_contracts, check_props, check_drift, check_pages, coverage,
    load_commands, load_components, load_labels, load_pages, load_seed,
    load_templates, render_coverage,
)

COVERAGE_MD = REPO / "sudolens" / "tui_manifest" / "COVERAGE.md"
# Built-in TUI views that manifest pages may link to until the domain tabs replace them.
LEGACY_VIEWS = ("dashboard", "findings", "firewall", "listening", "privacy", "snapshots", "startup", "tcc")
DOMAINS = {"security", "privacy", "system", "network", "identity", "forensics", "tools"}


# Verb-first grammar (docs/tech-spec.md, section 1): the word after the
# domain must be a verb. Domains not yet migrated are listed here; remove each as it moves.
VERBS = {"list", "show", "audit", "check", "watch", "capture", "add", "remove", "enable", "disable", "fix",
         "set", "reset", "restore", "block", "kill", "run", "apply", "test", "ask", "configure", "export", "import", "search", "start", "pause", "verify"}
GRAMMAR_PENDING = set()


def grammar_problems(commands) -> list:
    out = []
    for spec in commands.values():
        argv = spec.argv
        if len(argv) > 1 and argv[0] in DOMAINS and argv[0] not in GRAMMAR_PENDING and argv[1] not in VERBS:
            out.append(f"{spec.id}: `{' '.join(argv)}` does not start with a verb after the domain")
    return out


def run() -> dict:
    commands, pages = load_commands(), load_pages()
    components, templates, labels = load_components(), load_templates(), load_labels()
    cmd_dir = REPO / "sudolens" / "tui_manifest" / "commands"
    stray = sorted(p.stem for p in cmd_dir.glob("*.toml") if p.stem not in DOMAINS)
    rendered = render_coverage(coverage(commands, pages))
    checks = {
        "command_files_are_domains": [f"commands/{s}.toml is not a domain" for s in stray],
        "grammar": grammar_problems(commands),
        "contracts": check_contracts(commands),
        "bindings": check_bindings(pages, commands, components),
        "props": check_props(pages, commands),
        "pages": check_pages(pages, templates, labels, extra_links=LEGACY_VIEWS, commands=commands),
        "seed_drift": check_drift(load_seed(), commands),
        "coverage_drift": [] if COVERAGE_MD.exists() and COVERAGE_MD.read_text() == rendered
        else ["COVERAGE.md is stale; run scripts/coverage_report.py"],
    }
    return {"commands": len(commands), "pages": len(pages), "problems": checks,
            "ok": not any(checks.values())}


def main() -> int:
    report = run()
    print(json.dumps(report, indent=2))
    n = sum(len(v) for v in report["problems"].values())
    print(f"{report['commands']} commands, {report['pages']} pages, {n} problems", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
