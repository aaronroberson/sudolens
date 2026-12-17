#!/usr/bin/env python3
"""Check the domain route table against the CLI that exists today.

Fails (exit 1) when a route points at a handler ``main.py`` cannot dispatch, a
route sits outside the seven domains, a root shortcut points at no route, or an
existing command is neither routed nor listed in ``PENDING_MIGRATION``. Emits
JSON plus a short summary on stderr.

    .venv/bin/python scripts/check_domain_routes.py
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import sudolens.main as main  # noqa: E402
from sudolens.routing import DOMAINS, PENDING_MIGRATION, ROOT_SHORTCUTS, ROUTES, resolve  # noqa: E402
from sudolens.tui_manifest import load_commands  # noqa: E402


def dispatchable() -> set:
    text = (REPO / "sudolens" / "main.py").read_text(encoding="utf-8")
    return set(main.COMMAND_MODULES) | set(re.findall(r'command == "([a-z_0-9]+)"', text))


def existing_commands(routed: set) -> set:
    found = dispatchable()
    routed_modules = routed | {main.COMMAND_MODULES.get(h, h) for h in routed}
    for alias, (module, _sub) in main.COMMAND_ALIASES.items():
        if module not in routed_modules:
            found.add(alias)
    return found


def manifest_argv_problems() -> list:
    """Every manifest command's argv must reach a real route.

    A word after the domain that no route names resolves to the bare-domain route, and ``main`` then
    prints help and exits without running anything (``identity fix`` shipped that way).
    """
    out = []
    for spec in load_commands().values():
        argv = list(spec.argv)
        if argv[0] not in DOMAINS or len(argv) < 2:
            continue
        resolved = resolve(argv)
        if resolved is None or len(resolved.route) < 2:
            out.append(f"{spec.id}: `sudolens {' '.join(argv)}` has no route")
    return sorted(out)


def main_check() -> int:
    handlers = {handler for handler, _ in ROUTES.values()}
    can_dispatch = dispatchable()
    problems = {
        "handler_not_dispatchable": sorted(h for h in handlers if h not in can_dispatch),
        "route_outside_domains": sorted(" ".join(r) for r in ROUTES if r[0] not in DOMAINS),
        "shortcut_without_route": sorted(w for w, r in ROOT_SHORTCUTS.items() if r not in ROUTES),
        "unrouted_and_not_pending": sorted(existing_commands(handlers) - handlers - set(PENDING_MIGRATION)),
        "pending_but_not_a_command": sorted(set(PENDING_MIGRATION) - existing_commands(set())),
        "manifest_argv_without_route": manifest_argv_problems(),
    }
    ok = not any(problems.values())
    per_domain = Counter(r[0] for r in ROUTES)
    report = {
        "ok": ok,
        "routes": len(ROUTES),
        "per_domain": {d: per_domain.get(d, 0) for d in DOMAINS},
        "pending_migration": sorted(PENDING_MIGRATION),
        "problems": problems,
    }
    print(json.dumps(report, indent=2))
    print(f"routes: {len(ROUTES)} | pending: {len(PENDING_MIGRATION)} | {'OK' if ok else 'PROBLEMS'}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main_check())
