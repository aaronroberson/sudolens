#!/usr/bin/env python3
"""Run every local gate in order; the Foundation/slice exit gate.

    .venv/bin/python scripts/check_all.py [--fast] [--install]

--fast skips the full pytest run and the wheel build. --install adds the slow clean-machine install test
(scripts/check_install.py: builds the artifacts, installs the wheel into a fresh venv, smoke-tests every domain);
it needs uv or network access, so it is opt-in and never part of the git hooks. Exits 1 if any step fails.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable

STEPS = [
    ("seed drift", [PY, "scripts/seed_manifest.py", "--check"], True),
    ("coverage drift", [PY, "scripts/coverage_report.py", "--check"], True),
    ("command catalog", [PY, "scripts/generate_command_catalog.py", "--check"], True),
    ("routes", [PY, "scripts/check_domain_routes.py"], True),
    ("manifest contracts", [PY, "scripts/check_domain_contracts.py"], True),
    ("rule sources", [PY, "scripts/check_rule_sources.py"], True),
    ("tests", [PY, "-m", "pytest", "-q", "-x"], False),
    ("wheel contents", [PY, "scripts/check_release_artifact.py"], False),
]
# Run only with --install (slow; builds artifacts and installs dependencies).
OPTIONAL_STEPS = [
    ("clean install", [PY, "scripts/check_install.py"]),
]


def main() -> int:
    fast = "--fast" in sys.argv[1:]
    steps = list(STEPS)
    if "--install" in sys.argv[1:]:
        steps += [(name, cmd, False) for name, cmd in OPTIONAL_STEPS]
    failed = []
    for name, cmd, is_fast in steps:
        if fast and not is_fast:
            continue
        start = time.time()
        proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        ok = proc.returncode == 0
        print(f"{'ok  ' if ok else 'FAIL'} {name} ({time.time() - start:.0f}s)")
        if not ok:
            failed.append(name)
            print((proc.stdout + proc.stderr)[-1500:])
    print("all gates passed" if not failed else f"failed: {', '.join(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
