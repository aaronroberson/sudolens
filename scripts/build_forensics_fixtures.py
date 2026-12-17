#!/usr/bin/env python3
"""Regenerate the committed forensics CLI fixtures from a synthetic volume.

The read-only forensics commands run against a throwaway directory tree built
in a temporary folder (see ``tests/forensics_volume.py``), so the fixtures hold
no host paths or real volume data. ``tests/test_forensics_cli.py`` fails when
the committed files drift from what this script writes.

    .venv/bin/python scripts/build_forensics_fixtures.py [--check]
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

from forensics_fixtures import build_fixture_payloads  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures" / "cli"


def main(argv=None) -> int:
    check = "--check" in (sys.argv[1:] if argv is None else argv)
    with tempfile.TemporaryDirectory() as tmp:
        payloads = build_fixture_payloads(Path(tmp))
    stale = []
    for fixture_id, payload in payloads.items():
        path = FIXTURES / f"{fixture_id}.json"
        if check:
            if not path.exists() or json.loads(path.read_text()) != payload:
                stale.append(path.name)
        else:
            path.write_text(json.dumps(payload, indent=2) + "\n")
    if stale:
        print("stale forensics fixtures: " + ", ".join(stale), file=sys.stderr)
        return 1
    print(("checked " if check else "wrote ") + f"{len(payloads)} forensics fixtures", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
