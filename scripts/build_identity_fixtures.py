#!/usr/bin/env python3
"""Regenerate the committed identity fixtures from a synthetic machine.

The read-only identity commands run against a throwaway tree and a stub runner
(see ``tests/identity_fixtures.py``), so the fixtures hold no real account, path,
key or host. Writes:

    tests/fixtures/identity/*          recorded command output the parser tests replay
    tests/fixtures/cli/identity.*.json CLI captures the manifest contract checks use

    .venv/bin/python scripts/build_identity_fixtures.py [--check]
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

from identity_fixtures import FIXED_STAMP, World, fixture_commands, recorded_texts  # noqa: E402

CLI = REPO / "tests" / "fixtures" / "cli"
TEXTS = REPO / "tests" / "fixtures" / "identity"


def build_payloads() -> dict:
    from sudolens import identity

    payloads = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        for fixture_id, argv in fixture_commands().items():
            world = World(root / fixture_id)
            out = io.StringIO()
            with mock.patch("sudolens.identity_base.now", return_value=FIXED_STAMP), contextlib.redirect_stdout(out):
                code = identity.main(["--json", *argv], ctx=world.context())
            text = out.getvalue()
            assert str(root) not in text, f"{fixture_id}: temporary path leaked into the fixture"
            payloads[fixture_id] = {
                "id": fixture_id, "argv": ["sudolens", "--json", "identity", *argv], "returncode": code, "duration_s": 0.0,
                "json": json.loads(text), "text": None, "stdout_has_preamble": False, "stderr": "",
                "synthetic": "Generated from a throwaway tree and recorded text by scripts/build_identity_fixtures.py; no host data.",
            }
    return payloads


def main(argv=None) -> int:
    check = "--check" in (sys.argv[1:] if argv is None else argv)
    stale = []
    for name, text in recorded_texts().items():
        path = TEXTS / name
        if check:
            if not path.exists() or path.read_text() != text:
                stale.append(f"identity/{name}")
        else:
            TEXTS.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    payloads = build_payloads()
    for fixture_id, payload in payloads.items():
        path = CLI / f"{fixture_id}.json"
        if check:
            if not path.exists() or json.loads(path.read_text()) != payload:
                stale.append(path.name)
        else:
            path.write_text(json.dumps(payload, indent=2) + "\n")
    if stale:
        print("stale identity fixtures: " + ", ".join(stale), file=sys.stderr)
        return 1
    print(("checked " if check else "wrote ") + f"{len(payloads)} identity fixtures", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
