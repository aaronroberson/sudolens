#!/usr/bin/env python3
"""Verify the built wheel contains everything the source tree needs at runtime.

Builds a wheel (``uv build --wheel``, or ``--wheel PATH`` to check an existing
one) and fails if any ``sudolens`` package directory with Python files, or any
manifest data file, is missing from it. Emits JSON; exit 1 on any problem.

    .venv/bin/python scripts/check_release_artifact.py [--wheel PATH] [--offline]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DATA_SUFFIXES = {".toml", ".json", ".md"}


IGNORE = shutil.ignore_patterns(
    ".git", ".venv", "build", "dist", "__pycache__", "*.egg-info", "lancedb", "models",
    ".mypy_cache", ".pytest_cache", ".codebase-memory", "tests", "docs", "node_modules",
)


def build_wheel(out: Path, offline: bool) -> Path:
    """Build from a clean copy so a stale ``build/`` directory cannot hide a missing package."""
    clean = out / "src_copy"
    shutil.copytree(REPO, clean, ignore=IGNORE)
    cmd = ["uv", "build", "--wheel", "-o", str(out / "dist"), str(clean)]
    if offline:
        cmd.insert(3, "--offline")
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return next((out / "dist").glob("*.whl"))


def expected_files() -> set:
    src = REPO / "sudolens"
    want = set()
    for path in src.rglob("*.py"):
        if "__pycache__" not in path.parts:
            want.add(path.relative_to(REPO).as_posix())
    manifest = src / "tui_manifest"
    for path in manifest.rglob("*"):
        if path.is_file() and path.suffix in DATA_SUFFIXES and "__pycache__" not in path.parts:
            want.add(path.relative_to(REPO).as_posix())
    want.add("sudolens/tui_askpass.sh")
    return want


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wheel", type=Path, help="check this wheel instead of building one")
    parser.add_argument("--offline", action="store_true", help="build without network access")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        wheel = args.wheel or build_wheel(Path(tmp), args.offline)
        names = set(zipfile.ZipFile(wheel).namelist())
    missing = sorted(expected_files() - names)
    report = {"wheel": wheel.name, "expected": len(expected_files()), "missing": missing, "ok": not missing}
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
