"""The version has one source: sudolens.main.__version__ (pyproject reads it)."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _tomllib():
    if sys.version_info >= (3, 11):
        import tomllib
    else:  # pragma: no cover
        import tomli as tomllib
    return tomllib


def test_pyproject_reads_version_from_main():
    data = _tomllib().loads((REPO / "pyproject.toml").read_text())
    assert "version" not in data["project"]
    assert "version" in data["project"]["dynamic"]
    assert data["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "sudolens.main.__version__"}


def test_version_flag_matches_module_and_changelog():
    from sudolens.main import __version__

    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)
    proc = subprocess.run(
        [sys.executable, "-m", "sudolens.main", "--version"],
        cwd=REPO, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"sudolens {__version__}"
    assert "## [Unreleased]" in (REPO / "CHANGELOG.md").read_text()
