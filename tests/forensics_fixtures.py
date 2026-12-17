"""Committed forensics and fswatch fixtures, generated from a synthetic volume.

``build_fixture_payloads`` runs the read-only commands against a
throwaway tree and returns ``{fixture id: committed fixture}`` with every
temporary path shown as ``/Volumes/EXAMPLE`` and every clock value fixed, so
the result is the same on every machine. ``tests/test_forensics_cli.py``
regenerates it and compares with ``tests/fixtures/cli``;
``scripts/build_forensics_fixtures.py`` writes it. No host data is involved.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List
from unittest import mock

from forensics_volume import build_volume

FIXED_NOW = 1_790_000_000.0
FIXED_STAMP = "2026-09-21T13:33:20+00:00"
SHOWN_VOLUME = "/Volumes/EXAMPLE"


FORENSICS_WORDS = {"scan": ["audit", "volume"], "inspect": ["show", "file"], "correlate": ["check", "correlation"],
                   "spotlight": ["show", "spotlight"], "artifacts": ["list", "artifacts"], "clean": ["remove", "artifacts"]}
FSWATCH_WORDS = {"recent": ["list", "recent-files"], "new": ["list", "new-files"], "audit": ["audit", "files"],
                 "diff": ["show", "file-diff"], "watch": ["watch", "files"]}


def fake_host(root: Path, volume: Path) -> Path:
    """A throwaway home folder holding the host-side evidence a correlation looks for."""
    home = root / "home"
    sfl = home / "Library" / "Application Support" / "com.apple.sharedfilelist"
    sfl.mkdir(parents=True)
    (sfl / "RecentDocuments.sfl3").write_bytes(b"bplist00" + volume.name.encode() + b"\x00")
    qt = home / "Library" / "Containers" / "com.apple.QuickTimePlayerX" / "Data" / "Library" / "Preferences"
    qt.mkdir(parents=True)
    (qt / "com.apple.QuickTimePlayerX.plist").write_bytes(
        plistlib.dumps({"MGRecentDocumentURLBookmarks": [b"book" + volume.name.encode()]}))
    (root / "InstallHistory.plist").write_bytes(plistlib.dumps([
        {"displayName": "macOS Example", "displayVersion": "99A", "date": datetime(2026, 1, 2, tzinfo=timezone.utc)},
        {"displayName": "Example App", "displayVersion": "1.0", "date": datetime(2026, 1, 3, tzinfo=timezone.utc)},
    ]))
    return home


def _shown(text: str, volume: Path, root: Path) -> str:
    for prefix in sorted({str(volume.resolve()), str(volume)}, key=len, reverse=True):
        text = text.replace(prefix, SHOWN_VOLUME)
    for prefix in sorted({str(root.resolve()), str(root)}, key=len, reverse=True):
        text = text.replace(prefix, "/example")
    return text


def build_fixture_payloads(root: Path) -> Dict[str, Dict[str, object]]:
    from sudolens import forensics, fswatch

    volume = build_volume(root, FIXED_NOW)
    home = fake_host(root, volume)

    def run(argv: List[str]):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = forensics.main(["--json", *argv])
        return code, json.loads(_shown(out.getvalue(), volume, root))

    def run_fswatch(argv: List[str]):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = fswatch.main(["--json", *argv])
        return code, json.loads(_shown(out.getvalue(), volume, root))

    # fswatch inputs: a launch folder with one of each audit verdict, and a watched config file
    launch = root / "LaunchAgents"
    launch.mkdir()
    (launch / "com.example.tmp.plist").write_bytes(plistlib.dumps({"Label": "com.example.tmp", "Program": "/tmp/payload"}))
    (launch / "com.example.missing.plist").write_bytes(
        plistlib.dumps({"Label": "com.example.missing", "ProgramArguments": ["/Applications/Example.app/run"]}))
    (launch / "notes.txt").write_text("not a plist\n")
    config = root / "example.conf"
    config.write_text("alpha\nbeta\ngamma\n")
    for entry in (launch / "com.example.tmp.plist", launch / "com.example.missing.plist", launch / "notes.txt", config):
        os.utime(entry, (FIXED_NOW - 86400, FIXED_NOW - 86400))

    payloads: Dict[str, Dict[str, object]] = {}
    env = {"HOME": str(home), "SUDOLENS_HOME": str(root / "sudolens-home")}
    commands = {
        "forensics.scan": ["scan", str(volume)],
        "forensics.inspect": ["inspect", str(volume / "VIDEO" / "._clip.avi")],
        "forensics.correlate": ["correlate", str(volume)],
        "forensics.spotlight": ["spotlight", str(volume)],
        "forensics.artifacts": ["artifacts", str(volume), "--type", "appledouble", "--type", "ds-store",
                                "--type", "spotlight"],
        "forensics.clean": ["clean", str(volume), "--type", "appledouble", "--type", "ds-store",
                            "--type", "spotlight"],
    }
    with mock.patch.dict(os.environ, env), \
            mock.patch.object(forensics, "INSTALL_HISTORY_PATH", root / "InstallHistory.plist"), \
            mock.patch.object(forensics, "native_xattr_names", lambda _p: []), \
            mock.patch.object(forensics.ExifToolInspector, "available", staticmethod(lambda: False)), \
            mock.patch("sudolens.forensics_clean.is_mount_point", lambda _p: True), \
            mock.patch("sudolens.forensics_clean.time.time", lambda: FIXED_NOW):
        fswatch_commands = {
            "fswatch.recent": ["recent", str(volume), "--seconds", str(3 * 86400)],
            "fswatch.new": ["new", str(volume), "--days", "3"],
            "fswatch.audit": ["audit", str(launch), "--days", "7"],
            "fswatch.diff": ["diff", str(config)],
        }
        with mock.patch("sudolens.fswatch.time.time", lambda: FIXED_NOW):
            run_fswatch(["diff", str(config), "--update-baseline"])
            config.write_text("alpha\nBETA\ngamma\ndelta\n")
            for fixture_id, argv in fswatch_commands.items():
                code, data = run_fswatch(argv)
                if fixture_id == "fswatch.diff":
                    # the real name carries a hash of the (temporary) path
                    data["baseline_file"] = "/example/sudolens-home/baselines/example_conf-0123456789abcdef.baseline"
                payloads[fixture_id] = _payload(fixture_id, ["forensics", *FSWATCH_WORDS[argv[0]], *argv[1:]], code, data, volume, root)
        for fixture_id, argv in commands.items():
            code, data = run(argv)
            if fixture_id == "forensics.scan":
                data["scan_timestamp"] = FIXED_STAMP
            if fixture_id == "forensics.clean":
                data["plan"] = "0123456789abcdef"  # the real digest covers the (temporary) path
            payloads[fixture_id] = _payload(fixture_id, ["forensics", *FORENSICS_WORDS[argv[0]], *argv[1:]], code, data, volume, root)
    return payloads


def _payload(fixture_id, argv, code, data, volume, root):
    return {
        "id": fixture_id,
        "argv": ["sudolens", "--json", *[_shown(token, volume, root) for token in argv]],
        "returncode": code,
        "duration_s": 0.0,
        "json": data,
        "text": None,
        "stdout_has_preamble": False,
        "stderr": "",
        "synthetic": "Generated from a throwaway volume by scripts/build_forensics_fixtures.py; no host data.",
    }
