#!/usr/bin/env python3
"""State-path centralization: everything under ~/.sudolens resolves through sudolens.state."""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sudolens import state  # noqa: E402


class StatePathTests(unittest.TestCase):
    def test_ledgers_follow_sudolens_home_override(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"SUDOLENS_HOME": tmp}):
            self.assertEqual(state.redact_ledger_file(), Path(tmp) / "redact_ledger.jsonl")
            self.assertEqual(state.tamper_ledger_file(), Path(tmp) / ".tamper_ledger.jsonl")

    def test_config_reads_and_writes_follow_override_after_import(self):
        from sudolens import ai, errors

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ):
            first = str(Path(tmp) / "first")
            os.environ["SUDOLENS_HOME"] = first
            self.assertTrue(ai.save_ai_config({"default_provider": "local"}))
            self.assertTrue(errors.save_config({"display": {"theme": "dark"}}))
            os.environ["SUDOLENS_HOME"] = str(Path(tmp) / "second")
            self.assertEqual(ai.load_ai_config()["default_provider"], "")
            self.assertEqual(errors.load_config(), {})
            self.assertTrue(ai.save_ai_config({"default_provider": "other"}))
            self.assertTrue(errors.save_config({"display": {"theme": "light"}}))
            os.environ["SUDOLENS_HOME"] = first
            self.assertEqual(ai.load_ai_config()["default_provider"], "local")
            self.assertEqual(errors.load_config()["display"]["theme"], "dark")

    def test_redact_ledger_writes_under_override(self):
        import sudolens.redact as redact
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"SUDOLENS_HOME": tmp}):
            self.assertTrue(str(state.redact_ledger_file()).startswith(tmp))
            self.assertFalse(hasattr(redact, "REDACT_LEDGER"))

    def test_no_literal_sudolens_home_paths_outside_state(self):
        pattern = re.compile(r'Path\.home\(\)\s*/\s*["\']\.sudolens|expanduser\(["\']~/\.sudolens')
        offenders = [
            str(p.relative_to(ROOT))
            for p in (ROOT / "sudolens").rglob("*.py")
            if p.name != "state.py" and pattern.search(p.read_text(encoding="utf-8"))
        ]
        self.assertEqual(offenders, [], f"build ~/.sudolens paths via sudolens.state: {offenders}")


if __name__ == "__main__":
    unittest.main()
