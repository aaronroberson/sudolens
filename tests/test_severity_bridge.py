#!/usr/bin/env python3
"""Severity bridge (D1): one canonical vocabulary, statuses kept separate."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens.schema import (  # noqa: E402
    CANONICAL_SEVERITIES, SEVERITY_BRIDGE, STATUS_VALUES, VALID_SEVERITIES, canonical_severity,
)
from sudolens.rules import SEVERITY_ORDER as RULES_ORDER  # noqa: E402
from sudolens.schemas import SEVERITY_ORDER as SCHEMAS_ORDER  # noqa: E402


class SeverityBridgeTests(unittest.TestCase):
    def test_canonical_matches_existing_scales(self):
        self.assertEqual(set(CANONICAL_SEVERITIES), set(RULES_ORDER))
        self.assertEqual(set(CANONICAL_SEVERITIES), set(SCHEMAS_ORDER))

    def test_old_bundle_values_stay_valid(self):
        for value in ("ok", "n/a", "low", "medium", "high", "critical"):
            self.assertIn(value, VALID_SEVERITIES)
        self.assertIn("info", VALID_SEVERITIES)

    def test_shell_audit_words_map(self):
        cases = {"INFO": "info", "NOTICE": "low", "WARNING": "medium", "ERROR": "high",
                 "SECURITY": "high", "critical": "critical", " Low ": "low"}
        for native, expected in cases.items():
            self.assertEqual(canonical_severity(native), expected, native)

    def test_statuses_and_junk_are_not_severities(self):
        for value in ("ok", "n/a", "", None, 3, "nonsense"):
            self.assertEqual(canonical_severity(value), "", value)

    def test_every_bridge_target_is_canonical(self):
        self.assertTrue(set(SEVERITY_BRIDGE.values()) <= set(CANONICAL_SEVERITIES))
        self.assertTrue(set(STATUS_VALUES).isdisjoint(SEVERITY_BRIDGE))


if __name__ == "__main__":
    unittest.main()
