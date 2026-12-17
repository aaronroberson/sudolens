import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import rules  # noqa: E402


class RuleSourceTests(unittest.TestCase):
    def test_mscp_references_attached_and_well_formed(self):
        by_id = {r.id: r for r in rules.default_rules()}
        self.assertEqual(set(rules.MSCP_RULES) - set(by_id), set())
        for rule_id, name in rules.MSCP_RULES.items():
            self.assertRegex(name, r"^(os|system_settings)_[a-z0-9_]+$")
            self.assertIn(f"mscp:{name}", by_id[rule_id].references)

    def test_mappings_are_unique(self):
        self.assertEqual(len(set(rules.MSCP_RULES.values())), len(rules.MSCP_RULES))


if __name__ == "__main__":
    unittest.main()
