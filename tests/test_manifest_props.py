#!/usr/bin/env python3
"""check_props rejects unknown/mistyped slot props and undeclared run args."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens.tui_manifest import PageSpec, check_props, load_commands, load_pages  # noqa: E402


def _page(slot_props=None, run_args=None, command="audit"):
    return PageSpec.model_validate({
        "page": {"id": "t.page", "concern": "security", "title": "T", "order": 1, "template": "t"},
        "runs": [{"id": "r", "command": command, "args": run_args or {}}],
        "slots": [{"region": "workspace.main", "order": 1, "component": "RecordTable",
                   "run": "r", "props": slot_props or {}}],
    })


class PropsTests(unittest.TestCase):
    def setUp(self):
        self.commands = load_commands()

    def test_shipped_pages_are_clean(self):
        self.assertEqual(check_props(load_pages(), self.commands), [])

    def test_unknown_prop_flagged(self):
        out = check_props({"t": _page({"colour": "red"})}, self.commands)
        self.assertTrue(any("unknown prop" in p for p in out))

    def test_wrong_type_flagged(self):
        out = check_props({"t": _page({"limit": "ten"})}, self.commands)
        self.assertTrue(any("expected int" in p for p in out))

    def test_bool_is_not_int(self):
        out = check_props({"t": _page({"limit": True})}, self.commands)
        self.assertTrue(any("expected int" in p for p in out))

    def test_undeclared_run_arg_flagged(self):
        out = check_props({"t": _page(run_args={"nonsense": "x"})}, self.commands)
        self.assertTrue(any("does not declare" in p for p in out))


if __name__ == "__main__":
    unittest.main()
