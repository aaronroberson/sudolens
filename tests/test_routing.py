#!/usr/bin/env python3
"""Tests for the routing layer."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import re  # noqa: E402
import unittest.mock  # noqa: E402
from pathlib import Path  # noqa: E402

from sudolens.routing import DOMAINS, PENDING_MIGRATION, ROOT_SHORTCUTS, ROUTES, resolve  # noqa: E402


class TableTests(unittest.TestCase):
    def test_routes_live_under_a_domain(self):
        for route in ROUTES:
            self.assertIn(route[0], DOMAINS, route)

    def test_shortcuts_point_at_real_routes(self):
        for word, route in ROOT_SHORTCUTS.items():
            self.assertIn(route, ROUTES, word)


def _existing_commands(main, src_text, routed):
    """Commands the CLI answers today. Short aliases count as covered once the
    module they delegate to is routed."""
    found = set(main.COMMAND_MODULES) | set(re.findall(r'command == "([a-z_0-9]+)"', src_text))
    routed = routed | {main.COMMAND_MODULES.get(h, h) for h in routed}
    for alias, (module, _sub) in main.COMMAND_ALIASES.items():
        if module not in routed:
            found.add(alias)
    return found


class NoFunctionalityLostTests(unittest.TestCase):
    def test_every_existing_command_is_routed_or_pending(self):
        import sudolens.main as main
        src_text = Path(main.__file__).read_text()
        routed = {handler for handler, _ in ROUTES.values()}
        existing = _existing_commands(main, src_text, routed)
        missing = sorted(existing - routed - set(PENDING_MIGRATION))
        self.assertEqual(missing, [], f"unrouted and not pending: {missing}")

    def test_pending_entries_are_still_real_or_removed(self):
        import sudolens.main as main
        src_text = Path(main.__file__).read_text()
        existing = _existing_commands(main, src_text, set())
        stale = sorted(set(PENDING_MIGRATION) - existing)
        self.assertEqual(stale, [], f"pending but no longer a command: {stale}")


class MainRoutingTests(unittest.TestCase):
    def _routed(self, *args):
        import sudolens.main as main
        with unittest.mock.patch.object(sys, "argv", ["sudolens", *args]):
            main._route_domain_argv()
            return list(sys.argv)

    def test_domain_path_becomes_handler_argv(self):
        self.assertEqual(self._routed("system", "check", "shell-timing", "--json"), ["sudolens", "shell", "timing", "--json"])
        self.assertEqual(self._routed("--json", "tools", "list", "presets"), ["sudolens", "--json", "settings", "preset", "list"])
        self.assertEqual(self._routed("fix", "--plan"), ["sudolens", "fix", "--plan"])

    def test_persistence_route_and_empty_invocation(self):
        self.assertEqual(self._routed("system", "list", "autoruns"), ["sudolens", "persistence", "list"])
        self.assertEqual(self._routed(), ["sudolens"])

    def test_bare_domain_prints_help_and_exits(self):
        import io
        import sudolens.main as main
        out = io.StringIO()
        with unittest.mock.patch.object(sys, "argv", ["sudolens", "system"]), \
                unittest.mock.patch("sys.stdout", out), self.assertRaises(SystemExit) as ctx:
            main._route_domain_argv()
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("shell", out.getvalue())
        self.assertIn("snapshot", out.getvalue())


class ResolveTests(unittest.TestCase):
    def test_domain_path(self):
        r = resolve(["system", "check", "shell-timing", "--json"])
        self.assertEqual((r.route, r.handler), (("system", "check", "shell-timing"), "shell"))
        self.assertEqual(r.rest, ("--json",))
        self.assertEqual(r.dispatch_argv, ["shell", "timing", "--json"])

    def test_longest_prefix_wins(self):
        self.assertEqual(resolve(["tools", "ask", "hi"]).handler, "ai")
        self.assertEqual(resolve(["tools", "list", "providers"]).handler, "ai")
        self.assertEqual(resolve(["tools", "list", "providers", "--json"]).dispatch_argv, ["ai", "list", "--json"])
        self.assertEqual(resolve(["tools", "configure", "provider", "--provider", "ollama"]).lead, ("configure",))

    def test_old_ai_group_is_not_routed(self):
        for argv in (["tools", "ai", "ask", "hi"], ["tools", "ai", "list"], ["tools", "ai"]):
            self.assertIsNone(resolve(argv))

    def test_global_flags_preserved(self):
        r = resolve(["--json", "--sort", "name", "system", "list", "snapshots"])
        self.assertEqual(r.dispatch_argv, ["--json", "--sort", "name", "snapshot", "list"])
        self.assertEqual(resolve(["--provider=x", "tools", "run", "scan"]).prefix, ("--provider=x",))

    def test_root_shortcuts_expand(self):
        self.assertEqual(resolve(["fix", "--plan"]).route, ("tools", "fix"))
        self.assertEqual(resolve(["fix", "--plan"]).handler, "fix")
        self.assertEqual(resolve(["scan"]).route, ("tools", "run", "scan"))

    def test_old_flat_names_do_not_resolve(self):
        for word in ("startup", "tcc", "sharing", "chain", "mem", "shell"):
            self.assertIsNone(resolve([word, "x"]), word)

    def test_health_shortcut_and_domain_reach_the_same_handler(self):
        for argv in (["system", "check"], ["health"]):
            self.assertEqual(resolve([*argv, "memory", "--json"]).dispatch_argv, ["health", "memory", "--json"])
        self.assertIsNone(resolve(["system", "not-built"]))

    def test_fixed_leading_args(self):
        r = resolve(["tools", "list", "presets"])
        self.assertEqual(r.dispatch_argv, ["settings", "preset", "list"])

    def test_not_domain_or_unknown_flag(self):
        self.assertIsNone(resolve([]))
        self.assertIsNone(resolve(["--bogus", "system", "shell"]))
        self.assertIsNone(resolve(["system", "nope"]))


if __name__ == "__main__":
    unittest.main()
