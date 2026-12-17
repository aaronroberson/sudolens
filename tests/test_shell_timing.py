#!/usr/bin/env python3
"""Tests for shell startup timing (parsing, redaction, attribution, findings)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens.shell_timing import (  # noqa: E402
    build_report,
    parse_trace,
    redact_command,
    attribute,
)


def _trace(rows):
    return "\n".join(
        f"+{h:02d}:{m:02d}:{s:02d}.{ms:03d} {src}:{ln}> {cmd}" for (h, m, s, ms, src, ln, cmd) in rows
    )


class RedactionTests(unittest.TestCase):
    def test_assignment_values_hidden(self):
        self.assertEqual(redact_command("_value=sk-secret123456"), "_value=<redacted>")
        self.assertNotIn("abc", redact_command("export API_KEY=abc123"))

    def test_secret_flag_value_hidden(self):
        out = redact_command("tool login --password hunter2")
        self.assertNotIn("hunter2", out)

    def test_plain_command_kept(self):
        cmd = "security find-generic-password -a me -s SVC"
        self.assertEqual(redact_command(cmd), cmd)


class ParseTests(unittest.TestCase):
    def test_midnight_rollover(self):
        events = parse_trace(_trace([(23, 59, 59, 900, "a", 1, "x"), (0, 0, 0, 100, "a", 2, "y")]))
        self.assertAlmostEqual(events[1].timestamp - events[0].timestamp, 0.2, places=3)

    def test_ignores_non_trace_lines(self):
        self.assertEqual(parse_trace("some warning\nanother"), [])


class ReportTests(unittest.TestCase):
    def test_serial_keychain_pattern_detected(self):
        rows = []
        t = 0
        for i in range(8):
            rows.append((10, 0, t, 0, "/h/.zshrc", 10 + i, "security find-generic-password -s K -w"))
            t += 1
        rows.append((10, 0, t, 0, "/h/.zshrc", 99, "echo done"))
        report = build_report(_trace(rows), wall=9.0, cpu=0.5)
        ids = [f.id for f in report.findings]
        self.assertIn("PERF-SHELL-001", ids)
        self.assertTrue("PERF-SHELL-002" in ids)
        self.assertEqual(report.by_command[0].key, "security find-generic-password")
        self.assertEqual(report.by_command[0].calls, 8)

    def test_fast_shell_has_no_findings(self):
        rows = [(10, 0, 0, 0, "a", 1, "x"), (10, 0, 0, 50, "a", 2, "y")]
        self.assertEqual(build_report(_trace(rows), wall=0.2, cpu=0.1).findings, [])

    def test_attribution_charges_preceding_event(self):
        events = parse_trace(_trace([(1, 0, 0, 0, "a", 1, "slow"), (1, 0, 2, 0, "a", 2, "fast")]))
        by_loc, _ = attribute(events)
        self.assertEqual(by_loc[0].key, "a:1")
        self.assertAlmostEqual(by_loc[0].seconds, 2.0)

    def test_secret_never_in_report(self):
        rows = [(1, 0, 0, 0, "a", 1, "_value=TOPSECRETVALUE"), (1, 0, 5, 0, "a", 2, "x")]
        blob = str(build_report(_trace(rows), wall=6.0, cpu=0.1).to_dict())
        self.assertNotIn("TOPSECRETVALUE", blob)


def test_timing_contract_includes_partial_data_and_advisories():
    from sudolens.schemas import validate_output
    from sudolens.tui_manifest import load_commands

    command = load_commands()["shell.timing"]
    raw = build_report("", wall=4, cpu=1, timed_out=True, exit_code=-1).to_dict()
    envelope = validate_output(raw, command.emits, **command.normalize_kwargs())
    assert envelope.data.blocked_seconds == 3
    assert envelope.data.findings[0].severity == "medium"
    assert "partial" in envelope.errors[0]["message"]


def test_invalid_timing_limits_never_start_zsh(monkeypatch):
    import pytest
    from sudolens import shell_timing
    monkeypatch.setattr(shell_timing, "profile_zsh", lambda **kwargs: pytest.fail("started zsh"))
    for flag in ("--top", "--timeout"):
        with pytest.raises(SystemExit) as exc:
            shell_timing.main([flag, "0"])
        assert exc.value.code == 2


if __name__ == "__main__":
    unittest.main()
