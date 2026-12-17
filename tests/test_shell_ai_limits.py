"""Limits on AI line edits: size, width, tab runs, Unicode categories, and the whole PATH family."""
from __future__ import annotations

import pytest

from sudolens import shell_audit_ai as ai

CONTENT = "compinit\ncompinit\n"


def _apply(replacement: str, explanation: str = "x"):
    edit = ai.LineEdit(path=ai.Path("/x/.zshrc"), start_line=2, end_line=2, replacement=replacement,
                       explanation=explanation, provider="p", confidence=0.5)
    return ai.apply_line_edit(CONTENT, edit)


def test_line_width_is_capped():
    assert _apply("# " + "a" * (ai.MAX_LINE_CHARS - 2) + "\n")[0] is not None
    new, why = _apply("# " + "a" * ai.MAX_LINE_CHARS + "\n")
    assert new is None and "300" in why


def test_tab_runs_are_limited():
    assert _apply("echo\t\tok\n")[0] is not None
    new, why = _apply("echo" + "\t" * 3 + "ok\n")
    assert new is None and "tabs" in why


def test_explanation_length_is_capped():
    assert _apply("# ok\n", "e" * ai.MAX_EXPLANATION_CHARS)[0] is not None
    new, why = _apply("# ok\n", "e" * (ai.MAX_EXPLANATION_CHARS + 1))
    assert new is None and "explanation" in why


@pytest.mark.parametrize("ch", ["‍", "­", " ", " ", "", "\U000f0000", "﻿", "‮"])
def test_cf_zl_zp_co_characters_are_rejected(ch):
    new, why = _apply(f"echo a{ch}b\n")
    assert new is None and "control" in why
    assert _apply("# ok\n", f"why{ch}")[0] is None


def test_non_ascii_is_flagged_and_escaped_for_display():
    assert ai.has_non_ascii("pаssword") and not ai.has_non_ascii("password")  # Cyrillic a
    assert ai.printable("pаss", ascii_only=True) == "p\\u0430ss"
    assert ai.printable("café") == "café"  # harmless text stays readable unless asked


@pytest.mark.parametrize("line", [
    "fpath=(/x $fpath)\n", "export FPATH=/x\n", "module_path=(/x)\n", "cdpath=(~/src)\n", "export CDPATH=/x\n",
    "manpath=(/x)\n", "export MANPATH=/x\n", "typeset -U fpath\n",
    "export PA\\TH=/x\n", "export PA'TH'=/x\n", 'export PA"TH"=/x\n', "pa''th+=(/x)\n", "export PA\\\nTH=/x\n",
    'f\\path=(/x)\n', "MAN\"\"PATH=/x\n",
])
def test_path_family_and_quote_tricks_are_rejected(line):
    new, why = _apply(line)
    assert new is None and "PATH" in why, line
    assert ai.touches_path(line)


@pytest.mark.parametrize("line", ["alias ll='ls -l'\n", "echo pathology\n", "# compinit once\n", "export EDITOR=vim\n"])
def test_ordinary_lines_are_still_accepted(line):
    assert _apply(line)[0] is not None
