"""Model output is untrusted text, and `local_only` is decided by address, not by provider name."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
from unittest import mock

import pytest

from sudolens import ai, llm
from sudolens import shell_audit_ai as sai
from sudolens import shell_audit_cli as cli
from sudolens.ai_policy import require_allowed

ESC = "\x1b[2J\x1b[31m"


# --- item 1: escape reasons and model text -----------------------------------------------------

def test_parse_proposal_escapes_declined_reason(tmp_path):
    rc = tmp_path / ".zshrc"
    rc.write_text("a\n")
    edit, reason = sai._parse_proposal(
        {"action": "no_change", "explanation": f"no{ESC}‮"}, {str(rc): rc}, rc, "a\n", "p")
    assert edit is None and "\x1b" not in reason and "‮" not in reason and "\\x1b" in reason


def test_parse_proposal_escapes_bad_path_and_caps_explanation(tmp_path):
    rc = tmp_path / ".zshrc"
    rc.write_text("a\n")
    _, reason = sai._parse_proposal(
        {"action": "edit", "path": f"/x{ESC}", "explanation": "e"}, {str(rc): rc}, rc, "a\n", "p")
    assert "\x1b" not in reason
    long = "x" * 5000
    edit, _ = sai._parse_proposal(
        {"action": "edit", "path": str(rc), "start_line": 1, "end_line": 1, "replacement": "echo b\n",
         "explanation": long}, {str(rc): rc}, rc, "a\n", "p")
    assert edit is not None and len(edit.explanation) <= sai.MAX_EXPLANATION_CHARS


def test_manual_results_and_ai_reason_are_escaped(capsys, monkeypatch):
    out = io.StringIO()
    cli._report_results([(False, f"manual: t - AI said{ESC}‮")], stream=out)
    assert "\x1b" not in out.getvalue() and "‮" not in out.getvalue()
    monkeypatch.setattr(cli, "_ask", lambda p, default="n": "n")
    finding = type("F", (), dict(title="t", id="i", severity="s", category="c", summary="s", recommended_state="r"))()
    cli._prompt_guided(1, 1, finding, None, None, f"bad{ESC}")
    assert "\x1b" not in capsys.readouterr().out


def test_guided_manual_line_is_escaped(monkeypatch):
    finding = type("F", (), dict(title="t", id="i", severity="s", category="c", summary="s",
                                 recommended_state="r"))()
    monkeypatch.setattr(cli, "_prepare_ai_proposal", lambda f: (None, None, f"nope{ESC}"))
    monkeypatch.setattr(cli, "_has_automated_repair", lambda f: False)
    results = cli._guided_repair([finding], use_ai=True, interactive=False)
    assert "\x1b" not in results[0][1] and "\\x1b" in results[0][1]


def test_ask_output_is_escaped(capsys):
    analyzer = ai.AIAnalyzer()
    with mock.patch.object(analyzer, "_chat", return_value=f"hello{ESC}‮world"), \
            mock.patch.object(ai, "RICH_AVAILABLE", False), mock.patch.object(ai.sys.stdin, "isatty", return_value=False):
        analyzer.ask("q")
    out = capsys.readouterr().out
    assert "hello" in out and "\x1b" not in out and "‮" not in out


def test_watch_ai_output_is_escaped(capsys):
    analyzer = ai.AIAnalyzer()
    with mock.patch.object(analyzer, "_run_cmd", return_value=(True, "x\n")), \
            mock.patch.object(analyzer, "_chat", return_value=f"seen{ESC}"):
        analyzer.watch(interval=10, modules=["network.list.connections"], iterations=1)
    out = capsys.readouterr().out
    assert "seen" in out and "\x1b" not in out


# --- item 2: local_only by address ----------------------------------------------------------

def test_remote_ollama_refused_under_local_only():
    with pytest.raises(RuntimeError, match="not on this Mac"):
        require_allowed("ollama", {}, None, "http://10.0.0.5:11434")
    require_allowed("ollama", {}, None, "http://localhost:11434")
    require_allowed("ollama", {}, None, "http://[::1]:11434")
    require_allowed("ollama", {}, None)  # the default address is loopback
    require_allowed("ollama", {"local_only": False}, None, "http://10.0.0.5:11434")
    with pytest.raises(RuntimeError):
        require_allowed("openai", {}, None, "https://api.openai.com/v1")
    require_allowed("apfel", {})


def test_resolver_refuses_remote_ollama_from_config():
    cfg = {"default_provider": "ollama", "providers": {"ollama": {"base_url": "http://192.168.1.9:11434"}}}
    with mock.patch.object(ai, "load_ai_config", return_value=cfg), \
            mock.patch.object(ai.sys.stdin, "isatty", return_value=False), \
            mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("SUDOLENS_LOCAL_ONLY", None)
        os.environ.pop("SUDOLENS_LLM_PROVIDER", None)
        with pytest.raises(RuntimeError, match="not on this Mac"):
            ai.AIAnalyzer()._resolve_active_provider()


def test_llm_ollama_refuses_remote_and_never_probes_it(monkeypatch):
    monkeypatch.delenv("SUDOLENS_LOCAL_ONLY", raising=False)
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://10.0.0.5:11434")
    monkeypatch.setattr(ai, "load_ai_config", lambda: {})
    with mock.patch.object(llm, "urlopen", side_effect=AssertionError("must not connect")):
        assert llm.OllamaProvider.available() is False
        with pytest.raises(RuntimeError, match="not on this Mac"):
            llm.OllamaProvider().complete_json("p", {})


def test_ollama_payload_is_masked(monkeypatch):
    monkeypatch.delenv("SUDOLENS_LOCAL_ONLY", raising=False)
    monkeypatch.setattr(ai, "load_ai_config", lambda: {})
    sent = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"message": {"content": "{}"}}).encode()

    def fake_urlopen(req, timeout=None):
        sent["body"] = req.data.decode()
        return Resp()

    provider = llm.OllamaProvider(base_url="http://localhost:11434")
    monkeypatch.setattr(provider, "_confirm_model_loaded", lambda: None)
    monkeypatch.setattr(llm, "urlopen", fake_urlopen)
    provider.complete_json("p", {"x": "contact me@example.com from 10.1.2.3"})
    assert "me@example.com" not in sent["body"] and "10.1.2.3" not in sent["body"]


def test_shell_payload_masks_rc_secrets_for_any_provider(tmp_path):
    rc = tmp_path / ".zshrc"
    fake = "gh" + "p_" + "abcdefghijklmnop1234"  # built at runtime so secret scanners do not flag the fixture
    content = f'export GITHUB_TOKEN="{fake}"\nexport API_KEY=abc123\nalias ll="ls -l"\nexport FOO=10.0.0.9\n'
    payload = sai._finding_payload(type("F", (), {})(), [rc], rc, content)
    shown = payload["file"]["content"]
    assert fake not in shown and "abc123" not in shown and "10.0.0.9" not in shown
    assert shown.count("\n") == content.count("\n") and 'alias ll="ls -l"' in shown


def test_replacement_with_mask_placeholder_is_rejected(tmp_path):
    rc = tmp_path / ".zshrc"
    rc.write_text("export API_KEY=abc\n")
    new, why = sai.apply_line_edit(rc.read_text(), sai.LineEdit(
        path=rc, start_line=1, end_line=1, replacement="export API_KEY=***\n", explanation="x",
        provider="p", confidence=0.5))
    assert new is None and "placeholder" in why
