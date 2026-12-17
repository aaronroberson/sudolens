"""Committed fixtures must be synthetic: no data from a real machine (see CONTRIBUTING.md).

Raw captures stay in the git-ignored tests/fixtures/cli/live/; scripts/capture_fixtures.py sanitizes
host names, user names, UUIDs, MACs and IPs, and this test catches what it cannot: leftovers and
third-party app inventories.
"""
from __future__ import annotations

import getpass
import re
import socket
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
FILES = sorted(p for p in FIXTURES.rglob("*") if p.is_file() and "live" not in p.relative_to(FIXTURES).parts)

HOME_OK = {"user", "alice", "bob", "carol", "me", "x", "test", "example", "someone", "Shared", "<redacted>"}
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IP_OK = re.compile(r"^(127\.|0\.|10\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|255\.|192\.168\.|169\.254\.|224\.|239\.)")
MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
UUID = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")
UUID_OK = re.compile(r"^(0{8}|1{8}|A{8}|F{8}|00010203)-", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+\.[A-Za-z.]+")
# Third-party products whose names once leaked from a real machine's app inventory.
INVENTORY = re.compile(
    r"backplanes|baseten|sleev|perplexity|hermes|memory-index|instavision|spotify|1password|figma|"
    r"futureproof|filesmagic|playad|evoto|tailscale|orbstack|zoom\.us|google chrome|claude|screenpipe|adobe",
    re.I,
)


def _lines(path: Path):
    return path.read_text(errors="replace").splitlines()


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(FIXTURES)))
def test_fixture_is_synthetic(path):
    text = path.read_text(errors="replace")
    rel = path.relative_to(FIXTURES)

    user, host = getpass.getuser(), socket.gethostname().split(".")[0]
    for secret, label in ((user, "user name"), (host, "host name")):
        if len(secret) > 3:
            assert not re.search(re.escape(secret), text, re.I), f"{rel}: contains this machine's {label}"

    for match in re.finditer(r"/Users/([A-Za-z0-9._<>-]+?)(?=[/<\"\s\\]|$)", text):
        assert match.group(1) in HOME_OK, f"{rel}: real-looking home folder {match.group(0)!r}"
    for ip in IPV4.findall(text):
        assert IP_OK.match(ip), f"{rel}: IPv4 outside documentation or private ranges: {ip}"
    for mac in MAC.findall(text):
        assert set(mac.replace(":", "")) == {"0"}, f"{rel}: MAC address {mac}"
    for uuid in UUID.findall(text):
        assert UUID_OK.match(uuid) or uuid.upper().startswith("00000000-"), f"{rel}: non-synthetic UUID {uuid}"
    for email in EMAIL.findall(text):
        assert email.endswith(("@example.com", "@example.org", "@users.noreply.github.com")) or "@" not in email or ".xpc" in email, \
            f"{rel}: email address {email}"
    leaked = INVENTORY.search(text)
    assert not leaked, f"{rel}: real application name {leaked.group(0)!r}; use an Example name"


def test_fixtures_were_found():
    assert len(FILES) > 50
