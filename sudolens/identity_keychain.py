"""Keychain files and plaintext credential files, as metadata only.

Nothing here opens a keychain or reads an item: ``security list-keychains``,
``security default-keychain`` and ``security show-keychain-info`` report which
files are searched and their auto-lock settings without unlocking anything and
without printing a secret. ``security dump-keychain`` is never used because it
can raise unlock dialogs. Credential files are stat()ed, never read.
"""
from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional

from sudolens.identity_base import Context, Report, iso, mode_text

CREDENTIAL_FILES = (".netrc", ".git-credentials", ".aws/credentials", ".docker/config.json", ".npmrc", ".pgpass",
                    ".config/gh/hosts.yml")
SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"


def parse_keychain_list(text: str) -> List[str]:
    """Paths from ``security list-keychains`` / ``default-keychain`` output (one quoted path per line)."""
    return [m[1] for line in text.splitlines() if (m := re.match(r'^\s*"(.+)"\s*$', line))]


def parse_keychain_info(text: str) -> Dict[str, Any]:
    """``Keychain "x" lock-on-sleep timeout=300s`` / ``no-timeout`` / ``lock-on-sleep``."""
    timeout = re.search(r"timeout=(\d+)s", text)
    return dict(lock_on_sleep="lock-on-sleep" in text, lock_timeout_seconds=int(timeout[1]) if timeout else None,
                info_available=True)


_TOKEN = {
    # a credential entry, matched in memory only: the value is never kept or shown
    ".netrc": re.compile(r"(?im)\b(?:password|passwd|account)\s+\S+"),
    ".aws/credentials": re.compile(r"(?im)^\s*aws_secret_access_key\s*=\s*\S+"),
    ".docker/config.json": re.compile(r'"auth"\s*:\s*"[^"]+"|"identitytoken"\s*:\s*"[^"]+"|"registrytoken"\s*:\s*"[^"]+"'),
    ".npmrc": re.compile(r"(?im)^[^#;\n]*(?:_authToken|_auth|_password)\s*=\s*\S+"),
    ".config/gh/hosts.yml": re.compile(r"(?im)^\s*oauth_token\s*:\s*\S+"),
}


def holds_token(ctx: Context, rel: str, path: Path) -> Optional[bool]:
    """Whether a credential file has a token-looking entry. Read in memory, never kept or shown."""
    try:
        if ctx.stat(path).st_size > 256 * 1024:
            return None
        text = path.read_text(errors="replace")
    except OSError:
        return None
    pattern = _TOKEN.get(rel)
    if pattern is None:  # .git-credentials and .pgpass: every non-comment line is a credential
        return any(line.strip() and not line.lstrip().startswith("#") for line in text.splitlines())
    return bool(pattern.search(text))


def _stat_row(ctx: Context, path: Path) -> Dict[str, Any]:
    try:
        info = ctx.stat(path)
    except OSError:
        return dict(exists=False)
    return dict(exists=True, size=info.st_size, modified=iso(info.st_mtime), mode=mode_text(info.st_mode),
                _group_writable=bool(info.st_mode & 0o020), _world_writable=bool(info.st_mode & 0o002),
                _is_file=stat.S_ISREG(info.st_mode))


def collect_keychains(ctx: Context, report: Report) -> List[Dict[str, Any]]:
    code, out, _ = ctx.run(["/usr/bin/security", "list-keychains"], 10)
    if code != 0:
        report.unavailable("keychains", f"security list-keychains exited {code}",
                           "Run it from a logged-in user session (not over a bare ssh login).")
        return []
    searched = parse_keychain_list(out)
    code, out, _ = ctx.run(["/usr/bin/security", "default-keychain"], 10)
    found = parse_keychain_list(out) if code == 0 else []
    default = found[0] if found else ""
    report.available("keychains")
    paths = list(dict.fromkeys(searched + ([default] if default else []) + [SYSTEM_KEYCHAIN]))
    rows = []
    for raw in paths:
        path = Path(raw)
        local = ctx.at(raw) if not raw.startswith(str(ctx.home)) else path
        row: Dict[str, Any] = dict(path=ctx.shown(path), kind="keychain", name=path.name,
                                   domain="system" if raw.startswith(("/Library/", "/System/")) else "user",
                                   default=raw == default, in_search_list=raw in searched)
        row.update(_stat_row(ctx, local))
        if row["exists"]:
            code, out, err = ctx.run(["/usr/bin/security", "show-keychain-info", raw], 10)
            text = out + err  # the tool prints to stderr
            row.update(parse_keychain_info(text) if code == 0 and "Keychain" in text else {"info_available": False})
        rows.append(row)
    return rows


def collect_credential_files(ctx: Context) -> List[Dict[str, Any]]:
    rows = []
    for rel in CREDENTIAL_FILES:
        path = ctx.home / rel
        row = dict(path=ctx.shown(path), kind="credential-file", name=path.name, domain="user")
        row.update(_stat_row(ctx, path))
        if row["exists"]:
            row["holds_token"] = holds_token(ctx, rel, path)
            rows.append(row)
    return rows


def public_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in row.items() if not k.startswith("_")}


def audit_keychains(rows: List[Dict[str, Any]], credentials: List[Dict[str, Any]], report: Report) -> None:
    keychains = [r for r in rows if r["kind"] == "keychain"]
    if keychains and not any(r["default"] for r in keychains):
        report.finding("identity.keychain.no-default", "low", "No default keychain is set")
    for row in keychains:
        if row["in_search_list"] and not row["exists"]:
            report.finding("identity.keychain.missing", "low", f"{row['path']} is in the search list but missing",
                           subject=row["path"])
            continue
        if not row["exists"]:
            continue
        if row.get("_group_writable") or row.get("_world_writable"):
            report.finding("identity.keychain.writable", "high", f"{row['path']} is writable by group or others",
                           subject=row["path"], mode=row.get("mode"))
        if row["domain"] != "user":
            continue
        if row.get("info_available") is False:
            report.finding("identity.keychain.info-unavailable", "info",
                           f"Auto-lock settings of {row['name']} could not be read", subject=row["path"])
        elif row.get("info_available") and not row.get("lock_on_sleep") and not row.get("lock_timeout_seconds"):
            # the default login keychain ships with no timeout, so that is only worth a note
            report.finding("identity.keychain.no-autolock", "low" if row["default"] else "medium",
                           f"{row['name']} never locks itself",
                           subject=row["path"],
                           description="No idle timeout and no lock on sleep: it stays unlocked while you are logged in.",
                           recommendation="Keychain Access > Change Settings for Keychain: lock after idle and on sleep.")
        elif (row.get("lock_timeout_seconds") or 0) > 3600:
            report.finding("identity.keychain.long-timeout", "low",
                           f"{row['name']} stays unlocked for {row['lock_timeout_seconds'] // 60} minutes",
                           subject=row["path"])
    extras = [r for r in keychains if r["domain"] == "user" and r["in_search_list"] and not r["name"].startswith("login")]
    if extras:
        report.finding("identity.keychain.extra", "info",
                       f"{len(extras)} extra keychain(s) in the search list: {', '.join(r['name'] for r in extras)}")
    for row in credentials:
        if row.get("holds_token"):
            report.finding("identity.keychain.plaintext-credentials", "low",
                           f"Plaintext credentials stored in {row['path']}", subject=row["path"],
                           description="Tokens and passwords in plain files are readable by any process running as you.",
                           recommendation="Prefer the keychain or a credential helper.", mode=row.get("mode"))
        else:
            report.finding("identity.keychain.credential-file", "info",
                           f"Credential file present, no stored token found: {row['path']}", subject=row["path"],
                           mode=row.get("mode"))
