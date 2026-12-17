"""Ownership, mode, ACL and world-writable checks on sensitive paths.

This is the one implementation. ``sudolens identity permissions`` reports it and the
scanner's permission checks (``sudolens/scanner.py``) call ``scan_checks`` here, so
the two can never disagree. Read-only: nothing here changes a mode or an owner.
``fix`` strings are advice for the person reading, never run by this module.
"""
from __future__ import annotations

import re
import shlex
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sudolens.identity_base import Context, Report, mode_text

ACL_ENTRY = re.compile(r"^\s*\d+:\s*(.+?)\s*$")
# ACL permissions that let a non-owner change what is stored there.
ACL_WRITE_WORDS = {"write", "append", "delete", "add_file", "add_subdirectory", "writeattr", "writeextattr",
                   "writesecurity", "chown", "delete_child"}


@dataclass(frozen=True)
class Spec:
    """One path that should stay private, and the rule it is held to."""

    path: str            # absolute for system paths, relative to home for user paths
    label: str
    scope: str           # system | user
    expected: int        # the mode it should not exceed
    policy: str          # private: no group/other access; no-write: no group/other write only
    owner: str           # root | user
    scan: bool = True    # also checked by the scanner (the original, shorter list)
    fixable: bool = True


SYSTEM_SPECS: Tuple[Spec, ...] = (
    Spec("/etc/passwd", "Account database", "system", 0o644, "no-write", "root", fixable=False),
    Spec("/etc/sudoers", "Sudo policy", "system", 0o440, "no-write", "root", fixable=False),
    Spec("/etc/shadow", "Password hashes (not used on macOS)", "system", 0o600, "no-write", "root", fixable=False),
    Spec("/etc/master.passwd", "BSD password file", "system", 0o600, "no-write", "root", scan=False, fixable=False),
    Spec("/etc/sudoers.d", "Sudo policy drop-ins", "system", 0o755, "no-write", "root", scan=False, fixable=False),
    Spec("/etc/ssh/sshd_config", "SSH server configuration", "system", 0o644, "no-write", "root", scan=False,
         fixable=False),
    Spec("/Users", "Home folders directory", "system", 0o755, "no-write", "root", scan=False, fixable=False),
)

USER_SPECS: Tuple[Spec, ...] = (
    Spec(".ssh", "SSH config directory", "user", 0o700, "private", "user"),
    Spec(".ssh/id_rsa", "SSH private key", "user", 0o600, "private", "user"),
    Spec(".ssh/id_ed25519", "SSH private key", "user", 0o600, "private", "user"),
    Spec(".ssh/id_dsa", "SSH private key", "user", 0o600, "private", "user"),
    Spec(".ssh/id_ecdsa", "SSH private key", "user", 0o600, "private", "user"),
    Spec(".gnupg", "GPG keyring", "user", 0o700, "private", "user"),
    Spec(".aws", "AWS credentials", "user", 0o700, "private", "user"),
    Spec(".netrc", "Network credentials", "user", 0o600, "private", "user"),
    Spec(".kube/config", "Kubernetes credentials", "user", 0o600, "private", "user"),
    Spec(".zsh_history", "Shell history", "user", 0o600, "private", "user"),
    # audit-only additions (the scanner keeps its original, shorter list)
    Spec(".ssh/authorized_keys", "SSH authorized keys", "user", 0o600, "no-write", "user", scan=False),
    Spec(".ssh/config", "SSH client configuration", "user", 0o600, "no-write", "user", scan=False),
    Spec(".git-credentials", "Stored git credentials", "user", 0o600, "private", "user", scan=False),
    Spec(".npmrc", "npm registry tokens", "user", 0o600, "private", "user", scan=False),
    Spec(".pgpass", "PostgreSQL passwords", "user", 0o600, "private", "user", scan=False),
)

SKIP_HOMES = {"Shared", ".localized", "Guest", "Deleted Users"}



def _shell_word(shown: str) -> str:
    """A path as one shell word. A leading ``~/`` stays unquoted so it still expands when pasted."""
    if shown.startswith("~/"):
        return "~/" + shlex.quote(shown[2:])
    return shlex.quote(shown)

def parse_acl(text: str) -> List[str]:
    """ACL entries from ``ls -led`` output (the lines after the first), e.g. ``group:everyone deny delete``."""
    entries = []
    for line in text.splitlines()[1:]:
        match = ACL_ENTRY.match(line)
        if match:
            entries.append(match[1])
    return entries


def acl_grants_write(entry: str, owner: str = "") -> bool:
    """True for an ``allow`` entry that includes a write-like permission, unless it is the owner's own."""
    parts = entry.split()
    if "allow" not in parts or parts.index("allow") + 1 >= len(parts):
        return False
    if owner and parts[0] == f"user:{owner}":
        return False
    return bool(set(parts[parts.index("allow") + 1].split(",")) & ACL_WRITE_WORDS)


def _expected_text(spec: Spec) -> str:
    return mode_text(spec.expected)


def evaluate(spec: Spec, ctx: Context, *, with_acl: bool = True, base: Optional[Path] = None) -> Dict[str, Any]:
    """Check one spec against the filesystem and return a PathPermission-shaped dict."""
    path = base if base is not None else (ctx.at(spec.path) if spec.scope == "system" else ctx.home / spec.path)
    row: Dict[str, Any] = dict(path=ctx.shown(path), label=spec.label, scope=spec.scope, present=False,
                               kind="missing", status="missing", expected_mode=_expected_text(spec))
    try:
        info = ctx.lstat(path)
    except FileNotFoundError:
        return row
    except OSError as exc:
        row.update(kind="unavailable", status="unavailable", issues=[exc.strerror or "cannot read"])
        return row
    symlink = stat.S_ISLNK(info.st_mode)
    if symlink:
        try:
            info = ctx.stat(path)
        except OSError:
            row.update(present=True, kind="symlink", status="unavailable", issues=["dangling symlink"])
            return row
    mode = stat.S_IMODE(info.st_mode)
    kind = "symlink" if symlink else "dir" if stat.S_ISDIR(info.st_mode) else "file" if stat.S_ISREG(info.st_mode) else "other"
    owner, group = ctx.owner_name(info.st_uid), ctx.group_name(info.st_gid)
    world_w, group_w = bool(mode & 0o002), bool(mode & 0o020)
    # a sticky directory (/tmp style) and device nodes (/dev/null) are meant to be world-writable
    expected_open = kind in {"other"} or (kind == "dir" and bool(mode & 0o1000))
    flag_world = world_w and not expected_open
    issues: List[str] = []
    severity = ""
    fix = ""
    fix_mode: Optional[int] = None

    def raise_to(level: str) -> None:
        nonlocal severity
        order = ("info", "low", "medium", "high", "critical")
        if not severity or order.index(level) > order.index(severity):
            severity = level

    if flag_world:
        issues.append(f"world-writable (mode {mode_text(mode)})")
        raise_to("high")
    elif spec.policy == "private" and mode & 0o077:
        issues.append(f"readable by group/others (mode {mode_text(mode)}, expected {_expected_text(spec)})")
        raise_to("medium")
    elif group_w and spec.policy == "no-write" and not expected_open:
        issues.append(f"group-writable (mode {mode_text(mode)})")
        raise_to("medium")
    if issues and spec.fixable:
        # only ever remove access: clear the bits the policy forbids, keep the rest as it is
        narrowed = mode & ~(0o077 if spec.policy == "private" else 0o022)
        fix_mode = narrowed
        fix = f"chmod {narrowed:o} {_shell_word(ctx.shown(path))}"
    root_owned = info.st_uid == 0
    if spec.owner == "root" and not root_owned:
        issues.append(f"owned by {owner}, not root")
        raise_to("high")
    elif spec.owner == "user":
        # "yours" means the owner of the home folder (not $USER, which `sudo` changes)
        try:
            home_uid = ctx.stat(ctx.home).st_uid
        except OSError:
            home_uid = ctx.uid
        if info.st_uid not in (home_uid, 0):
            issues.append(f"owned by {owner}, not the home folder's owner {ctx.owner_name(home_uid)}")
            raise_to("high")
    acl: List[str] = []
    if with_acl:
        # -q prints unusual characters in a name as "?", so a file name cannot fake an ACL line
        code, out, _ = ctx.run(["/bin/ls", "-ledq", "--", str(path)])
        if code == 0:
            acl = parse_acl(out)
            if any(acl_grants_write(entry, owner) for entry in acl):
                issues.append("an ACL entry grants write access")
                raise_to("medium")
    row.update(_abs=str(path), present=True, kind=kind, owner=owner, group=group, mode=mode_text(mode), world_writable=world_w,
               group_writable=group_w, acl=acl, acl_checked=with_acl, issues=issues, fix=fix, _fix_mode=fix_mode,
               status="finding" if issues else "ok", severity=severity or None)
    return row


def home_specs(ctx: Context) -> List[Tuple[Spec, Path]]:
    """One spec per folder under /Users: other accounts' homes must not be world-writable."""
    users = ctx.at("/Users")
    try:
        names = sorted(p.name for p in users.iterdir() if p.is_dir() and p.name not in SKIP_HOMES
                       and not p.name.startswith("."))
    except OSError:
        return []
    return [(Spec(f"/Users/{name}", "Home folder", "system", 0o755, "no-write", "any", scan=False,
                  fixable=True), users / name) for name in names]


def collect(ctx: Context, report: Report, *, with_acl: bool = True) -> List[Dict[str, Any]]:
    """Every sensitive path: system files, the user's credentials, and each home folder."""
    rows = [evaluate(s, ctx, with_acl=with_acl) for s in SYSTEM_SPECS]
    rows += [evaluate(s, ctx, with_acl=with_acl) for s in USER_SPECS]
    for spec, path in home_specs(ctx):
        row = evaluate(spec, ctx, with_acl=with_acl, base=path)
        row["scope"] = "home"
        rows.append(row)
    report.available("permissions")
    unreadable = [r["path"] for r in rows if r["status"] == "unavailable"]
    if unreadable:
        report.partial("permissions", f"could not read {len(unreadable)} path(s): {', '.join(unreadable[:3])}",
                       "Grant Full Disk Access to the terminal or review those paths as an administrator.")
    return rows


def findings(rows: Sequence[Dict[str, Any]], report: Report) -> None:
    for row in rows:
        if row["status"] != "finding":
            continue
        report.finding(
            "identity.permissions." + ("world-writable" if row["world_writable"] else "over-permissive"),
            row["severity"] or "medium", f"{row['label']} {row['path']}: {'; '.join(row['issues'])}", subject=row["path"],
            description=f"{row['path']} ({row['label']}) is {row['mode']} owned by {row['owner']}:{row['group']}.",
            recommendation=row["fix"] and f"Tighten it with: {row['fix']}" or "Review who owns it and who can write it.",
            path=row["path"], mode=row["mode"], owner=row["owner"], acl=row["acl"])


# --------------------------------------------------------------- scanner adapter

def scan_checks(home: Path, ctx: Optional[Context] = None) -> Tuple[List[Dict[str, str]], List[Dict[str, Any]]]:
    """The scanner's permission checks, from the shared evaluation.

    Returns ``(findings, checks)`` in the scanner's shapes: findings are
    ``{severity, category, item, description, recommendation}`` and checks are
    the canonical permission entries (``domain``/``name``/``status``/``title``/
    ``detail``/``fixable``/``fix_cmd``) the scan bundle stores.
    """
    ctx = ctx or Context(home=home)
    out_findings: List[Dict[str, str]] = []
    checks: List[Dict[str, Any]] = []

    def entry(name, status, title, detail, fixable=False, fix_cmd=""):
        checks.append({"domain": "permissions", "name": name, "status": status, "title": title,
                       "detail": detail, "fixable": fixable, "fix_cmd": fix_cmd})

    for spec in [s for s in SYSTEM_SPECS if s.scan] + [s for s in USER_SPECS if s.scan]:
        row = evaluate(spec, ctx, with_acl=False)
        shown = row["path"]
        name = f"Protected: {shown}"
        if row["status"] == "missing":
            if spec.scope == "user":
                entry(name, "n/a", name, f"{spec.label} not present — skipped")
            continue
        if row["status"] == "unavailable":
            entry(name, "n/a", name, f"{spec.label} could not be read — skipped")
            continue
        if row["status"] == "ok":
            entry(name, "ok", name, f"mode {row['mode']}" if spec.scope == "system" else
                  f"{spec.label} — mode {row['mode']} OK")
            continue
        severity = row["severity"] or "medium"
        issue = "; ".join(row["issues"])
        fix = row["fix"].replace(shown, row["_abs"], 1) if row["fix"] else ""
        out_findings.append({
            "severity": severity, "category": "Permissions",
            "item": ("World-writable: " if row["world_writable"] else "Over-permissive: ") + shown,
            "description": f"{spec.label} at {shown}: {issue}.",
            "recommendation": f"Fix permissions with: {fix}" if fix else "Review ownership and permissions of this path.",
        })
        entry(name, severity, f"{shown}: {issue}", f"{spec.label}: expected {row['expected_mode']}, found "
              f"{row['mode']} — fix with {fix}" if fix else f"{spec.label}: {issue}", bool(fix), fix)
    return out_findings, checks


def public_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in row.items() if not k.startswith("_")}
