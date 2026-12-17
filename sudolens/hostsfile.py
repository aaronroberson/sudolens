"""The hosts file: read it, and edit only the block that sudolens manages.

``network hosts block`` adds ``0.0.0.0 <domain>`` lines between two marker
comments; ``network hosts reset`` removes that block. Lines outside the markers
are never touched. Reading needs no privilege; writing ``/etc/hosts`` goes
through ``sudolens.privilege.run_privileged``. Pure helpers here take and return
text so they can be tested without a real hosts file.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from sudolens import privilege, state

DEFAULT_PATH = "/etc/hosts"
BLOCK_ADDRESS = "0.0.0.0"
MARK_BEGIN = "# BEGIN sudolens managed block (network hosts block); remove with: sudolens network hosts reset"
MARK_END = "# END sudolens managed block"
_MARK_PREFIX_BEGIN = "# BEGIN sudolens managed block"
_MARK_PREFIX_END = "# END sudolens managed block"
# Legacy marker written by the tool's earlier name; still recognised so existing blocks stay removable.
_LEGACY_PREFIX_BEGIN = "# BEGIN msp managed block"
_LEGACY_PREFIX_END = "# END msp managed block"
_BEGIN_PREFIXES = (_MARK_PREFIX_BEGIN, _LEGACY_PREFIX_BEGIN)
_END_PREFIXES = (_MARK_PREFIX_END, _LEGACY_PREFIX_END)

RESERVED = {"localhost", "broadcasthost", "ip6-localhost", "ip6-loopback"}
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")


class HostsError(ValueError):
    """The hosts file or a requested domain cannot be handled safely."""


def validate_domain(value: str) -> str:
    """Lower-cased domain, or HostsError. Rejects IPs, wildcards, spaces and reserved names."""
    domain = (value or "").strip(" \t").lower().rstrip(".")
    if domain in RESERVED:
        raise HostsError(f"refusing to block reserved name: {value!r}")
    if len(domain) > 253 or not _DOMAIN.fullmatch(domain) or re.fullmatch(r"[\d.]+", domain):
        raise HostsError(f"not a valid domain name: {value!r}")
    return domain


def _block_bounds(lines: List[str]) -> Optional[Tuple[int, int]]:
    begins = [i for i, line in enumerate(lines) if line.strip().startswith(_BEGIN_PREFIXES)]
    ends = [i for i, line in enumerate(lines) if line.strip().startswith(_END_PREFIXES)]
    if not begins and not ends:
        return None
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise HostsError("the sudolens managed block markers are unbalanced; fix the hosts file by hand")
    return begins[0], ends[0]


def parse_hosts(text: str) -> List[Dict[str, Any]]:
    """Entries of a hosts file as HostRule dicts (comments and blank lines are skipped)."""
    lines = text.splitlines()
    try:
        bounds = _block_bounds(lines)
    except HostsError:
        bounds = None
    rules: List[Dict[str, Any]] = []
    for number, raw in enumerate(lines, start=1):
        body, _, comment = raw.partition("#")
        fields = body.split()
        if len(fields) < 2:
            continue
        index = number - 1
        rules.append({
            "address": fields[0],
            "hostnames": fields[1:],
            "line": number,
            "managed": bool(bounds and bounds[0] < index < bounds[1]),
            "comment": comment.strip(),
        })
    return rules


def managed_domains(text: str) -> List[str]:
    return sorted({name for rule in parse_hosts(text) if rule["managed"] for name in rule["hostnames"]})


def _replace_block(text: str, domains: List[str]) -> str:
    lines = text.splitlines()
    bounds = _block_bounds(lines)
    if bounds:
        lines = lines[:bounds[0]] + lines[bounds[1] + 1:]
    while lines and not lines[-1].strip():
        lines.pop()
    if domains:
        lines += ["", MARK_BEGIN, *(f"{BLOCK_ADDRESS} {d}" for d in sorted(set(domains))), MARK_END]
    return "\n".join(lines) + "\n"


def with_blocked(text: str, new_domains: List[str]) -> str:
    """``text`` with ``new_domains`` added to the managed block (created if absent)."""
    return _replace_block(text, managed_domains(text) + [validate_domain(d) for d in new_domains])


def without_block(text: str) -> str:
    """``text`` with the managed block removed. Other lines are kept as they are, but trailing blank lines
    and a missing final newline are normalised."""
    return _replace_block(text, [])


PRIVILEGED_PATHS = ("/etc/hosts", "/private/etc/hosts")

# Runs as root with fixed arguments: staged file, its sha256, destination. It copies the staged file
# into a root-owned temp file first, checks the hash of that copy, and only then installs it, so a
# same-user process cannot swap the staged file between the approval dialog and the install.
INSTALL_SCRIPT = (
    'set -e; [ "$3" = /etc/hosts ]; [ ! -L "$3" ]; [ -f "$1" ] && [ ! -L "$1" ]; t=$(/usr/bin/mktemp -t sudolens-hosts); '
    "trap '/bin/rm -f \"$t\"' EXIT; /bin/cat -- \"$1\" > \"$t\"; "
    'h=$(/usr/bin/shasum -a 256 < "$t"); h=${h%% *}; [ "$h" = "$2" ]; '
    '/usr/bin/install -S -m 644 -o root -g wheel "$t" "$3"'
)


def read_hosts(path: str = DEFAULT_PATH) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")


def canonical_path(path: str) -> str:
    """The path as it appears in gate targets: /etc/hosts for either spelling of it."""
    return DEFAULT_PATH if os.path.realpath(path) in PRIVILEGED_PATHS else os.path.realpath(path)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def install_argv(path: str, staged: Optional[str] = None, digest: str = "<sha256 of the new text>") -> List[str]:
    """The exact privileged command that replaces the hosts file (root:wheel, 0644)."""
    return ["/bin/sh", "-c", INSTALL_SCRIPT, "sudolens-hosts-install", staged or "<private staging file>", digest, path]


def needs_privilege(path: str) -> bool:
    return not os.access(path, os.W_OK)


def _private_backups() -> Path:
    backups = state.backups_dir()
    backups.mkdir(parents=True, exist_ok=True)
    backups.chmod(0o700)
    return backups


def _write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def list_backups() -> List[Path]:
    """Hosts backups, oldest first."""
    folder = state.backups_dir()
    return sorted((p for p in folder.glob("hosts-*") if p.is_file() and not p.is_symlink()), key=lambda p: p.name) if folder.is_dir() else []


def resolve_backup(name: Optional[str]) -> Path:
    """The named backup (a file name or path inside the backups dir) or the newest one."""
    backups = list_backups()
    if not name:
        if not backups:
            raise HostsError("no hosts backups exist yet")
        return backups[-1]
    candidate = Path(name)
    if not candidate.is_absolute():
        candidate = state.backups_dir() / name
    if candidate.is_symlink() or candidate.parent.resolve() != state.backups_dir().resolve() or not candidate.is_file() \
            or not candidate.name.startswith("hosts-"):
        raise HostsError(f"not a hosts backup in {state.backups_dir()}: {name}")
    return candidate


def write_hosts(
    path: str,
    new_text: str,
    *,
    runner: Optional[privilege.PrivilegedRunner] = None,
    control_id: str = "network.hosts",
) -> Tuple[bool, str]:
    """Back up ``path`` under the sudolens state dir, then replace it. Returns (ok, message)."""
    privileged = needs_privilege(path)
    if privileged and canonical_path(path) != DEFAULT_PATH:
        return False, f"{path} is not writable, and administrator rights are only used for {DEFAULT_PATH}"
    backups = _private_backups()
    backup = backups / f"hosts-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns()}-{os.getpid()}"
    try:
        _write_private(backup, read_hosts(path))
    except OSError as exc:
        return False, f"could not back up {path}: {exc}"
    if not privileged:
        try:
            Path(path).write_text(new_text, encoding="utf-8")
        except OSError as exc:
            return False, f"could not write {path}: {exc}"
        return True, f"wrote {path} (backup: {backup})"
    folder = Path(tempfile.mkdtemp(prefix="hosts-stage-", dir=backups))  # mode 0700
    staged = folder / "hosts.sudolens-new"
    try:
        _write_private(staged, new_text)
        code, out, err = privilege.run_privileged(
            install_argv(DEFAULT_PATH, str(staged), sha256_text(new_text)), control_id=control_id, runner=runner)
    except OSError as exc:
        return False, f"could not stage the new hosts file: {exc}"
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if code != 0:
        return False, (err or out).strip() or f"administrator command failed (exit {code})"
    return True, f"wrote {path} (backup: {backup})"
