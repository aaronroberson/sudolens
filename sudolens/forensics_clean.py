#!/usr/bin/env python3
"""Typed, previewed cleanup of forensic artifacts (``sudolens forensics remove artifacts``).

Cleanup is destructive, so the work is split into steps that cannot be skipped:

1. ``validate_target`` refuses protected locations before anything is read.
2. ``plan_cleanup`` walks the volume and returns typed candidates. It never
   changes anything; this is the dry-run preview and the default. Candidates are
   matched by content (AppleDouble and .DS_Store headers), not by name alone.
3. ``apply_cleanup`` acts on a plan only. Every candidate is re-checked
   immediately before it is touched: still the same kind of artifact, not a
   symlink, still inside the target, still old enough. Items go to the Trash
   unless permanent removal was asked for; every action is appended to a ledger
   so a trashed item can be put back by hand.

Nothing here prompts or elevates. The CLI layer (``sudolens/forensics.py``) owns
the confirmation: ``--apply``, a ``--confirm`` that repeats the exact target,
and the approval gate, whose token is bound to the plan hash.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from sudolens import state

ARTIFACT_TYPES: Tuple[str, ...] = ("appledouble", "ds-store", "spotlight", "xattr", "quarantine")
# What a bare `forensics clean PATH` previews: the stray metadata files that external
# drives accumulate. Spotlight stores and extended attributes are opt-in.
DEFAULT_TYPES: Tuple[str, ...] = ("appledouble", "ds-store")

SPOTLIGHT_STORE = ".Spotlight-V100"
# Index and bookkeeping folders: never searched for stray files.
_NOT_WALKED = frozenset({".Spotlight-V100", ".fseventsd", ".Trashes"})

# `--type xattr` strips download bookkeeping only. `com.apple.provenance` is not
# listed: macOS protects it and a removal attempt does nothing useful.
XATTR_STRIP: Tuple[str, ...] = (
    "com.apple.lastuseddate#PS",
    "com.apple.metadata:kMDItemWhereFroms",
    "com.apple.metadata:kMDItemDownloadedDate",
)
# `--type quarantine` is its own opt-in: removing this attribute disables Gatekeeper's
# first-launch check for the file, so it is never part of a broader type.
QUARANTINE_XATTRS: Tuple[str, ...] = ("com.apple.quarantine",)
QUARANTINE_WARNING = (
    "WARNING: removes the quarantine flag, so macOS will not run its first-launch "
    "Gatekeeper check on these files"
)
STRIPPABLE_XATTRS: Tuple[str, ...] = XATTR_STRIP + QUARANTINE_XATTRS
_XATTRS_BY_KIND: Dict[str, Tuple[str, ...]] = {"xattr": XATTR_STRIP, "quarantine": QUARANTINE_XATTRS}

APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"
DS_STORE_MAGIC = b"Bud1"  # bytes 4..8 of a .DS_Store file

# Refused as a target even when they exist. Compared by file identity (so letter case
# and firmlinks such as /System/Volumes/Data cannot get around the list) and by
# case-folded path.
PROTECTED_ROOTS: Tuple[str, ...] = (
    "/", "/System", "/usr", "/Users", "/bin", "/sbin", "/etc", "/var", "/tmp", "/private",
    "/Library", "/Applications", "/opt", "/cores", "/dev", "/Volumes", "/Network", "/home",
    "/private/var/folders", "/private/var/root", "/System/Volumes/Data",
)
# Refused along with everything below them. /private/var/folders is deliberately a
# root only: per-user temporary folders live a few levels deeper.
PROTECTED_TREES: Tuple[str, ...] = (
    "/System", "/usr", "/bin", "/sbin", "/etc", "/dev", "/Library", "/Applications",
    "/private/etc", "/private/var/db", "/private/var/root",
)


def ledger_file() -> Path:
    """Append-only record of every cleanup action (where a trashed item went)."""
    return state.state_dir() / "forensics_clean_ledger.jsonl"


# ------------------------------------------------------------------ safety checks


def _realpath(path: Any) -> str:
    return os.path.realpath(os.path.expanduser(str(path)))


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _identity(path: str) -> Optional[Tuple[int, int]]:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _chain(path: str) -> List[str]:
    """``path`` and every ancestor up to ``/``."""
    chain = [path]
    while os.path.dirname(chain[-1]) != chain[-1]:
        chain.append(os.path.dirname(chain[-1]))
    return chain


def protected_reason(resolved: str) -> Optional[str]:
    """Why a resolved path may never be a cleanup target, or None when it may.

    APFS is case-insensitive and firmlinks make one directory reachable by several
    paths, so paths are compared by device and inode as well as by case-folded name.
    """
    folded = resolved.casefold()
    own = _identity(resolved)
    parent = _identity(os.path.dirname(resolved)) if resolved != os.sep else None

    home_chain = _chain(_realpath(Path.home()))
    root_ids = {i for i in (_identity(p) for p in (*PROTECTED_ROOTS, *home_chain)) if i}
    root_names = {_realpath(p).casefold() for p in (*PROTECTED_ROOTS, *home_chain)}
    if own in root_ids or folded in root_names:
        if folded == home_chain[0].casefold() or (own is not None and own == _identity(home_chain[0])):
            return "the home folder itself is protected; name a folder inside it"
        return f"{resolved} is a protected system location"

    tree_ids = {i for i in (_identity(p) for p in PROTECTED_TREES) if i}
    tree_names = [_realpath(p).casefold() for p in PROTECTED_TREES]
    for ancestor in _chain(resolved):
        if _identity(ancestor) in tree_ids or any(_under(ancestor.casefold(), t) for t in tree_names):
            return f"{resolved} is inside a protected system location"

    for users in ("/Users", "/home"):
        if parent is not None and parent == _identity(users):
            return f"{resolved} is a user home folder; name a folder inside it"
    return None


def validate_target(path: Any) -> Tuple[Optional[str], Optional[str]]:
    """Resolve a cleanup target. Returns ``(resolved, None)`` or ``(None, reason)``."""
    raw = str(path or "").strip()
    if not raw:
        return None, "no target path given"
    resolved = _realpath(raw)
    reason = protected_reason(resolved)
    if reason:
        return None, f"refusing to clean: {reason}"
    if not os.path.exists(resolved):
        return None, f"target {raw} does not exist (is the volume mounted?)"
    if not os.path.isdir(resolved):
        return None, f"target {raw} is not a directory"
    return resolved, None


def confirmation_matches(confirm: Optional[str], target_arg: str, resolved: str) -> bool:
    """True when ``--confirm`` repeats the target exactly (as typed or fully resolved)."""
    if not confirm:
        return False
    given = os.path.normpath(confirm)
    return given in {os.path.normpath(target_arg), os.path.normpath(resolved)}


def is_inside(volume: str, path: str) -> bool:
    """True when ``path`` is a real (non-symlink) entry that stays inside ``volume``."""
    if os.path.islink(path):
        return False
    parent = _realpath(os.path.dirname(path))
    return _under(parent, volume) and os.path.exists(path)


def is_mount_point(path: str) -> bool:
    """True when ``path`` is the root of a mounted filesystem (replaceable in tests)."""
    return os.path.ismount(path)


# --------------------------------------------------------------- content matching


def _read_head(path: str, count: int = 8) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(count)
    except OSError:
        return b""


def is_appledouble_file(path: str) -> bool:
    return _read_head(path, 4) == APPLEDOUBLE_MAGIC


def is_ds_store_file(path: str) -> bool:
    return _read_head(path, 8)[4:8] == DS_STORE_MAGIC


def _is_regular(path: str) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


# --------------------------------------------------------------------- discovery


def list_xattrs(volume: str) -> Tuple[Dict[str, List[str]], List[str]]:
    """Extended attribute names per path under ``volume`` (one ``xattr -r`` pass).

    Returns ``(names by path, problems)``. Only attributes in ``STRIPPABLE_XATTRS``
    are kept; unreadable entries are reported, not guessed at.
    """
    found: Dict[str, List[str]] = {}
    xattr = shutil.which("xattr")
    if not xattr:
        return found, ["xattr is not available on this system"]
    try:
        proc = subprocess.run([xattr, "-r", "-s", volume], capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return found, [f"xattr failed: {exc}"]
    problems = [line.strip() for line in proc.stderr.splitlines() if line.strip()]
    for line in proc.stdout.splitlines():
        path, sep, name = line.rpartition(": ")
        if sep and name in STRIPPABLE_XATTRS:
            found.setdefault(path, []).append(name)
    return found, problems


def remove_xattr(path: str, name: str) -> Tuple[bool, str]:
    """Remove one attribute; ``-s`` acts on a symlink itself instead of following it."""
    xattr = shutil.which("xattr")
    if not xattr:
        return False, "xattr is not available on this system"
    try:
        proc = subprocess.run([xattr, "-s", "-d", name, path], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, proc.stderr.strip()


def _tree_size(path: str) -> int:
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _age_days(path: str, now: float) -> Optional[float]:
    try:
        return round(max(0.0, now - os.lstat(path).st_mtime) / 86400.0, 2)
    except OSError:
        return None


def _size(path: str) -> int:
    try:
        return os.lstat(path).st_size
    except OSError:
        return 0


def plan_cleanup(
    volume: str,
    types: Sequence[str] = DEFAULT_TYPES,
    older_than_days: Optional[int] = None,
    *,
    disposal: str = "trash",
    now: Optional[float] = None,
    xattr_lister: Optional[Callable[[str], Tuple[Dict[str, List[str]], List[str]]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Find the artifacts of the requested ``types`` under a validated ``volume``.

    Read-only. Returns ``(candidates, access_errors)``. Symlinks are never
    candidates and are never followed. Files match by content, and a Spotlight
    store counts only at the root of a mounted volume.
    """
    now = time.time() if now is None else now
    wanted = set(types)
    action = "trash" if disposal == "trash" else "delete"
    candidates: List[Dict[str, Any]] = []
    access_errors: List[Dict[str, str]] = []

    def too_new(path: str) -> bool:
        if older_than_days is None:
            return False
        age = _age_days(path, now)
        return age is None or age < older_than_days

    def add(path: str, kind: str, reason: str, *, size: int, act: str, names: Optional[List[str]] = None) -> None:
        if too_new(path):
            return
        candidates.append({
            "path": path, "kind": kind, "reason": reason, "size_bytes": size,
            "age_days": _age_days(path, now), "action": act,
            "xattr_names": names or [], "reversible": act == "trash",
        })

    def on_error(exc: OSError) -> None:
        kind = "permission-denied" if isinstance(exc, PermissionError) else "unreadable"
        message = (
            "permission denied; Full Disk Access may be required for this volume or folder"
            if kind == "permission-denied" else str(exc)
        )
        access_errors.append({"source": str(exc.filename or volume), "kind": kind, "message": message})

    spotlight_ok = "spotlight" in wanted
    if spotlight_ok and not is_mount_point(volume):
        spotlight_ok = False
        access_errors.append({
            "source": volume, "kind": "not-a-mount-point",
            "message": "Spotlight stores are only cleaned at the root of a mounted volume; this folder is not one",
        })

    for root, dirs, files in os.walk(volume, followlinks=False, onerror=on_error):
        if spotlight_ok and root == volume and SPOTLIGHT_STORE in dirs:
            store = os.path.join(root, SPOTLIGHT_STORE)
            if not os.path.islink(store):
                add(store, "spotlight", "Spotlight index store; macOS rebuilds it on demand",
                    size=_tree_size(store), act=action)
        dirs[:] = sorted(d for d in dirs if d not in _NOT_WALKED and not os.path.islink(os.path.join(root, d)))
        for name in sorted(files):
            path = os.path.join(root, name)
            if not _is_regular(path):
                continue
            if "appledouble" in wanted and name.startswith("._") and len(name) > 2:
                if not os.path.lexists(os.path.join(root, name[2:])) and is_appledouble_file(path):
                    add(path, "appledouble", "AppleDouble sidecar whose data file is missing",
                        size=_size(path), act=action)
            elif "ds-store" in wanted and name == ".DS_Store" and is_ds_store_file(path):
                add(path, "ds-store", "Finder folder-view cache", size=_size(path), act=action)

    wanted_xattr_kinds = [k for k in ("xattr", "quarantine") if k in wanted]
    if wanted_xattr_kinds:
        by_path, problems = (xattr_lister or list_xattrs)(volume)
        for problem in problems:
            access_errors.append({"source": volume, "kind": "xattr", "message": problem})
        for path, names in sorted(by_path.items()):
            parts = Path(path).relative_to(volume).parts if _under(path, volume) else ()
            if not parts or any(part in _NOT_WALKED for part in parts) or os.path.islink(path):
                continue
            for kind in wanted_xattr_kinds:
                mine = sorted(n for n in names if n in _XATTRS_BY_KIND[kind])
                if not mine:
                    continue
                reason = "Provenance or download markers: " + ", ".join(mine)
                if kind == "quarantine":
                    reason = QUARANTINE_WARNING + ": " + ", ".join(mine)
                add(path, kind, reason, size=0, act="strip-xattr", names=mine)
    return candidates, access_errors


# ------------------------------------------------------------------- plan binding


def plan_hash(volume: str, candidates: Iterable[Dict[str, Any]], disposal: str = "trash") -> str:
    """Short digest of exactly what a plan would do; an approval is bound to it."""
    digest = hashlib.sha256()
    digest.update(f"{volume}\0{disposal}\n".encode("utf-8", "surrogateescape"))
    for item in sorted(candidates, key=lambda c: (c["path"], c["kind"])):
        line = f"{item['kind']}\0{item['path']}\0{item['action']}\0{','.join(sorted(item.get('xattr_names', [])))}\n"
        digest.update(line.encode("utf-8", "surrogateescape"))
    return digest.hexdigest()[:16]


def gate_target(volume: str, plan: str) -> str:
    """The approval target for applying ``plan`` to ``volume``."""
    return f"forensics clean {volume} plan:{plan}"


def preview_lines(candidates: Sequence[Dict[str, Any]], limit: int = 40) -> List[str]:
    """Human-readable plan, for a confirmation dialog or a terminal."""
    lines = []
    for item in candidates[:limit]:
        extra = f" [{', '.join(item['xattr_names'])}]" if item.get("xattr_names") else ""
        lines.append(f"[{item['kind']}] {item['path']}{extra}")
    if len(candidates) > limit:
        lines.append(f"... and {len(candidates) - limit} more")
    if any(c["kind"] == "quarantine" for c in candidates):
        lines.append(QUARANTINE_WARNING + ".")
    return lines


# --------------------------------------------------------------------- execution


def trash_dir_for(path: str) -> Path:
    """Trash folder on the same filesystem as ``path`` (so a move never copies data).

    The home Trash for volumes that share the home filesystem, otherwise the
    volume's own ``.Trashes/<uid>``.
    """
    home_trash = Path.home() / ".Trash"
    try:
        if os.stat(path).st_dev == os.stat(Path.home()).st_dev:
            return home_trash
    except OSError:
        pass
    mount = _realpath(path)
    while not os.path.ismount(mount) and mount != os.path.dirname(mount):
        mount = os.path.dirname(mount)
    return Path(mount) / ".Trashes" / str(os.getuid())


def _free_name(directory: Path, name: str) -> Path:
    candidate = directory / name
    if not os.path.lexists(candidate):
        return candidate
    stamp = datetime.datetime.now().strftime("%H.%M.%S")
    base, ext = os.path.splitext(name)
    for index in range(1, 1000):
        alt = directory / f"{base} {stamp}{f' {index}' if index > 1 else ''}{ext}"
        if not os.path.lexists(alt):
            return alt
    return directory / f"{name} {time.time_ns()}"


def ledger_writable() -> Tuple[bool, str]:
    """Whether the cleanup ledger can be appended to (checked before any change)."""
    try:
        path = ledger_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8"):
            pass
    except OSError as exc:
        return False, str(exc.strerror or exc)
    return True, ""


def _log(entry: Dict[str, Any]) -> Tuple[bool, str]:
    """Append to the ledger. Returns (written, reason); a failure is reported, never hidden."""
    try:
        path = ledger_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        entry["at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError as exc:
        return False, str(exc.strerror or exc)
    return True, ""


def recheck(
    volume: str,
    item: Dict[str, Any],
    *,
    older_than_days: Optional[int] = None,
    now: Optional[float] = None,
) -> Optional[str]:
    """Why a candidate may no longer be acted on, or None when it still matches.

    The plan can be stale or tampered with: confirm the kind, the content and the
    location again immediately before anything is touched.
    """
    path, kind = item.get("path", ""), item.get("kind", "")
    if kind not in ARTIFACT_TYPES:
        return f"unknown artifact type {kind!r}"
    if not isinstance(path, str) or not is_inside(volume, path):
        return "no longer a regular entry inside the target"
    name = os.path.basename(path)
    if older_than_days is not None:
        age = _age_days(path, time.time() if now is None else now)
        if age is None or age < older_than_days:
            return f"newer than {older_than_days} day(s) now"
    action = item.get("action")
    if kind in _XATTRS_BY_KIND:
        if action != "strip-xattr":
            return "an attribute candidate can only strip attributes"
    elif action not in ("trash", "delete"):
        return "a file candidate can only be trashed or deleted"
    if kind == "appledouble":
        if not (name.startswith("._") and len(name) > 2 and _is_regular(path)):
            return "no longer a sidecar file"
        if os.path.lexists(os.path.join(os.path.dirname(path), name[2:])):
            return "its data file exists now, so it is not orphaned"
        if not is_appledouble_file(path):
            return "contents are not an AppleDouble file"
    elif kind == "ds-store":
        if name != ".DS_Store" or not _is_regular(path):
            return "no longer a regular .DS_Store file"
        if not is_ds_store_file(path):
            return "contents are not a .DS_Store file"
    elif kind == "spotlight":
        if name != SPOTLIGHT_STORE or os.path.dirname(path) != volume:
            return "not the Spotlight store at the volume root"
        if os.path.islink(path) or not os.path.isdir(path):
            return "not a Spotlight store folder"
        if not is_mount_point(volume):
            return "the target is not a mounted volume root"
    else:
        allowed = _XATTRS_BY_KIND[kind]
        if any(n not in allowed for n in item.get("xattr_names", [])) or not item.get("xattr_names"):
            return "attribute list is not allowed for this artifact type"
    return None


def apply_cleanup(
    volume: str,
    candidates: Iterable[Dict[str, Any]],
    *,
    disposal: str = "trash",
    trash_dir: Optional[Path] = None,
    xattr_remover: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    older_than_days: Optional[int] = None,
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Act on a plan. Returns one outcome per candidate, in order.

    Each outcome has ``ledger_written``; False means the action happened but could
    not be recorded (the outcome message says where the item went).
    """
    outcomes: List[Dict[str, Any]] = []
    trash: Optional[Path] = None
    for item in candidates:
        path, kind = item.get("path", ""), item.get("kind", "")
        out: Dict[str, Any] = {"path": path, "kind": kind, "status": "failed", "destination": None,
                               "message": "", "ledger_written": True}
        outcomes.append(out)
        problem = recheck(volume, item, older_than_days=older_than_days, now=now)
        if problem:
            out.update(status="skipped", message=problem)
            continue
        try:
            if item["action"] == "strip-xattr":
                failures = []
                for name in item.get("xattr_names", []):
                    ok, message = (xattr_remover or remove_xattr)(path, name)
                    if not ok:
                        failures.append(f"{name}: {message or 'failed'}")
                if failures:
                    out["message"] = "; ".join(failures)
                else:
                    out.update(status="stripped", message="removed " + ", ".join(item.get("xattr_names", [])))
            elif disposal == "permanent":
                if kind == "spotlight":
                    shutil.rmtree(path)  # only ever a verified Spotlight store folder
                else:
                    os.unlink(path)
                out.update(status="deleted", message="removed permanently")
            else:
                if trash is None:
                    trash = Path(trash_dir) if trash_dir else trash_dir_for(volume)
                    trash.mkdir(parents=True, exist_ok=True)
                destination = _free_name(trash, os.path.basename(path))
                os.rename(path, destination)
                out.update(status="trashed", destination=str(destination), message="moved to the Trash")
        except PermissionError as exc:
            out["message"] = (f"permission denied ({exc.strerror or exc}); "
                              "the Trash may need Full Disk Access, or rerun with --permanent")
        except OSError as exc:
            out["message"] = str(exc.strerror or exc)
        written, why = _log({"volume": volume, "path": path, "kind": kind, "status": out["status"],
                             "destination": out["destination"]})
        if not written:
            out["ledger_written"] = False
            where = f" (now at {out['destination']})" if out["destination"] else ""
            out["message"] = (out["message"] + f"; NOT recorded in the cleanup ledger ({why}){where}").lstrip("; ")
    return outcomes


def summarize(candidates: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    return {"count": len(candidates), "total_bytes": sum(int(c.get("size_bytes", 0)) for c in candidates)}
