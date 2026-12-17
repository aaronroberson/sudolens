"""Central registry of persistent state locations used by sudolens.

Every path the tool reads or writes under ``~/.sudolens`` is declared here
exactly once. Modules must resolve state through this module instead of
constructing literal ``~/.sudolens`` paths, so the layout stays documented,
versioned, and migratable from one place.

Layout (version 1):

    ~/.sudolens/
        scans/latest.json              canonical scan bundle (scanner)
        reports/                       scan reports (scanner, privacy_settings)
        backups/                       host-check fix backups (hostcheck)
        backups/shell_audit/           shell audit backups (shell_audit_cli)
        baselines/                     fswatch baselines
        snapshots/                     snapshot manager archives (snapshot)
        settings.json                  snapshot watch settings (snapshot)
        snapshot_watch.pid             snapshot watcher pid file
        snapshot_watch_config.json     snapshot watcher config
        workflows.json                 saved workflows (workflows); chains.json is read as a fallback
        config.toml                    CLI configuration (errors)
        ai_config.json                 AI provider configuration (ai)
        state/                         run state, ledgers (privilege, approval)
        state/identity_fix/            restore lists written before `identity fix --apply` (identity)
        redact_ledger.jsonl            redaction audit ledger (redact)
        .tamper_ledger.jsonl           fswatch tamper events (fswatch)
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

STATE_VERSION = 1

_LAYOUT_MARKER = "layout.json"


def sudolens_home() -> Path:
    """Root state directory (``~/.sudolens``).

    ``SUDOLENS_HOME`` overrides the root so tests and tools can operate on an
    isolated layout without touching the user's real state.
    """
    override = os.environ.get("SUDOLENS_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".sudolens"


def legacy_home() -> Path:
    """State root used before the tool was renamed (``~/.msp``). Read-only: it is never modified or deleted."""
    return Path.home() / ".msp"


_MIGRATION_MARKER = ".migrated_from_msp.json"
_MIGRATION_SKIP_SUFFIXES = (".pid", ".lock")


def migrate_legacy_home(*, legacy: "Path | None" = None, target: "Path | None" = None) -> str:
    """One-time copy of the old state directory into the current one.

    Copy-then-mark: files are copied (never moved), an existing destination file is never overwritten, the
    old directory is left untouched, and a marker file records that the copy happened so it runs once.
    Returns ``"skipped"`` (override set, opted out, or nothing to migrate), ``"already"`` or ``"migrated"``.
    Only the default location is migrated: with ``SUDOLENS_HOME`` set (tests, isolated runs) it does nothing,
    and ``SUDOLENS_NO_MIGRATE=1`` opts out.
    """
    if legacy is None and target is None:
        if os.environ.get("SUDOLENS_HOME") or os.environ.get("SUDOLENS_NO_MIGRATE"):
            return "skipped"
    old = legacy if legacy is not None else legacy_home()
    new = target if target is not None else sudolens_home()
    if not old.is_dir() or old.is_symlink() or old.resolve() == new.resolve():
        return "skipped"
    marker = new / _MIGRATION_MARKER
    if marker.exists():
        return "already"
    copied = skipped = 0
    try:
        new.mkdir(parents=True, exist_ok=True)
        for src in sorted(old.rglob("*")):
            rel = src.relative_to(old)
            dest = new / rel
            if src.is_symlink():
                continue  # links could point outside the state tree; never follow or recreate them
            if src.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            if src.suffix in _MIGRATION_SKIP_SUFFIXES or dest.exists():
                skipped += 1
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            copied += 1
        marker.write_text(json.dumps({"from": "~/.msp", "copied": copied, "skipped": skipped}, indent=2) + "\n", encoding="utf-8")
    except OSError:
        return "skipped"  # no marker is written, so the next run retries; the old directory is untouched
    return "migrated"


def scans_dir() -> Path:
    return sudolens_home() / "scans"


def latest_scan_bundle() -> Path:
    return scans_dir() / "latest.json"


def reports_dir() -> Path:
    return sudolens_home() / "reports"


def backups_dir() -> Path:
    return sudolens_home() / "backups"


def shell_audit_backup_dir() -> Path:
    return backups_dir() / "shell_audit"


def baselines_dir() -> Path:
    return sudolens_home() / "baselines"


def snapshots_dir() -> Path:
    return sudolens_home() / "snapshots"


def settings_file() -> Path:
    return sudolens_home() / "settings.json"


def preferences_file() -> Path:
    """User-chosen desired state, namespaced per module (e.g. ``iterm2``).

    Holds only values the user changed; anything absent uses the module's
    default. `sudolens tools run scan`/`sudolens tools check environment` compare the live system against it.
    """
    return sudolens_home() / "preferences.json"


def snapshot_watch_pid_file() -> Path:
    return sudolens_home() / "snapshot_watch.pid"


def snapshot_watch_config_file() -> Path:
    return sudolens_home() / "snapshot_watch_config.json"


def workflows_file() -> Path:
    return sudolens_home() / "workflows.json"


def legacy_chains_file() -> Path:
    """Chains saved before they merged into workflows; read once as a fallback."""
    return sudolens_home() / "chains.json"


def config_file() -> Path:
    return sudolens_home() / "config.toml"


def ai_config_file() -> Path:
    return sudolens_home() / "ai_config.json"


def state_dir() -> Path:
    return sudolens_home() / "state"


def identity_fix_restore_dir() -> Path:
    """Restore lists (previous modes and keychain settings) written before ``identity fix --apply``."""
    return state_dir() / "identity_fix"


def approval_ledger_file() -> Path:
    """Append-only JSONL ledger for approval-gate tokens and decisions."""
    return state_dir() / "approval_ledger.jsonl"


def redact_ledger_file() -> Path:
    """Append-only redaction audit ledger (kept at its original location)."""
    return sudolens_home() / "redact_ledger.jsonl"


def tamper_ledger_file() -> Path:
    """fswatch tamper-event ledger (kept at its original location)."""
    return sudolens_home() / ".tamper_ledger.jsonl"


ALL_DIRS = (
    scans_dir,
    reports_dir,
    backups_dir,
    shell_audit_backup_dir,
    baselines_dir,
    snapshots_dir,
    state_dir,
)


def ensure_dirs() -> None:
    """Create the standard directory skeleton (idempotent)."""
    for get_dir in ALL_DIRS:
        get_dir().mkdir(parents=True, exist_ok=True)


def write_layout_marker() -> Path:
    """Record the layout version in ``~/.sudolens/layout.json`` (idempotent)."""
    path = sudolens_home() / _LAYOUT_MARKER
    sudolens_home().mkdir(parents=True, exist_ok=True)
    payload = {"state_version": STATE_VERSION}
    existing: dict = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = {}
    if existing.get("state_version") != STATE_VERSION:
        previous = existing.get("state_version")
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        _migrate(previous, STATE_VERSION)
    return path


def _migrate(from_version, to_version) -> None:
    """Hook for future layout migrations (currently a no-op)."""
    return None
