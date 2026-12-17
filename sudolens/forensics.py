#!/usr/bin/env python3
"""macOS Volume & File Forensics Module.

Inspects external drives, volumes, AppleDouble (._*) sidecars, extended attributes,
Spotlight stores, and correlates external artifact evidence against the local Mac host.

Usage:
    sudolens forensics <subcommand> [options]
    sudolens forensics audit volume <path>
    sudolens forensics check correlation <volume>
    sudolens forensics show spotlight <volume>
    sudolens forensics show file <._file>
    sudolens forensics remove artifacts <path> [--type T] [--older-than DAYS] [--apply --confirm <path>]

Everything but ``clean`` only reads. ``clean`` previews by default; see
``sudolens/forensics_clean.py`` for the safety rules.
"""

from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from sudolens.command import pause_for_enter

try:
    from sudolens.command import (
        interactive_menu as cmd_interactive_menu,
        interactive_select as cmd_interactive_select,
        setup_completion,
        suggest_command,
    )
except ImportError:
    cmd_interactive_menu = None
    cmd_interactive_select = None


class AppleDoubleParser:
    """Parses AppleDouble binary format v2 and extracts extended attributes."""

    MAGIC = 0x00051607

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.raw_data = b""
        self.valid = False
        self.entries: Dict[int, bytes] = {}
        self.xattrs: Dict[str, bytes] = {}
        self._load()

    def _load(self):
        if not self.path.exists() or not self.path.is_file():
            return
        try:
            self.raw_data = self.path.read_bytes()
        except Exception:
            return

        if len(self.raw_data) < 26:
            return

        magic, version, home_fs, num_entries = struct.unpack('>II16sH', self.raw_data[:26])
        if magic != self.MAGIC:
            return

        self.valid = True
        offset = 26
        for _ in range(num_entries):
            if offset + 12 > len(self.raw_data):
                break
            eid, eoffset, elength = struct.unpack('>III', self.raw_data[offset:offset+12])
            if eoffset + elength <= len(self.raw_data):
                self.entries[eid] = self.raw_data[eoffset:eoffset+elength]
            offset += 12

        self._parse_xattrs()

    def _parse_xattrs(self):
        # Entry 9 is Finder Info (starts with 32 bytes FinderInfo, then ATTR header if present)
        finfo_data = self.entries.get(9, b"")
        if not finfo_data:
            return

        attr_idx = finfo_data.find(b'ATTR')
        if attr_idx == -1:
            return

        attr_buf = finfo_data[attr_idx:]
        if len(attr_buf) < 36:
            return

        magic, debug_tag, total_size, data_start, data_length, flags, num_attrs = struct.unpack(
            '>4sIIII12xHH', attr_buf[:36]
        )
        if magic != b'ATTR':
            return

        cur = 36
        for _ in range(num_attrs):
            if cur + 11 > len(attr_buf):
                break
            a_offset, a_length, a_flags, a_namelen = struct.unpack('>IIHB', attr_buf[cur:cur+11])
            name_bytes = attr_buf[cur+11 : cur+11+a_namelen]
            name = name_bytes.rstrip(b'\x00').decode('utf-8', errors='replace')
            cur += 11 + a_namelen
            if cur % 2 != 0:
                cur += 1

            if a_offset + a_length <= len(attr_buf):
                self.xattrs[name] = attr_buf[a_offset : a_offset + a_length]

    def get_summary(self) -> Dict[str, Any]:
        if not self.valid:
            return {"valid": False, "path": str(self.path)}

        summary: Dict[str, Any] = {
            "valid": True,
            "path": str(self.path),
            "size": len(self.raw_data),
            "mtime": datetime.datetime.fromtimestamp(self.path.stat().st_mtime, tz=datetime.timezone.utc).isoformat(),
            "xattr_names": list(self.xattrs.keys()),
            "parsed_xattrs": {},
        }

        # Decode quarantine
        if "com.apple.quarantine" in self.xattrs:
            summary["parsed_xattrs"]["quarantine"] = QuarantineParser.parse(self.xattrs["com.apple.quarantine"])

        # Decode provenance
        if "com.apple.provenance" in self.xattrs:
            summary["parsed_xattrs"]["provenance"] = ProvenanceParser.parse(self.xattrs["com.apple.provenance"])

        # Decode AVKit keys
        if "com.apple.avkit.thumbnailCacheIdentifier" in self.xattrs:
            val = self.xattrs["com.apple.avkit.thumbnailCacheIdentifier"]
            summary["parsed_xattrs"]["avkit_thumbnail_id"] = val.hex()

        if "com.apple.avkit.thumbnailCacheEncryptionKey" in self.xattrs:
            val = self.xattrs["com.apple.avkit.thumbnailCacheEncryptionKey"]
            summary["parsed_xattrs"]["avkit_encryption_key"] = val.hex()

        # Decode lastuseddate
        if "com.apple.lastuseddate#PS" in self.xattrs:
            summary["parsed_xattrs"]["lastuseddate_hex"] = self.xattrs["com.apple.lastuseddate#PS"].hex()

        return summary


class QuarantineParser:
    """Parses com.apple.quarantine string format."""

    @staticmethod
    def parse(raw_bytes: bytes) -> Dict[str, Any]:
        txt = raw_bytes.decode('utf-8', errors='ignore').strip('\x00')
        parts = txt.split(';')
        res: Dict[str, Any] = {"raw": txt}
        if len(parts) >= 3:
            res["flags"] = parts[0]
            hex_time = parts[1]
            res["hex_timestamp"] = hex_time
            try:
                ts = int(hex_time, 16)
                dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
                res["timestamp_utc"] = dt.isoformat()
            except Exception:
                res["timestamp_utc"] = None
            res["agent_app"] = parts[2]
            if len(parts) > 3:
                res["uuid"] = parts[3]
        return res


class ProvenanceParser:
    """Parses com.apple.provenance structure."""

    @staticmethod
    def parse(raw_bytes: bytes) -> Dict[str, Any]:
        res: Dict[str, Any] = {"raw_hex": raw_bytes.hex()}
        txt = raw_bytes.decode('ascii', errors='ignore')
        matches = re.findall(r'[\x20-\x7e]{4,}', txt)
        if matches:
            res["text_fragments"] = matches
        # Search for UUID patterns in raw bytes
        if len(raw_bytes) >= 16:
            try:
                tail = raw_bytes[-16:]
                res["probable_uuid"] = str(uuid.UUID(bytes=tail))
            except Exception:
                pass
        return res


class ExifToolInspector:
    """Extracts embedded EXIF/XMP/QuickTime metadata using exiftool if available."""

    @staticmethod
    def available() -> bool:
        import shutil
        return shutil.which("exiftool") is not None

    @staticmethod
    def inspect(file_path: Path | str) -> Dict[str, Any]:
        p = Path(file_path)
        if not p.exists():
            return {"available": False, "error": f"File {file_path} does not exist"}
        if not ExifToolInspector.available():
            return {
                "available": False,
                "note": "Install exiftool via 'brew install exiftool' for deep media metadata extraction.",
            }
        try:
            r = subprocess.run(
                ["exiftool", "-j", "-q", str(p)],
                capture_output=True, text=True, timeout=10
            )
            if r.returncode == 0 and r.stdout.strip():
                data = json.loads(r.stdout.strip())
                if data and isinstance(data, list):
                    meta = data[0]
                    filtered = {}
                    keys_of_interest = [
                        "FileType", "MIMEType", "CreateDate", "ModifyDate", "TrackCreateDate", "TrackModifyDate",
                        "Make", "Model", "Software", "CompressorID", "VideoFrameRate", "ImageSize", "Duration",
                        "GPSPosition", "GPSLatitude", "GPSLongitude", "DeviceManufacturer", "CameraModelName"
                    ]
                    for k, v in meta.items():
                        if k in keys_of_interest or not k.startswith("Directory"):
                            filtered[k] = v
                    return {"available": True, "metadata": filtered}
        except Exception as e:
            return {"available": True, "error": str(e)}
        return {"available": True, "metadata": {}}


class SpotlightInspector:
    """Inspects external volume Spotlight stores and FSEvents records."""

    @staticmethod
    def inspect(volume_path: Path | str) -> Dict[str, Any]:
        vpath = Path(volume_path)
        res: Dict[str, Any] = {"volume_path": str(vpath)}

        plist_path = vpath / ".Spotlight-V100" / "VolumeConfiguration.plist"
        if plist_path.exists():
            try:
                with open(plist_path, "rb") as f:
                    pl = plistlib.load(f)
                res["spotlight_configured"] = True
                res["creation_version"] = pl.get("ConfigurationCreationVersion")
                cdate = pl.get("ConfigurationCreationDate")
                res["creation_date"] = cdate.isoformat() if cdate else None
                res["modification_version"] = pl.get("ConfigurationModificationVersion")
                mdate = pl.get("ConfigurationModificationDate")
                res["modification_date"] = mdate.isoformat() if mdate else None
                res["volume_uuid"] = pl.get("ConfigurationVolumeUUID")
                stores = pl.get("Stores", {})
                res["store_uuids"] = list(stores.keys())
            except Exception as e:
                res["spotlight_error"] = str(e)
        else:
            res["spotlight_configured"] = False

        fsevents_uuid = vpath / ".fseventsd" / "fseventsd-uuid"
        if fsevents_uuid.exists():
            try:
                res["fsevents_uuid"] = fsevents_uuid.read_text().strip()
            except Exception:
                pass

        return res


def check_volume(path: Path | str) -> Optional[Dict[str, str]]:
    """Why a volume or folder cannot be read, as an ``access_errors`` entry, or None when it can.

    Distinguishes a path that is not there (volume not mounted) from one macOS
    will not let this process read (Full Disk Access / removable-volume privacy).
    """
    p = Path(path)
    if not p.exists():
        mounted = get_mounted_volumes()
        hint = f" Mounted volumes: {', '.join(mounted)}." if mounted else " No external volumes are mounted."
        return {"source": str(p), "kind": "volume-unavailable",
                "message": f"{p} does not exist; is the volume mounted?{hint}"}
    if not p.is_dir():
        return {"source": str(p), "kind": "not-a-directory", "message": f"{p} is not a directory"}
    try:
        next(iter(os.scandir(p)), None)
    except PermissionError:
        return {"source": str(p), "kind": "permission-denied",
                "message": "permission denied; grant Full Disk Access (or removable-volume access) to your terminal"}
    except OSError as exc:
        return {"source": str(p), "kind": "unreadable", "message": str(exc)}
    return None


def native_xattr_names(path: Path | str) -> List[str]:
    """Extended attribute names stored on the file itself (macOS ``xattr``); empty when none or unavailable."""
    xattr = shutil.which("xattr")
    if not xattr:
        return []
    try:
        proc = subprocess.run([xattr, "-s", str(path)], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()] if proc.returncode == 0 else []


INSTALL_HISTORY_PATH = Path("/Library/Receipts/InstallHistory.plist")


class HostCorrelator:
    """Correlates evidence from an external volume against this local Mac host."""

    @staticmethod
    def correlate(volume_path: Path | str) -> Dict[str, Any]:
        vpath = Path(volume_path)
        report: Dict[str, Any] = {
            "volume": str(vpath),
            "matches": [],
            "score": "NONE",
            "evidence": {},
            "access_errors": [],
        }
        access = report["access_errors"]
        unavailable = check_volume(vpath)
        if unavailable:
            access.append(unavailable)

        def denied(source: Path, exc: Exception) -> None:
            if isinstance(exc, PermissionError):
                access.append({"source": str(source), "kind": "permission-denied",
                               "message": "permission denied; Full Disk Access may be required to read this host source"})
            else:
                access.append({"source": str(source), "kind": "unreadable", "message": str(exc)})

        # 1. Inspect Spotlight on the volume
        spotlight_info = SpotlightInspector.inspect(vpath)
        report["evidence"]["spotlight"] = spotlight_info

        # 2. Check Install History on current Mac
        install_history = INSTALL_HISTORY_PATH
        matched_installs = []
        if install_history.exists():
            try:
                with open(install_history, "rb") as f:
                    pl = plistlib.load(f)
                c_ver = spotlight_info.get("creation_version") or ""
                m_ver = spotlight_info.get("modification_version") or ""
                for item in pl:
                    name = item.get("displayName", "")
                    ver = item.get("displayVersion", "")
                    date = item.get("date")
                    date_str = date.isoformat() if date else ""
                    if "macOS" in name and ver and (ver in c_ver or ver in m_ver):
                        matched_installs.append({
                            "displayName": name,
                            "displayVersion": ver,
                            "date": date_str
                        })
            except Exception as e:
                denied(install_history, e)
                report["evidence"]["install_history_error"] = str(e)

        if matched_installs:
            report["matches"].append("macOS Build Version Alignment")
            report["evidence"]["matched_os_installs"] = matched_installs

        # 3. Scan QuickTime preferences & Shared File Lists
        sfl_matches = []
        sfl_dir = Path.home() / "Library" / "Application Support" / "com.apple.sharedfilelist"
        try:
            sfl_files = list(sfl_dir.rglob("*.sfl*"))
        except OSError as exc:
            sfl_files = []
            denied(sfl_dir, exc)
        for sfl in sfl_files:
            try:
                data = sfl.read_bytes()
                if vpath.name.encode('utf-8') in data or b'MOVI' in data:
                    sfl_matches.append(str(sfl))
            except OSError as exc:
                denied(sfl, exc)

        if sfl_matches:
            report["matches"].append("LaunchServices SharedFileList (SFL) Recent Item References")
            report["evidence"]["matched_sfl_files"] = sfl_matches

        # 4. Check QuickTime Player Container Plist
        qt_plist = Path.home() / "Library" / "Containers" / "com.apple.QuickTimePlayerX" / "Data" / "Library" / "Preferences" / "com.apple.QuickTimePlayerX.plist"
        if qt_plist.exists():
            try:
                with open(qt_plist, "rb") as f:
                    qpl = plistlib.load(f)
                bookmarks = qpl.get("MGRecentDocumentURLBookmarks", [])
                found_bookmarks = []
                for idx, bm in enumerate(bookmarks):
                    if isinstance(bm, bytes) and (vpath.name.encode('utf-8') in bm or b'VIDEO' in bm):
                        found_bookmarks.append(f"Bookmark #{idx+1}")
                if found_bookmarks:
                    report["matches"].append("QuickTime Player URL Bookmark Alignment")
                    report["evidence"]["quicktime_bookmarks"] = found_bookmarks
            except Exception as e:
                denied(qt_plist, e)
                report["evidence"]["quicktime_error"] = str(e)

        # Scoring
        match_count = len(report["matches"])
        if match_count >= 3:
            report["score"] = "DEFINITIVE_MATCH"
        elif match_count == 2:
            report["score"] = "STRONG_MATCH"
        elif match_count == 1:
            report["score"] = "MODERATE_MATCH"
        else:
            report["score"] = "NO_LOCAL_CORRELATION"

        return report


class ForensicScanner:
    """Scans volumes or directories for forensic metadata and AppleDoubles."""

    @staticmethod
    def scan(target_path: Path | str) -> Dict[str, Any]:
        """Find and parse every AppleDouble sidecar under ``target_path`` (read-only).

        Symlinks are not followed. Unreadable folders are reported in
        ``access_errors`` rather than skipped silently.
        """
        path = Path(target_path)
        result: Dict[str, Any] = {
            "target": str(path),
            "scan_timestamp": datetime.datetime.now(tz=datetime.timezone.utc).isoformat(),
            "appledouble_count": 0,
            "files": [],
            "access_errors": [],
        }
        unavailable = check_volume(path)
        if unavailable:
            result["access_errors"].append(unavailable)
            return result

        def on_error(exc: OSError) -> None:
            kind = "permission-denied" if isinstance(exc, PermissionError) else "unreadable"
            result["access_errors"].append({
                "source": str(exc.filename or path), "kind": kind,
                "message": "permission denied; Full Disk Access may be required" if kind == "permission-denied" else str(exc),
            })

        for root, dirs, names in os.walk(path, followlinks=False, onerror=on_error):
            # Index folders hold no user sidecars; the rest of the tree is searched.
            dirs[:] = sorted(d for d in dirs if d not in (".Spotlight-V100", ".fseventsd"))
            for name in sorted(names):
                if not name.startswith("._") or os.path.islink(os.path.join(root, name)):
                    continue
                ad = Path(root) / name
                summary = AppleDoubleParser(ad).get_summary()
                target_data_file = ad.parent / ad.name[2:]
                summary["data_file_exists"] = target_data_file.exists()
                if target_data_file.exists():
                    try:
                        stat = target_data_file.stat()
                        summary["data_file_size"] = stat.st_size
                        summary["data_file_mtime"] = datetime.datetime.fromtimestamp(
                            stat.st_mtime, tz=datetime.timezone.utc
                        ).isoformat()
                    except OSError:
                        pass
                result["files"].append(summary)
        result["appledouble_count"] = len(result["files"])
        return result


def inspect_file(target: Path | str) -> Dict[str, Any]:
    """Deep inspection of one file: AppleDouble sidecar, native extended attributes, media metadata."""
    target = Path(target)
    if not target.exists():
        return {"path": str(target), "exists": False, "kind": "missing",
                "access_errors": [{"source": str(target), "kind": "missing", "message": f"{target} does not exist"}]}
    exif_ok = ExifToolInspector.available()
    if target.name.startswith("._"):
        summary = AppleDoubleParser(target).get_summary()
        summary.update(exists=True, kind="appledouble")
        paired = target.parent / target.name[2:]
        if paired.exists():
            summary["paired_data_file"] = str(paired)
            summary["native_xattrs"] = native_xattr_names(paired)
            if exif_ok:
                summary["exif_metadata"] = ExifToolInspector.inspect(paired).get("metadata", {})
    else:
        summary = {"path": str(target), "exists": True, "kind": "file", "size": target.stat().st_size,
                   "native_xattrs": native_xattr_names(target)}
        sidecar = target.parent / f"._{target.name}"
        if sidecar.exists():
            summary["appledouble_sidecar"] = AppleDoubleParser(sidecar).get_summary()
        if exif_ok:
            summary["exif_metadata"] = ExifToolInspector.inspect(target).get("metadata", {})
    summary["exiftool_available"] = exif_ok
    return summary


def get_mounted_volumes() -> List[str]:
    """Returns list of mounted volumes in /Volumes."""
    vols = []
    vpath = Path("/Volumes")
    if vpath.exists():
        for d in vpath.iterdir():
            if d.is_dir() and not d.name.startswith("."):
                vols.append(str(d))
    return vols


# ------------------------------------------------------------------------ clean


def _format_bytes(count: int) -> str:
    size = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{count} B"


CLEAN_CONTROL_ID = "forensics.clean"


def _authorize_clean(args: argparse.Namespace, volume: str, plan: str) -> Tuple[bool, str]:
    """Approve applying ``plan`` to ``volume``. Destructive, so a token is always required.

    The token is bound to the volume and the plan hash, so an approval given for one
    preview cannot apply a different set of items. A person at a terminal may type the
    target path instead; that mints and spends a token, leaving the same ledger trail.
    Nothing is ever prompted for in --json mode or without a terminal.
    """
    from sudolens import forensics_clean as fc
    from sudolens.gate import Gate

    gate = Gate()
    target = fc.gate_target(volume, plan)
    if args.yes:
        decision = gate.validate(args.yes, CLEAN_CONTROL_ID, target)
        return decision.allowed, "" if decision.allowed else decision.message
    if args.json or not sys.stdin.isatty():
        return False, ("applying needs an approval token for this exact plan: pass --yes TOKEN "
                       "(the TUI creates one after showing the plan)")
    print(f"Type the target path to apply this plan ({plan}): ", end="", file=sys.stderr, flush=True)
    typed = input().strip()
    if os.path.normpath(typed) != os.path.normpath(volume):
        return False, "the typed path did not match the target; nothing was changed"
    token = gate.approve(CLEAN_CONTROL_ID, target, risk="dangerous").get("token") or ""
    decision = gate.validate(token, CLEAN_CONTROL_ID, target)
    return decision.allowed, "" if decision.allowed else decision.message


def clean_apply_preview(argv: List[str]) -> Optional[Dict[str, Any]]:
    """What a `forensics clean ... --apply` command line would do, for a confirmation dialog.

    Read-only. Returns None when ``argv`` is not a cleanup apply; otherwise a dict with
    ``error`` (the target or options are unusable) or ``target`` (the approval target,
    bound to the volume and plan hash), ``lines`` (the plan, ready to show), ``count``
    and ``plan``. A caller that creates the approval token for this target is
    approving exactly these items: if the volume changes, applying is refused.
    """
    from sudolens import forensics_clean as fc

    from sudolens.routing import resolve

    routed = resolve(list(argv))
    if routed is None or routed.handler != "forensics" or routed.lead != ("clean",):
        return None
    rest = list(routed.dispatch_argv[1:])
    if "--apply" not in rest:
        return None
    try:
        args = build_parser().parse_args(rest)
    except SystemExit:
        return {"error": "the cleanup options could not be read"}
    volume, problem = fc.validate_target(args.path)
    if problem or volume is None:
        return {"error": problem or "invalid target"}
    disposal = "permanent" if args.permanent else "trash"
    candidates, access_errors = fc.plan_cleanup(
        volume, list(dict.fromkeys(args.type or fc.DEFAULT_TYPES)), args.older_than, disposal=disposal)
    plan = fc.plan_hash(volume, candidates, disposal)
    lines = [f"Target: {volume}",
             f"{'Permanently delete' if args.permanent else 'Move to the Trash'}: {len(candidates)} item(s)"]
    lines += fc.preview_lines(candidates)
    lines += [f"Not readable: {err['source']}: {err['message']}" for err in access_errors[:5]]
    return {"target": fc.gate_target(volume, plan), "lines": lines, "count": len(candidates), "plan": plan}


def run_clean(args: argparse.Namespace) -> int:
    """`forensics clean`: preview by default; act only with --apply, --confirm and approval.

    Exit codes: 0 done or previewed, 1 an item failed, 2 refused or misused.
    """
    from sudolens import forensics_clean as fc

    result: Dict[str, Any] = {
        "target": args.path, "dry_run": True, "types": [], "older_than_days": args.older_than,
        "disposal": "permanent" if args.permanent else "trash", "count": 0, "total_bytes": 0,
        "candidates": [], "outcomes": [], "failed": 0, "refused": None, "message": "", "access_errors": [],
        "plan": None, "ledger_errors": 0,
    }

    def refuse(reason: str) -> int:
        result.update(refused=reason, message=reason)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Refused: {reason}", file=sys.stderr)
        return 2

    if args.apply and args.dry_run:
        return refuse("--apply and --dry-run contradict each other")
    if args.permanent and not args.apply:
        return refuse("--permanent only applies together with --apply")
    if args.older_than is not None and args.older_than < 0:
        return refuse("--older-than must be zero or more days")
    types = list(dict.fromkeys(args.type or fc.DEFAULT_TYPES))
    result["types"] = types

    volume, problem = fc.validate_target(args.path)
    if problem or volume is None:
        return refuse(problem or "invalid target")
    result["target"] = volume

    candidates, access_errors = fc.plan_cleanup(
        volume, types, args.older_than, disposal=result["disposal"])
    result["candidates"] = candidates
    result["access_errors"] = access_errors
    result["plan"] = fc.plan_hash(volume, candidates, result["disposal"])
    result.update(fc.summarize(candidates))

    if args.apply:
        if not fc.confirmation_matches(args.confirm, args.path, volume):
            return refuse(f"--apply needs --confirm naming the exact target; repeat it as: --confirm {volume}")
        result["dry_run"] = False
        if candidates:
            noun = "item" if len(candidates) == 1 else "items"
            writable, why = fc.ledger_writable()
            if not writable:
                result["dry_run"] = True
                return refuse(f"the cleanup ledger cannot be written ({why}); nothing was changed")
            if not args.json:
                _print_clean(result)
            approved, why = _authorize_clean(args, volume, result["plan"])
            if not approved:
                result["dry_run"] = True
                return refuse(f"approval was not granted: {why}; nothing was changed")
            result["outcomes"] = fc.apply_cleanup(
                volume, candidates, disposal=result["disposal"], older_than_days=args.older_than)
            result["failed"] = sum(1 for o in result["outcomes"] if o["status"] in ("failed", "skipped"))
            result["ledger_errors"] = sum(1 for o in result["outcomes"] if not o.get("ledger_written", True))
            done = sum(1 for o in result["outcomes"] if o["status"] in ("trashed", "deleted", "stripped"))
            result["message"] = f"{done} of {len(candidates)} {noun} cleaned" + (
                f"; {result['failed']} failed or were skipped" if result["failed"] else "") + (
                f"; {result['ledger_errors']} NOT recorded in the cleanup ledger" if result["ledger_errors"] else "")
        else:
            result["message"] = "nothing to clean"
    else:
        result["message"] = (
            f"preview only: {len(candidates)} item(s) would be cleaned" if candidates else "nothing to clean")

    if args.json:
        print(json.dumps(result, indent=2))
    elif args.apply and candidates:
        _print_outcomes(result)
    else:
        _print_clean(result)
    return 1 if result["failed"] or result["ledger_errors"] else 0


def run_artifacts(args: argparse.Namespace) -> int:
    """`forensics artifacts`: list what `clean` could remove. Read-only; never changes anything."""
    from sudolens import forensics_clean as fc

    types = list(dict.fromkeys(args.type or fc.DEFAULT_TYPES))
    volume, problem = fc.validate_target(args.path)
    result: Dict[str, Any] = {
        "target": volume or args.path, "types": types, "older_than_days": args.older_than,
        "count": 0, "total_bytes": 0, "candidates": [], "access_errors": [],
    }
    if problem or volume is None:
        result["access_errors"] = [{"source": args.path, "kind": "refused", "message": problem or "invalid target"}]
    elif args.older_than is not None and args.older_than < 0:
        result["access_errors"] = [{"source": args.path, "kind": "refused",
                                    "message": "--older-than must be zero or more days"}]
        volume = None
    else:
        candidates, access_errors = fc.plan_cleanup(volume, types, args.older_than)
        result.update(candidates=candidates, access_errors=access_errors, **fc.summarize(candidates))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"=== Cleanable artifacts: {result['target']} ===")
        print(f"Types: {', '.join(types)}   Items: {result['count']} ({_format_bytes(result['total_bytes'])})")
        for item in result["candidates"]:
            print(f"  - [{item['kind']}] {item['path']}")
        _print_access_errors(result)
    return 0 if volume else 2


def _print_clean(result: Dict[str, Any]) -> None:
    mode = "Preview (nothing will be changed)" if result["dry_run"] else "Applying"
    print(f"=== Artifact Cleanup: {result['target']} ({mode}) ===")
    print(f"Types: {', '.join(result['types'])}"
          + (f" | older than {result['older_than_days']} day(s)" if result["older_than_days"] is not None else ""))
    print(f"Disposal: {'permanent removal' if result['disposal'] == 'permanent' else 'move to the Trash'}")
    print(f"Items: {result['count']} ({_format_bytes(result['total_bytes'])})  Plan: {result.get('plan')}")
    for item in result["candidates"]:
        extra = f" [{', '.join(item['xattr_names'])}]" if item["xattr_names"] else ""
        print(f"  - [{item['kind']}] {item['path']}{extra}")
    if any(c["kind"] == "quarantine" for c in result["candidates"]):
        from sudolens import forensics_clean as fc
        print(f"\n{fc.QUARANTINE_WARNING}.")
    for err in result.get("access_errors", []):
        print(f"  ! {err['source']}: {err['message']}", file=sys.stderr)
    if result["dry_run"] and result["count"]:
        target = shlex.quote(result["target"])
        types = " ".join(f"--type {t}" for t in result["types"])
        older = f" --older-than {result['older_than_days']}" if result["older_than_days"] is not None else ""
        permanent = " --permanent" if result["disposal"] == "permanent" else ""
        print("\nCleaning changes the volume; do not clean media you still need as evidence.")
        print(f"To apply: sudolens forensics remove artifacts {target} {types}{older}{permanent} --apply --confirm {target}")


def _print_outcomes(result: Dict[str, Any]) -> None:
    print(f"\n{result['message']}")
    for out in result["outcomes"]:
        detail = f"  ({out['message']})" if out["status"] in ("failed", "skipped") or not out.get("ledger_written", True) else ""
        moved = f"  -> {out['destination']}" if out.get("destination") else ""
        print(f"  {out['status']:<8} {out['path']}{moved}{detail}")
    if any(o["status"] == "trashed" for o in result["outcomes"]):
        if result.get("ledger_errors"):
            print("Trashed items can be moved back from the Trash. The cleanup ledger could NOT be written, "
                  "so the destinations listed above are the only record.")
        else:
            print("Trashed items can be moved back from the Trash; each move is recorded in the cleanup ledger.")


# ------------------------------------------------------------------ interactive


def interactive_menu(json_output: bool = False):
    """Interactive CLI menu for forensics module."""
    if not cmd_interactive_menu:
        print("Interactive menu not available. Please pass arguments directly (e.g. sudolens forensics audit volume /Volumes/NO\\ NAME)")
        return

    mounted = get_mounted_volumes()

    while True:
        action = cmd_interactive_menu([
            {"name": "Scan Volume or Directory for AppleDoubles & Extended Attributes", "value": "scan"},
            {"name": "Correlate Volume Evidence with Local Mac Host History", "value": "correlate"},
            {"name": "Inspect Volume Spotlight & FSEvents OS Configuration", "value": "spotlight"},
            {"name": "Deeply Inspect a File or its AppleDouble Sidecar", "value": "inspect"},
            {"name": "Preview Stray Artifact Cleanup (orphaned ._*, .DS_Store)", "value": "clean"},
            {"name": "Exit", "value": "exit"},
        ], title="=== macOS Forensic & Metadata Analysis ===")

        if not action or action == "exit":
            break

        if action in ("scan", "correlate", "spotlight", "clean"):
            choices = [{"name": f"Volume: {v}", "value": v} for v in mounted]
            choices.append({"name": "Custom path...", "value": "__custom__"})
            selected_vol = cmd_interactive_select(choices, title=f"Select target for {action}:")
            if not selected_vol:
                continue
            if selected_vol == "__custom__":
                custom = input("Enter directory or volume path: ").strip()
                if not custom:
                    continue
                target_path = custom
            else:
                target_path = selected_vol

            if action == "scan":
                _print_scan(ForensicScanner.scan(target_path), target_path, json_output)
            elif action == "correlate":
                _print_correlation(HostCorrelator.correlate(target_path), target_path, json_output)
            elif action == "spotlight":
                _print_spotlight(SpotlightInspector.inspect(target_path), target_path, json_output)
            elif action == "clean":
                # The menu only previews. Applying needs --apply and --confirm on the command line.
                run_clean(argparse.Namespace(
                    path=target_path, type=None, older_than=None, dry_run=True, apply=False,
                    confirm=None, permanent=False, yes=None, json=json_output))

        elif action == "inspect":
            fpath = input("Enter path to a file or AppleDouble sidecar (._*): ").strip()
            if fpath:
                _print_inspection(inspect_file(fpath), fpath, json_output)

        pause_for_enter()


# ---------------------------------------------------------------------- output


def _print_access_errors(res: Dict[str, Any]) -> None:
    for err in res.get("access_errors", []):
        print(f"Unavailable: {err['source']} ({err['kind']}): {err['message']}", file=sys.stderr)


def _print_scan(data: Dict[str, Any], target: str, json_output: bool) -> None:
    if json_output:
        print(json.dumps(data, indent=2))
        return
    print(f"=== Forensic Scan: {data['target']} ===")
    print(f"AppleDouble Sidecars Found: {data['appledouble_count']}\n")
    for f in data.get("files", []):
        try:
            rel = os.path.relpath(f['path'], target)
        except ValueError:
            rel = f['path']
        print(f"File: {rel}")
        print(f"  Sidecar Size: {f.get('size', '-')} bytes | MTime: {f.get('mtime', '-')}")
        px = f.get("parsed_xattrs", {})
        if "quarantine" in px:
            q = px["quarantine"]
            print(f"  Quarantine: App='{q.get('agent_app')}' | UTC={q.get('timestamp_utc')}")
        if "provenance" in px:
            pr = px["provenance"]
            print(f"  Provenance: UUID={pr.get('probable_uuid')} | Hex={str(pr.get('raw_hex'))[:32]}...")
        if "avkit_thumbnail_id" in px:
            print(f"  AVKit Thumbnail ID: {px['avkit_thumbnail_id']}")
        print()
    _print_access_errors(data)


def _print_inspection(summary: Dict[str, Any], target: str, json_output: bool) -> None:
    if json_output:
        print(json.dumps(summary, indent=2))
        return
    print(f"=== Forensic Deep Inspection: {target} ===")
    print(f"File: {summary.get('path', target)}")
    print(f"Size: {summary.get('size', '-')} bytes")
    if "valid" in summary:
        print(f"Valid AppleDouble: {summary.get('valid')}")
        print(f"Extended Attributes: {summary.get('xattr_names')}")
        print("\nParsed Attributes:")
        print(json.dumps(summary.get("parsed_xattrs", {}), indent=2))
    if summary.get("native_xattrs"):
        print(f"Native Extended Attributes: {summary['native_xattrs']}")
    if "appledouble_sidecar" in summary:
        ad = summary["appledouble_sidecar"]
        print(f"\nPaired AppleDouble Sidecar: {ad.get('path')}")
        print(f"Sidecar Size: {ad.get('size')} bytes | Valid: {ad.get('valid')}")
        print(f"Extended Attributes: {ad.get('xattr_names')}")
        if ad.get("parsed_xattrs"):
            print("Parsed Sidecar Attributes:")
            print(json.dumps(ad.get("parsed_xattrs", {}), indent=2))
    if summary.get("exif_metadata"):
        print("\nEmbedded EXIF/Media Metadata (via ExifTool):")
        print(json.dumps(summary["exif_metadata"], indent=2))
    elif summary.get("exists", True) and not summary.get("exiftool_available"):
        print("\nExifTool is not installed; embedded media metadata was skipped (brew install exiftool).")
    _print_access_errors(summary)


def _print_correlation(res: Dict[str, Any], target: str, json_output: bool) -> None:
    if json_output:
        print(json.dumps(res, indent=2))
        return
    print(f"=== Host Correlation Report: {target} ===")
    print(f"Correlation Score: {res['score']}")
    print("Matched Evidence:")
    for m in res['matches']:
        print(f"  [+] {m}")
    print("\nDetailed Evidence Data:")
    print(json.dumps(res['evidence'], indent=2))
    _print_access_errors(res)


def _print_spotlight(res: Dict[str, Any], target: str, json_output: bool) -> None:
    if json_output:
        print(json.dumps(res, indent=2))
        return
    print(f"=== Volume Spotlight Inspection: {target} ===")
    print(f"Spotlight Configured: {res.get('spotlight_configured')}")
    print(f"Volume UUID: {res.get('volume_uuid')}")
    print(f"Creation Version: {res.get('creation_version')} ({res.get('creation_date')})")
    print(f"Modification Version: {res.get('modification_version')} ({res.get('modification_date')})")
    print(f"Store UUIDs: {res.get('store_uuids')}")
    if "fsevents_uuid" in res:
        print(f"FSEvents UUID: {res.get('fsevents_uuid')}")
    _print_access_errors(res)


def _json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output JSON format")


def build_parser() -> argparse.ArgumentParser:
    epilog_text = """
How to Use:
  1. Scan any external drive, USB stick, or SD card for AppleDoubles and metadata:
       sudolens forensics audit volume "/Volumes/NO NAME"
       sudolens forensics audit volume "/Volumes/NO NAME" --json

  2. Correlate external volume evidence against this Mac's host history:
       sudolens forensics check correlation "/Volumes/NO NAME"

  3. Inspect external volume Spotlight stores and OS build history:
       sudolens forensics show spotlight "/Volumes/NO NAME"

  4. Deeply inspect a file or its ._* AppleDouble sidecar:
       sudolens forensics show file "/Volumes/NO NAME/VIDEO/._MOVI1787.avi"

  5. Clean stray artifacts. `artifacts` only lists them; `clean` previews and changes
     nothing unless --apply is given:
       sudolens forensics list artifacts "/Volumes/NO NAME"
       sudolens forensics remove artifacts "/Volumes/NO NAME"
       sudolens forensics remove artifacts "/Volumes/NO NAME" --type appledouble --type spotlight --older-than 30
       sudolens forensics remove artifacts "/Volumes/NO NAME" --apply --confirm "/Volumes/NO NAME"
     --apply needs --confirm repeating the exact target, then approval. Items move
     to the Trash unless --permanent is given. Artifact types: appledouble (orphaned
     ._* sidecars), ds-store, spotlight (.Spotlight-V100), xattr (quarantine,
     provenance and download markers; not recoverable from the Trash).

  6. Watch files and persistence folders:
       sudolens forensics list recent-files | new | audit | diff | watch

  7. Interactive Menu:
       sudolens forensics
"""
    parser = argparse.ArgumentParser(
        prog="sudolens forensics",
        description="macOS Volume & File Forensics CLI",
        epilog=epilog_text,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,  # `--app` must not pass for `--apply`: the TUI looks for the literal flag
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON (also accepted after the subcommand)")
    subparsers = parser.add_subparsers(dest="subcommand", help="Forensics subcommands")

    scan_p = subparsers.add_parser("scan", help="Scan a volume or directory for AppleDoubles and metadata")
    scan_p.add_argument("path", help="Target path or mount point (e.g. /Volumes/NO NAME)")
    _json_flag(scan_p)

    insp_p = subparsers.add_parser("inspect", help="Deeply inspect a file or its AppleDouble sidecar")
    insp_p.add_argument("file", help="Path to a file or a ._* AppleDouble file")
    _json_flag(insp_p)

    corr_p = subparsers.add_parser("correlate", help="Correlate volume evidence with local Mac host")
    corr_p.add_argument("volume", help="Volume mount point (e.g. /Volumes/NO NAME)")
    _json_flag(corr_p)

    spot_p = subparsers.add_parser("spotlight", help="Inspect Spotlight configuration on external volume")
    spot_p.add_argument("volume", help="Volume mount point (e.g. /Volumes/NO NAME)")
    _json_flag(spot_p)

    art_p = subparsers.add_parser(
        "artifacts", help="List stray artifacts that `clean` could remove (read-only)")
    art_p.add_argument("path", help="Volume or folder to examine")
    art_p.add_argument("--type", action="append", choices=["appledouble", "ds-store", "spotlight", "xattr", "quarantine"],
                       help="Artifact type to include; repeat for several (default: appledouble and ds-store). quarantine removes the Gatekeeper download flag and is never included implicitly")
    art_p.add_argument("--older-than", type=int, metavar="DAYS", help="Only artifacts last modified at least DAYS ago")
    _json_flag(art_p)

    clean_p = subparsers.add_parser(
        "clean", help="Preview or remove stray artifacts (previews unless --apply is given)")
    clean_p.add_argument("path", help="Volume or folder to clean (system locations are refused)")
    clean_p.add_argument("--type", action="append", choices=["appledouble", "ds-store", "spotlight", "xattr", "quarantine"],
                         help="Artifact type to include; repeat for several (default: appledouble and ds-store). quarantine removes the Gatekeeper download flag and is never included implicitly")
    clean_p.add_argument("--older-than", type=int, metavar="DAYS", help="Only artifacts last modified at least DAYS ago")
    clean_p.add_argument("--dry-run", action="store_true", help="Preview only (this is already the default)")
    clean_p.add_argument("--apply", action="store_true", help="Actually clean; needs --confirm and approval")
    clean_p.add_argument("--confirm", metavar="PATH", help="Repeat the exact target path to authorize --apply")
    clean_p.add_argument("--permanent", action="store_true", help="Remove permanently instead of moving to the Trash")
    clean_p.add_argument("--yes", metavar="TOKEN", help="Approval token bound to this exact plan (the TUI supplies it)")
    _json_flag(clean_p)
    for sub in subparsers.choices.values():
        sub.allow_abbrev = False
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()

    # If no arguments are passed, launch interactive menu
    if not argv:
        interactive_menu()
        return 0

    args = parser.parse_args(argv)
    args.json = getattr(args, "json", False)

    if not args.subcommand:
        interactive_menu(json_output=args.json)
        return 0

    if args.subcommand == "scan":
        data = ForensicScanner.scan(args.path)
        _print_scan(data, args.path, args.json)
        return 1 if check_volume(args.path) else 0

    if args.subcommand == "inspect":
        summary = inspect_file(args.file)
        _print_inspection(summary, args.file, args.json)
        return 0 if summary.get("exists", True) else 1

    if args.subcommand == "correlate":
        res = HostCorrelator.correlate(args.volume)
        _print_correlation(res, args.volume, args.json)
        return 1 if check_volume(args.volume) else 0

    if args.subcommand == "spotlight":
        problem = check_volume(args.volume)
        res = SpotlightInspector.inspect(args.volume)
        if problem:
            res["access_errors"] = [problem]
        _print_spotlight(res, args.volume, args.json)
        return 1 if problem else 0

    if args.subcommand == "artifacts":
        return run_artifacts(args)

    if args.subcommand == "clean":
        return run_clean(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
