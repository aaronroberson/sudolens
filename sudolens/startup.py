#!/usr/bin/env python3
"""Startup item manager for sudolens CLI."""

import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
from datetime import datetime
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from xml.parsers.expat import ExpatError
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None


@dataclass
class StartupItem:
    name: str
    label: str
    path: str
    type: str
    status: str
    pid: Optional[int] = None
    user: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class StartupManager:
    """Manage macOS startup items."""

    LAUNCH_AGENT_PATHS = [
        os.path.expanduser("~/Library/LaunchAgents"),
        "/Library/LaunchAgents",
        "/System/Library/LaunchAgents",
    ]

    LAUNCH_DAEMON_PATHS = [
        "/Library/LaunchDaemons",
        "/System/Library/LaunchDaemons",
    ]

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.inventory_errors = []

    def _run_cmd(self, cmd: List[str], stderr: bool = True, timeout: int = 30) -> tuple[bool, str]:
        """Run a bounded collector directly so timeout also stops the child."""
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return result.returncode == 0, result.stdout + (result.stderr if stderr else "")
        except subprocess.TimeoutExpired:
            return False, "Command timed out"
        except Exception as e:
            return False, str(e)

    def _read_plist_label(self, plist_path: str) -> Optional[str]:
        try:
            success, output = self._run_cmd(["defaults", "read", plist_path, "Label"], stderr=False)
            if success and output.strip():
                return output.strip()
        except Exception:
            pass
        return os.path.basename(plist_path).replace(".plist", "")

    def _safe_listdir(self, path: str) -> List[str]:
        """Return directory entries without raising on missing or protected paths."""
        try:
            return sorted(os.listdir(path)) if os.path.isdir(path) else []
        except Exception:
            return []

    def _command_exists(self, command: str) -> bool:
        return shutil.which(command) is not None

    def _file_record(self, path: str, item_type: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Build a compact, JSON-safe file inventory record."""
        record = {
            "type": item_type,
            "path": path,
            "exists": os.path.exists(path),
        }
        try:
            stat = os.stat(path)
            record.update({
                "mode": oct(stat.st_mode & 0o7777),
                "uid": stat.st_uid,
                "gid": stat.st_gid,
                "size": stat.st_size,
                "modified": int(stat.st_mtime),
                "executable": bool(stat.st_mode & 0o111),
            })
        except Exception:
            pass
        if extra:
            record.update(extra)
        return record

    def _read_plist_metadata(self, plist_path: str) -> Dict[str, Any]:
        """Read launchd plist metadata used for startup inventory."""
        metadata: Dict[str, Any] = {
            "label": os.path.basename(plist_path).replace(".plist", ""),
            "program": None,
            "program_arguments": [],
            "run_at_load": None,
            "keep_alive": None,
            "disabled": None,
        }
        try:
            with open(plist_path, "rb") as plist_file:
                raw = plist_file.read()
            try:
                data = plistlib.loads(raw)
            except ExpatError:
                # Some Apple plists ship a malformed XML prolog (for example unquoted
                # attributes in <?xml version=1.0 ...?>) that launchd and plutil accept.
                # Retry from the <plist> element with a normalized opening tag (the same
                # file can also lose the quotes in <plist version=1.0>).
                start = raw.find(b"<plist")
                if start < 0:
                    raise
                data = plistlib.loads(re.sub(rb"<plist\b[^>]*>", b'<plist version="1.0">', raw[start:], count=1))
            metadata.update({
                "label": data.get("Label") or metadata["label"],
                "program": data.get("Program"),
                "program_arguments": data.get("ProgramArguments") or [],
                "run_at_load": data.get("RunAtLoad"),
                "keep_alive": data.get("KeepAlive"),
                "disabled": data.get("Disabled"),
                "working_directory": data.get("WorkingDirectory"),
                "start_interval": data.get("StartInterval"),
                "pidfile": data.get("PIDFile"),
                "start_calendar_interval": data.get("StartCalendarInterval"),
                "mach_services": sorted((data.get("MachServices") or {}).keys()),
                "sockets": sorted((data.get("Sockets") or {}).keys()),
                "watch_paths": data.get("WatchPaths") or [],
                "queue_directories": data.get("QueueDirectories") or [],
                "standard_out_path": data.get("StandardOutPath"),
                "standard_error_path": data.get("StandardErrorPath"),
            })
        except Exception as e:
            metadata["read_error"] = str(e)
        return metadata

    def _collect_launch_plist_inventory(self) -> List[Dict[str, Any]]:
        """Collect LaunchAgent/LaunchDaemon plist metadata across known locations."""
        inventory = []
        path_types = [
            *(("launch_agent", path) for path in self.LAUNCH_AGENT_PATHS),
            *(("launch_daemon", path) for path in self.LAUNCH_DAEMON_PATHS),
        ]
        for item_type, directory in path_types:
            for filename in self._safe_listdir(directory):
                if not filename.endswith(".plist"):
                    continue
                path = os.path.join(directory, filename)
                metadata = self._read_plist_metadata(path)
                record = self._file_record(path, item_type, metadata)
                record["name"] = filename.replace(".plist", "")
                record["location"] = directory
                inventory.append(record)
        return inventory

    def _collect_agents(self) -> List[StartupItem]:
        """Collect user agents without printing."""
        items = []
        user_paths = [
            os.path.expanduser("~/Library/LaunchAgents"),
            "/Library/LaunchAgents"
        ]
        for path in user_paths:
            if os.path.exists(path):
                for f in os.listdir(path):
                    if f.endswith('.plist'):
                        plist_path = os.path.join(path, f)
                        metadata = self._read_plist_metadata(plist_path)
                        label = metadata.get("label") or self._read_plist_label(plist_path)
                        item = StartupItem(
                            name=f.replace('.plist', ''),
                            label=label or f.replace('.plist', ''),
                            path=plist_path,
                            type="agent",
                            status="unknown",
                            metadata=metadata
                        )
                        items.append(item)
        return items

    def _collect_daemons(self) -> List[StartupItem]:
        """Collect system daemons without printing."""
        items = []
        for path in self.LAUNCH_DAEMON_PATHS:
            if os.path.exists(path):
                for f in os.listdir(path):
                    if f.endswith('.plist'):
                        plist_path = os.path.join(path, f)
                        metadata = self._read_plist_metadata(plist_path)
                        label = metadata.get("label") or self._read_plist_label(plist_path)
                        item = StartupItem(
                            name=f.replace('.plist', ''),
                            label=label or f.replace('.plist', ''),
                            path=plist_path,
                            type="daemon",
                            status="unknown",
                            metadata=metadata
                        )
                        items.append(item)
        return items

    def _launchd_item_name(self, label: str) -> str:
        """Extract a meaningful name from a launchd label.

        Application-domain labels look like
        ``application.<bundle-id>.<numeric-id>[.<uuid>]``; the trailing
        numeric/UUID components are not useful names, so we keep the
        bundle-id portion. Other labels fall back to the last dot
        component.
        """
        if label.startswith("application."):
            rest = label[len("application."):]
            parts = [p for p in rest.split(".") if p]
            name_parts = []
            for part in parts:
                if part.isdigit() or (part.count("-") == 4 and len(part) >= 32):
                    break
                name_parts.append(part)
            if name_parts:
                return ".".join(name_parts)
            return rest
        return label.split(".")[-1] if "." in label else label

    def _collect_launchd_items(self) -> List[StartupItem]:
        """Collect launchd items without printing."""
        items = []
        success, output = self._run_cmd(["/bin/launchctl", "list"])
        if success and output.strip():
            for line in output.strip().split('\n')[1:]:
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    try:
                        pid = int(parts[0]) if parts[0] != "-" else None
                        status = parts[1]
                        label = parts[2]
                        item = StartupItem(
                            name=self._launchd_item_name(label),
                            label=label,
                            path="",
                            type="launchd",
                            status=status,
                            pid=pid
                        )
                        items.append(item)
                    except (ValueError, IndexError):
                        continue
        return items

    def _is_apple_system_item(self, item: StartupItem) -> bool:
        """Return True if the startup item is an Apple system item."""
        label = item.label or ""
        path = item.path or ""
        return label.startswith("com.apple.") or path.startswith("/System/")

    def _deduplicate(self, items: List[StartupItem]) -> List[StartupItem]:
        """Merge items sharing the same label, preferring plist entries and
        absorbing running status/pid from launchd observations."""
        by_label: Dict[str, StartupItem] = {}
        for item in items:
            key = item.label
            existing = by_label.get(key)
            if existing is None:
                by_label[key] = item
                continue
            # Prefer an entry that has a plist path over a launchd-only entry.
            if not existing.path and item.path:
                by_label[key] = item
                existing = item
            # Absorb running status / pid from launchd observations.
            if existing.pid is None and item.pid is not None:
                existing.pid = item.pid
                existing.status = item.status
            if existing.status == "unknown" and item.status != "unknown":
                existing.status = item.status
        return list(by_label.values())

    def _get_all_items(self) -> List[StartupItem]:
        """Get all startup items without printing."""
        items = []
        items.extend(self._collect_agents())
        items.extend(self._collect_daemons())
        items.extend(self._collect_launchd_items())
        return self._deduplicate(items)

    def list_all(self, json_output: bool = False, sort_by: str = "name", include_system: bool = False) -> List[StartupItem]:
        """List all startup items."""
        items = self._get_all_items()
        if not include_system:
            items = [i for i in items if not self._is_apple_system_item(i)]
        items = self._sort_items(items, sort_by)

        if json_output:
            print(json.dumps([{
                "name": i.name,
                "label": i.label,
                "path": i.path,
                "type": i.type,
                "status": i.status,
                "pid": i.pid
            } for i in items], indent=2))
            return items

        if RICH_AVAILABLE and console:
            table = Table(title="Startup Items")
            table.add_column("Name", style="cyan")
            table.add_column("Label", style="green")
            table.add_column("PID", style="yellow")
            table.add_column("Status")

            for item in items:
                table.add_row(
                    item.name[:30],
                    item.label[:40],
                    str(item.pid) if item.pid else "-",
                    item.status
                )
            console.print(table)
        else:
            print(f"{'Name':<30} {'Label':<50} {'PID':<8} {'Status'}")
            print("-" * 100)
            for item in items:
                print(f"{item.name:<30} {item.label:<50} {str(item.pid) if item.pid else '-':<8} {item.status}")

        return items

    def _sort_items(self, items: List[StartupItem], sort_by: str) -> List[StartupItem]:
        """Sort items by the specified key."""
        if sort_by == "name":
            return sorted(items, key=lambda x: x.name.lower())
        elif sort_by == "label":
            return sorted(items, key=lambda x: x.label.lower())
        elif sort_by == "pid":
            return sorted(items, key=lambda x: x.pid if x.pid else 0)
        elif sort_by == "type":
            return sorted(items, key=lambda x: (x.type, x.name.lower()))
        elif sort_by == "path":
            return sorted(items, key=lambda x: (x.path or "").lower())
        elif sort_by == "status":
            return sorted(items, key=lambda x: (x.status or "").lower())
        return items

    def list_agents(self, json_output: bool = False, sort_by: str = "name") -> List[StartupItem]:
        """List user launch agents only."""
        items = self._collect_agents()
        items = self._sort_items(items, sort_by)

        if json_output:
            print(json.dumps([{"name": i.name, "label": i.label, "path": i.path, "type": i.type, "status": i.status} for i in items], indent=2))
            return items

        if RICH_AVAILABLE and console:
            table = Table(title="User Launch Agents")
            table.add_column("Name", style="cyan")
            table.add_column("Label", style="green")
            table.add_column("Path", style="magenta")
            for item in items:
                table.add_row(item.name, item.label, item.path)
            console.print(table)
        else:
            for item in items:
                print(f"{item.name}: {item.label} -> {item.path}")

        return items

    def list_daemons(self, json_output: bool = False, sort_by: str = "name") -> List[StartupItem]:
        """List system daemons only."""
        items = self._collect_daemons()
        items = self._sort_items(items, sort_by)

        if json_output:
            print(json.dumps([{"name": i.name, "label": i.label, "path": i.path, "type": i.type, "status": i.status} for i in items], indent=2))
            return items

        if RICH_AVAILABLE and console:
            table = Table(title="System LaunchDaemons")
            table.add_column("Name", style="cyan")
            table.add_column("Label", style="green")
            table.add_column("Path", style="magenta")
            for item in items:
                table.add_row(item.name, item.label, item.path)
            console.print(table)
        else:
            for item in items:
                print(f"{item.name}: {item.label} -> {item.path}")

        return items

    def list_cron(self, json_output: bool = False) -> List[Dict[str, str]]:
        """List cron jobs."""
        success, output = self._run_cmd(["/usr/bin/crontab", "-l"])
        if not success and "no crontab" not in output.lower():
            raise RuntimeError("User crontab unavailable")
        jobs = []
        if success and output.strip():
            for line in output.strip().split('\n'):
                if line and not line.startswith("#"):
                    jobs.append({"entry": line})

        if json_output:
            print(json.dumps(jobs, indent=2))
            return jobs

        if not jobs:
            print("No cron jobs")
        else:
            print("Cron jobs:")
            for job in jobs:
                print(f"  {job['entry']}")

        return jobs

    def collect_login_items(self) -> List[Dict[str, Any]]:
        """Collect user login items through System Events when osascript is available."""
        if not self._command_exists("osascript"):
            self.inventory_errors.append({"error": "Login items unavailable without osascript."})
            return []

        script = "\n".join([
            'tell application "System Events"',
            "set sudolensLoginRows to {}",
            "repeat with loginItem in login items",
            "set itemName to name of loginItem",
            'set itemPath to ""',
            "try",
            "set itemPath to path of loginItem",
            "end try",
            "set itemHidden to hidden of loginItem",
            "set end of sudolensLoginRows to itemName & tab & itemPath & tab & itemHidden",
            "end repeat",
            "set AppleScript's text item delimiters to linefeed",
            "return sudolensLoginRows as text",
            "end tell",
        ])
        success, output = self._run_cmd(["osascript", "-e", script], stderr=False)
        items = []
        if not success:
            self.inventory_errors.append({"error": "Login items unavailable from System Events."})
            return items

        for line in output.strip().splitlines():
            parts = line.split("\t")
            if not parts or not parts[0]:
                continue
            items.append({
                "type": "login_item",
                "name": parts[0],
                "path": parts[1] if len(parts) > 1 else "",
                "hidden": (parts[2].lower() == "true") if len(parts) > 2 else None,
                "source": "System Events",
            })
        return items

    def collect_cron_inventory(self) -> List[Dict[str, Any]]:
        """Collect user and system cron-style startup entries."""
        inventory: List[Dict[str, Any]] = []

        success, output = self._run_cmd(["crontab", "-l"], stderr=False)
        if success and output.strip():
            for line_no, line in enumerate(output.splitlines(), 1):
                entry = line.strip()
                if entry and not entry.startswith("#"):
                    inventory.append({
                        "type": "user_crontab",
                        "path": "crontab",
                        "line": line_no,
                        "entry": entry,
                    })

        cron_files = ["/etc/crontab"]
        cron_dirs = ["/etc/cron.d"]
        for directory in cron_dirs:
            for filename in self._safe_listdir(directory):
                cron_files.append(os.path.join(directory, filename))

        for path in cron_files:
            if not os.path.exists(path):
                continue
            record = self._file_record(path, "cron_file")
            entries = []
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as cron_file:
                    for line_no, line in enumerate(cron_file, 1):
                        entry = line.strip()
                        if entry and not entry.startswith("#"):
                            entries.append({"line": line_no, "entry": entry})
            except Exception as e:
                record["read_error"] = str(e)
            record["entries"] = entries
            inventory.append(record)

        return inventory

    def collect_periodic_inventory(self) -> List[Dict[str, Any]]:
        """Collect periodic scripts used by periodic(8)."""
        inventory = []
        roots = [
            "/etc/periodic",
            "/usr/local/etc/periodic",
            "/opt/homebrew/etc/periodic",
        ]
        for root in roots:
            for cadence in ("daily", "weekly", "monthly"):
                directory = os.path.join(root, cadence)
                for filename in self._safe_listdir(directory):
                    path = os.path.join(directory, filename)
                    if os.path.isfile(path):
                        inventory.append(self._file_record(path, "periodic_script", {
                            "name": filename,
                            "cadence": cadence,
                            "location": directory,
                        }))
        return inventory

    def collect_shell_profile_inventory(self) -> List[Dict[str, Any]]:
        """Collect shell startup profile files that can launch commands at login/shell start."""
        home = str(Path.home())
        paths = [
            os.path.join(home, ".zprofile"),
            os.path.join(home, ".zshrc"),
            os.path.join(home, ".zlogin"),
            os.path.join(home, ".zshenv"),
            os.path.join(home, ".bash_profile"),
            os.path.join(home, ".bashrc"),
            os.path.join(home, ".profile"),
            os.path.join(home, ".config/fish/config.fish"),
            "/etc/profile",
            "/etc/bashrc",
            "/etc/zprofile",
            "/etc/zshrc",
            "/etc/zshenv",
            "/etc/fish/config.fish",
        ]
        inventory = []
        suspicious_tokens = ("launchctl", "osascript", "curl ", "wget ", "nc ", "python ", "python3 ")
        for path in paths:
            if not os.path.exists(path):
                continue
            record = self._file_record(path, "shell_profile")
            matches = []
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as profile:
                    for line_no, line in enumerate(profile, 1):
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        lower = stripped.lower()
                        if any(token in lower for token in suspicious_tokens):
                            matches.append({"line": line_no, "entry": stripped[:300]})
            except Exception as e:
                record["read_error"] = str(e)
            record["notable_entries"] = matches
            inventory.append(record)
        return inventory

    def collect_privileged_helper_inventory(self) -> List[Dict[str, Any]]:
        """Collect privileged helper tools installed outside launchd plist directories."""
        inventory = []
        for directory in ["/Library/PrivilegedHelperTools", "/System/Library/PrivilegedHelperTools"]:
            for filename in self._safe_listdir(directory):
                path = os.path.join(directory, filename)
                if os.path.isfile(path):
                    inventory.append(self._file_record(path, "privileged_helper", {
                        "name": filename,
                        "location": directory,
                    }))
        return inventory

    def collect_system_extension_inventory(self) -> List[Dict[str, Any]]:
        """Collect system extensions when systemextensionsctl is available."""
        if not self._command_exists("systemextensionsctl"):
            return []
        success, output = self._run_cmd(["systemextensionsctl", "list"], stderr=False)
        if not success or not output.strip():
            return []

        inventory = []
        current_team = None
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("systemextensionsctl", "---")):
                continue
            if line.endswith(":") and "[" not in line:
                current_team = line.rstrip(":")
                continue
            if "[" in line and "]" in line:
                state = line[line.find("[") + 1:line.find("]")]
                remainder = line[line.find("]") + 1:].strip()
                parts = remainder.split()
                bundle_id = parts[0] if parts else ""
                version = parts[1].strip("()") if len(parts) > 1 and parts[1].startswith("(") else ""
                inventory.append({
                    "type": "system_extension",
                    "team": current_team,
                    "state": state,
                    "bundle_id": bundle_id,
                    "version": version,
                    "raw": line,
                })
            else:
                inventory.append({"type": "system_extension", "team": current_team, "raw": line})
        return inventory

    def collect_kernel_extension_inventory(self) -> List[Dict[str, Any]]:
        """Collect loaded kernel extensions through kmutil or kextstat when available."""
        if self._command_exists("kmutil"):
            success, output = self._run_cmd(["kmutil", "showloaded"], stderr=False)
            source = "kmutil showloaded"
        elif self._command_exists("kextstat"):
            success, output = self._run_cmd(["kextstat"], stderr=False)
            source = "kextstat"
        else:
            return []

        if not success or not output.strip():
            return []

        inventory = []
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line or line.lower().startswith(("index", "no variant")):
                continue
            bundle_id = ""
            for token in line.split():
                if "." in token and not token.replace(".", "").isdigit():
                    bundle_id = token.strip("<>()")
                    break
            inventory.append({
                "type": "kernel_extension",
                "bundle_id": bundle_id,
                "source": source,
                "raw": line,
            })
        return inventory

    def collect_background_item_inventory(self) -> List[Dict[str, Any]]:
        """Collect background items when macOS exposes them through sfltool."""
        source = "sfltool dumpbtm"
        success, output = self._run_cmd(["/usr/bin/sfltool", "dumpbtm"], stderr=False, timeout=5)
        if not success or not output.strip():
            self.inventory_errors.append({"error": "Background items unavailable from sfltool."})
            return []
        try:
            parsed = json.loads(output)
            return [{"type": "background_items", "source": source, "items": parsed}]
        except json.JSONDecodeError:
            return [{"type": "background_item", "source": source, "raw": line.strip()}
                    for line in output.splitlines() if line.strip()]

    def comprehensive_inventory(self, json_output: bool = False) -> Dict[str, Any]:
        """Collect a broad startup/persistence inventory without changing system state."""
        self.inventory_errors = []
        inventory = {
            "launch_plists": self._collect_launch_plist_inventory(),
            "login_items": self.collect_login_items(),
            "cron": self.collect_cron_inventory(),
            "periodic": self.collect_periodic_inventory(),
            "shell_profiles": self.collect_shell_profile_inventory(),
            "privileged_helpers": self.collect_privileged_helper_inventory(),
            "system_extensions": self.collect_system_extension_inventory(),
            "kernel_extensions": self.collect_kernel_extension_inventory(),
            "background_items": self.collect_background_item_inventory(),
        }

        if json_output:
            print(json.dumps({**inventory, "errors": self.inventory_errors}, indent=2))
        return inventory

    def comprehensive_audit(self, json_output: bool = False, *, quiet: bool = False) -> List[Dict[str, Any]]:
        """Audit expanded startup/persistence inventory for review-worthy entries."""
        inventory = self.comprehensive_inventory(json_output=False)
        findings: List[Dict[str, Any]] = []
        writable_locations = ("/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/")
        network_tokens = ("curl ", "wget ", "nc ", "ncat ", "socat ", "osascript", "python ", "python3 ")

        for item in inventory["launch_plists"]:
            reasons = []
            label = item.get("label") or item.get("name") or ""
            path = item.get("path") or ""
            is_apple_system_item = label.startswith("com.apple.") or path.startswith("/System/")
            program = item.get("program") or ""
            program_args = " ".join(str(arg) for arg in item.get("program_arguments") or [])
            command_text = f"{program} {program_args}".strip()
            if not is_apple_system_item and any(command_text.startswith(location) or location in command_text for location in writable_locations):
                reasons.append("Launch plist references a user-writable or temporary location")
            if not is_apple_system_item and item.get("run_at_load") is True and item.get("keep_alive"):
                reasons.append("Runs at load and is configured to stay alive")
            if not is_apple_system_item and any(token in command_text.lower() for token in network_tokens):
                reasons.append("Launch plist command includes network/script execution tooling")
            if not is_apple_system_item and item.get("read_error"):
                reasons.append("Could not parse plist")
            if reasons:
                findings.append({
                    "risk": "REVIEW",
                    "section": "launch_plists",
                    "item": label or path,
                    "path": path,
                    "reasons": reasons,
                })

        for item in inventory["cron"]:
            entries = item.get("entries") or [{"entry": item.get("entry", "")}]
            for entry in entries:
                text = entry.get("entry", "").lower()
                reasons = []
                if any(token in text for token in network_tokens):
                    reasons.append("Cron entry includes network/script execution tooling")
                if any(location in text for location in writable_locations):
                    reasons.append("Cron entry references a user-writable or temporary location")
                if reasons:
                    findings.append({
                        "risk": "REVIEW",
                        "section": "cron",
                        "item": item.get("path"),
                        "line": entry.get("line") or item.get("line"),
                        "reasons": reasons,
                    })

        for item in inventory["periodic"]:
            if item.get("path", "").startswith(("/usr/local/", "/opt/homebrew/")):
                findings.append({
                    "risk": "LOW",
                    "section": "periodic",
                    "item": item.get("name"),
                    "path": item.get("path"),
                    "reasons": ["Third-party periodic script runs on a schedule"],
                })

        for item in inventory["shell_profiles"]:
            if item.get("notable_entries"):
                findings.append({
                    "risk": "REVIEW",
                    "section": "shell_profiles",
                    "item": item.get("path"),
                    "path": item.get("path"),
                    "reasons": ["Shell profile contains command patterns worth reviewing"],
                    "entries": item.get("notable_entries"),
                })

        for item in inventory["privileged_helpers"]:
            if item.get("path", "").startswith("/Library/PrivilegedHelperTools"):
                findings.append({
                    "risk": "LOW",
                    "section": "privileged_helpers",
                    "item": item.get("name"),
                    "path": item.get("path"),
                    "reasons": ["Third-party privileged helper tool is installed"],
                })

        for item in inventory["system_extensions"]:
            if "activated" in str(item.get("state", "")).lower() or item.get("bundle_id"):
                findings.append({
                    "risk": "LOW",
                    "section": "system_extensions",
                    "item": item.get("bundle_id") or item.get("raw"),
                    "reasons": ["System extension is present"],
                    "raw": item.get("raw"),
                })

        for item in inventory["kernel_extensions"]:
            bundle_id = item.get("bundle_id") or ""
            if bundle_id and not bundle_id.startswith("com.apple."):
                findings.append({
                    "risk": "REVIEW",
                    "section": "kernel_extensions",
                    "item": bundle_id,
                    "reasons": ["Non-Apple kernel extension is loaded"],
                    "raw": item.get("raw"),
                })

        for item in inventory["background_items"]:
            findings.append({
                "risk": "LOW",
                "section": "background_items",
                "item": item.get("source"),
                "reasons": ["Background item data is discoverable and should be reviewed"],
                "raw": item.get("raw"),
            })

        risk_order = {"HIGH": 0, "MEDIUM": 1, "REVIEW": 2, "LOW": 3}
        findings.sort(key=lambda x: risk_order.get(str(x.get("risk") or "LOW"), 4))

        if quiet:
            return findings
        if json_output:
            print(json.dumps(findings, indent=2))
            return findings

        if not findings and self.inventory_errors:
            print("No findings in the available sources.")
            return findings
        if not findings:
            print("✓ No expanded startup/persistence findings found.")
            return findings

        print("=== Comprehensive Startup/Persistence Audit ===\n")
        for finding in findings:
            print(f"[{finding.get('risk')}] {finding.get('section')}: {finding.get('item')}")
            for reason in finding.get("reasons", []):
                print(f"  - {reason}")
            if finding.get("path"):
                print(f"  Path: {finding['path']}")
        return findings

    @staticmethod
    def _user_agent(label: str, *, create: bool = False) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", label):
            raise ValueError("Invalid LaunchAgent label")
        folder = Path.home() / "Library" / "LaunchAgents"
        path = folder / f"{label}.plist"
        if folder.is_symlink() or path.is_symlink():
            raise ValueError("Refusing a symlinked LaunchAgent or folder")
        if create:
            if path.exists():
                raise FileExistsError(f"LaunchAgent already exists: {path}")
        else:
            if not path.is_file():
                raise FileNotFoundError(f"Current-user LaunchAgent not found: {label}")
            with path.open("rb") as handle:
                data = plistlib.load(handle)
            if not isinstance(data, dict) or data.get("Label") != label:
                raise ValueError("LaunchAgent label does not match its file")
        return path

    def change_agent(self, label: str, action: str, *, dry_run: bool = False) -> Dict[str, Any]:
        """Only operate on the selected user's plist and GUI domain."""
        path = self._user_agent(label)
        domain = f"gui/{os.getuid()}"
        target = f"{domain}/{label}"
        launchctl = "/bin/launchctl"
        commands = []
        if action in {"enable", "disable"}:
            commands.append([launchctl, action, target])
        if action in {"enable", "start"}:
            commands.append([launchctl, "bootstrap", domain, str(path)])
        elif action in {"disable", "pause", "agent-remove"}:
            commands.append([launchctl, "bootout", target])
        else:
            raise ValueError("Unknown LaunchAgent operation")
        result = {"ok": True, "label": label, "action": action, "scope": "current user",
                  "dry_run": dry_run, "commands": [shlex.join(cmd) for cmd in commands]}
        if action == "agent-remove":
            root = Path.home() / "Library" / "Application Support" / "sudolens" / "StartupBackups"
            backup = root / datetime.now().strftime("%Y%m%d-%H%M%S-%f") / path.name
            result.update(backup=str(backup), executable_preserved=True, path=str(path))
        if dry_run:
            return result
        for cmd in commands:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
            if proc.returncode:
                detail = (proc.stderr + proc.stdout).strip()
                if cmd[1] == "bootout" and action != "pause" and "could not find service" in detail.lower():
                    continue
                if cmd[1] == "bootstrap" and action == "enable" and "already bootstrapped" in detail.lower():
                    continue
                prefix = f"{commands[0][1]} succeeded, but " if cmd != commands[0] else ""
                raise RuntimeError(f"{prefix}{cmd[1]} failed: {detail}")
        if action == "agent-remove":
            backup.parent.mkdir(parents=True, exist_ok=False)
            path.replace(backup)
        return result

    def remove_agent(self, label: str, *, dry_run: bool = False) -> Dict[str, Any]:
        return self.change_agent(label, "agent-remove", dry_run=dry_run)

    def managed_items(self) -> Dict[str, Any]:
        """Return current-user Login Items and LaunchAgents for actionable UI."""
        home = Path.home()
        errors = []
        success, output = self._run_cmd(["/bin/launchctl", "list"])
        if not success:
            errors.append({"error": "LaunchAgent status unavailable."})
        loaded_labels = {line.split()[-1] for line in output.splitlines()[1:] if line.split()}
        agents = []
        for path in sorted((home / "Library" / "LaunchAgents").glob("*.plist")):
            metadata = self._read_plist_metadata(str(path))
            if metadata.get("read_error"):
                errors.append({"error": f"Could not read {path.name}."})
                continue
            label = metadata.get("label", path.stem)
            state = "loaded" if label in loaded_labels else "not loaded"
            agents.append({"name": label, "label": label, "path": str(path), "type": "agent",
                           "status": state if success else "unknown"})
        try:
            login_items = self.login_item_action("list")["items"]
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            login_items = []
            errors.append({"error": f"Login items unavailable: {exc}"})
        return {"items": [*agents, *login_items], "scope": "current user", "errors": errors}

    def add_agent(self, label: str, program: str, arguments: Optional[List[str]] = None, *, dry_run: bool = False) -> Dict[str, Any]:
        """Create a current-user LaunchAgent that runs the selected executable."""
        executable = Path(program).expanduser().resolve()
        if executable.is_dir() and executable.suffix == ".app":
            program_arguments = ["/usr/bin/open", "-a", str(executable), *(arguments or [])]
        elif executable.is_file() and os.access(executable, os.X_OK):
            program_arguments = [str(executable), *(arguments or [])]
        else:
            raise ValueError("Program must be an executable file or a .app bundle")
        target = self._user_agent(label, create=True)
        data = {"Label": label, "ProgramArguments": program_arguments, "RunAtLoad": True, "KeepAlive": False}
        if dry_run:
            return {"ok": True, "dry_run": True, "path": str(target), "plist": data,
                    "commands": [shlex.join(program_arguments)]}
        payload = plistlib.dumps(data, sort_keys=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as handle:
            handle.write(payload)
        return {"ok": True, "type": "agent", "label": label, "path": str(target)}

    def login_item_action(self, action: str, name: str = "", path: str = "", *, dry_run: bool = False) -> Dict[str, Any]:
        """List or change Login Items through System Events (current user)."""
        values = []
        if action == "list":
            script = '\n'.join([
                'tell application "System Events"',
                'set loginItemNames to name of every login item',
                'if loginItemNames is {} then return ""',
                'set AppleScript\'s text item delimiters to linefeed',
                'return loginItemNames as text',
                'end tell',
            ])
        elif action == "add":
            app = Path(path).expanduser().resolve()
            if not name.strip() or not path.strip() or not app.exists():
                raise ValueError("A name and existing application path are required")
            values = [name, str(app)]
            script = ('on run argv\nset itemName to item 1 of argv\nset itemPath to item 2 of argv\n'
                      'tell application "System Events" to make login item at end with properties '
                      '{name:itemName, path:itemPath, hidden:false}\nend run')
        elif action == "remove":
            if not name.strip():
                raise ValueError("Login Item name is required")
            values = [name]
            script = ('on run argv\nset itemName to item 1 of argv\n'
                      'tell application "System Events" to delete login item itemName\nend run')
        else:
            raise ValueError("Login Item action must be list, add, or remove")
        cmd = ["/usr/bin/osascript", "-e", script, *values]
        if dry_run:
            return {"ok": True, "dry_run": True, "commands": [shlex.join(cmd)]}
        result = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
        output = (result.stdout + result.stderr).strip()
        if result.returncode:
            raise RuntimeError(output or "System Events could not manage Login Items")
        if action == "list":
            names = [part.strip() for part in result.stdout.splitlines() if part.strip()]
            return {"items": [{"name": item, "label": item, "type": "login_item", "status": "enabled"} for item in names], "scope": "current user"}
        return {"ok": True, "action": action, "name": name, "path": path or None}

    def list_running(self, json_output: bool = False, sort_by: str = "pid") -> List[StartupItem]:
        """List currently running launchd items with PIDs."""
        items = []
        success, output = self._run_cmd(["/bin/launchctl", "list"])
        if not success:
            raise RuntimeError("Running launch jobs unavailable")
        if success and output.strip():
            for line in output.strip().split('\n')[1:]:
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    try:
                        pid = int(parts[0]) if parts[0] != "-" else None
                        status = parts[1]
                        label = parts[2]
                        if pid and pid > 0:
                            item = StartupItem(
                                name=self._launchd_item_name(label),
                                label=label,
                                path="",
                                type="launchd",
                                status="running",
                                pid=pid
                            )
                            items.append(item)
                    except (ValueError, IndexError):
                        continue

        items = self._sort_items(items, sort_by)

        if json_output:
            print(json.dumps([{
                "name": i.name,
                "label": i.label,
                "path": i.path,
                "type": i.type,
                "status": i.status,
                "pid": i.pid
            } for i in items], indent=2))
            return items

        if RICH_AVAILABLE and console:
            table = Table(title="Running Daemons")
            table.add_column("Name", style="cyan")
            table.add_column("Label", style="green")
            table.add_column("PID", style="yellow")
            table.add_column("Status", style="green")
            for item in items:
                table.add_row(item.name[:30], item.label[:50], str(item.pid), item.status)
            console.print(table)
        else:
            print(f"{'Name':<30} {'Label':<50} {'PID':<8} {'Status'}")
            print("-" * 100)
            for item in items:
                print(f"{item.name:<30} {item.label:<50} {str(item.pid):<8} {item.status}")

        return items

    def list_disabled(self, json_output: bool = False, sort_by: str = "type") -> List[StartupItem]:
        """Report explicit disabled overrides, never infer them from a missing PID."""
        success, output = self._run_cmd(["/bin/launchctl", "print-disabled", f"gui/{os.getuid()}"])
        if not success or "disabled services" not in output:
            raise RuntimeError("Disabled LaunchAgent status unavailable")
        labels = set(re.findall(r'"([^"]+)"\s*=>\s*(?:disabled|true)\b', output))
        disabled = [item for item in self._collect_agents() if item.label in labels]

        disabled = self._sort_items(disabled, sort_by)

        if json_output:
            print(json.dumps([{
                "name": i.name,
                "label": i.label,
                "path": i.path,
                "type": i.type,
                "status": "disabled"
            } for i in disabled], indent=2))
            return disabled

        if RICH_AVAILABLE and console:
            table = Table(title="Disabled LaunchAgents")
            table.add_column("Name", style="cyan")
            table.add_column("Label", style="green")
            table.add_column("Path", style="magenta")
            table.add_column("Type", style="yellow")
            for item in disabled:
                table.add_row(item.name[:30], item.label[:50], item.path[:60], item.type)
            console.print(table)
        else:
            print(f"{'Name':<30} {'Label':<50} {'Path':<60} {'Type'}")
            print("-" * 150)
            for item in disabled:
                print(f"{item.name:<30} {item.label:<50} {item.path:<60} {item.type}")

        return disabled

    def audit(self, json_output: bool = False, level: str = "all", *, quiet: bool = False) -> List[Dict[str, Any]]:
        """Audit startup items for suspicious entries."""
        items = self._get_all_items()
        results = []

        SUSPICIOUS_PATTERNS = {
            "HIGH": [
                "keylogger", "keystroke", "clipboard", "screenrec",
                "cryptominer", "crypto", "miner", "botnet",
                "rat", "trojan", "backdoor", "rootkit", "keylog",
            ],
            "MEDIUM": [
                "telemetry", "analytics", "tracking", "phonehome",
                "remote", "control", "admin", "vnc", "rdp",
                "screenshot", "webcam", "camera", "microphone",
            ],
            "LOW": [
                "updater", "update_check", "autoupdate", "crashreporter",
                "feedback", "diagnostic", "usage",
            ]
        }

        KNOWN_GOOD_PREFIXES = [
            "com.apple.", "com.apple.softwareupdate.",
            "com.google.", "com.google.Chrome.", "com.google.GoogleUpdater.",
            "com.microsoft.", "com.microsoft.teams.", "com.microsoft.OneDrive.",
            "com.adobe.", "com.adobe.acc.", "com.adobe.Creative-Cloud.",
            "com.1password.", "com.agilebits.",
            "com.slack.", "com.zoom.", "com.docker.",
            "com.spotify.", "com.valvesoftware.", "com.riotgames.",
            "com.sublimetext.", "com.jetbrains.", "com.vscode.",
            "com.docker.", "com.visualstudio.", "com.nodejs.",
            "com.github.", "com.slackhq.", "com.figma.",
            "org.freedesktop.", "org.gnome.", "org.kde.",
            "io.bottle.", "io.flask.", "io.pypi.",
            "com.amazon.", "com.netflix.", "com.facebook.",
            "com.twitter.", "com.discord.", "com.telegram.",
            "com.wireguard.", "com MullvadVPN.",
            "homebrew.mxcl.", "io.munki.",
        ]

        KNOWN_GOOD_NAMES = [
            "Spotify", "Slack", "Teams", "Zoom", "Chrome", "Firefox",
            "Docker", "Visual Studio", "VSCode", "1Password", "Figma",
            "Dropbox", "OneDrive", "iTerm", "Rectangle", "Raycast",
            "Hammerspoon", "BetterTouchTool", "KeyboardMaestro",
        ]

        for item in items:
            risk_level = "LOW"
            reasons = []

            label_lower = item.label.lower()

            for pat in SUSPICIOUS_PATTERNS["HIGH"]:
                if pat in label_lower:
                    risk_level = "HIGH"
                    reasons.append(f"Contains '{pat}'")
                    break

            if risk_level != "HIGH":
                for pat in SUSPICIOUS_PATTERNS["MEDIUM"]:
                    if pat in label_lower:
                        risk_level = "MEDIUM"
                        reasons.append(f"Contains '{pat}'")
                        break

            for good in KNOWN_GOOD_PREFIXES:
                if item.label.startswith(good):
                    risk_level = "OK"
                    break

            for name in KNOWN_GOOD_NAMES:
                if name.lower() in label_lower:
                    risk_level = "OK"
                    break

            program = (item.metadata or {}).get("program")
            arguments = (item.metadata or {}).get("program_arguments")
            if not program and isinstance(arguments, list) and arguments:
                program = arguments[0]
            if item.pid and isinstance(program, str) and os.path.isabs(program) and os.path.isfile(program):
                _, output = self._run_cmd(["/usr/bin/codesign", "-dvvv", program])
                if "not signed" in output.lower():
                    if risk_level == "OK":
                        risk_level = "REVIEW"
                    reasons.append("Unsigned binary")

            if item.path and os.path.exists(item.path):
                if os.access(item.path, os.X_OK):
                    if not os.stat(item.path).st_mode & 0o111:
                        if risk_level not in ("OK", "REVIEW"):
                            reasons.append("Not executable")

            if risk_level != "OK" and risk_level != "LOW" and reasons:
                results.append({
                    "item": item.label,
                    "risk": risk_level,
                    "reasons": reasons,
                    "pid": item.pid,
                    "status": item.status,
                    "path": item.path
                })

        results.sort(key=lambda x: {"HIGH": 0, "MEDIUM": 1, "REVIEW": 2, "LOW": 3, "OK": 4}[x.get("risk", "LOW")])

        if quiet:
            return results
        if json_output:
            print(json.dumps(results, indent=2))
            return results

        if not results:
            print("✓ No concerning startup items found.")
            return results

        if RICH_AVAILABLE and console:
            console.print("\n[bold]Startup Items Audit[/bold]\n")

            high = [r for r in results if r.get("risk") == "HIGH"]
            med = [r for r in results if r.get("risk") == "MEDIUM"]
            review = [r for r in results if r.get("risk") == "REVIEW"]

            if high:
                console.print("[bold red]⚠ HIGH RISK:[/bold red]")
                for r in high:
                    console.print(f"  • {r['item']}")
                    for reason in r['reasons']:
                        console.print(f"    └ {reason}")
                    if r.get('path'):
                        console.print(f"    └ {r['path'][:60]}...")

            if med:
                console.print("\n[bold yellow]⚡ MEDIUM RISK:[/bold yellow]")
                for r in med:
                    console.print(f"  • {r['item']}")
                    for reason in r['reasons']:
                        console.print(f"    └ {reason}")

            if review:
                console.print("\n[bold cyan]🔍 REVIEW:[/bold cyan]")
                for r in review:
                    console.print(f"  • {r['item']}")
                    for reason in r['reasons']:
                        console.print(f"    └ {reason}")

            console.print(f"\n[dim]Run 'sudolens system audit autoruns --json' for full details[/dim]")
        else:
            print("=== Startup Items Audit ===\n")
            for r in results:
                print(f"[{r.get('risk')}] {r['item']}")
                for reason in r.get('reasons', []):
                    print(f"  - {reason}")

        return results
