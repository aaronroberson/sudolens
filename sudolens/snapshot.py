#!/usr/bin/env python3
"""Snapshot module for sudolens CLI - capture, diff, restore and watch machine state.

Captures security settings (firewall, Gatekeeper, FileVault), sharing, TCC and
firewall details, and optionally network, startup items, DNS and profiles.
"""

import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from io import StringIO
from typing import Dict, List, Any, Optional
from datetime import datetime

from sudolens.command import (
    setup_completion,
    suggest_command,
    interactive_menu as cmd_interactive_menu,
    interactive_select,
)
from sudolens.command import pause_for_enter
from sudolens.safe_io import interval_arg, parse_interval
from sudolens.state import (
    settings_file,
    snapshots_dir,
    snapshot_watch_config_file,
    snapshot_watch_pid_file,
)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None

# Snapshot names become file names, so they are an allow-list, never a free-form path.
SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MIN_WATCH_INTERVAL = 30

# Restore: what snapshot restore can change, and what turning a setting off means.
RESTORABLE_SETTINGS = ("firewall", "firewall_stealth", "captive_portal", "bluetooth")
NOT_RESTORABLE_SETTINGS = {
    "filevault": "not restorable here: change FileVault in System Settings > Privacy & Security",
    "gatekeeper": "not restorable here: change Gatekeeper in System Settings > Privacy & Security",
}
WEAKENING_SETTINGS = ("firewall", "firewall_stealth")  # on -> off lowers protection
ON_DRIFT_CHOICES = ("ask", "restore")
ADMIN_SETTINGS = ("firewall", "firewall_stealth", "captive_portal")  # changing these needs administrator rights


@dataclass
class SnapshotSettings:
    firewall: bool
    firewall_stealth: bool
    gatekeeper: bool
    filevault: bool
    captive_portal: bool
    bluetooth: bool


@dataclass
class Snapshot:
    version: str
    timestamp: str
    hostname: str
    os_version: str
    settings: Dict[str, Any]
    custom_settings: Dict[str, Any]


class SnapshotManager:
    """Manage security setting snapshots."""

    SNAPSHOT_DIR: str = ""  # resolved per-instance from sudolens.state in __init__
    DEFAULT_SNAPSHOT = "default"
    SCHEMA_VERSION = "2.0"

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.SNAPSHOT_DIR = str(snapshots_dir())
        os.makedirs(self.SNAPSHOT_DIR, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.SNAPSHOT_DIR, 0o700)
        except OSError:
            pass
        self._tighten_existing_files()

    def _tighten_existing_files(self) -> None:
        """Snapshots saved by an older version may be group/world readable: make them owner-only."""
        try:
            names = os.listdir(self.SNAPSHOT_DIR)
        except OSError:
            return
        for entry in names:
            if not entry.endswith(".json"):
                continue
            path = os.path.join(self.SNAPSHOT_DIR, entry)
            try:
                info = os.lstat(path)
                if stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) != 0o600:
                    os.chmod(path, 0o600, follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass

    def _snapshot_path(self, name: str) -> str:
        """Path of snapshot ``name`` inside the snapshot folder; raises ValueError for anything unsafe."""
        if not isinstance(name, str) or not SNAPSHOT_NAME_RE.fullmatch(name):
            raise ValueError(
                f"invalid snapshot name {name!r}: use letters, digits, '.', '_' or '-' "
                "(start with a letter or digit, at most 64 characters)"
            )
        root = os.path.realpath(self.SNAPSHOT_DIR)
        path = os.path.realpath(os.path.join(root, f"{name}.json"))
        if os.path.dirname(path) != root:
            raise ValueError(f"invalid snapshot name {name!r}: resolves outside the snapshot folder")
        return os.path.join(self.SNAPSHOT_DIR, f"{name}.json")

    @staticmethod
    def _write_private(path: str, text: str) -> None:
        """Write ``text`` to ``path`` atomically with owner-only (0600) permissions."""
        directory = os.path.dirname(path)
        fd, tmp = tempfile.mkstemp(prefix=".snap-", dir=directory)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(text)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _run_cmd(self, cmd: str) -> tuple[bool, str]:
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=30
            )
            return result.returncode == 0, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)

    def _run_argv(self, argv: List[str]) -> tuple[bool, str]:
        """Run one fixed argv (no shell); returns (ok, stdout). stderr is discarded."""
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
            return result.returncode == 0, result.stdout
        except Exception as e:
            return False, str(e)

    def _argv_fact(self, argv: List[str]) -> Dict[str, Any]:
        success, output = self._run_argv(argv)
        return {"success": success, "output": output.strip()}

    def _get_hostname(self) -> str:
        success, output = self._run_cmd("hostname")
        return output.strip() if success else "unknown"

    def _get_os_version(self) -> str:
        success, output = self._run_cmd("sw_vers -productVersion")
        return output.strip() if success else "unknown"

    def _check_firewall(self) -> bool:
        success, output = self._run_cmd(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
        )
        return success and "enabled" in output.lower()

    def _check_stealth(self) -> bool:
        success, output = self._run_cmd(
            "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode"
        )
        return success and "is on" in output.lower()

    def _check_gatekeeper(self) -> bool:
        success, output = self._run_cmd("spctl --status")
        return success and "assessments enabled" in output

    def _check_filevault(self) -> bool:
        success, output = self._run_cmd("fdesetup status")
        return success and "FileVault is On" in output

    def _check_captive_portal(self) -> bool:
        success, output = self._run_cmd(
            "defaults read /Library/Preferences/SystemConfiguration/com.apple.captive.control Active"
        )
        return success and "true" in output.lower()

    def _check_bluetooth(self) -> bool:
        success, output = self._run_cmd("blueutil power")
        return success and "1" in output

    def capture(self, name: str | None = None, include_network: bool = False,
                include_startup: bool = False, include_custom: bool = True) -> str:
        """Capture current system state to a snapshot."""
        if name is None:
            name = datetime.now().strftime("%Y%m%d_%H%M%S")

        snapshot_path = self._snapshot_path(name)

        snapshot = {
            "version": self.SCHEMA_VERSION,
            "schema": {
                "name": "sudolens.snapshot",
                "version": self.SCHEMA_VERSION,
                "captured_sections": [
                    "settings",
                    "sharing",
                    "security_settings",
                    "tcc",
                    "profiles",
                    "firewall",
                    "dns",
                    "proxy",
                    "vpn",
                ],
            },
            "timestamp": datetime.now().isoformat(),
            "hostname": self._get_hostname(),
            "os_version": self._get_os_version(),
            "settings": {
                "firewall": self._check_firewall(),
                "firewall_stealth": self._check_stealth(),
                "gatekeeper": self._check_gatekeeper(),
                "filevault": self._check_filevault(),
                "captive_portal": self._check_captive_portal(),
                "bluetooth": self._check_bluetooth(),
            },
            "network": {},
            "startup": {},
            "sharing": self._capture_sharing(),
            "security_settings": self._capture_security_settings(),
            "tcc": self._capture_tcc_summary(),
            "profiles": self._capture_profiles(),
            "firewall": self._capture_firewall_details(),
            "dns": self._capture_dns(),
            "proxy": self._capture_proxy(),
            "vpn": self._capture_vpn(),
            "custom_settings": {},
        }

        if include_network:
            snapshot["schema"]["captured_sections"].append("network")
            snapshot["network"] = self._capture_network()

        if include_startup:
            snapshot["schema"]["captured_sections"].append("startup")
            snapshot["startup"] = self._capture_startup()

        if include_custom:
            snapshot["custom_settings"] = self._load_custom_settings()

        self._write_private(snapshot_path, json.dumps(snapshot, indent=2))

        print(f"Snapshot saved: {snapshot_path}")
        return snapshot_path

    def _capture_network(self) -> Dict[str, Any]:
        """Capture network state."""
        network = {"listening": [], "established": []}

        success, output = self._run_cmd("lsof -iTCP -sTCP:LISTEN -nP 2>/dev/null | tail -n +2")
        if success and output.strip():
            for line in output.strip().split('\n'):
                parts = line.split()
                if len(parts) >= 9:
                    try:
                        network["listening"].append({
                            "process": parts[0],
                            "pid": int(parts[1]),
                            "port": parts[8].split(":")[-1] if ":" in parts[8] else parts[8],
                        })
                    except (ValueError, IndexError):
                        pass

        success, output = self._run_cmd("lsof -iTCP -sTCP:ESTABLISHED -nP 2>/dev/null | tail -n +2")
        if success and output.strip():
            for line in output.strip().split('\n'):
                parts = line.split()
                if len(parts) >= 9:
                    try:
                        endpoint = parts[8]
                        local, remote = endpoint.split("->", 1) if "->" in endpoint else (endpoint, "")
                        network["established"].append({
                            "process": parts[0],
                            "pid": int(parts[1]),
                            "user": parts[2],
                            "local": local,
                            "remote": remote,
                        })
                    except (ValueError, IndexError):
                        pass

        return network

    def _capture_startup(self) -> Any:
        """Capture startup items."""
        try:
            from sudolens.startup import StartupManager
            manager = StartupManager(verbose=self.verbose)
            if hasattr(manager, "_get_all_items"):
                return {
                    "items": [
                        {
                            "name": getattr(item, "name", ""),
                            "label": getattr(item, "label", ""),
                            "path": getattr(item, "path", ""),
                            "type": getattr(item, "type", ""),
                            "status": getattr(item, "status", ""),
                            "pid": getattr(item, "pid", None),
                        }
                        for item in manager._get_all_items()
                    ],
                    "source": "sudolens.startup.StartupManager",
                }
        except Exception as e:
            if self.verbose:
                print(f"Startup module unavailable, using launchctl fallback: {e}")

        items = []
        success, output = self._run_cmd("launchctl list 2>/dev/null")
        if success and output.strip():
            for line in output.strip().split('\n')[1:]:
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    items.append(parts[2])
        return items

    def _capture_sharing(self) -> Dict[str, Any]:
        """Capture local sharing service state."""
        try:
            from sudolens.sharing import SharingManager
            return {
                "status": SharingManager(verbose=self.verbose).get_sharing_status(),
                "source": "sudolens.sharing.SharingManager",
            }
        except Exception as e:
            return {
                "available": False,
                "error": str(e),
                "facts": {
                    "remote_login": self._command_fact("systemsetup -getremotelogin 2>/dev/null"),
                    "screen_sharing": self._launchctl_loaded("com.apple.screensharing"),
                    "file_sharing": self._launchctl_loaded("smbd"),
                    "airdrop": self._command_fact(
                        "defaults read com.apple.NetworkBrowser BrowseAllInterfaces 2>/dev/null"
                    ),
                },
            }

    def _capture_security_settings(self) -> Dict[str, Any]:
        """Capture local security preference details."""
        try:
            from sudolens.security import SecuritySettings
            manager = SecuritySettings(verbose=self.verbose)
            return {
                "display": manager.get_display_settings(),
                "energy": manager.get_energy_settings(),
                "firewall": manager.get_firewall_connection_info(),
                "source": "sudolens.security.SecuritySettings",
            }
        except Exception as e:
            return {
                "available": False,
                "error": str(e),
                "display": {
                    "idle_time": self._command_fact("defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null"),
                    "password_after_sleep": self._command_fact(
                        "defaults read com.apple.screensaver askForPassword 2>/dev/null"
                    ),
                    "password_delay": self._command_fact(
                        "defaults read com.apple.screensaver askForPasswordDelay 2>/dev/null"
                    ),
                },
            }

    def _capture_tcc_summary(self) -> Dict[str, Any]:
        """Capture a TCC summary if an implementation is present."""
        try:
            from sudolens import tcc
        except Exception as e:
            return {"available": False, "error": str(e), "summary": {}}

        try:
            manager_cls = getattr(tcc, "TCCManager", None)
            if not manager_cls:
                return {"available": False, "error": "sudolens.tcc has no TCCManager", "summary": {}}
            manager = manager_cls(verbose=self.verbose)
            stdout = StringIO()
            stderr = StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                if hasattr(manager, "summary"):
                    summary = manager.summary()
                elif hasattr(manager, "list_permissions"):
                    permissions = manager.list_permissions()
                    summary = self._summarize_tcc_permissions(permissions)
                elif hasattr(manager, "list_all"):
                    permissions = manager.list_all()
                    summary = self._summarize_tcc_permissions(permissions)
                else:
                    summary = {"manager": manager_cls.__name__}
            return {
                "available": True,
                "summary": summary,
                "source": "sudolens.tcc.TCCManager",
                "messages": {
                    "stdout": stdout.getvalue().strip(),
                    "stderr": stderr.getvalue().strip(),
                },
            }
        except Exception as e:
            return {"available": False, "error": str(e), "summary": {}}

    def _summarize_tcc_permissions(self, permissions: Any) -> Dict[str, Any]:
        """Summarize TCC permissions without requiring a specific TCC API shape."""
        summary = {"total": 0, "by_service": {}, "by_auth_value": {}}
        if not isinstance(permissions, list):
            summary["raw_type"] = type(permissions).__name__
            return summary

        summary["total"] = len(permissions)
        for item in permissions:
            if isinstance(item, dict):
                service = item.get("service") or item.get("permission") or "unknown"
                auth = item.get("auth_value", item.get("allowed", item.get("status", "unknown")))
            else:
                service = getattr(item, "service", "unknown")
                auth = getattr(item, "auth_value", getattr(item, "allowed", getattr(item, "status", "unknown")))
            summary["by_service"][str(service)] = summary["by_service"].get(str(service), 0) + 1
            summary["by_auth_value"][str(auth)] = summary["by_auth_value"].get(str(auth), 0) + 1
        return summary

    def _capture_profiles(self) -> Dict[str, Any]:
        """Capture configuration profile facts."""
        installed = self._command_fact("profiles list -output stdout 2>/dev/null")
        mdm = self._command_fact("profiles status -type enrollment 2>/dev/null")
        return {
            "installed": installed,
            "mdm_enrollment": mdm,
            "profile_count": self._count_profile_lines(installed.get("output", "")),
        }

    def _capture_firewall_details(self) -> Dict[str, Any]:
        """Capture Application Firewall details."""
        commands = {
            "global_state": "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
            "stealth_mode": "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode",
            "logging": "/usr/libexec/ApplicationFirewall/socketfilterfw --getloggingmode",
            "block_all": "/usr/libexec/ApplicationFirewall/socketfilterfw --getblockall",
            "allows_signed": "/usr/libexec/ApplicationFirewall/socketfilterfw --getallowsigned",
        }
        return {key: self._command_fact(cmd) for key, cmd in commands.items()}

    def _capture_dns(self) -> Dict[str, Any]:
        """Capture DNS resolver facts."""
        return {
            "scutil_dns": self._command_fact("scutil --dns 2>/dev/null"),
            "network_services": self._capture_network_service_dns(),
        }

    def _capture_proxy(self) -> Dict[str, Any]:
        """Capture proxy configuration facts."""
        return {
            "scutil_proxy": self._command_fact("scutil --proxy 2>/dev/null"),
            "network_services": self._capture_network_service_proxies(),
        }

    def _capture_vpn(self) -> Dict[str, Any]:
        """Capture VPN/network extension facts."""
        return {
            "network_connections": self._command_fact("scutil --nc list 2>/dev/null"),
            "network_extensions": self._command_fact("systemextensionsctl list 2>/dev/null"),
        }

    def _command_fact(self, cmd: str) -> Dict[str, Any]:
        """Run a native command and return a fail-soft fact."""
        success, output = self._run_cmd(cmd)
        return {
            "success": success,
            "output": output.strip(),
        }

    def _launchctl_loaded(self, pattern: str) -> Dict[str, Any]:
        return self._command_fact(f"launchctl list 2>/dev/null | grep -i {pattern}")

    def _network_services(self) -> List[str]:
        success, output = self._run_argv(["networksetup", "-listallnetworkservices"])
        if not success:
            return []
        services = []
        for line in output.splitlines():
            line = line.strip()
            if not line or line.startswith("An asterisk"):
                continue
            service = line.lstrip("*")
            if service.startswith("-"):  # never let a service name be read as an option
                continue
            services.append(service)
        return services

    def _capture_network_service_dns(self) -> Dict[str, Any]:
        facts = {}
        for service in self._network_services():
            facts[service] = self._argv_fact(["networksetup", "-getdnsservers", service])
        return facts

    def _capture_network_service_proxies(self) -> Dict[str, Any]:
        facts = {}
        for service in self._network_services():
            facts[service] = {
                "web": self._argv_fact(["networksetup", "-getwebproxy", service]),
                "secure_web": self._argv_fact(["networksetup", "-getsecurewebproxy", service]),
                "socks": self._argv_fact(["networksetup", "-getsocksfirewallproxy", service]),
                "auto": self._argv_fact(["networksetup", "-getautoproxyurl", service]),
            }
        return facts

    def _count_profile_lines(self, output: str) -> int:
        count = 0
        for line in output.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith("attribute: profileidentifier:") or stripped.startswith("profileidentifier:"):
                count += 1
        return count

    def _load_custom_settings(self) -> Dict[str, Any]:
        """Load custom settings from config."""
        config_path = str(settings_file())
        if os.path.exists(config_path):
            try:
                with open(config_path) as f:
                    return json.load(f)
            except json.JSONDecodeError:
                pass
        return {}

    def _sort_snapshots(self, snapshots: List[Dict[str, Any]], sort_by: str) -> List[Dict[str, Any]]:
        """Sort snapshots by the specified key."""
        if sort_by == "name":
            return sorted(snapshots, key=lambda x: x["name"].lower())
        elif sort_by == "timestamp":
            return sorted(snapshots, key=lambda x: x["timestamp"], reverse=True)
        elif sort_by == "hostname":
            return sorted(snapshots, key=lambda x: x["hostname"].lower())
        return snapshots

    def list_snapshots(self, json_output: bool = False, sort_by: str = "timestamp") -> List[Dict[str, Any]]:
        """List all available snapshots."""
        snapshots = []

        for f in sorted(os.listdir(self.SNAPSHOT_DIR)):
            if not f.endswith('.json'):
                continue
            path = os.path.join(self.SNAPSHOT_DIR, f)
            name = f[:-len('.json')]
            valid_name = bool(SNAPSHOT_NAME_RE.fullmatch(name))
            try:
                with open(path, 'r') as fp:
                    data = json.load(fp)
            except (json.JSONDecodeError, OSError):
                continue
            if not isinstance(data, dict):
                continue
            if not valid_name:
                print(f"Warning: '{f}' is not a valid snapshot name; it cannot be diffed, restored or "
                      "deleted by name (rename or remove it)", file=sys.stderr)
            snapshots.append({
                "name": name,
                "path": path,
                "timestamp": str(data.get("timestamp", "unknown")),
                "hostname": str(data.get("hostname", "unknown")),
                "settings": data.get("settings", {}) if isinstance(data.get("settings"), dict) else {},
                "invalid_name": not valid_name,
            })

        snapshots = self._sort_snapshots(snapshots, sort_by)

        if json_output:
            print(json.dumps(snapshots, indent=2))
            return snapshots

        if RICH_AVAILABLE and console:
            table = Table(title="Snapshots")
            table.add_column("Name", style="cyan")
            table.add_column("Timestamp", style="green")
            table.add_column("Hostname", style="yellow")
            table.add_column("Settings", style="magenta")

            for s in snapshots:
                settings = s["settings"]
                setting_str = ", ".join(f"{k}: {v}" for k, v in settings.items())
                table.add_row(s["name"] + (" (invalid name)" if s["invalid_name"] else ""), s["timestamp"][:19], s["hostname"], setting_str[:60])
            console.print(table)
        else:
            for s in snapshots:
                flag = " [invalid name]" if s["invalid_name"] else ""
                print(f"{s['name']}{flag}: {s['timestamp']} ({s['hostname']})")

        return snapshots

    def load(self, name: str) -> Optional[Dict[str, Any]]:
        """Load a snapshot."""
        try:
            path = self._snapshot_path(name)
        except ValueError as exc:
            print(f"Error: {exc}")
            return None
        if not os.path.exists(path):
            print(f"Snapshot not found: {name}")
            return None

        try:
            with open(path, 'r') as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as exc:
            print(f"Error: snapshot {name} cannot be read: {exc}")
            return None
        if not isinstance(data, dict):
            print(f"Error: snapshot {name} is not a JSON object")
            return None
        return data

    def diff(self, name: str, json_output: bool = False) -> List[Dict[str, Any]]:
        """Compare current state to a snapshot."""
        snapshot = self.load(name)
        if not snapshot:
            return []

        current = self._capture_current_for_diff(snapshot)

        diffs = []
        for section in self._comparable_sections(snapshot):
            self._diff_values(section, snapshot.get(section), current.get(section), diffs)

        if json_output:
            print(json.dumps(diffs, indent=2))
            return diffs

        if diffs:
            if RICH_AVAILABLE and console:
                table = Table(title=f"Differences from {name}")
                table.add_column("Setting", style="cyan")
                table.add_column("Snapshot", style="yellow")
                table.add_column("Current", style="red")
                for d in diffs:
                    table.add_row(d["setting"], str(d["snapshot_value"]), str(d["current_value"]))
                console.print(table)
            else:
                print(f"\nDifferences from {name}:")
                for d in diffs:
                    print(f"  {d['setting']}: snapshot={d['snapshot_value']}, current={d['current_value']}")
        else:
            print("No differences - system matches snapshot")

        return diffs

    def _capture_current_for_diff(self, snapshot: Dict[str, Any]) -> Dict[str, Any]:
        """Capture the current state for sections present in a snapshot."""
        current = {
            "settings": {
                "firewall": self._check_firewall(),
                "firewall_stealth": self._check_stealth(),
                "gatekeeper": self._check_gatekeeper(),
                "filevault": self._check_filevault(),
                "captive_portal": self._check_captive_portal(),
                "bluetooth": self._check_bluetooth(),
            }
        }

        collectors = {
            "sharing": self._capture_sharing,
            "security_settings": self._capture_security_settings,
            "tcc": self._capture_tcc_summary,
            "profiles": self._capture_profiles,
            "firewall": self._capture_firewall_details,
            "dns": self._capture_dns,
            "proxy": self._capture_proxy,
            "vpn": self._capture_vpn,
            "network": self._capture_network,
            "startup": self._capture_startup,
            "custom_settings": self._load_custom_settings,
        }

        for section in self._comparable_sections(snapshot):
            if section in current:
                continue
            collector = collectors.get(section)
            if collector:
                current[section] = collector()

        return current

    def _comparable_sections(self, snapshot: Dict[str, Any]) -> List[str]:
        """Return sections that should be compared for drift."""
        excluded = {"version", "schema", "timestamp", "hostname", "os_version"}
        sections = []
        for key, value in snapshot.items():
            if key in excluded:
                continue
            if key in {"network", "startup"} and not value:
                continue
            sections.append(key)
        return sections

    def _diff_values(self, path: str, snapshot_value: Any, current_value: Any,
                     diffs: List[Dict[str, Any]]) -> None:
        """Recursively compare snapshot values and append path-addressed diffs."""
        snap_norm = self._normalize_for_diff(snapshot_value)
        curr_norm = self._normalize_for_diff(current_value)

        if isinstance(snap_norm, dict) and isinstance(curr_norm, dict):
            for key in sorted(set(snap_norm) | set(curr_norm)):
                self._diff_values(f"{path}.{key}", snap_norm.get(key), curr_norm.get(key), diffs)
            return

        if isinstance(snap_norm, list) and isinstance(curr_norm, list):
            added, removed = self._list_delta(snap_norm, curr_norm)
            if added or removed:
                diffs.append({
                    "setting": path,
                    "section": path.split(".", 1)[0],
                    "snapshot_value": {
                        "count": len(snap_norm),
                        "removed": removed,
                    },
                    "current_value": {
                        "count": len(curr_norm),
                        "added": added,
                    },
                    "status": "changed"
                })
            return

        if snap_norm != curr_norm:
            diffs.append({
                "setting": path,
                "section": path.split(".", 1)[0],
                "snapshot_value": snap_norm,
                "current_value": curr_norm,
                "status": "changed"
            })

    def _normalize_for_diff(self, value: Any) -> Any:
        """Normalize nested values so ordering noise does not dominate diffs."""
        if isinstance(value, dict):
            return {key: self._normalize_for_diff(value[key]) for key in sorted(value)}
        if isinstance(value, list):
            normalized = [self._normalize_for_diff(item) for item in value]
            try:
                return sorted(normalized, key=lambda item: json.dumps(item, sort_keys=True))
            except TypeError:
                return normalized
        return value

    def _list_delta(self, snapshot_items: List[Any], current_items: List[Any]) -> tuple[List[Any], List[Any]]:
        """Return added and removed list items, preserving duplicate counts."""
        snapshot_counts = {}
        current_counts = {}
        encoded_items = {}

        for item in snapshot_items:
            encoded = json.dumps(item, sort_keys=True)
            encoded_items[encoded] = item
            snapshot_counts[encoded] = snapshot_counts.get(encoded, 0) + 1

        for item in current_items:
            encoded = json.dumps(item, sort_keys=True)
            encoded_items[encoded] = item
            current_counts[encoded] = current_counts.get(encoded, 0) + 1

        added = []
        removed = []
        for encoded in sorted(set(snapshot_counts) | set(current_counts)):
            delta = current_counts.get(encoded, 0) - snapshot_counts.get(encoded, 0)
            if delta > 0:
                added.extend([encoded_items[encoded]] * delta)
            elif delta < 0:
                removed.extend([encoded_items[encoded]] * abs(delta))

        return added, removed

    def _check_methods(self) -> Dict[str, Any]:
        return {
            "firewall": self._check_firewall,
            "firewall_stealth": self._check_stealth,
            "gatekeeper": self._check_gatekeeper,
            "filevault": self._check_filevault,
            "captive_portal": self._check_captive_portal,
            "bluetooth": self._check_bluetooth,
        }

    @staticmethod
    def _restore_target(name: str, changes: List[tuple]) -> str:
        """Approval target for one restore: the snapshot name plus a digest of the exact planned changes."""
        digest = hashlib.sha256(repr(changes).encode()).hexdigest()[:12]
        return f"{name}:{digest}"

    def _validated_settings(self, snapshot: Any) -> tuple[Optional[Dict[str, Any]], str]:
        if not isinstance(snapshot, dict):
            return None, "snapshot is not a JSON object; refusing to restore"
        settings = snapshot.get("settings")
        if not isinstance(settings, dict):
            return None, "snapshot has no valid 'settings' section; refusing to restore"
        bad = [key for key, value in settings.items() if not isinstance(value, bool)]
        if bad:
            return None, f"snapshot has non-boolean values for {', '.join(sorted(bad))}; refusing to restore"
        return settings, ""

    def _plan_changes(self, settings: Dict[str, Any]) -> tuple[List[str], List[tuple]]:
        """Compare the snapshot's settings with the host: (lines to show, [(setting, current, desired)])."""
        checks = self._check_methods()
        lines: List[str] = []
        changes: List[tuple] = []
        for setting, desired in settings.items():
            if setting in NOT_RESTORABLE_SETTINGS:
                current = checks[setting]()
                if current == desired:
                    lines.append(f"  {setting}: already correct ({current})")
                else:
                    lines.append(f"  {setting}: snapshot {desired}, now {current} - {NOT_RESTORABLE_SETTINGS[setting]}")
                continue
            if setting not in RESTORABLE_SETTINGS:
                lines.append(f"  {setting}: unknown setting, skipping")
                continue
            current = checks[setting]()
            if current == desired:
                lines.append(f"  {setting}: already correct ({current})")
            else:
                lines.append(f"  {setting}: change {current} -> {desired}")
                changes.append((setting, current, desired))
        return lines, changes

    @staticmethod
    def _weakening(changes: List[tuple]) -> List[str]:
        return [c[0] for c in changes if c[0] in WEAKENING_SETTINGS and c[1] and not c[2]]

    def plan_restore(self, name: str) -> Dict[str, Any]:
        """Read-only preview of a restore for a confirmation dialog.

        Returns ``error`` (the snapshot is unusable) or ``target`` (the approval target, bound to
        the snapshot name and the exact planned changes), ``lines``, ``count`` and ``weakening``.
        A token minted for this target approves exactly these changes: if the host drifts before
        the restore runs, the target no longer matches and the restore is refused.
        """
        snapshot = self.load(name)
        settings, problem = self._validated_settings(snapshot)
        if settings is None:
            return {"error": problem or f"snapshot not found: {name}"}
        lines, changes = self._plan_changes(settings)
        return {
            "target": self._restore_target(name, changes),
            "lines": [f"Restore plan from snapshot: {name}", *lines],
            "count": len(changes),
            "weakening": self._weakening(changes),
        }

    def restore(self, name: str, dry_run: bool = False, allow_weaken: bool = False,
                allow_elevation: bool = True, gate_args: Optional[List[str]] = None,
                safety_state: Optional[Dict[str, str]] = None) -> bool:
        """Restore settings from a snapshot.

        Prints the plan and asks once (interactive restores only). Turning a protective setting
        (firewall, stealth mode) from on to off is refused without ``allow_weaken``, and when it
        is allowed it needs an approval token (a y/N alone is not enough). A
        ``pre-restore-<timestamp>`` snapshot is captured before anything changes. FileVault and
        Gatekeeper are reported as not restorable.

        Unattended runs (``allow_elevation=False``, used by ``watch --on-drift restore``) only apply
        what needs no administrator rights and weakens nothing: settings that need administrator
        rights (firewall, stealth mode, captive portal) and any weakening change (firewall off,
        Bluetooth on) are dropped from the plan and reported, before anything is captured. The
        return value is True when everything attempted worked (or nothing was attempted).
        ``safety_state`` lets a long-lived caller keep at most one pre-restore snapshot: the first
        capture records its name there and later restores reuse it.
        """
        self._allow_elevation = allow_elevation
        snapshot = self.load(name)
        if not snapshot:
            return False

        settings, problem = self._validated_settings(snapshot)
        if settings is None:
            print(f"Error: {problem}")
            return False

        plan_lines, changes = self._plan_changes(settings)
        print(f"Restore plan from snapshot: {name}")
        for line in plan_lines:
            print(line)

        if not allow_elevation:
            # firewall and stealth are admin settings, so turning them off is covered by ADMIN_SETTINGS
            skipped = [c for c in changes if c[0] in ADMIN_SETTINGS or (c[0] == "bluetooth" and not c[1] and c[2])]
            if skipped:
                names = ", ".join(c[0] for c in skipped)
                print(f"  Not restored unattended: {names} (needs administrator rights or would lower protection; "
                      f"run `sudolens system restore snapshot {name}` yourself)")
            changes = [c for c in changes if c not in skipped]

        weakening = self._weakening(changes)
        if weakening and not allow_weaken:
            print(f"\nRefused: restoring would turn off {', '.join(weakening)} and lower your protection. "
                  "Re-run with --allow-weaken if you really want that.")
            return False

        if not changes:
            print("\nNothing to restore.")
            return True
        if dry_run:
            print(f"\n(DRY RUN - no changes made) Would restore: {', '.join(c[0] for c in changes)}")
            return True

        if allow_elevation:
            from sudolens.main import approval_gate

            if not approval_gate(
                gate_args or [], control_id="snapshot.restore", target=self._restore_target(name, changes),
                prompt=f"Apply these {len(changes)} change(s)? [y/N]: ",
                risk_class="dangerous" if weakening else "confirm",
            ):
                print("Not confirmed; nothing changed.")
                return False

        if safety_state is not None and safety_state.get("name"):
            print(f"Already saved the state before the first restore as {safety_state['name']}.")
        else:
            safety = f"pre-restore-{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            try:
                self.capture(name=safety)
            except Exception as exc:
                print(f"Could not save the pre-restore snapshot ({exc}); nothing changed.")
                return False
            print(f"Saved the current state as {safety} (restore it to undo).")
            if safety_state is not None:
                safety_state["name"] = safety

        restored: List[str] = []
        failed: List[str] = []
        for setting, _current, desired in changes:
            if self._apply_setting(setting, desired):
                print(f"  {setting}: restored to {desired}")
                restored.append(setting)
            else:
                print(f"  {setting}: FAILED to restore")
                failed.append(setting)

        if failed:
            print(f"\nFailed to restore: {', '.join(failed)}")
            return False
        print(f"\nRestored: {', '.join(restored)}")
        return True

    def _admin(self, argv: List[str]) -> bool:
        """One administrator command through the privilege broker (never unattended)."""
        if not getattr(self, "_allow_elevation", True):
            print("    needs administrator rights; not elevating unattended (run `sudolens system restore snapshot` yourself)")
            return False
        from sudolens import privilege

        code, _, _ = privilege.run_privileged(argv, control_id="snapshot.restore")
        return code == 0

    def _apply_setting(self, setting: str, value: bool) -> bool:
        """Apply a single setting."""
        fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        if setting in {"firewall", "firewall_stealth"}:
            option = "--setglobalstate" if setting == "firewall" else "--setstealthmode"
            success = self._admin([fw, option, "on" if value else "off"])
            if success:
                self._admin(["/usr/bin/pkill", "-HUP", "socketfilterfw"])
            return success

        elif setting == "captive_portal":
            return self._admin(["/usr/bin/defaults", "write", "/Library/Preferences/SystemConfiguration/com.apple.captive.control",
                                "Active", "-bool", "true" if value else "false"])

        elif setting == "bluetooth":
            cmd = f"blueutil --power {'1' if value else '0'}"
            return self._run_cmd(cmd)[0]

        return False

    @staticmethod
    def _claim_pid_file(path: str) -> Optional[int]:
        """Take the watch pid file for this process: an exclusive ``flock`` held for as long as the fd stays open.

        Returns the open fd (keep it open for the watcher's whole life) or None when another watcher
        holds the lock. The kernel drops the lock when the holder exits or is killed, so a leftover
        file from a dead watcher never blocks a new one and a recycled pid is never mistaken for a live one.
        """
        for _ in range(3):
            try:
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            except OSError as exc:  # a symlink or unusable path: refuse instead of crashing
                print(f"Cannot use the watch pid file {path}: {exc.strerror or exc}")
                return None
            try:
                opened = os.fstat(fd)
            except OSError:
                os.close(fd)
                return None
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink > 1:
                # a FIFO, device or hard link (possibly to a file elsewhere) is never ours to truncate and write
                os.close(fd)
                print(f"Cannot use the watch pid file {path}: not a plain file with a single link")
                return None
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                return None  # another watcher is alive
            try:
                # The previous holder may have unlinked the file after we opened it: lock the file that is there now.
                held, now = os.fstat(fd), os.lstat(path)
                if (held.st_ino, held.st_dev) != (now.st_ino, now.st_dev):
                    os.close(fd)
                    continue
            except OSError:
                os.close(fd)
                continue
            os.fchmod(fd, 0o600)  # on the open descriptor, never a path that could be swapped for a symlink
            os.ftruncate(fd, 0)
            os.write(fd, str(os.getpid()).encode())
            return fd
        return None

    @staticmethod
    def _owned_by_this_process(path: str, key: Optional[str] = None) -> bool:
        """True when ``path`` still holds this process's pid (the bare pid, or ``key`` inside a JSON object)."""
        try:
            with open(path) as handle:
                text = handle.read()
            value = json.loads(text).get(key) if key else int(text.strip())
            return value == os.getpid()
        except (OSError, ValueError, AttributeError):
            return False

    @staticmethod
    def drift_policy(auto_restore: bool = False, on_drift: Optional[str] = None) -> str:
        """The watch drift policy: ``ask`` (default) or ``restore``. ``--auto-restore`` is an alias for ``--on-drift restore``."""
        if on_drift is not None and on_drift not in ON_DRIFT_CHOICES:
            raise ValueError(f"--on-drift must be one of {', '.join(ON_DRIFT_CHOICES)}")
        if auto_restore and on_drift == "ask":
            raise ValueError("--auto-restore means --on-drift restore; it cannot be combined with --on-drift ask")
        return "restore" if auto_restore else (on_drift or "ask")

    @staticmethod
    def _interactive_terminal() -> bool:
        try:
            return sys.stdin.isatty() and sys.stdout.isatty()
        except (AttributeError, ValueError):
            return False

    def watch(self, name: str, interval: int = 300, auto_restore: bool = False,
              on_drift: Optional[str] = None) -> None:
        """Watch a snapshot and react when the host drifts from it.

        Watching never takes a snapshot and never changes anything by itself. On drift the policy
        decides: ``ask`` (default) offers to restore on a terminal and otherwise only alerts;
        ``restore`` (also ``--auto-restore``) restores unattended, applying only what needs no
        administrator rights and weakens nothing (see :meth:`restore`). Drift outside the restorable
        settings is only reported. A restore keeps its own single ``pre-restore-*`` safety snapshot,
        taken before the first real change of a drift episode (until a check matches again).
        """
        policy = self.drift_policy(auto_restore, on_drift)
        snapshot = self.load(name)
        if not snapshot:
            return

        if interval < MIN_WATCH_INTERVAL:
            print(f"Interval raised to the {MIN_WATCH_INTERVAL}s minimum (each check runs many host commands)")
            interval = MIN_WATCH_INTERVAL

        watch_pid_file = str(snapshot_watch_pid_file())
        watch_config_file = str(snapshot_watch_config_file())

        pid_fd = self._claim_pid_file(watch_pid_file)
        if pid_fd is None:
            print(f"Another snapshot watch is already running, or its pid file is unusable (pid file: {watch_pid_file}); not starting a second one")
            return

        try:
            self._write_private(watch_config_file, json.dumps({
                "snapshot_name": name,
                "auto_restore": policy == "restore",
                "on_drift": policy,
                "interval": interval,
                "pid": os.getpid(),
                "started_at": datetime.now().isoformat()
            }))

            print(f"Watching snapshot: {name}")
            print(f"Checking every {interval} seconds")
            print(f"On drift: {policy}" + (" (unattended; no administrator rights, nothing weakened)"
                                          if policy == "restore" else " (prompt on a terminal, otherwise alert)"))
            print("Press Ctrl+C to stop\n")
            safety_state: Dict[str, str] = {}  # one pre-restore snapshot per drift episode
            asked = False  # ask once per drift episode

            while True:
                print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Checking...")

                diffs = self.diff(name)
                if not diffs:
                    print("  ✓ System matches snapshot")
                    safety_state, asked = {}, False  # the episode is over
                else:
                    print(f"  Found {len(diffs)} difference(s)")
                    if not any(d.get("section") == "settings" for d in diffs):
                        print("  Drift is outside the restorable settings; alert only")
                    elif policy == "restore":
                        print("  Settings drifted; restoring what can be restored unattended...")
                        self.restore(name, allow_elevation=False, safety_state=safety_state)
                    elif not asked:
                        asked = True
                        self._on_drift_ask(name, safety_state)
                    else:
                        print("  Still drifting (already alerted for this drift)")

                time.sleep(interval)

        except KeyboardInterrupt:
            print("\n\nStopped watching.")
        finally:
            # Remove only files that are still ours, and unlink the pid file while its lock is still held.
            for f, key in ((watch_config_file, "pid"), (watch_pid_file, None)):
                if self._owned_by_this_process(f, key):
                    try:
                        os.remove(f)
                    except OSError:
                        pass
            os.close(pid_fd)

    def _on_drift_ask(self, name: str, safety_state: Dict[str, str]) -> None:
        """Policy ``ask``: offer a restore on a terminal; otherwise (or if nothing is restorable) just alert."""
        plan = self.plan_restore(name)
        if plan.get("error") or not plan.get("count"):
            print("  Drift alert: nothing here can be restored by sudolens (see the differences above)")
            return
        if not self._interactive_terminal():
            print(f"  Drift alert: {plan['count']} setting(s) differ. Run "
                  f"'sudolens system restore snapshot {name}' to review and restore")
            return
        for line in plan["lines"]:
            print(line)
        try:
            answer = input("  Restore now (you will be asked to approve the plan)? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer == "y":
            self.restore(name, safety_state=safety_state, gate_args=[])
        else:
            print("  Not restoring; still watching")

    def delete(self, name: str) -> bool:
        """Delete a snapshot."""
        try:
            path = self._snapshot_path(name)
        except ValueError as exc:
            print(f"Error: {exc}")
            return False
        if not os.path.exists(path):
            print(f"Snapshot not found: {name}")
            return False

        os.remove(path)
        print(f"Deleted: {name}")
        return True


def interactive_menu(manager: SnapshotManager, json_output: bool = False):
    """Interactive menu for snapshot manager."""
    actions = [
        ("1", "capture", "Capture current system state"),
        ("2", "list", "List all snapshots"),
        ("3", "diff", "Compare current state to snapshot"),
        ("4", "restore", "Restore settings from snapshot"),
        ("5", "watch", "Watch snapshot for drift"),
        ("6", "delete", "Delete a snapshot"),
    ]

    sort_options = {
        "list": ["name", "timestamp", "hostname"],
    }
    current_sort = {"list": "timestamp"}

    while True:
        action = cmd_interactive_menu([
            ("1", "capture", "Capture current system state"),
            ("2", "list", "List all snapshots"),
            ("3", "diff", "Compare current state to snapshot"),
            ("4", "restore", "Restore settings from snapshot"),
            ("5", "watch", "Watch snapshot for drift"),
            ("6", "delete", "Delete a snapshot"),
            ("s", "sort", "Change sort order"),
        ], title="Snapshot Manager - Interactive Mode")

        if action is None:
            print("Goodbye!")
            break

        if action == "s":
            sortable_actions = [a for a in actions if a[1] in sort_options]
            cmd_items = [(a[1], f"{a[2]} (current: {current_sort[a[1]]})", None) for a in sortable_actions]
            cmd_val = interactive_select(cmd_items, title="Select command to change sort for")
            if cmd_val:
                cmd = cmd_val[0]
                opts = sort_options[cmd]
                opt_items = [(o, o + (" *" if o == current_sort[cmd] else ""), None) for o in opts]
                sort_val = interactive_select(opt_items, title="Sort options")
                if sort_val:
                    current_sort[cmd] = sort_val[0]
                    print(f"Sort set to: {current_sort[cmd]}")
            continue

        if action == "capture":
            name = input("Snapshot name (default: timestamp): ").strip()
            name = name or datetime.now().strftime("%Y%m%d_%H%M%S")
            include_net = input("Include network state? [y/N]: ").strip().lower() == 'y'
            include_startup = input("Include startup items? [y/N]: ").strip().lower() == 'y'
            try:
                manager.capture(name=name, include_network=include_net, include_startup=include_startup)
            except ValueError as exc:
                print(f"Error: {exc}")
        elif action == "list":
            manager.list_snapshots(json_output=json_output, sort_by=current_sort["list"])
        elif action == "diff":
            name = input("Snapshot name: ").strip()
            if name:
                manager.diff(name, json_output=json_output)
            else:
                print("Snapshot name required")
        elif action == "restore":
            name = input("Snapshot name: ").strip()
            if name:
                dry_run = input("Dry run? [y/N]: ").strip().lower() == 'y'
                manager.restore(name, dry_run=dry_run)
            else:
                print("Snapshot name required")
        elif action == "watch":
            name = input("Snapshot name [default]: ").strip() or "default"
            interval = input("Interval seconds [300]: ").strip()
            try:
                interval = parse_interval(interval) if interval else 300
            except ValueError as exc:
                print(f"Error: {exc}; using 300")
                interval = 300
            policy = input("On drift: [a]sk or [r]estore unattended? [a]: ").strip().lower()
            manager.watch(name, interval=interval, on_drift="restore" if policy.startswith("r") else "ask")
        elif action == "delete":
            name = input("Snapshot name: ").strip()
            if name:
                manager.delete(name)
            else:
                print("Snapshot name required")

        pause_for_enter()


def main():
    import argparse
    parser = argparse.ArgumentParser(description="sudolens Snapshot Manager")
    parser.add_argument("action", nargs="?", choices=["capture", "list", "diff", "restore", "watch", "delete"], help="Action to perform (omit for interactive mode)")
    parser.add_argument("name", nargs="?", help="Snapshot name")
    parser.add_argument("--interval", type=interval_arg, default=300, help="Watch interval in seconds (at least 10; checks run no more often than every %ds)" % MIN_WATCH_INTERVAL)
    parser.add_argument("--auto-restore", action="store_true", help="Alias for --on-drift restore")
    parser.add_argument("--on-drift", choices=list(ON_DRIFT_CHOICES), default=None,
                        help="Watch policy on drift: ask (default: prompt on a terminal, otherwise alert) or restore (unattended)")
    parser.add_argument("--include-network", action="store_true", help="Include network state")
    parser.add_argument("--include-startup", action="store_true", help="Include startup items")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes")
    parser.add_argument("--allow-weaken", action="store_true", help="Allow restore to turn protective settings (firewall, stealth mode) off")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--sort", choices=["name", "timestamp", "hostname"], help="Sort by: name, timestamp, hostname")
    setup_completion(parser)
    args = parser.parse_args()

    manager = SnapshotManager(verbose=args.verbose)

    if not args.action:
        interactive_menu(manager, args.json)
        return

    if args.action == "capture":
        name = args.name or datetime.now().strftime("%Y%m%d_%H%M%S")
        try:
            manager.capture(
                name=name,
                include_network=args.include_network,
                include_startup=args.include_startup
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(2)

    elif args.action == "list":
        manager.list_snapshots(json_output=args.json, sort_by=args.sort or "timestamp")

    elif args.action == "diff":
        if not args.name:
            print("Error: snapshot name required")
            sys.exit(1)
        manager.diff(args.name, json_output=args.json)

    elif args.action == "restore":
        if not args.name:
            print("Error: snapshot name required", file=sys.stderr)
            sys.exit(2)
        if not manager.restore(args.name, dry_run=args.dry_run, allow_weaken=args.allow_weaken):
            sys.exit(2)

    elif args.action == "watch":
        name = args.name or "default"
        try:
            manager.watch(name, interval=args.interval, auto_restore=args.auto_restore, on_drift=args.on_drift)
        except ValueError as exc:
            print(f"Error: {exc}")
            sys.exit(2)

    elif args.action == "delete":
        if not args.name:
            print("Error: snapshot name required")
            sys.exit(1)
        manager.delete(args.name)


if __name__ == "__main__":
    main()
