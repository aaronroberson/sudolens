#!/usr/bin/env python3
"""sudolens tools check environment: readiness report (dependencies, saved scan health, paths).

``doctor`` is read-only. Installing dependencies and the shell, file-permission
and iTerm2 fixes live in ``sudolens tools fix`` (scopes deps, shell, permissions,
terminal) so that every mutation goes through one gated path.
"""

import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional, List, Dict, Any

from sudolens.command import setup_completion

try:
    from rich.console import Console
    from rich.table import Table
    from rich import print as rprint
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None


class DepStatus(Enum):
    INSTALLED = "installed"
    MISSING = "missing"
    BROKEN = "broken"
    UNKNOWN = "unknown"


BREW_NAME = re.compile(r"^[a-z0-9@._+-]+$")


def brew_install_argv(install_cmd: str) -> Optional[List[str]]:
    """The argv for ``brew install [--cask] NAME...`` if the command is exactly that, else None."""
    try:
        argv = shlex.split(install_cmd)
    except ValueError:
        return None
    if argv[:2] != ["brew", "install"]:
        return None
    names = argv[2:]
    if names[:1] == ["--cask"]:
        names = names[1:]
    if not names or any(not BREW_NAME.match(n) or n.startswith("-") for n in names):
        return None
    return argv


@dataclass
class Dependency:
    name: str
    description: str
    pkg_type: str
    required: bool
    auto_install: bool
    install_cmd: str
    verify_cmd: str
    path: Optional[str] = None
    status: DepStatus = DepStatus.UNKNOWN


class DependencyManager:
    """Manages sudolens dependencies."""

    def __init__(self, deps_file: str = None):
        if deps_file is None:
            deps_file = os.path.join(
                os.path.dirname(os.path.dirname(__file__)),
                "deps.json"
            )
        self.deps_file = deps_file
        self.deps = self._load_deps()

    def _load_deps(self) -> Dict[str, Any]:
        try:
            with open(self.deps_file, 'r') as f:
                data = json.load(f)
                return data.get("dependencies", {})
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _run_cmd(self, cmd: str) -> tuple[bool, str]:
        """Run a dependency's verify or install command as an argv (never through a shell)."""
        try:
            argv = shlex.split(cmd)
            if not argv:
                return False, "empty command"
            result = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30
            )
            return result.returncode == 0, result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return False, "Command timed out"
        except Exception as e:
            return False, str(e)

    def check_dep(self, name: str) -> DepStatus:
        """Check if a dependency is installed and working."""
        if name not in self.deps:
            return DepStatus.UNKNOWN

        dep = self.deps[name]

        if dep.get("type") == "cask":
            app_path = dep.get("path", "")
            if app_path:
                return DepStatus.INSTALLED if os.path.exists(app_path) else DepStatus.MISSING

        verify_cmd = dep.get("verify_cmd", "")
        if verify_cmd:
            success, output = self._run_cmd(verify_cmd)
            if success:
                return DepStatus.INSTALLED
            return DepStatus.MISSING

        return DepStatus.UNKNOWN

    def check_all(self) -> Dict[str, DepStatus]:
        """Check all dependencies."""
        results = {}
        for name in self.deps:
            results[name] = self.check_dep(name)
        return results

    def install_dep(self, name: str, force: bool = False) -> tuple[bool, str]:
        """Install a dependency."""
        if name not in self.deps:
            return False, f"Unknown dependency: {name}"

        dep = self.deps[name]
        install_cmd = dep.get("install_cmd", "")

        if not install_cmd:
            return False, f"No install command for {name}"

        if brew_install_argv(install_cmd) is None:
            return False, f"Refusing to run the install command for {name}: only 'brew install' of plain package names is allowed"
        print(f"Installing {name}...")
        success, output = self._run_cmd(install_cmd)

        if success:
            return True, f"Successfully installed {name}"
        return False, f"Failed to install {name}: {output}"

    def install_required(self) -> List[tuple[str, bool, str]]:
        """Install all required dependencies."""
        results = []
        for name, dep in self.deps.items():
            if dep.get("required", False) and dep.get("auto_install", False):
                status = self.check_dep(name)
                if status != DepStatus.INSTALLED:
                    success, msg = self.install_dep(name)
                    results.append((name, success, msg))
        return results

    def install_all(self) -> List[tuple[str, bool, str]]:
        """Install all dependencies."""
        results = []
        for name in self.deps:
            status = self.check_dep(name)
            if status != DepStatus.INSTALLED:
                success, msg = self.install_dep(name)
                results.append((name, success, msg))
        return results

    def _sort_results(self, results: Dict[str, DepStatus], sort_by: str) -> Dict[str, DepStatus]:
        """Sort results by the specified key."""
        if sort_by == "name":
            return dict(sorted(results.items(), key=lambda x: x[0].lower()))
        elif sort_by == "status":
            status_order = {"installed": 0, "missing": 1, "broken": 2, "unknown": 3}
            return dict(sorted(results.items(), key=lambda x: (status_order.get(x[1].value, 4), x[0].lower())))
        elif sort_by == "required":
            return dict(sorted(results.items(), key=lambda x: (0 if self.deps.get(x[0], {}).get("required") else 1, x[0].lower())))
        return results

    def status_table(self, json_output: bool = False, sort_by: str = "name") -> None:
        """Show dependency status table."""
        results = self.check_all()
        results = self._sort_results(results, sort_by)

        if json_output:
            output = {}
            for name, status in results.items():
                dep = self.deps[name]
                output[name] = {
                    "status": status.value,
                    "description": dep.get("description", ""),
                    "required": dep.get("required", False),
                }
            print(json.dumps(output, indent=2))
            return

        if RICH_AVAILABLE and console:
            table = Table(title="sudolens Dependencies")
            table.add_column("Package", style="cyan")
            table.add_column("Status", style="yellow")
            table.add_column("Description")
            table.add_column("Required", style="magenta")

            for name, status in results.items():
                dep = self.deps[name]
                status_color = "green" if status == DepStatus.INSTALLED else "red"
                status_str = f"[{status_color}]{status.value}[/{status_color}]"
                table.add_row(
                    name,
                    status_str,
                    dep.get("description", ""),
                    "Yes" if dep.get("required") else "No"
                )
            console.print(table)
        else:
            for name, status in results.items():
                dep = self.deps[name]
                req = "Required" if dep.get("required") else "Optional"
                print(f"[{status.value}] {name} - {req}")

    # ── health (consumes persisted scan bundle — single source) ──

    _DOMAIN_HEADINGS = [
        ("shell", "Shell:"),
        ("system", "System:"),
        ("permissions", "Protected files:"),
        ("terminal", "Terminal (iTerm2):"),
        ("environment", "Project environment:"),
        ("security", "Security:"),
    ]

    def _offer_scan(self) -> None:
        """Offer to run a scan when no results are available (TTY only)."""
        if not sys.stdin.isatty():
            return
        try:
            from sudolens.scanner import SecurityScanner
            from sudolens.command import interactive_select
            choice = interactive_select([
                ("quick", "Quick scan (~30s) — shell, system, permissions", None),
                ("full", "Full scan (~5 min) — everything incl. persistence checks", None),
                ("skip", "Skip for now", None),
            ], title="No scan results found. Run a scan now?")
        except Exception:
            return
        if not choice:
            return
        mode = choice[0]
        if mode == "quick":
            SecurityScanner().scan_quick()
        elif mode == "full":
            SecurityScanner().scan_deep()

    def _render_health(self) -> bool:
        """Render persisted scan health plus a fresh project environment check."""
        from sudolens.scanner import read_latest_scan, scan_bundle_path
        from sudolens.env_audit import collect_environment_checks

        bundle = read_latest_scan()
        if bundle is None:
            self._offer_scan()
            bundle = read_latest_scan()

        live_environment = collect_environment_checks()
        stored_checks = (bundle or {}).get("checks", [])
        checks = [c for c in stored_checks if c.get("domain") != "environment"]
        checks.extend(live_environment)

        if bundle is None:
            print("Health:\n")
            print(f"  No scan results yet ({scan_bundle_path()}).")
            print("  Run 'sudolens tools run scan quick' (fast) or 'sudolens tools run scan deep' (thorough) to collect them.\n")
        else:
            from datetime import datetime as _dt
            try:
                ts = _dt.fromisoformat(bundle.get("timestamp", ""))
                age_days = (_dt.now() - ts).days
                if age_days >= 7:
                    print(f"  Note: scan results are {age_days} days old — run 'sudolens tools run scan quick' to refresh.\n")
                print(f"Health (scan from {ts:%Y-%m-%d %H:%M}; environment checked now):\n")
            except (ValueError, TypeError):
                print("Health (environment checked now):\n")

        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for c in checks:
            grouped.setdefault(c.get("domain", "security"), []).append(c)

        rendered = False
        health_ok = True
        for domain, heading in self._DOMAIN_HEADINGS:
            entries = grouped.get(domain)
            if not entries:
                continue
            print(f"{heading}\n")
            for c in entries:
                rendered = True
                status = c.get("status", "n/a")
                title = c.get("title", "")
                detail = c.get("detail", "")
                if status == "ok":
                    if RICH_AVAILABLE and console:
                        console.print(f"  [green]✓[/green] {title} — {detail}")
                    else:
                        print(f"  [OK] {title} — {detail}")
                elif status == "n/a":
                    if RICH_AVAILABLE and console:
                        console.print(f"  [dim]– {title} — {detail}[/dim]")
                    else:
                        print(f"  [--] {title} — {detail}")
                else:
                    color = {"high": "red", "medium": "yellow", "low": "cyan"}.get(status, "white")
                    if RICH_AVAILABLE and console:
                        console.print(f"  [{color}]{status.upper()}[/{color}] {title}")
                    else:
                        print(f"  [{status.upper()}] {title}")
                    print(f"       {detail}")
                    if c.get("fixable"):
                        if RICH_AVAILABLE and console:
                            console.print(f"  [dim]       (fix: sudolens tools fix --plan)[/dim]")
                        else:
                            print(f"       (fix: sudolens tools fix --plan)")
                    health_ok = False
            print()

        if not rendered:
            print("  Health: no checks recorded in the scan bundle.\n")
        return health_ok

    def doctor_report(self, sections=("dependencies", "health")) -> Dict[str, Any]:
        """Structured doctor result.

        ``sections`` picks what is collected: ``dependencies`` (brew packages
        from deps.json), ``health`` (persisted scan checks plus live project
        environment validation) and ``paths`` (PATH and sudolens state folders).
        """
        from sudolens.scanner import read_latest_scan, scan_bundle_path
        from sudolens.env_audit import collect_environment_checks

        sections = tuple(sections)
        dependencies: List[Dict[str, Any]] = []
        if "dependencies" in sections:
            results = self.check_all()
            dependencies = [
                {
                    "name": name,
                    "status": status.value,
                    "required": bool(self.deps[name].get("required")),
                    "description": self.deps[name].get("description", ""),
                    "install_cmd": self.deps[name].get("install_cmd", ""),
                }
                for name, status in sorted(results.items())
            ]
        missing = [dep for dep in dependencies if dep["status"] != DepStatus.INSTALLED.value]
        bundle = read_latest_scan() if "health" in sections else None
        environment_checks = collect_environment_checks() if "health" in sections else []
        checks = [
            c for c in (bundle or {}).get("checks", [])
            if c.get("domain") != "environment"
        ] + environment_checks
        path_checks = collect_path_checks() if "paths" in sections else []
        health_ok = not any(check.get("status") not in {"ok", "n/a"} for check in checks + path_checks)  # same rule as _render_health
        return {
            "ok": not any(dep["required"] for dep in missing) and health_ok,
            "sections": list(sections),
            "dependencies": dependencies,
            "missing_required": [dep["name"] for dep in missing if dep["required"]],
            "missing_optional": [dep["name"] for dep in missing if not dep["required"]],
            "environment_checks": environment_checks,
            "path_checks": path_checks,
            "scan": None if "health" not in sections or bundle is None else {
                "timestamp": bundle.get("timestamp"),
                "path": str(scan_bundle_path()),
                "checks": checks,
            },
        }

    def doctor(self, verbose: bool = False, json_output: bool = False) -> bool:
        """Run dependency check and show health from persisted scan results."""
        if json_output:
            report = self.doctor_report()
            print(json.dumps(report, indent=2, default=str))
            return bool(report["ok"])
        print("Running sudolens tools check environment...\n")
        results = self.check_all()
        total = len(results)
        n_required = sum(1 for dep in self.deps.values() if dep.get("required"))

        issues = []
        for name, status in results.items():
            if status != DepStatus.INSTALLED:
                dep = self.deps[name]
                if dep.get("required"):
                    issues.append((name, "required", dep))

        print("Dependencies:\n")
        if issues:
            for name, req_type, dep in issues:
                print(f"  - {name}: {dep.get('description', '')}")
                print(f"    Install: {dep.get('install_cmd', 'N/A')}\n")
        elif total == 0:
            print("  No dependencies defined — check skipped.\n")
        else:
            missing_optional = [name for name, status in results.items()
                                if status != DepStatus.INSTALLED
                                and not self.deps[name].get("required")]
            line = f"  All {n_required} required dependencies installed (checked {total})."
            if RICH_AVAILABLE and console:
                console.print(f"  [green]✓[/green] {line.strip()}")
            else:
                print(f"  [OK] {line.strip()}")
            if missing_optional:
                opt = f"  Optional, not installed ({len(missing_optional)}): {', '.join(missing_optional)}"
                (console.print if RICH_AVAILABLE and console else print)(opt)
            print()

        health_ok = self._render_health()

        if issues and not verbose:
            print("Run 'sudolens tools fix --scope deps --plan' to see how to install them.")

        return len(issues) == 0 and health_ok




def _path_check(name: str, status: str, title: str, detail: str) -> Dict[str, Any]:
    return {"domain": "paths", "name": name, "status": status, "title": title, "detail": detail,
            "fixable": False, "fix_cmd": ""}


def collect_path_checks(path_value: Optional[str] = None, home: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Read-only review of PATH and the sudolens state folder.

    Never changes anything. Directory names appear in details; file contents
    never do.
    """
    from sudolens import state

    raw = os.environ.get("PATH", "") if path_value is None else path_value
    entries = [e for e in raw.split(os.pathsep) if e]
    checks: List[Dict[str, Any]] = []

    seen, dupes = set(), []
    for entry in entries:
        if entry in seen and entry not in dupes:
            dupes.append(entry)
        seen.add(entry)
    checks.append(_path_check(
        "path_duplicates", "low" if dupes else "ok", "PATH duplicates",
        f"{len(dupes)} directory(ies) listed more than once" if dupes else f"{len(entries)} entries, none repeated"))

    missing = [e for e in seen if not os.path.isdir(e)]
    checks.append(_path_check(
        "path_missing", "low" if missing else "ok", "PATH entries that do not exist",
        f"{len(missing)} missing: {', '.join(sorted(missing)[:5])}" if missing else "every entry exists"))

    writable = []
    for entry in sorted(seen):
        try:
            mode = os.stat(entry).st_mode
        except OSError:
            continue
        if mode & 0o002 and not mode & 0o1000:  # world-writable without the sticky bit
            writable.append(entry)
    checks.append(_path_check(
        "path_world_writable", "high" if writable else "ok", "World-writable PATH directories",
        f"{len(writable)} found: {', '.join(writable[:5])}" if writable else "none"))

    home_dir = state.sudolens_home() if home is None else home
    if not home_dir.exists():
        checks.append(_path_check("state_dir", "n/a", "sudolens state folder", f"{home_dir} does not exist yet"))
    else:
        mode = home_dir.stat().st_mode & 0o777
        loose = bool(mode & 0o022)
        checks.append(_path_check(
            "state_dir", "medium" if loose else "ok", "sudolens state folder permissions",
            f"{home_dir} is {oct(mode)}; group or other can write" if loose else f"{home_dir} is {oct(mode)}"))
    return checks


def _build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        prog="sudolens tools check environment",
        description="Readiness report: dependencies, latest scan health and paths. Read-only; fixes are in 'sudolens tools fix'.")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--deps", action="store_true", help="Dependencies only")
    parser.add_argument("--paths", action="store_true", help="PATH and sudolens state folder only")
    parser.add_argument("--package", metavar="NAME", help="With --deps: check one package (exit 1 when it is not installed)")
    parser.add_argument("--sort", choices=["name", "status", "required"], help="Sort dependencies by: name, status, required")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    setup_completion(parser)
    args = parser.parse_args(argv)
    manager = DependencyManager()

    if args.package:
        if not args.deps:
            parser.error("--package needs --deps")
        status = manager.check_dep(args.package)
        report = {
            "ok": status == DepStatus.INSTALLED, "sections": ["dependencies"],
            "dependencies": [{
                "name": args.package, "status": status.value,
                "required": bool(manager.deps.get(args.package, {}).get("required")),
                "description": manager.deps.get(args.package, {}).get("description", ""),
                "install_cmd": manager.deps.get(args.package, {}).get("install_cmd", ""),
            }],
            "missing_required": [], "missing_optional": [], "environment_checks": [], "path_checks": [], "scan": None,
        }
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print(f"{args.package}: {status.value}")
        return 0 if status == DepStatus.INSTALLED else 1

    sections = ("dependencies",) if args.deps else ("paths",) if args.paths else ("dependencies", "health")
    if args.deps and args.paths:
        sections = ("dependencies", "paths")
    if args.json:
        print(json.dumps(manager.doctor_report(sections), indent=2, default=str))
        return 0
    if sections == ("dependencies", "health"):
        manager.doctor(verbose=args.verbose)
        return 0
    report = manager.doctor_report(sections)
    if "dependencies" in sections:
        manager.status_table(sort_by=args.sort or "name")
    if "paths" in sections:
        print("Paths:\n")
        for check in report["path_checks"]:
            print(f"  [{check['status']}] {check['title']}: {check['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
