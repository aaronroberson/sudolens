#!/usr/bin/env python3
"""Sharing management module for sudolens CLI."""

import json
import shlex
import subprocess
import os
import sys
from typing import Any, Dict, List, Optional, Union

from sudolens.command import (
    setup_completion,
    suggest_command,
    interactive_menu as cmd_interactive_menu,
    interactive_select,
)
from sudolens.command import pause_for_enter

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None


from sudolens import privilege  # noqa: E402
from sudolens.network import parse_listening_ports  # noqa: E402  (the shared listening-port reader)

def approval_target(action: str, *parts: object) -> str:
    """What an approval is bound to: the action and its resolved arguments (``add``: path, name, guest)."""
    return shlex.join(["sharing", action, *[str(part) for part in parts]])


ADMIN_TOOLS = {"sharing": "/usr/sbin/sharing", "launchctl": "/bin/launchctl"}

REMOTE_ACCESS_PORTS = (("ssh", 22), ("screen_sharing", 5900), ("remote_management", 3283))


def parse_share_points(output: str) -> List[Dict[str, Any]]:
    """Parse ``sharing -l``.

    Each share has top-level ``name``/``path`` plus nested per-protocol blocks
    (``smb: { … }``, ``afp: { … }``). Protocol blocks are kept as sub-dicts, and
    the first protocol's ``shared``/``guest access``/``read-only`` flags are
    lifted to the top level for the existing table/sort code.
    """
    shares: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {}
    block: Optional[Dict[str, Any]] = None
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            if current:
                shares.append(current)
                current, block = {}, None
            continue
        if line == "}":
            block = None
            continue
        if ":" not in line:
            continue  # e.g. the "List of Share Points" banner
        key, value = (part.strip() for part in line.split(":", 1))
        key = key.lower()
        if value == "{":
            block = current.setdefault("protocols", {}).setdefault(key, {})
            continue
        target = block if block is not None else current
        target[key.replace(" ", "_") if block is None else key] = value
    if current:
        shares.append(current)
    for share in shares:
        protocols = share.get("protocols", {})
        first = next(iter(protocols.values()), {})
        for flag in ("shared", "guest access", "read-only"):
            if flag in first:
                share.setdefault(flag.replace(" ", "_") if flag == "guest access" else flag, first[flag])
    return shares


class SharingManager:
    """Manage macOS sharing services."""

    SHARING_TYPES = {
        "smb": "SMB (Windows sharing)",
        "afp": "AFP (Apple File Sharing)",
        "ftp": "FTP",
        "sftp": "SFTP (Secure FTP)",
    }

    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def _run_cmd(self, cmd: Union[str, List[str]], stderr: bool = True) -> tuple[bool, str]:
        """Run a command. Pass an argv list for anything containing paths or names:
        lists run with shell=False, so untrusted values can never become shell syntax.
        ``stderr=False`` drops stderr (the list-form equivalent of ``2>/dev/null``).
        """
        try:
            if isinstance(cmd, (list, tuple)):
                argv = [str(part) for part in cmd]
                result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
                return result.returncode == 0, result.stdout + (result.stderr if stderr else "")
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=30
            )
            return result.returncode == 0, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)

    def list_share_points(self) -> List[Dict[str, Any]]:
        """List all configured share points."""
        success, output = self._run_cmd("sharing -l")
        return parse_share_points(output) if success and output else []

    def get_sharing_status(self) -> Dict[str, Any]:
        """Get overall sharing status."""
        status = {
            "sharing_enabled": False,
            "share_points": [],
            "services": {},
            "remote_access": {},
        }

        status["share_points"] = self.list_share_points()

        # System daemons are invisible to a non-root `launchctl list`, so
        # detect the services by their listening TCP port instead.
        success, output = self._run_cmd("netstat -an -p tcp")
        listening = parse_listening_ports(output) if success else set()
        for svc_name, port in (("smbd", 445), ("afpd", 548), ("ftpd", 21)):
            status["services"][svc_name] = port in listening
        # True only when a file-sharing server is actually accepting connections
        # (the always-running AirDrop/Handoff `sharingd` does not count).
        status["sharing_enabled"] = any(status["services"].values())
        # Remote access, read unprivileged by listening port. systemsetup and
        # launchctl need root, so these are "listening", not authoritative state.
        # None when netstat failed: an unread port must not look like "off".
        for name, port in REMOTE_ACCESS_PORTS:
            status["remote_access"][name] = (port in listening) if success else None

        return status

    def _mutate(self, argv: List[str], dry_run: bool) -> tuple[bool, str]:
        """Run a privileged change through the privilege broker, or only describe it when ``dry_run``.

        ``argv[0]`` is a tool name (``sharing``, ``launchctl``); it runs as the absolute system path."""
        argv = [ADMIN_TOOLS.get(argv[0], argv[0]), *argv[1:]]
        if dry_run:
            print("Would run as administrator: " + shlex.join(argv))
            return True, ""
        code, out, err = privilege.run_privileged(argv, control_id="sharing.mutate")
        return code == 0, (out + err)

    def disable_share(self, share_name: str, dry_run: bool = False) -> bool:
        """Remove a share point by name (``sharing -r`` takes the share name, not the path)."""
        for share in self.list_share_points():
            if share.get("name", "").lower() == share_name.lower():
                ok, output = self._mutate(["sharing", "-r", share["name"]], dry_run)
                if ok:
                    print(f"{'Would disable' if dry_run else 'Disabled'}: {share['name']}")
                    return True
                print(f"Failed to disable {share['name']}: {output.strip() or 'no output'}")
                return False
        print(f"Share not found: {share_name}")
        return False

    def disable_guest_access(self, share_name: str = None, dry_run: bool = False) -> bool:
        """Turn guest access off for one share or all (``-g 000``; a bare ``-g`` would enable it)."""
        shares = self.list_share_points()
        if share_name:
            shares = [s for s in shares if s.get("name", "").lower() == share_name.lower()]
            if not shares:
                print(f"Share not found: {share_name}")
                return False
        targets = [s for s in shares if s.get("guest_access", "0") == "1" and s.get("name")]
        if not targets:
            print("No shares have guest access enabled.")
            return True
        all_ok = True
        for share in targets:
            ok, output = self._mutate(["sharing", "-e", share["name"], "-g", "000"], dry_run)
            if ok:
                print(f"{'Would disable' if dry_run else 'Guest disabled'}: {share['name']}")
            else:
                all_ok = False
                print(f"Failed to disable guest access on {share['name']}: {output.strip() or 'no output'}")
        return all_ok

    def _approve(self, yes: Optional[str], control_id: str, target: str, prompt: str) -> bool:
        """Approval for a multi-step or path-taking change: a token bound to (control_id, target), or a y/N on a terminal."""
        from sudolens.main import approval_gate

        return approval_gate(["--yes", yes] if yes else [], control_id=control_id, target=target, prompt=prompt,
                             stream=sys.stderr)

    def disable_all_sharing(self, dry_run: bool = False, yes: Optional[str] = None, approved: bool = False) -> bool:
        """Stop the file-sharing daemons and turn off guest access."""
        if not dry_run and not approved and not self._approve(
                yes, "sharing.disable.all", approval_target("disable", "all"),
                "Stop the SMB/AFP daemons and turn guest access off (asks for your administrator password)? [y/N]: "):
            print("Nothing was changed: approval was not granted (--yes TOKEN or answer y).")
            return False
        ok = True
        for plist in ("com.apple.smbd", "com.apple.afpd"):
            done, output = self._mutate(["launchctl", "unload", f"/System/Library/LaunchDaemons/{plist}.plist"], dry_run)
            if not done:
                ok = False
                print(f"Failed to unload {plist}: {output.strip() or 'no output'}")
        ok = self.disable_guest_access(dry_run=dry_run) and ok
        print("Dry run complete; nothing was changed" if dry_run else ("All sharing services disabled" if ok else "Some steps failed"))
        return ok

    def enable_share(self, path: str, name: str = None, guest: bool = False, dry_run: bool = False,
                     yes: Optional[str] = None, approved: bool = False) -> bool:
        """Create an SMB share point (``sharing -a <path>``), guest access off unless asked."""
        if not os.path.exists(path):
            print(f"Path does not exist: {path}")
            return False
        path = os.path.realpath(path)  # the root process must not depend on cwd or a symlink that can move
        name = name or os.path.basename(path.rstrip("/")) or path
        if name.startswith("-") or not name.isprintable():
            print(f"Refusing share name {name!r}: it must not start with '-' or contain control characters")
            return False
        argv = ["sharing", "-a", path, "-n", name, "-s", "001", "-g", "001" if guest else "000"]
        if not dry_run and not approved and not self._approve(
                yes, "sharing.add", approval_target("add", path, name, guest),
                f"Share {path} as {name!r} over SMB{' with guest access' if guest else ''} "
                "(asks for your administrator password)? [y/N]: "):
            print("Nothing was changed: approval was not granted (--yes TOKEN or answer y).")
            return False
        ok, output = self._mutate(argv, dry_run)
        if ok:
            print(f"{'Would share' if dry_run else 'Shared'}: {name} at {path}")
            return True
        print(f"Failed: {output.strip() or 'no output'}")
        return False

    def _sort_shares(self, shares: List[Dict[str, Any]], sort_by: str) -> List[Dict[str, Any]]:
        """Sort shares by the specified key."""
        if sort_by == "name":
            return sorted(shares, key=lambda x: x.get("name", "").lower())
        elif sort_by == "path":
            return sorted(shares, key=lambda x: x.get("path", "").lower())
        elif sort_by == "guest":
            return sorted(shares, key=lambda x: x.get("guest_access", "0"), reverse=True)
        elif sort_by == "readonly":
            return sorted(shares, key=lambda x: x.get("read_only", "0"), reverse=True)
        return shares

    def show_status(self, json_output: bool = False, sort_by: str = "name") -> None:
        """Display sharing status."""
        status = self.get_sharing_status()

        if json_output:
            print(json.dumps(status, indent=2, default=str))
            return

        shares = self._sort_shares(status.get('share_points', []), sort_by)

        if RICH_AVAILABLE and console:
            console.print("\n[bold]macOS Sharing Status[/bold]\n")

            console.print(f"[cyan]File sharing:[/cyan] {'Listening' if status.get('sharing_enabled') else 'Off'}")

            console.print(f"\n[cyan]Active Services:[/cyan]")
            for svc, active in status.get('services', {}).items():
                state = "[green]Running[/green]" if active else "[red]Stopped[/red]"
                console.print(f"  {svc}: {state}")

            console.print(f"\n[cyan]Share Points ({len(shares)}):[/cyan]")

            if shares:
                table = Table()
                table.add_column("Name", style="cyan")
                table.add_column("Path")
                table.add_column("Guest", style="yellow")
                table.add_column("Read-only")

                for share in shares:
                    guest = "[green]Yes[/green]" if share.get("guest_access") == "1" else "[red]No[/red]"
                    ro = "[green]Yes[/green]" if share.get("read-only") == "1" else "[red]No[/red]"
                    table.add_row(
                        share.get("name", "Unknown"),
                        share.get("path", "Unknown"),
                        guest,
                        ro
                    )
                console.print(table)
            else:
                console.print("  No share points configured")

            console.print()
        else:
            print("=== macOS Sharing Status ===\n")
            print(f"Sharing: {'Enabled' if status.get('sharing_enabled') else 'Disabled'}")
            for svc, active in status.get('services', {}).items():
                print(f"  {svc}: {'on' if active else 'off'}")
            print(f"\nShare Points: {len(shares)}")
            for share in shares:
                guest = "guest" if share.get("guest_access") == "1" else "no-guest"
                print(f"  - {share.get('name')}: {share.get('path')} ({guest})")


def interactive_menu(manager: SharingManager, json_output: bool = False):
    """Interactive menu for sharing manager."""
    actions = [
        ("1", "list", "List share points and status"),
        ("2", "disable", "Disable a share"),
        ("3", "disable-guest", "Disable guest access"),
        ("4", "enable", "Enable sharing for a path"),
        ("5", "stop-all", "Disable all sharing services"),
    ]

    sort_options = {
        "list": ["name", "path", "guest", "readonly"],
    }
    current_sort = {"list": "name"}

    while True:
        action = cmd_interactive_menu([
            ("1", "list", "List share points and status"),
            ("2", "disable", "Disable a share"),
            ("3", "disable-guest", "Disable guest access"),
            ("4", "enable", "Enable sharing for a path"),
            ("5", "stop-all", "Disable all sharing services"),
            ("s", "sort", "Change sort order"),
        ], title="Sharing Manager - Interactive Mode")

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

        if action == "list":
            manager.show_status(json_output=json_output, sort_by=current_sort["list"])
        elif action == "disable":
            name = input("Share name to disable: ").strip()
            if name:
                manager.disable_share(name)
            else:
                print("Share name required")
        elif action == "disable-guest":
            name = input("Share name (optional, Enter for all): ").strip() or None
            manager.disable_guest_access(name)
        elif action == "enable":
            path = input("Path to share: ").strip()
            if path:
                name = input("Share name (optional): ").strip() or None
                guest = input("Allow guest access? [y/N]: ").strip().lower() == 'y'
                manager.enable_share(path, name=name, guest=guest)  # asks y/N itself
            else:
                print("Path required")
        elif action == "stop-all":
            confirm = input("Disable ALL sharing services? [y/N]: ").strip().lower()
            if confirm == 'y':
                manager.disable_all_sharing(approved=True)  # confirmed just above
            else:
                print("Cancelled")

        pause_for_enter()


def build_parser():
    """``sudolens sharing`` grammar: list, status, add, remove, disable guest, disable all."""
    import argparse

    # Options may follow the action (sudolens sharing disable guest --dry-run); SUPPRESS keeps
    # a value given before the action from being overwritten by the subparser default.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    common.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS)
    mutating = argparse.ArgumentParser(add_help=False)
    mutating.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS,
                          help="Show the privileged command without running it")

    parser = argparse.ArgumentParser(description="sudolens Sharing Manager (omit the action for the interactive menu)", parents=[common])
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--sort", choices=["name", "path", "guest", "readonly"], help="Sort by: name, path, guest, readonly")
    sub = parser.add_subparsers(dest="action")

    for name, text in (("list", "List share points and service state"), ("status", "Show sharing status")):
        p = sub.add_parser(name, help=text, parents=[common])
        p.add_argument("--sort", choices=["name", "path", "guest", "readonly"], default=argparse.SUPPRESS)

    add = sub.add_parser("add", help="Share a folder over SMB (guest access off unless --guest)", parents=[common, mutating])
    add.add_argument("path")
    add.add_argument("--name", help="Share name (default: the folder name)")
    add.add_argument("--guest", action="store_true", help="Allow guest access")
    add.add_argument("--yes", metavar="TOKEN", help="Approval token bound to the resolved path, name and guest flag")

    remove = sub.add_parser("remove", help="Remove one share by name", parents=[common, mutating])
    remove.add_argument("name")

    disable = sub.add_parser("disable", help="Turn off guest access or all file sharing")
    off = disable.add_subparsers(dest="target", required=True)
    guest = off.add_parser("guest", help="Turn guest access off (all shares, or the one named)", parents=[common, mutating])
    guest.add_argument("name", nargs="?")
    every = off.add_parser("all", help="Stop the SMB/AFP daemons and turn guest access off; share definitions are kept",
                           parents=[common, mutating])
    every.add_argument("--yes", metavar="TOKEN", help="Approval token for this action")
    setup_completion(parser)
    return parser


def main():
    args = build_parser().parse_args()
    manager = SharingManager(verbose=getattr(args, "verbose", False))
    dry = getattr(args, "dry_run", False)
    as_json = getattr(args, "json", False)

    if not args.action:
        interactive_menu(manager, as_json)
        return
    if args.action in ("list", "status"):
        manager.show_status(json_output=as_json, sort_by=getattr(args, "sort", None) or "name")
    elif args.action == "add":
        sys.exit(0 if manager.enable_share(args.path, name=args.name, guest=args.guest, dry_run=dry, yes=args.yes) else 1)
    elif args.action == "remove":
        sys.exit(0 if manager.disable_share(args.name, dry_run=dry) else 1)
    elif args.action == "disable" and args.target == "guest":
        sys.exit(0 if manager.disable_guest_access(args.name, dry_run=dry) else 1)
    elif args.action == "disable" and args.target == "all":
        print("Disabling all file sharing and guest access..." + (" (dry run)" if dry else ""))
        sys.exit(0 if manager.disable_all_sharing(dry_run=dry, yes=args.yes) else 1)


if __name__ == "__main__":
    main()