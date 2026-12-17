"""Command and approval boundary for startup items (autoruns). Verb-first forms are routed to these actions."""

import argparse
import json
import plistlib
import subprocess
import sys
from pathlib import Path

from sudolens.command import interactive_menu as cmd_menu, pause_for_enter, setup_completion
from sudolens.gate import Gate
from sudolens.startup import StartupManager

READS = {
    "list": "List startup items", "managed": "Current-user agents and login items",
    "login-items": "Login items", "agents": "Launch agents", "daemons": "Launch daemons",
    "cron": "Cron jobs", "running": "Running jobs", "disabled": "Disabled launch agents",
    "inventory": "Full persistence inventory", "audit": "Audit startup items",
    "summary": "Risk summary", "comprehensive-audit": "Audit all persistence sources",
    "search": "Find an item by name or label",
}
CHANGES = {
    "enable": "Enable a LaunchAgent", "disable": "Disable a LaunchAgent",
    "start": "Start a LaunchAgent", "pause": "Pause a LaunchAgent",
    "agent-add": "Add a LaunchAgent", "agent-remove": "Move a LaunchAgent to backup",
    "login-add": "Add a login item", "login-remove": "Remove a login item",
}
SORTS = ("name", "label", "pid", "type", "path", "status")


def parser():
    root = argparse.ArgumentParser(prog="sudolens system", description=(
        "Inspect startup items. Changes apply only to your own LaunchAgents and login items."
    ), allow_abbrev=False)
    common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    for options in (root, common):
        options.add_argument("--json", action="store_true")
        options.add_argument("-v", "--verbose", action="store_true")
        options.add_argument("--sort", choices=SORTS)
    actions = root.add_subparsers(dest="action")
    for action, title in {**READS, **CHANGES}.items():
        sub = actions.add_parser(action, help=title, parents=[common], allow_abbrev=False)
        if action == "list":
            sub.add_argument("--include-system", action="store_true")
        if action == "search":
            sub.add_argument("label", help="Search term")
        if action == "audit":
            sub.add_argument("-i", "--interactive", action="store_true", help="Review findings individually")
        if action not in CHANGES:
            continue
        if action.startswith("login-"):
            sub.add_argument("--name", required=True, help="Login item name")
        else:
            sub.add_argument("label", help="Current-user LaunchAgent label")
        if action.endswith("-add"):
            sub.add_argument("--path", required=True, help="Application or executable path")
        if action == "agent-add":
            sub.add_argument("--program-arg", action="append", default=[], help="Repeat for each argument")
        sub.add_argument("--dry-run", action="store_true", help="Preview without changing anything")
        sub.add_argument("--yes", metavar="TOKEN", help="Single-use approval for this exact change")
    return root


def approval_target(args):
    """Bind approval to the action, selected item, resolved path and ordered arguments."""
    fields = [args.action, getattr(args, "label", None), getattr(args, "name", None)]
    if hasattr(args, "path"):
        fields.extend([str(Path(args.path).expanduser().resolve()), *getattr(args, "program_arg", [])])
    return json.dumps(fields, ensure_ascii=True, separators=(",", ":"))


def _change(manager, args, dry_run):
    if args.action.startswith("login-"):
        return manager.login_item_action(args.action[6:], args.name, getattr(args, "path", ""), dry_run=dry_run)
    if args.action == "agent-add":
        return manager.add_agent(args.label, args.path, args.program_arg, dry_run=dry_run)
    return manager.change_agent(args.label, args.action, dry_run=dry_run)


def _apply(manager, args):
    preview = _change(manager, args, True)
    if args.dry_run:
        print(json.dumps(preview, indent=2))
        return 0
    gate = Gate()
    control = f"persistence.{args.action}"
    target = approval_target(args)
    risk = "dangerous" if args.action.endswith("-remove") else "confirm"
    token = args.yes
    consent = False
    if token is None and sys.stdin.isatty():
        print(json.dumps(preview, indent=2), file=sys.stderr)
        print("Apply this change? [y/N] ", file=sys.stderr, end="", flush=True)
        consent = input().strip().lower() == "y"
        if consent and risk == "dangerous":
            token = gate.approve(control, target, risk=risk)["token"]
    decision = gate.decide(risk_class=risk, control_id=control, target=target,
                           token=token, interactive=consent)
    if not decision.allowed:
        print(json.dumps({"ok": False, "status": "requires_approval", "reason": decision.message}))
        return 2
    print(json.dumps(_change(manager, args, False), indent=2))
    return 0


def _read(manager, args):
    action = args.action
    sort = args.sort or "name"
    if action == "list":
        manager.list_all(args.json, sort, args.include_system)
    elif action in {"agents", "daemons", "running", "disabled"}:
        getattr(manager, "list_" + action)(args.json, sort)
    elif action == "cron":
        manager.list_cron(args.json)
    elif action in {"managed", "login-items"}:
        report = manager.managed_items() if action == "managed" else manager.login_item_action("list")
        if args.sort:
            report["items"].sort(key=lambda row: str(row.get(sort, "")).casefold())
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for item in report["items"]:
                print(f"{item['label']}  {item['status']}  {item.get('path', '')}")
            for error in report.get("errors", []):
                print(error["error"], file=sys.stderr)
            if not report["items"] and not report.get("errors"):
                print("No items found.")
    elif action == "inventory":
        inventory = manager.comprehensive_inventory(json_output=args.json)
        if not args.json:
            for section, rows in inventory.items():
                print(f"{section.replace('_', ' ').capitalize()}: {len(rows)}")
            for error in manager.inventory_errors:
                print(error["error"], file=sys.stderr)
    elif action == "comprehensive-audit":
        findings = manager.comprehensive_audit(quiet=args.json)
        if args.json:
            print(json.dumps({"items": findings, "errors": manager.inventory_errors}, indent=2))
        else:
            for error in manager.inventory_errors:
                print(error["error"], file=sys.stderr)
    elif action == "audit":
        results = manager.audit(args.json)
        if args.interactive and not args.json:
            for row in results:
                if not row.get("path") or Path(row["path"]).parent != Path.home() / "Library/LaunchAgents":
                    continue
                choice = input(f"{row['item']}: [d]isable, [s]kip, [q]uit: ").strip().lower()
                if choice == "q":
                    break
                if choice == "d" and main(["disable", row["item"]]):
                    return 1
    elif action == "summary":
        rows = manager.audit(quiet=True)
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for level in ("HIGH", "MEDIUM", "REVIEW"):
                print(f"{level}: {sum(row['risk'] == level for row in rows)}")
    elif action == "search":
        term = args.label.casefold()
        rows = [item for item in manager._get_all_items()
                if term in item.label.casefold() or term in item.name.casefold()]
        rows = manager._sort_items(rows, sort)
        if args.json:
            print(json.dumps([{key: getattr(row, key) for key in SORTS} for row in rows], indent=2))
        else:
            print(f"{len(rows)} matches")
            for row in rows:
                print(f"{row.label}  {row.status}  {row.path}")
    return 0


def interactive_menu():
    choices = [(key, key, title) for key, title in {**READS, **CHANGES}.items()]
    sort = "name"
    while True:
        action = cmd_menu([*choices, ("sort", "sort", f"Sort by {sort}")], title="Startup and persistence")
        if not action:
            return
        if action == "sort":
            sort = cmd_menu([(key, key, "") for key in SORTS], title="Sort by") or sort
            continue
        argv = [action, "--sort", sort]
        if action == "search":
            argv.insert(1, input("Name or label: ").strip())
        if action == "audit":
            argv.append("--interactive")
        if action in CHANGES:
            if action.startswith("login-"):
                argv.extend(["--name", input("Login item name: ").strip()])
            else:
                argv.insert(1, input("LaunchAgent label: ").strip())
            if action.endswith("-add"):
                argv.extend(["--path", input("Path: ").strip()])
        try:
            main(argv)
        except SystemExit:
            pass
        pause_for_enter()


def main(argv=None):
    root = parser()
    setup_completion(root)
    args = root.parse_args(argv)
    if not args.action:
        interactive_menu()
        return 0
    manager = StartupManager(verbose=args.verbose)
    try:
        return _apply(manager, args) if args.action in CHANGES else _read(manager, args)
    except (OSError, ValueError, RuntimeError, plistlib.InvalidFileException, subprocess.TimeoutExpired) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(str(exc), file=sys.stderr)
        return 1
