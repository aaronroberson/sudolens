#!/usr/bin/env python3
"""
sudolens - macOS Security & Privacy CLI

A comprehensive CLI for macOS security and privacy management.
Combines native commands, Homebrew tools, and Apple Intelligence.

Usage:
    sudolens <command> [options]

Commands:
    settings           List, inspect and manage privacy settings

    network            Sockets, bandwidth, traffic, LAN discovery, hosts blocking
    system list autoruns   Startup items, agents, daemons, login items (see `sudolens system`)
    firewall           macOS application firewall controls
    fswatch            File system watching
    scan               Security scanning
    permissions        App privacy permissions (TCC)
    audit              Rule-based security audit (audit --facts collects facts)
    tools fix          Plan and apply conservative fixes
    tools show report  Generate evidence reports
    tools list workflows   Built-in plans and saved workflows (show|run|add|remove|export|import workflow)
    forensics          Volume & AppleDouble forensic inspection and correlation
    identity           Users, groups, sudo, permissions, SSH keys, keychain, sessions (audit and fix)

    tools ask          AI question (also: tools watch ai, tools list|configure|test providers)

    doctor             Readiness: dependencies, latest scan results, paths
    health             Live System health
    terminal           iTerm2 settings vs. your preferences
    tools list presets     Manage presets (apply|add|remove preset)

    tui                Interactive security assistant (Textual TUI)
"""
# Single source of the version: pyproject.toml reads this attribute statically.
__version__ = "0.1.0"
import logging
import os
import sys
import argparse
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sudolens.command import setup_completion, suggest_command, logger
from sudolens.safe_io import parse_interval


COMMAND_MODULES = {
    "network": "network",
    "identity": "identity",
    "persistence": "persistence",
    "fswatch": "fswatch",
    "scan": "scanner",
    "permissions": "tcc",
    "audit": "rules",
    "fix": "fix",
    "report": "report",
    "workflow": "workflows",
    "snapshot": "snapshot",
    "sharing": "sharing",
    "security": "security",
    "ai": "ai",
    "doctor": "doctor",
    "health": "health",
    "tui": "tui",
    "forensics": "forensics",
    "settings": "privacy_settings",
    "firewall": "firewall",
    "terminal": "iterm2_audit",
    "elevated": "elevated_audit",
}

NO_ACTION_MODULES = {"facts", "report", "ai"}

CLI_MENU_COMMANDS = {"cli", "console", "menu"}

ASK_PROVIDERS = ("openai", "groq", "deepseek", "openrouter", "together", "ollama", "apfel", "openvino", "custom")

# No flat aliases remain: presets live at `sudolens tools presets`.
COMMAND_ALIASES: dict = {}

# Handler words that exist only so the domain routes can dispatch to them. Typed bare
# (not through a route or root shortcut) they are unknown commands.
ROUTE_ONLY_WORDS = frozenset({"fix", "report", "ai", "config", "workflow"})
ROOT_WORDS = ("scan", "doctor", "fix", "health", "tui")


def run_command(
    module_name: str,
    command: str,
    args: list[str],
    global_args: Optional[dict] = None,
):
    """Import and run a command from a module."""
    try:
        module = __import__(f"sudolens.{module_name}", fromlist=["main"])
        # Use a dummy script name so argparse sees args starting from index 1
        # Only add command as action if it's not empty (empty means interactive mode)
        new_argv = ["sudolens-" + module_name]
        if global_args:
            if global_args.get("json"):
                new_argv.append("--json")
            if global_args.get("verbose"):
                new_argv.append("--verbose")
            if global_args.get("redact_ips"):
                new_argv.append("--redact-ips")
            if global_args.get("sort"):
                sort_val = global_args.get("sort")
                if sort_val:
                    new_argv.extend(["--sort", sort_val])
        if command:
            new_argv.append(command)
        if args:
            new_argv.extend(args)
        sys.argv = new_argv
        result = module.main()
        if isinstance(result, int):
            sys.exit(result)
    except SystemExit:
        raise
    except ImportError as e:
        logger.error("Could not load %s module: %s", module_name, e)
        sys.exit(1)
    except Exception as e:
        logger.error("Error running %s: %s", module_name, e)
        sys.exit(1)


def approval_gate(raw_args, *, control_id, target, prompt, stream=None, risk_class="confirm"):
    """Gate a confirm-class mutation behind the approval engine.

    Returns True when execution may proceed. Dry-runs are never gated. Real
    runs need a valid approval token (``--yes TOKEN``) bound to
    ``(control_id, target)`` or an interactive y/N answer on a TTY. Bare
    ``--yes`` is treated as an explicit bypass attempt and does not authorize
    confirm-class work. ``risk_class="dangerous"`` drops the interactive y/N
    path: only a valid token authorizes it.
    """
    import json

    from sudolens.gate import Gate

    # A "--dry-run" that is really the value of "--yes" (``--yes=--dry-run``) is a token, not a dry run.
    if any(arg == "--dry-run" and not (i and raw_args[i - 1] == "--yes") for i, arg in enumerate(raw_args)):
        return True
    tokens = []
    bare_yes = False
    idx = 0
    while idx < len(raw_args):
        arg = raw_args[idx]
        if arg == "--yes":
            nxt = raw_args[idx + 1] if idx + 1 < len(raw_args) else None
            if nxt and not nxt.startswith("-"):
                tokens.append(nxt)
                idx += 1
            else:
                bare_yes = True
        idx += 1

    gate = Gate()
    decision = None
    for token in tokens:
        decision = gate.validate(token, control_id, target)
        if decision.allowed:
            break
    if tokens and (decision is None or not decision.allowed):
        # A supplied token that fails validation is a refusal, never a fallback to prompting.
        if stream is None:
            stream = sys.stdout
        print(
            json.dumps(
                {
                    "status": "requires_approval",
                    "control_id": control_id,
                    "target": target,
                    "reason": decision.message if decision else "Approval token rejected.",
                },
                indent=2,
                sort_keys=True,
            ),
            file=stream,
        )
        return False
    if decision is None or not decision.allowed:
        decision = gate.decide(
            risk_class=risk_class, control_id=control_id, target=target
        )
        if risk_class == "confirm" and decision.status == "requires_interactive" and sys.stdin.isatty():
            answer = input(prompt).strip().lower() == "y"
            decision = gate.decide(
                risk_class="confirm",
                control_id=control_id,
                target=target,
                interactive=answer,
            )
    if decision.allowed:
        return True
    payload = {
        "status": "requires_approval",
        "control_id": control_id,
        "target": target,
        "reason": decision.message,
    }
    if stream is None:
        stream = sys.stdout
    print(json.dumps(payload, indent=2, sort_keys=True), file=stream)
    return False


# Options each snapshot action understands; anything else is refused instead of silently ignored.
_SNAPSHOT_FLAGS = {
    "capture": {"--include-network", "--include-startup", "--no-custom"},
    "list": {"--sort"},
    "diff": set(),
    "restore": {"--dry-run", "--allow-weaken", "--yes"},
    "watch": {"--interval", "--auto-restore", "--on-drift"},
    "delete": set(),
}
_SNAPSHOT_GLOBAL_FLAGS = {"--json", "-v", "--verbose", "--redact-ips"}


def _unknown_snapshot_flags(action: Optional[str], tokens: list[str]) -> list[str]:
    """Options in ``tokens`` that ``snapshot <action>`` does not accept (an unknown action reports none)."""
    allowed = _SNAPSHOT_FLAGS.get(action or "")
    if allowed is None:
        return []
    return [
        token for token in tokens
        if token.startswith("-") and len(token) > 1
        and token.split("=", 1)[0] not in allowed | _SNAPSHOT_GLOBAL_FLAGS
    ]


def _args_after_command(command: str) -> list[str]:
    """Raw argv tokens after the command word, regardless of where global flags sit.

    ``sudolens --json snapshot list`` and ``sudolens snapshot list --json`` must both see
    ``["list", ...]``; slicing ``sys.argv[2:]`` only handles the second form.
    """
    for index, token in enumerate(sys.argv[1:], start=1):
        if token.lower() == command:
            return sys.argv[index + 1:]
    return []


# Flags only main.py understands; never forwarded to a module parser.
_MAIN_ONLY_FLAGS = {"--redact-ips", "--install-completion", "-V", "--version"}


def _module_args(command: str) -> list[str]:
    """Arguments for a module, verbatim and in their original order.

    ``parse_known_args`` splits unknown options from their values when the
    command has no positional before the first option (``audit --facts --output
    f.json`` became ``f.json --output``) and swallows module options that share
    a name with a global one (``reason --provider local``). Forward the raw
    tokens after the command instead.
    """
    return [token for token in _args_after_command(command) if token not in _MAIN_ONLY_FLAGS]


def _flag_value(raw_args: list[str], flag: str) -> Optional[str]:
    for token in raw_args:
        if token.startswith(flag + "="):
            return token.split("=", 1)[1]
    if flag in raw_args:
        index = raw_args.index(flag)
        if index + 1 < len(raw_args):
            return raw_args[index + 1]
    return None


def _route_domain_argv() -> bool:
    """Translate a domain path (``sudolens system shell ...``) to its current handler.

    Transitional: handlers are still registered under their old names, and those
    names keep working until each domain slice migrates its commands and
    consumers. A bare domain or unknown subcommand prints that domain's help.
    """
    from sudolens.routing import DOMAINS, command_index, domain_help, resolve

    resolved = resolve(sys.argv[1:])
    if resolved is not None and len(resolved.route) == 1 and resolved.rest and not resolved.rest[0].startswith("-"):
        # a bare-domain route (interactive menu) must not accept the old group-first words
        print(domain_help(resolved.route[0]), file=sys.stderr)
        raise SystemExit(2)
    if resolved is not None:
        sys.argv = [sys.argv[0], *resolved.dispatch_argv]
        return True
    index = command_index(sys.argv[1:])
    word = sys.argv[1 + index].lower() if index is not None else None
    if word == "persistence":
        print("Use sudolens system list|show|audit autoruns, or sudolens system help.", file=sys.stderr)
        raise SystemExit(2)
    if word in DOMAINS:
        print(domain_help(word))
        raise SystemExit(2)
    return False


def main():
    routed = _route_domain_argv()
    positionals = [token for token in sys.argv[1:] if not token.startswith("-")]
    wants_help = any(arg in ("-h", "--help") for arg in sys.argv[1:])
    if wants_help and positionals and positionals[0].lower() == "shell":
        if positionals[1:2] == ["timing"]:
            from sudolens.shell_timing import main as shell_timing_main
            shell_timing_main(argv=["--help"])
            return
        from sudolens.shell_audit_cli import main as shell_audit_main
        shell_audit_main(argv=["--help"])
        return
    if wants_help and positionals and positionals[0].lower() == "audit" and "--facts" in sys.argv[1:]:
        run_command("facts", "", ["--help"], None)
        return
    if wants_help and positionals and positionals[0].lower() in COMMAND_MODULES:
        word = positionals[0].lower()
        help_args = _module_args(word) if word in {"settings", "health", "persistence"} else []
        if not any(arg in ("-h", "--help") for arg in help_args):
            help_args = ["--help"]
        run_command(COMMAND_MODULES[word], "", help_args, None)
        return

    parser = argparse.ArgumentParser(
        description="sudolens - macOS Security & Privacy CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  system check [memory|jobs|disk|watch] - Live resource health (shortcut: health)
  system list autoruns - Startup items, launch agents, daemons and login items
  settings - Privacy settings (list, status, enable, disable, services)
  network, firewall, fswatch - Monitoring and system controls
  scan, permissions, audit - Security suite
  tools - scan, doctor, fix, workflow, ai, presets, config, report, tui
  forensics - Volume & AppleDouble forensic inspection and correlation
  identity - Users, groups, sudo, permissions, SSH keys, keychain, sessions (audit and fix)
  terminal - iTerm2 settings vs. your preferences
  tui - Textual interface (sudolens tui --v1 opens the legacy dashboard)

Examples:
  sudolens settings status               Show security status
  sudolens permissions audit             Review high-risk permissions
  sudolens settings list                 List privacy settings
  sudolens tools list presets            List presets
  sudolens tools apply preset basic     Apply preset (--dry-run first)

  sudolens network list ports                  Listening ports
  sudolens network list connections           Active connections
  sudolens network list bandwidth                   Bandwidth usage
  sudolens network kill process --pid N          Stop a process (--dry-run shows the command; asks first)
  sudolens network run camera-sweep              Sweep LAN for hidden cameras (ARP/vendor/ports/ONVIF/mDNS)
  sudolens network block hosts DOMAIN    Block a domain in the hosts file (--dry-run first)

  sudolens system list autoruns                   Startup items
  sudolens system list managed --json        Current-user Login Items and LaunchAgents
  sudolens system add login-item --name NAME --path /Applications/App.app
  sudolens system add agent LABEL --path /path/to/program
  sudolens system audit autoruns                 Audit startup items

  sudolens firewall status               Firewall state and application rules
  sudolens firewall set enabled on       Enable the macOS firewall
  sudolens firewall app block /Applications/App.app

  sudolens forensics list recent-files ~/Downloads --seconds 300   Files changed in the last 5 minutes
  sudolens forensics watch files /path                        Stream live file events
  sudolens forensics audit files                              Recent changes in launch and tool folders

  sudolens network show traffic       Bandwidth summary
  sudolens network show dns           DNS queries (--elevate for capture rights)

  sudolens tools run scan quick               Quick security scan (shortcut: sudolens scan quick)
  sudolens tools run scan deep                Deep scan
  sudolens security verify APP            Gatekeeper assessment of an app
  sudolens audit --facts --json           Collect normalized facts
  sudolens audit --profile personal       Evaluate facts from stdin
  sudolens tools fix --plan               Show conservative fixes (changes nothing)
  sudolens tools fix --apply --dry-run    Preview applying them
  sudolens tools show report --facts facts.json --findings findings.json --format md --output report.md
  sudolens tools list workflows            Built-in plans and saved workflows
  sudolens tools run workflow overview    Preview a saved workflow (--execute to run)

  sudolens forensics audit volume "/Volumes/NO NAME"        Scan external volume for AppleDoubles
  sudolens forensics show file FILE                   Inspect a file or its ._ sidecar
  sudolens forensics check correlation "/Volumes/NO NAME"   Correlate volume evidence with Mac host
  sudolens forensics show spotlight "/Volumes/NO NAME"   Inspect external Spotlight build history
  sudolens forensics list artifacts "/Volumes/NO NAME"   List stray artifacts clean could remove
  sudolens forensics remove artifacts "/Volumes/NO NAME"       Preview cleanup (--apply --confirm PATH to act)

  sudolens identity audit                 Run every identity audit (users, groups, sudo, ...)
  sudolens identity audit users           Local accounts, admins, hidden users
  sudolens identity audit sudo            Read-only sudoers review (--elevate reads root-only files with approval)
  sudolens identity audit permissions     Ownership, mode, ACL of sensitive paths
  sudolens identity audit ssh             SSH keys by fingerprint only
  sudolens identity audit keychain        Keychain auto-lock and plaintext credential files
  sudolens identity list sessions         Logins and screen-sharing sessions
  sudolens identity fix ssh               Plan the fixes for an audit (dry run; --apply needs approval)

  sudolens tools ask "what's suspicious?"     AI analysis
  sudolens tools ask --evidence --facts f.json --findings x.json   Reason over saved evidence
  sudolens tools list providers               Providers and where each key comes from

  sudolens tools check environment                  Readiness: deps + latest scan results (--deps, --paths)
  sudolens system check shell-timing --top 5   Measure interactive zsh startup
  sudolens tools fix --scope shell --plan   Shell, file-permission, iTerm2 and dependency fixes
  sudolens terminal                        iTerm2 settings vs. your preferences
  sudolens terminal set clipboard_write on Change a preference (reset [SETTING] restores defaults)
  sudolens terminal apply [--dry-run]      Make iTerm2 match your preferences
  sudolens tools run tui                     Open the Textual security console
  sudolens system check memory --json    Memory, load and processes
  sudolens health jobs --domain user     User launch jobs
  sudolens health disk                   Root disk space
  sudolens health watch --interval 5     Follow swap and memory
        """
    )

    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-V", "--version", action="store_true", help="Show version")
    parser.add_argument("--sort", choices=["name", "label", "pid", "type", "path", "status", "port", "process", "protocol", "local", "remote", "total", "in", "out", "timestamp", "call", "age", "directory", "warning", "severity", "category", "item", "host", "source", "destination", "state", "service", "client", "client_name", "allowed", "prompt_count", "last_modified"], help="Sort by: name, label, pid, type, path, status, port, process, protocol, local, remote, total, in, out, timestamp, call, age, directory, warning, severity, category, item, host, source, destination, state, service, client, client_name, allowed, prompt_count, last_modified")
    # Validated in the `ask` handler, not here: module commands such as
    # `reason --provider local` define their own --provider with other choices.
    parser.add_argument("--provider", help="LLM provider for ask command: " + ", ".join(ASK_PROVIDERS))
    parser.add_argument("--model", help="LLM model name (default: gpt-4o-mini)")
    parser.add_argument("--openvino-device", help="OpenVINO device (AUTO, CPU, GPU, NPU, USB)")
    parser.add_argument("--install-completion", action="store_true", help="Install shell completion for bash/zsh")
    parser.add_argument(
        "--redact-ips",
        action="store_true",
        help="Redact IP addresses in command output (default: off).",
    )
    parser.add_argument("command", nargs="?", help="Command to run")
    parser.add_argument("args", nargs="*", help="Command arguments")

    setup_completion(parser)
    args, unknown_args = parser.parse_known_args()
    args.args.extend(unknown_args)

    if args.version:
        print(f"sudolens {__version__}")
        return

    if args.install_completion:
        script = "sudolens"
        print(f"To install shell completion for {script}, add this to your ~/.bashrc or ~/.zshrc:")
        print()
        print(f"  eval \"$(register-python-argcomplete {script})\"")
        print()
        print("Then restart your shell or run:")
        print(f"  source ~/.bashrc  # or ~/.zshrc")
        return

    if not args.command:
        # Default: launch the primary Textual interface.
        from sudolens.tui_v2 import main as tui_main
        tui_main()
        return

    command = args.command.lower()

    if command in ROUTE_ONLY_WORDS and not routed:
        suggest_command(command, ["tools", *sorted(ROOT_WORDS)])
        raise SystemExit(2)

    # "cli" / "console" / "menu" routes to the old interactive bash menu
    if command in CLI_MENU_COMMANDS:
        sys.argv = ["sudolens"]
        from sudolens.privacy_settings import interactive_menu
        interactive_menu()
        return

    # Sharing: the module owns its CLI (actions, --dry-run, --json, --sort).
    if command == "sharing":
        run_command("sharing", "", args.args, {"json": args.json, "verbose": args.verbose, "sort": getattr(args, "sort", None)})
        return

    # Handle security command (sleep, lock, screen settings)
    if command == "security":
        from sudolens.security import SecuritySettings
        ss = SecuritySettings(verbose=args.verbose)
        action = args.args[0] if args.args else None

        if action == "status":
            ss.show_status(json_output=args.json, sort_by=args.sort or "key")
        elif action == "lock":
            ss.lock_screen()
        elif action == "sleep":
            ss.sleep_display()
        elif action == "computer-sleep":
            ss.sleep_computer()
        elif action == "set" and len(args.args) > 2:
            key = args.args[1]
            value = args.args[2]
            ss.set_setting(key, value)
        elif action is None:
            # No action specified - run interactive mode
            json_output = "--json" in sys.argv
            # We need to run the module's interactive mode
            module = __import__("sudolens.security", fromlist=["main"])
            sys.argv = ["security"]
            if json_output:
                sys.argv.append("--json")
            module.main()
        return

    # Snapshot commands - handle before argparse processes flags
    if command == "snapshot":
        from sudolens.snapshot import SnapshotManager
        sm = SnapshotManager(verbose=args.verbose)

        # Manually parse snapshot args to avoid argparse flag issues
        raw_args = _args_after_command("snapshot")
        action = raw_args[0] if raw_args else None

        unknown = _unknown_snapshot_flags(action, raw_args[1:])
        if unknown:
            print(f"Error: unknown option {', '.join(unknown)} for 'snapshot {action}'", file=sys.stderr)
            sys.exit(2)

        # Positional arguments only: drop flags and the values of value-taking flags.
        value_flags = {"--sort", "--interval", "--yes", "--on-drift"}
        filtered_args = [
            a for i, a in enumerate(raw_args[1:], start=1)
            if not a.startswith("--") and raw_args[i - 1] not in value_flags
        ]

        if action == "capture":
            name = filtered_args[0] if filtered_args else None
            include_network = "--include-network" in raw_args
            include_startup = "--include-startup" in raw_args
            include_custom = "--no-custom" not in raw_args
            try:
                sm.capture(
                    name=name,
                    include_network=include_network,
                    include_startup=include_startup,
                    include_custom=include_custom,
                )
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(2)
        elif action == "list":
            sm.list_snapshots(json_output=args.json, sort_by=args.sort or _flag_value(raw_args, "--sort") or "timestamp")
        elif action == "diff":
            name = filtered_args[0] if filtered_args else None
            if name:
                sm.diff(name, json_output=args.json)
            else:
                print("Usage: sudolens snapshot diff <name>")
        elif action == "restore":
            name = filtered_args[0] if filtered_args else None
            dry_run = "--dry-run" in raw_args
            if name:
                if not sm.restore(name, dry_run=dry_run, allow_weaken="--allow-weaken" in raw_args, gate_args=raw_args):
                    sys.exit(2)
            else:
                print("Usage: sudolens snapshot restore <name> [--dry-run] [--allow-weaken]", file=sys.stderr)
                sys.exit(2)
        elif action == "watch":
            name = filtered_args[0] if filtered_args else "default"
            auto_restore = "--auto-restore" in raw_args
            interval_value = _flag_value(raw_args, "--interval")
            try:
                interval = parse_interval(interval_value) if interval_value is not None else 300
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(2)
            on_drift = _flag_value(raw_args, "--on-drift")
            if on_drift is None:
                on_drift = next((t.split("=", 1)[1] for t in raw_args if t.startswith("--on-drift=")), None)
            try:
                sm.watch(name, interval=interval, auto_restore=auto_restore, on_drift=on_drift)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(2)
        elif action == "delete":
            name = filtered_args[0] if filtered_args else None
            if name:
                sm.delete(name)
            else:
                print("Usage: sudolens snapshot delete <name>")
        elif action is None:
            module = __import__("sudolens.snapshot", fromlist=["main"])
            sys.argv = ["snapshot"] + (["--json"] if args.json else [])
            module.main()
        else:
            print("Usage: sudolens snapshot <capture|list|diff|restore|watch|delete> [args]")
        return

    # Shell audit & repair command
    if command == "shell":
        # Parse shell args: sudolens shell audit [options] | sudolens shell repair
        raw_args = _args_after_command("shell")
        action = raw_args[0] if raw_args else None
        if args.json and "--json" not in raw_args:
            raw_args.append("--json")  # the global flag may sit before the command (sudolens --json shell audit)

        if action == "timing":
            from sudolens.shell_timing import main as shell_timing_main
            sys.exit(shell_timing_main(argv=raw_args[1:]))
        from sudolens.shell_audit_cli import main as shell_audit_main
        if action == "audit":
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                code = shell_audit_main(argv=raw_args[1:])
            if code:
                sys.exit(code)
        elif action == "repair":
            # Repairs are derived from a fresh audit; --fix-only re-audits then
            # applies the repairs allowed by --scope (auto-safe by default).
            code = shell_audit_main(argv=["--fix-only", *raw_args[1:]])
            if code:
                sys.exit(code)
        else:
            # No action - show help/usage
            print("Usage: sudolens shell audit [options] | sudolens shell repair | sudolens shell timing [--json]")
        return

    # Handle config command
    if command == "config":
        from sudolens.errors import load_config, save_config
        action = args.args[0] if args.args else "list"
        
        if action == "list":
            config = load_config()
            if args.json:
                import json
                print(json.dumps(config, indent=2))
            else:
                print("Current configuration:")
                for section, values in config.items():
                    print(f"\n[{section}]")
                    for key, value in values.items():
                        print(f"  {key} = {value}")
        elif action == "set" and len(args.args) > 2:
            key = args.args[1]
            value = args.args[2]
            # Parse section.key format
            if "." in key:
                section, subkey = key.split(".", 1)
            else:
                section, subkey = "general", key
            
            config = load_config()
            if section not in config:
                config[section] = {}
            config[section][subkey] = value
            
            if save_config(config):
                print(f"Config updated: {section}.{subkey} = {value}")
            else:
                print("Failed to save config")
        else:
            print("Usage: sudolens tools list config | sudolens tools set config section.key value")
        return

    command_map = COMMAND_MODULES
    # Module-dispatched commands get their arguments verbatim (see _module_args).
    args.args = _module_args(command)

    # `audit --facts` collects normalized facts (the former `interrogate`); plain `audit` evaluates them.
    if command == "audit" and "--facts" in args.args:
        run_command("facts", "", [a for a in args.args if a != "--facts"], None)
        return

    # Handle short preset commands.
    if command in COMMAND_ALIASES:
        module_name, subcommand = COMMAND_ALIASES[command]
        run_command(
            module_name,
            subcommand,
            args.args,
            {"json": args.json, "verbose": args.verbose, "sort": getattr(args, "sort", None)},
        )
        return

    if command in command_map:
        module_name = command_map[command]

        # TUI always routes to Textual-based interactive assistant
        if module_name == "tui":
            from sudolens.tui_v2 import main as tui_main
            tui_main(tuple(args.args))
            return

        # For modules with interactive mode, pass empty action when no args provided
        if not args.args:
            run_command(module_name, "", [], {"json": args.json, "verbose": args.verbose, "sort": getattr(args, 'sort', None)})
        elif module_name == "report":
            run_command(module_name, "", args.args, None)
        elif module_name in NO_ACTION_MODULES:
            run_command(module_name, "", args.args, {"json": args.json, "verbose": False, "sort": None})
        elif module_name == "rules":
            run_command(module_name, "", args.args, {"json": args.json, "verbose": args.verbose, "sort": getattr(args, 'sort', None)})
        else:
            # Pass first arg as action
            global_args = {"json": args.json, "verbose": args.verbose, "sort": getattr(args, 'sort', None)}
            if module_name in {"network", "identity"} and getattr(args, "redact_ips", False):
                global_args["redact_ips"] = True  # the network module masks addresses itself
            run_command(module_name, args.args[0], args.args[1:], global_args)
    else:
        suggest_command(command, [w for w in COMMAND_MODULES if w not in ROUTE_ONLY_WORDS] + ["snapshot", "sharing", "security", "tools"])
        raise SystemExit(2)


def console_main() -> None:
    """Entry point that turns ^C/^D into a clean exit instead of a traceback."""
    try:
        main()
    except KeyboardInterrupt:
        print()
        print("Cancelled.")
        raise SystemExit(130)
    except EOFError:
        print()
        raise SystemExit(130)


if __name__ == "__main__":
    console_main()
