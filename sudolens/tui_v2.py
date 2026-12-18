#!/usr/bin/env python3
"""
sudolens TUI v2 — terminal console for the macOS Security & Privacy CLI.

An opencode-style Textual client:

* keys 1-7 jump to the seven domains; a tab row switches between a domain's
  pages ([ and ] step through them); grouped sidebar (domain ▸ page); manifest pages (sudolens/tui_manifest/pages)
  render through sudolens.tui_pages, remaining screens are legacy panes
* command palette (ctrl+p) to fuzzy-jump to any view or runnable CLI verb
* command runner (ctrl+r) that executes ``sudolens <verb> <args>`` as a subprocess
  and streams its output into a scrollable log

The engine stays the CLI; this module only drives it. Launch with ``sudolens tui``
(``sudolens tui --v1`` for the legacy dashboard).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional, Tuple, Union

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets.option_list import Option
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    Label,
    OptionList,
    RichLog,
    Static,
)
from rich.text import Text

from sudolens.routing import command_index, resolve
from sudolens.tui_manifest import CommandSpec, command_domains, load_commands, load_labels, load_pages, load_templates
from sudolens.tui_pages.page import PAGE_CSS, PageView, RunFinished, RunOutput, RunStarted
from sudolens.tui_pages.components import OpenPage, RemediationReviewRequested, SecureActionRequested
from sudolens.tui_pages.runtime import Executor, build_argv, executor_for, terminate_all
from sudolens.tui_pages.fallback import fallback_pages
from sudolens.tui_pages.shell import DOMAIN_KEYS, PAGE_ALIASES, SIDEBAR_CSS, DomainTabs, Sidebar, nav_entries, nav_key

REPO_ROOT = Path(__file__).resolve().parent.parent


# Verbs that can change system state; the runner asks for confirmation first.
DANGEROUS_VERBS = frozenset()


def _requires_confirmation(tokens: list[str]) -> bool:
    """Identify CLI paths that can alter system or stored state."""
    resolved = resolve(tokens)
    if resolved:
        tokens = resolved.dispatch_argv
    index = command_index(tokens)
    if index is None:
        return False
    command = tokens[index].lower()
    args = [token.lower() for token in tokens[index + 1:]]
    action = command_index(args)
    if action is not None:
        args = args[action:]
    if command in DANGEROUS_VERBS:
        return True
    if command in {"enable", "disable", "restore"}:
        return True
    if command == "network":
        return bool(args and (args[0] in {"kill", "block", "reset", "restore"} or args[:2] in (["run", "scan"], ["run", "camera-sweep"])))
    if command == "persistence":
        from sudolens.persistence import CHANGES
        return bool(args and args[0] in CHANGES)
    if command == "firewall":
        return bool(args and args[0] in {"set", "app"})
    if command == "settings" and args[:1] == ["preset"]:
        command, args = "preset", args[1:]
    if command in {"preset", "presets"}:
        return any(arg in {"apply", "restore", "delete", "save"} for arg in args)
    if command == "workflow":
        if args[:1] == ["run"]:
            return "--execute" in args and "--dry-run" not in args
        return bool(args and args[0] not in {"list", "show", "help"})
    if command == "fix":
        return ("--apply" in args or "--approve" in args) and "--dry-run" not in args
    if command == "ai":
        return args[:2] == ["providers", "configure"]
    if command == "settings":
        return bool(args and args[0] in {"enable", "disable", "set", "apply"})
    if command == "config":
        return bool(args and args[0] == "set")
    if command == "snapshot":
        watch_restores = ("--auto-restore" in args or "--on-drift=restore" in args
                          or ("--on-drift" in args and "restore" in args[args.index("--on-drift") + 1:]))
        return bool(args and args[0] in {"restore", "delete", "capture"}) or watch_restores
    if command == "security":
        return bool(args and args[0] in {"lock", "sleep", "computer-sleep", "set"})
    if command == "shell":
        return bool(args and args[0] in {"timing", "repair"})
    if command == "sharing":
        return bool(args and args[0] in {"add", "remove", "disable"})
    if command == "permissions":
        return any(arg in {"reset", "restore", "backup"} for arg in args)
    if command == "forensics":
        return args[:1] == ["clean"] and "--apply" in args
    if command == "fswatch":
        return "--trace" in args or "--update-baseline" in args
    return False


def _command_spec_for_tokens(tokens: list[str], commands: dict[str, Any]) -> Optional[Any]:
    """Return the most specific manifest command matching a typed CLI prefix."""
    resolved = resolve(tokens)
    if resolved:
        tokens = resolved.dispatch_argv
    index = command_index(tokens)
    if index is None:
        return None
    tokens = tokens[index:]
    action_index = command_index(tokens[1:])
    if action_index:
        tokens = [tokens[0], *tokens[1 + action_index:]]
    matches = []
    for command in commands.values():
        route = resolve(command.argv)
        prefix = route.dispatch_argv if route else command.argv
        if len(tokens) < len(prefix):
            continue
        if all(expected.startswith("{") and expected.endswith("}") or actual == expected
               for expected, actual in zip(prefix, tokens)):
            matches.append(command)
    return max(matches, key=lambda command: len(command.argv), default=None)


def _approval_token(command: CommandSpec, tokens: list[str], gate_target: Optional[str] = None) -> Optional[str]:
    from sudolens.gate import Gate

    target = gate_target or command.target
    if command.control_id.startswith("network."):
        # network mutations bind the token to pid/signal/identity or path/domains
        from sudolens.network import gate_target as network_gate_target

        target = network_gate_target(tokens[1:])
        if target is None:
            return None
        return Gate().approve(command.control_id, target, risk=command.risk).get("token")
    if command.group == "sharing":
        from sudolens import sharing

        resolved = resolve(tokens)
        argv = resolved.dispatch_argv if resolved else tokens
        try:
            parsed = sharing.build_parser().parse_args(argv[command_index(argv) + 1:])
        except SystemExit:
            return None
        if getattr(parsed, "dry_run", False) or getattr(parsed, "yes", None):
            return None
        if parsed.action == "add":
            name = parsed.name or os.path.basename(os.path.realpath(parsed.path).rstrip("/"))
            target = sharing.approval_target("add", os.path.realpath(parsed.path), name, parsed.guest)
        else:
            target = sharing.approval_target("disable", "all")
        return Gate().approve(command.control_id, target, risk=command.risk).get("token")
    if command.group == "persistence":
        from sudolens.persistence import approval_target, parser

        resolved = resolve(tokens)
        argv = resolved.dispatch_argv if resolved else tokens
        try:
            parsed = parser().parse_args(argv[command_index(argv) + 1:])
        except SystemExit:
            return None  # CLI reports malformed commands without issuing an approval.
        if parsed.dry_run or parsed.yes is not None:
            return None
        target = approval_target(parsed)
    return Gate().approve(command.control_id, target, risk=command.risk).get("token")


# Catalog of runnable CLI verbs offered by the runner / palette.
RUNNABLES: list[dict[str, str]] = [
    {"verb": "scan quick --json", "title": "Run: scan quick", "desc": "Quick security scan (JSON)"},
    {"verb": "scan deep --json", "title": "Run: scan deep", "desc": "Deep security scan (JSON)"},
    {"verb": "audit --facts", "title": "Run: audit --facts", "desc": "Deep system fact gathering"},
    {"verb": "audit", "title": "Run: audit", "desc": "Best-practice audit rules"},
    {"verb": "network list connections", "title": "Run: network list connections", "desc": "Network connection audit"},
    {"verb": "network run camera-sweep --json", "title": "Run: network run camera-sweep", "desc": "Sweep LAN for hidden cameras"},
    {"verb": "permissions list --json", "title": "Run: permissions list", "desc": "TCC permission dump"},
    {"verb": "tools check environment", "title": "Run: tools check environment", "desc": "Readiness: deps, latest scan results, paths"},
    {"verb": "tools check environment --paths", "title": "Run: tools check environment --paths", "desc": "PATH and sudolens state folder checks"},
    {"verb": "tools fix --plan", "title": "Run: tools fix --plan", "desc": "Conservative fixes; changes nothing"},
    {"verb": "network list ports", "title": "Run: network list ports", "desc": "Listening network ports"},
    {"verb": "system list autoruns --json", "title": "Run: system list autoruns", "desc": "Startup items"},
    {"verb": "system audit autoruns --json", "title": "Run: system audit autoruns", "desc": "Review startup items"},
    {"verb": "system list managed --json", "title": "Run: system list managed", "desc": "Current-user Login Items and LaunchAgents"},
    {"verb": "system list login-items --json", "title": "Run: system list login-items", "desc": "Current-user Login Items"},
    {"verb": "forensics list recent-files --seconds 60", "title": "Run: fswatch recent", "desc": "Files changed in the last minute"},
    {"verb": "network show traffic", "title": "Run: network show traffic", "desc": "Network traffic summary"},
    {"verb": "snapshot list --json", "title": "Run: snapshot list", "desc": "Stored security snapshots"},
    {"verb": "sharing status", "title": "Run: sharing status", "desc": "File sharing status"},
    {"verb": "security show status", "title": "Run: security show status", "desc": "Security settings status"},
    {"verb": "tools list workflows", "title": "Run: tools list workflows", "desc": "Built-in plans and saved workflows"},
    {"verb": "system check shell-timing", "title": "Run: system check shell-timing", "desc": "Measure interactive zsh startup"},
    {"verb": "system check", "title": "Run: system check", "desc": "Live resource and launch job summary"},
    {"verb": "forensics", "title": "Run: forensics", "desc": "Forensics command help"},
    {"verb": "identity audit users --json", "title": "Run: identity audit users", "desc": "Local accounts, admins, hidden users"},
    {"verb": "identity audit ssh --json", "title": "Run: identity audit ssh", "desc": "SSH keys by fingerprint only"},
    {"verb": "identity audit permissions --json", "title": "Run: identity audit permissions", "desc": "Sensitive path permissions"},
    {"verb": "tools list config", "title": "Run: tools list config", "desc": "Current CLI configuration"},
    {"verb": "tools list presets", "title": "Run: tools list presets", "desc": "Available privacy presets"},
    {"verb": "permissions audit --json", "title": "Run: permissions audit", "desc": "High-risk TCC grants"},
    {"verb": "scan suspicious --json", "title": "Run: scan suspicious", "desc": "Heuristic suspicious activity scan"},
    {"verb": "tools check environment --deps", "title": "Run: tools check environment --deps", "desc": "Dependency status"},
    {"verb": "tools list providers", "title": "Run: tools list providers", "desc": "AI providers and key sources"},
    {"verb": "settings status", "title": "Run: settings status", "desc": "Privacy controls status"},
    {"verb": "firewall status", "title": "Run: firewall status", "desc": "Firewall settings and application rules"},
    {"verb": "firewall set enabled on", "title": "Enable firewall", "desc": "Turn on the macOS firewall"},
    {"verb": "firewall set enabled off", "title": "Disable firewall", "desc": "Turn off the macOS firewall"},
    {"verb": "firewall set stealth_mode on", "title": "Enable stealth mode", "desc": "Enable firewall stealth mode"},
    {"verb": "firewall set stealth_mode off", "title": "Disable stealth mode", "desc": "Disable firewall stealth mode"},
    {"verb": "firewall set block_all on", "title": "Block all incoming connections", "desc": "Enable block all in firewall"},
    {"verb": "firewall set block_all off", "title": "Allow firewall exceptions", "desc": "Disable block all in firewall"},
    {"verb": "firewall set allows_signed on", "title": "Allow signed software", "desc": "Allow Apple signed software"},
    {"verb": "firewall set allows_signed_app on", "title": "Allow downloaded signed apps", "desc": "Allow downloaded signed apps"},
    {"verb": "system show inventory", "title": "Run: system show inventory", "desc": "Inspect login items and launch agents"},
    {"verb": "ai --help", "title": "Run: ai help", "desc": "AI analysis options"},
]


# --------------------------------------------------------------------------
# CLI payload helpers
# --------------------------------------------------------------------------

def _extract_json(lines: Iterable[str]) -> Any:
    """Find a JSON payload in CLI output that may include a human progress line."""
    text = "\n".join(lines)
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char not in "[{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
            if isinstance(value, (dict, list)):
                return value
        except json.JSONDecodeError:
            continue
    return None


# --------------------------------------------------------------------------
# Command broker: run `sudolens` verbs as a subprocess
# --------------------------------------------------------------------------

class CommandBroker:
    """Spawns ``python -m sudolens.main <args…>`` and streams combined output."""

    def __init__(self, line: str, needs_root: bool = False) -> None:
        self.line = line.strip()
        self.needs_root = needs_root
        self.stdin_data: Optional[bytes] = None
        self.proc: Optional[subprocess.Popen] = None

    def argv(self) -> list[str]:
        tokens = shlex.split(self.line)
        if tokens and Path(tokens[0]).name == "sudolens":
            tokens.pop(0)
        # sudolens itself never runs as root: a command that needs administrator rights asks for them one operation
        # at a time through sudolens/privilege.py, using the askpass helper from env() (see docs/tech-spec.md, privilege broker).
        return [sys.executable, "-m", "sudolens.main", *tokens]

    def env(self) -> dict[str, str]:
        from sudolens.safe_io import sudolens_child_env

        env = sudolens_child_env()
        if self.needs_root and os.name == "posix" and sys.platform == "darwin":
            env["SUDO_ASKPASS"] = str(REPO_ROOT / "sudolens" / "tui_askpass.sh")
        return env

    def run(self) -> Iterator[Tuple[str, bool, Optional[int], float]]:
        """Yield ``(line, done, returncode, duration)`` while output streams."""
        started = time.monotonic()
        if not self.line:
            yield ("Empty command.", True, None, 0.0)
            return
        try:
            stdin_pipe = self.stdin_data is not None
            self.proc = subprocess.Popen(
                self.argv(),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.PIPE if stdin_pipe else subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=self.env(),
                cwd=str(REPO_ROOT),
            )
        except Exception as exc:  # pragma: no cover - defensive
            self.stdin_data = None
            yield (f"Failed to spawn: {exc}", True, None, time.monotonic() - started)
            return
        proc = self.proc
        assert proc is not None and proc.stdout is not None
        if stdin_pipe and proc.stdin is not None:
            try:
                proc.stdin.write((self.stdin_data or b"").decode("utf-8"))
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass
            finally:
                self.stdin_data = None
        for raw in proc.stdout:
            output = raw.rstrip("\n")
            if "user canceled" in output.lower() or "user cancelled" in output.lower():
                output = "Administrator authorization cancelled."
            yield (output, False, None, time.monotonic() - started)
        rc = proc.wait()
        duration = time.monotonic() - started
        yield (f"[exit {rc} · {duration:.1f}s]", True, rc, duration)

    def kill(self) -> None:
        if self.proc is None:
            return
        try:
            self.proc.terminate()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Panes
# --------------------------------------------------------------------------

class RunnerPane(Vertical):
    """Compact history of commands executed through the shared runner."""

    def __init__(self, app_ref: "SudoLensTUI") -> None:
        super().__init__(id="pane-runner")
        self._app_ref = app_ref

    def compose(self) -> ComposeResult:
        yield Label("Commands", classes="screen-title")
        yield Label("QUICK COMMANDS", classes="eyebrow")
        with Horizontal(id="command-presets"):
            yield Button("sudolens settings status --json", id="preset-status")
            yield Button("sudolens network list ports --json", id="preset-network")
            yield Button("sudolens tools run scan quick --json", id="preset-scan")
            yield Button("sudolens system audit autoruns --json", id="preset-startup")
        yield DataTable(id="history-table", cursor_type="row")

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("Command", "Result", "Time")
        for command, code, elapsed in self._app_ref.command_history:
            self.add_history(command, f"exit {code}", elapsed)

    def add_history(self, command: str, result: str, elapsed: float) -> None:
        table = self.query_one(DataTable)
        table.add_row(Text(command), Text(result), f"{elapsed:.1f}s")  # typed commands may contain [/...]


class PaletteScreen(ModalScreen):
    """Searchable palette modeled on the supplied compact selection dialog."""

    BINDINGS = [
        ("escape", "cancel", "Close"),
        ("down", "focus_options", "Select"),
        ("up", "focus_options", "Select"),
    ]

    def __init__(self, screens: list[tuple[str, str]]) -> None:
        super().__init__()
        self.entries: list[tuple[str, str, str, str]] = []
        for key, title in screens:
            self.entries.append(("VIEW", title, f"Open {title.lower()} screen", f"view:{key}"))
        for runnable in RUNNABLES:
            self.entries.append(("CMD", "sudolens " + runnable["verb"], runnable["desc"], "run:" + runnable["verb"]))
        self.entries.extend([
            ("ACTION", "Add firewall app rule…", "Open the firewall application controls", "form:firewall-app"),
            ("ACTION", "Add Login Item…", "Open current-user startup controls", "form:startup-login"),
            ("ACTION", "Add LaunchAgent…", "Open current-user startup controls", "form:startup-agent"),
        ])
        self.entries.append(("HELP", "Keyboard shortcuts", "Key reference and navigation", "help:"))
        self.visible_entries = list(range(len(self.entries)))

    def compose(self) -> ComposeResult:
        with Vertical(id="palette-dialog"):
            with Horizontal(id="palette-search-row"):
                yield Static("›", classes="palette-chevron")
                yield Input(placeholder="Search screens, commands, or help…", id="palette-search")
                yield Label("Esc", classes="keycap")
            yield OptionList(id="palette-options")
            yield Label("↑ / ↓ Select   ·   Enter Open", id="palette-footer")

    def on_mount(self) -> None:
        self._render_options("")
        self.query_one("#palette-search", Input).focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "palette-search":
            self._render_options(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "palette-search" and self.visible_entries:
            self.dismiss(self.visible_entries[0])

    def _render_options(self, query: str) -> None:
        terms = query.strip().lower().split()
        self.visible_entries = [
            index for index, entry in enumerate(self.entries)
            if all(term in " ".join(entry).lower() for term in terms)
        ]
        options = self.query_one("#palette-options", OptionList)
        options.clear_options()
        for index in self.visible_entries:
            category, title, description, payload = self.entries[index]
            tag = "Needs confirm" if payload.startswith("run:") and _requires_confirmation(shlex.split(payload[4:])) else category
            options.add_option(Option(f"{tag:<12} {title}\n              {description}", id=str(index)))
        if self.visible_entries:
            options.highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        try:
            self.dismiss(int(event.option.id))
        except (TypeError, ValueError):
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_focus_options(self) -> None:
        options = self.query_one("#palette-options", OptionList)
        options.focus()


# --------------------------------------------------------------------------
# Modal screens
# --------------------------------------------------------------------------

class ConfirmScreen(ModalScreen):
    """y / Enter confirm; n / esc cancel."""

    BINDINGS = [
        ("y", "confirm", "Confirm"),
        ("n", "cancel", "Cancel"),
        ("enter", "confirm", "Confirm"),
        ("escape", "cancel", "Cancel"),
    ]

    def __init__(
        self,
        message: str,
        detail: str = "This command can change system settings or saved data.",
        *,
        dangerous: bool = False,
    ) -> None:
        super().__init__()
        self.message = message
        self.detail = detail
        self.dangerous = dangerous

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-body"):
            title = "Confirm destructive action" if self.dangerous else "Run this command?"
            yield Label(title, classes="screen-title")
            yield Static(self.detail, id="confirm-description", markup=False)
            yield Static(f"$ sudolens {self.message}", id="confirm-command", markup=False)
            with Horizontal(id="confirm-actions"):
                yield Button("Cancel", id="cancel-confirm")
                label = "Run anyway" if self.dangerous else "Run"
                variant = "error" if self.dangerous else "primary"
                yield Button(label, id="accept-confirm", variant=variant)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "accept-confirm")

    def on_mount(self) -> None:
        self.query_one("#accept-confirm", Button).focus()

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class RemediationReviewScreen(ModalScreen):
    """Show actions from a real CLI plan and return explicitly selected ids."""

    BINDINGS = [
        ("escape", "cancel", "Close"),
        ("enter", "apply_selected", "Continue"),
    ]

    def __init__(self, actions: list[dict[str, Any]]) -> None:
        super().__init__()
        self.actions = actions
        self._checkboxes: list[tuple[int, str]] = []

    def compose(self) -> ComposeResult:
        self._checkboxes = []
        with Vertical(id="remediation-review"):
            yield Label("Review proposed actions", classes="screen-title")
            yield Static("Select only the changes you want to apply.", markup=False)
            with VerticalScroll(id="remediation-actions"):
                from textual.widgets import Checkbox

                for index, action in enumerate(self.actions):
                    action_id = str(action.get("id", ""))
                    if not action_id:
                        continue
                    title = str(action.get("title") or action_id)
                    safety = str(action.get("safety") or "unknown").upper()
                    command = action.get("command")
                    if command:
                        command_text = shlex.join(str(part) for part in command)
                        label = f"{title} · {safety}\n{command_text}"
                        yield Checkbox(Text(label), id=f"remediation-action-{index}", value=False)
                        self._checkboxes.append((index, action_id))
                    else:
                        yield Static(f"{title} · {safety}\nManual guidance: {action.get('guidance') or 'Review manually.'}",
                                     markup=False, classes="empty-note")
            with Horizontal(id="remediation-review-actions"):
                yield Button("Cancel", id="cancel-remediation")
                yield Button("Continue", id="continue-remediation", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel-remediation":
            event.stop()
            self.dismiss([])
        elif event.button.id == "continue-remediation":
            event.stop()
            self.action_apply_selected()

    def action_apply_selected(self) -> None:
        from textual.widgets import Checkbox

        selected: list[str] = []
        for index, action_id in self._checkboxes:
            checkbox = self.query_one(f"#remediation-action-{index}", Checkbox)
            if checkbox.value:
                selected.append(action_id)
        self.dismiss(selected)

    def action_cancel(self) -> None:
        self.dismiss([])


class ConfigScreen(ModalScreen):
    """Edit a persisted sudolens configuration value from any view."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="config-dialog"):
            yield Label("Update CLI setting", classes="screen-title")
            yield Static("Use section.key, for example general.timeout", markup=False)
            yield Input(placeholder="section.key", id="config-key")
            yield Input(placeholder="Value", id="config-value")
            with Horizontal(id="config-actions"):
                yield Button("Cancel", id="cancel-config")
                yield Button("Save setting", id="save-config", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#config-key", Input).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel-config":
            self.dismiss(None)
            return
        key = self.query_one("#config-key", Input).value.strip()
        value = self.query_one("#config-value", Input).value
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+", key)
            or not value.strip()
            or any(char in value for char in '\\"\r\n')
        ):
            self.notify("Enter a section.key and a value without quotes or line breaks", severity="warning")
            return
        self.dismiss((key, value))

    def action_cancel(self) -> None:
        self.dismiss(None)


class HelpScreen(ModalScreen):
    """Keybinding reference; q / esc dismisses."""

    BINDINGS = [("q", "dismiss_screen", "Close"), ("escape", "dismiss_screen", "Close")]

    def compose(self) -> ComposeResult:
        yield VerticalScroll(
            Static(
                "[b]Keyboard shortcuts[/b]\n\n"
                "  [b]1[/b]-[b]7[/b]      Security, Privacy, System, Network, Identity, Forensics, Tools\n"
                "  [b]0[/b]        Overview\n"
                "  \\[ and \\]    Previous / next page in this domain (wraps)\n"
                "  [b]Tab[/b]      Move focus to the page tabs, then Enter to open one\n"
                "  [b]Ctrl+P[/b]   Search screens and commands\n"
                "  [b]Ctrl+P[/b]   Type System health for live resources\n"
                "  [b]Ctrl+R[/b]   Open command history\n"
                "  [b]Ctrl+C[/b]   Stop a running command\n"
                "  [b]Ctrl+L[/b]   Show or hide the log rail\n"
                "  [b]/[/b]        Filter a table\n"
                "  [b]R[/b]        Refresh the current screen\n"
                "  [b]Enter[/b]    Open a row\n"
                "  [b]Q[/b]        Quit\n\n"
                "Number and bracket keys are ignored while you type in an input.\n",
                id="help-body",
            )
        )

    def action_dismiss_screen(self) -> None:
        self.dismiss(None)


# --------------------------------------------------------------------------
# Main app
# --------------------------------------------------------------------------

class SudoLensTUI(App[None]):
    """sudolens console with live CLI views and a persistent command runner."""

    CSS = """
    Screen { background: #0D1117; color: #C9D1D9; }
    Footer { background: #161B22; }
    Button {
        min-width: 8;
        height: 3;
        padding: 0 1;
        border: solid #30363D;
        background: #161B22;
        color: #C9D1D9;
        text-style: none;
    }
    Button:hover { background: #21262D; border: solid #8B949E; color: #F0F6FC; }
    Button:focus { border: solid #58A6FF; color: #58A6FF; }
    Button.-primary { background: #58A6FF; border: solid #58A6FF; color: #0D1117; text-style: bold; }
    Button.-primary:hover { background: #79B8FF; border: solid #79B8FF; color: #0D1117; }
    Button.-success { background: #12261E; border: solid #2EA043; color: #3FB950; }
    Button.-warning { background: #272115; border: solid #9E6A03; color: #D29922; }
    Button.-error { background: #2D1416; border: solid #B62324; color: #F85149; }
    Button.-error:hover { background: #3D1A1D; border: solid #F85149; color: #FF7B72; }
    Button:disabled { background: #0D1117; border: solid #21262D; color: #6E7681; }
    #brandbar { height: 2; padding: 0 1; background: #161B22; border-bottom: solid #30363D; }
    #brand-left { width: 1fr; color: #8B949E; }
    #brand-right { width: auto; color: #8B949E; }
    #brandbar Button { height: 2; min-width: 10; border: none; background: transparent; color: #58A6FF; }
    #page-column { width: 1fr; height: 1fr; }
    #page { width: 1fr; height: 1fr; padding: 0 1; }
    #main-row { height: 1fr; }
    #log-rail { width: 40; border-left: solid #30363D; background: #0D1117; padding: 0 1; }
    .screen-title { height: 1; text-style: bold; color: #C9D1D9; }
    .screen-toolbar { height: 3; align: left middle; }
    .screen-toolbar Button { dock: right; }
    .action-heading { height: 1; align: left middle; }
    .access-badge { width: auto; margin-left: 1; padding: 0 1; color: $warning; background: $surface; text-style: bold; }
    .eyebrow { color: #8B949E; text-style: bold; }
    .state-pill { color: #3FB950; text-style: bold; }
    .state-disabled { color: #F85149; }
    .state-enabled { color: #3FB950; }
    .state-unavailable { color: #8B949E; }
    .quiet-action { min-width: 11; height: 2; border: none; background: transparent; color: #58A6FF; }
    .quiet-action:hover { border: none; background: transparent; color: #79B8FF; }
    #network-tabs, #finding-filter-row { height: 3; margin-bottom: 1; }
    #record-layout { height: 1fr; }
    #record-layout DataTable { width: 2fr; margin-right: 1; }
    #row-inspector { width: 1fr; }
    #startup-add-form { height: 3; }
    #startup-add-form Input { width: 1fr; }
    #network-tabs Button.-active, #finding-filter-row Button.-active { color: #0D1117; border: solid #58A6FF; background: #58A6FF; text-style: bold; }
    #findings-layout { height: 1fr; }
    #findings-layout #table-findings { width: 2fr; margin-right: 1; }
    #finding-inspector { width: 1fr; padding: 0 1; border-left: solid #30363D; }
    #finding-detail { height: 1fr; padding-top: 1; color: #C9D1D9; }
    #startup-intro, #tcc-intro, #snapshot-intro { height: auto; min-height: 4; margin-bottom: 1; padding: 0 1; }
    #startup-inventory-summary, #tcc-summary { color: #8B949E; }
    #snapshot-intro Button { dock: right; }
    #table-startup, #table-tcc, #table-snapshots, #table-listening, #table-established { height: 1fr; }
    DataTable { height: 1fr; border: solid #30363D; background: #0D1117; }
    #status-findings, #status-listening, #status-established, #status-startup, #status-tcc, #status-privacy, #status-snapshots { height: 1; color: #8B949E; }
    #runner-help { color: #8B949E; margin-bottom: 1; }
    #command-presets { height: 3; margin-bottom: 1; }
    #command-presets Button { margin-right: 1; }
    .empty-note { height: 1; color: #8B949E; }
    #command-panel { height: 3; padding: 0 1; border-top: solid #30363D; background: #0D1117; }
    #execution-log-view { height: 2fr; border-bottom: solid #30363D; padding-bottom: 1; }
    #command-head { height: 1; color: #58A6FF; text-style: bold; }
    #command-log { height: 1fr; color: #C9D1D9; }
    #command-controls { height: 3; align: left middle; }
    #command-input { width: 1fr; }
    #command-controls Button { height: 1; min-width: 7; padding: 0 1; border: none; }
    #command-controls #run-command { background: #58A6FF; color: #0D1117; text-style: bold; }
    #command-controls #stop-command { background: #2D1416; color: #F85149; }
    #command-controls Button:disabled { background: transparent; color: #6E7681; }
    #chat-ask-view { height: 1fr; }
    #chat-log { height: 1fr; color: #C9D1D9; }
    #chat-controls { height: 3; align: left middle; }
    #chat-input { width: 1fr; }
    #chat-controls Button { height: 1; min-width: 5; padding: 0 1; border: none; }
    #chat-controls #ask-question { background: #58A6FF; color: #0D1117; text-style: bold; }
    #detail-body, #confirm-body, #help-body {
        margin: 2 4; padding: 1 2; border: solid #30363D; background: #161B22;
    }
    ConfirmScreen, HelpScreen, ConfigScreen { align: center middle; background: #000000 85%; }
    HelpScreen VerticalScroll { align: center middle; }
    HelpScreen #help-body { width: 72; margin: 0; height: auto; }
    /* .stitch: thin dark scrollbars */
    * { scrollbar-color: #30363D; scrollbar-background: #0D1117; scrollbar-color-hover: #6E7681; }
    Screen, VerticalScroll, ScrollableContainer { scrollbar-size-vertical: 1; scrollbar-size-horizontal: 1; }
    #detail-dialog { width: 76; max-height: 85%; height: auto; border: solid #30363D; background: #161B22; padding: 1 2; }
    #detail-body { margin: 0; padding: 1 0; border: none; }
    #confirm-body { width: 72; height: auto; max-height: 80%; margin: 0; border: solid #58A6FF; }
    #confirm-actions { height: 3; align: right middle; }
    #confirm-actions Button { margin-left: 1; }
    #log-rail.-hidden { display: none; }
    #confirm-command { padding: 0 1; margin: 1 0; border: solid #30363D; background: #0D1117; color: #D29922; }
    #confirm-description { color: #8B949E; }
    #config-dialog { width: 68; height: auto; border: solid #30363D; background: #161B22; padding: 1 2; }
    #config-dialog Input { margin-top: 1; }
    #config-actions { height: 3; margin-top: 1; align: right middle; }
    #config-actions Button { margin-left: 1; }
    PaletteScreen { align: center middle; background: #000000 85%; }
    #palette-dialog { width: 74; height: auto; max-height: 75%; border: solid #58A6FF; background: #0D1117; padding: 1; }
    #palette-search-row { height: 3; margin-bottom: 1; }
    .palette-chevron { width: 3; color: #58A6FF; content-align: center middle; }
    #palette-search { width: 1fr; border: solid #58A6FF; }
    .keycap { width: 6; content-align: center middle; color: #8B949E; }
    #palette-options { height: auto; max-height: 20; background: #161B22; }
    #palette-footer { height: 1; color: #8B949E; margin-top: 1; }
    """ + PAGE_CSS + SIDEBAR_CSS

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("ctrl+p", "open_palette", "Palette", priority=True),
        Binding("ctrl+r", "open_runner_default", "Runner", priority=True),
        Binding("?", "help", "Keys"),
        Binding("ctrl+c", "stop_command", "Stop", priority=True),
        Binding("r", "refresh_current", "Refresh"),
        Binding("ctrl+l", "toggle_rail", "Log rail"),
        Binding("1", "domain('security')", "Domains 1-7", key_display="1-7"),
        *(Binding(digit, f"domain('{domain}')", domain.capitalize(), show=False)
          for digit, domain in DOMAIN_KEYS if digit != "1"),
        Binding("0", "view('dashboard')", "Overview", show=False),
        Binding("left_square_bracket", "page_step(-1)", "Previous page", show=False),
        Binding("right_square_bracket", "page_step(1)", "Pages [ ]", key_display="[ ]"),
    ]

    TITLE = "sudolens — tui v2"
    SUB_TITLE = "security & privacy console"

    DARK_THEME = Theme(
        name="sudolens-dark", primary="#58A6FF", secondary="#C9D1D9", warning="#D29922",
        error="#F85149", success="#3FB950", accent="#58A6FF", foreground="#C9D1D9",
        background="#0D1117", surface="#161B22", panel="#0D1117", boost="#21262D",
        dark=True, variables={"outline": "#30363D"},
    )

    def __init__(self, executor: Optional[Executor] = None) -> None:
        super().__init__()
        self.commands = load_commands()
        curated = load_pages()
        self.pages = {**curated, **fallback_pages(self.commands, curated)}
        self.templates = load_templates()
        self.labels = load_labels()
        self.nav = nav_entries(self.pages, self.labels["concerns"], command_domains())
        self._nav_by_key = {entry.key: entry for entry in self.nav}
        self._last_in_domain: dict[str, str] = {}
        self.page_executor = executor or executor_for(False)
        self._panes: dict[str, Union[PageView, RunnerPane]] = {}
        self._current_id: Optional[str] = None
        self.current_broker: Optional[CommandBroker] = None
        self._command_busy = False
        self.command_history: list[tuple[str, int, float]] = []
        self._command_history_index: Optional[int] = None
        self._stop_requested = False
        self.register_theme(self.DARK_THEME)
        self.theme = "sudolens-dark"

    # -- layout ---------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Horizontal(id="brandbar"):
            yield Static("[red]●[/red] [yellow]●[/yellow] [green]●[/green]  [blue][[sudolens]][/blue]  macOS Security & Privacy Console", id="brand-left")
            yield Label("VIEW: OVERVIEW", id="brand-right")
            yield Button("⌘ Palette", id="open-palette", tooltip="Command palette (Ctrl+P)")
            yield Button("?", id="open-help", tooltip="Help")
            yield Button("Settings", id="open-config")
        with Horizontal(id="main-row"):
            yield Sidebar(self.nav, self.labels["concerns"])
            with Vertical(id="page-column"):
                yield DomainTabs(self.nav)
                with Vertical(id="page"):
                    pass
            with Vertical(id="log-rail"):
                with Vertical(id="execution-log-view"):
                    yield Label("$ sudolens · waiting for command", id="command-head", markup=False)
                    yield RichLog(id="command-log", markup=False, wrap=True, highlight=False, max_lines=5000)
                with Vertical(id="chat-ask-view"):
                    yield Label("CHAT / ASK", classes="eyebrow")
                    yield RichLog(id="chat-log", markup=False, wrap=True, highlight=False)
                    with Horizontal(id="chat-controls"):
                        yield Input(placeholder="Ask a question…", id="chat-input")
                        yield Button("Ask", id="ask-question", variant="primary")
        with Vertical(id="command-panel"):
            with Horizontal(id="command-controls"):
                yield Input(placeholder="sudolens command…", id="command-input")
                yield Button("Run", id="run-command", variant="primary")
                yield Button("Stop", id="stop-command", variant="error", disabled=True)
        yield Footer()

    def on_mount(self) -> None:
        # A user can navigate before the initial refresh finishes.
        self.call_after_refresh(self._open_default_view)

    def _open_default_view(self) -> None:
        if self._current_id is None:
            self.switch_view_id("dashboard")

    def on_unmount(self) -> None:
        if self.current_broker is not None:
            self.current_broker.kill()
        terminate_all()  # page runs (e.g. the dashboard's background scan) must not outlive the app

    def switch_view_id(self, view_id: str) -> None:
        """Show a page or legacy screen by nav key (``firewall``) or page id (``security.firewall``)."""
        view_id = nav_key(view_id)
        page_id = PAGE_ALIASES.get(view_id, view_id)
        page = self.pages.get(page_id)
        if page is None and view_id != "runner":
            return
        pane = self._panes.get(view_id)
        fresh = pane is None
        if pane is None:
            if page is not None:
                pane = PageView(page, self.commands, self.templates[page.page.template], self.labels, self.page_executor)
                pane.action_handler = self._page_action
            else:
                pane = RunnerPane(self)
            self._panes[view_id] = pane
            self.query_one("#page", Vertical).mount(pane)
        for other_id, other_pane in self._panes.items():
            if other_id != view_id and isinstance(other_pane, PageView):
                other_pane.stop_streams()
            other_pane.display = other_id == view_id
        self._current_id = view_id
        active_title = page.page.title if page else "Commands"
        self.sub_title = active_title
        self.query_one("#brand-right", Label).update(f"VIEW: {active_title.upper()}")
        self.query_one(Sidebar).mark_active(view_id)
        entry = self._nav_by_key.get(view_id)
        if entry is not None:
            self._last_in_domain[entry.concern] = view_id
            self.query_one(DomainTabs).show_group(entry.concern, view_id)
        if isinstance(pane, PageView) and not fresh:
            pane.refresh_page(include_long=False)  # revisit: fresh fast reads, no repeat scan

    def _page_action(self, view: PageView, run_id: str, command: CommandSpec, args: dict[str, Any]) -> None:
        """Confirm, run through the command rail, then re-run the action's ``refreshes``."""
        line = shlex.join(build_argv(command, args))
        if command.risk == "read":
            # outbound read: confirm, then run inside the page so its slots fill
            reasons = []
            if command.confirm_read:
                reasons.append(command.confirm_read)
            if command.active_network:
                reasons.append("This sends network traffic to other hosts (a scan or lookup).")
            if command.llm:
                reasons.append("This sends system data to the configured AI provider, which may be a cloud service.")
            if command.needs_root:
                reasons.append("macOS will ask for an administrator password.")
            if command.long_running:
                reasons.append("It can take a while.")
            self.push_screen(
                ConfirmScreen(line, " ".join(reasons) or "Run this command?"),
                lambda ok: view.start([run_id], force=True, args={run_id: args}) if ok else None,
            )
            return
        if command.risk == "safe_write":
            targets = view.refreshable(run_id)
            self.execute_commands([line + " --json"], update_view=False,
                                  needs_root=command.needs_root,
                                  on_complete=lambda _results: view.start(targets, force=True) if targets else view.rerender())
            return
        targets = view.refreshable(run_id)
        # --json: the rail shows the structured result, and follow-ups (a terminate
        # that left the process running offers a force quit) can read it
        line += " --json"
        detail = "This changes system settings."
        if command.active_network:
            detail += " This sends network traffic to other hosts."
        if command.llm:
            detail += " This may send data to the configured AI provider."
        if command.long_running:
            detail += " It can take a while."
        if command.needs_root:
            detail += " macOS will ask for an administrator password."
        if command.risk == "dangerous":
            detail = "This is destructive and may not be reversible. " + detail

        def confirm_with(gate_target: Optional[str], plan_lines: list[str]) -> None:
            def decided(confirmed: Optional[bool]) -> None:
                if not confirmed:
                    view.rerender()  # undo an optimistic switch flip
                    return
                secret_values: list[str] = []
                command_line = line
                if command.control_id and gate_target:
                    token = _approval_token(command, shlex.split(line), gate_target)
                    if token:
                        secret_values.append(token)
                        command_line += " --yes " + shlex.quote(token)
                self.execute_commands([command_line], update_view=False, secret_values=secret_values,
                                      needs_root=command.needs_root,
                                      on_complete=lambda _results: view.start(targets, force=True) if targets else view.rerender())

            shown = detail + ("\n\n" + "\n".join(plan_lines) if plan_lines else "")
            self.push_screen(ConfirmScreen(line, shown, dangerous=command.risk == "dangerous"), decided)

        self._with_gate_target(command, shlex.split(line), confirm_with)

    def _with_gate_target(self, command: CommandSpec, argv: list[str], proceed: Any) -> None:
        """Call ``proceed(gate_target, plan_lines)`` once the approval target is known.

        Most commands approve their manifest target. A cleanup apply approves the exact
        plan: it is computed here (off the UI thread, read-only), shown in the
        confirmation, and the token minted afterwards is bound to it.
        """
        if command.control_id == "snapshot.restore":
            self._with_restore_target(command, argv, proceed)
            return
        if command.control_id not in {"forensics.clean", "identity.fix"} or "--apply" not in argv:
            proceed(command.target, [])
            return
        what = "Cleanup" if command.control_id == "forensics.clean" else "Identity fix"

        def finish(info: Optional[dict]) -> None:
            if not info or info.get("error"):
                self._append_output(f"{what} not started: " + str((info or {}).get("error", "no plan")))
            elif not info.get("count"):
                self._append_output("Nothing to change." if what == "Identity fix" else "Nothing to clean.")
            else:
                proceed(info["target"], info["lines"])

        def work() -> None:
            if command.control_id == "identity.fix":
                from sudolens import identity

                routed = resolve(list(argv))
                info = identity.fix_apply_preview([*routed.lead, *routed.rest] if routed else [])
            else:
                from sudolens import forensics

                info = forensics.clean_apply_preview(argv)
            self.call_from_thread(finish, info)

        self.run_worker(work, name="clean-plan", group="clean-plan", thread=True, exit_on_error=False)

    def _with_restore_target(self, command: CommandSpec, argv: list[str], proceed: Any) -> None:
        """Approval target for ``system restore snapshot NAME``: the name plus a digest of the planned changes.

        The command runs without a terminal, so the CLI cannot ask y/N itself; the token minted here is
        bound to the plan shown in the dialog. A dry run needs no approval and mints nothing.
        """
        if "--dry-run" in argv:
            proceed(None, [])
            return
        routed = resolve(list(argv))
        words = [t for t in (routed.dispatch_argv if routed else argv)]
        names = [t for i, t in enumerate(words[2:], start=2) if not t.startswith("--") and words[i - 1] != "--yes"]
        if not names:
            self._append_output("Restore not started: no snapshot name given.")
            return

        def finish(info: Optional[dict]) -> None:
            if not info or info.get("error"):
                self._append_output("Restore not started: " + str((info or {}).get("error", "no plan")))
            elif not info.get("count"):
                self._append_output("Nothing to restore.")
            else:
                lines = list(info["lines"])
                if info.get("weakening"):
                    lines.append("This lowers protection: " + ", ".join(info["weakening"])
                                 + (" (needs --allow-weaken)" if "--allow-weaken" not in argv else ""))
                proceed(info["target"], lines)

        def work() -> None:
            from sudolens.snapshot import SnapshotManager

            try:
                info = SnapshotManager().plan_restore(names[0])
            except ValueError as exc:
                info = {"error": str(exc)}
            self.call_from_thread(finish, info)

        self.run_worker(work, name="restore-plan", group="restore-plan", thread=True, exit_on_error=False)

    def on_open_page(self, message: OpenPage) -> None:
        self.switch_view_id(message.page_id)

    def on_secure_action_requested(self, message: SecureActionRequested) -> None:
        message.stop()
        secret = message.secret
        page = self._panes.get(self._current_id)
        if not isinstance(page, PageView):
            self._append_output("Open the AI screen to configure a provider.")
            return
        command = page.ctx.command_for(message.run_id)
        if command is None or command.id != "ai.configure":
            self._append_output("This secure configuration action is unavailable.")
            return

        argv = [*command.argv]
        for name in ("provider", "model", "base_url"):
            value = message.args.get(name)
            if value:
                option = "--base-url" if name == "base_url" else f"--{name}"
                argv.extend((option, str(value)))
        argv.append("--api-key-stdin")
        if message.save_keychain:
            argv.append("--save-keychain")
        argv.append("--json")
        line = shlex.join(argv)
        targets = page.refreshable(message.run_id)

        def decided(ok: Optional[bool]) -> None:
            nonlocal secret
            if not ok:
                secret = ""
                return
            self.execute_commands(
                [line], update_view=False,
                on_complete=lambda _results: page.start(targets, force=True) if targets else page.rerender(),
                stdin_data=(secret + "\n").encode("utf-8"),
                secret_values=[secret] if secret else [],
            )
            secret = ""

        detail = "This updates the selected provider settings. A new API key is sent to the local CLI through stdin."
        if message.save_keychain and secret:
            detail += " The key will be stored in macOS Keychain."
        self.push_screen(ConfirmScreen(line, detail), decided)

    def on_remediation_review_requested(self, message: RemediationReviewRequested) -> None:
        message.stop()
        page = self._panes.get(self._current_id)
        if not isinstance(page, PageView):
            self._append_output("Open Repair → Remediation to review a plan.")
            return
        command = page.ctx.command_for(message.run_id)
        if command is None or command.id != "fix.apply":
            self._append_output("This remediation review action is unavailable.")
            return

        plan_path = Path(message.plan_path).expanduser()
        try:
            if plan_path.stat().st_size > 5 * 1024 * 1024:
                raise ValueError("Plan files must be 5 MB or smaller.")
            plan_text = plan_path.read_text(encoding="utf-8")
            plan_payload = json.loads(plan_text)
            if not isinstance(plan_payload, dict):
                raise ValueError("Plan JSON must contain an object.")
            from sudolens.remediate import RemediationPlan

            plan = RemediationPlan.from_dict(plan_payload)
            if not plan.actions:
                raise ValueError("This plan has no actions to review.")
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            self._append_output(f"Cannot read remediation plan: {exc}")
            return

        preview_command = "tools fix --apply --dry-run --plan-file - --plan-stdin --allow-high-risk --json"

        def previewed(results: dict[str, tuple[int, list[str]]]) -> None:
            code, lines = results.get(preview_command, (1, []))
            payload = _extract_json(lines)
            if code != 0 or not isinstance(payload, dict):
                self._append_output("Plan preview failed; see Execution Logs for details.")
                return
            preview_rows = payload.get("results")
            if not isinstance(preview_rows, list):
                self._append_output("The CLI returned an invalid remediation preview.")
                return
            statuses = {
                str(row.get("action_id")): row.get("status")
                for row in preview_rows
                if isinstance(row, dict)
            }
            actions = [
                action.to_dict()
                for action in plan.actions
                if statuses.get(action.id) in {"dry_run", "guidance"}
            ]
            if not actions:
                self._append_output("No executable actions are available in this plan preview.")
                return
            self.push_screen(
                RemediationReviewScreen(actions),
                lambda selected: self._confirm_remediation_apply(
                    plan_payload, plan_text, actions, selected or []
                ),
            )

        self.execute_commands(
            [preview_command],
            update_view=False,
            stdin_data=plan_text.encode("utf-8"),
            on_complete=previewed,
        )

    def _confirm_remediation_apply(
        self,
        plan_payload: dict[str, Any],
        plan_text: str,
        actions: list[dict[str, Any]],
        selected_ids: list[str],
    ) -> None:
        selected = [action for action in actions if action.get("id") in set(selected_ids)]
        if not selected:
            return
        command = (
            "tools fix --apply --plan-file - --approval-bundle-stdin "
            "--allow-high-risk --safety destructive --json"
        )
        names = ", ".join(str(action.get("title") or action["id"]) for action in selected)
        detail = f"Apply {len(selected)} selected change(s): {names}. macOS may ask for an administrator password."
        if any(action.get("requires_sudo") for action in selected):
            detail += " Administrator authorization may be required."
        dangerous = any(action.get("safety") in {"high", "destructive"} for action in selected)

        def decided(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._approve_and_apply_remediations(plan_payload, plan_text, selected, command)

        self.push_screen(ConfirmScreen(command, detail, dangerous=dangerous), decided)

    def _approve_and_apply_remediations(
        self,
        plan_payload: dict[str, Any],
        plan_text: str,
        actions: list[dict[str, Any]],
        apply_command: str,
    ) -> None:
        protected_actions = [
            action for action in actions
            if action.get("safety") in {"medium", "high", "destructive"}
        ]
        approvals: dict[str, str] = {}
        plan_actions = {
            str(action.get("id")): action
            for action in plan_payload.get("actions", [])
            if isinstance(action, dict)
        }

        def apply_selected() -> None:
            bundle = json.dumps(
                {
                    "plan": plan_payload,
                    "selected_action_ids": [str(action["id"]) for action in actions],
                    "approvals": approvals,
                },
                sort_keys=True,
            )

            def applied(_results: dict[str, tuple[int, list[str]]]) -> None:
                approvals.clear()

            self.execute_commands(
                [apply_command],
                update_view=False,
                stdin_data=bundle.encode("utf-8"),
                on_complete=applied,
            )

        def approve_at(index: int) -> None:
            if index >= len(protected_actions):
                apply_selected()
                return
            action = protected_actions[index]
            action_id = str(action["id"])
            approve_command = f"tools fix --approve {shlex.quote(action_id)} --plan-file - --plan-stdin"

            def approved(results: dict[str, tuple[int, list[str]]]) -> None:
                code, lines = results.get(approve_command, (1, []))
                payload = _extract_json(lines)
                source_action = plan_actions.get(action_id, {})
                expected_target = " ".join(str(part) for part in source_action.get("command") or [])
                if (
                    code != 0
                    or not isinstance(payload, dict)
                    or payload.get("action_id") != action_id
                    or payload.get("control_id") != source_action.get("finding_id")
                    or payload.get("target") != expected_target
                    or not isinstance(payload.get("token"), str)
                ):
                    approvals.clear()
                    self._append_output(f"Approval failed for {action_id}; no actions were applied.")
                    return
                approvals[action_id] = payload["token"]
                approve_at(index + 1)

            self.execute_commands(
                [approve_command],
                update_view=False,
                private_output=True,
                stdin_data=plan_text.encode("utf-8"),
                on_complete=approved,
            )

        approve_at(0)

    def on_run_started(self, message: RunStarted) -> None:
        self._append_output(f"$ {message.line}")

    def on_run_output(self, message: RunOutput) -> None:
        self._append_output(message.line)

    def on_run_finished(self, message: RunFinished) -> None:
        result = message.result
        line = "sudolens " + " ".join(result.argv)
        if result.source == "live":
            status = f"exit {result.returncode}" if result.returncode is not None else "failed"
            self._record_command(" ".join(result.argv), result.returncode if result.returncode is not None else 1, result.elapsed)
            self._append_output(f"[{line} · {status} · {result.elapsed:.1f}s]" + (f" {result.failure}" if result.failure else ""))
        else:
            self._append_output(f"[{line} · replayed fixture]" + (f" {result.failure}" if result.failure else ""))

    def action_toggle_rail(self) -> None:
        self.query_one("#log-rail").toggle_class("-hidden")

    # -- actions ----------------------------------------------------------

    def open_config(self) -> None:
        self.push_screen(ConfigScreen(), self._save_config_value)

    def _save_config_value(self, setting: Optional[tuple[str, str]]) -> None:
        if setting is None:
            return
        key, value = setting
        command = f"tools set config {shlex.quote(key)} {shlex.quote(value)}"
        self.push_screen(
            ConfirmScreen(command),
            lambda confirmed: self.execute_commands([command], update_view=False) if confirmed else None,
        )

    def action_view(self, view_id: str) -> None:
        self.switch_view_id(view_id)

    def _domain_pages(self, domain: str) -> list[str]:
        return [entry.key for entry in self.nav if entry.concern == domain]

    def action_domain(self, domain: str) -> None:
        """Open a domain on the page last visited there, else its first page."""
        pages = self._domain_pages(domain)
        if pages:
            self.switch_view_id(self._last_in_domain.get(domain) or pages[0])

    def action_page_step(self, step: int) -> None:
        """Move to the next or previous page of the current domain, wrapping around."""
        entry = self._nav_by_key.get(self._current_id or "")
        if entry is None:
            return
        pages = self._domain_pages(entry.concern)
        if len(pages) > 1:
            self.switch_view_id(pages[(pages.index(entry.key) + step) % len(pages)])

    def refresh_current(self) -> None:
        view_id = self._current_id
        if view_id == "runner":
            return
        pane = self._panes.get(view_id or "")
        if isinstance(pane, PageView):
            pane.refresh_page()

    def action_open_runner_default(self) -> None:
        self.switch_view_id("runner")

    def open_runner(self, command: str) -> None:
        self.switch_view_id("runner")
        self.query_one("#command-input", Input).value = command
        self.query_one("#command-input", Input).focus()

    def open_help(self) -> None:
        self.push_screen(HelpScreen())

    def open_palette(self) -> None:
        palette = PaletteScreen([(entry.key, entry.title) for entry in self.nav])
        self.push_screen(palette, lambda selected: self._palette_selected(selected, palette.entries))

    def _palette_selected(self, selected: Optional[int], entries: list[tuple[str, str, str, str]]) -> None:
        if selected is None or selected >= len(entries):
            return
        _, _, _, payload = entries[selected]
        if payload.startswith("view:"):
            self.switch_view_id(payload[5:])
        elif payload.startswith("run:"):
            self.query_one("#command-input", Input).value = payload[4:]
            self.submit_command()
        elif payload.startswith("help:"):
            self.open_help()
        elif payload.startswith("form:"):
            form = payload[5:]
            target, field = {
                "firewall-app": ("firewall", "#form-workspace-aside-2-path"),
                "startup-login": ("startup", "#form-workspace-aside-2-name"),
                "startup-agent": ("startup", "#form-workspace-aside-3-label"),
            }[form]
            self.switch_view_id(target)
            pane = self._panes[target]
            self.call_after_refresh(lambda: pane.query_one(field, Input).focus())

    def action_open_palette(self) -> None:
        self.open_palette()

    def action_help(self) -> None:
        self.open_help()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if (event.button.has_class("nav-entry") or event.button.has_class("domain-tab")) and event.button.name:
            self.switch_view_id(event.button.name)
        elif button_id == "open-palette":
            self.open_palette()
        elif button_id == "open-help":
            self.open_help()
        elif button_id == "open-config":
            self.open_config()
        elif button_id == "run-command":
            self.submit_command()
        elif button_id == "ask-question":
            self.submit_question()
        elif button_id == "stop-command":
            self.action_stop_command()
        elif button_id.startswith("preset-"):
            command = {
                "preset-status": "settings status --json",
                "preset-network": "network list ports --json",
                "preset-scan": "tools run scan quick --json",
                "preset-startup": "system audit autoruns --json",
            }.get(button_id)
            if command:
                self.execute_commands([command], update_view=False)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "command-input":
            self.submit_command()
        elif event.input.id == "chat-input":
            self.submit_question()

    def select_runner_tab(self, tab: str) -> None:
        """Tabs are gone — the rail shows logs and chat together; just focus the log."""
        self.query_one("#command-log", RichLog).scroll_end(animate=False)

    def submit_question(self) -> None:
        box = self.query_one("#chat-input", Input)
        prompt = box.value.strip()
        if not prompt:
            return
        if self._command_busy:
            return
        self.select_runner_tab("chat")
        self.query_one("#chat-log", RichLog).write(f"You: {prompt}")
        box.value = ""
        command = "tools ask " + shlex.quote(prompt) + " --json"
        self.execute_commands([command], update_view=False, chat_prompt=prompt)

    def submit_command(self) -> None:
        box = self.query_one("#command-input", Input)
        line = box.value.strip()
        if not line:
            return
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            self._append_output(f"Invalid command: {exc}")
            return
        if tokens and Path(tokens[0]).name == "sudolens":
            tokens = tokens[1:]
            line = shlex.join(tokens)
        if not tokens:
            self._append_output("Enter an sudolens command.")
            return
        command_spec = _command_spec_for_tokens(tokens, self.commands)
        self.select_runner_tab("logs")
        requires_confirmation = _requires_confirmation(tokens) or bool(
            command_spec and (command_spec.confirm_read or command_spec.risk in {"confirm", "dangerous"})
        )

        def run_command(confirmed: bool = True, gate_target: Optional[str] = None) -> None:
            if not confirmed:
                return
            command_line = line
            secret_values: list[str] = []
            # active probes (nmap, camsweep) take a plain --yes once the user has confirmed here
            if (command_spec and command_spec.active_network and "--yes" not in tokens
                    and any(a.name == "yes" and a.kind == "flag" for a in command_spec.args)):
                command_line += " --yes"
            if command_spec and command_spec.control_id and command_spec.target:
                if "--yes" in tokens:
                    yes_index = tokens.index("--yes")
                    if yes_index + 1 < len(tokens):
                        secret_values.append(tokens[yes_index + 1])
                elif "--dry-run" not in tokens:
                    token = _approval_token(command_spec, tokens, gate_target)
                    if token is None and command_spec.control_id.startswith("network."):
                        self._append_output("Cannot approve this command: it needs --expected-identity (kill) or a "
                                            "valid domain/backup (hosts).")
                        return
                    if token:
                        secret_values.append(token)
                        command_line += " --yes " + shlex.quote(token)
            self.execute_commands(
                [command_line], update_view=False, secret_values=secret_values,
                needs_root=bool(command_spec and command_spec.needs_root),
            )

        if command_spec and command_spec.group == "persistence" and "--dry-run" in tokens:
            # The CLI validates preview flags, and no approval token is issued here.
            requires_confirmation = False

        def confirm_typed(gate_target: Optional[str], plan_lines: list[str]) -> None:
            if requires_confirmation:
                detail = (command_spec and command_spec.confirm_read) or "This changes system settings."
                if command_spec and command_spec.risk == "dangerous":
                    detail = "This action may be destructive or difficult to reverse."
                if command_spec and command_spec.needs_root:
                    detail += " macOS will ask for an administrator password."
                if plan_lines:
                    detail += "\n\n" + "\n".join(plan_lines)
                self.push_screen(
                    ConfirmScreen(
                        line,
                        detail,
                        dangerous=bool(command_spec and command_spec.risk == "dangerous"),
                    ),
                    lambda confirmed=True: run_command(confirmed, gate_target),
                )
            else:
                run_command(True, gate_target)

        if command_spec and "--yes" not in tokens:
            self._with_gate_target(command_spec, tokens, confirm_typed)
        else:
            confirm_typed(command_spec.target if command_spec else None, [])
        box.value = ""

    def _append_output(self, text: str) -> None:
        if not self.is_mounted:
            return
        try:
            self.query_one("#command-log", RichLog).write(text)
        except Exception as exc:
            # A page worker can finish while Textual is tearing down the app.
            # In that state its queued run messages have no command rail to write to.
            from textual.css.query import NoMatches

            if not isinstance(exc, NoMatches):
                raise

    def execute_commands(
        self, commands: list[str], update_view: bool = True, view_id: Optional[str] = None,
        chat_prompt: Optional[str] = None, on_complete: Optional[Any] = None,
        secret_values: Optional[list[str]] = None,
        needs_root: bool = False,
        stdin_data: Optional[bytes] = None,
        private_output: bool = False,
    ) -> None:
        if self._command_busy:
            self._append_output("A command is already running.")
            if on_complete is not None:
                on_complete({})
            return
        panel = self.query_one("#command-log", RichLog)
        panel.clear()
        secrets_to_redact = secret_values or []
        def safe_line(value: str) -> str:
            for secret in secrets_to_redact:
                if secret:
                    value = value.replace(secret, "[redacted]")
            return value
        if chat_prompt is None:
            self.select_runner_tab("logs")
        self._command_busy = True
        self._stop_requested = False
        target_view = view_id if view_id is not None else self._current_id
        self.query_one("#stop-command", Button).disabled = False
        self.query_one("#command-head", Label).update(Text("$ sudolens " + "  ·  $ sudolens ".join(safe_line(c) for c in commands)))
        self._append_output("Starting…")

        def worker() -> None:
            results: dict[str, tuple[int, list[str]]] = {}
            stdin_payload = stdin_data
            for command in commands:
                if self._stop_requested:
                    break
                broker = CommandBroker(command)
                broker.needs_root = needs_root
                broker.stdin_data = stdin_payload
                stdin_payload = None
                self.current_broker = broker
                self.call_from_thread(self._append_output, f"\n$ sudolens {safe_line(command)}")
                lines: list[str] = []
                rc = 1
                for output, done, return_code, elapsed in broker.run():
                    if done:
                        rc = return_code if return_code is not None else 1
                        if private_output:
                            self.call_from_thread(self._append_output, f"Private output hidden · exit {rc}")
                        else:
                            self.call_from_thread(self._append_output, output)
                        results[command] = (rc, lines)
                        self.call_from_thread(self._record_command, safe_line(command), rc, elapsed)
                        self.current_broker = None
                    else:
                        if private_output:
                            lines.append(output)
                        else:
                            safe_output = safe_line(output)
                            lines.append(safe_output)
                            self.call_from_thread(self._append_output, safe_output)
            self.call_from_thread(
                self._commands_complete,
                {} if private_output else results,
                update_view,
                target_view,
                chat_prompt,
            )
            if on_complete is not None:
                self.call_from_thread(on_complete, results)

        self.run_worker(worker, name="cli-command", group="cli", thread=True, exclusive=True, exit_on_error=False)

    def _record_command(self, command: str, rc: int, elapsed: float) -> None:
        self.command_history.append((command, rc, elapsed))
        self.query_one("#command-head", Label).update(Text(f"$ sudolens {command}  ·  exit {rc}  ·  {elapsed:.1f}s"))
        runner = self._panes.get("runner")
        if isinstance(runner, RunnerPane):
            runner.add_history(command, f"exit {rc}", elapsed)

    def _commands_complete(
        self, results: dict[str, tuple[int, list[str]]], update_view: bool = True,
        view_id: Optional[str] = None, chat_prompt: Optional[str] = None,
    ) -> None:
        self.current_broker = None
        self._command_busy = False
        self.query_one("#stop-command", Button).disabled = True
        if chat_prompt is not None:
            command = "tools ask " + shlex.quote(chat_prompt) + " --json"
            code, lines = results.get(command, (1, []))
            payload = _extract_json(lines)
            response = payload.get("response") if isinstance(payload, dict) else None
            chat_log = self.query_one("#chat-log", RichLog)
            if response:
                chat_log.write(f"Assistant: {response}")
            else:
                details = next(
                    (
                        line.strip()
                        for line in reversed(lines)
                        if re.search(r"(?i)(error:|api key required|request failed|timed out)", line)
                    ),
                    None,
                )
                if details:
                    details = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", details)
                    chat_log.write(f"Assistant: {details}")
                else:
                    reason = f"Ask returned no response (exit {code})" if code else "No response returned"
                    chat_log.write(f"Assistant: {reason}. See Execution Logs for details.")
        for command, (code, lines) in results.items():
            if command.startswith("network kill process ") and "--signal KILL" not in command and code == 0:
                result = _extract_json(lines)
                if isinstance(result, dict) and result.get("sent") and result.get("still_running"):
                    pid = int(result.get("pid", 0))
                    identity_text = str(result.get("identity") or "")
                    identity = shlex.quote(identity_text)
                    force_command = f"network kill process --pid {pid} --signal KILL --expected-identity {identity} --json"

                    def force(confirmed: Optional[bool], cmd: str = force_command, pid: int = pid, identity_text: str = identity_text) -> None:
                        if not confirmed:
                            return
                        from sudolens.gate import Gate

                        from sudolens.network import kill_target

                        token = Gate().approve("network.kill", kill_target(pid, "KILL", identity_text),
                                               risk="confirm")["token"]
                        self.execute_commands([f"{cmd} --yes {shlex.quote(token)}"], update_view=False,
                                              secret_values=[token])

                    self.push_screen(ConfirmScreen(force_command, "The process ignored SIGTERM. Force it to quit?", dangerous=True), force)
                    return

    def action_stop_command(self) -> None:
        # Ctrl+C is bound with priority to Stop, which shadows Textual's own
        # copy-selection binding. Copy first when text is selected.
        selected = self.screen.get_selected_text()
        if selected:
            self.copy_to_clipboard(selected)
            self.notify("Copied selection", timeout=2)
            return
        if self.current_broker is not None:
            self.current_broker.kill()
            self._stop_requested = True
            self._append_output("Stopping…")


def main(argv: Optional[Tuple[str, ...]] = None) -> None:
    """Entry point for sudolens tui (v2). ``--v1`` falls back to the legacy dashboard."""
    argv = tuple(argv if argv is not None else sys.argv[1:])
    if "--v1" in argv:
        from sudolens.tui import main as tui_v1_main

        tui_v1_main()
        return
    SudoLensTUI().run()


if __name__ == "__main__":
    main()
