"""Route table: the one place that says which handler serves which domain path.

No legacy aliases are kept (single-user tool, decision 2026-12-12). A handler
key names the current dispatch target in ``main.COMMAND_MODULES`` or a command
``main.py`` dispatches itself; ``None`` means planned but not built. As each
engine is migrated, its handler key is renamed and this table is the only
routing change.
"""

from typing import Dict, Optional, Tuple

DOMAINS: Tuple[str, ...] = (
    "security", "privacy", "system", "network", "identity", "forensics", "tools",
)

Route = Tuple[str, ...]
# (handler key, fixed leading args passed to the handler)
Target = Tuple[str, Tuple[str, ...]]

# A route exists only when its functionality exists. Planned routes live in the
# plan, not here.
ROUTES: Dict[Route, Target] = {
    ("security",): ("security", ()),
    ("security", "show", "firewall"): ("firewall", ("status",)),
    ("security", "set", "firewall"): ("firewall", ("set",)),
    ("security", "set", "firewall-app"): ("firewall", ("app",)),
    ("security", "audit"): ("audit", ()),
    ("privacy", "list", "permissions"): ("permissions", ("list",)),
    ("privacy", "show", "permission"): ("permissions", ("show",)),
    ("privacy", "reset", "permissions"): ("permissions", ("reset",)),
    ("privacy", "capture", "permissions"): ("permissions", ("backup",)),
    ("privacy", "restore", "permissions"): ("permissions", ("restore",)),
    ("privacy", "audit", "permissions"): ("permissions", ("audit",)),
    ("privacy", "list", "settings"): ("settings", ("list",)),
    ("privacy", "check", "settings"): ("settings", ("status",)),
    ("privacy", "enable", "setting"): ("settings", ("enable",)),
    ("privacy", "disable", "setting"): ("settings", ("disable",)),
    ("privacy", "list", "services"): ("settings", ("services", "list")),
    ("tools", "list", "presets"): ("settings", ("preset", "list")),
    ("tools", "apply", "preset"): ("settings", ("preset", "apply")),
    ("tools", "add", "preset"): ("settings", ("preset", "save")),
    ("tools", "remove", "preset"): ("settings", ("preset", "delete")),
    ("system", "check"): ("health", ()),
    ("system", "watch", "health"): ("health", ("watch",)),
    ("system", "list", "autoruns"): ("persistence", ("list",)),
    ("system", "list", "managed"): ("persistence", ("managed",)),
    ("system", "list", "agents"): ("persistence", ("agents",)),
    ("system", "list", "daemons"): ("persistence", ("daemons",)),
    ("system", "list", "login-items"): ("persistence", ("login-items",)),
    ("system", "list", "cron"): ("persistence", ("cron",)),
    ("system", "list", "running-jobs"): ("persistence", ("running",)),
    ("system", "list", "disabled-agents"): ("persistence", ("disabled",)),
    ("system", "show", "autoruns"): ("persistence", ("summary",)),
    ("system", "show", "inventory"): ("persistence", ("inventory",)),
    ("system", "audit", "autoruns"): ("persistence", ("audit",)),
    ("system", "audit", "all-autoruns"): ("persistence", ("comprehensive-audit",)),
    ("system", "search", "autoruns"): ("persistence", ("search",)),
    ("system", "enable", "agent"): ("persistence", ("enable",)),
    ("system", "disable", "agent"): ("persistence", ("disable",)),
    ("system", "start", "agent"): ("persistence", ("start",)),
    ("system", "pause", "agent"): ("persistence", ("pause",)),
    ("system", "add", "agent"): ("persistence", ("agent-add",)),
    ("system", "remove", "agent"): ("persistence", ("agent-remove",)),
    ("system", "add", "login-item"): ("persistence", ("login-add",)),
    ("system", "remove", "login-item"): ("persistence", ("login-remove",)),
    ("system", "audit", "shell"): ("shell", ("audit",)),
    ("system", "check", "shell-timing"): ("shell", ("timing",)),
    ("system", "fix", "shell"): ("shell", ("repair",)),
    ("forensics", "watch", "files"): ("fswatch", ("watch",)),
    ("forensics", "list", "recent-files"): ("fswatch", ("recent",)),
    ("forensics", "list", "new-files"): ("fswatch", ("new",)),
    ("forensics", "show", "file-diff"): ("fswatch", ("diff",)),
    ("forensics", "audit", "files"): ("fswatch", ("audit",)),
    ("forensics", "audit", "volume"): ("forensics", ("scan",)),
    ("forensics", "show", "file"): ("forensics", ("inspect",)),
    ("forensics", "check", "correlation"): ("forensics", ("correlate",)),
    ("forensics", "show", "spotlight"): ("forensics", ("spotlight",)),
    ("forensics", "list", "artifacts"): ("forensics", ("artifacts",)),
    ("forensics", "remove", "artifacts"): ("forensics", ("clean",)),
    ("forensics",): ("forensics", ()),
    ("security", "show", "terminal"): ("terminal", ("status",)),
    ("security", "set", "terminal"): ("terminal", ("set",)),
    ("security", "reset", "terminal"): ("terminal", ("reset",)),
    ("security", "apply", "terminal"): ("terminal", ("apply",)),
    ("tools", "list", "config"): ("config", ("list",)),
    ("tools", "set", "config"): ("config", ("set",)),
    ("network",): ("network", ()),
    **{("network", v): ("network", (v,)) for v in
       ("list", "show", "check", "kill", "run", "capture", "watch", "block", "reset", "restore")},
    ("identity",): ("identity", ()),
    ("identity", "list"): ("identity", ("list",)),
    ("identity", "show"): ("identity", ("show",)),
    ("identity", "audit"): ("identity", ("audit",)),
    ("identity", "fix"): ("identity", ("fix",)),
    ("security", "list", "sharing"): ("sharing", ("list",)),
    ("security", "show", "sharing"): ("sharing", ("status",)),
    ("security", "remove", "share"): ("sharing", ("remove",)),
    ("security", "add", "share"): ("sharing", ("add",)),
    ("security", "disable", "sharing"): ("sharing", ("disable",)),
    ("security", "show", "status"): ("security", ("status",)),
    ("security", "run", "lock-screen"): ("security", ("lock",)),
    ("security", "run", "sleep-display"): ("security", ("sleep",)),
    ("security", "run", "sleep-computer"): ("security", ("computer-sleep",)),
    ("security", "set", "setting"): ("security", ("set",)),
    ("tools", "ask"): ("ai", ("ask",)),
    ("tools", "watch", "ai"): ("ai", ("watch",)),
    ("tools", "list", "devices"): ("ai", ("devices",)),
    ("tools", "list", "providers"): ("ai", ("list",)),
    ("tools", "configure", "provider"): ("ai", ("configure",)),
    ("tools", "test", "provider"): ("ai", ("test",)),
    ("tools", "run", "scan"): ("scan", ()),
    ("tools", "check", "environment"): ("doctor", ()),
    ("tools", "fix"): ("fix", ()),
    ("security", "verify"): ("scan", ("verify",)),
    ("security", "check", "signature"): ("scan", ("signature",)),
    ("security", "check", "sudoers"): ("elevated", ("sudoers",)),
    ("security", "check", "filevault"): ("elevated", ("filevault",)),
    ("security", "check", "secure-token"): ("elevated", ("secure-token",)),
    ("security", "check", "pf-rules"): ("elevated", ("pf-rules",)),
    ("tools", "run", "tui"): ("tui", ()),
    ("system", "capture", "snapshot"): ("snapshot", ("capture",)),
    ("system", "list", "snapshots"): ("snapshot", ("list",)),
    ("system", "show", "snapshot-diff"): ("snapshot", ("diff",)),
    ("system", "restore", "snapshot"): ("snapshot", ("restore",)),
    ("system", "remove", "snapshot"): ("snapshot", ("delete",)),
    ("system", "watch", "snapshots"): ("snapshot", ("watch",)),
    ("tools", "show", "report"): ("report", ()),
    ("tools", "list", "workflows"): ("workflow", ("list",)),
    ("tools", "show", "workflow"): ("workflow", ("show",)),
    ("tools", "run", "workflow"): ("workflow", ("run",)),
    ("tools", "add", "workflow"): ("workflow", ("define",)),
    ("tools", "remove", "workflow"): ("workflow", ("delete",)),
    ("tools", "export", "workflow"): ("workflow", ("export",)),
    ("tools", "import", "workflow"): ("workflow", ("import",)),
}

# Existing commands not yet routed. Each must land in a domain (or be removed
# by an explicit decision) before the refactor is done; tests fail if a command
# is neither routed nor listed here, so nothing is silently lost.
# value = suggested home, "?" = needs a decision.
PENDING_MIGRATION: Dict[str, str] = {}

# Root shortcuts: one word that expands to a domain route.
ROOT_SHORTCUTS: Dict[str, Route] = {
    "health": ("system", "check"),
    "scan": ("tools", "run", "scan"),
    "doctor": ("tools", "check", "environment"),
    "fix": ("tools", "fix"),
    "tui": ("tools", "run", "tui"),
}

# Global flags understood before the command word; True = consumes a value.
GLOBAL_FLAGS: Dict[str, bool] = {
    "-v": False, "--verbose": False, "--json": False, "-V": False, "--version": False,
    "--redact-ips": False, "--install-completion": False, "--quiet": False,
    "--sort": True, "--provider": True, "--model": True, "--openvino-device": True,
}
