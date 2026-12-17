"""Sidebar for the sudolens shell: concern sections ▸ pages (plan §4.1, D4).

Entries come from the manifest pages plus the legacy screens that have no
manifest page yet (Phase 2 replaces those). Each entry has a *nav key*: the
legacy view id where one exists (so ``switch_view_id("firewall")``, number
keys and links keep working), otherwise the page id.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Label

from sudolens.routing.routes import DOMAINS
from sudolens.tui_manifest import PageSpec

# Manifest pages that replaced a legacy screen keep that screen's nav key.
PAGE_ALIASES: Dict[str, str] = {
    "dashboard": "overview.dashboard",
    "privacy": "privacy.settings",
    "firewall": "security.firewall",
    "listening": "monitoring.network",
    "startup": "system.startup",
    "permissions": "privacy.permissions",
    "findings": "security.scans",
    "snapshots": "forensics.snapshots",
    "workflows": "automation.workflows",
    "ai": "automation.ai",
}

# (nav key, concern, title, order) for screens not yet expressed as manifest pages.
LEGACY_ENTRIES = (
    ("runner", "overview", "Command runner", 9),
)


# Hotkey digit -> domain (D2): ``1``-``7`` in the order of the route table.
DOMAIN_KEYS: Tuple[Tuple[str, str], ...] = tuple((str(i), d) for i, d in enumerate(DOMAINS, start=1))
HOME_GROUP = "overview"          # dashboard and command runner; no number key
FALLBACK_ORDER = 100             # generated pages sort after curated ones in their domain


@dataclass(frozen=True)
class NavEntry:
    key: str          # nav key (button id suffix, switch_view_id argument)
    concern: str      # the domain, or "overview"; generated pages take their command's domain
    title: str
    order: int
    page_id: Optional[str] = None   # manifest page, or None for a legacy screen


def nav_key(page_id: str) -> str:
    return next((alias for alias, target in PAGE_ALIASES.items() if target == page_id), page_id)


def _group(page: PageSpec, command_domains: Mapping[str, str]) -> Tuple[str, int]:
    """(domain group, order) for a page; a generated page lives in the domain of its commands."""
    if not page.page.fallback:
        return page.page.concern, page.page.order
    domains = [command_domains[run.command] for run in page.runs if run.command in command_domains]
    domain = max(set(domains), key=domains.count) if domains else page.page.concern
    return domain, FALLBACK_ORDER + page.page.order


def nav_entries(pages: Dict[str, PageSpec], concerns: Dict[str, str],
                command_domains: Optional[Mapping[str, str]] = None) -> List[NavEntry]:
    entries = []
    for p in pages.values():
        group, order = _group(p, command_domains or {})
        entries.append(NavEntry(nav_key(p.page.id), group, p.page.title, order, p.page.id))
    entries += [NavEntry(*legacy) for legacy in LEGACY_ENTRIES]
    rank = {concern: i for i, concern in enumerate(concerns)}
    return sorted(entries, key=lambda e: (rank.get(e.concern, len(rank)), e.order, e.title))


def dom_id(key: str) -> str:
    return "nav-" + key.replace(".", "-")


def tab_id(key: str) -> str:
    return "dtab-" + key.replace(".", "-")


def domain_number(group: str) -> str:
    return next((digit for digit, domain in DOMAIN_KEYS if domain == group), "")


class Sidebar(VerticalScroll):
    def __init__(self, entries: List[NavEntry], concerns: Dict[str, str], **kw) -> None:
        super().__init__(id="sidebar", **kw)
        self.entries, self.concerns = entries, concerns

    def compose(self) -> ComposeResult:
        current = None
        for entry in self.entries:
            if entry.concern != current:
                current = entry.concern
                number = domain_number(current)
                yield Label((f"{number} " if number else "") + self.concerns.get(current, current).upper(),
                            classes="nav-section")
            yield Button(entry.title, id=dom_id(entry.key), name=entry.key, classes="nav-entry")

    def mark_active(self, key: str) -> None:
        for button in self.query(".nav-entry"):
            button.set_class(button.name == key, "-active")


class DomainTabs(Vertical):
    """One tab row per domain (pages of that domain, in order); only the active domain's row shows.

    Plain buttons, like the page tabs: no event handshake to guard against, and
    ``[`` / ``]`` (or Tab and Enter) move between a domain's pages by keyboard.
    """

    def __init__(self, entries: List[NavEntry], **kw) -> None:
        super().__init__(id="domain-tabs", **kw)
        self.entries = entries

    def compose(self) -> ComposeResult:
        groups: Dict[str, List[NavEntry]] = {}
        for entry in self.entries:
            groups.setdefault(entry.concern, []).append(entry)
        for group, members in groups.items():
            with Horizontal(id=f"dtabs-{group}", classes="domain-tab-row"):
                for entry in members:
                    yield Button(entry.title, id=tab_id(entry.key), name=entry.key, classes="domain-tab")

    def show_group(self, group: str, active_key: str) -> None:
        for row in self.query(".domain-tab-row"):
            row.display = row.id == f"dtabs-{group}"
        for button in self.query(".domain-tab"):
            button.set_class(button.name == active_key, "-active")


SIDEBAR_CSS = """
#domain-tabs { height: 1; background: #0D1117; border-bottom: none; }
.domain-tab-row { height: 1; overflow: hidden hidden; }
.domain-tab { width: auto; min-width: 0; height: 1; border: none; background: transparent; color: #8B949E;
              padding: 0 2; margin-right: 1; }
.domain-tab:hover { background: #161B22; color: #F0F6FC; border: none; }
.domain-tab:focus { border: none; color: #58A6FF; }
.domain-tab.-active { background: #1F2B3A; color: #58A6FF; text-style: bold; border: none; }
#sidebar { width: 24; background: #0D1117; border-right: solid #30363D; padding: 0 1; }
.nav-section { color: #6E7681; text-style: bold; margin-top: 1; }
.nav-entry { width: 100%; height: 1; min-width: 0; border: none; background: transparent; color: #8B949E;
             content-align: left middle; text-align: left; padding: 0 1; }
.nav-entry:hover { background: #161B22; color: #F0F6FC; border: none; }
.nav-entry:focus { border: none; color: #58A6FF; }
.nav-entry.-active { background: #1F2B3A; color: #58A6FF; text-style: bold; border: none; }
"""
