"""Resolve argv to a route and handler. Pure; imports no command modules."""

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from sudolens.routing.routes import DOMAINS, GLOBAL_FLAGS, ROOT_SHORTCUTS, ROUTES


@dataclass(frozen=True)
class Resolved:
    route: Tuple[str, ...]          # e.g. ("system", "shell")
    handler: str                    # current dispatch key
    lead: Tuple[str, ...]           # fixed args the route prepends for the handler
    prefix: Tuple[str, ...]         # global flags that preceded the command
    rest: Tuple[str, ...]           # arguments after the matched route

    @property
    def dispatch_argv(self) -> List[str]:
        """argv for handlers still registered under their current names."""
        return [*self.prefix, self.handler, *self.lead, *self.rest]


def command_index(argv: Sequence[str]) -> Optional[int]:
    """Find the first command word, skipping global flags and their values."""
    i = 0
    while i < len(argv):
        token = argv[i]
        flag = token.split("=", 1)[0]
        if flag in GLOBAL_FLAGS:
            i += 2 if GLOBAL_FLAGS[flag] and "=" not in token else 1
            continue
        return None if token.startswith("-") else i
    return None


def resolve(argv: Sequence[str]) -> Optional[Resolved]:
    """Match argv to the longest route; None if it is not a domain command.

    A leading root shortcut (``scan``, ``doctor``, ``fix``, ``health``, ``tui``)
    expands to its domain route first. Unbuilt routes do not exist, so they do not
    resolve. Anything else (including old flat names
    like ``startup``) does not resolve: there are no legacy aliases.
    """
    args = list(argv)
    idx = command_index(args)
    if idx is None:
        return None
    tail = args[idx:]
    first = tail[0].lower()
    if first in ROOT_SHORTCUTS:
        tail = [*ROOT_SHORTCUTS[first], *tail[1:]]
    elif first not in DOMAINS:
        return None
    for size in range(len(tail), 0, -1):
        key = tuple(t.lower() for t in tail[:size])
        if key in ROUTES:
            handler, lead = ROUTES[key]
            return Resolved(key, handler, lead, tuple(args[:idx]), tuple(tail[size:]))
    return None


def domain_help(domain: str) -> str:
    """List the routes available under a domain (built routes only)."""
    from sudolens.routing.routes import ROUTES
    rows = sorted(r for r in ROUTES if r[0] == domain and len(r) > 1)
    if not rows:
        return f"sudolens {domain}: no commands are available yet."
    lines = [f"sudolens {domain} <command>", "", "Commands:"]
    lines += [f"  {' '.join(r[1:])}" for r in rows]
    return "\n".join(lines)
