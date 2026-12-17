"""Routing layer: domain route table and argv resolution (no command imports)."""

from sudolens.routing.resolve import Resolved, command_index, domain_help, resolve  # noqa: F401
from sudolens.routing.routes import DOMAINS, GLOBAL_FLAGS, PENDING_MIGRATION, ROOT_SHORTCUTS, ROUTES  # noqa: F401
