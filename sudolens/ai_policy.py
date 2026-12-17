"""Local-first policy for AI providers.

`local_only` is on by default. Cloud providers are refused until the user turns it
off with `"local_only": false` in the AI config or `SUDOLENS_LOCAL_ONLY=0`. Nothing here
contacts a provider.
"""
from __future__ import annotations

import os
from typing import Any, Mapping, Optional

LOCAL_PROVIDERS = frozenset({"ollama", "apfel", "openvino", "local", "local_heuristic", "heuristic"})
ENABLE_HINT = (
    "Cloud AI is off because local_only is on (the default). To allow it, set "
    '"local_only": false in the AI config (sudolens tools configure provider) or SUDOLENS_LOCAL_ONLY=0.'
)


def is_local_only(config: Optional[Mapping[str, Any]] = None, override: Optional[bool] = None) -> bool:
    """An explicit override wins, then the environment, then the config, then True."""
    if override is not None:
        return bool(override)
    env = os.environ.get("SUDOLENS_LOCAL_ONLY", "").strip().lower()
    if env in {"0", "false", "no", "off"}:
        return False
    if env in {"1", "true", "yes", "on"}:
        return True
    if config is None:
        from sudolens.ai import load_ai_config
        config = load_ai_config()
    return config.get("local_only", True) is not False


def require_allowed(provider: str, config: Optional[Mapping[str, Any]] = None, override: Optional[bool] = None) -> None:
    if provider.lower() not in LOCAL_PROVIDERS and is_local_only(config, override):
        raise RuntimeError(f"Provider '{provider}' is a cloud provider. {ENABLE_HINT}")
