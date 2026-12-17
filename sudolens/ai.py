#!/usr/bin/env python3
"""AI integration module for sudolens CLI.

Unified Bring-Your-Own-Key (BYOK) and local AI inference engine:
  - OpenAI, Groq, DeepSeek, OpenRouter, Together, Custom OpenAI-compatible endpoints
  - Ollama (Local REST)
  - Apple Intelligence (apfel CLI)
  - OpenVINO (Intel CPU/GPU/USB NPU)
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Any, Dict, Iterator, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from sudolens import state
from sudolens.state import ai_config_file
from sudolens.safe_io import sudolens_child_kwargs
from sudolens.ai_policy import LOCAL_PROVIDERS, is_local_only, require_allowed

# OpenVINO imports (optional)
try:
    from openvino.runtime import Core
    OPENVINO_AVAILABLE = True
except ImportError:
    OPENVINO_AVAILABLE = False

from sudolens.command import (
    interactive_menu as cmd_interactive_menu,
    interactive_select,
    setup_completion,
    suggest_command,
)
from sudolens.command import pause_for_enter

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None

KEYCHAIN_SERVICE_PREFIX = "sudolens-"
# Service-name prefix used before the tool was renamed. Read once to migrate a saved key; the old item is
# never modified or deleted.
LEGACY_KEYCHAIN_SERVICE_PREFIX = "msp-"

# Default provider definitions
DEFAULT_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "openai": {
        "name": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "suggested_models": ["gpt-4o-mini", "gpt-4o", "o3-mini", "gpt-4-turbo"],
        "env_key": "OPENAI_API_KEY",
        "type": "openai_compatible",
    },
    "groq": {
        "name": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "llama-3.3-70b-versatile",
        "suggested_models": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "mixtral-8x7b-32768"],
        "env_key": "GROQ_API_KEY",
        "type": "openai_compatible",
    },
    "deepseek": {
        "name": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "default_model": "deepseek-chat",
        "suggested_models": ["deepseek-chat", "deepseek-reasoner"],
        "env_key": "DEEPSEEK_API_KEY",
        "type": "openai_compatible",
    },
    "openrouter": {
        "name": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "anthropic/claude-3.5-sonnet",
        "suggested_models": [
            "anthropic/claude-3.5-sonnet",
            "openai/gpt-4o-mini",
            "google/gemini-2.0-flash-001",
            "meta-llama/llama-3.3-70b-instruct",
            "deepseek/deepseek-r1",
        ],
        "env_key": "OPENROUTER_API_KEY",
        "type": "openai_compatible",
    },
    "together": {
        "name": "Together AI",
        "base_url": "https://api.together.xyz/v1",
        "default_model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "suggested_models": [
            "meta-llama/Llama-3.3-70B-Instruct-Turbo",
            "mistralai/Mixtral-8x7B-Instruct-v0.1",
        ],
        "env_key": "TOGETHER_API_KEY",
        "type": "openai_compatible",
    },
    "ollama": {
        "name": "Ollama (Local)",
        "base_url": "http://localhost:11434",
        "default_model": "qwen2.5-coder:1.5b",
        "suggested_models": ["qwen2.5-coder:1.5b", "llama3.2:3b", "mistral", "qwen2.5:7b"],
        "env_key": "",
        "type": "ollama",
    },
    "apfel": {
        "name": "Apple Intelligence (apfel)",
        "base_url": "",
        "default_model": "apple-intelligence",
        "suggested_models": ["apple-intelligence"],
        "env_key": "",
        "type": "apfel",
    },
    "openvino": {
        "name": "OpenVINO (Intel Hardware)",
        "base_url": "",
        "default_model": "qwen2.5-coder-1.5b-openvino",
        "suggested_models": ["qwen2.5-coder-1.5b-openvino"],
        "env_key": "",
        "type": "openvino",
    },
    "custom": {
        "name": "Custom OpenAI-Compatible Endpoint",
        "base_url": "http://localhost:8000/v1",
        "default_model": "default",
        "suggested_models": [],
        "env_key": "CUSTOM_API_KEY",
        "type": "openai_compatible",
    },
}


# ---------------------------------------------------------------------------
# Keychain & Config Helpers
# ---------------------------------------------------------------------------

def load_ai_config() -> Dict[str, Any]:
    """Load persistent AI configuration from ~/.sudolens/ai_config.json."""
    path = ai_config_file()
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "default_provider": "",
        "providers": {},
    }


def save_ai_config(config: Dict[str, Any]) -> bool:
    """Save persistent AI configuration to ~/.sudolens/ai_config.json."""
    try:
        path = ai_config_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        return True
    except Exception:
        return False


def _legacy_marker_path() -> Path:
    return state.state_dir() / "keychain_migration.json"


def _legacy_checked(provider_name: str) -> bool:
    try:
        return provider_name in json.loads(_legacy_marker_path().read_text(encoding="utf-8")).get("checked", [])
    except (OSError, ValueError, AttributeError):
        return False


def _mark_legacy_checked(provider_name: str) -> None:
    path = _legacy_marker_path()
    try:
        try:
            checked = json.loads(path.read_text(encoding="utf-8")).get("checked", [])
        except (OSError, ValueError, AttributeError):
            checked = []
        if provider_name not in checked:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"checked": sorted([*checked, provider_name])}) + "\n", encoding="utf-8")
    except OSError:
        pass


def migrate_legacy_keychain_key(
    provider_name: str,
    *,
    run: Optional[Callable[..., Any]] = None,
    save: Optional[Callable[[str, str], bool]] = None,
) -> Optional[str]:
    """One-time Keychain service-name migration: read the old ``msp-<provider>`` item, write it under the new
    ``sudolens-<provider>`` service and leave the old item in place. Returns the key when one was found.
    Checked once per provider (recorded in the state dir); ``SUDOLENS_NO_MIGRATE=1`` opts out."""
    if os.environ.get("SUDOLENS_NO_MIGRATE") or _legacy_checked(provider_name):
        return None
    key = None
    try:
        r = (run or subprocess.run)(
            ["security", "find-generic-password", "-s", f"{LEGACY_KEYCHAIN_SERVICE_PREFIX}{provider_name}", "-w"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode == 0 and r.stdout.strip():
            key = r.stdout.strip()
    except Exception:
        return None  # could not ask (not an answer): try again next time
    if key and (save or save_keychain_key)(provider_name, key):
        _mark_legacy_checked(provider_name)
    elif not key:
        _mark_legacy_checked(provider_name)
    return key


def get_keychain_key(provider_name: str) -> Optional[str]:
    """Retrieve API key for provider from macOS Keychain."""
    try:
        service = f"{KEYCHAIN_SERVICE_PREFIX}{provider_name}"
        r = subprocess.run(
            ["security", "find-generic-password", "-s", service, "-w"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    return migrate_legacy_keychain_key(provider_name)


def save_keychain_key(provider_name: str, key: str) -> bool:
    """Save API key for provider to macOS Keychain."""
    if sys.platform != "darwin":
        return False
    password = None
    item = None
    core_foundation = None
    try:
        import ctypes

        user = os.environ.get("USER", "")
        service = f"{KEYCHAIN_SERVICE_PREFIX}{provider_name}".encode()
        account = user.encode()
        key_bytes = key.encode()
        password = ctypes.create_string_buffer(key_bytes)
        security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        core_foundation = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        item = ctypes.c_void_p()

        find = security.SecKeychainFindGenericPassword
        find.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ]
        find.restype = ctypes.c_int32
        status = find(None, len(service), service, len(account), account, None, None, ctypes.byref(item))

        if status == 0:
            modify = security.SecKeychainItemModifyAttributesAndData
            modify.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
            modify.restype = ctypes.c_int32
            status = modify(item, None, len(key_bytes), ctypes.cast(password, ctypes.c_void_p))
        elif status == -25300:  # errSecItemNotFound
            add = security.SecKeychainAddGenericPassword
            add.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
                ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32,
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            ]
            add.restype = ctypes.c_int32
            status = add(
                None, len(service), service, len(account), account,
                len(key_bytes), ctypes.cast(password, ctypes.c_void_p), ctypes.byref(item),
            )
        return status == 0
    except Exception:
        return False
    finally:
        if item is not None and item.value and core_foundation is not None:
            try:
                core_foundation.CFRelease.argtypes = [ctypes.c_void_p]
                core_foundation.CFRelease(item)
            except Exception:
                pass
        if password is not None:
            try:
                ctypes.memset(password, 0, ctypes.sizeof(password))
            except Exception:
                pass


def delete_keychain_key(provider_name: str) -> bool:
    """Delete API key for provider from macOS Keychain."""
    try:
        service = f"{KEYCHAIN_SERVICE_PREFIX}{provider_name}"
        r = subprocess.run(
            ["security", "delete-generic-password", "-s", service],
            capture_output=True, timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def get_resolved_api_key(provider_name: str) -> Optional[str]:
    """Resolve API key: check environment first, then macOS Keychain, then config."""
    defn = DEFAULT_PROVIDERS.get(provider_name, {})
    env_var = defn.get("env_key")
    if env_var and os.environ.get(env_var):
        return os.environ[env_var].strip()

    # Generic env fallback
    generic_env = f"{provider_name.upper()}_API_KEY"
    if os.environ.get(generic_env):
        return os.environ[generic_env].strip()

    # Keychain check
    key = get_keychain_key(provider_name)
    if key:
        return key

    # Config file check
    cfg = load_ai_config()
    return cfg.get("providers", {}).get(provider_name, {}).get("api_key")


def configure_provider_noninteractive(
    provider_name: str,
    *,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    save_to_keychain: bool = False,
    allow_cloud: bool = False,
) -> Dict[str, Any]:
    """Configure one provider without putting credentials in argv or config files."""
    definition = DEFAULT_PROVIDERS.get(provider_name)
    if definition is None:
        raise ValueError(f"Unknown AI provider: {provider_name}")

    provider_type = definition.get("type", "openai_compatible")
    if provider_name not in LOCAL_PROVIDERS and is_local_only(load_ai_config()) and not allow_cloud:
        raise ValueError(f"{provider_name} is a cloud provider and local_only is on. Re-run with --allow-cloud to turn local_only off.")
    if api_key and provider_type != "openai_compatible":
        raise ValueError(f"{provider_name} does not use an API key")
    if api_key and not save_to_keychain:
        raise ValueError("A new API key can only be stored in macOS Keychain")
    if api_key and not save_keychain_key(provider_name, api_key):
        raise ValueError("Could not save the API key to macOS Keychain")
    if provider_type == "openai_compatible" and not api_key and not get_resolved_api_key(provider_name):
        raise ValueError(f"No API key is available for {provider_name}; supply one or configure its environment variable")

    config = load_ai_config()
    if provider_name not in LOCAL_PROVIDERS and allow_cloud:
        config["local_only"] = False
    providers = config.setdefault("providers", {})
    provider_config = providers.setdefault(provider_name, {})
    provider_config.update({
        "base_url": (base_url or definition.get("base_url", "")).strip(),
        "model": (model or definition.get("default_model", "")).strip(),
        "type": provider_type,
    })
    config["default_provider"] = provider_name
    if not save_ai_config(config):
        raise ValueError("Could not save AI provider settings")

    return {
        "ok": True,
        "provider": provider_name,
        "model": provider_config["model"],
        "key_saved": bool(api_key),
        "message": f"Configured {definition.get('name', provider_name)}",
    }


# ---------------------------------------------------------------------------
# UI & Sensitive Data Helpers
# ---------------------------------------------------------------------------

@contextmanager
def _spinner(message: str) -> Iterator[None]:
    """Show a spinner while work is in progress. Falls back to simple text."""
    if RICH_AVAILABLE:
        with Progress(SpinnerColumn(), TextColumn(f"[progress.description]{message}..."), transient=True) as p:
            p.add_task("", total=None)
            yield
    else:
        sys.stdout.write(f"\r\u23f3 {message}...")
        sys.stdout.flush()
        try:
            yield
        finally:
            sys.stdout.write("\r" + " " * 40 + "\r")
            sys.stdout.flush()


def mask_sensitive(data: str) -> str:
    """Mask sensitive data before sending to LLM."""
    patterns = [
        (r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', '***.***.***.*'),
        (r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', '***@***.***'),
        (r'Bearer [^\s]+', 'Bearer ***'),
        (r'password[=:][^\s,]+', 'password=***'),
        (r'token[=:][^\s,]+', 'token=***'),
    ]
    for pattern, replacement in patterns:
        data = re.sub(pattern, replacement, data)
    return data


def _extract_commands(text: str) -> List[str]:
    """Extract terminal commands suggested in AI response."""
    commands: List[str] = []
    seen: set = set()

    def add(cmd: str):
        c = cmd.strip().rstrip("`").strip()
        if c and c not in seen:
            seen.add(c)
            commands.append(c)

    # 1. Code blocks ```bash ... ``` or ``` ... ```
    code_blocks = re.findall(r"```(?:bash|sh|zsh)?\n?(.*?)```", text, re.DOTALL)
    for block in code_blocks:
        for line in block.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("$ "):
                add(line[2:])
            else:
                add(line)

    # 2. Line-by-line checks
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("$ "):
            add(line[2:])
        elif line.startswith("`$ ") and line.endswith("`"):
            add(line[3:-1])
        elif line.startswith("sudo ") or line.startswith("kill ") or line.startswith("launchctl ") or line.startswith("lsof "):
            add(line)

    return commands


SHELL_CHARS = ";|&<>`$\n"


def sudolens_argv(command: str) -> Optional[List[str]]:
    """The argv of a suggested ``sudolens ...`` command if it resolves to a real sudolens command, else None.

    Only sudolens commands are ever run from a model's suggestion, and always as an argv (no shell), so the
    command's own approval gate applies. Anything else is shown to the user, never run.
    """
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if len(tokens) < 2 or tokens[0] != "sudolens":
        return None
    argv = tokens[1:]
    if any(set(SHELL_CHARS) & set(t) for t in argv):
        return None
    return argv if resolve_route(argv) is not None else None


def provider_is_local(name: str, base_url: str = "") -> bool:
    """Whether a provider runs on this Mac (nothing leaves it)."""
    if name in {"apfel", "openvino", "local"}:
        return True  # in process or a local command: no network address involved
    if not base_url:
        return name == "ollama"  # the default Ollama address is loopback
    # decided by where it is, not by what it is called
    return (urlparse(base_url).hostname or "") in {"localhost", "127.0.0.1", "::1"}


# ---------------------------------------------------------------------------
# Inference Drivers (Zero External Dependencies)
# ---------------------------------------------------------------------------

def _http_chat_completion(
    provider_name: str,
    base_url: str,
    api_key: str,
    model: str,
    messages: List[Dict[str, str]],
    timeout: int = 60,
    json_mode: bool = False,
) -> str:
    """Standard OpenAI-compatible REST chat completion using built-in urllib."""
    url = f"{base_url.rstrip('/')}/chat/completions"
    payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": 0.1,
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}

    body = json.dumps(payload).encode("utf-8")
    req = Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    if api_key:
        req.add_header("Authorization", f"Bearer {api_key}")

    # Specific headers for OpenRouter
    if "openrouter" in provider_name.lower():
        req.add_header("X-Title", "sudolens")

    try:
        with urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            choices = data.get("choices", [])
            if not choices:
                raise RuntimeError("API returned empty choices list")
            return choices[0].get("message", {}).get("content", "")
    except HTTPError as e:
        error_detail = ""
        try:
            err_body = json.loads(e.read().decode("utf-8"))
            error_detail = err_body.get("error", {}).get("message") or str(err_body)
        except Exception:
            error_detail = str(e)
        raise RuntimeError(f"[{provider_name} HTTP {e.code}] {error_detail}") from e
    except URLError as e:
        raise RuntimeError(f"[{provider_name} Connection Error] {e.reason}") from e


def _ollama_available(base_url: str = "http://localhost:11434") -> bool:
    req = Request(f"{base_url.rstrip('/')}/api/tags", method="GET")
    req.add_header("Accept", "application/json")
    try:
        with urlopen(req, timeout=3) as resp:
            return resp.status == 200
    except Exception:
        return False


def _ollama_model_loaded(model: str, base_url: str = "http://localhost:11434") -> bool:
    req = Request(f"{base_url.rstrip('/')}/api/tags", method="GET")
    req.add_header("Accept", "application/json")
    try:
        with urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            models = data.get("models", [])
            return any(model in m.get("name", "") for m in models)
    except Exception:
        return False


def _ollama_chat(
    messages: List[Dict[str, str]],
    model: str = "qwen2.5-coder:1.5b",
    base_url: str = "http://localhost:11434",
    timeout: int = 60,
    json_mode: bool = False,
) -> str:
    if not _ollama_model_loaded(model, base_url):
        raise RuntimeError(f"Ollama model '{model}' not found. Run: ollama pull {model}")

    body = json.dumps({
        "model": model,
        "messages": messages,
        "stream": False,
        "num_ctx": 2048,
        "options": {"temperature": 0.1},
        **({"format": "json"} if json_mode else {}),
    }).encode("utf-8")

    req = Request(f"{base_url.rstrip('/')}/api/chat", data=body, method="POST")
    req.add_header("Content-Type", "application/json")

    with urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data.get("message", {}).get("content", "")


def _apfel_available() -> bool:
    return shutil.which("apfel") is not None


def _apfel_chat(system_prompt: str, user_prompt: str, timeout: int = 60) -> str:
    result = subprocess.run(
        ["apfel", "-s", system_prompt, user_prompt],
        capture_output=True, text=True, timeout=timeout,
        env={**os.environ, "HOME": os.environ.get("HOME", os.path.expanduser("~"))},
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "apfel failed")
    return result.stdout.strip()


def _openvino_available() -> bool:
    if not OPENVINO_AVAILABLE:
        return False
    try:
        core = Core()
        return len(core.available_devices) > 0
    except Exception:
        return False


def _openvino_list_devices() -> List[str]:
    if not OPENVINO_AVAILABLE:
        return []
    try:
        core = Core()
        return core.available_devices
    except Exception:
        return []


def _openvino_chat(
    messages: List[Dict[str, str]],
    model: str = "qwen2.5-coder-1.5b-openvino",
    timeout: int = 60,
    device: str = "AUTO",
) -> str:
    if not OPENVINO_AVAILABLE:
        raise RuntimeError("OpenVINO not installed. Install with: pip install openvino")
    core = Core()
    available = core.available_devices
    raise NotImplementedError(
        f"OpenVINO requires pre-converted IR models (.xml/.bin). Available devices: {available}"
    )


# ---------------------------------------------------------------------------
# Interactive Provider Configuration (BYOK Experience)
# ---------------------------------------------------------------------------

def provider_inventory() -> Dict[str, Any]:
    """Non-interactive provider listing. Reports where a key comes from, never the key."""
    cfg = load_ai_config()
    configured = cfg.get("providers", {})
    providers = []
    for provider_id, defn in DEFAULT_PROVIDERS.items():
        entry = configured.get(provider_id, {})
        env_key = defn.get("env_key")
        key_source = "config" if entry.get("api_key") else "env" if env_key and os.environ.get(env_key) else None
        providers.append({
            "id": provider_id,
            "name": defn.get("name", provider_id),
            "type": defn.get("type", ""),
            "model": entry.get("model") or defn.get("default_model", ""),
            "configured": provider_id in configured,
            "key_source": key_source,
            "default": cfg.get("default_provider") == provider_id,
        })
    return {"default_provider": cfg.get("default_provider") or None, "providers": providers}


def configure_provider_flow() -> Optional[str]:
    """Interactive guided setup to choose an AI provider and securely store keys."""
    print("\n" + "=" * 60)
    print("  Configure AI Inference Provider (BYOK)")
    print("=" * 60)
    print("Choose an inference provider to power sudolens AI diagnostics:\n")

    menu_items = [
        ("openai", "1. OpenAI              (Official API - gpt-4o-mini, gpt-4o, o3-mini)", ""),
        ("groq", "2. Groq                (Ultra-fast cloud inference - Llama 3.3 70B)", ""),
        ("deepseek", "3. DeepSeek            (DeepSeek-V3 / DeepSeek-R1 reasoning)", ""),
        ("openrouter", "4. OpenRouter          (Multi-model router - Claude 3.5, Gemini, Llama)", ""),
        ("together", "5. Together AI         (Open-source cloud models - Llama 3.3, Mixtral)", ""),
        ("ollama", "6. Ollama              (Local on-device inference - private & offline)", ""),
        ("apfel", "7. Apple Intelligence  (apfel CLI local on-device)", ""),
        ("custom", "8. Custom Endpoint     (Self-hosted / vLLM / LocalAI / OpenAI-compatible)", ""),
    ]

    selected_provider = None
    if cmd_interactive_menu:
        selected_provider = cmd_interactive_menu(menu_items, title="Select AI Provider:")
    else:
        for _value, label, _hint in menu_items:
            print(f"  {label}")
        choice = input("\nEnter choice [1-8]: ").strip()
        mapping = {"1": "openai", "2": "groq", "3": "deepseek", "4": "openrouter", "5": "together", "6": "ollama", "7": "apfel", "8": "custom"}
        selected_provider = mapping.get(choice)

    if not selected_provider:
        print("Setup cancelled.")
        return None

    cfg = load_ai_config()
    defn = DEFAULT_PROVIDERS.get(selected_provider, {})
    provider_type = defn.get("type", "openai_compatible")
    if selected_provider not in LOCAL_PROVIDERS and is_local_only(cfg):
        print("\nCloud providers send redacted data off this Mac and are off by default (local_only).")
        if input("Allow cloud providers? [y/N]: ").strip().lower() != "y":
            print("Setup cancelled. Local providers (Ollama, Apple Intelligence) need no key.")
            return None
        cfg["local_only"] = False

    # Handle Custom Provider endpoint info
    base_url = defn.get("base_url", "")
    if selected_provider == "custom":
        custom_url = input(f"Enter Base URL [{base_url}]: ").strip()
        if custom_url:
            base_url = custom_url

    # Key entry for cloud / BYOK providers
    api_key = ""
    if provider_type == "openai_compatible":
        existing_key = get_resolved_api_key(selected_provider)
        if existing_key:
            masked = existing_key[:8] + "..." + existing_key[-4:] if len(existing_key) > 12 else "***"
            print(f"\n[+] Existing key detected ({masked})")
            keep = input("Keep existing key? [Y/n]: ").strip().lower() != "n"
            if keep:
                api_key = existing_key

        if not api_key:
            env_hint = defn.get("env_key") or f"{selected_provider.upper()}_API_KEY"
            print(f"\nEnter API key for {defn['name']} (input is hidden):")
            try:
                entered = getpass.getpass("API Key: ").strip()
                if entered:
                    api_key = entered
                    # Offer keychain saving
                    save_kc = input("Save key to macOS Keychain for persistent secure access? [Y/n]: ").strip().lower() != "n"
                    if save_kc:
                        if save_keychain_key(selected_provider, api_key):
                            print(f"[✓] Saved {selected_provider} API key to macOS Keychain (service 'sudolens-{selected_provider}').")
                        else:
                            print("[!] Could not write to Keychain; saving key for session.")
            except (EOFError, KeyboardInterrupt):
                print("\nKey entry cancelled.")
                return None

    # Model selection
    default_model = defn.get("default_model", "")
    suggested = defn.get("suggested_models", [])
    selected_model = default_model

    if suggested:
        print(f"\nDefault model: {default_model}")
        print(f"Suggested models: {', '.join(suggested)}")
        chosen_m = input(f"Enter model name [{default_model}]: ").strip()
        if chosen_m:
            selected_model = chosen_m
    elif selected_provider == "custom":
        chosen_m = input(f"Enter model name [{default_model}]: ").strip()
        if chosen_m:
            selected_model = chosen_m

    # Persist config
    if "providers" not in cfg:
        cfg["providers"] = {}
    cfg["default_provider"] = selected_provider
    cfg["providers"][selected_provider] = {
        "base_url": base_url,
        "model": selected_model,
        "type": provider_type,
    }
    save_ai_config(cfg)

    print(f"\n[✓] Successfully configured AI provider: {defn['name']} (Model: {selected_model})")
    return selected_provider


# ---------------------------------------------------------------------------
# AIAnalyzer Class
# ---------------------------------------------------------------------------

class AIAnalyzer:
    """Unified AI diagnostics engine with BYOK provider routing and intelligent fallback."""

    SYSTEM_PROMPT = """You are a macOS terminal diagnostics engineer. Live system data is below.

RULES — follow every rule:
1. Analyze the provided data — never give generic advice
2. Name SPECIFIC PIDs, process names, and memory/cpu numbers from the data
3. Every recommendation MUST include an exact terminal one-liner the user can copy-paste
4. NEVER suggest GUI tools (Activity Monitor, System Settings, etc.) — terminal only
5. At the end, ask the user if they want you to take action (e.g. kill a process, clear cache)
6. If nothing abnormal appears in the data, say so — do not invent problems

When suggesting a command, prefix it with "  $ " so it is easy to identify.

Example format:
  "PID 563 (Google Chrome Helper) is using 2.3GB RAM — that's 40% of your 8GB.
     $ ps -p 563 -o pid,rss,command
     $ kill -9 563
   Want me to run one of these?"""

    def __init__(
        self,
        verbose: bool = False,
        provider: Optional[str] = None,
        llm_model: Optional[str] = None,
        llm_base_url: Optional[str] = None,
        openvino_device: Optional[str] = None,
        local_only: Optional[bool] = None,
    ):
        self.verbose = verbose
        self.cli_provider = provider
        self.cli_model = llm_model
        self.cli_base_url = llm_base_url
        self.openvino_device = openvino_device or os.environ.get("OPENVINO_DEVICE", "AUTO")
        self.local_only = local_only

    def _format_for_llm(self, data: Any) -> str:
        if isinstance(data, str):
            return mask_sensitive(data)
        elif isinstance(data, dict):
            return mask_sensitive(json.dumps(data, indent=2))
        elif isinstance(data, list):
            return mask_sensitive("\n".join(str(item) for item in data))
        return str(data)

    def _resolve_active_provider(self) -> Tuple[str, str, str, str]:
        """Resolve (provider_name, base_url, model, api_key)."""
        cfg = load_ai_config()

        # 1. CLI or ENV override
        target_name = (
            self.cli_provider
            or os.environ.get("SUDOLENS_LLM_PROVIDER")
            or cfg.get("default_provider")
        )

        # 2. If nothing configured, check if an existing keychain key or local tool exists
        # Local providers come first. A cloud key found in the environment or keychain is
        # only used when local_only is off.
        if not target_name:
            if _ollama_available():
                target_name = "ollama"
            elif _apfel_available():
                target_name = "apfel"

        if not target_name and not is_local_only(cfg, self.local_only):
            for p in ["openai", "groq", "deepseek", "openrouter", "together"]:
                if get_resolved_api_key(p):
                    target_name = p
                    break

        # 3. If still nothing configured and running interactively, launch setup flow
        if not target_name:
            if sys.stdin.isatty():
                selected = configure_provider_flow()
                if selected:
                    target_name = selected
                    cfg = load_ai_config()
            if not target_name:
                target_name = "apfel" if _apfel_available() else "openai"

        require_allowed(target_name, cfg, self.local_only)

        defn = DEFAULT_PROVIDERS.get(target_name, DEFAULT_PROVIDERS["openai"])
        p_cfg = cfg.get("providers", {}).get(target_name, {})

        base_url = self.cli_base_url or p_cfg.get("base_url") or defn.get("base_url", "")
        model = self.cli_model or p_cfg.get("model") or defn.get("default_model", "")
        api_key = get_resolved_api_key(target_name) or ""

        return target_name, base_url, model, api_key

    def _chat(self, system_prompt: str, user_prompt: str, json_mode: bool = False) -> str:
        """Executes chat completion with transparent diagnostics and intelligent fallback."""
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        target_name, base_url, model, api_key = self._resolve_active_provider()
        defn = DEFAULT_PROVIDERS.get(target_name, {})
        p_type = defn.get("type", "openai_compatible")

        # Try Primary Provider
        try:
            if p_type == "openai_compatible":
                if not api_key and target_name != "custom":
                    # Prompt for key if missing
                    print(f"\n[!] API Key required for provider '{defn.get('name', target_name)}'.")
                    if sys.stdin.isatty():
                        entered = getpass.getpass("Enter API key: ").strip()
                        if entered:
                            api_key = entered
                            if input("Save to Keychain? [Y/n]: ").strip().lower() != "n":
                                save_keychain_key(target_name, api_key)
                    if not api_key:
                        raise RuntimeError(f"Missing API key for {target_name}. Set {defn.get('env_key')} or run 'sudolens tools configure provider'")

                with _spinner(f"{defn.get('name', target_name)} ({model})"):
                    return _http_chat_completion(
                        provider_name=target_name,
                        base_url=base_url,
                        api_key=api_key,
                        model=model,
                        messages=messages,
                        json_mode=json_mode,
                    )

            elif p_type == "ollama":
                with _spinner(f"Ollama ({model})"):
                    return _ollama_chat(messages, model=model, base_url=base_url, json_mode=json_mode)

            elif p_type == "apfel":
                with _spinner("Apple Intelligence (apfel)"):
                    return _apfel_chat(system_prompt, user_prompt)

            elif p_type == "openvino":
                with _spinner(f"OpenVINO ({self.openvino_device})"):
                    return _openvino_chat(messages, model=model, device=self.openvino_device)

        except Exception as primary_error:
            # Report the exact error reason from primary provider
            print(f"\n[-] {defn.get('name', target_name)} failed: {primary_error}", file=sys.stderr)

            # Check if local fallback is available
            fallback_options = []
            if target_name != "apfel" and _apfel_available():
                fallback_options.append("apfel")
            if target_name != "ollama" and _ollama_available():
                fallback_options.append("ollama")

            if fallback_options:
                fallback_name = fallback_options[0]
                print(f"[!] Notice: Falling back to local on-device AI ('{fallback_name}') ...", file=sys.stderr)
                try:
                    if fallback_name == "apfel":
                        with _spinner("Apple Intelligence (apfel fallback)"):
                            return _apfel_chat(system_prompt, user_prompt)
                    elif fallback_name == "ollama":
                        with _spinner("Ollama (fallback)"):
                            return _ollama_chat(messages, model="qwen2.5-coder:1.5b", json_mode=json_mode)
                except Exception as fb_err:
                    print(f"[-] Fallback provider '{fallback_name}' also failed: {fb_err}", file=sys.stderr)

            raise RuntimeError(
                f"Primary provider '{target_name}' failed ({primary_error}).\n"
                "Run 'sudolens tools configure provider' to update your API key or select a different provider."
            ) from primary_error

    def ask(self, prompt: str, data: Optional[Any] = None, json_output: bool = False) -> Optional[str]:
        """Ask the AI a question, optionally with data context."""
        full_prompt = prompt
        if data:
            formatted_data = self._format_for_llm(data)
            full_prompt = f"{prompt}\n\nContext data:\n```\n{formatted_data}\n```"

        if self.verbose:
            print(f"Querying AI with: {prompt[:100]}...")

        try:
            output = self._chat(self.SYSTEM_PROMPT, full_prompt)
        except RuntimeError as e:
            print(f"\nError: {e}", file=sys.stderr)
            return None

        if output and output.strip():
            if json_output:
                print(json.dumps({"response": output.strip()}, indent=2))
            else:
                if RICH_AVAILABLE and console:
                    console.print(Panel(
                        output.strip(),
                        title="AI Analysis",
                        border_style="green"
                    ))
                else:
                    print("\n" + "=" * 60)
                    print("AI Analysis:")
                    print("=" * 60)
                    print(output.strip())

            # Offer to run suggested sudolens commands (never anything else, never through a shell)
            if not json_output and sys.stdin.isatty():
                suggested = _extract_commands(output)
                runnable = [(c, sudolens_argv(c)) for c in suggested]
                others = [c for c, argv in runnable if argv is None]
                if others:
                    print("\n  Suggested, not run from here (copy it yourself if you want it):")
                    for cmd in others:
                        print(f"    $ {cmd}")
                runnable = [(c, argv) for c, argv in runnable if argv is not None]
                if runnable:
                    print()
                    items = [(c, c[:200] + ("..." if len(c) > 200 else ""), None) for c, _ in runnable]
                    selected = interactive_select(items, title="Select sudolens commands to run", multi=True)
                    if selected:
                        by_text = dict(runnable)
                        print("\n Executing command(s):")
                        for cmd in selected:
                            print(f"\n  $ {cmd}")
                            try:
                                r = subprocess.run(
                                    [sys.executable, "-m", "sudolens.main", *by_text[cmd]],
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
                                    **sudolens_child_kwargs())
                                if r.stdout:
                                    for line in r.stdout.rstrip().splitlines():
                                        print(f"  {line}")
                                if r.stderr:
                                    for line in r.stderr.rstrip().splitlines():
                                        print(f"  \033[90m{line}\033[0m", file=sys.stderr)
                                if r.returncode != 0:
                                    print(f"  \033[90m[exit code: {r.returncode}]\033[0m")
                            except subprocess.TimeoutExpired:
                                print(f"  \033[90m[timed out after 60s]\033[0m")
                            except Exception as e:
                                print(f"  error: {e}")
                    else:
                        print("  (no commands selected)")

            return output.strip()
        else:
            print("Error: AI returned empty response", file=sys.stderr)
            return None

    DEFAULT_WATCH_MODULES = ("network.list.connections", "system.list.autoruns", "forensics.list.recent-files")

    def watch(
        self,
        interval: int = 60,
        modules: Optional[List[str]] = None,
        iterations: Optional[int] = None,
        json_output: bool = False,
        emit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> int:
        """Run sudolens commands on an interval and ask the model to review what they return.

        ``modules`` are dotted sudolens command paths (``network.list.connections``). With
        ``json_output`` each step is one JSON line (an AIEvent); otherwise a
        readable log. ``iterations`` bounds the loop (default: until Ctrl+C).
        Commands run with no stdin, so nothing can prompt.
        """
        import time

        modules = list(modules or self.DEFAULT_WATCH_MODULES)
        from sudolens.workflows import classify_step

        for module_cmd in modules:
            if resolve_route(module_cmd.split(".")) is None:
                print(f"Error: '{module_cmd}' is not an sudolens command (use dotted paths such as network.list.connections)", file=sys.stderr)
                return 2
            if classify_step(module_cmd.split("."))["needs_approval"]:
                print(f"Error: '{module_cmd}' is not a plain read; watch runs unattended and only runs reads", file=sys.stderr)
                return 2

        def out(event: Dict[str, Any]) -> None:
            event["at"] = datetime.datetime.now().isoformat(timespec="seconds")
            if emit:
                emit(event)
            elif json_output:
                print(json.dumps(event, sort_keys=True), flush=True)
            else:
                print(f"[{event['event']}] {event.get('module', '')} {event.get('text', '')}".rstrip(), flush=True)

        out({"event": "started", "interval": interval, "modules": modules, "iteration": 0})
        iteration = 0
        try:
            while iterations is None or iteration < iterations:
                iteration += 1
                results = []
                for module_cmd in modules:
                    success, output = self._run_cmd(
                        [sys.executable, "-m", "sudolens.main", *module_cmd.split(".")])
                    out({"event": "snapshot", "iteration": iteration, "module": module_cmd,
                         "ok": success, "text": f"{len(output.splitlines())} lines" if success else output.strip()[:200]})
                    if success:
                        results.append({"module": module_cmd, "output": output.strip()})
                if results:
                    combined = "\n".join(f"=== {r['module']} ===\n{r['output']}" for r in results)
                    try:
                        answer = self._chat(
                            self.SYSTEM_PROMPT,
                            "Review this system data and identify any security concerns. For each issue, "
                            "suggest: block, investigate, or ignore.\n\nContext data:\n```\n"
                            f"{self._format_for_llm(combined)}\n```")
                        out({"event": "analysis", "iteration": iteration, "ok": True, "text": (answer or "").strip()})
                    except RuntimeError as exc:
                        out({"event": "error", "iteration": iteration, "ok": False, "text": str(exc)})
                if iterations is not None and iteration >= iterations:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            pass
        out({"event": "stopped", "iteration": iteration})
        return 0

    interactive_watch = watch

    def _run_cmd(self, cmd: List[str], timeout: int = 60) -> tuple[bool, str]:
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                **sudolens_child_kwargs({"HOME": os.environ.get("HOME", str(Path.home()))})
            )
            return result.returncode == 0, result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return False, "Command timed out"
        except Exception as e:
            return False, str(e)


# ---------------------------------------------------------------------------
# Interactive Menu & CLI
# ---------------------------------------------------------------------------

def interactive_menu(analyzer: AIAnalyzer, json_output: bool = False):
    cfg = load_ai_config()
    cur_p = cfg.get("default_provider", "auto-detect")
    cur_m = cfg.get("providers", {}).get(cur_p, {}).get("model", "")

    while True:
        action = cmd_interactive_menu([
            {"name": "💬  Ask a question", "value": "ask"},
            {"name": "⚙️   Configure AI Provider & Keys (BYOK)", "value": "configure"},
            {"name": "👀  Watch mode (periodic scan + AI analysis)", "value": "watch"},
            {"name": "⚡  List OpenVINO / USB devices", "value": "devices"},
            {"name": "❌  Exit", "value": "exit"},
        ], title=f"=== macOS Privacy AI Diagnostics (Active: {cur_p} {cur_m}) ===")

        if not action or action == "exit":
            break

        if action == "ask":
            q = input("\nEnter your question: ").strip()
            if q:
                analyzer.ask(q, json_output=json_output)
        elif action == "configure":
            configure_provider_flow()
            cfg = load_ai_config()
            cur_p = cfg.get("default_provider", "auto-detect")
            cur_m = cfg.get("providers", {}).get(cur_p, {}).get("model", "")
        elif action == "watch":
            analyzer.watch()
        elif action == "devices":
            devs = _openvino_list_devices()
            print(f"\nOpenVINO Devices: {devs if devs else 'none'}")

        pause_for_enter()


def resolve_route(tokens: List[str]):
    from sudolens.routing import resolve
    return resolve(tokens)


EVIDENCE_PROVIDERS = ("auto", "local", "ollama", "apfel", "openai")
LIVE_CONTEXT_LINES = 20


def collect_live_context(prompt: str) -> str:
    """Live diagnostics attached to a question: load, top processes, memory, swap, disk, thermal.

    Network questions also get established and listening sockets. Commands run
    as argv lists (no shell). This text goes to the chosen provider, so it is
    only attached when the user asks a question and can be turned off with
    ``--no-context``.
    """
    def run(cmd: List[str], keep: Optional[int] = None, timeout: int = 10) -> str:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        if r.returncode != 0:
            return ""
        lines = r.stdout.strip().splitlines()
        return "\n".join(lines[:keep] if keep else lines)

    parts = []
    for title, cmd, keep in (
        ("Uptime & Load", ["uptime"], None),
        ("Top CPU Processes", ["ps", "axo", "pid,pcpu,pmem,comm", "-r"], LIVE_CONTEXT_LINES),
        ("Top Memory Processes", ["ps", "axo", "pid,pcpu,pmem,comm", "-m"], LIVE_CONTEXT_LINES),
        ("Memory Pressure", ["vm_stat"], LIVE_CONTEXT_LINES),
        ("Swap", ["sysctl", "vm.swapusage"], None),
        ("Disk Usage", ["df", "-h", "/"], None),
        ("Thermal State", ["pmset", "-g", "therm"], None),
    ):
        text = run(cmd, keep)
        if text:
            parts.append(f"### {title}\n{text}")

    network_keywords = ("network", "connection", "port", "listen", "outbound", "inbound", "traffic",
                        "firewall", "slow", "freez", "hang", "lag", "bandwidth", "internet", "wifi")
    if any(word in prompt.lower() for word in network_keywords):
        from sudolens.network import NetworkMonitor

        monitor = NetworkMonitor()
        established = monitor.collect_established()[0]
        listening = monitor.collect_listening()[0]
        lines = ["### Established Connections (first 50)"]
        lines += [f"  {c.get('local') or '*'} -> {c.get('remote') or ''} | {c.get('process') or ''}"
                  for c in established[:50]] or ["  None"]
        lines += ["", "### Listening Ports (first 30)"]
        lines += [f"  {c.get('local') or '*:?'} | {c.get('process') or ''}" for c in listening[:30]] or ["  None"]
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def evidence_reasoning(facts: Optional[str], findings: Optional[str], plan: Optional[str], provider: str) -> Dict[str, Any]:
    """The former ``reason``: model or offline-heuristic reasoning over facts, findings and a plan."""
    from sudolens.llm import analyze, _load_json

    result = analyze(facts=_load_json(facts, {}), findings=_load_json(findings, []),
                     plan=_load_json(plan, {}), provider_name=provider)
    return {"response": str(result.get("summary", "")), **result}


def provider_test(provider_id: str) -> Dict[str, Any]:
    """Whether a provider could answer, without sending any question or showing a key.

    Local providers are probed on this Mac. A hosted provider only reports whether a key
    is available; nothing is sent to it.
    """
    definition = DEFAULT_PROVIDERS.get(provider_id)
    if definition is None:
        raise ValueError(f"Unknown AI provider: {provider_id}")
    inventory = {p["id"]: p for p in provider_inventory()["providers"]}
    row = dict(inventory[provider_id])
    kind = definition.get("type", "openai_compatible")
    if kind == "ollama":
        available, detail = _ollama_available(definition.get("base_url", "http://localhost:11434")), "Ollama server on this Mac"
    elif kind == "apfel":
        available, detail = _apfel_available(), "apfel command on this Mac"
    elif kind == "openvino":
        available, detail = _openvino_available(), "OpenVINO runtime on this Mac"
    else:
        key = get_resolved_api_key(provider_id)
        available = bool(key)
        detail = "API key found (value not shown)" if key else "an API key; run 'providers configure'"
    row.update({"available": bool(available), "detail": detail if available else f"not available: {detail}"})
    return row


def _build_parser() -> argparse.ArgumentParser:
    provider_choices = list(DEFAULT_PROVIDERS.keys())
    parser = argparse.ArgumentParser(
        prog="sudolens tools",
        description="sudolens AI: ask, watch and provider setup.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudolens tools ask "what processes are using high memory?"
  sudolens tools ask --evidence --facts facts.json --findings findings.json
  sudolens tools list providers
  printf '%s' "$KEY" | sudolens tools configure provider --provider openai --api-key-stdin --save-keychain
""",
    )
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--sort", help="Sort not applicable for AI commands")
    sub = parser.add_subparsers(dest="action")

    def model_args(p: argparse.ArgumentParser, choices=None) -> argparse.ArgumentParser:
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
        p.add_argument("--model", help="LLM model name")
        p.add_argument("--provider", choices=choices or provider_choices, help="Force a specific LLM provider")
        p.add_argument("--openvino-device", help="OpenVINO device to use (AUTO, CPU, GPU, NPU, USB)")
        return p

    ask = model_args(sub.add_parser("ask", help="Ask a question, or reason over saved evidence"),
                     provider_choices + ["auto", "local"])
    ask.add_argument("prompt", nargs="*", help="The question")
    ask.add_argument("--text", help="The question (alternative to the positional)")
    ask.add_argument("--data", help="File to attach as data context")
    ask.add_argument("--context", action="store_true", default=None,
                     help="Attach live system diagnostics (masked); on by default only for a provider on this Mac")
    ask.add_argument("--no-context", dest="context", action="store_false", help="Do not attach live system diagnostics")
    ask.add_argument("--evidence", action="store_true", help="Reason over --facts/--findings/--plan files (no question)")
    ask.add_argument("--facts", help="Facts JSON file (with --evidence)")
    ask.add_argument("--findings", help="Findings JSON file (with --evidence)")
    ask.add_argument("--plan", help="Remediation plan JSON file (with --evidence)")
    ask.add_argument("--output", help="Write the evidence reasoning to a file (with --evidence)")

    watch = model_args(sub.add_parser("watch", help="Run commands on an interval and have the model review them"))
    watch.add_argument("--interval", type=int, default=60)
    watch.add_argument("--modules", nargs="+", help="Dotted sudolens commands, e.g. network.list.connections")
    watch.add_argument("--iterations", type=int, help="Stop after this many rounds")

    devices = sub.add_parser("devices", help="List local OpenVINO inference devices")
    devices.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    psub = sub
    plist = psub.add_parser("list", help="Providers, models and where each key comes from")
    plist.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    pconf = psub.add_parser("configure", help="Set the default provider; a key is read from stdin only")
    pconf.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    pconf.add_argument("--provider", choices=provider_choices, help="Provider to configure")
    pconf.add_argument("--model", help="LLM model name")
    pconf.add_argument("--base-url", help="Base URL for a custom OpenAI-compatible provider")
    pconf.add_argument("--api-key-stdin", action="store_true", help="Read an API key from stdin; never from argv")
    pconf.add_argument("--save-keychain", action="store_true", help="Save the stdin API key to macOS Keychain")
    pconf.add_argument("--allow-cloud", action="store_true", help="Turn local_only off so a cloud provider can be used")
    ptest = psub.add_parser("test", help="Check that a provider could answer (sends no question)")
    ptest.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    ptest.add_argument("--provider", choices=provider_choices, required=True)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    setup_completion(parser)
    args = parser.parse_args(argv)

    if args.action in ("list", "configure", "test"):
        if args.action == "list":
            inventory = provider_inventory()
            if args.json or not sys.stdin.isatty():
                print(json.dumps(inventory, indent=2))
            else:
                for row in inventory["providers"]:
                    mark = "*" if row["default"] else " "
                    print(f" {mark} {row['id']:<11} {row['model'] or '-':<28} key: {row['key_source'] or 'none'}")
            return 0
        if args.action == "test":
            try:
                row = provider_test(args.provider)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(row, indent=2) if args.json else f"{row['id']}: {row['detail']}")
            return 0 if row["available"] else 1
        # configure: a key arrives on stdin only, never in argv
        if args.api_key_stdin:
            api_key = sys.stdin.read().strip() or None
            try:
                if not args.provider:
                    raise ValueError("--provider is required for non-interactive configuration")
                result = configure_provider_noninteractive(
                    args.provider, model=args.model, base_url=args.base_url,
                    api_key=api_key, save_to_keychain=args.save_keychain,
                    allow_cloud=args.allow_cloud)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            finally:
                api_key = None
            print(json.dumps(result) if args.json else result["message"])
            return 0
        if args.provider and not sys.stdin.isatty():
            try:
                result = configure_provider_noninteractive(
                    args.provider, model=args.model, base_url=args.base_url, allow_cloud=args.allow_cloud)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(result) if args.json else result["message"])
            return 0
        if not sys.stdin.isatty():
            print("Error: 'configure' needs --provider (and --api-key-stdin for a new key) outside a terminal.", file=sys.stderr)
            return 2
        configure_provider_flow()
        return 0

    evidence_mode = args.action == "ask" and getattr(args, "evidence", False)
    analyzer = AIAnalyzer(
        verbose=args.verbose,
        provider=None if evidence_mode else getattr(args, "provider", None),
        llm_model=getattr(args, "model", None),
        openvino_device=getattr(args, "openvino_device", None),
    )

    if not args.action:
        if sys.stdin.isatty():
            interactive_menu(analyzer, args.json)
            return 0
        parser.print_help()
        return 2

    if args.action == "ask":
        if evidence_mode:
            if not (args.facts or args.findings or args.plan):
                print("Error: --evidence needs --facts, --findings or --plan", file=sys.stderr)
                return 2
            provider = args.provider or "auto"
            if provider not in EVIDENCE_PROVIDERS:
                print(f"Error: --evidence supports --provider {', '.join(EVIDENCE_PROVIDERS)}", file=sys.stderr)
                return 2
            try:
                result = evidence_reasoning(args.facts, args.findings, args.plan, provider)
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"ai ask --evidence: {exc}", file=sys.stderr)
                return 1
            rendered = json.dumps(result, indent=2, sort_keys=True, default=str)
            if args.output:
                from sudolens.safe_io import write_private_file

                write_private_file(args.output, rendered + "\n")
            if args.json or not args.output:
                print(rendered if args.json else result["response"])
            return 0
        prompt = " ".join(args.prompt) or args.text or ""
        if not prompt and sys.stdin.isatty():
            prompt = input("Your question: ").strip()
        if not prompt:
            print("Error: prompt required", file=sys.stderr)
            return 1
        data = None
        if args.data:
            with open(args.data) as f:
                data = f.read()
        try:
            provider_name, provider_url, _model, _key = analyzer._resolve_active_provider()
        except RuntimeError:
            provider_name, provider_url = "", ""
        local = provider_is_local(provider_name, provider_url)
        attach = args.context if args.context is not None else local
        if attach:
            context = collect_live_context(prompt)
            if context:
                from sudolens.network import mask_sensitive as mask_network

                prompt = f"{prompt}\n\n## Live System Diagnostics\n\n{mask_network(context)}"
                print(f"ai ask: sending live diagnostics (load, processes, memory, disk"
                      f"{', connections' if 'Established Connections' in context else ''}; IPs and secrets masked) "
                      f"to {provider_name or 'the provider'}", file=sys.stderr)
        if args.data:
            print(f"ai ask: sending the contents of {args.data} to {provider_name or 'the provider'}", file=sys.stderr)
        return 0 if analyzer.ask(prompt, data=data, json_output=args.json) is not None else 1

    if args.action == "watch":
        return analyzer.watch(interval=args.interval, modules=args.modules,
                              iterations=args.iterations, json_output=args.json)

    if args.action == "devices":
        devices = _openvino_list_devices()
        if args.json:
            print(json.dumps({"openvino_available": OPENVINO_AVAILABLE, "devices": list(devices)}))
        else:
            print(f"\nAvailable OpenVINO devices: {devices if devices else 'none detected'}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
