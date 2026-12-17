"""Read-only checks for project direnv and dotenv configuration."""

import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from sudolens.schema import canonicalize_checks


_DOTENV_ASSIGNMENT = re.compile(r"^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*[=:]")
_DOTENV_REFERENCE = re.compile(
    r"^\s*dotenv(?:_if_exists)?\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s#]+))"
)


def _project_root(start: Optional[Path] = None) -> Path:
    """Return the nearest repository root, or the starting directory."""
    current = (start or Path.cwd()).expanduser().resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    return current


def _dotenv_paths(root: Path, envrc: Path) -> List[Path]:
    """Find conventional dotenv files and literal files loaded by .envrc.

    Dynamic shell expressions are deliberately not evaluated. Only files in
    the project root are inspected, even if .envrc references an external path.
    """
    paths = {root / ".env", root / ".env.local"}
    resolved_envrc = envrc.resolve()
    if resolved_envrc != root and root not in resolved_envrc.parents:
        lines = []
    else:
        try:
            lines = envrc.read_text(encoding="utf-8-sig").splitlines()
        except (OSError, UnicodeError):
            lines = []

    for line in lines:
        match = _DOTENV_REFERENCE.match(line)
        if not match:
            continue
        value = next((part for part in match.groups() if part is not None), "")
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        paths.add(candidate)

    in_project = []
    for path in paths:
        resolved = path.resolve()
        if resolved != root and root in resolved.parents and resolved.is_file():
            in_project.append(path)
    return sorted(in_project)


def _dotenv_errors(path: Path, root: Path) -> List[str]:
    errors: List[str] = []
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as exc:
        return [f"{path.relative_to(root)}: unable to read file ({type(exc).__name__})"]

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _DOTENV_ASSIGNMENT.match(line):
            continue
        reason = (
            "YAML list item is not a dotenv assignment"
            if line.startswith("-")
            else "expected KEY=VALUE assignment"
        )
        errors.append(f"{path.relative_to(root)}:{line_number}: {reason}")

    # Ask direnv's own dotenv parser to validate quoting, escapes, expansion,
    # and other grammar details. This command only parses and prints a shell
    # representation; the output is captured and never evaluated or displayed.
    direnv = shutil.which("direnv")
    if direnv and not errors:
        try:
            result = subprocess.run(
                [direnv, "dotenv", "bash", str(path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if result.returncode:
                errors.append(f"{path.relative_to(root)}: direnv dotenv parser rejected file")
        except subprocess.TimeoutExpired:
            errors.append(f"{path.relative_to(root)}: direnv dotenv parser timed out")
        except OSError as exc:
            errors.append(
                f"{path.relative_to(root)}: direnv dotenv parser failed ({type(exc).__name__})"
            )
    return errors


def collect_environment_checks(start: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Validate project .envrc syntax and dotenv assignment structure.

    Values are never included in findings. The check is live and can be used
    independently by `sudolens tools check environment` as well as by the persisted scan collector.
    """
    root = _project_root(start)
    envrc = root / ".envrc"
    resolved_envrc = envrc.resolve()
    envrc_in_project = resolved_envrc == root or root in resolved_envrc.parents
    files = _dotenv_paths(root, envrc)
    inspected = bool(files or (envrc_in_project and envrc.is_file()))
    errors: List[str] = []

    for path in files:
        errors.extend(_dotenv_errors(path, root))

    if envrc_in_project and envrc.is_file():
        if not shutil.which("bash"):
            shell_detail = ".envrc syntax check skipped because bash is unavailable"
        else:
            try:
                result = subprocess.run(
                    ["bash", "-n", str(envrc)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if result.returncode:
                    errors.append(".envrc: bash syntax check failed")
                shell_detail = ".envrc passed bash syntax check" if result.returncode == 0 else ""
            except subprocess.TimeoutExpired:
                errors.append(".envrc: bash syntax check timed out")
                shell_detail = ""
            except OSError as exc:
                errors.append(f".envrc: bash syntax check failed ({type(exc).__name__})")
                shell_detail = ""
    else:
        shell_detail = ""

    if not inspected:
        status = "n/a"
        detail = f"No .envrc or dotenv files found in {root}"
    elif errors:
        status = "medium"
        detail = "; ".join(errors)
    else:
        status = "ok"
        validated = [path.relative_to(root).as_posix() for path in files]
        description = f"Validated dotenv syntax in {len(files)} file(s)"
        if validated:
            description += f" ({', '.join(validated)})"
        if shell_detail:
            description += f"; {shell_detail}"
        detail = description

    check = {
        "domain": "environment",
        "name": "project_environment_syntax",
        "status": status,
        "title": "Project environment configuration",
        "detail": detail,
        "fixable": False,
        "fix_cmd": "",
    }
    now = datetime.now().isoformat(timespec="seconds")
    return canonicalize_checks(
        [check], collector="environment.config", args=list(sys.argv), timestamp=now
    )
