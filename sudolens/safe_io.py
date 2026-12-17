"""Write a file the way sudolens should: never through a symlink, atomically, private by default."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Union


def write_private_file(path: Union[str, "os.PathLike[str]"], data: Union[str, bytes], mode: int = 0o600) -> Path:
    """Replace ``path`` with ``data`` atomically, refusing a symlink at the destination.

    The data goes to an exclusively created temp file (O_EXCL, never followed) in the same folder, is
    set to ``mode``, then ``os.replace``d over the target, so a reader never sees half a file and an
    existing file elsewhere is never written through a link. Raises OSError if the target is a symlink
    or a directory.
    """
    target = Path(path)
    if target.is_symlink():
        raise OSError(f"{target} is a symlink; refusing to write through it")
    if target.is_dir():
        raise OSError(f"{target} is a directory")
    payload = data.encode("utf-8") if isinstance(data, str) else data
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def sudolens_child_env(extra=None):
    """Environment for running sudolens itself: no inherited import path or startup hooks, no cwd on sys.path."""
    env = {k: v for k, v in os.environ.items()
           if k not in {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT"}}
    # `-m` puts the working directory first on sys.path, so the caller pins cwd to PACKAGE_ROOT (safe path
    # mode would drop that entry and lose `src` itself).
    env["PYTHONNOUSERSITE"] = "1"
    env.update(extra or {})
    return env


def sudolens_child_kwargs(extra_env=None):
    """``cwd`` and ``env`` for a subprocess that runs ``python -m sudolens.main``: always from the package root."""
    return {"cwd": str(PACKAGE_ROOT), "env": sudolens_child_env(extra_env)}
