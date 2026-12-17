#!/usr/bin/env python3
"""Clean-machine install test: build sdist + wheel, install ONLY the wheel into a fresh virtualenv, smoke it.

    .venv/bin/python scripts/check_install.py [--python 3.10] [--offline] [--keep] [--json]

Steps (each reported, exit 1 if any fails):
  1. build sdist and wheel from the tracked files (``uv build``, else ``python -m build``);
  2. check the artifacts: version agrees with ``sudolens/main.py``, no unrelated or host data in the sdist,
     every runtime file and manifest TOML in the wheel (``check_release_artifact.py --wheel``);
  3. create a fresh venv with the minimum supported Python (``uv venv --python 3.10``; if that interpreter
     is unavailable, the current interpreter is used and the report says so) and install the wheel only;
  4. from a temporary working directory (so the source tree cannot shadow the install) with a temporary HOME
     and ``SUDOLENS_HOME``: ``sudolens --version``, ``sudolens --help`` and one read-only command per domain with stdin closed.

Nothing privileged or state-changing runs. Slow (build plus dependency install, usually 1-2 minutes) and needs
the network for dependencies unless they are cached (``--offline``), so it is not part of ``check_all.py --fast``;
run it through ``check_all.py --install`` or directly before a release.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
DOMAINS = ("security", "privacy", "system", "network", "identity", "forensics", "tools")
CONSOLE_SCRIPTS = ("sudolens",)
# argv after `sudolens --json`, accepted exit codes. system check exits 1 for warnings or unavailable sources.
SMOKE = [
    ("security", ["security", "show", "status"], {0}),
    ("privacy", ["privacy", "check", "settings"], {0}),
    ("system", ["system", "check"], {0, 1}),
    ("network", ["network", "list", "ports"], {0}),
    ("identity", ["identity", "list", "users"], {0}),
    ("forensics", ["forensics", "list", "artifacts", "{ARTIFACT_DIR}"], {0}),
    ("tools", ["tools", "check", "environment"], {0}),
]
FORBIDDEN_SDIST_PREFIXES = ("apps/", "frigate-setup/", ".env", "tests/fixtures/cli/live/", ".claude/", ".venv/")
MANIFEST_PROBE = (
    "import json, sudolens, sudolens.tui_manifest as m;"
    "from pathlib import Path;"
    "c=m.load_commands(); p=m.load_pages(); m.load_components(); m.load_templates(); m.load_labels();"
    "print(json.dumps({'file': sudolens.__file__, 'commands': len(c), 'pages': len(p)}))"
)


class Report:
    def __init__(self) -> None:
        self.steps: List[Dict[str, Any]] = []

    def add(self, name: str, ok: bool, detail: str = "", **extra: Any) -> bool:
        self.steps.append({"step": name, "ok": ok, "detail": detail, **extra})
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f": {detail}" if detail else ""), file=sys.stderr)
        return ok

    @property
    def ok(self) -> bool:
        return all(s["ok"] for s in self.steps)


def run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def source_version() -> str:
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', (REPO / "sudolens" / "main.py").read_text(), re.M)
    if not match:
        raise SystemExit("cannot read __version__ from sudolens/main.py")
    return match.group(1)


def stage_sources(dest: Path) -> int:
    """Copy tracked plus new-but-not-ignored files: what a clean clone would build from."""
    listing = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=REPO)
    count = 0
    if listing.returncode != 0:
        raise SystemExit("git ls-files failed; run this from a git checkout")
    for rel in filter(None, listing.stdout.split("\0")):
        src = REPO / rel
        if not src.is_file() or src.is_symlink():
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        count += 1
    return count


def build(stage: Path, out: Path, offline: bool) -> Optional[str]:
    """Build sdist and wheel; return an error string or None."""
    if shutil.which("uv"):
        cmd = ["uv", "build", "--out-dir", str(out), str(stage)]
        if offline:
            cmd.insert(2, "--offline")
    else:
        cmd = [sys.executable, "-m", "build", "--outdir", str(out), str(stage)]
    proc = run(cmd)
    if proc.returncode != 0:
        return (proc.stdout + proc.stderr)[-800:]
    return None


def make_venv(venv: Path, python: str) -> Dict[str, str]:
    """Create the venv; returns {'python': version, 'note': ...}."""
    note = ""
    if shutil.which("uv"):
        proc = run(["uv", "venv", "--python", python, str(venv)])
        if proc.returncode != 0:
            note = f"Python {python} unavailable through uv; used the current interpreter"
            proc = run(["uv", "venv", "--python", sys.executable, str(venv)])
    else:
        note = f"uv not found; used the current interpreter instead of Python {python}"
        proc = run([sys.executable, "-m", "venv", str(venv)])
    if proc.returncode != 0:
        raise RuntimeError((proc.stdout + proc.stderr)[-500:])
    version = run([str(venv / "bin" / "python"), "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"]).stdout.strip()
    return {"python": version, "note": note}


def install_wheel(venv: Path, wheel: Path, offline: bool) -> Optional[str]:
    if shutil.which("uv"):
        cmd = ["uv", "pip", "install", "--python", str(venv / "bin" / "python"), str(wheel)]
        if offline:
            cmd.insert(3, "--offline")
    else:
        cmd = [str(venv / "bin" / "python"), "-m", "pip", "install", "--quiet", str(wheel)]
    proc = run(cmd)
    return None if proc.returncode == 0 else (proc.stdout + proc.stderr)[-800:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--python", default="3.10", help="minimum supported Python for the venv (default 3.10)")
    parser.add_argument("--offline", action="store_true", help="build and install without network access (needs a warm cache)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary folder and print its path")
    parser.add_argument("--json", action="store_true", help="print the report as JSON on stdout")
    args = parser.parse_args()

    report = Report()
    version = source_version()
    tmp = Path(tempfile.mkdtemp(prefix="sudolens-install-"))
    try:
        stage, dist, venv, home, work = (tmp / n for n in ("src_copy", "dist", "venv", "home", "work"))
        for folder in (stage, dist, home, work):
            folder.mkdir()

        count = stage_sources(stage)
        error = build(stage, dist, args.offline)
        if not report.add("build sdist and wheel", error is None, error or f"{count} files staged"):
            return finish(report, args, tmp)
        wheels, sdists = sorted(dist.glob("*.whl")), sorted(dist.glob("*.tar.gz"))
        if not report.add("artifacts present", len(wheels) == 1 and len(sdists) == 1,
                          f"{[p.name for p in wheels + sdists]}"):
            return finish(report, args, tmp)
        wheel, sdist = wheels[0], sdists[0]
        report.add("artifact version matches sudolens/main.py", wheel.name.split("-")[1] == version and version in sdist.name,
                   f"source {version}, wheel {wheel.name}")

        with tarfile.open(sdist) as tar:
            members = [m.name.split("/", 1)[1] for m in tar.getmembers() if "/" in m.name]
        bad = sorted({m for m in members if m.startswith(FORBIDDEN_SDIST_PREFIXES)})
        report.add("sdist has no unrelated or host data", not bad, ", ".join(bad[:5]) or f"{len(members)} entries")
        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            meta = next((n for n in names if n.endswith(".dist-info/METADATA")), "")
            meta_text = zf.read(meta).decode() if meta else ""
        report.add("wheel metadata version", f"\nVersion: {version}\n" in "\n" + meta_text + "\n" or f"Version: {version}" in meta_text)
        report.add("wheel has no tests or fixtures", not any(n.startswith(("tests/", "apps/", "frigate-setup/")) for n in names))

        contents = run([sys.executable, str(REPO / "scripts" / "check_release_artifact.py"), "--wheel", str(wheel)])
        report.add("wheel contains every runtime file and manifest TOML", contents.returncode == 0,
                   "" if contents.returncode == 0 else contents.stdout[-400:])

        try:
            info = make_venv(venv, args.python)
        except RuntimeError as exc:
            report.add("create clean virtualenv", False, str(exc))
            return finish(report, args, tmp)
        report.add("create clean virtualenv", True, f"Python {info['python']}" + (f" ({info['note']})" if info["note"] else ""),
                   python=info["python"], minimum_python_used=info["python"].startswith(args.python + "."))
        error = install_wheel(venv, wheel, args.offline)
        if not report.add("install the wheel only", error is None, error or wheel.name):
            return finish(report, args, tmp)

        bin_dir = venv / "bin"
        missing = [s for s in CONSOLE_SCRIPTS if not (bin_dir / s).exists()]
        report.add("console scripts installed", not missing, ", ".join(missing) or ", ".join(CONSOLE_SCRIPTS))

        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            "HOME": str(home), "SUDOLENS_HOME": str(home / ".sudolens"), "NO_COLOR": "1", "LANG": "en_US.UTF-8",
            "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "TERM": "dumb",
        }
        probe = run([str(bin_dir / "python"), "-c", MANIFEST_PROBE], cwd=work, env=env, stdin=subprocess.DEVNULL)
        detail, ok = probe.stderr[-300:], False
        if probe.returncode == 0:
            data = json.loads(probe.stdout)
            ok = str(venv) in data["file"] and data["commands"] > 100 and data["pages"] > 10
            detail = f"{data['commands']} commands, {data['pages']} pages loaded from the installed package"
        report.add("manifest TOML loads from the installed package", ok, detail)

        sudolens = str(bin_dir / "sudolens")
        ver = run([sudolens, "--version"], cwd=work, env=env, stdin=subprocess.DEVNULL, timeout=60)
        report.add("sudolens --version", ver.returncode == 0 and ver.stdout.strip() == f"sudolens {version}", ver.stdout.strip() or ver.stderr[-200:])
        helped = run([sudolens, "--help"], cwd=work, env=env, stdin=subprocess.DEVNULL, timeout=60)
        lacking = [d for d in DOMAINS if d not in helped.stdout]
        report.add("sudolens --help", helped.returncode == 0 and not lacking, f"missing: {lacking}" if lacking else "lists all domains")

        artifact_dir = work / "artifacts"
        artifact_dir.mkdir()
        (artifact_dir / "._example").write_bytes(b"")
        for domain, argv, accepted in SMOKE:
            argv = [str(artifact_dir) if a == "{ARTIFACT_DIR}" else a for a in argv]
            proc = run([sudolens, "--json", *argv], cwd=work, env=env, stdin=subprocess.DEVNULL, timeout=180)
            problem = ""
            if proc.returncode not in accepted:
                problem = f"exit {proc.returncode}: {(proc.stderr or proc.stdout)[-200:]}"
            elif "Traceback" in proc.stderr:
                problem = "traceback on stderr"
            else:
                try:
                    json.loads(proc.stdout)
                except ValueError:
                    problem = "stdout is not JSON"
            report.add(f"smoke {domain}: sudolens {' '.join(argv[:3])}", not problem, problem or f"exit {proc.returncode}, JSON ok")
        return finish(report, args, tmp)
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)


def finish(report: Report, args: argparse.Namespace, tmp: Path) -> int:
    if args.keep:
        print(f"kept {tmp}", file=sys.stderr)
    summary = {"ok": report.ok, "steps": report.steps}
    if args.json:
        print(json.dumps(summary, indent=2))
    print("install check passed" if report.ok else "install check FAILED", file=sys.stderr)
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
