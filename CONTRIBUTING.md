# Contributing to sudolens

Thanks for helping. `sudolens` is a Python 3.10+ CLI with a Textual TUI for macOS. The project rules live in [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md); this page is the short version for people. Security reports go through [SECURITY.md](SECURITY.md), not public issues.

## Setup

```bash
git clone <repo> && cd sudolens
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/sudolens --version
scripts/install_hooks.sh      # once per clone
```

Use the venv: the system `python3` lacks the dependencies. Bare `sudolens <command>` with no action can open an interactive menu that waits on input, so in scripts pass an action and close stdin (`</dev/null`).

## Gates

```bash
.venv/bin/python scripts/check_all.py --fast   # seconds: seed/coverage drift, command catalog, routes, manifest contracts
.venv/bin/python scripts/check_all.py          # adds the full pytest suite (several minutes) and the wheel-contents check
```

The pre-commit hook runs `--fast`; the pre-push hook runs the full gate. There is no deployment pipeline, and `.github/workflows/ci.yml` is optional, so the hooks are the real gate. The pre-commit hook also runs gitleaks when it is installed (`brew install gitleaks`). Do not use `--no-verify` to get past a failing gate, and do not suppress type or test failures to get green.

### Clean-machine install check

```bash
.venv/bin/python scripts/check_install.py            # or: scripts/check_all.py --install
.venv/bin/python scripts/check_install.py --offline  # with a warm uv cache and no network
```

It builds the sdist and wheel from the tracked files, creates a fresh virtualenv with Python 3.10 (through `uv`; if that interpreter is missing it uses the current one and says so), installs the wheel only, and then, from a temporary working directory with a temporary `HOME` and `SUDOLENS_HOME`, runs `sudolens --version`, `sudolens --help` and one read-only `--json` command per domain with stdin closed. It also checks that every runtime file and manifest TOML is in the wheel, that the manifest loads from the installed package, that the artifact version matches `__version__`, and that the sdist carries no unrelated or host data. It never runs a privileged or state-changing command. It is slow and needs `uv` plus network (or a warm cache), so it is opt-in: run it before tagging a release and after changing `pyproject.toml`, package data or the manifest layout.

## Adding or renaming a command

Follow the **Command Addition Standard** in [AGENTS.md](AGENTS.md): module, dispatch, domain route, manifest, generated files, fixtures, TUI runner, tests, docs. A change is not done until each applicable layer is handled and `check_all.py --fast` passes.

Rules that trip people up:

- **No aliases.** Renames are clean: update the manifest argv, seed, fixtures, tests, help and docs in the same change, and assert the old name is rejected. Aliases exist only for presets (`COMMAND_ALIASES`).
- **Generated files are never hand-edited:** `sudolens/tui_manifest/commands.seed.json`, `sudolens/tui_manifest/COVERAGE.md`, `docs/command-catalog.md`. Regenerate them with `scripts/seed_manifest.py`, `scripts/coverage_report.py` and `scripts/generate_command_catalog.py`.
- **Paths under `~/.sudolens` come from `sudolens/state.py` only.** A test enforces it.
- **Versioning:** the version lives in one place, `__version__` in `sudolens/main.py`; `pyproject.toml` reads it. Update [CHANGELOG.md](CHANGELOG.md) ("Keep a Changelog" format) in the same commit as the change.

## Fixtures must be synthetic

Fixtures under `tests/fixtures/` are committed, so they must contain no real data from any machine: no real usernames, home paths, hostnames, serial numbers or hardware UUIDs, MAC or public IP addresses (use documentation ranges such as `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and `example.com`), key fingerprints, app inventories, tokens or keychain contents. Raw captures from `scripts/capture_fixtures.py` go to the git-ignored `tests/fixtures/cli/live/`; only sanitized or generated fixtures are committed. Prefer the builder scripts (`scripts/build_*_fixtures.py`) so fixtures can be regenerated.

Never commit `.env*`, keys or tokens.

## Privileged and state-changing code

Changes that elevate privileges, write outside `~/.sudolens`, delete or move files, or run external programs get extra review. Expect reviewers to check that:

- elevation goes through `sudolens/privilege.py`, on an explicit user action, and never from a collector, test or unattended agent; no raw `sudo` elsewhere;
- there is a `--dry-run` that prints the exact command, and a preview and approval bound to what will run;
- commands use argument lists, never shell strings built from user input, and validate paths (symlinks, protected locations, identity checks right before acting);
- there is a test with a stubbed runner, and the real-machine steps you could not run are listed in the PR for the maintainer to confirm.

Tests, collectors and agents must never run `sudo`, `sharing`, `terminal apply`, `firewall set` or `forensics clean` for real.

## Commits and reviews

Conventional Commits, one logical change per commit (`feat(tools): ...`, `fix(network): ...`, `docs: ...`). Keep PRs small, say what you verified and how, and list anything unverified. Design changes go into `docs/hld.md` and `docs/tech-spec.md`, operator procedures into `docs/runbooks/`.

## License

By contributing you agree your work is released under the MIT [LICENSE](LICENSE).
