# CLAUDE.md: SudoLens (`sudolens`)

Project rules for coding agents. SudoLens is a Python 3.10+ macOS security and privacy CLI with a Textual TUI. It is not an npm or TypeScript project. See [AGENTS.md](AGENTS.md) for the command-addition standard and [docs/tech-spec.md](docs/tech-spec.md) for the design.

## Run it
```bash
.venv/bin/sudolens --help               # use the venv; system python3 lacks the dependencies
.venv/bin/python -m sudolens.main ...   # same entry, bypassing the console script
```
Bare `sudolens <command>` with no action can open an interactive menu that waits on input. In scripts and agent runs pass an action and close stdin (`</dev/null`).

## Gates (run before reporting work done)
```bash
.venv/bin/python scripts/check_all.py --fast   # seed/coverage drift, command catalog, routes, manifest contracts, rule sources (seconds)
.venv/bin/python scripts/check_all.py          # adds the full pytest suite (several minutes; run in the background) and the wheel-contents check
.venv/bin/python scripts/check_install.py      # clean-machine install check (needs uv; opt-in)
```
`scripts/install_hooks.sh` (once per clone) makes pre-commit run `--fast` plus gitleaks (when installed) and pre-push run the full gate. Hosted CI is optional; the hooks are the real gate. Do not use `--no-verify` to get past a failing gate.

## Never do
- Commit `.env*`, keys, tokens or credentialed URLs; put secrets, real hostnames, IPs, home paths or personal names in fixtures, docs or output.
- Run privileged or state-changing commands (`sudo`, `security add share`, `security set firewall`, `identity fix --apply`, `forensics remove artifacts --apply`, `network kill process`) from collectors, tests, or unattended agents. Elevation goes through `sudolens/privilege.py` (`run_privileged`) on an explicit user action; mutations need a `--dry-run` and a test with a stubbed runner.
- Add aliases for old command names. Renames are clean: update the manifest argv, seed, fixtures, tests, help and docs in the same change.
- Hand-edit generated files: `sudolens/tui_manifest/commands.seed.json`, `sudolens/tui_manifest/COVERAGE.md`, `docs/command-catalog.md`. Regenerate them with `scripts/seed_manifest.py`, `scripts/coverage_report.py`, `scripts/generate_command_catalog.py`.
- Build `~/.sudolens` paths anywhere except `sudolens/state.py` (a test enforces it).
- Let a test touch the real host: tests use stubbed runners and a temporary `SUDOLENS_HOME`; `tests/conftest.py` sets `SUDOLENS_NO_MIGRATE=1` so no test migrates real state or reads the real Keychain.
- Claim "no telemetry" or "every audit has a fix" as fact; both are unverified (see docs/brand.md).
- Suppress type or test failures to get green.

## Where things live

| Area | Location |
|---|---|
| Domains and routes | `sudolens/routing/routes.py` (seven domains: security, privacy, system, network, identity, forensics, tools) |
| Command dispatch | `sudolens/main.py` (`COMMAND_MODULES`; `COMMAND_ALIASES` is for presets only) |
| TUI manifest | `sudolens/tui_manifest/commands/<domain>.toml`, `pages/*.toml`; `commands.seed.json` is generated from argparse |
| Approval gate | `sudolens/gate.py`, `approval_gate` in `sudolens/main.py` |
| Privilege door | `sudolens/privilege.py`, `sudolens/tui_askpass.sh`, elevated read-only audits in `sudolens/elevated_audit.py` |
| State paths and migration | `sudolens/state.py` only |
| Design and decisions | `docs/hld.md`, `docs/tech-spec.md`; operator procedures in `docs/runbooks/` |

## Working in this repo
- The shell is zsh: an unquoted `$var` is not word-split. Use arrays or `eval` when building argv from a string.
- Check `git status` before staging and stage only your own files.
- Conventional Commits, one logical change per commit; commit only when asked.
- Legacy `msp` strings are intentional in exactly three places: the hosts-file marker (`sudolens/hostsfile.py`), the `~/.msp` state migration (`sudolens/state.py`) and the Keychain service migration (`sudolens/ai.py`), plus their tests and one mention in docs/hld.md. Do not add others.
