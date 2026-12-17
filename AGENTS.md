# AGENTS.md: SudoLens

> Rules for any coding agent working in this repository. Project specifics (commands, gates, never-do list) are in [CLAUDE.md](CLAUDE.md); design is in [docs/tech-spec.md](docs/tech-spec.md). This is a Python 3.10+ macOS CLI, not a TypeScript project.

## Standards

1. **Validate before reporting done:** `.venv/bin/python scripts/check_all.py --fast` for every change, the full `scripts/check_all.py` before pushing.
2. **No secrets in git.** No `.env*`, keys, tokens, credentialed URLs, real hostnames, IPs, home paths or personal names, including in fixtures. `gitleaks` runs in the pre-commit hook when installed.
3. **No silenced failures.** Do not skip, xfail or weaken a test or type check to get green.
4. **No fabricated data.** Fixtures are synthetic and built by `scripts/build_*_fixtures.py`.
5. **Git:** Conventional Commits, one logical change per commit, no `--no-verify`.
6. **Privilege:** never run `sudo`, `osascript` administrator prompts or state-changing SudoLens commands on a host from an agent. Elevation goes through `sudolens/privilege.py` on an explicit user action.

---

## Command Addition Standard (sudolens CLI)

Adding or renaming a command spans every layer below. A change is not "done" until each applicable row is handled and `scripts/check_all.py --fast` passes (the drift checks fail when a layer is missed).

| Layer | Location | Requirement |
|---|---|---|
| **Module** | `sudolens/<module>.py` | Action with `--json`; global flags (`--json`, `-v`, `--sort`) also accepted after the action; failures exit nonzero; interactive menu entry when the module has one. Mutations: `--dry-run` that prints the exact command, privileged work through `sudolens/privilege.py`, never raw `sudo` in collectors. |
| **Dispatch** | `sudolens/main.py` | Entry in `COMMAND_MODULES` (or a dedicated `if command == ...` block); listed in the `--help` epilog. |
| **Domain route** | `sudolens/routing/routes.py` | Route under the owning domain; remove the command from `PENDING_MIGRATION` when it moves. No aliases: a rename updates every consumer in the same change. |
| **Manifest** | `sudolens/tui_manifest/commands/<domain>.toml` | `id`, `argv`, `emits`, `encoding`, `risk`, typed `args`, `fixture`; page and slots in `pages/*.toml` when there is UI. |
| **Generated files** | seed, coverage, catalog | Regenerate with `scripts/seed_manifest.py`, `scripts/coverage_report.py`, `scripts/generate_command_catalog.py`; never hand-edit. |
| **Fixtures** | `scripts/capture_fixtures.py`, `tests/fixtures/cli/` | A capture entry for read commands, with no secrets or host-specific data. |
| **TUI runner** | `sudolens/tui_v2.py` | Add to `RUNNABLES` if it should appear in the palette; mutating verbs must be recognised by `_requires_confirmation`. |
| **Tests** | `tests/` | Parser and behaviour tests; mutations tested with a stubbed runner; old names asserted rejected after a rename. |
| **Docs** | `README.md`, `docs/tech-spec.md`, `docs/runbooks/` | README and tech-spec agree with the command; add real-machine checks for privileged paths to `docs/runbooks/real-host-verification.md`. |

Definition of Done:
1. `sudolens <command> <action>` runs end-to-end, with and without `--json`, on a real machine for read commands.
2. Mutations: dry-run output verified, and any real-machine run listed for the user to confirm.
3. `scripts/check_all.py --fast` passes; the full gate passes before push.
4. Help text, README and manifest agree on the command's name and arguments.
