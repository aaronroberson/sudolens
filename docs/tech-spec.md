# SudoLens technical specification

Status: specification for the first SudoLens release (0.1.0). The Python package is `sudolens`; paths below are relative to this repository (`sudolens/`, `scripts/`, `tests/`). ADR-style decisions from the predecessor project are folded into [section 12](#12-decisions); there is no separate ADR folder. Each section says whether it describes **implemented** behavior (verified in code), **in progress**, or **planned** work.

Contents: [1 Grammar](#1-command-grammar) · [2 Routing](#2-routing) · [3 Manifest](#3-tui-manifest-and-generated-files) · [4 Output](#4-output-contract-and-severity) · [5 Gate](#5-approval-gate-and-token-binding) · [6 Broker](#6-privilege-broker) · [7 Identity fix](#7-identity-fix) · [8 Hygiene](#8-fixture-and-secret-hygiene) · [9 State](#9-state-layout) · [10 Profiles](#10-rule-profiles-and-mscp-baselines) · [11 Gates](#11-quality-gates) · [12 Decisions](#12-decisions) · [13 Known defects](#13-known-defects-and-open-items)

---

## 1. Command grammar

**Implemented for all seven domains.** Source: `scripts/check_domain_contracts.py` (`VERBS`, `GRAMMAR_PENDING`, `grammar_problems`).

```
sudolens <domain> <verb> <object> [target] [flags]
```

- The verb is always the second word. Objects are plural when the verb lists or audits many things (`list hosts`) and singular when it acts on one (`show process`). Uncountable objects stay singular (`dns`, `http`, `traffic`).
- **No aliases.** A rename updates manifest argv and ids, seed, fixtures, tests, help, README and runbooks in the same change; the old form is rejected (unknown commands exit 2).
- **Bare verb:** a read-only verb with no object (`list`, `audit`, `check`, summary `show`) acts on every object of the domain, reports progress on stderr, continues past a failing target and exits with one combined status (for example `identity audit` runs all six identity audits). Mutating verbs always need a target; an explicit `--all` is allowed and still goes through dry-run and approval.
- **Audit implies remediation (a goal, not yet a guarantee):** the intent is that every audit finding carries exactly one remediation form: (1) a fix action id the `tools fix` engine can plan, preview and apply; (2) manual guidance with exact steps; or (3) not fixable, with the reason. `<domain> fix <target>` is a thin route into the single fix engine. Enforcement today is one test (`test_every_audit_finding_has_a_remediation`) over the current rule set, not a gate over every domain (planned). Some findings are manual-only by design; do not describe SudoLens as fixing every finding.

### Verb vocabulary

The grammar gate accepts exactly these second words:

| Verb | Meaning | Mutates |
|---|---|---|
| `list` | many items, short | no |
| `show` | one item in detail | no |
| `audit` | review against rules | no |
| `check` | measure live state | no |
| `search` | filter items by a query | no |
| `verify` | verify a signature or assessment | no |
| `watch` | stream samples or events until stopped | no |
| `capture` | record data for later (traffic, snapshots, permission backups) | writes files |
| `export` / `import` | move a definition out of or into the tool | writes files |
| `add` / `remove` | create or delete one thing | yes, gated |
| `enable` / `disable` | turn a thing on or off | yes, gated |
| `start` / `pause` | start or pause a job for the current session | yes, gated |
| `set` / `reset` / `restore` | change, revert or return a setting | yes, gated |
| `block` / `kill` | stop traffic or a process | yes, gated |
| `fix` | plan and apply remediation via the fix engine | yes, gated |
| `run` / `apply` / `test` | run a workflow or scan, apply a preset or plan, test a provider | depends on the object |
| `ask` / `configure` | AI question; provider setup | no / writes config |

### Migration status

| Domain | Verb-first | Notes |
|---|---|---|
| security, privacy, system, network, identity, forensics, tools | Yes | `GRAMMAR_PENDING` is empty |

The grammar is complete for all seven domains and `scripts/check_domain_contracts.py` (part of `check_all.py --fast`) fails on any manifest command whose second word is not in the table above. Remaining work is not grammar: the remediation-form gate (above) and `fix` verbs for domains other than `identity` and `system fix shell`.

Root shortcuts: `health` → `system check`, `scan` → `tools run scan`, `doctor` → `tools check environment`, `fix` → `tools fix`, `tui` → `tools run tui`.

---

## 2. Routing

**Implemented.** Source: `sudolens/routing/routes.py`, `sudolens/routing/resolve.py`, dispatch in `sudolens/main.py` (`console_main`, `COMMAND_MODULES`).

- `DOMAINS`: the seven domains in TUI order.
- `ROUTES`: maps a domain path (tuple of words) to `(handler key, fixed leading args)`. The handler key names a module in `main.COMMAND_MODULES` or a command `main.py` dispatches itself. A route exists only when its functionality exists; planned routes live in plans, not in the table. Renaming an engine changes only its handler key.
- `PENDING_MIGRATION`: empty. Tests fail if a command is neither routed nor listed here, so nothing is silently lost.
- `ROOT_SHORTCUTS`: the five one-word shortcuts.
- `GLOBAL_FLAGS`: flags understood before the command word (`--json`, `-v`, `--redact-ips`, `--sort`, `--provider`, `--model`, ...); the boolean says whether the flag takes a value.
- `COMMAND_ALIASES` in `main.py` is for presets only, never for old command names.
- A flat handler word that is reachable only through a route (`fix`, `report`, `config`, `workflow`) is rejected when typed bare.
- `scripts/check_domain_routes.py` checks handlers, names, and that every manifest argv reaches a route longer than the bare domain.

---

## 3. TUI manifest and generated files

**Implemented.** Source: `sudolens/tui_manifest/__init__.py`, `sudolens/tui_manifest/commands/<domain>.toml`, `sudolens/tui_manifest/pages/*.toml`, `templates.toml`, `components.toml`, `labels.toml`; runtime `sudolens/tui_v2.py`, `sudolens/tui_pages/`.

- `CommandSpec`: `id, group, argv, args[], emits, encoding, data_key?, key_field?, channel, success[], risk, needs_root, long_running, active_network, llm, interactive, control_id?, target?, fixture?, notes`.
- `ArgSpec`: `name, kind (flag|choice|int|text), option?, required, choices[], multi, repeat`; the CLI parser is authoritative. UI metadata is additive and never holds secret defaults.
- `PageSpec`: page metadata, tabs, runs (`RunSpec`), slots (`SlotSpec`). Slot props and run args are typed by `PROP_SCHEMA` / `check_props`; unknown or mistyped props and undeclared run args fail the contract check.
- `load_commands()` reads the per-domain directory and rejects duplicate ids. One owner per domain file during parallel work.
- TUI keys `1`–`7` open the domains, `0` the overview; per-domain tabs with `[` / `]` page stepping.

**Generated files (never hand-edited):**

| File | Generator | Check |
|---|---|---|
| `sudolens/tui_manifest/commands.seed.json` | `scripts/seed_manifest.py` (from argparse) | `--check` |
| `sudolens/tui_manifest/COVERAGE.md` | `scripts/coverage_report.py` | `--check` |
| `docs/command-catalog.md` | `scripts/generate_command_catalog.py` | `--check` |

---

## 4. Output contract and severity

**Implemented.** Source: `sudolens/schemas/base.py`, `envelopes.py`, `records.py`, `adapters.py`; `sudolens/schema.py`.

- Envelope: `{kind, data, errors, access_errors, meta}`; kinds `collection | item | findings | definitions | diff | run | stream | result | document`.
- Records are typed per command (`emits`). `Unverified` marks contract debt and must not back a command in a release domain.
- Access failures stay visible in `errors` / `access_errors`, with a Full Disk Access hint where relevant.
- Findings use `FindingV2` (schema 2.0) with `verified` recorded after a fix. Scan bundles 1.0 and 2.0 stay readable.
- Severity: see Decision 1.

---

## 5. Approval gate and token binding

**Implemented.** Source: `sudolens/gate.py` (`Gate`, `GateDecision`), `sudolens/main.py` (`approval_gate`).

### Risk classes

| Class | Authorization |
|---|---|
| `read`, `safe_write` | Auto-allowed; an `auto_allowed` event is logged |
| `confirm` | A valid token, or an interactive y/N answer obtained by the caller on a TTY |
| `dangerous` | A valid token only; interactive consent is never enough |

### Tokens

- Minted by `Gate.approve(control_id, target, ttl_seconds=300, run_id, risk)`: 32 random URL-safe bytes behind the fixed prefix `sudolens_` (so a token never starts with `-` and is never parsed as a flag).
- **Bound** to `(control_id, target)`, optionally to a `run_id`. **Single use**: a `consumed` event retires it. **Short-lived**: default TTL 300 s.
- Validation refuses, with a ledger event, an unknown token, a reused token, an expired token, a target mismatch, a control mismatch or a run mismatch.
- Ledger: append-only JSONL (`state/approval_ledger.jsonl`), events `approved`, `consumed`, `denied`, `auto_allowed`, `interactive_allowed`. Only SHA-256 hashes of the token and target are stored.

### CLI contract (`approval_gate`)

- Dry runs are never gated. `--yes=--dry-run` is treated as a token value, not a dry run.
- `--yes TOKEN` validates the token; a supplied token that fails is a refusal, never a fallback to prompting.
- Bare `--yes` is treated as a bypass attempt and does not authorize confirm-class work.
- With no token, it asks y/N only when stdin is a TTY; otherwise it prints a `requires_approval` JSON object and refuses.

### Target binding

The target is the exact thing approved, so a token cannot authorize something the user did not see.

| Operation | Target binds to |
|---|---|
| `tools fix` fixer actions | `fixer <name>:<digest of previewed steps>`; at apply the preview is re-run and a mismatch is refused ("This Mac changed since the plan was made") |
| `tools fix` rule actions | the action's canonical command, re-derived from the registry (a plan file is a request, not authority) |
| `network kill process` | pid, signal and a SHA-256 of the process identity (start time and command) |
| `network block|reset|restore hosts` | path, domains, and for restore the backup and its SHA-256 |
| `forensics remove artifacts` | the exact preview plan; items are re-checked immediately before each is touched |
| `identity fix --apply` | SHA-256 digest of the planned changes |
| `tools run workflow --execute` | digest of the exact saved steps |
| `security add share`, `security disable sharing all` | the resolved path, name and guest flag, or the action |
| `identity audit sudo --elevate`, `security check sudoers\|filevault\|pf-rules --elevate` | the constant elevated command (control id and target equal the command, so the TUI can mint tokens) |
| `forensics list recent-files --trace` | the exact `fs_usage` argv, including the capped duration |

Recorded decision: `tools fix --approve ACTION_ID` mints a token without a y/N, because the TUI mints through a non-TTY subprocess. This is acceptable only while tokens stay bound, single-use and expiring and the apply re-previews; revisit if tokens ever become reusable. Known limit: the TUI cannot mint a workflow token (its target is a step digest); run workflows from the CLI.

---

## 6. Privilege broker

Source: `sudolens/privilege.py`, `sudolens/tui_askpass.sh`, `sudolens/elevated_audit.py`. **Implemented** (elevation slice merged); tested with stubbed runners and temporary state only, **not yet verified on a real machine** (checklist: [runbooks/real-host-verification.md](runbooks/real-host-verification.md)).

### What the door is, and is not

SudoLens's code lives in a user-writable tree, so the door is **not a security boundary against malware running as the same user**: such malware can edit SudoLens, call `sudo` or `osascript` itself, or read the same askpass dialog. What the door does is stop confused-deputy mistakes and accidents (a stray string becoming a root command, a symlink swapped in while a dialog is open, a token reused for another command), keep the elevated surface small and reviewable, and leave an audit trail. The ledger is an honest record by SudoLens, not tamper-proof evidence. SudoLens itself never runs as root and installs no resident helper.

### Design

- **One door.** `run_privileged(argv, *, control_id, token=None, runner=None) -> (returncode, stdout, stderr)` and `PrivilegeBroker.elevate` (which validates a token and then takes the same path) are the only code that builds a `sudo` or administrator `osascript` command line. A test (`tests/test_privilege_run.py`) fails if another module does, and `command.run_command` refuses `sudo`, `su` and `doas` outright. No direct `sudo` caller remains (sharing, firewall, privacy settings, snapshot restore, scanner and security helpers were migrated); the TUI no longer wraps whole commands in `sudo` and instead hands each child the askpass helper.
- **Argv construction** (`privileged_argv`, the only place a privileged command line is built):
  1. `argv[0]` must be absolute and pass `trusted_binary`: every component of the path as given (symlinks included) and of the resolved file's ancestry is root-owned and not group/other-writable. The door runs `realpath(argv[0])`, so the checked file is the one that runs. Homebrew binaries fail, so an elevated `nmap` falls back to unprivileged.
  2. A clean environment: `/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin`.
  3. Already root: run directly.
  4. `SUDO_ASKPASS` set (the TUI): `/usr/bin/sudo -A -k -- <argv>`. The helper path is resolved and must be an executable regular file, and it and every folder above it up to `/` must be owned by root or the user and not group/other-writable. `sudolens/tui_askpass.sh` shows the native hidden-password dialog (title `sudolens`), writes the password to stdout only, discards stderr, writes no files, ignores sudo's prompt text, and sets `umask 077` and a fixed `PATH`. `-k` means no sudo ticket is read or refreshed, so one approval covers exactly one operation.
  5. Otherwise the native macOS administrator dialog through `osascript`, with AppleScript-safe quoting (non-ASCII kept literal, control characters refused).
- **Refuses under automation:** with `CI` or `PYTEST_CURRENT_TEST` set, or `pytest` in `sys.modules`, and no injected runner, it returns non-zero without elevating.
- **Token binding.** A token passed to the door must be bound to `(control_id, exact argv)` and is consumed on use. Token validation runs under an exclusive file lock (`flock`) for the whole check-and-consume, so one token cannot be spent twice by two processes. Callers that confirm earlier (`main.approval_gate`) pass no token, and the ledger records which path authorized the run.
- **Bounded:** 120 s timeout per elevated run; callers cap their own work below it (capture `--duration` at most 100 s, `--count` at most 10000). A long-running administrator command carries its own deadline (`privilege.bounded`, a perl `alarm`), because a root process cannot be signalled by the user. `forensics list recent-files --trace` is capped at 100 s with an approval bound to its exact argv.
- **Ledger** (`state/privilege_ledger.jsonl`, mode 0600): one entry per attempt, including refusals: time, control id, **the full command that ran** (resolved `argv[0]`; only option values that look like secrets are masked, so nothing else sensitive may go in an argv), the risk, how it was authorized (`via`: root, sudo-askpass or osascript; `token_id`: `cli`, `approved` or `tok:<hash prefix>`), the real exit status and `outcome` (`ran`, or `refused` with the reason). Never the password, an approval token, the command's output or the environment. The file is opened with `O_NOFOLLOW`, re-tightened to 0600 on every append, never written as root when another user owns it, and checked writable before anything runs. (This replaces the earlier policy text that said the ledger omits the command.)
- **Elevated programs** write only private files (0600 in 0700 folders) and refuse symlinks (`sudolens/safe_io.write_private_file`).
- **Explicit user action only.** Elevation never happens inside collectors, CI, tests or unattended agents (for example `system watch snapshots --auto-restore` does not elevate: privileged settings are reported, not restored). In those contexts an item that needs root or Full Disk Access is reported as "elevation needed" with the reason and the next step.

### Elevated read-only audits

Opt-in (`--elevate`), approved per operation (the prompt shows the exact command; `--dry-run` shows it and runs nothing), and never part of a default scan or audit (a test enforces it). Source: `sudolens/elevated_audit.py`.

| Command | What runs as root |
|---|---|
| `identity audit sudo --elevate` | One fixed `find`/`awk` argument list over `/etc/sudoers` and `/etc/sudoers.d`; content lines are prefixed `L ` and file headers `F `, so no file can forge a boundary. The argv is constant, so the approval target does not change between runs |
| `security check sudoers --elevate` | `visudo -c` |
| `security check filevault --elevate` | `fdesetup status`; `fdesetup list` as well when elevated |
| `security check pf-rules --elevate` | `pfctl -sr` |
| `security check secure-token` | **No elevation:** Secure Token flags are read from the directory as the user (booleans only) |

Without `--elevate` each prints `elevation-needed` and does nothing. `identity audit sudo` on an ordinary account exits 0 with status `elevation-needed` and the hint to use `--elevate`; a failed administrator read is reported the same way.

### Sharing and settings

`security add share` and `security disable sharing all` need an approval bound to the resolved path, name and guest flag, or to the action (`--yes TOKEN` or y/N; the TUI mints the token), taken once by `main.approval_gate`; each step then runs through the door. `security set setting display-sleep` validates a whole number and runs `pmset` as argv through the door. `security set firewall` and `security set firewall-app` accept `--dry-run`.

### Open items

| Id | Item | Consequence |
|---|---|---|
| L5 | The door checks only `argv[0]`. Wrappers such as `find -exec awk`, `perl -e` or `env` are trusted by review of their fixed argv, not by an allowlist | A new caller that passes a wrapper must be reviewed as carefully as the binary itself; an allowlist of permitted wrapper argv shapes is not built |
| L6 | A multi-step action prompts once per door call (no cached sudo ticket by design), and cancelling midway can leave partial state | Several password prompts per action; document and keep multi-step privileged actions few and idempotent |
| - | Full Disk Access is only detected, never requested; services that need root or MDM to read or toggle are deferred | Reported as unavailable |
| - | The door is not a boundary against same-user malware | Stated above; do not market it as one |

---

## 7. Identity fix

Source: `sudolens/identity_fix.py`, `sudolens/identity.py`, route `("identity","fix")`. **Implemented; not yet run on a real host** (Decision 2 point 6 requires that before it is relied on).

```
sudolens identity fix [users|groups|sudo|permissions|ssh|keychain] [--all] [--apply] [--yes TOKEN]
```

Design:

- Dry run by default. Only two kinds of change, both as the current user, never with `sudo`:
  - `chmod` that **clears** group/other bits (`current & ~clear`, where `clear` is computed at plan time from `0o077`, or `0o022` for a writable keychain), on a regular file or folder the user owns under the real home folder, applied with `follow_symlinks=False`;
  - `security set-keychain-settings -l -u -t 3600` on a regular keychain file the user owns under `~/Library/Keychains` (lock on sleep and after one hour), with a 120 s limit for a password dialog.
- Root-only areas (`sudo`, `groups`, `users`) always produce manual steps with the exact command.
- At apply: re-`lstat`, refuse symlinks, require owner uid and a realpath under the realpath of home (or of `~/Library/Keychains`); keychain paths must be absolute and must not start with `-`.
- `--apply` goes through `approval_gate` (control `identity.fix`, target = digest of the planned changes); the TUI mints for the same digest. The prompt lists exact paths and keychain argv.
- Before the first change, previous modes and keychain settings are written to a restore list under `state/identity_fix/`, each entry with its restore command. A failure to write it aborts everything.
- After apply, the same audit re-runs; errors are merged, the remaining count is unknown when the re-audit is partial, and the exit is non-zero if any action failed or was refused.

### Safety review outcomes

An independent safety review of the first version found nine issues; all are resolved in code and covered by tests (stubbed runner, temporary paths).

| # | Severity | Issue | Resolution |
|---|---|---|---|
| 1 | High | Command not routed; printed help and exited 0 | Routed; route check now requires every manifest argv to reach a real route |
| 2 | High | `--apply` bypassed the gate; no named confirmation or restore list | Gate with plan digest, `--yes`, named prompt, restore list before change |
| 3 | Medium | Followed symlinks; plan/apply race; home check by name only | Re-check at apply, refuse symlinks, uid and realpath checks |
| 4 | Medium-low | Fixed `0o600` could add bits | Only clears bits from the mode read at apply |
| 5 | Low-medium | Keychain path not constrained | Absolute, under `~/Library/Keychains`, regular, owned, no leading `-` |
| 6 | Low | Errors dropped; failures exited 0; double counting with `--all` | Merged errors, unknown count, non-zero exit, deduplicated actions |
| 7 | Low | Test gaps | Symlink, `0o440`, gate, token-binding and routing tests added |
| 8 | Info | Keychain flags might not enable idle lock | Uses `-l -u -t 3600` per the man page; real keychain unverified |
| 9 | Info | `~` mapped to a relative path | Maps to the home folder |

Not built: a `restore` subcommand that replays the list; group membership, `chown` and key removal (all still governed by Decision 2).

---

## 8. Fixture and secret hygiene

**Implemented**, including the gitleaks configuration and pre-commit hook. Detail and operator rules: [runbooks/secrets-and-hygiene.md](runbooks/secrets-and-hygiene.md).

- Fixtures are synthetic, built by scripts (`scripts/build_identity_fixtures.py`, `build_forensics_fixtures.py`, `build_tools_fixtures.py`); tests fail when they drift.
- `tests/test_fixture_hygiene.py` fails on a real user or host name, a home folder outside the synthetic set, a public IPv4 address outside documentation ranges, a non-zero MAC, a non-synthetic UUID, an off-domain e-mail, or a known real application name.
- `scripts/capture_fixtures.py` redacts on capture; raw captures go to an ignored folder and need hand review before commit.
- No secret is ever an input default, an output field, a log line or a fixture value. Directory reads request attributes by name so password hashes are never fetched; keychains are never dumped; private keys are opened only for their first line.
- `.gitleaks.toml` extends gitleaks' default rules with a custom rule for `scheme://user:password@host` URLs, which the defaults miss. The pre-commit hook runs `gitleaks git --staged` when gitleaks is installed and skips with a notice otherwise. The tree and the full history were scanned before the first commit was pushed anywhere (see [runbooks/secrets-and-hygiene.md](runbooks/secrets-and-hygiene.md)).

---

## 9. State layout

**Implemented** (layout version 1). Source: `sudolens/state.py`, the only module allowed to build state paths (a test fails on literal state paths elsewhere).

```
~/.sudolens/
    layout.json                    layout version marker
    scans/latest.json              canonical scan bundle
    reports/                       scan reports
    backups/                       fix backups (hosts file, host checks)
    backups/shell_audit/           shell repair backups
    baselines/                     file-watch baselines
    snapshots/                     configuration snapshots
    settings.json                  snapshot settings
    snapshot_watch.pid / snapshot_watch_config.json
    workflows.json                 saved workflows (legacy chains file read as fallback)
    config.toml                    CLI configuration
    ai_config.json                 AI provider configuration (no keys; keys live in Keychain)
    state/                         approval and privilege ledgers
    state/identity_fix/            restore lists written before identity fix --apply
    redact_ledger.jsonl            redaction ledger
    .tamper_ledger.jsonl           file-watch tamper events
```

- `SUDOLENS_HOME` overrides the root for tests and tools; it is resolved at call time, not import time.
- **Migration from the earlier name (implemented).** `state.migrate_legacy_home()` runs once from `console_main`: it copies the contents of `~/.msp` into `~/.sudolens`, never overwrites an existing destination file, skips symlinks and stale `.pid`/`.lock` files, never deletes or modifies the old directory, and writes a marker (`.migrated_from_msp.json`) only after the copy, so an interrupted copy is retried. It does nothing when `SUDOLENS_HOME` is set or `SUDOLENS_NO_MIGRATE=1`. The test suite sets `SUDOLENS_NO_MIGRATE=1` (`tests/conftest.py`) so no test migrates real state.
- **Keychain service migration (implemented).** AI provider keys were stored under the service `msp-<provider>`; they now use `sudolens-<provider>`. On the first lookup that finds nothing under the new name, `ai.migrate_legacy_keychain_key` reads the old item (read-only `security find-generic-password`), writes it under the new service and leaves the old item in place. The check is recorded once per provider in `state/keychain_migration.json`; a failed write is retried next time. The same opt-out applies. The administrator password dialog title is now `sudolens`.
- **Hosts-file marker.** The managed block is written with `# BEGIN sudolens managed block ...`. Blocks written under the earlier `# BEGIN msp managed block` marker are still recognised, shown as managed, edited and removed (`hostsfile._BEGIN_PREFIXES`); a test covers it.
- Retention (Decision D9, planned): reports and snapshots older than 30 days pruned only by an explicit dry-run-default `forensics` purge command; ledgers are never pruned.

---

## 10. Rule profiles and mSCP baselines

**Implemented.** Source: `sudolens/rules.py` (`PROFILE_DEFINITIONS`, `MSCP_RULES`, `UNVERIFIED`), `scripts/check_rule_sources.py`, snapshot `tests/fixtures/mscp/baselines.json`.

| Profile | Claimed baseline | Notes |
|---|---|---|
| `personal` | CIS macOS Level 1 | |
| `enterprise` | CIS Level 1 + Level 2 | |
| `high_security` | NIST 800-53 moderate / high (via mSCP) | |
| `developer` | none | A layer: adds `DEV-001`, drops remote-login and file-sharing rules from `personal`; not a strict superset |

- Profiles stay **curated**, not generated from upstream YAML. The gate holds them to the baselines: a mapped rule may sit only in a profile whose baseline lists it; an unmapped rule in a baseline-claiming profile must be named in `UNVERIFIED` with a reason; coverage is printed per profile.
- The gate is offline and deterministic; `--refresh` re-downloads the baseline snapshot.
- Coverage is small and must be stated honestly: `personal` 8 of 97 CIS L1 rules; `enterprise` 9 of 97 L1 and 9 of 115 L2; `high_security` 9 of 231 (moderate) and 9 of 240 (high). Seven built-ins have no mSCP counterpart (`SH-001`, `NW-001`, `TCC-001`, `TCC-002`, `ST-001`, `ST-002`, `DEV-001`). Raise coverage by writing rules, never by forcing near-matches.

---

## 11. Quality gates

Source: `scripts/check_all.py`, `.githooks/`, `scripts/install_hooks.sh`.

| Step | Script | Fast |
|---|---|---|
| seed drift | `seed_manifest.py --check` | yes |
| coverage drift | `coverage_report.py --check` | yes |
| command catalog | `generate_command_catalog.py --check` | yes |
| routes | `check_domain_routes.py` | yes |
| manifest contracts (incl. grammar, props, bindings, page links) | `check_domain_contracts.py` | yes |
| rule sources | `check_rule_sources.py` | yes |
| tests | `pytest -q -x` | no |
| wheel contents | `check_release_artifact.py` | no |
| clean install (opt-in `--install`) | `check_install.py` | no |

The pre-commit hook also runs `gitleaks git --staged` when gitleaks is installed (not part of `check_all.py`).

- `scripts/install_hooks.sh` sets `core.hooksPath` to `.githooks`: pre-commit runs `--fast`, pre-push runs the full gate. Never bypass with `--no-verify`.
- Hosted CI (`.github/workflows/ci.yml`, macOS, Python 3.10 and 3.12) is written but has never run; the hooks are the real gate.
- Tests never elevate, never change host state, and never send network traffic; mutations are tested with a stubbed runner and temporary directories.

---

## 12. Decisions

### Architecture decision records

| # | Decision | Status |
|---|---|---|
| 1 | **Severity bridge.** Canonical severities `info, low, medium, high, critical` (`CANONICAL_SEVERITIES`, `SEVERITY_BRIDGE`, `canonical_severity()` in `sudolens/schema.py`). `ok` and `n/a` are result statuses kept readable (`STATUS_VALUES`) so old bundles load. Emitters use the canonical scale; the shell audit maps INFO/NOTICE/WARNING/ERROR/SECURITY to info/low/medium/high/high. Separating status from severity is a later schema revision (deferred by the owner). | Accepted; implemented |
| 2 | **Identity mutations.** Allowed only with all of: (1) dry-run default; (2) named confirmation of the exact target; (3) backup or restore list before change, with a restore path; (4) gate authorization and a ledger entry; (5) refusal of protected targets (`/`, `/System`, `/usr`, `/etc/sudoers` except via `visudo -c`, the current user's own admin membership, the last admin); (6) human review on a real machine per mutation before it is relied on. Agents never run identity mutations unattended. Uses the privilege door; no raw `sudo`. | Accepted. Reads implemented; `identity fix` (permission narrowing, keychain auto-lock) implemented under points 1–5 without a replay command, point 6 pending; group membership, `chown`, key removal not built |
| 3 | **Root and Full Disk Access.** All elevation through the one privilege door; elevation only on an explicit user action, never in collectors, CI, tests or unattended agents, which report the item as unavailable with the reason. No raw `sudo` outside the door. Mutations need `--dry-run` and a stubbed-runner test. Services needing root or MDM are deferred. The door is a guard against mistakes, not a boundary against same-user malware. | Accepted; implemented and stubbed-tested, real-machine verification pending; open items L5 and L6 ([section 6](#6-privilege-broker)) |

### Other recorded decisions

| Id | Decision | Status |
|---|---|---|
| D2 | TUI keys `1`–`7` map to the seven domains; tabs within a domain | Implemented; real-terminal feel unverified |
| D4 | Sharing services: include those readable without root; defer root/MDM ones | Implemented for readable services |
| D6 | Release target: wheel and sdist for an open-source audience | Accepted; release items open |
| D8 | Secure Keyboard Entry (security domain): **roadmap item.** First detection plus manual steps; the automatic toggle is deferred because it needs Accessibility UI scripting | Decided; no command yet |
| D9 | Evidence retention: 30 days for old reports and snapshots, never ledgers; explicit dry-run-default purge; configurable | Decided; not built |
| D10 | AI: `local_only = true` default; hosted providers opt-in; outbound payloads masked; local providers preferred (`sudolens/ai_policy.py`) | Implemented; not all call paths independently re-checked |
| D11 | Rule profiles curated and gated against mSCP baselines | Implemented |
| G1 | No aliases for renamed commands | Implemented |
| G2 | Verb-first grammar, bare read-only verbs, mutating verbs need a target | Implemented |
| G3 | Audit implies remediation; one fix engine | Partly implemented (test, not gate) |

To change a decision, add a superseding record; do not edit history.

---

## 13. Known defects and open items

| Area | Item | Source |
|---|---|---|
| Snapshot | Path traversal in snapshot names; shell injection through network service names during capture (`shell=True`); restore without a plan or single confirmation and no pre-restore snapshot; a restore can weaken settings from an editable file; delete without confirmation; world-readable snapshot files; failures exit 0. (Restore no longer builds `sudo` strings and `--auto-restore` no longer elevates.) Fallback if the hardening misses a release: hide `system restore snapshot` and document capture, list and diff as read-only | `sudolens/snapshot.py` |
| Shell | Startup-file repairs without approval; a PATH repair that matches substrings and can corrupt `PATH` and is applied without a prompt; AI-authored line replacements can be written to startup files without review; symlinked dotfiles replaced. Target is `tools fix --scope shell` behind the gate | shell modules |
| Broker | Open items L5 (wrapper allowlist) and L6 (prompt per step) | [section 6](#6-privilege-broker) |
| Identity | `list authorized-keys` ignores a custom `AuthorizedKeysFile` | `sudolens/identity*.py` |
| Fix | Screen-saver fixes write the global domain while the audit reads the per-host one, so they stay unconfirmed; shared collectors report unread values as `False` | `sudolens/remediate.py`, collectors |
| Tools | `tools show report` needs facts and findings files; no replacement for rendering the latest scan | `sudolens/report.py` |
| Network | PID reuse between identity check and signal cannot be closed from userspace (mitigated by the in-root identity re-check) | `sudolens/network.py` |
| Thresholds | Timing and memory thresholds must be baselined on more than one Mac before they gate anything | health, shell timing |
| Legacy | `sudolens/tui.py` legacy TUI and hand-maintained `RUNNABLES` to retire | `sudolens/tui_v2.py` |
