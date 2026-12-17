# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, minor releases may rename or remove commands without a deprecation period.

## [Unreleased]

Targeting 0.1.0, the first SudoLens release (the heading becomes `[0.1.0] - DATE` at tag time). The code comes from a private predecessor (working name `msp`); this repository starts with a fresh history and version.

### Added
- One command grammar, `sudolens <domain> <verb> <object> [target] [flags]`, across seven domains: `security`, `privacy`, `system`, `network`, `identity`, `forensics` and `tools`. A gate (`scripts/check_domain_contracts.py`) enforces the verb vocabulary for every manifest command. `sudolens` with no arguments opens the Textual UI; `--json` emits a typed envelope for every command.
- Domain routing, a TOML command and page manifest shared by the CLI, the TUI and the tests, generated drift checks (manifest seed, coverage report, command catalog), and typed output records with one severity scale (`info`, `low`, `medium`, `high`, `critical`).
- Approval gate: risky changes preview first and need a single-use, short-lived token bound to the exact previewed plan, or an interactive yes. `--dry-run` prints the exact change.
- One privilege door, `run_privileged` in `sudolens/privilege.py`: argument lists only, a scrubbed environment, a trusted-binary check, `sudo -A -k` with a native password dialog in the TUI or the macOS administrator prompt otherwise, a lock-protected token check, refusal under CI and tests, and an append-only ledger that records the full command with secret-looking option values masked. The TUI never runs a whole command as root.
- Opt-in, approval-gated, read-only elevated audits: `identity audit sudo --elevate` and `security check sudoers|filevault|pf-rules`. Secure Token flags are read without elevation (`security check secure-token`). Sudoers includes are read through one fixed `find`/`awk` argument list.
- `security add share`, `security disable sharing ...` and the other sharing changes use approvals bound to the resolved path, name or action.
- `identity fix` (dry run by default): narrows permissions on your own files and sets keychain auto-lock, with a restore list written first and a re-audit afterwards. Group, sudo and key changes stay manual steps.
- Local-first AI helper (`tools ask`, `tools watch ai`, provider configuration) with `local_only` on by default, masked payloads and keys stored in the macOS Keychain.
- Rule profiles checked offline against the mSCP baselines they claim, with honest coverage numbers.
- Fixture hygiene tests (synthetic fixtures only), a gitleaks configuration with a rule for `scheme://user:password@host` URLs, local git hooks (fast gate on commit, full gate on push) and a clean-machine install check.

### Changed
- State directory is `~/.sudolens` (override `SUDOLENS_HOME`). On first run an existing `~/.msp` directory is copied once, without overwriting anything and without touching the old folder (`SUDOLENS_NO_MIGRATE=1` opts out). AI provider keys saved under the old Keychain service name (`msp-<provider>`) are copied once to `sudolens-<provider>` on first lookup; the old item is left in place.
- Environment variables use the `SUDOLENS_` prefix (`SUDOLENS_HOME`, `SUDOLENS_LOCAL_ONLY`, `SUDOLENS_LLM_PROVIDER`); approval tokens start with `sudolens_`.
- The hosts-file managed block is written with a `sudolens` marker. Blocks written under the earlier `msp` marker are still recognised, edited and removable.

### Known limits
- Several privileged and state-changing paths have been tested with stubbed runners only and still need a real-machine check; see `docs/runbooks/real-host-verification.md`.
- The privilege door checks only the first element of an argument list; wrappers such as `find -exec` are trusted by reviewing their fixed arguments, not by an allowlist. A multi-step action prompts once per privileged step.
- Secure Keyboard Entry (security domain) is a roadmap item: detection plus manual steps first; an automatic toggle needs Accessibility UI scripting and is deferred.
- "No telemetry" has not been verified by a network audit and is not claimed.
