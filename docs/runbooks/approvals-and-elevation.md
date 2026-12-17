# Approvals and elevation

How SudoLens decides whether a change may run, and how it asks for administrator rights. Design detail: [tech-spec §5 and §6](../tech-spec.md#5-approval-gate-and-token-binding).

Status: the approval gate and the single privilege door (`run_privileged`) are implemented and tested with stubbed runners; neither has been verified on a real Mac yet ([real-host-verification.md](real-host-verification.md)). Open items are listed in [Open items](#open-items).

## 1. What needs approval

| Risk class | Examples | What you must do |
|---|---|---|
| `read` | lists, audits, checks | nothing |
| `safe_write` | writing a report to a private file | nothing (logged) |
| `confirm` | `system restore snapshot` (without a weakening change), `tools fix --apply`, `identity fix --apply`, `network kill process`, hosts edits, agent enable/disable | answer `y` at a terminal, or pass `--yes TOKEN` |
| `dangerous` | `forensics remove artifacts`; a snapshot restore that turns firewall or stealth mode off (`--allow-weaken`) | pass a token; a y/N alone is not enough (`forensics remove artifacts` at a terminal asks you to retype the target path) |

A snapshot restore is `confirm` until the plan would lower protection; then that one invocation needs a token. The token is bound to the snapshot name and a digest of the planned changes, so it cannot be reused after the host drifted. The `requires_approval` object prints the exact `target`. `watch` never takes a snapshot of its own. On drift, `--on-drift ask` (default) prompts on a terminal and otherwise only alerts; `--on-drift restore` (alias `--auto-restore`) restores unattended and never asks or elevates.

Two TUI limits: a snapshot restore that lowers protection can only be approved from the TUI confirmation (a terminal y/N is refused, and the CLI has no command that mints that token); and `system fix shell` cannot write from the TUI, because the TUI runs commands without a terminal and every shell write needs a y/N there. Run `sudolens system fix shell` in a terminal.

A dry run (`--dry-run`, or the default preview) never needs approval and changes nothing.

## 2. Approval tokens

- A token approves **one exact plan**, not a command name. It is bound to the control and target (usually a digest of the previewed steps), is single-use, and expires (300 s by default).
- If anything changed between preview and apply, the token no longer matches and nothing runs.
- A token that fails validation is a refusal; SudoLens does not fall back to prompting.
- Bare `--yes` (no token) does not authorize anything.
- Without a terminal and without a token, the command prints a `requires_approval` JSON object and exits non-zero.

Ways to get a token:

- **TUI:** the confirmation dialog shows the plan (for a snapshot restore, the changes read from the host just now); confirming mints the token and passes it to the CLI, which runs without a terminal.
- **CLI, fix engine:** `sudolens tools fix --plan --output PLAN.json`, then `sudolens tools fix --approve ACTION_ID --plan-file PLAN.json [--ttl SECONDS]` prints a token for that action; apply with `--yes TOKEN`.
- **Other commands:** at a terminal, answer the y/N prompt instead. Workflows that contain a mutation must be run from the CLI.

The approval ledger (`state/approval_ledger.jsonl` under the state folder) records approvals, uses and refusals. It stores only hashes of tokens and targets.

## 3. Administrator rights

SudoLens never runs as root by default and never installs a resident privileged helper. Reads that need root or Full Disk Access report "unavailable" with the reason instead of prompting.

When you take an explicit action that needs root (for example `--elevate` on a capture, or a `needs_root` command in the TUI):

1. The command is approved first (section 1).
2. The door requires an absolute `argv[0]` that passes the trusted-binary check, resolves it, and builds a fixed argv with a clean environment (`env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin`). When the call carries an approval token, the token must be bound to that control id and exact argv and is consumed under a file lock.
3. Authorization:
   - **From the TUI:** `sudo -A -k`. `sudo` calls the bundled askpass helper, which shows the native macOS hidden-password dialog (title `sudolens`) and writes the answer only to `sudo`. Cancel cancels the command. `-k` means no sudo ticket is read or refreshed, so every privileged step asks again by design. The TUI process itself stays unprivileged.
   - **From the CLI:** the native macOS administrator prompt.
   - **Already root:** runs directly.
4. The run is limited to 120 s and recorded in the privilege ledger (`state/privilege_ledger.jsonl`, mode 0600): control id, the full command with secret-looking option values masked, how it was authorized, the exit status and `ran` or `refused`. Never the password, a token, the output or the environment.

Programs run as root must be root-owned and not writable by group or others along their path. A Homebrew binary fails this check, so for example an elevated network scan falls back to unprivileged.

### Optional Touch ID for sudo

This is a macOS PAM setting; SudoLens never creates or edits PAM files. If you enable it, preserve any existing `/etc/pam.d/sudo_local`, follow Apple's template for your macOS version, and keep a working password path.

### Troubleshooting

- "cannot run the askpass program": confirm the helper script exists and is executable in the installed package.
- Authorization accepted but the command fails: run the displayed command in Terminal to see whether it reports its own permission or policy error.
- "refusing to elevate under CI or a test run": the `CI` or `PYTEST_CURRENT_TEST` environment variable is set. Intended.

## 4. Testing safely

For developers and reviewers:

- **Tests never elevate.** The door refuses under CI or pytest unless a runner is injected. Inject a stub runner (`runner=` on `run_privileged`, or the module's `priv_runner`) that records the argv and returns a canned `(code, stdout, stderr)`.
- **Point the state folder at a temporary directory** (the home-override environment variable) so ledgers, backups and restore lists never touch your real state.
- **Use temporary trees and a stubbed macOS runner** for every mutation; no test may change real ownership, membership, TCC, launchd or `/etc/hosts`.
- Every mutation needs: a dry-run test, a no-token-no-change test, a token-for-another-plan-no-change test, a bound-token-applies test, and a refusal test for its protected targets.
- Never hand a real token to an agent or script, and never run `sudo`, state-changing commands or `--elevate` from automation. Real elevation is checked only by a person, using [real-host-verification.md](real-host-verification.md).

## Opt-in elevated reads

Some root-only reads are available as explicit, approved, read-only audits: `sudolens identity audit sudo --elevate`, `sudolens security check sudoers --elevate`, `security check filevault --elevate` and `security check pf-rules --elevate`. Each prompts once, naming the exact command; `--dry-run` prints the command and runs nothing. Without `--elevate` each reports `elevation-needed` and does nothing. Secure Token flags are read without elevation (`security check secure-token`).

## Open items

- **L5, wrapper allowlist.** The door checks only `argv[0]`. A command that is a wrapper (`find -exec awk`, `perl`, `env`) is trusted by review of its fixed argv. Reviewers must read the whole argv of any new privileged call.
- **L6, prompt per step.** A multi-step privileged action asks for the password once per step, and cancelling midway can leave partial state. Keep privileged actions short and idempotent.
- The door is not a boundary against malware that already runs as your user (it can call `sudo` itself). The ledger is a record by SudoLens, not tamper-proof evidence.
- Full Disk Access is only detected, never requested.
