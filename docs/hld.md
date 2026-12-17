# SudoLens high-level design

Status: target design for the first SudoLens release. SudoLens is the successor to a private project that used the working name `msp`; this repository starts with a clean history and a fresh version (0.1.0). That earlier name survives only in three compatibility spots (the hosts-file block marker, the `~/.msp` state migration and the Keychain service migration). Implementation details and decision records are in [tech-spec.md](tech-spec.md); brand and claims are in [brand.md](brand.md).

## 1. Purpose and audience

SudoLens is a local-first macOS command-line tool and terminal UI for auditing, monitoring, forensics and remediation of a Mac's security and privacy state.

Audience:

- **Primary:** technically capable Mac owners (developers, security-minded individuals) who want to see and fix their own machine's posture without an MDM or a cloud agent.
- **Secondary:** security practitioners who need a scriptable, JSON-emitting inspector for a single Mac during triage.
- **Not targeted (first release):** fleet management, MDM replacement, continuous endpoint detection, or anything needing a resident privileged helper.

Distribution target is an open-source Python package (wheel and sdist), MIT licensed, Python 3.10 or later, macOS only.

## 2. Thesis: the whole picture

Most Mac security tools cover one slice: a firewall, a malware scanner, a hardening checklist, a network monitor. The useful questions cross those slices: *what is listening, who started it, what permissions does it hold, which account owns it, and what traces did it leave?*

SudoLens answers them from one console, with:

1. **One command grammar** across every area (`sudolens <domain> <verb> <object>`).
2. **One finding model** with one severity scale, so findings from any area sort and filter together.
3. **One remediation engine** behind one approval gate, so every change is previewed, authorized and re-checked the same way.
4. **Consented depth (privileged sight):** unprivileged by default, with root-only state (sudoers, FileVault, pf, packet capture, protected filesystem artifacts) readable only after an explicit, per-action approval.

## 3. Seven-domain model

Every command belongs to exactly one domain. TUI keys `1` to `7` open the domains in this order.

| # | Domain | Covers | Typical reads | Typical changes (gated) |
|---|---|---|---|---|
| 1 | `security` | Firewall, Gatekeeper and signatures, sharing and remote-access services, terminal (iTerm2) hardening, rule-based audits | firewall state, audit against a profile, sharing exposure | firewall settings, share removal, guest access off |
| 2 | `privacy` | TCC app permissions, privacy settings and services | permission list and audit, settings status | permission reset, backup, setting enable/disable |
| 3 | `system` | Host health (memory, jobs, disk), persistence ("autoruns": launch agents, daemons, login items, cron), shell startup, configuration snapshots | health check, autoruns audit, shell timing | agent enable/disable/add/remove, shell fix, snapshot restore |
| 4 | `network` | Sockets and connections, bandwidth, LAN discovery, traffic capture, hosts file | listening ports, connections, DNS/HTTP observations | process kill, hosts block/reset/restore |
| 5 | `identity` | Accounts, groups, sudoers, sensitive-path permissions, SSH keys, keychains, sessions | user and group lists, sudo and permission audits | permission narrowing, keychain auto-lock (more planned) |
| 6 | `forensics` | External volumes, AppleDouble sidecars, extended attributes, Spotlight stores, file-change monitoring | volume audit, file inspection, recent and new files | artifact removal to Trash |
| 7 | `tools` | Cross-domain scan, environment check, the fix engine, workflows, presets, reports, AI helper, configuration, TUI | scan, environment check, report | fix apply, preset apply, workflow run |

Root shortcuts: `scan`, `doctor`, `fix`, `health`, `tui`. Running `sudolens` with no arguments opens the TUI.

## 4. User-facing surfaces

### CLI

- Verb-first grammar; every command supports `--json`, emitting a typed envelope (`kind`, `data`, `errors`, `access_errors`, `meta`).
- Mutating commands support `--dry-run`, print the exact change, and require approval for real runs.
- Exit codes are documented per command (for example health: 0 healthy, 1 warnings or unavailable sources, 2 critical).

### Textual TUI

- Pages, tabs, forms and confirmations are declared in a TOML manifest; the Textual runtime renders them and invokes the CLI as a subprocess. There is no second implementation of any command in the UI.
- Approval confirmations show the exact plan; the TUI mints a token bound to that plan and passes it to the CLI.
- Administrator actions from the TUI use `sudo -A -k` with a native hidden-password dialog, one operation at a time; the TUI process itself stays unprivileged and the password is never stored or logged.

### Machine contract

The manifest and a generated command catalog are the contract between CLI, TUI and tests: arguments, output entity, risk class, success codes, fixtures and page placement for every command.

## 5. Data flow

```mermaid
flowchart LR
    subgraph Collect["Collectors (unprivileged by default)"]
        C1[macOS tools: launchctl, dscl, security, lsof, nettop, ...]
        C2[files and plists]
    end
    subgraph Model["Model"]
        R[Typed records]
        F[Findings, canonical severity]
        B[Scan bundle, versioned]
    end
    subgraph Act["Remediation"]
        P[Plan: fix action, manual steps, or not fixable]
        G[Approval gate]
        X[Executor / privilege broker]
        V[Re-check: verified true/false/unknown]
    end
    C1 --> R
    C2 --> R
    R --> F --> B
    F --> P --> G --> X --> V
    V --> F
```

1. **Collect.** Collectors read state as the current user. A source that needs root or Full Disk Access is reported as unavailable with the reason; collectors never prompt.
2. **Model.** Output becomes typed records; checks emit findings on one canonical severity scale (`info`, `low`, `medium`, `high`, `critical`). Scans persist a versioned bundle; older bundles stay readable.
3. **Remediate.** The goal is that each audit finding carries exactly one remediation form: an automatic fix action, manual-only guidance with exact steps, or "not fixable" with a reason. This is enforced by one test today, not yet by a gate over every domain, and some findings are manual-only by design. Fixes run only through the single `tools fix` engine (domain `fix` verbs are thin routes into it), behind the approval gate.
4. **Verify.** After an applied action the engine re-reads the state it changed and records `verified` as true, false, or unknown when the state could not be read.

## 6. Local-first and AI stance

- All collected data, ledgers, backups and reports stay under a single local state directory (`~/.sudolens`), owner-only where they hold evidence.
- The AI helper is optional and **`local_only` is the default.** Local providers (Ollama, Apple on-device, OpenVINO) are preferred by auto-detection. Hosted providers are refused until the user opts in explicitly; outbound payloads are masked first, and live diagnostics are attached to a hosted request only on explicit request, with a notice.
- API keys are read from standard input only and stored in the macOS Keychain.
- **Open claim:** "no telemetry, analytics or update checks" is the design intent but has not been verified by a network audit. It must not be published as fact until it is (see [brand.md](brand.md)).

## 7. Trust model in brief

SudoLens is both the auditor and potentially the most privileged process on the machine it audits. The design invariants:

- **Approval in the engine, not the UI.** Every mutation passes `sudolens/gate.py`. Risk classes: `read` and `safe_write` (auto-allowed, logged), `confirm` (interactive y/N or a token), `dangerous` (token only). Tokens are short-lived, single-use and bound to the exact target, usually a digest of the previewed plan. If the host changed since the preview, the apply is refused.
- **One privilege door.** All elevation goes through `run_privileged` in `sudolens/privilege.py`: argv lists only (no shell strings), a trusted-binary check on `argv[0]`, a scrubbed environment, `sudo -A -k` with the askpass dialog from the TUI (no cached sudo ticket, so one approval covers one operation) or the native administrator prompt otherwise, token binding to the exact argv, and an append-only privilege ledger that records the full command with secret-looking values masked. The door guards against mistakes; it is not a boundary against malware already running as the user.
- **No unattended elevation.** Collectors, tests, CI and unattended agents never elevate; the broker refuses under automation unless a stub runner is injected. There is no resident privileged helper.
- **Change never widens access.** Fixes narrow permissions, take a backup or restore list first, refuse symlinks and protected system paths, and re-check at apply time.
- **Evidence raw, presentation masked.** Masking is applied at output, export and the AI boundary. Masking is best effort.
- **FDA caution.** Granting Full Disk Access to a terminal grants it to every unsandboxed program run from it; documentation must recommend the narrowest grant.

## 8. Quality gates

Gates are scripts, not opinions. A change is done when `scripts/check_all.py` passes:

- generated-file drift (manifest seed, coverage, command catalog);
- route table and grammar (every manifest argv reaches a route; the word after the domain is an approved verb);
- manifest contracts (typed props, page links, bindings);
- rule sources (profile membership agrees with the mSCP baselines each profile claims);
- full test suite with stubbed runners and synthetic fixtures; fixture hygiene;
- wheel contents; optional clean-machine install test.

Local git hooks enforce the fast gate on commit and the full gate on push. Hosted CI is written but optional; the hooks are the real gate until CI runs.

## 9. Roadmap and open work

Ordered by what blocks the first public release.

| # | Item | State |
|---|---|---|
| 1 | **Elevation unification.** Done: every elevated call goes through `run_privileged`; the broker's `elevate` path really elevates; no direct `sudo` caller remains; the TUI no longer runs whole commands as root; elevated read-only audits exist (`identity audit sudo --elevate`, `security check sudoers\|filevault\|pf-rules`). Open: L5 (wrapper allowlist) and L6 (one prompt per privileged step) | Implemented, stubbed-tested; see [tech-spec §6](tech-spec.md#6-privilege-broker) |
| 2 | **Real-machine verification** of every privileged, FDA-dependent or state-changing path | Open; checklist in [runbooks/real-host-verification.md](runbooks/real-host-verification.md) |
| 3 | **Identity mutations** (`identity fix` permission narrowing and keychain auto-lock) | Built and safety-reviewed; not yet run on a real host, which the identity-mutation rules (tech-spec Decision 2) require before relying on it. Group membership, chown and key removal not built. No `restore` replay command yet |
| 4 | **Snapshot safety rewrite** (`system ... snapshot`): name validation, argv-only capture, restore on the fix engine, no unattended auto-restore, private file modes | Open; known defects documented in the tech spec |
| 5 | **Remediation coverage gate**: every audit finding has a remediation form, enforced by the gate rather than a single test; domain `fix` verbs beyond `identity` and `system ... shell` | Open |
| 6 | **Evidence retention (D9)**: 30-day retention for old reports and snapshots (never ledgers), a config key, and a dry-run-default `forensics` purge command | Decided, not built |
| 7 | **Release items**: checksums and build identifier, release notes, tested rollback and reinstall path, CI running, network audit behind the "no telemetry" claim | Open; see [runbooks/release.md](runbooks/release.md) |
| 8 | Rule coverage: raise implemented CIS/mSCP coverage by adding rules, not remapping | Open, continuous |
| 9 | Secure Keyboard Entry (security domain, D8): detection plus manual steps first; the automatic toggle needs Accessibility UI scripting and is deferred. Also sharing services needing root, legacy TUI retirement, slow-collector progress and timeouts | Backlog |

The verb-first grammar migration is complete for all seven domains; the grammar gate has no pending domains.

### Lessons carried forward

- Build on the existing contract machinery (manifest, envelopes, records) instead of designing parallel schemas.
- Freeze shared contracts (command ids, argument specs, output records) before parallel work; one owner per file.
- Every unclear behavior becomes a numbered decision with a safe default; agents do not invent CLI semantics.
- Validate from an installed artifact, not only the checkout; manifest resources are runtime data.
- Thresholds that vary by machine (timing, memory) must not gate anything until baselined on more than one Mac.
- Handoffs list exact commands run and a "not verified" section; written claims are never a substitute for a passing script.
