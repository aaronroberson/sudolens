<p align="center">
  <img src="assets/sudolens-logo-dark.png" alt="SudoLens — Security & Forensics for macOS" width="640">
</p>

# SudoLens

**SudoLens: Your Mac, in privileged sight.**

Local-first macOS security and privacy auditing, monitoring, forensics, and remediation.

SudoLens shows you what your Mac is really doing: connections, startup items, permissions, keys and forensic traces, in one place, down to the layers other tools can't read.

> **SudoLens does not run as root by default.** Everything starts as your own user. When a check or a change needs administrator rights, SudoLens asks for them for that one action, shows you the exact command first, and records the elevation in a local ledger. Nothing elevates in the background, in scans, or in tests.

## What it gives you

- **One console for the whole picture.** Network, persistence, permissions, accounts and keys, and forensic traces are in one terminal UI and one command grammar. Most tools cover one slice, such as a firewall, a malware scanner or a hardening checklist.
- **Sees past the surface.** With your approval it reads what ordinary tools can't: root-only state such as sudoers, FileVault and pf rules, packet capture, and filesystem artifacts such as quarantine and provenance attributes.
- **Findings turn into action.** Audits point to a next step: a dry-run fix where a safe automatic change exists, and plain manual steps where it doesn't. Not every finding can be fixed automatically.
- **Local-first.** Reports, snapshots and ledgers stay on your Mac, and by design SudoLens sends nothing to its developer (no telemetry). Some checks do contact third parties: the update scan runs `softwareupdate --list`, so macOS contacts Apple. The AI helper defaults to a local model; hosted providers are refused until you opt in.

## Who it's for

SudoLens is built for the person handed "IT" as a second job: a small organization with Macs to look after and no dedicated security staff. The goal is not another dashboard of raw warnings. It is a clear answer to three questions: what is this Mac doing, what changed, and what should I do next — in plain language, with the evidence attached and the risky steps gated behind explicit approval.

## Status

SudoLens is a working local-first tool under active development. It is not on PyPI or Homebrew yet; today you install it from a checkout (below). The near-term roadmap is packaged one-command install, a guided first audit that ends in a plain-language report, scheduled drift checks with clear alerts, and pilot use with small organizations so the findings and fixes are shaped by real machines, not lab assumptions.

## Requirements

- macOS, Python 3.10 or newer. Linux and Windows are not supported.
- Optional helpers, installed only when you choose to (`sudolens tools check environment` lists them): `fswatch`, `nmap`, Wireshark's `tshark`, `exiftool`, `ollama`.

## Install

SudoLens is not published to PyPI yet. Install from a checkout:

```bash
git clone https://github.com/aaronroberson/sudolens.git sudolens && cd sudolens
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/sudolens --version
```

To put `sudolens` on your PATH instead of using the venv, install it as a tool with [uv](https://docs.astral.sh/uv/):

```bash
uv tool install --editable .
sudolens --version
```

The only console script is `sudolens`. Running it with no arguments opens the terminal UI.

## Quick start

```bash
sudolens tools check environment          # dependencies, health checks, latest scan
sudolens security show status             # firewall, FileVault, Gatekeeper and more, as you
sudolens tools run scan quick             # fast scan
sudolens network list ports               # what is listening, and which process owns it
sudolens system audit autoruns            # launch agents, daemons, login items, cron
sudolens identity audit                   # users, groups, sudo, permissions, ssh, keychain
sudolens tools fix --plan                 # build a fix plan from a fresh audit; changes nothing
```

Add `--json` to any command for a typed JSON envelope. `sudolens --help` lists the root options; `sudolens <domain>` lists a domain's commands. [docs/command-catalog.md](docs/command-catalog.md) lists every command with its risk class.

## The command grammar

```
sudolens <domain> <verb> <object> [target] [flags]
```

The word after the domain is always a verb (`list`, `show`, `audit`, `check`, `search`, `watch`, `capture`, `add`, `remove`, `enable`, `disable`, `set`, `reset`, `restore`, `block`, `kill`, `fix`, `run`, and a few more). A read-only verb with no object, such as `sudolens identity audit`, covers every object in the domain. Renamed commands are removed, not aliased. The grammar is enforced for all seven domains by `scripts/check_domain_contracts.py`.

| Domain | Covers |
|---|---|
| `security` | Firewall, Gatekeeper and signatures, sharing and remote access, iTerm2 hardening, rule-based audits, root-only checks (sudoers, FileVault, pf rules) |
| `privacy` | App permissions (TCC), privacy settings and services |
| `system` | Health (memory, jobs, disk), persistence (agents, daemons, login items, cron), shell startup, configuration snapshots |
| `network` | Ports, connections, bandwidth, LAN discovery, traffic capture, the hosts file |
| `identity` | Accounts, groups, sudoers, sensitive-path permissions, SSH keys, keychains, sessions |
| `forensics` | External volumes, AppleDouble sidecars, extended attributes, Spotlight stores, file-change monitoring |
| `tools` | Scan, environment check, the fix engine, workflows, presets, reports, the AI helper, configuration, the TUI |

Terminal UI keys: `1` to `7` open the domains in the order above, `0` the overview, `[` and `]` step through a domain's pages, `Ctrl+P` searches every screen and command, `?` lists the keys.

## Trust model

- **Unprivileged by default.** A source that needs root or Full Disk Access is reported as unavailable, with the reason and the next step. It is never silently skipped, and collectors never prompt for a password.
- **One door for administrator rights.** All elevation goes through a single function (`sudolens/privilege.py`, `run_privileged`). It takes an argument list, never a shell string, runs it with a scrubbed environment, and elevates for that one operation: `sudo -A -k` with a native hidden-password dialog in the TUI, or the macOS administrator prompt otherwise. No sudo ticket is cached or reused. It refuses to run under CI or tests.
- **Opt-in privileged reads.** `sudolens identity audit sudo --elevate` and `sudolens security check sudoers|filevault|pf-rules --elevate` read root-only state. Each shows the exact command (`--dry-run` shows it and runs nothing) and needs your approval per operation.
- **Approval is bound to what you saw.** Risky changes preview first. A real run needs an approval token that is bound to the exact previewed plan, single-use and short-lived, or an interactive yes. If this Mac changed since the preview, the apply is refused.
- **A local ledger.** Every elevation attempt, including refusals, is appended to `~/.sudolens/state/privilege_ledger.jsonl` (mode 0600) with the control id, the full command with secret-looking option values masked, how it was authorized and the exit status. Never the password or the output. It is an honest record by SudoLens, not tamper-proof evidence against malware that already runs as you.
- **Honest limits.** The door is not a security boundary against code already running as your user. Several privileged paths have been tested with stubbed runners only; what still needs a real-machine check is listed in [docs/runbooks/real-host-verification.md](docs/runbooks/real-host-verification.md).

Details: [docs/tech-spec.md](docs/tech-spec.md), [docs/runbooks/approvals-and-elevation.md](docs/runbooks/approvals-and-elevation.md) and [SECURITY.md](SECURITY.md).

## AI helper

`sudolens tools ask "what looks odd in my connections?"` can attach live diagnostics to a question. `local_only` is the default: Ollama, Apple on-device (`apfel`) and OpenVINO are auto-detected, and hosted providers are refused until you opt in (`sudolens tools configure provider --provider openai --allow-cloud`). Local or remote is decided by the address, not the provider name: an Ollama server on another host counts as remote and is refused while `local_only` is on. What is sent is masked first (best effort), and live diagnostics go to a hosted provider only when you ask. `sudolens tools watch ai` is different: with `local_only` off and a hosted provider configured, it sends masked command output to that provider on every interval until you stop it. API keys are read from standard input only and stored in the macOS Keychain, never passed as an argument.

## Data and configuration

State lives under `~/.sudolens` (override with `SUDOLENS_HOME`) and is written by `sudolens/state.py` only. Scan bundles, reports and snapshots describe your machine: treat them as sensitive.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
scripts/install_hooks.sh                        # once per clone
.venv/bin/python scripts/check_all.py --fast    # seconds
.venv/bin/python scripts/check_all.py           # adds the full test suite and the wheel check
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/hld.md](docs/hld.md) and [docs/tech-spec.md](docs/tech-spec.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
