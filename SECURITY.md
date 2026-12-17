# Security Policy

`sudolens` is a local-first macOS security and privacy CLI. It reads system state, and a few commands change it. This page says how to report a problem and what the tool does and does not do with privileges, the network and AI providers.

## Supported versions

The project is pre-1.0 and has no release branches. Only the latest tagged release (and `main`) receive fixes. Renames and removals ship without a deprecation period; see [CHANGELOG.md](CHANGELOG.md).

| Version | Supported |
|---|---|
| latest `0.x` release and `main` | yes |
| anything older | no |

Supported platform: macOS with Python 3.10 or newer. Linux and Windows are not supported and are out of scope.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability.

1. Use GitHub private vulnerability reporting on the repository (Security tab, "Report a vulnerability"), if it is enabled.
2. If it is not available, open a public issue that says only that you have a security report and asks for a private channel. Do not include details, exploit steps, secrets or real system data.

Include the `sudolens --version` output, macOS version, the command you ran, what you expected and what happened. Use synthetic or redacted output; never attach a real scan bundle, keychain listing, SSH key material or capture file.

This is a one-person project. Expect an acknowledgement within about a week and a fix or a written assessment on a best-effort basis. There is no bug bounty.

## Scope

In scope:

- A command that changes the system without the approval, dry-run or confirmation its documentation promises.
- Privilege escalation, command or argument injection, path traversal, symlink or race issues in anything `sudolens` runs or writes, including child processes it starts.
- Secrets or host-identifying data reaching output, logs, reports, fixtures or an AI provider when the documentation says they are masked or excluded.
- A packaging or supply-chain problem in the published sdist or wheel (unexpected files, host-specific data).

Out of scope:

- Findings that need an attacker who already runs code as you or as root.
- Reports that `sudolens` shows an accurate finding about your own Mac.
- Weaknesses in third-party tools it can call (`nmap`, `tcpdump`, `ollama`, and so on) or in macOS itself.
- A hosted AI provider's own handling of data you chose to send to it.

## What `sudolens` does with privileges

- Read commands run as you. Anything that needs root or Full Disk Access is reported as unavailable, with a hint. Collectors, tests and unattended runs never prompt for a password.
- Elevation happens only on an explicit user action, through the privilege broker (`sudolens/privilege.py`). Each elevation is recorded in an append-only ledger at `~/.sudolens/state/privilege_ledger.jsonl`. The ledger stores the full command with secret-looking option values masked, never the password, an approval token or the output. The broker refuses to run under CI or tests. See the privilege section of [docs/tech-spec.md](docs/tech-spec.md), which also lists the open items.
- Mutating commands support `--dry-run`, which prints what would run. Risky ones (`tools fix`, `forensics remove artifacts`, `network kill process`, `network block|reset|restore hosts`) preview first and require an approval token bound to the exact previewed plan; if anything changed since the preview, they refuse.
- Elevated child programs start from a clean environment, take argument lists rather than shell strings, and write only to private (mode 0600) files in private folders. Writers refuse symlinks.
- `sudolens` never runs `sudo` on its own initiative and never installs a persistent privileged helper.

Several privileged paths have been tested with stubbed runners only and are listed as unverified on a real machine in [docs/runbooks/real-host-verification.md](docs/runbooks/real-host-verification.md). Treat them with the same care as any tool that can change your system.

## What `sudolens` does with the network and AI providers

- The design intent is no telemetry, analytics or update checks: nothing is sent to the developer. This has not yet been verified by an independent network audit. Normal commands are not meant to make outbound calls of their own, with these documented exceptions: network commands (`network ...`) probe hosts you name or your local network, and the update scan runs `softwareupdate --list`, which makes macOS contact Apple's update servers.
- The AI helper (`sudolens tools ask`, `tools watch ai`, and the `--ai` shell repair) is the only SudoLens feature that can send data to a third party, and only if you configure a hosted provider (for example OpenAI) and turn `local_only` off. The preferred providers are local (Ollama, `apfel`, OpenVINO).
- Whether a provider is local is decided by its address, not its name: a loopback address (`localhost`, `127.0.0.1`, `::1`) is local, so an Ollama server on another host is refused while `local_only` is on.
- Live system diagnostics are attached to a question only when requested; for a hosted provider this needs an explicit `--context`, the text is masked first, and a notice is printed on stderr.
- `tools watch ai` repeats: with `local_only` off and a hosted provider configured, it sends masked command output (connections, autoruns, recent files by default) to that provider on every interval until stopped.
- API keys are read from standard input only, stored in the macOS Keychain, and never accepted as an argument or printed.
- Output and AI evidence pass through masking (`sudolens/redact.py`, `--redact-ips`). Masking is best effort: review anything before sharing it.

## Local data

State lives under `~/.sudolens` (override with `SUDOLENS_HOME`), written by `sudolens/state.py` only. Scan bundles, reports and snapshots describe your machine; treat them as sensitive and do not post them publicly.
