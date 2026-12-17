# SudoLens brand

Status: name, tagline and command decided by the owner (2026-12-15). Trademark search not yet done; see [Verify before publishing](#verify-before-publishing).

## Identity

| Element | Text |
|---|---|
| Name | SudoLens |
| Command and package | `sudolens` |
| Tagline | SudoLens: Your Mac, in privileged sight. |
| Subline | Local-first macOS security and privacy auditing, monitoring, forensics, and remediation. |

## README opener

> SudoLens shows you what your Mac is really doing: connections, startup items, permissions, keys and forensic traces, in one place, down to the layers other tools can't read.

The README must also say, early and plainly, that SudoLens does **not** run as root by default and asks for administrator rights only on an explicit action.

## Four highlights

1. **One console for the whole picture.** Network, persistence, permissions, accounts and keys, and forensic traces live in one TUI and one command grammar. Most tools cover one slice, such as a firewall, a malware scanner or a hardening checklist.
2. **Sees past the surface.** With approval it reads what ordinary tools can't: root-only state such as sudoers, FileVault, pf rules, packet capture, and filesystem artifacts such as quarantine and provenance attributes. This is where "privileged sight" earns its name.
3. **Findings turn into action.** Audits point to a next step: a dry-run fix where a safe automatic change exists, and plain manual steps where it does not. (Full coverage is a goal, not a current fact; see below.)
4. **Local-first.** The data stays on your Mac, and the AI helper defaults to a local model.

## Positioning decisions

- Lead with the whole picture (one console, one grammar), not with the privileged layers.
- Consent and approval are a requirement of the product, and they belong in the trust section of the README, not the headline.
- Do not lead with fear. The tool reports what the Mac is doing; it does not claim to catch attackers.

## Naming rationale

- "Sudo" signals the privileged layer the tool can read with consent; "Lens" signals observation first, change second.
- `sudolens` is the only command name. Rejected short forms: `sl` (collides with the Homebrew `sl` formula) and `slens` (a second name to learn). There are no aliases and no shim for the former name.

Rejected product names: Vigil, Cordon, Kestrel, MacWarden (crowded field), macHard (too close to an existing `macharden` project).

Availability checked 2026-12-15: PyPI `sudolens` and Homebrew `sudolens` free; `sudolens.dev`, `.io` and `.app` free; `.com` taken; no existing product found under the name. Recheck before publishing.

## Verify before publishing

| Item | Status | What closes it |
|---|---|---|
| "No telemetry" claim | **Open.** Stated in the inherited README and security policy, not independently verified | A network audit of the shipped package (normal commands, TUI start, install) showing no outbound connections except the documented network and hosted-AI features |
| "Every audit has a fix" | **Open; it is a goal.** Some findings are manual-only by design (for example removing an administrator or a plaintext credential file) | Phrase as "every finding carries a remediation: an automatic fix, manual steps, or a reason it cannot be fixed", and only once the remediation gate covers every domain |
| USPTO search for "SudoLens" and the tagline | Not done | Search result recorded by the owner |
| README states early that the tool does not run as root by default | To do in the README rewrite | README review |
| Domain and package availability | Checked 2026-12-15 | Recheck on the day of publishing |
