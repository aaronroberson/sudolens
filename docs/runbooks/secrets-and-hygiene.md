# Secrets and hygiene

Rules for keeping credentials and host-identifying data out of the SudoLens repository, its fixtures, its output and its packages. This page states lessons and rules only; it contains no real credentials, hosts or addresses.

## 1. Never committed

- `.env*` files, API keys, tokens, passwords, private keys, signing secrets.
- URLs with embedded credentials (`scheme://user:password@host`), including camera, NAS and router streams.
- Configuration or backups of unrelated projects (camera stacks, other apps). They do not belong in this repository at all.
- Tool and editor state that records local identity (agent settings, codebase indexes, local MCP configs).
- Raw captures from a real Mac (`tests/fixtures/cli/live/` and similar stay git-ignored).
- Real user names, host names, home paths, e-mail addresses, MAC addresses, serial numbers, hardware UUIDs, public IP addresses, or real third-party application inventories.

## 2. Lessons that shaped these rules

- **Removing a file does not remove it from history.** A credential that reached a public remote must be treated as disclosed and **rotated**; rewriting history only reduces future exposure. Rotation comes first.
- **Default secret scanners miss common shapes.** gitleaks' default rules did not recognize basic-auth stream URLs or passwords in `.env`-style files. A custom rule is needed.
- **Captured fixtures leak more than credentials.** Fixtures recorded from a developer's Mac carried real application names, launch agents and firewall exceptions, which fingerprint a person. Synthetic fixtures avoid this entirely.
- **Unrelated projects in one repository widen the blast radius.** A single repository held another project's secrets; the new repository starts clean and excludes such folders.
- **Clean history is cheaper than cleanup.** The new repository is created from tracked files only, with the exclusion list applied before the first commit.

## 3. Automated guards

| Guard | State |
|---|---|
| `.gitleaks.toml`: gitleaks default rules plus a custom rule for `scheme://user:password@host`; the pre-commit hook runs `gitleaks git --staged` when gitleaks is installed | Implemented |
| `gitleaks dir` over the tracked files and `gitleaks git` over the full history before the first push | Required release precondition; clean at repository creation |
| GitHub secret scanning and push protection on the remote | Enable when the remote is created |
| `tests/test_fixture_hygiene.py` | Implemented: fails on a real user or host name, a home folder outside the synthetic set, a public IPv4 outside documentation ranges, a non-zero MAC, a non-synthetic UUID, an off-domain e-mail, or a known real application name |
| State-path guard test (no literal state paths outside `sudolens/state.py`) | Implemented |

The custom rule lives in `.gitleaks.toml` (`url-embedded-credentials`): it matches `scheme://user:secret@host` and allows documentation placeholders such as `user:password@host`. Scan commands (gitleaks 8.x):

```bash
git ls-files -co --exclude-standard | tar -cf - -T - | tar -xf - -C "$(mktemp -d)"   # tracked tree to a temp folder, then:
gitleaks dir <that-folder> --config .gitleaks.toml --redact
gitleaks git . --config .gitleaks.toml --redact                                       # full history
```

## 4. Fixture rules

- Build fixtures with the builder scripts (`scripts/build_*_fixtures.py`); tests fail when committed fixtures drift from the builders.
- Use only synthetic identities: `/Users/user` or `/Users/alice|bob|carol`, `example-host`, `example.com`, `com.example.*` bundle ids, zero MACs, synthetic UUIDs.
- Addresses: loopback, private ranges, or documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Key and token fixtures must be obviously fake (for example a body reading `SYNTHETIC-NOT-A-KEY-MATERIAL`).
- `scripts/capture_fixtures.py` redacts host, user, UUIDs, MACs, IPs and e-mail, but cannot recognize third-party application names. Any recapture from a real Mac needs hand review before commit; the hygiene test is the backstop, not the review.

## 5. Runtime hygiene (what the tool itself must never emit)

- No secret becomes an input default, output field, log line, report entry or AI payload.
- Directory reads request attributes by name, so password hashes are never fetched. Keychains are never dumped. Private keys are opened only to read their first line; passphrase checks discard output. Credential files are checked for a token-looking entry and reported as a boolean, never with the value.
- Process command lines (which can hold credentials) are omitted from listings unless explicitly requested and are masked when displayed.
- AI API keys are read from stdin only and stored in the Keychain only.
- Masking (`sudolens/redact.py`, `--redact-ips`) is best effort; anything shared must be reviewed by a person.
- Files written by the tool are 0600 in 0700 folders; writers refuse symlinks.

## 6. If a secret is committed

1. Stop. Do not push (or, if pushed, assume disclosure).
2. Rotate the credential at its source.
3. Remove it from the working tree and add the path to `.gitignore`.
4. If the commit is unpushed, amend or drop it. If pushed, decide with the owner whether to rewrite history; rotation is required either way.
5. Add a test or scanner rule that would have caught it.
