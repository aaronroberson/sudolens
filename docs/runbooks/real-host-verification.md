# Real-host verification checklist

Everything here has passed tests with stubbed runners and synthetic data but has **not** been confirmed on a real Mac. One person runs it, in one or more sessions, at an interactive terminal. Agents must not run it: items need a password dialog, a TCC change or a state change.

## Rules

- Make a Time Machine or manual backup first. Do not use a Mac you cannot afford to reconfigure.
- Work top to bottom; risky items come last. Stop at the first surprise and note it.
- Always run `--dry-run` (or the preview) before `--apply` and check the rollback.
- Record each line as `ok`, `fail: reason` or `skipped`, plus macOS version and hardware (results vary by machine). File each `fail` as a backlog item; do not fix and rerun silently.
- Do not paste real user names, host names, addresses or keys into the recorded results.

## 0. Environment

1. `sudolens --version`, `sudolens --help`, `sudolens` with no arguments opens the TUI (never exercised from an installed wheel).
2. `sudolens tools check environment` shows no helper or permission errors; `--paths` on a Mac with a world-writable PATH entry and a group-writable state folder flags both.
3. Repeat item 1 on Intel and with the current macOS Python if those are in the support matrix (only Apple silicon and one Python have been tested).

## 1. Elevation path (Decision 3)

Run as an administrator in a normal Terminal, never as root. Each step says what to expect.

1. `sudolens identity audit sudo` exits 0 with status `elevation-needed` and a hint naming `--elevate`; no dialog appears.
2. `sudolens identity audit sudo --elevate --dry-run` prints the `awk` command over `/etc/sudoers`; nothing runs and no ledger line is added.
3. `sudolens identity audit sudo --elevate` shows a y/N prompt naming the command, then the macOS administrator dialog. Rules appear and files show `via: administrator`. Cancel the dialog once: a clean `elevation-needed` result, exit 0. Confirm the one fixed `find ... -exec awk` prints `/private/etc/sudoers` and any `sudoers.d` files (exit 1 from `find` is normal when `sudoers.d` is absent).
4. `tail -3 ~/.sudolens/state/privilege_ledger.jsonl` shows entries with `control_id audit.elevated.sudoers-read`, `via osascript`, the full command and a real `exit_code`. `grep -c` for your password and for `sudolens_` tokens returns 0. `ls -l` shows `-rw-------`.
5. `sudolens security check pf-rules --elevate`, `security check filevault --elevate`, `security check sudoers --elevate`: each asks once. Confirm `visudo -c` leaves no lock or temp file (`ls /etc/sudoers*`) and `pfctl -sr` output is plausible (anchors such as `com.apple/*`). `security check secure-token` needs no dialog.
6. Without `--elevate` each of these prints `elevation-needed` and does nothing.
7. TUI: launch `sudolens tools run tui` and run a `needs_root` command (for example firewall stealth on, with `--dry-run` first). The askpass dialog appears and accepts the password; `sudo -k` semantics hold (a second privileged step prompts again); cancelling gives a clean failure; `ps` shows `python` running as your user, not root.
8. `sudolens security set firewall enabled on --dry-run` prints the command; then run it for real in the TUI and undo it.
9. `sudolens forensics list recent-files --trace` (fs_usage): approval prompt then password; the trace ends on its own after the window; events name processes. Confirm no `fs_usage` or `perl` process is left behind (`pgrep -l fs_usage`).
10. `sudolens system watch snapshots NAME --interval 5`: the interval is raised to 30 s (a notice says so). Watching creates no snapshot. On drift of a setting it offers a restore on a terminal (`--on-drift ask`, the default) and otherwise prints an alert once per drift; drift outside `settings` (for example DNS) is only reported. With `--on-drift restore` (or `--auto-restore`) it restores unattended: firewall, stealth mode and captive portal (administrator rights) and Bluetooth turning on are reported, not applied; a restore that applies something saves one `pre-restore-*` snapshot first, once per drift episode, and none when nothing applies. Start a second watch while one runs: it refuses (the pid file is held with an exclusive lock, mode 0600, and is removed only by the watcher that owns it).
11. Askpass hardening: `ls -l sudolens/tui_askpass.sh` is owner-writable only. Set `SUDO_ASKPASS` to a world-writable copy and run a `needs_root` command: refused with a message. `sudo -n true` right after a TUI elevation still asks (no cached ticket).
12. Sharing: `sudolens security remove share NAME --dry-run`, then (only if you want to) the real remove from the TUI. `security add share ./relative` from the TUI asks first, then shares the resolved path.
13. `sudolens security set setting display-sleep 10` from the TUI prompts once.

## 2. Read-only commands against real data

1. **System health.** `system check`, `check memory`, `check jobs`, `check disk --path /Applications`, `watch health --duration 5`. Compare with Activity Monitor, `vm_stat`, `sysctl vm.swapusage` and `df -h /`. Confirm a healthy job is not listed as `NOT-RUNNING`; if possible observe a job really in `DEAD-PIDFILE` or `NOT-RUNNING`.
2. **Autoruns.** `system list autoruns`, `audit autoruns`, `list login-items` match System Settings; background items from `sfltool` either load or are reported as a timed-out source.
3. **Identity.**
   - `identity audit sudo` once as an administrator; compare with `sudo visudo -c`.
   - `identity audit users`: the "root appears enabled" rule, Secure Token reading, `fdesetup status` on a Mac with FileVault off.
   - `identity list members GROUP` through real nested groups.
   - `identity audit permissions`: ACLs with inherited entries, other users' home folders, a real Full Disk Access denial (reported as partial).
   - `identity list ssh-keys`, `audit ssh`: FIDO (`sk-`) and certificate keys, a key with unsafe permissions, a passphrase stored in the macOS agent.
   - `identity list keychains`, `audit keychain`: a locked keychain, over ssh with no GUI session, the System keychain.
   - `identity list sessions`: a real remote ssh login, Screen Sharing and Remote Management, IPv6 foreign addresses.
   - Bare `identity audit` runs all six.
4. **Forensics.** `forensics audit volume`, `show file`, `check correlation`, `show spotlight` on a real external drive, including FAT or exFAT with real AppleDouble sidecars; confirm trailing NUL is stripped from attribute names; confirm correlation host sources on a real Mac. `forensics watch files --system` against system folders; review `forensics audit files` severities against a real LaunchAgents folder.
5. **Network.** `network run scan`, `run camera-sweep` (these send traffic: run only on your own network), `show dns`, `show http`, `capture traffic`; check output shapes from `dscacheutil` and `tshark`.
6. **Full Disk Access denial.** Revoke FDA from the terminal for one command: the message names Full Disk Access and the command exits partial or unavailable, never with a stack trace. Restore FDA afterwards.

## 3. Prompts and gates at a real terminal (nothing applied)

1. `tools fix --plan`, then `--apply` and answer `n`: every step prints before the y/N and nothing changes.
2. Token expiry: mint an approval, wait past its lifetime, apply: refused. Plan change: mint, change the situation, apply: refused with "This Mac changed since the plan was made".
3. `forensics remove artifacts`: the typed-path confirmation at a real terminal; the TUI confirmation dialog with a long plan.
4. `tools run workflow NAME --execute` with a saved read-only workflow: steps print first; the 120 s timeout and 2000-character cap behave on a slow or chatty step.
5. TUI at 80x24 and wide: keys `1`–`7`, tab focus ring, Health, Identity and Tools pages, the remediation review flow (preview, per-action approval, apply), the provider configuration form.
6. AI: `tools configure provider` for a hosted provider **without** `--allow-cloud` refuses and saves nothing; with it, the key reaches the Keychain only and never appears in argv, config or output. `tools ask --context` against a hosted provider prints the stderr notice. `tools test provider` for a hosted provider only if intended. `tools watch ai` over several iterations.

## 4. Controlled state changes (reversible, one at a time)

Use a test item each time, dry-run first, then verify the rollback.

1. **Sharing.** `security disable sharing guest` (run once before); `security remove share`, `add share`, `disable sharing all`.
2. **Privacy.** `privacy capture permissions` (backup), then `privacy reset permissions` on one harmless entry. Confirm restore remains unsupported as documented.
3. **Autoruns.** `system disable agent` / `enable agent`, `start agent` / `pause agent` on a test LaunchAgent; `remove agent` keeps the plist in the recovery folder; login-item add/remove.
4. **Fix engine.** `tools fix --apply --scope shell` on a copy of the zsh startup files (confirm the backup; force a failing write to confirm rollback); `--scope permissions` on a file you made loose; `--scope terminal` on throwaway iTerm2 preferences; `--scope deps` with a harmless `brew install` and its `brew uninstall` rollback.
5. **Identity fix.** `identity fix keychain` (dry run), then `--apply`; confirm with `security show-keychain-info` that lock-on-sleep and the one-hour timeout are set, that a restore list was written, and that a re-audit no longer reports no auto-lock. `identity fix ssh --apply` on a copy of a key with mode 644 becomes 600; a `0o440` file becomes `0o400`, never wider. This is the human review Decision 2 requires.
6. **Forensics clean.** `forensics remove artifacts` preview, then `--apply` on a temp folder on an external volume (`.Trashes/<uid>`), then into `~/.Trash` (may need FDA). `--type xattr` and `--type quarantine` on a real downloaded file (`xattr -s -d`). Check the 15 s scan budget on a large home folder. Confirm system folders are refused.
7. **Network.** `network kill process` on a process you own; then another user's process (expect refusal, or an elevation prompt with `--elevate`). `network block hosts`, `reset hosts`, `restore hosts` on `/etc/hosts` with `--dry-run` first; confirm the backup (0600) and the managed block. Each `--elevate` capture path (`capture traffic`, `show http`).
8. **Snapshot.** Use a throwaway snapshot name each time.
   - `sudolens snapshot capture ../x`, `a/b`, `.x` and a 65-character name are refused (exit 2). `ls -ld ~/.sudolens/snapshots` shows `drwx------` and the snapshot file `-rw-------`.
   - `sudolens system restore snapshot NAME --dry-run` prints the plan, changes nothing and creates no `pre-restore-*` snapshot. A snapshot with firewall on, restored after you turn the firewall off, plans `change False -> True`.
   - Real restore: the plan prints, one y/N prompt appears (answer `n` first: nothing changes), then a `pre-restore-<timestamp>` snapshot is saved and the change is applied (administrator dialog for firewall, stealth and captive portal). Restoring that `pre-restore-*` snapshot undoes it.
   - Turning the firewall or stealth mode off by restore is refused with a message naming `--allow-weaken`; with the flag it proceeds after the prompt. `--force` does not exist: snapshot commands refuse any option they do not know (`unknown option --force`, exit 2) before doing anything. With `--allow-weaken` a y/N is not enough: the restore needs an approval token, which the TUI mints after you confirm the plan (the refusal prints the exact target).
   - FileVault and Gatekeeper differences print `not restorable here` with the System Settings path and are not counted as failures. A hand-edited snapshot with `"firewall": "false"` is refused as non-boolean.
   - `snapshot capture` and `diff` on a Mac with several network services (including one whose name has spaces or quotes): DNS and proxy facts appear per service.
9. **Shell audit repair.** On a copy of your zsh startup files (HOME pointed at a scratch folder): `sudolens system audit shell --fix --scope all` prints a diff and a y/N prompt before each write (answer `n`: file unchanged, exit 2) and never edits PATH lines (PATH findings print `manual:` with the file and line). `--ai` without a terminal (for example piped) always exits 2, with no override; `--no-confirm` only skips the guided-menu prompt and never the per-write diff and approval; the AI is never asked about PATH findings and its edits touching `PATH=`, `path=(` or `export PATH` are rejected. Backups under `~/.sudolens/backups/shell_audit/` are `drwx------` and `-rw-------`; a symlinked `.zshrc` is refused.
10. **Identity mutations beyond `identity fix`** (group membership, chown, key removal): not built; skip.

## 5. After the session

- Revoke anything granted only for the test (Accessibility, Full Disk Access).
- Remove test agents, login items, shares and hosts entries.
- Record results (no personal identifiers) in the project's tracking issue or backlog.
