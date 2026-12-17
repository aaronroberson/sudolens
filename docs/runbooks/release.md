# Release runbook

How a SudoLens release is gated, built, checked and versioned. Status of each step is marked; items marked **open** must be closed before the first public release.

## 1. Preconditions

- [x] Elevation slice merged and gated (all elevation through the one privilege door).
- [ ] Real-host verification run for the release's privileged and state-changing paths ([real-host-verification.md](real-host-verification.md)); every `fail` triaged.
- [ ] Brand claims verified or reworded ([brand.md](../brand.md)): "no telemetry" network audit, remediation wording, trademark search, README says early that SudoLens does not run as root by default.
- [ ] Secret scan of tree and history clean (`gitleaks dir .` over tracked files and `gitleaks git`; [secrets-and-hygiene.md](secrets-and-hygiene.md)).
- [ ] Owner confirms name, version and repository visibility (private first; public only after review).

## 2. Gates

Run in the project venv:

```bash
.venv/bin/python scripts/check_all.py --fast      # drift, catalog, routes, grammar, contracts, rule sources (seconds)
.venv/bin/python scripts/check_all.py             # + full pytest and wheel contents (minutes; run in the background)
.venv/bin/python scripts/check_all.py --install   # + clean-machine install test (needs uv or network)
```

- Hooks: run `scripts/install_hooks.sh` once per clone; pre-commit runs `gitleaks git --staged` (when installed) and `--fast`, pre-push the full gate. Never use `--no-verify` to get past a failure.
- Hosted CI (`.github/workflows/ci.yml`, macOS, Python 3.10 and 3.12) is **open**: it has never run. Until it does, the local hooks are the gate of record.

## 3. Install check

`scripts/check_install.py` (also `check_all.py --install`):

1. Builds sdist and wheel from tracked files with `uv build`.
2. Installs only the wheel into a fresh Python 3.10 venv.
3. From a temporary directory, with a temporary `HOME` and state folder, runs `--version`, `--help` and one read-only `--json` command per domain (security status, privacy settings check, system check, network list, identity list users, forensics list artifacts on a temp dir, tools check environment).
4. Checks the manifest loads from the installed package, every console script exists, and the sdist contains no unrelated folders.

Not covered by the script (manual, **open**): the interactive no-argument TUI start from the wheel; Intel Macs; the current macOS system Python.

`scripts/check_release_artifact.py` separately verifies wheel contents (packages and manifest data present).

## 4. Versioning

- Single source: `__version__` in `sudolens/main.py`, read by `pyproject.toml` (`dynamic = ["version"]`). A test pins the single-source rule.
- Semantic versioning under 0.x: renames or removals of commands are a minor bump.
- `CHANGELOG.md` follows Keep a Changelog; work accumulates under `[Unreleased]` (0.1.0 is the first release), renamed `[X.Y.Z] - DATE` at tag time. Every command rename is listed (there are no aliases).
- Decided: the repository starts at 0.1.0 with a fresh changelog.

## 5. Console scripts

The release ships one command: `sudolens`, the only console script in `pyproject.toml`. The earlier short aliases and per-module entry points were dropped, consistent with the no-alias rule; `scripts/check_install.py` asserts the set.

## 6. Artifacts, checksums and rollback

| Item | State |
|---|---|
| sdist and wheel | Built by the install check |
| Build identifier / provenance in the artifact | **Open** |
| SHA-256 checksums published with the release | **Open** |
| Release notes beyond the changelog, with a rename table | **Open** |
| Tested rollback / reinstall path (install previous version over the new one; state folder still readable) | **Open** |
| Signing, notarization, Homebrew formula | Not planned for the first release; PyPI and Homebrew names are reserved-free as of 2026-12-15 |

Proposed rollback procedure (to be tested before it is documented as supported):

1. `pipx install sudolens==PREVIOUS` (or `pip install --force-reinstall`).
2. Confirm `sudolens --version` and one read per domain.
3. Confirm the state folder still loads (layout marker version not newer than the installed code understands).

## 7. Publish

1. Tag `vX.Y.Z` on a commit where the full gate (and `--install`) passed.
2. Build, record checksums, attach release notes.
3. Push to a private remote first; make public only after owner review.
4. Publish to PyPI only after the public review.
