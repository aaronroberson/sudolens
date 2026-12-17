#!/usr/bin/env python3
"""Check the built-in rules' profile membership against the mSCP baselines.

D11 settled this shape on 2026-12-15: ``PROFILE_DEFINITIONS`` stays curated in
``sudolens/rules.py`` rather than generated from upstream, and this gate holds it to
the claim it makes. ``personal`` ~ CIS Level 1, ``enterprise`` ~ Level 1 + 2,
``high_security`` ~ the 800-53 moderate/high baselines; ``developer`` is a layer
and claims no baseline of its own.

A rule may only sit in a profile whose baseline lists it, and a rule with no
mSCP counterpart must be named in ``UNVERIFIED`` with a reason, so a new
unmapped rule cannot quietly join a baseline-claiming profile. Coverage is
reported alongside, because "``personal`` ~ CIS Level 1" is only true of the
rules the CLI actually implements.

Reads ``tests/fixtures/mscp/baselines.json``, a snapshot of the upstream rule
ids per baseline. Refresh it (needs network) with:

    .venv/bin/python scripts/check_rule_sources.py --refresh

Exits 1 on a mismatch. Emits JSON on stdout and a summary on stderr.

    .venv/bin/python scripts/check_rule_sources.py
"""
from __future__ import annotations

import datetime
import json
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from sudolens.rules import MSCP_RULES, PROFILE_DEFINITIONS, default_rules  # noqa: E402

SNAPSHOT = REPO / "tests" / "fixtures" / "mscp" / "baselines.json"
SOURCE = (
    "https://raw.githubusercontent.com/usnistgov/macos_security/main"
    "/src/mscp/data/baselines/macos"
)
BASELINES = [
    "cis_lvl1",
    "cis_lvl2",
    "800-53r5_low",
    "800-53r5_moderate",
    "800-53r5_high",
]

# What each profile claims. A profile absent here (developer) claims no
# baseline: it is a layer on personal, with its own extra rule.
PROFILE_BASELINES = {
    "personal": ("cis_lvl1",),
    "enterprise": ("cis_lvl1", "cis_lvl2"),
    "high_security": ("800-53r5_moderate", "800-53r5_high"),
}

# Built-in rules with no one-to-one mSCP rule. Recorded rather than mapped,
# because forcing a near-match would make the gate assert something untrue.
# A new unmapped rule in a baseline-claiming profile fails until it is either
# mapped or listed here with its reason.
UNVERIFIED = {
    "SH-001": "macOS share points; no one-to-one mSCP rule",
    "NW-001": "public listening services; no one-to-one mSCP rule",
    "TCC-001": "TCC grants; no one-to-one mSCP rule",
    "TCC-002": "TCC grants; no one-to-one mSCP rule",
    "ST-001": "startup items; no one-to-one mSCP rule",
    "ST-002": "launch agents; no one-to-one mSCP rule",
    "DEV-001": "developer port exposure; no mSCP baseline covers it",
}


def parse_baseline(text: str) -> list[str]:
    """The rule ids under ``profile:`` in one mSCP baseline file.

    The files are a fixed shape — ``profile:`` then ``- section: …`` blocks
    whose ``rules:`` entry is a block sequence — so this reads them without a
    YAML dependency.
    """
    rules: list[str] = []
    in_rules = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- section:"):
            in_rules = False
        elif stripped == "rules:":
            in_rules = True
        elif in_rules and stripped.startswith("- "):
            rules.append(stripped[2:].strip().strip("'\""))
        elif in_rules:
            in_rules = False
    return rules


def load_snapshot() -> dict[str, set[str]]:
    data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    return {name: set(ids) for name, ids in data["baselines"].items()}


def refresh() -> int:
    """Rewrite the snapshot from the upstream baseline files."""
    baselines: dict[str, list[str]] = {}
    for name in BASELINES:
        url = f"{SOURCE}/{name}_macos_27.0.yaml"
        with urllib.request.urlopen(url, timeout=30) as response:
            text = response.read().decode("utf-8")
        rules = parse_baseline(text)
        if not rules:
            print(f"{name}: parsed no rules from {url}", file=sys.stderr)
            return 1
        baselines[name] = sorted(set(rules))
    snapshot = {
        "_provenance": {
            "source": "https://github.com/usnistgov/macos_security",
            "path": "src/mscp/data/baselines/macos/*_macos_27.0.yaml",
            "refreshed": datetime.date.today().isoformat(),
            "note": (
                "Rule ids per baseline, sorted. Refresh with "
                "scripts/check_rule_sources.py --refresh."
            ),
        },
        "baselines": baselines,
    }
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = ", ".join(f"{name}={len(ids)}" for name, ids in baselines.items())
    print(f"wrote {SNAPSHOT.relative_to(REPO)}: {summary}", file=sys.stderr)
    return 0


def check() -> int:
    if not SNAPSHOT.exists():
        print(
            f"{SNAPSHOT.relative_to(REPO)} is missing; "
            "run scripts/check_rule_sources.py --refresh",
            file=sys.stderr,
        )
        return 1
    baselines = load_snapshot()
    missing = [name for name in BASELINES if name not in baselines]
    if missing:
        print(f"snapshot lacks {', '.join(missing)}; refresh it", file=sys.stderr)
        return 1

    rules = default_rules()
    by_id = {rule.id: rule for rule in rules}
    problems: list[str] = []

    if len(by_id) != len(rules):
        problems.append("duplicate rule ids in default_rules()")

    for rule_id in MSCP_RULES:
        if rule_id not in by_id:
            problems.append(f"{rule_id}: in MSCP_RULES but not a built-in rule")

    for rule in rules:
        if not rule.profiles:
            problems.append(f"{rule.id}: belongs to no profile")
        unknown = sorted(set(rule.profiles) - set(PROFILE_DEFINITIONS))
        if unknown:
            problems.append(f"{rule.id}: unknown profile(s) {', '.join(unknown)}")
        references = [ref for ref in rule.references if ref.startswith("mscp:")]
        if rule.id in MSCP_RULES:
            expected = f"mscp:{MSCP_RULES[rule.id]}"
            if expected not in references:
                problems.append(f"{rule.id}: mapping lacks the reference {expected}")
        elif references:
            problems.append(f"{rule.id}: has {references[0]} but no MSCP_RULES entry")

    coverage: dict[str, dict[str, object]] = {}
    for profile in PROFILE_DEFINITIONS:
        members = [rule for rule in rules if profile in rule.profiles]
        mapped = [rule for rule in members if rule.id in MSCP_RULES]
        entry: dict[str, object] = {
            "rules": len(members),
            "mapped": len(mapped),
        }
        claimed = PROFILE_BASELINES.get(profile)
        if claimed:
            entry["baselines"] = {
                name: {
                    "implemented": sum(
                        1 for rule in mapped if MSCP_RULES[rule.id] in baselines[name]
                    ),
                    "total": len(baselines[name]),
                }
                for name in claimed
            }
        coverage[profile] = entry

    for rule in rules:
        if rule.id not in MSCP_RULES:
            claimed = [p for p in rule.profiles if p in PROFILE_BASELINES]
            if claimed and rule.id not in UNVERIFIED:
                problems.append(
                    f"{rule.id}: no mSCP mapping, so "
                    f"{', '.join(claimed)} cannot be checked; add a mapping or "
                    "record it in UNVERIFIED"
                )
            continue
        mscp_id = MSCP_RULES[rule.id]
        for profile in rule.profiles:
            wanted = PROFILE_BASELINES.get(profile)
            if not wanted:
                continue
            if not any(mscp_id in baselines[name] for name in wanted):
                problems.append(
                    f"{rule.id} ({mscp_id}) is in {profile}, but {profile} claims "
                    f"{' / '.join(wanted)} and none lists it"
                )

    for rule_id in UNVERIFIED:
        if rule_id not in by_id:
            problems.append(f"UNVERIFIED names {rule_id}, which is not a built-in rule")
        elif rule_id in MSCP_RULES:
            problems.append(f"UNVERIFIED names {rule_id}, which now has a mapping")

    print(
        json.dumps(
            {
                "rules": len(rules),
                "mapped": len(MSCP_RULES),
                "coverage": coverage,
                "unverified": sorted(UNVERIFIED),
                "problems": problems,
            },
            indent=2,
            sort_keys=True,
        )
    )
    print(
        f"rule sources: {len(rules)} rules, {len(MSCP_RULES)} mapped, "
        f"{len(problems)} problem(s)",
        file=sys.stderr,
    )
    for profile, entry in coverage.items():
        line = f"  {profile:14} {entry['rules']:2} rules, {entry['mapped']:2} mapped"
        for name, counts in (entry.get("baselines") or {}).items():
            line += f"; {name} {counts['implemented']}/{counts['total']}"
        print(line, file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    return 1 if problems else 0


def main() -> int:
    if "--refresh" in sys.argv[1:]:
        return refresh()
    return check()


if __name__ == "__main__":
    sys.exit(main())
