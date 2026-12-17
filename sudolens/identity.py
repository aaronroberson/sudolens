#!/usr/bin/env python3
"""sudolens identity: who and what has access to this Mac. Read-only except `fix --apply`.

Grammar (``sudolens identity <verb> [target]``):

    list    users | groups | members GROUP | ssh-keys | authorized-keys | keychains | sessions
    show    user NAME | group NAME | permissions [PATH]
    fix     TARGET | --all [--apply [--yes TOKEN]]   dry run unless --apply (which needs approval); sudo/group changes stay manual steps
    audit   [users | groups | sudo | permissions | ssh | keychain]   (no target runs all six; `audit sudo --elevate` reads root-only sudoers)

Only ``fix --apply`` changes anything (see identity_fix.py). Nothing prompts for a password by default: a source
that needs root or Full Disk Access is reported as "elevation needed" (or unavailable) with a next step; the one
opt-in exception is ``audit sudo --elevate``, a read-only, approval-gated administrator read (sudolens/elevated_audit.py).
No key material, password hash or keychain secret is ever printed (see
``identity_base.scrub``). Group, sudo and key changes stay manual steps; the identity-mutation rules in docs/tech-spec.md records the safeguards they will need.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from sudolens import identity_accounts as accounts
from sudolens import identity_fix as fixer
from sudolens import identity_keychain as keychain
from sudolens import identity_perms as perms
from sudolens import identity_sessions as sessions
from sudolens import identity_ssh as ssh
from sudolens.command import setup_completion
from sudolens.identity_base import SEVERITY_RANK, Context, Report, scrub

EXIT = {"ok": 0, "findings": 0, "partial": 0, "elevation-needed": 0, "unavailable": 1}


def _sorted_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f["severity"], -1), f["check_id"]))


def _sort_rows(rows: List[Dict[str, Any]], key: Optional[str]) -> List[Dict[str, Any]]:
    if not key or not rows or not any(key in r for r in rows):
        return rows
    return sorted(rows, key=lambda r: (r.get(key) is None, str(r.get(key, "")).lower()
                                       if not isinstance(r.get(key), (int, float)) else r.get(key)))


def _find_named(rows: List[Dict[str, Any]], name: str) -> Optional[Dict[str, Any]]:
    return next((r for r in rows if r["name"] == name), None)


# ------------------------------------------------------------------ collectors
# Each returns (payload, report, columns, title); payload keys become the JSON output.

def do_users(args: argparse.Namespace, ctx: Context):
    report = Report("identity.users")
    users = accounts.build_users(ctx, report)
    if args.action == "audit":
        accounts.audit_users(users, ctx, report)
        return {"findings": _sorted_findings(report.findings)}, report
    extra = {"filevault": accounts.filevault_state(ctx)}
    if args.action == "show":
        user = _find_named(users, args.name)
        if user is None:
            if users:
                report.unavailable("users", f"no local account named {args.name}", "Run `sudolens identity list users`.")
            return {}, report
        user = accounts.public_user(user)
        effective = accounts.effective_groups(ctx, args.name)
        if effective:
            user["groups"] = effective
        return {**user, "filevault": extra["filevault"]}, report
    rows = [accounts.public_user(u) for u in users if args.all or not u["system"] or u["name"] == "root"]
    return {"users": _sort_rows(rows, args.sort), **extra, "total": len(users)}, report


def do_groups(args: argparse.Namespace, ctx: Context):
    report = Report("identity.groups")
    groups = accounts.build_groups(ctx, report)
    if args.action == "audit":
        users = accounts.build_users(ctx, report, check_admin=False)
        accounts.audit_groups(groups, users, report)
        return {"findings": _sorted_findings(report.findings)}, report
    if args.action in {"show", "members"}:
        group = _find_named(groups, args.name)
        if group is None:
            if groups:
                report.unavailable("groups", f"no local group named {args.name}", "Run `sudolens identity list groups`.")
            return {}, report
        users = accounts.build_users(ctx, report, check_admin=False)
        rows = accounts.memberships(args.name, groups, users)
        if args.action == "members":
            return {"members": _sort_rows(rows, args.sort)}, report
        return {**accounts.public_group(group), "nested_groups": [r["member"] for r in rows if r["kind"] == "group"]}, report
    rows = [accounts.public_group(g) for g in groups if args.all or not g["system"] or g["admin_equivalent"]]
    return {"groups": _sort_rows(rows, args.sort), "total": len(groups)}, report


def do_sudo(args: argparse.Namespace, ctx: Context):
    report = Report("identity.sudo")
    elevated = None
    if getattr(args, "elevate", False):  # opt-in, approval-gated, read-only (sudolens/elevated_audit.py)
        from sudolens import elevated_audit

        got = elevated_audit.read_sudoers(ctx, yes=getattr(args, "yes", None), dry_run=getattr(args, "dry_run", False),
                                          runner=getattr(ctx, "privileged_runner", None), stream=sys.stderr)
        result = got["result"]
        if result.status == "ok":
            elevated = got["files"]
        elif result.status == "dry-run":
            report.needs_elevation("sudoers", "dry run", result.next)
        else:
            report.needs_elevation("sudoers", "not read" if result.status == "refused" else
                                   f"administrator read failed (exit {result.code})", result.next)
    parsed = accounts.collect_sudo(ctx, report, elevated)
    accounts.audit_sudo(parsed, report)
    return {"findings": _sorted_findings(report.findings), "rules": parsed["rules"],
            "files": parsed["files"]}, report


def do_permissions(args: argparse.Namespace, ctx: Context):
    report = Report("identity.permissions")
    if args.action == "show" and args.path:
        try:
            path = Path(args.path).expanduser()
        except RuntimeError:  # "~nosuchuser/x"
            report.unavailable("permissions", f"cannot resolve {args.path!r}", "Use an absolute path.")
            return {}, report
        spec = perms.Spec(str(path), "Requested path", "user", 0o755, "no-write", "any", fixable=False)
        rows = [perms.evaluate(spec, ctx, base=path)]
        report.available("permissions")
        report.has_findings = any(r["status"] == "finding" for r in rows)
        return {"paths": [perms.public_row(r) for r in rows]}, report
    rows = perms.collect(ctx, report)
    if args.action == "audit":
        perms.findings(rows, report)
        return {"findings": _sorted_findings(report.findings), "checked": len(rows)}, report
    report.has_findings = any(r["status"] == "finding" for r in rows)
    return {"paths": _sort_rows([perms.public_row(r) for r in rows], args.sort)}, report


def do_ssh(args: argparse.Namespace, ctx: Context):
    report = Report("identity.ssh")
    keys = ssh.collect_keys(ctx, report)
    if args.action == "audit":
        ssh.audit_keys(keys, ctx, report)
        return {"findings": _sorted_findings(report.findings), "keys": len(keys)}, report
    wanted = "authorized" if args.action == "authorized" else None
    rows = [k for k in keys if (k["kind"] == "authorized") == (wanted == "authorized")]
    return {"keys": _sort_rows(rows, args.sort)}, report


def do_keychain(args: argparse.Namespace, ctx: Context):
    report = Report("identity.keychain")
    rows = keychain.collect_keychains(ctx, report)
    credentials = keychain.collect_credential_files(ctx)
    if args.action == "audit":
        keychain.audit_keychains(rows, credentials, report)
        return {"findings": _sorted_findings(report.findings)}, report
    shown = rows + (credentials if args.credentials else [])
    return {"items": _sort_rows([keychain.public_row(r) for r in shown], args.sort)}, report


def do_sessions(args: argparse.Namespace, ctx: Context):
    report = Report("identity.sessions")
    return {"sessions": _sort_rows(sessions.collect_sessions(ctx, report, args.limit), args.sort)}, report


def _fix_plan(args: argparse.Namespace, ctx: Context, report: Report) -> List[Dict[str, Any]]:
    """The (deduplicated) actions for the chosen targets; audit errors go to ``report``."""
    actions: List[Dict[str, Any]] = []
    for target in (list(AUDITS) if args.every else [args.target]):
        payload, sub = HANDLERS[target](argparse.Namespace(**{**vars(args), "group": target, "action": "audit"}), ctx)
        for error in sub.errors:
            report.errors.append({**error, "kind": "partial"})
        actions += fixer.plan(target, payload.get("findings", []), ctx)
    return fixer.dedupe(actions)


def fix_apply_preview(argv: Sequence[str], ctx: Optional[Context] = None) -> Optional[Dict[str, Any]]:
    """What ``identity fix ... --apply`` would change, for a confirmation dialog (read-only).

    ``argv`` is the ``fix`` command line after the domain words. Returns None unless it applies; else
    ``target`` (the approval target bound to the planned actions), ``lines`` and ``count``, or ``error``.
    """
    try:
        args = build_parser().parse_args(list(argv))
    except SystemExit:
        return {"error": "the identity fix options could not be read"}
    if args.verb != "fix" or not args.apply:
        return None
    if not args.target and not args.every:
        return {"error": "fix needs a target or --all"}
    args.group, args.action = "fix", "fix"
    actions = _fix_plan(args, ctx or Context(), Report("identity.fix"))
    autos = fixer.automatic(actions)
    return {"target": fixer.digest(actions), "lines": fixer.prompt_lines(actions), "count": len(autos)}


def do_fix(args: argparse.Namespace, ctx: Context):
    """Plan (and with --apply, after approval, perform) the remediations for the audit findings of one target or all."""
    report = Report("identity.fix")
    report.available("fix")
    actions = _fix_plan(args, ctx, report)
    autos = fixer.automatic(actions)
    out: Dict[str, Any] = {"dry_run": not args.apply}
    restore = None
    if args.apply and autos:
        from sudolens.main import approval_gate

        prompt = ("Change these (as you, no sudo; only removes access):\n" + "\n".join(fixer.prompt_lines(actions))
                  + f"\nApply {len(autos)} change(s)? [y/N]: ")
        # the refusal notice goes to stderr so --json output stays one document
        if not approval_gate(["--yes", args.yes] if args.yes else [], control_id="identity.fix",
                             target=fixer.digest(actions), prompt=prompt, stream=sys.stderr):
            out.update(approval="requires_approval", applied=0, failed=0, _exit=2,
                       next="Nothing was changed. Approve with an approval token (--yes TOKEN) or an interactive y/N.")
            args.apply = False
    if args.apply:
        restore = fixer.apply(actions, ctx)
    out.update({"actions": [fixer.public(a) for a in actions],
                "automatic": len(autos), "manual": sum(a["kind"] == fixer.MANUAL for a in actions)})
    if args.apply:
        failed = sum(a["status"] in {"failed", "refused"} for a in actions)
        out.update(applied=sum(a["status"] == "applied" for a in actions), failed=failed)
        if restore:
            out["restore_list"] = str(restore)
        unknown = False
        open_ids = set()
        for target in (list(AUDITS) if args.every else [args.target]):
            one = argparse.Namespace(**{**vars(args), "group": target, "action": "audit"})
            after, after_report = HANDLERS[target](one, ctx)
            known = {(e.get("source"), e.get("message")) for e in report.errors}
            for error in after_report.errors:
                if (error.get("source"), error.get("message")) not in known:
                    report.errors.append({**error, "kind": "partial"})
                    unknown = True
            open_ids |= {f["check_id"] for f in after.get("findings", []) if f["severity"] != "info"}
        out["still_open_after_fix"] = None if unknown else len(open_ids)
        if failed:
            out["_exit"] = 1
    elif "approval" not in out:
        out["next"] = "Dry run: nothing was changed. Re-run with --apply to make the automatic changes."
    return out, report


HANDLERS: Dict[str, Callable] = {"fix": do_fix, "users": do_users, "groups": do_groups, "sudo": do_sudo, "permissions": do_permissions,
                                 "ssh": do_ssh, "keychain": do_keychain, "sessions": do_sessions}

# ------------------------------------------------------------------- rendering

COLUMNS = {
    "users": ["name", "uid", "admin", "hidden", "interactive_shell", "secure_token", "home"],
    "groups": ["name", "gid", "member_count", "admin_equivalent", "members"],
    "members": ["group", "member", "kind", "via"],
    "paths": ["path", "mode", "owner", "group", "status", "severity", "issues"],
    "keys": ["path", "kind", "key_type", "bits", "fingerprint", "encrypted", "options"],
    "items": ["path", "kind", "default", "mode", "lock_on_sleep", "lock_timeout_seconds", "modified"],
    "actions": ["target", "kind", "severity", "status", "summary"],
    "sessions": ["user", "kind", "tty", "host", "started", "ended", "active"],
}
TITLES = {"users": "Local users", "groups": "Local groups", "members": "Group members", "paths": "Sensitive paths",
          "keys": "SSH keys", "items": "Keychains and credentials", "sessions": "Sessions", "actions": "Remediation"}


def _cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) or "-"
    return str(value)


def display(payload: Dict[str, Any], facets: Dict[str, Any], verbose: bool) -> None:
    from rich.console import Console
    from rich.table import Table

    console = Console(markup=False, highlight=False)
    for key, columns in COLUMNS.items():
        if key in payload and isinstance(payload[key], list) and all(isinstance(r, dict) for r in payload[key]):
            table = Table(title=f"{TITLES[key]} ({len(payload[key])})", title_justify="left")
            for column in columns:
                table.add_column(column.replace("_", " "))
            for row in payload[key]:
                table.add_row(*[_cell(row.get(c)) for c in columns])
            console.print(table)
    for finding in payload.get("findings", []):
        console.print(f"{finding['severity']:<8} {finding['title']}")
        if verbose and finding.get("recommendation"):
            console.print(f"         {finding['recommendation']}")
    if "findings" in payload and not payload["findings"] and facets["status"] != "unavailable":
        console.print("No findings.")
    scalars = {k: v for k, v in payload.items() if k not in {"findings", "rules", "files", "errors", "sources"}
               and not isinstance(v, dict) and not (isinstance(v, list) and v and isinstance(v[0], dict))}
    for key, value in scalars.items():
        console.print(f"{key.replace('_', ' ')}: {_cell(value)}")
    for error in facets["errors"]:
        console.print(error["message"])
        if error.get("hint"):
            console.print(f"  hint: {error['hint']}")
    if verbose:
        for name, state in facets["sources"].items():
            console.print(f"{name} · {state}")


# ---------------------------------------------------------------------- parser

AUDITS = ("users", "groups", "sudo", "permissions", "ssh", "keychain")
# (verb, noun) -> (internal handler group, internal action)
FORMS = {
    ("list", "users"): ("users", "list"), ("list", "groups"): ("groups", "list"),
    ("list", "members"): ("groups", "members"), ("list", "keychains"): ("keychain", "list"),
    ("list", "sessions"): ("sessions", "list"), ("list", "ssh-keys"): ("ssh", "keys"),
    ("list", "authorized-keys"): ("ssh", "authorized"),
    ("show", "user"): ("users", "show"), ("show", "group"): ("groups", "show"),
    ("show", "permissions"): ("permissions", "show"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sudolens identity", description=__doc__.split("\n\n")[0])
    common = argparse.ArgumentParser(add_help=False)
    for options in (parser, common):
        options.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
        options.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="Show sources and advice")
        options.add_argument("--redact-ips", action="store_true", default=argparse.SUPPRESS, help="Mask remote addresses")
        options.add_argument("--sort", default=argparse.SUPPRESS, help="Sort rows by this field")
    sub = parser.add_subparsers(dest="verb")

    def verb(name: str, help_text: str, required: bool = True):
        node = sub.add_parser(name, help=help_text)
        return node.add_subparsers(dest="noun", required=required)

    lst = verb("list", "List accounts, groups, keys, keychains, sessions")
    ulist = lst.add_parser("users", parents=[common], help="Local accounts")
    ulist.add_argument("--all", action="store_true", help="Include service accounts")
    glist = lst.add_parser("groups", parents=[common], help="Local groups")
    glist.add_argument("--all", action="store_true", help="Include system groups")
    gmembers = lst.add_parser("members", parents=[common], help="A group's members, including nested groups")
    gmembers.add_argument("name", metavar="GROUP")
    lst.add_parser("ssh-keys", parents=[common], help="Private and public keys in ~/.ssh (fingerprints only)")
    lst.add_parser("authorized-keys", parents=[common], help="Keys allowed to log in (fingerprints only)")
    klist = lst.add_parser("keychains", parents=[common], help="Keychain files and auto-lock settings (metadata only)")
    klist.add_argument("--credentials", action="store_true", help="Also list plaintext credential files (metadata only)")
    slist = lst.add_parser("sessions", parents=[common], help="Logins and screen-sharing sessions")
    slist.add_argument("--limit", type=int, default=20, help="How many past logins to read")

    show = verb("show", "Show one account, group, or the sensitive paths")
    show.add_parser("user", parents=[common], help="One account").add_argument("name", metavar="NAME")
    show.add_parser("group", parents=[common], help="One group").add_argument("name", metavar="NAME")
    pshow = show.add_parser("permissions", parents=[common], help="Permissions of the sensitive paths or one path")
    pshow.add_argument("path", nargs="?", help="A path to inspect instead of the default set")

    audit = verb("audit", "Review for risk; with no target, run every audit", required=False)
    audit.add_parser("users", parents=[common], help="UID 0, enabled root, hidden and service accounts")
    audit.add_parser("groups", parents=[common], help="Group membership")
    asudo = audit.add_parser("sudo", parents=[common], help="sudoers and sudoers.d (root-only; --elevate reads them with approval)")
    asudo.add_argument("--elevate", action="store_true", help="Read sudoers as administrator (read-only; asks for approval and a password)")
    asudo.add_argument("--yes", metavar="TOKEN", help="Approval token bound to the exact read command")
    asudo.add_argument("--dry-run", action="store_true", help="Show the exact administrator command; run nothing")
    audit.add_parser("permissions", parents=[common], help="Ownership, mode, ACL and world-writable paths")
    audit.add_parser("ssh", parents=[common], help="Keys and ~/.ssh")
    audit.add_parser("keychain", parents=[common], help="Keychain settings and plaintext credential files")

    fix = sub.add_parser("fix", parents=[common], help="Plan or apply the remediation for audit findings (dry run by default)")
    fix.add_argument("target", nargs="?", choices=AUDITS, help="Which audit's findings to remediate")
    fix.add_argument("--all", dest="every", action="store_true", help="Every target")
    fix.add_argument("--apply", action="store_true", help="Make the automatic changes (default is a dry run); needs approval")
    fix.add_argument("--yes", metavar="TOKEN", help="Approval token bound to the planned changes (see the confirmation)")
    return parser


def run_one(args: argparse.Namespace, ctx: Context):
    payload, report = HANDLERS[args.group](args, ctx)
    facets = report.facets()
    out = scrub({**payload, **{k: v for k, v in facets.items() if k != "status"}, "status": facets["status"]})
    code = 1 if not payload and report.errors else EXIT[facets["status"]]
    forced = out.pop("_exit", None)
    return out, scrub(facets), forced if forced is not None else code


def run(args: argparse.Namespace, ctx: Context) -> int:
    as_json = getattr(args, "json", False)
    verbose = getattr(args, "verbose", False)
    if args.group == "all":
        results = {}
        for name in AUDITS:
            print(f"auditing {name}...", file=sys.stderr)
            one = argparse.Namespace(**{**vars(args), "group": name, "action": "audit"})
            try:
                results[name] = run_one(one, ctx)
            except Exception as exc:  # one failed audit must not hide the others
                results[name] = ({"status": "unavailable", "errors": [{"source": name, "message": f"{name}: {exc}"}]},
                                 {"status": "unavailable", "errors": [], "sources": {}}, 1)
        codes = [r[2] for r in results.values()]
        if as_json:
            states = [r[0].get("status") for r in results.values()]
            status = "unavailable" if all(s == "unavailable" for s in states) else (
                "partial" if any(s in {"partial", "unavailable"} for s in states) else "ok")
            print(json.dumps({"audits": {n: r[0] for n, r in results.items()}, "status": status}, indent=2,
                             allow_nan=False))
        else:
            for name, (out, facets, _) in results.items():
                print(f"\n== identity audit {name} ==")
                display({k: v for k, v in out.items() if k not in facets or k == "status"}, facets, verbose)
        return max(codes)
    out, facets, code = run_one(args, ctx)
    if as_json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        display({k: v for k, v in out.items() if k not in facets or k == "status"}, facets, verbose)
    return code


def interactive_menu() -> int:
    from sudolens.command import interactive_menu as choose, pause_for_enter

    while True:
        selection = choose([
            ("audit", "Audit everything", "Run every identity audit"),
            ("audit users", "Users", "Local accounts and admins"),
            ("audit groups", "Groups", "Group membership"),
            ("audit sudo", "Sudo", "Sudo policy"),
            ("audit permissions", "Permissions", "Sensitive path permissions"),
            ("audit ssh", "SSH", "Keys and authorized keys"),
            ("audit keychain", "Keychain", "Keychain settings"),
            ("list sessions", "Sessions", "Logins and remote sessions"),
        ], title="Identity")
        if not selection:
            return 0
        main(selection.split())
        pause_for_enter()


def main(argv: Optional[Sequence[str]] = None, ctx: Optional[Context] = None) -> int:
    parser = build_parser()
    setup_completion(parser)
    args = parser.parse_args(argv)
    if not args.verb:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return interactive_menu()
        parser.print_help()
        return 2
    if args.verb == "fix":
        if not args.target and not args.every:
            parser.error("fix needs a target (" + ", ".join(AUDITS) + ") or --all")
        args.group, args.action = "fix", "fix"
    elif args.verb == "audit" and not args.noun:
        args.group, args.action = "all", "audit"
    elif args.verb == "audit":
        args.group, args.action = args.noun, "audit"
    else:
        args.group, args.action = FORMS[(args.verb, args.noun)]
    for name, default in (("all", False), ("path", None), ("name", None), ("credentials", False), ("limit", 20),
                          ("sort", None)):
        if not hasattr(args, name):
            setattr(args, name, default)
    ctx = ctx or Context()
    ctx.redact_ips = ctx.redact_ips or getattr(args, "redact_ips", False)
    return run(args, ctx)


if __name__ == "__main__":
    sys.exit(main())
