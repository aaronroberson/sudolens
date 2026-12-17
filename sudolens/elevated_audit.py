#!/usr/bin/env python3
"""Elevated read-only audit collectors (see docs/tech-spec.md, privilege broker).

Some facts need administrator rights to read: the sudoers policy, who can unlock FileVault, and the packet-filter
rules. (Secure Token flags are in the directory and are read without elevation.) Each is one **operation** that

  * is opt-in: nothing here runs in a default scan or audit, and without ``--elevate`` the command only says
    what it could not read and how to ask for it,
  * is approval-gated per operation: ``--elevate`` shows the exact command and needs a y/N answer on a terminal
    or an approval token (``--yes TOKEN``) bound to ``(control_id, that exact command)``,
  * only reads: a fixed argv of a root-owned system tool, run through ``sudolens.privilege.run_privileged`` (the
    one door), recorded in the privilege ledger; ``--dry-run`` prints the command and runs nothing.

    sudolens security check sudoers|filevault|secure-token|pf-rules [--elevate [--yes TOKEN]] [--dry-run] [--json]

``identity audit sudo --elevate`` reuses the ``sudoers-read`` operation.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from sudolens import privilege
from sudolens.identity_base import Context, scrub

SUDOERS = "/private/etc/sudoers"
SUDOERS_D = "/private/etc/sudoers.d"
# Every content line is printed with an "L " prefix and each file starts with an "F <name>" line, so no file can forge a
# file boundary. The command is a constant: root lists the folder itself (find does not follow symlinks and `-type f`
# skips them), so there is no unprivileged listing to race, and an approval token can be bound to this exact argv.
AWK_PROGRAM = 'FNR==1{print "F " FILENAME} {print "L " $0}'


@dataclass(frozen=True)
class Operation:
    key: str
    control_id: str
    summary: str
    argv: Callable[..., List[str]]


@dataclass
class OpResult:
    """What one operation did. ``status``: ok | dry-run | refused | failed."""

    status: str
    argv: List[str]
    code: Optional[int] = None
    out: str = ""
    err: str = ""
    next: str = ""

    @property
    def command(self) -> str:
        return shlex.join(self.argv)


def sudoers_argv() -> List[str]:
    """find the sudoers file and the regular, dot-less, non-backup files of sudoers.d; print them with awk."""
    return ["/usr/bin/find", SUDOERS, SUDOERS_D, "-maxdepth", "1", "-type", "f", "!", "-name", "*.*", "!", "-name", "*~",
            "-exec", "/usr/bin/awk", AWK_PROGRAM, "{}", "+"]


OPERATIONS: Dict[str, Operation] = {
    "sudoers-read": Operation("sudoers-read", "audit.elevated.sudoers-read",
                              "Read /etc/sudoers and /etc/sudoers.d (read-only)", sudoers_argv),
    "sudoers-syntax": Operation("sudoers-syntax", "audit.elevated.sudoers-syntax",
                                "Check sudoers syntax with visudo -c (check-only, edits nothing)",
                                lambda: ["/usr/sbin/visudo", "-c"]),
    "filevault-users": Operation("filevault-users", "audit.elevated.filevault-users",
                                 "List the accounts that can unlock FileVault",
                                 lambda: ["/usr/bin/fdesetup", "list"]),
    "pf-rules": Operation("pf-rules", "audit.elevated.pf-rules", "List the packet-filter rules (pfctl -sr)",
                          lambda: ["/sbin/pfctl", "-sr"]),
}


def run_operation(op: Operation, *, argv: Optional[List[str]] = None, yes: Optional[str] = None, dry_run: bool = False,
                  runner: Optional[privilege.PrivilegedRunner] = None, stream: Any = None) -> OpResult:
    """Approve (unless dry run) and run one operation through the privilege door."""
    argv = list(argv if argv is not None else op.argv())
    command = shlex.join(argv)
    if dry_run:
        return OpResult("dry-run", argv, next=f"Dry run: would run as administrator: {command}")
    from sudolens.main import approval_gate

    prompt = (f"{op.summary}.\nThis runs as administrator and asks for your password:\n  {command}\nContinue? [y/N]: ")
    if not approval_gate(["--yes", yes] if yes else [], control_id=op.control_id, target=command, prompt=prompt,
                         stream=stream if stream is not None else sys.stderr):
        return OpResult("refused", argv, next="Nothing was run. Approve with y at the prompt on a terminal, or pass "
                                              "an approval token bound to this command with --yes TOKEN.")
    # the approval was consumed by approval_gate; the door records the run in the privilege ledger
    code, out, err = privilege.run_privileged(argv, control_id=op.control_id, runner=runner, risk="low")
    status = "ok" if code == 0 else "failed"
    return OpResult(status, argv, code, out, err, "" if code == 0 else
                    ((err or out).strip().splitlines() or ["administrator authorization was not granted"])[-1][:200])


# ----------------------------------------------------------------------- parsers

def logical(path: str) -> str:
    """``/private/etc/x`` -> ``/etc/x`` (the form identity_accounts looks files up by)."""
    return path[len("/private"):] if path.startswith("/private/etc/") else path


def parse_sudoers_dump(out: str) -> Dict[str, str]:
    """``{logical path: text}`` from the F/L-prefixed awk output. A line without a prefix is ignored."""
    files: Dict[str, List[str]] = {}
    current: Optional[List[str]] = None
    for line in out.splitlines():
        if line.startswith("F "):
            current = files.setdefault(logical(line[2:].strip()), [])
        elif line.startswith("L ") and current is not None:
            current.append(line[2:])
        elif line == "L" and current is not None:
            current.append("")
    return {path: "\n".join(lines) + "\n" for path, lines in files.items()}


def parse_visudo(out: str, code: int) -> Dict[str, Any]:
    lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
    return {"valid": code == 0, "messages": lines[:50]}


def parse_fdesetup_list(out: str) -> List[str]:
    """Account names from ``fdesetup list`` (``name,UUID`` lines); the UUIDs are not kept."""
    return sorted({ln.split(",", 1)[0].strip() for ln in out.splitlines() if ln.strip() and "," in ln})


def parse_secure_tokens(out: str) -> List[Dict[str, Any]]:
    from sudolens.identity_accounts import HUMAN_UID_MIN, parse_dscl_plist

    rows = []
    for record in parse_dscl_plist(out):
        name = (record.get("RecordName") or [""])[0]
        try:
            uid = int((record.get("UniqueID") or [""])[0])
        except ValueError:
            continue
        if not name or name.startswith("_") or (uid < HUMAN_UID_MIN and name != "root"):
            continue
        authority = record.get("AuthenticationAuthority") or []
        rows.append({"user": name, "uid": uid,
                     "secure_token": any(";SecureToken;" in a or a.endswith(";SecureToken") for a in authority)})
    return sorted(rows, key=lambda r: (r["uid"], r["user"]))


def parse_pf_rules(out: str) -> Dict[str, Any]:
    rules = [ln.strip() for ln in out.splitlines()
             if ln.strip() and not ln.startswith(("No ALTQ", "ALTQ", "pfctl:"))]
    return {"rules": rules, "count": len(rules),
            "block": sum(r.startswith("block") for r in rules), "pass": sum(r.startswith("pass") for r in rules)}


# --------------------------------------------------------------- the collectors

SECURE_TOKEN_ARGV = ["/usr/bin/dscl", "-plist", ".", "readall", "/Users", "RecordName", "UniqueID", "AuthenticationAuthority"]


def secure_tokens(ctx: Context) -> Dict[str, Any]:
    """Secure Token flag of every account, read as the current user (the directory record is world-readable)."""
    out: Dict[str, Any] = {"check": "secure-token", "elevated": False}
    code, text, err = ctx.run(SECURE_TOKEN_ARGV, 30)
    try:
        if code != 0:
            raise ValueError(f"dscl exited {code}")
        out.update(status="ok", users=parse_secure_tokens(text))
    except Exception as exc:  # plistlib raises several exception types
        out.update(status="failed", next=f"could not read the directory: {str(exc)[:120]}")
    return out

def read_sudoers(ctx: Context, *, yes: Optional[str] = None, dry_run: bool = False,
                 runner: Optional[privilege.PrivilegedRunner] = None, stream: Any = None) -> Dict[str, Any]:
    """Run the sudoers-read operation. ``files`` is ``{"/etc/sudoers": text, ...}`` on success (else empty);
    the result also carries ``result`` (the OpResult) so callers can report why not."""
    result = run_operation(OPERATIONS["sudoers-read"], yes=yes, dry_run=dry_run, runner=runner, stream=stream)
    files: Dict[str, str] = {}
    if result.status in ("ok", "failed"):  # find exits 1 when sudoers.d is missing but still prints the rest
        files = parse_sudoers_dump(result.out)
        if "/etc/sudoers" not in files:
            files = {}
        elif result.status == "failed":
            result = OpResult("ok", result.argv, result.code, result.out, result.err)
    return {"files": files, "result": result}


def check(what: str, ctx: Context, *, elevate: bool = False, yes: Optional[str] = None, dry_run: bool = False,
          runner: Optional[privilege.PrivilegedRunner] = None, stream: Any = None) -> Dict[str, Any]:
    """One ``security check`` collector. Without ``elevate`` nothing privileged runs and the output says so."""
    if what == "secure-token":  # Secure Token flags are in the directory record: no administrator rights needed
        return secure_tokens(ctx)
    op_key = {"sudoers": "sudoers-syntax", "filevault": "filevault-users", "pf-rules": "pf-rules"}[what]
    op = OPERATIONS[op_key]
    out: Dict[str, Any] = {"check": what, "operation": op_key, "elevated": False, "status": "elevation-needed"}
    if what == "filevault":
        code, text, _ = ctx.run(["/usr/bin/fdesetup", "status"], 10)
        lower = text.lower()
        out["filevault"] = "on" if code == 0 and "filevault is on" in lower else (
            "off" if code == 0 and "filevault is off" in lower else "unknown")
    if not elevate and not dry_run:
        out["next"] = (f"Elevation needed: {op.summary.lower()}. Re-run with --elevate to approve it "
                       f"(add --dry-run to see the exact command first).")
        return out
    result = run_operation(op, yes=yes, dry_run=dry_run, runner=runner, stream=stream)
    out["command"] = result.command
    if result.status == "dry-run":
        out.update(status="dry-run", next=result.next)
        return out
    if result.status == "refused":
        out.update(status="elevation-needed", next=result.next)
        return out
    out["elevated"] = True
    if result.status == "failed" and what != "sudoers":
        out.update(status="failed", exit_code=result.code, next=result.next)
        return out
    out["status"] = "ok"
    if what == "sudoers":
        out.update(parse_visudo(result.out + "\n" + result.err, result.code or 0), exit_code=result.code)
    elif what == "filevault":
        out["unlock_users"] = parse_fdesetup_list(result.out)
    else:
        out.update(parse_pf_rules(result.out))
    return out


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sudolens security check",
                                     description="Read-only checks that need administrator rights (opt-in, approval-gated)")
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    # global flags the dispatcher forwards; accepted and unused here
    parser.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parser.add_argument("--redact-ips", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    parser.add_argument("--sort", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="what", required=True)
    for name, text in (("sudoers", "Validate the sudoers files with visudo -c (check-only)"),
                       ("filevault", "FileVault status; with --elevate, the accounts that can unlock it"),
                       ("secure-token", "Secure Token flag of every account (read as you; no administrator rights needed)"),
                       ("pf-rules", "Packet-filter rules from pfctl -sr")):
        node = sub.add_parser(name, help=text)
        node.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
        if name == "secure-token":  # unprivileged: no approval flags
            continue
        node.add_argument("--elevate", action="store_true", help="Ask for administrator rights for this one read-only operation")
        node.add_argument("--yes", metavar="TOKEN", help="Approval token bound to this operation's exact command")
        node.add_argument("--dry-run", action="store_true", help="Show the exact command; run nothing")
    return parser


def main(argv: Optional[List[str]] = None, ctx: Optional[Context] = None,
         runner: Optional[privilege.PrivilegedRunner] = None) -> int:
    args = build_parser().parse_args(argv)
    result = scrub(check(args.what, ctx or Context(), elevate=getattr(args, "elevate", False), yes=getattr(args, "yes", None),
                         dry_run=getattr(args, "dry_run", False), runner=runner))
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        for key, value in result.items():
            if isinstance(value, list) and value and isinstance(value[0], dict):
                print(f"{key}:")
                for row in value:
                    print("  " + ", ".join(f"{k}={v}" for k, v in row.items()))
            elif isinstance(value, list):
                print(f"{key}: " + (", ".join(str(v) for v in value) or "-"))
            else:
                print(f"{key}: {value}")
    return 1 if result["status"] == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
