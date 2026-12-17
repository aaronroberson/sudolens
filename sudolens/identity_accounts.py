"""Local users, groups and the sudo policy: parsers and read-only collectors.

Sources: ``dscl -plist . readall`` (directory records, requested by attribute name
so no password or hash attribute is ever fetched), ``dseditgroup -o checkmember``
(admin membership including nested groups), ``id -Gn`` and ``fdesetup status``.
``/etc/sudoers`` and ``/etc/sudoers.d`` are root-only on macOS. Unreadable files are
reported as "elevation needed"; they are read only when the caller passes ``elevated`` text that
``sudolens/elevated_audit.py`` obtained after an explicit, approved, read-only administrator operation.
"""
from __future__ import annotations

import plistlib
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sudolens.identity_base import Context, Report

USER_KEYS = ["RecordName", "UniqueID", "PrimaryGroupID", "RealName", "UserShell", "NFSHomeDirectory", "IsHidden",
             "AuthenticationAuthority", "GeneratedUID"]
GROUP_KEYS = ["RecordName", "PrimaryGroupID", "RealName", "GroupMembership", "GroupMembers", "NestedGroups",
              "GeneratedUID"]
NO_LOGIN_SHELLS = {"", "/usr/bin/false", "/bin/false", "/sbin/nologin", "/usr/sbin/nologin"}
ADMIN_GROUP_NAMES = {"admin", "wheel"}
ADMIN_GIDS = {0, 80}
REMOTE_ACCESS_GROUPS = ("com.apple.access_ssh", "com.apple.access_screensharing", "com.apple.access_remote_ae")
HUMAN_UID_MIN = 500
# Apple service accounts that ship with a login shell on a stock Mac
STOCK_SHELL_ACCOUNTS = {"_mbsetupuser", "_uucp"}
SOURCE_HINT = "The directory service did not answer; try again or check `dscl . -list /Users`."


# ------------------------------------------------------------------ directory

def parse_dscl_plist(text: str) -> List[Dict[str, List[str]]]:
    """Records from ``dscl -plist . readall``: attribute name (prefix removed) -> list of strings."""
    data = plistlib.loads(text.encode("utf-8", "replace"))
    if not isinstance(data, list):
        raise ValueError("unexpected dscl output")
    rows = []
    for record in data:
        rows.append({str(key).split(":", 1)[-1]: [str(v) for v in values] if isinstance(values, list) else [str(values)]
                     for key, values in record.items()})
    return rows


def _first(record: Dict[str, List[str]], key: str, default: str = "") -> str:
    values = record.get(key)
    return values[0] if values else default


def _int(value: str) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def read_directory(ctx: Context, report: Report, kind: str, keys: List[str]) -> Optional[List[Dict[str, List[str]]]]:
    source = kind.lower()
    code, out, err = ctx.run(["/usr/bin/dscl", "-plist", ".", "readall", f"/{kind}", *keys], 30)
    if code != 0:
        report.unavailable(source, f"dscl exited {code}" + (f": {err.strip()[:120]}" if err.strip() else ""), SOURCE_HINT)
        return None
    try:
        rows = parse_dscl_plist(out)
    except Exception:  # plistlib raises several exception types
        report.unavailable(source, "unexpected dscl output", SOURCE_HINT)
        return None
    report.available(source)
    return rows


def is_admin_by_dseditgroup(ctx: Context, name: str) -> Optional[bool]:
    """Admin membership including nested groups; None when dseditgroup cannot answer."""
    code, out, _ = ctx.run(["/usr/sbin/dseditgroup", "-o", "checkmember", "-m", name, "admin"], 10)
    text = out.strip().lower()
    if text.startswith("yes"):
        return True
    if text.startswith("no"):
        return False
    return None


def build_users(ctx: Context, report: Report, check_admin: bool = True) -> List[Dict[str, Any]]:
    records = read_directory(ctx, report, "Users", USER_KEYS)
    if records is None:
        return []
    group_records = read_directory(ctx, report, "Groups", GROUP_KEYS) or []
    direct_groups: Dict[str, List[str]] = {}
    for group in group_records:
        for member in group.get("GroupMembership", []):
            direct_groups.setdefault(member, []).append(_first(group, "RecordName"))
    admin_direct = {m for g in group_records if _first(g, "RecordName") == "admin" for m in g.get("GroupMembership", [])}
    users = []
    for record in records:
        name = _first(record, "RecordName")
        uid = _int(_first(record, "UniqueID"))
        if not name or uid is None:
            continue
        authority = record.get("AuthenticationAuthority")
        shell = _first(record, "UserShell")
        system = uid < HUMAN_UID_MIN or name.startswith("_")
        admin: Optional[bool] = None
        if check_admin and not system:
            admin = is_admin_by_dseditgroup(ctx, name)
        if admin is None:
            admin = name in admin_direct or uid == 0
        users.append(dict(
            name=name, uid=uid, gid=_int(_first(record, "PrimaryGroupID")), real_name=_first(record, "RealName"),
            home=_first(record, "NFSHomeDirectory"), shell=shell, admin=admin,
            hidden=_first(record, "IsHidden").upper() in {"YES", "1", "TRUE"}, system=system, current=name == ctx.user,
            interactive_shell=shell not in NO_LOGIN_SHELLS,
            secure_token=None if authority is None else any(";SecureToken;" in a or a.endswith(";SecureToken")
                                                           for a in authority),
            groups=sorted(set(direct_groups.get(name, []))),
            # kept for the audit only; removed before output
            _guid=_first(record, "GeneratedUID"), _root_enabled=bool(authority) and any("ShadowHash" in a for a in authority),
        ))
    return sorted(users, key=lambda u: (u["system"], u["uid"], u["name"]))


def public_user(user: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in user.items() if not k.startswith("_")}


def effective_groups(ctx: Context, name: str) -> Optional[List[str]]:
    code, out, _ = ctx.run(["/usr/bin/id", "-Gn", name], 10)
    return sorted(set(out.split())) if code == 0 and out.strip() else None


def filevault_state(ctx: Context) -> str:
    code, out, _ = ctx.run(["/usr/bin/fdesetup", "status"], 10)
    text = out.lower()
    if code == 0 and "filevault is on" in text:
        return "on"
    if code == 0 and "filevault is off" in text:
        return "off"
    return "unknown"


def audit_users(users: List[Dict[str, Any]], ctx: Context, report: Report) -> None:
    humans = [u for u in users if not u["system"]]
    for user in users:
        if user["uid"] == 0 and user["name"] != "root":
            report.finding("identity.users.uid0", "critical", f"Account {user['name']} has user ID 0 (root powers)",
                           subject=user["name"], recommendation="Remove or renumber it; only root should have UID 0.")
        if user["name"] == "root" and user.get("_root_enabled"):
            report.finding("identity.users.root-enabled", "high", "The root account appears to be enabled",
                           subject="root", description="root has a password authority record.",
                           recommendation="Disable it in Directory Utility or `dsenableroot -d`.")
    for user in humans:
        if user["hidden"]:
            report.finding("identity.users.hidden", "medium", f"Hidden login account: {user['name']}",
                           subject=user["name"], description="A normal account that is hidden from the login window.",
                           recommendation="Confirm you created it; remove it if unknown.", uid=user["uid"])
        if user["home"] and not ctx.at(user["home"]).exists():
            report.finding("identity.users.missing-home", "low", f"{user['name']} has no home folder",
                           subject=user["name"], home=user["home"])
        if user["admin"] and user["secure_token"] is False:
            report.finding("identity.users.admin-no-secure-token", "low",
                           f"Admin {user['name']} has no Secure Token", subject=user["name"],
                           description="Without a Secure Token the account cannot unlock FileVault or manage other tokens.")
    for user in users:
        if (user["system"] and user["name"] != "root" and user["interactive_shell"] and user["uid"] != 0
                and user["name"] not in STOCK_SHELL_ACCOUNTS):
            report.finding("identity.users.service-shell", "low",
                           f"Service account {user['name']} has a login shell ({user['shell']})", subject=user["name"],
                           recommendation="Service accounts normally use /usr/bin/false.")
    admins = [u["name"] for u in humans if u["admin"]]
    if admins:
        report.finding("identity.users.admins", "low" if len(admins) > 2 else "info",
                       f"{len(admins)} administrator account(s): {', '.join(admins)}",
                       description="Administrators can use sudo and change system settings.",
                       recommendation="Use a standard account for daily work." if len(admins) > 2 else "",
                       admins=admins)


# --------------------------------------------------------------------- groups

def build_groups(ctx: Context, report: Report) -> List[Dict[str, Any]]:
    records = read_directory(ctx, report, "Groups", GROUP_KEYS)
    if records is None:
        return []
    groups = []
    for record in records:
        name, gid = _first(record, "RecordName"), _int(_first(record, "PrimaryGroupID"))
        if not name or gid is None:
            continue
        members = list(dict.fromkeys(record.get("GroupMembership", [])))
        groups.append(dict(
            name=name, gid=gid, real_name=_first(record, "RealName"), members=members, member_count=len(members),
            admin_equivalent=name in ADMIN_GROUP_NAMES or gid in ADMIN_GIDS, system=name.startswith("_") or gid < HUMAN_UID_MIN,
            _guid=_first(record, "GeneratedUID"), _member_guids=record.get("GroupMembers", []),
            _nested_guids=record.get("NestedGroups", []),
        ))
    return sorted(groups, key=lambda g: (g["system"], g["gid"], g["name"]))


def public_group(group: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in group.items() if not k.startswith("_")}


def memberships(group_name: str, groups: List[Dict[str, Any]], users: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Members of a group: direct users and nested groups, then the users inside nested groups."""
    by_name = {g["name"]: g for g in groups}
    by_guid = {g["_guid"]: g for g in groups if g["_guid"]}
    user_guid = {u["_guid"]: u["name"] for u in users if u.get("_guid")}
    rows: List[Dict[str, str]] = []
    seen_groups = {group_name}
    seen_members = set()

    def add(group: str, member: str, kind: str, via: str) -> None:
        if (group, member, kind) not in seen_members:
            seen_members.add((group, member, kind))
            rows.append(dict(group=group, member=member, kind=kind, via=via))

    def walk(name: str, via: str) -> None:
        group = by_name.get(name)
        if group is None:
            return
        for member in group["members"]:
            add(group_name, member, "user", via)
        for guid in group["_member_guids"]:
            if guid in user_guid:
                add(group_name, user_guid[guid], "user", via)
        for guid in group["_nested_guids"]:
            nested = by_guid.get(guid)
            if nested is None:
                continue
            add(group_name, nested["name"], "group", via)
            if nested["name"] not in seen_groups:
                seen_groups.add(nested["name"])
                walk(nested["name"], "nested")

    walk(group_name, "direct")
    return rows


def audit_groups(groups: List[Dict[str, Any]], users: List[Dict[str, Any]], report: Report) -> None:
    by_user = {u["name"]: u for u in users}
    seen: Dict[int, str] = {}
    for group in groups:
        if group["gid"] in seen and seen[group["gid"]] != group["name"]:
            report.finding("identity.groups.duplicate-gid", "medium",
                           f"Groups {seen[group['gid']]} and {group['name']} share ID {group['gid']}",
                           subject=group["name"])
        seen.setdefault(group["gid"], group["name"])
        if not group["admin_equivalent"]:
            continue
        for member in group["members"]:
            account = by_user.get(member)
            if account is None:
                report.finding("identity.groups.dangling-member", "low",
                               f"{group['name']} lists {member}, which is not a local account",
                               subject=f"{group['name']}:{member}")
            elif group["name"] == "wheel" and member != "root":
                report.finding("identity.groups.wheel-extra", "medium", f"{member} is in the wheel group",
                               subject=member, recommendation="Only root belongs in wheel by default.")
            elif account["system"] and member != "root":
                report.finding("identity.groups.service-admin", "medium",
                               f"Service account {member} is in {group['name']}", subject=f"{group['name']}:{member}")
        if group["name"] == "admin":
            report.finding("identity.groups.admin-members", "info",
                           f"admin group members: {', '.join(group['members']) or 'none'}", members=group["members"])
    for group in groups:
        if group["name"] in REMOTE_ACCESS_GROUPS and group["members"]:
            report.finding("identity.groups.remote-access", "info",
                           f"{group['name']} restricts that service to: {', '.join(group['members'])}",
                           subject=group["name"], members=group["members"])


# ----------------------------------------------------------------------- sudo

SUDO_TAGS = {"NOPASSWD", "PASSWD", "SETENV", "NOSETENV", "EXEC", "NOEXEC", "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT",
             "NOLOG_OUTPUT", "MAIL", "NOMAIL", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT"}
ALIAS_KINDS = ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")
SHELL_ESCAPE_COMMANDS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "python", "python3", "perl", "ruby",
                         "node", "vi", "vim", "nano", "emacs", "less", "more", "man", "find", "awk", "env", "tar",
                         "osascript", "open", "su", "sudo", "ssh", "scp", "rsync", "git", "zip", "make", "xargs"}
SUDO_HINT = ("sudoers is root-only on macOS. Next step: run `sudolens identity audit sudo --elevate` (add --dry-run to see "
             "the exact read-only command first); it asks for approval and your administrator password. "
             "Nothing is elevated unless you do.")


def logical_lines(text: str) -> List[Tuple[int, str]]:
    """Sudoers lines with comments removed and backslash continuations joined; (first line number, text)."""
    lines: List[Tuple[int, str]] = []
    buffer, start = "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buffer:
            start = number
        stripped = line.lstrip()
        if not buffer and stripped.startswith("#") and not re.match(r"#\s*include(dir)?\b", stripped):
            continue  # a comment (note `#include` is a directive and `#1000` a uid, but never a comment start for rules)
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        full = (buffer + line).strip()
        buffer = ""
        if full:
            lines.append((start, full))
    if buffer.strip():
        lines.append((start, buffer.strip()))
    return lines


def _subject_kind(subject: str) -> str:
    subject = subject.lstrip("!")
    if subject.startswith("%#") or subject.startswith("#"):
        return "uid"
    if subject.startswith("%"):
        return "group"
    if subject.startswith("+"):
        return "netgroup"
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", subject) and subject != "ALL":
        return "alias"
    return "user"


def split_top_level(text: str, sep: str) -> List[str]:
    parts, depth, quote, current = [], 0, False, ""
    for char in text:
        if char == '"':
            quote = not quote
        elif char == "(" and not quote:
            depth += 1
        elif char == ")" and not quote:
            depth = max(0, depth - 1)
        if char == sep and depth == 0 and not quote:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return [p.strip() for p in parts if p.strip()]


CMD_PREFIX = re.compile(r"^(?:\((?P<runas>[^)]*)\)\s*)?(?P<tags>(?:[A-Z_]+:\s*)*)(?P<cmd>.*)$")


def _split_spec(line: str) -> Optional[Tuple[str, str, str]]:
    """``who[, who] host = rest`` -> (who, host, rest); the host is the last word before the first ``=``."""
    left, sep, rest = line.partition("=")
    words = left.split()
    if not sep or len(words) < 2 or not rest.strip():
        return None
    return " ".join(words[:-1]), words[-1], rest.strip()


def parse_sudoers_rule(source: str, number: int, line: str) -> List[Dict[str, Any]]:
    """One user specification line -> SudoRule dicts (one per run of commands sharing runas and tags)."""
    split = _split_spec(line)
    if split is None:
        return []
    match = dict(who=split[0], hosts=split[1], rest=split[2])
    who_list = split_top_level(match["who"], ",")
    rules: List[Dict[str, Any]] = []
    for host_group in [match["rest"]]:
        nopasswd = setenv = False
        runas = ""
        current: Optional[Dict[str, Any]] = None
        for item in split_top_level(host_group, ","):
            parsed = CMD_PREFIX.match(item)
            if not parsed:
                continue
            new_runas = parsed["runas"].strip() if parsed["runas"] is not None else None
            tags = [t.strip() for t in parsed["tags"].split(":") if t.strip()]
            changed = False
            if new_runas is not None and new_runas != runas:
                runas, changed = new_runas, True
            for tag in tags:
                if tag not in SUDO_TAGS:
                    continue
                before = (nopasswd, setenv)
                if tag == "NOPASSWD":
                    nopasswd = True
                elif tag == "PASSWD":
                    nopasswd = False
                elif tag == "SETENV":
                    setenv = True
                elif tag == "NOSETENV":
                    setenv = False
                changed = changed or before != (nopasswd, setenv)
            command = parsed["cmd"].strip()
            if not command:
                continue
            if current is None or changed:
                current = dict(runas=f"({runas})" if runas else "", nopasswd=nopasswd, setenv=setenv, commands=[])
                rules.append(current)
            current["commands"].append(command)
    out = []
    for who in who_list:
        for rule in rules:
            out.append(dict(source=source, line=number, subject=who.strip(), subject_kind=_subject_kind(who),
                            hosts=match["hosts"].strip(), runas=rule["runas"], nopasswd=rule["nopasswd"],
                            setenv=rule["setenv"], all_commands="ALL" in rule["commands"], commands=rule["commands"]))
    return out


def parse_sudoers(source: str, text: str) -> Dict[str, Any]:
    """Rules, Defaults, aliases and include directives from sudoers text."""
    rules: List[Dict[str, Any]] = []
    defaults: List[Dict[str, Any]] = []
    includes: List[Tuple[str, str]] = []
    for number, line in logical_lines(text):
        include = re.match(r"^[#@]\s*(include|includedir)\s+(\S+)", line)
        if include:
            includes.append((include[1], include[2].strip('"')))
            continue
        default = re.match(r"^Defaults(?P<scope>[:@!>][^\s]*)?\s+(?P<body>.+)$", line)
        if default:
            for item in split_top_level(default["body"], ","):
                defaults.append(dict(source=source, line=number, scope=default["scope"] or "", setting=item))
            continue
        if line.split(None, 1)[0] in ALIAS_KINDS:
            continue
        rules += parse_sudoers_rule(source, number, line)
    return dict(rules=rules, defaults=defaults, includes=includes)


def _is_dropin(name: str) -> bool:
    # sudo ignores drop-in files whose names contain a dot or end with a tilde
    return "." not in name and not name.endswith("~")


def collect_sudo(ctx: Context, report: Report, elevated: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Read sudoers and the drop-in folder. Root-only files are reported as needing elevation unless ``elevated``
    (``{"/etc/sudoers": text, ...}`` from an approved administrator read) has their text."""
    main_path = ctx.at("/etc/sudoers")
    drop_dir = ctx.at("/etc/sudoers.d")
    parsed: Dict[str, Any] = dict(rules=[], defaults=[], files=[])
    visited: set = set()

    def canonical(path: Path) -> Path:
        try:
            return path.resolve()  # /private/etc/sudoers.d and /etc/sudoers.d are one folder
        except OSError:
            return path

    def logical(path: Path) -> str:
        try:
            text = "/" + str(path.relative_to(ctx.root))
        except ValueError:
            text = str(path)
        # macOS ships `#includedir /private/etc/sudoers.d`; /etc is a symlink to /private/etc
        return text[len("/private"):] if text.startswith("/private/etc/") else text

    def read(path: Path) -> None:
        shown = ctx.shown(path)
        if canonical(path) in visited:
            return
        visited.add(canonical(path))
        entry: Dict[str, Any] = dict(path=shown, readable=False)
        try:
            info = ctx.lstat(path)
            entry.update(mode=format(stat.S_IMODE(info.st_mode), "04o"), owner=ctx.owner_name(info.st_uid),
                         root_owned=info.st_uid == 0, group_writable=bool(info.st_mode & 0o020),
                         world_writable=bool(info.st_mode & 0o002))
        except FileNotFoundError:
            entry["missing"] = True
            parsed["files"].append(entry)
            return
        except OSError:
            pass
        try:
            text = path.read_text(errors="replace")
        except PermissionError:
            key = logical(path)
            if elevated is not None and key in elevated:
                text = elevated[key]
                entry["via"] = "administrator"
            else:
                if elevated is not None:
                    report.unavailable(f"sudoers {shown}", "not in the administrator read", SUDO_HINT)
                else:
                    report.needs_elevation(f"sudoers {shown}", "root-only file", SUDO_HINT)
                parsed["files"].append(entry)
                return
        except OSError as exc:
            report.unavailable(f"sudoers {shown}", exc.strerror or "cannot read", SUDO_HINT)
            parsed["files"].append(entry)
            return
        report.available(f"sudoers {shown}")
        entry["readable"] = True
        parsed["files"].append(entry)
        result = parse_sudoers(shown, text)
        parsed["rules"] += result["rules"]
        parsed["defaults"] += result["defaults"]
        for kind, target in result["includes"]:
            target_path = ctx.at(target) if target.startswith("/") else path.parent / target
            if kind == "includedir":
                scan_dir(target_path)
            else:
                read(target_path)

    def scan_dir(directory: Path) -> None:
        if canonical(directory) in visited:
            return
        visited.add(canonical(directory))
        try:
            names = sorted(p.name for p in directory.iterdir())
        except FileNotFoundError:
            return
        except PermissionError:
            if elevated is not None:
                prefix = logical(directory) + "/"
                names = sorted(k[len(prefix):] for k in elevated if k.startswith(prefix))
            else:
                report.needs_elevation(f"sudoers {ctx.shown(directory)}", "root-only folder", SUDO_HINT)
                return
        except OSError as exc:
            report.unavailable(f"sudoers {ctx.shown(directory)}", exc.strerror or "cannot list", SUDO_HINT)
            return
        for name in names:
            if _is_dropin(name):
                read(directory / name)
            else:
                parsed["files"].append(dict(path=ctx.shown(directory / name), readable=False, ignored=True))

    read(main_path)
    scan_dir(drop_dir)  # a no-op when sudoers already included it
    return parsed


def audit_sudo(parsed: Dict[str, Any], report: Report, current_admins: Optional[List[str]] = None) -> None:
    for entry in parsed["files"]:
        if entry.get("missing") or entry.get("ignored"):
            continue
        if entry.get("world_writable") or entry.get("group_writable"):
            report.finding("identity.sudo.file-writable", "high", f"{entry['path']} is writable by group or others",
                           subject=entry["path"], recommendation="sudoers files must be 0440 and owned by root.",
                           mode=entry.get("mode"))
        if "root_owned" in entry and not entry["root_owned"]:
            report.finding("identity.sudo.file-owner", "high", f"{entry['path']} is not owned by root",
                           subject=entry["path"], owner=entry.get("owner"))
    for rule in parsed["rules"]:
        subject = rule["subject"]
        where = f"{rule['source']}:{rule['line']}"
        tag = f"{subject}@{where}"
        commands = rule["commands"]
        if rule["nopasswd"] and rule["all_commands"]:
            report.finding("identity.sudo.nopasswd-all", "high", f"{subject} can run any command as root without a password",
                           subject=tag, description=f"Granted at {where}.",
                           recommendation="Require a password, or limit the commands.")
        elif rule["nopasswd"]:
            escape = [c for c in commands if Path(c.split()[0]).name in SHELL_ESCAPE_COMMANDS]
            report.finding("identity.sudo.nopasswd-shell" if escape else "identity.sudo.nopasswd",
                           "high" if escape else "low",
                           f"{subject} can run {', '.join(escape or commands)[:80]} without a password"
                           + (" (can start a root shell)" if escape else ""), subject=tag, description=f"Granted at {where}.")
        elif rule["all_commands"] and subject not in {"root", "%admin"}:
            report.finding("identity.sudo.full-access", "low", f"{subject} has full sudo access", subject=tag,
                           description=f"Granted at {where}.")
        if rule["setenv"]:
            report.finding("identity.sudo.setenv", "medium", f"{subject} may set environment variables for sudo commands",
                           subject=tag, description=f"SETENV at {where} lets the caller inject variables such as DYLD_*.")
        if any("*" in c for c in commands) and not rule["all_commands"]:
            report.finding("identity.sudo.wildcard", "medium", f"{subject} has a wildcard in an allowed command",
                           subject=tag, description=f"Wildcards can be abused to run other commands ({where}).")
    for default in parsed["defaults"]:
        setting, where = default["setting"], f"{default['source']}:{default['line']}"
        name, _, value = re.split(r"\s*([+\-]?=)", setting, maxsplit=1)[0].strip(), "", ""
        if "=" in setting:
            value = setting.split("=", 1)[1].strip().strip('"')
        if name == "!authenticate":
            report.finding("identity.sudo.no-authenticate", "high", "sudo does not ask for a password at all",
                           subject=where, description="Defaults !authenticate.")
        elif name == "!env_reset":
            report.finding("identity.sudo.no-env-reset", "high", "sudo keeps the caller's whole environment",
                           subject=where, description="Defaults !env_reset.")
        elif name == "!tty_tickets":
            report.finding("identity.sudo.shared-tickets", "medium", "One sudo password prompt covers every terminal",
                           subject=where, description="Defaults !tty_tickets.")
        elif name == "!use_pty":
            report.finding("identity.sudo.no-pty", "low", "sudo commands do not run in a pseudo-terminal", subject=where)
        elif name in {"timestamp_timeout", "timestamp_timeout+"}:
            minutes = _number(value)
            if minutes is not None and (minutes < 0 or minutes > 15):
                report.finding("identity.sudo.long-timeout", "high" if minutes < 0 else "medium",
                               "sudo stays unlocked " + ("until logout" if minutes < 0 else f"for {minutes:g} minutes"),
                               subject=where, description=f"Defaults timestamp_timeout={value}.")
        elif name in {"env_keep", "env_keep+", "env_check", "env_check+"} and re.search(r"DYLD_|LD_|PATH\b", value):
            report.finding("identity.sudo.env-keep-loader", "high", "sudo keeps loader or PATH variables",
                           subject=where, description=f"{name} {value}")
        elif name == "visiblepw":
            report.finding("identity.sudo.visiblepw", "low", "sudo may ask for a password on a terminal that shows it",
                           subject=where, description="Defaults visiblepw.")
    if parsed["rules"]:
        report.finding("identity.sudo.rules", "info", f"{len(parsed['rules'])} sudoers rule(s) in "
                       f"{len([f for f in parsed['files'] if f.get('readable')])} file(s)")


def _number(value: str) -> Optional[float]:
    try:
        return float(value)
    except ValueError:
        return None
