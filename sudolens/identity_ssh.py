"""SSH keys as fingerprints. Never key material.

Public keys (``*.pub`` and ``authorized_keys`` lines) are parsed locally: the
base64 blob is hashed to the same ``SHA256:`` fingerprint ``ssh-keygen -l``
prints, and its type and size are read from the blob header. Private keys are
only opened for their first line; whether one is passphrase-protected comes
from ``ssh-keygen -y -P ''`` through the runner, whose stdout (a public key) is
parsed for the fingerprint and then discarded. Comments are reduced to a
``[redacted]`` marker and authorized_keys options to their names.
"""
from __future__ import annotations

import base64
import hashlib
import re
import stat
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sudolens import identity_perms
from sudolens.identity_base import Context, Report, mode_text

REDACTED = "[redacted]"
PRIVATE_HEADER = re.compile(rb"^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
KEY_TYPES = ("ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
SHORT = {"ssh-rsa": "rsa", "ssh-dss": "dsa", "ssh-ed25519": "ed25519", "ecdsa-sha2-nistp256": "ecdsa",
         "ecdsa-sha2-nistp384": "ecdsa", "ecdsa-sha2-nistp521": "ecdsa", "sk-ssh-ed25519@openssh.com": "ed25519-sk",
         "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa-sk"}
AUTHORIZED_NAMES = {"authorized_keys", "authorized_keys2"}
SKIP_NAMES = {"config", "known_hosts", "known_hosts.old", "environment", "rc", "agent", "allowed_signers"}
MAX_KEY_FILE = 64 * 1024
MAX_AUTHORIZED_LINES = 200_000   # bounds time, not file size: padding must not hide a key
MAX_LINE = 64 * 1024


def _read_string(blob: bytes, pos: int) -> Tuple[bytes, int]:
    (length,) = struct.unpack(">I", blob[pos:pos + 4])
    return blob[pos + 4:pos + 4 + length], pos + 4 + length


def describe_blob(blob: bytes) -> Dict[str, Any]:
    """Type, size and fingerprint of one public-key blob (the base64-decoded second field)."""
    key_type = _read_string(blob, 0)[0].decode("ascii", "replace")
    bits: Optional[int] = None
    pos = 4 + len(key_type)
    try:
        if key_type == "ssh-rsa":
            _, pos = _read_string(blob, pos)           # exponent
            modulus, _ = _read_string(blob, pos)
            bits = int.from_bytes(modulus, "big").bit_length()
        elif key_type == "ssh-dss":
            prime, _ = _read_string(blob, pos)
            bits = int.from_bytes(prime, "big").bit_length()
        elif "ed25519" in key_type:
            bits = 256
        elif key_type.startswith(("ecdsa-sha2-nistp", "sk-ecdsa-sha2-nistp")):
            bits = int(re.search(r"nistp(\d+)", key_type)[1])
    except (struct.error, TypeError, ValueError):
        bits = None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return dict(key_type=SHORT.get(key_type, key_type), bits=bits, fingerprint=f"SHA256:{digest}", _raw_type=key_type)


def parse_public_line(line: str) -> Optional[Dict[str, Any]]:
    """One public-key line (optionally with authorized_keys options) -> description, or None."""
    tokens, options = _split_options(line.strip())
    if not tokens or tokens[0] not in KEY_TYPES and not re.match(r"^[a-z0-9@.-]+$", tokens[0]):
        return None
    if len(tokens) < 2:
        return None
    try:
        blob = base64.b64decode(tokens[1], validate=True)
        info = describe_blob(blob)
    except (ValueError, struct.error):
        return None
    info.pop("_raw_type", None)
    info["comment"] = REDACTED if len(tokens) > 2 else ""
    info["options"] = options
    return info


def _split_options(line: str) -> Tuple[List[str], List[str]]:
    """Split ``[options] type blob [comment]``; options are returned as names only."""
    if not line or line.startswith("#"):
        return [], []
    if line.split(None, 1)[0] in KEY_TYPES or line.startswith(("ssh-", "ecdsa-", "sk-")):
        return line.split(None, 2), []
    names, depth, quote, token = [], 0, False, ""
    idx = 0
    while idx < len(line):
        char = line[idx]
        if char == '"':
            quote = not quote
        elif char in " \t" and not quote:
            break
        token += char
        idx += 1
    for part in _split_commas(token):
        names.append(part.split("=", 1)[0].strip())
    rest = line[idx:].strip()
    return (rest.split(None, 2) if rest else []), names


def _split_commas(text: str) -> List[str]:
    parts, quote, cur = [], False, ""
    for ch in text:
        if ch == '"':
            quote = not quote
        if ch == "," and not quote:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    return parts + [cur] if cur else parts


def _mode(ctx: Context, path: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(ctx.stat(path).st_mode)
    except OSError:
        return None


def private_key_state(ctx: Context, path: Path) -> Dict[str, Any]:
    """Encryption and identity of a private key without ever exposing it."""
    code, out, err = ctx.run(["/usr/bin/ssh-keygen", "-y", "-P", "", "-f", str(path)], 10)
    if code == 0:
        info = parse_public_line(out.strip().splitlines()[0] if out.strip() else "") or {}
        info.pop("comment", None)
        info.pop("options", None)
        info["encrypted"] = False
        return info
    text = err.lower()
    if "passphrase" in text:
        return {"encrypted": True}
    if any(word in text for word in ("unprotected", "permissions", "too open", "bad permissions")):
        # ssh-keygen refuses a key with open permissions before it can say whether it is encrypted:
        # read the cipher name from the key header (never the key itself)
        return {"encrypted": header_encrypted(path), "_note": "ssh-keygen refused it (check permissions)"}
    return {"encrypted": None, "_note": "could not be parsed" if "invalid format" in text or "load" in text
            else "unreadable"}


def header_encrypted(path: Path) -> Optional[bool]:
    """Whether a private key file is passphrase-protected, from its header and cipher name only."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(1024).decode("latin-1")
    except OSError:
        return None
    if "ENCRYPTED" in head:  # PEM "Proc-Type: 4,ENCRYPTED" or "BEGIN ENCRYPTED PRIVATE KEY"
        return True
    if "BEGIN OPENSSH PRIVATE KEY" in head:
        body = "".join(line for line in head.splitlines()[1:] if not line.startswith("-----"))
        body = body[: len(body) // 4 * 4][:64]
        try:
            raw = base64.b64decode(body[: len(body) // 4 * 4], validate=True)
            if raw.startswith(b"openssh-key-v1\x00"):
                cipher, _ = _read_string(raw, 15)
                return cipher != b"none"
        except (ValueError, struct.error):
            return None
    return None


def collect_keys(ctx: Context, report: Report, include_authorized: bool = True) -> List[Dict[str, Any]]:
    """Private keys, public keys and authorized_keys entries under ~/.ssh."""
    ssh_dir = ctx.home / ".ssh"
    try:
        entries = sorted(ssh_dir.iterdir(), key=lambda p: p.name)
    except FileNotFoundError:
        report.available("ssh")
        return []
    except OSError as exc:
        report.unavailable("ssh", exc.strerror or "cannot read ~/.ssh",
                           "Grant the terminal Full Disk Access, or check the folder's permissions.")
        return []
    report.available("ssh")
    keys: List[Dict[str, Any]] = []
    pubs: Dict[str, Dict[str, Any]] = {}
    for path in entries:
        name = path.name
        try:
            info = ctx.stat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or name in SKIP_NAMES:
            continue
        mode = mode_text(info.st_mode)
        shown = ctx.shown(path)
        if name in AUTHORIZED_NAMES:  # no size cap: a padded file must not hide a key
            if include_authorized:
                keys += authorized_entries(ctx, report, path, shown, mode)
            continue
        if info.st_size > MAX_KEY_FILE:
            report.partial("ssh", f"{shown} skipped: larger than {MAX_KEY_FILE // 1024} KiB")
            continue
        if name.endswith(".pub"):
            try:
                lines = path.read_text(errors="replace").splitlines()
            except OSError as exc:
                report.partial("ssh", f"{shown}: {exc.strerror or 'cannot read'}")
                continue
            for number, line in enumerate(lines, 1):
                parsed = parse_public_line(line)
                if parsed:
                    parsed.pop("options", None)
                    row = dict(path=shown, kind="public", mode=mode, **parsed)
                    keys.append(row)
                    pubs[name[:-4]] = row
                    break
            continue
        try:
            with open(path, "rb") as handle:
                head = handle.readline(128)
        except OSError:
            continue
        if not PRIVATE_HEADER.match(head):
            continue
        state = private_key_state(ctx, path)
        note = state.pop("_note", None)
        if note:
            report.partial("ssh", f"{shown}: {note}")
        pair = pubs.get(name)
        row = dict(path=shown, kind="private", mode=mode, key_type=state.get("key_type", ""), bits=state.get("bits"),
                   fingerprint=state.get("fingerprint"), encrypted=state.get("encrypted"))
        keys.append(row)
        keys[-1]["_pair"] = name
    # a private key's pair may be listed after it; fill type and fingerprint from the .pub when ssh-keygen could not
    for row in keys:
        pair = row.pop("_pair", None)
        if pair and not row.get("fingerprint"):
            public = pubs.get(pair)
            if public:
                row.update(key_type=public["key_type"], bits=public["bits"], fingerprint=public["fingerprint"])
    return keys


def authorized_entries(ctx: Context, report: Report, path: Path, shown: str, mode: str) -> List[Dict[str, Any]]:
    """Every key line, streamed with no file-size cap; only the line count and line length are bounded."""
    rows: List[Dict[str, Any]] = []
    try:
        handle = open(path, "r", errors="replace")
    except OSError as exc:
        report.unavailable("ssh authorized_keys", exc.strerror or "cannot read", "Check the file's permissions.")
        return []
    with handle:
        number = 0
        while True:
            line = handle.readline(MAX_LINE)
            if not line:
                break
            number += 1
            if number > MAX_AUTHORIZED_LINES:
                report.partial("ssh", f"{shown} has more than {MAX_AUTHORIZED_LINES} lines; the rest was not read")
                break
            if len(line) == MAX_LINE and not line.endswith("\n"):
                report.partial("ssh", f"{shown}:{number} is longer than {MAX_LINE // 1024} KiB and was skipped")
                while line and not line.endswith("\n"):
                    line = handle.readline(MAX_LINE)
                continue
            parsed = parse_public_line(line)
            if not parsed:
                continue
            options = parsed.pop("options")
            restricted = any(o in {"command", "from", "restrict", "principals"} for o in options)
            rows.append(dict(path=shown, kind="authorized", mode=mode, line=number, options=options,
                             restricted=restricted, **parsed))
    return rows


def audit_keys(keys: List[Dict[str, Any]], ctx: Context, report: Report) -> None:
    for key in keys:
        where = f"{key['path']}" + (f":{key['line']}" if key.get("line") else "")
        if key["kind"] == "public":
            continue  # its private key (or authorized entry) carries the finding
        weak = key["key_type"] == "dsa" or (key["key_type"] == "rsa" and (key["bits"] or 0) < 2048 and key["bits"])
        if weak:
            report.finding("identity.ssh.weak-key", "high", f"Weak SSH key ({key['key_type']} {key['bits'] or ''}): {where}",
                           subject=where, fingerprint=key["fingerprint"],
                           recommendation="Replace it with an ed25519 key and remove the old one.")
        elif key["key_type"] == "rsa" and key["bits"] and key["bits"] < 3072:
            report.finding("identity.ssh.short-rsa", "low", f"RSA {key['bits']}-bit key: {where}", subject=where,
                           fingerprint=key["fingerprint"])
        if key["kind"] == "private":
            if key["mode"] and int(key["mode"], 8) & 0o077:
                report.finding("identity.ssh.private-key-permissions", "high",
                               f"Private key {key['path']} is accessible to others (mode {key['mode']})",
                               subject=key["path"], recommendation=f"chmod 600 {key['path']}")
            if key["encrypted"] is False:
                report.finding("identity.ssh.unencrypted-private-key", "medium",
                               f"Private key {key['path']} has no passphrase", subject=key["path"],
                               fingerprint=key["fingerprint"],
                               recommendation="Add one with `ssh-keygen -p -f` or keep it in the macOS keychain agent.")
        if key["kind"] == "authorized" and not key["restricted"]:
            report.finding("identity.ssh.unrestricted-authorized-key", "low",
                           f"Authorized key without from/command restrictions: {where}", subject=where,
                           fingerprint=key["fingerprint"],
                           description="Anyone holding the matching private key can log in as you, from anywhere.")
    authorized = [k for k in keys if k["kind"] == "authorized"]
    if authorized:
        report.finding("identity.ssh.authorized-keys", "info",
                       f"{len(authorized)} key(s) can log in to this account over SSH",
                       fingerprints=[k["fingerprint"] for k in authorized])
        seen: Dict[str, int] = {}
        for key in authorized:
            seen[key["fingerprint"]] = seen.get(key["fingerprint"], 0) + 1
        for fingerprint, count in seen.items():
            if count > 1:
                report.finding("identity.ssh.duplicate-authorized-key", "low", f"The same key is authorized {count} times",
                               subject=fingerprint, fingerprint=fingerprint)
    for rel in (".ssh", ".ssh/authorized_keys", ".ssh/config"):
        spec = next(s for s in identity_perms.USER_SPECS if s.path == rel)
        row = identity_perms.evaluate(spec, ctx, with_acl=False)
        if row["status"] == "finding":
            identity_perms.findings([row], report)
