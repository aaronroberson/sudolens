"""A synthetic Mac for the identity tests and committed fixtures.

Everything here is invented: accounts alice/bob/carol, example paths, keys made
from hashed seeds (they are not real keys and match nothing). ``recorded_texts``
returns the command output the stub runner replays; the same text is committed
under ``tests/fixtures/identity`` and a test fails when the two drift. No data
from the machine running the tests is used.
"""
from __future__ import annotations

import base64
import hashlib
import os
import plistlib
import struct
from pathlib import Path
from typing import Dict, List, Tuple

from sudolens.identity_base import Context

FIXED_STAMP = "2026-09-21T13:33:20+00:00"
FIXED_MTIME = 1_790_000_000
FAKE_HASH = "$ml$35000$" + "ab" * 40  # decoy: must never reach any output
FAKE_SALTED = "SALTED-SHA512-PBKDF2 entropy " + "cd" * 64


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _mpint(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return _string(raw)


def seed_bytes(seed: str, size: int) -> bytes:
    out = b""
    while len(out) < size:
        out += hashlib.sha256(seed.encode() + bytes([len(out) // 32])).digest()
    return out[:size]


def public_key(kind: str, seed: str, comment: str = "") -> Tuple[str, str]:
    """(line, base64 blob) of a synthetic public key of the given kind."""
    if kind == "ed25519":
        blob = _string(b"ssh-ed25519") + _string(seed_bytes(seed, 32))
        name = "ssh-ed25519"
    elif kind.startswith("rsa"):
        bits = int(kind[3:] or 3072)
        modulus = int.from_bytes(seed_bytes(seed, bits // 8), "big") | (1 << (bits - 1)) | 1
        blob = _string(b"ssh-rsa") + _mpint(65537) + _mpint(modulus)
        name = "ssh-rsa"
    elif kind == "dsa":
        prime = int.from_bytes(seed_bytes(seed, 128), "big") | (1 << 1023) | 1
        blob = _string(b"ssh-dss") + _mpint(prime) + _mpint(3) + _mpint(5) + _mpint(7)
        name = "ssh-dss"
    else:
        raise ValueError(kind)
    b64 = base64.b64encode(blob).decode()
    return f"{name} {b64}" + (f" {comment}" if comment else ""), b64


def _plist(records: List[Dict[str, List[str]]]) -> str:
    return plistlib.dumps(records, fmt=plistlib.FMT_XML).decode()


def _user(name: str, uid: int, gid: int, real: str, shell: str, home: str, guid: str, hidden: bool = False,
          authority: List[str] | None = None) -> Dict[str, List[str]]:
    record = {
        "dsAttrTypeStandard:RecordName": [name], "dsAttrTypeStandard:UniqueID": [str(uid)],
        "dsAttrTypeStandard:PrimaryGroupID": [str(gid)], "dsAttrTypeStandard:RealName": [real],
        "dsAttrTypeStandard:UserShell": [shell], "dsAttrTypeStandard:NFSHomeDirectory": [home],
        "dsAttrTypeStandard:GeneratedUID": [guid],
        # decoys a careless parser might copy: they are never requested by the collector
        "dsAttrTypeNative:ShadowHashData": [FAKE_SALTED], "dsAttrTypeStandard:Password": [FAKE_HASH],
    }
    if hidden:
        record["dsAttrTypeNative:IsHidden"] = ["YES"]
    if authority is not None:
        record["dsAttrTypeStandard:AuthenticationAuthority"] = authority
    return record


def _group(name: str, gid: int, members: List[str], guid: str, nested: List[str] | None = None,
           member_guids: List[str] | None = None, real: str = "") -> Dict[str, List[str]]:
    record = {"dsAttrTypeStandard:RecordName": [name], "dsAttrTypeStandard:PrimaryGroupID": [str(gid)],
              "dsAttrTypeStandard:GeneratedUID": [guid]}
    if real:
        record["dsAttrTypeStandard:RealName"] = [real]
    if members:
        record["dsAttrTypeStandard:GroupMembership"] = members
    if nested:
        record["dsAttrTypeStandard:NestedGroups"] = nested
    if member_guids:
        record["dsAttrTypeStandard:GroupMembers"] = member_guids
    return record


TOKEN = ["secret-not-real;SecureToken;ExampleGuid", ";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"]
GUIDS = {"alice": "00000000-0000-0000-0000-0000000000A1", "bob": "00000000-0000-0000-0000-0000000000B2",
         "carol": "00000000-0000-0000-0000-0000000000C3", "ops": "00000000-0000-0000-0000-0000000000D4",
         "admin": "00000000-0000-0000-0000-0000000000E5"}


def users_xml() -> str:
    return _plist([
        _user("root", 0, 0, "System Administrator", "/bin/sh", "/var/root", "00000000-0000-0000-0000-000000000000"),
        _user("_example", 270, 270, "Example Daemon", "/bin/bash", "/var/empty", "00000000-0000-0000-0000-0000000000F6"),
        _user("daemon", 1, 1, "System Services", "/usr/bin/false", "/var/root", "00000000-0000-0000-0000-0000000000F7"),
        _user("alice", 501, 20, "Alice Example", "/bin/zsh", "/Users/alice", GUIDS["alice"],
              authority=[";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>", ";SecureToken;"]),
        _user("bob", 502, 20, "Bob Example", "/bin/zsh", "/Users/bob", GUIDS["bob"], authority=[";ShadowHash;"]),
        _user("carol", 503, 20, "Carol Example", "/bin/bash", "/Users/carol", GUIDS["carol"], hidden=True,
              authority=[";ShadowHash;", ";SecureToken;"]),
    ])


def groups_xml() -> str:
    return _plist([
        _group("wheel", 0, ["root", "bob"], "00000000-0000-0000-0000-000000000100", real="System Group"),
        _group("daemon", 1, ["root"], "00000000-0000-0000-0000-000000000101"),
        _group("staff", 20, ["root", "alice", "bob", "carol"], "00000000-0000-0000-0000-000000000114"),
        _group("admin", 80, ["root", "alice", "ghost"], GUIDS["admin"], nested=[GUIDS["ops"]], real="Administrators"),
        _group("ops", 600, ["carol"], GUIDS["ops"], member_guids=[GUIDS["bob"]], real="Operators"),
        _group("com.apple.access_ssh", 399, ["alice"], "00000000-0000-0000-0000-000000000199"),
        _group("_example", 270, ["_example"], "00000000-0000-0000-0000-0000000000F8"),
        _group("dup-a", 700, [], "00000000-0000-0000-0000-000000000701"),
        _group("dup-b", 700, [], "00000000-0000-0000-0000-000000000702"),
    ])


SUDOERS = """\
# synthetic sudoers
Defaults env_reset
Defaults timestamp_timeout=-1
Defaults:alice !authenticate
Defaults env_keep += "DYLD_LIBRARY_PATH"
root ALL=(ALL) ALL
%admin ALL=(ALL) ALL
bob ALL=(ALL) NOPASSWD: ALL
carol ALL=(root) NOPASSWD: /usr/bin/vim, /usr/bin/uptime
dave ALL=(ALL) NOPASSWD: /usr/local/bin/backup *
erin ALL=(ALL) ALL
#includedir /etc/sudoers.d
"""
SUDOERS_D = "# ops drop-in\nDefaults !tty_tickets\n%ops ALL=(ALL) SETENV: /usr/bin/id\n"

LAST = """\
alice  ttys000                         Sun Sep 20 09:02   still logged in
alice  ttys001  203.0.113.7            Sat Sep 19 22:10 - 22:40  (00:30)
bob    console                         Fri Sep 18 08:00 - 17:00  (09:00)
reboot ~                               Fri Sep 18 07:59
wtmp begins Fri Sep 18 07:59
"""
WHO = """\
alice            console      Sep 20 08:00
alice            ttys000      Sep 20 09:02
bob              ttys002      Sep 20 09:30 (203.0.113.9)
"""
NETSTAT = """\
Active Internet connections
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  192.0.2.10.5900        198.51.100.4.50321     ESTABLISHED
tcp4       0      0  192.0.2.10.443         198.51.100.5.50322     ESTABLISHED
tcp4       0      0  *.5900                 *.*                    LISTEN
"""
KEYCHAINS = '    "{home}/Library/Keychains/login.keychain-db"\n    "{home}/Library/Keychains/work.keychain-db"\n' \
            '    "/Library/Keychains/System.keychain"\n'
DEFAULT_KEYCHAIN = '    "{home}/Library/Keychains/login.keychain-db"\n'
KEYCHAIN_INFO = {
    "login.keychain-db": 'Keychain "{path}" no-timeout\n',
    "work.keychain-db": 'Keychain "{path}" lock-on-sleep timeout=7200s\n',
    "System.keychain": 'Keychain "{path}" lock-on-sleep timeout=300s\n',
}
ACL_HOME = "drwxr-xr-x+ 8 alice staff 256 Sep 20 09:00 {path}\n 0: group:everyone deny delete\n"
ACL_WRITE = "drwx------+ 3 alice staff 96 Sep 20 09:00 {path}\n 0: user:bob allow list,add_file,search,delete_child\n"


def recorded_texts() -> Dict[str, str]:
    """Name -> recorded output; these files are committed under tests/fixtures/identity."""
    ed, _ = public_key("ed25519", "alice-ed25519")
    return {
        "dscl_users.xml": users_xml(), "dscl_groups.xml": groups_xml(), "sudoers": SUDOERS, "sudoers_d_ops": SUDOERS_D,
        "last.txt": LAST, "who.txt": WHO, "netstat.txt": NETSTAT, "list_keychains.txt": KEYCHAINS,
        "default_keychain.txt": DEFAULT_KEYCHAIN, "ssh_keygen_y.txt": ed + "\n",
        "id_alice.txt": "alice staff admin everyone localaccounts com.apple.access_ssh\n",
        "fdesetup.txt": "FileVault is On.\n",
    }


class World:
    """A throwaway filesystem plus a runner that replays the recorded texts."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.home = root / "Users" / "alice"
        self.texts = recorded_texts()
        self.calls: List[List[str]] = []
        self.build()

    # -- filesystem
    def _write(self, path: Path, text: str, mode: int) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        os.utime(path, (FIXED_MTIME, FIXED_MTIME))
        return path

    def build(self) -> None:
        r, h = self.root, self.home
        (r / "etc" / "sudoers.d").mkdir(parents=True)
        self._write(r / "etc" / "passwd", "root:*:0:0\n", 0o644)
        self._write(r / "etc" / "sudoers", self.texts["sudoers"], 0o440)
        self._write(r / "etc" / "sudoers.d" / "ops", self.texts["sudoers_d_ops"], 0o440)
        self._write(r / "etc" / "sudoers.d" / "old.bak", "alice ALL=(ALL) NOPASSWD: ALL\n", 0o440)
        for name in ("alice", "bob", "carol"):
            (r / "Users" / name).mkdir(parents=True, exist_ok=True)
        (r / "Users" / "bob").chmod(0o777)  # world-writable home
        (r / "Users" / "alice").chmod(0o755)
        (r / "Users" / "carol").chmod(0o750)
        ssh = h / ".ssh"
        ssh.mkdir()
        ssh.chmod(0o755)  # too open
        pub_ed, _ = public_key("ed25519", "alice-ed25519", "alice@example.invalid")
        pub_rsa, _ = public_key("rsa1024", "alice-rsa", "old-laptop")
        pub_dsa, _ = public_key("dsa", "alice-dsa")
        header = "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC-NOT-A-KEY-MATERIAL\n-----END OPENSSH PRIVATE KEY-----\n"
        self._write(ssh / "id_ed25519", header, 0o600)
        self._write(ssh / "id_ed25519.pub", pub_ed + "\n", 0o644)
        self._write(ssh / "id_rsa", header, 0o644)  # private key readable by others
        self._write(ssh / "id_rsa.pub", pub_rsa + "\n", 0o644)
        self._write(ssh / "config", "Host example\n  HostName example.invalid\n", 0o600)
        self._write(ssh / "known_hosts", "example.invalid ssh-ed25519 AAAA\n", 0o644)
        key1, _ = public_key("ed25519", "bastion", "ci-bot")
        key2, _ = public_key("rsa4096", "laptop", "second-laptop")
        self._write(ssh / "authorized_keys",
                    f'# keys\ncommand="/usr/bin/true",from="198.51.100.0/24",no-pty {key1}\n{key2}\n{pub_dsa}\n', 0o600)
        self._write(h / ".netrc", "machine example.invalid login alice password not-a-real-password\n", 0o644)
        self._write(h / ".docker" / "config.json", "{}\n", 0o600)
        for rel, mode in (("Library/Keychains/login.keychain-db", 0o644), ("Library/Keychains/work.keychain-db", 0o664),
                          ("Library/Keychains/System.keychain", 0o644)):
            self._write(h / rel, "SYNTHETIC-KEYCHAIN\n", mode)
        self._write(r / "Library" / "Keychains" / "System.keychain", "SYNTHETIC-KEYCHAIN\n", 0o644)

    # -- identity of files
    def lstat(self, path: Path) -> os.stat_result:
        real = os.lstat(path)
        inside_home = str(path).startswith(str(self.home))
        uid, gid = (501, 20) if inside_home or path.parent == self.root / "Users" and path.name == "alice" else (0, 0)
        if path.parent == self.root / "Users" and path.name != "alice":
            uid, gid = (502 if path.name == "bob" else 503), 20
        if path == self.root / "Users":
            uid, gid = 0, 80
        fields = list(real)
        fields[4], fields[5] = uid, gid
        return os.stat_result(fields)

    def stat(self, path: Path) -> os.stat_result:
        return self.lstat(path)

    def context(self) -> Context:
        names = {0: "root", 501: "alice", 502: "bob", 503: "carol"}
        groups = {0: "wheel", 20: "staff", 80: "admin"}
        return Context(runner=self.run, root=self.root, home=self.home, user="alice", uid=501, lstat=self.lstat, stat=self.stat,
                       owner_name=lambda uid: names.get(uid, str(uid)), group_name=lambda gid: groups.get(gid, str(gid)))

    # -- commands
    def run(self, argv, timeout=15):
        a = [str(x) for x in argv]
        self.calls.append(a)
        exe = os.path.basename(a[0])
        h = str(self.home)
        if exe == "dscl":
            return (0, self.texts["dscl_users.xml"] if "/Users" in a else self.texts["dscl_groups.xml"], "")
        if exe == "dseditgroup":
            user = a[a.index("-m") + 1]
            return (0, f"yes {user} is a member of admin\n", "") if user == "alice" else \
                (67, f"no {user} is NOT a member of admin\n", "")
        if exe == "id":
            return (0, self.texts["id_alice.txt"], "") if a[-1] == "alice" else (1, "", "id: no such user")
        if exe == "fdesetup":
            return 0, self.texts["fdesetup.txt"], ""
        if exe == "ssh-keygen":
            path = a[-1]
            if path.endswith("id_ed25519"):
                return 0, self.texts["ssh_keygen_y.txt"], ""
            return 255, "", "Load key: incorrect passphrase supplied to decrypt private key"
        if exe == "security":
            if a[1] == "list-keychains":
                return 0, KEYCHAINS.format(home=h), ""
            if a[1] == "default-keychain":
                return 0, DEFAULT_KEYCHAIN.format(home=h), ""
            if a[1] == "show-keychain-info":
                name = os.path.basename(a[2])
                return 0, "", KEYCHAIN_INFO[name].format(path=a[2])
        if exe == "who":
            return 0, self.texts["who.txt"], ""
        if exe == "last":
            return 0, self.texts["last.txt"], ""
        if exe == "netstat":
            return 0, self.texts["netstat.txt"], ""
        if exe == "ls":
            path = a[-1]
            if path.endswith("/alice") or path.endswith("/carol"):
                return 0, ACL_HOME.format(path=path), ""
            if path.endswith(".ssh"):
                return 0, ACL_WRITE.format(path=path), ""
            return 0, f"-rw-r--r-- 1 x y 1 Sep 20 09:00 {path}\n", ""
        return 127, "", "not stubbed: " + " ".join(a)


def fixture_commands() -> Dict[str, List[str]]:
    """Committed CLI fixture id -> argv after ``identity``."""
    return {
        "identity.list.users": ["list", "users"],
        "identity.show.user": ["show", "user", "alice"],
        "identity.audit.users": ["audit", "users"],
        "identity.list.groups": ["list", "groups"],
        "identity.show.group": ["show", "group", "admin"],
        "identity.list.members": ["list", "members", "admin"],
        "identity.audit.groups": ["audit", "groups"],
        "identity.audit.sudo": ["audit", "sudo"],
        "identity.audit.permissions": ["audit", "permissions"],
        "identity.show.permissions": ["show", "permissions"],
        "identity.list.ssh-keys": ["list", "ssh-keys"],
        "identity.list.authorized-keys": ["list", "authorized-keys"],
        "identity.audit.ssh": ["audit", "ssh"],
        "identity.list.keychains": ["list", "keychains", "--credentials"],
        "identity.audit.keychain": ["audit", "keychain"],
        "identity.list.sessions": ["list", "sessions"],
    }
