"""Parsing of `sharing -l` output (nested per-protocol blocks)."""
from sudolens.sharing import parse_share_points

SAMPLE = """\t\t\tList of Share Points
name:\t\tPublic Folder
path:\t\t/Users/me/Public
\tsmb:\t{
    \t\tname:\tPublic Folder
    \t\tshared:\t1
    \t\tguest access:\t1
    \t\tread-only:\t0
    \t\tsealed:\t0
\t}

name:\t\tProjects
path:\t\t/Users/me/Projects
\tsmb:\t{
    \t\tname:\tProjects
    \t\tshared:\t1
    \t\tguest access:\t0
    \t\tread-only:\t1
\t}
"""


def test_nested_protocol_blocks_are_not_flattened():
    shares = parse_share_points(SAMPLE)
    assert [s["name"] for s in shares] == ["Public Folder", "Projects"]
    first = shares[0]
    assert first["path"] == "/Users/me/Public"
    assert first["protocols"]["smb"]["guest access"] == "1"
    assert "smb" not in first  # previously the literal "{"
    # lifted flags used by the table and --sort guest/readonly
    assert (first["guest_access"], first["read-only"]) == ("1", "0")
    assert (shares[1]["guest_access"], shares[1]["read-only"]) == ("0", "1")


def test_empty_output():
    assert parse_share_points("") == []


def test_listening_ports_from_netstat():
    from sudolens.sharing import parse_listening_ports
    sample = (
        "Active Internet connections (including servers)\n"
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
        "tcp4       0      0  *.445                  *.*                    LISTEN\n"
        "tcp6       0      0  *.548                  *.*                    LISTEN\n"
        "tcp4       0      0  192.168.1.5.52000      17.1.1.1.443           ESTABLISHED\n"
    )
    assert parse_listening_ports(sample) == {445, 548}


def test_remote_access_ports_are_known():
    from sudolens.sharing import REMOTE_ACCESS_PORTS, parse_listening_ports
    out = "tcp4  0  0  *.22  *.*  LISTEN\ntcp4  0  0  *.5900  *.*  LISTEN\n"
    listening = parse_listening_ports(out)
    state = {name: port in listening for name, port in REMOTE_ACCESS_PORTS}
    assert state == {"ssh": True, "screen_sharing": True, "remote_management": False}


def test_remote_access_is_unknown_when_netstat_fails():
    """An unread port must not read as "off": the post-fix re-check would call Remote Login fixed."""
    from sudolens.sharing import SharingManager

    manager = SharingManager.__new__(SharingManager)
    manager.list_share_points = lambda: []
    manager._run_cmd = lambda *a, **k: (False, "")
    assert set(manager.get_sharing_status()["remote_access"].values()) == {None}
    manager._run_cmd = lambda *a, **k: (True, "tcp4  0  0  *.22  *.*  LISTEN\n")
    assert manager.get_sharing_status()["remote_access"]["ssh"] is True
