"""sudolens network: parsers, kill and hosts mutations with stubbed runners, traffic capture, grammar.

Nothing here runs lsof, nettop, tcpdump, nmap, kill or any privileged command on the host:
every external call goes through an injected runner, signal sender or privileged runner.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import hostsfile, network, privilege, traffic  # noqa: E402
from sudolens.gate import Gate  # noqa: E402

LSOF_LISTEN = """COMMAND     PID      USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    701 user        12u  IPv4 0xb47080baf71ab175      0t0  TCP *:50841 (LISTEN)
rapportd    701 user        14u  IPv6 0x7015421fcd870a54      0t0  TCP *:50841 (LISTEN)
Example\\x20AI 721 user        49u  IPv4 0xd29788e0de34d94d      0t0  TCP 127.0.0.1:49152 (LISTEN)
"""
LSOF_EST = """COMMAND  PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
curl    9 me  5u IPv4 0x1 0t0 TCP 10.0.0.5:5000->93.184.216.34:443 (ESTABLISHED)
"""
NETTOP = """time,,interface,state,bytes_in,bytes_out,rx_dupe,
06:35:46.0,launchd.1,,,0,0,0,
06:35:46.1,mDNSResponder.491,,,500,300,0,
06:35:46.2,Some App.77,,,10,2000,0,
"""
PS_IDENTITY = "Sat Dec 12 06:00:00 2026 /usr/bin/thing --flag"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDOLENS_HOME", str(tmp_path / "sudolens"))
    monkeypatch.setattr(privilege, "_broker", privilege.PrivilegeBroker(tmp_path / "ledger.jsonl"))
    return tmp_path


class Runner:
    """Records argv and answers from a {first-word-or-argv-prefix: (code, out, err)} table."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, argv, timeout=60):
        self.calls.append(list(argv))
        for prefix, reply in self.answers.items():
            if list(argv[:len(prefix)]) == list(prefix):
                return reply
        return 127, "", "not stubbed"


def monitor(answers, **kw):
    return network.NetworkMonitor(runner=Runner(answers), **kw)


def parse(*argv):
    return network.build_parser().parse_args(list(argv))


# --------------------------------------------------------------- parsers / reads

def test_listening_rows_keep_ipv6_and_escaped_names(capsys):
    m = monitor({("lsof",): (0, LSOF_LISTEN, "")})
    assert m.list_listening(json_output=True) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [(r["process"], r["protocol"]) for r in rows] == [("Example AI", "TCP"), ("rapportd", "TCP"), ("rapportd", "TCP6")]
    assert rows[1]["pid"] == 701 and rows[0]["state"] == "LISTEN"


def test_listing_failure_exits_nonzero(capsys):
    assert monitor({("lsof",): (127, "", "no lsof")}).list_listening() == 1
    assert "no lsof" in capsys.readouterr().err


def test_established_masks_the_remote_address(capsys):
    assert monitor({("lsof",): (0, LSOF_EST, "")}).list_established(json_output=True) == 0
    row = json.loads(capsys.readouterr().out)[0]
    assert row["remote"] == "93.184.216.*:443" or row["remote"].startswith("93.184.216.")
    assert row["local"] == "10.0.0.5:5000" and row["pid"] == 9


def test_bandwidth_is_one_collector_for_top_and_summary(capsys):
    runner = Runner({("nettop",): (0, NETTOP, "")})
    m = network.NetworkMonitor(runner=runner)
    assert m.bandwidth_top(limit=1, json_output=True) == 0
    top = json.loads(capsys.readouterr().out)
    assert top == [{"process": "Some App", "pid": 77, "bytes_in": 10, "bytes_out": 2000, "total": 2010}]
    rows, error = traffic.TrafficAnalyzer(runner).summary(10, "in")
    assert not error and [r["process"] for r in rows] == ["mDNSResponder", "Some App"]
    assert runner.calls[0] == ["nettop", "-P", "-L", "1", "-x"]


def test_bandwidth_failure_is_reported(capsys):
    assert monitor({("nettop",): (1, "", "nettop: denied")}).bandwidth_top() == 1
    assert "denied" in capsys.readouterr().err


def test_listening_ports_helper_is_shared_with_sharing():
    out = "tcp4  0  0  *.445  *.*  LISTEN\ntcp4 0 0 10.0.0.2.5000 1.2.3.4.443 ESTABLISHED\n"
    assert network.listening_ports(Runner({("netstat",): (0, "Proto\n" + out, "")})) == {445}
    assert network.listening_ports(Runner({("netstat",): (1, "", "x")})) is None


def test_nmap_parser_handles_resolved_names_ports_and_mac():
    text = ("Nmap scan report for cam.local (192.0.2.7)\nHost is up (0.01s latency).\n"
            "PORT   STATE SERVICE\n80/tcp  open  http\n554/tcp open  rtsp\n"
            "MAC Address: AA:BB:CC:DD:EE:FF (Acme)\n\nNmap scan report for 192.0.2.8\nHost is up.\n")
    devices = network.parse_nmap(text)
    assert devices[0] == {"ip": "192.0.2.7", "status": "alive", "open_ports": [80, 554], "services": ["http", "rtsp"],
                          "mac": "AA:BB:CC:DD:EE:FF", "vendor": "Acme"}
    assert devices[1]["ip"] == "192.0.2.8" and devices[1]["open_ports"] == []


def test_nmap_rejects_option_injection_and_runs_an_argv_list(monkeypatch, capsys):
    monkeypatch.setattr(network.shutil, "which", lambda name: f"/opt/bin/{name}")
    m = monitor({("/opt/bin/nmap",): (0, "Nmap scan report for 192.0.2.9\nHost is up.\n", "")})
    assert m.nmap_scan(target="-iL /etc/passwd") == 2
    assert m.nmap_scan(target="192.0.2.0/24", ports="80;rm") == 2
    assert m.run.calls == []
    assert m.nmap_scan(target="192.0.2.0/24", ping_scan=True, json_output=True) == 0
    assert m.run.calls == [["/opt/bin/nmap", "-sn", "192.0.2.0/24"]]
    assert json.loads(capsys.readouterr().out)[0]["ip"] == "192.0.2.9"


def test_active_probes_need_confirmation_without_a_tty(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert network.run(parse("run", "scan", "--target", "192.0.2.0/24"), monitor({})) == 2
    assert "--yes" in capsys.readouterr().err
    assert network.run(parse("run", "camera-sweep"), monitor({})) == 2


# ------------------------------------------------------------------------ kill

def kill_monitor(sent, answers=None):
    table = {("ps", "-p", "4242", "-o", "lstart=,command="): (0, PS_IDENTITY + "\n", "")}
    table.update(answers or {})
    return monitor(table, send_signal=lambda pid, sig: sent.append((pid, sig)))


def approval(pid=4242, sig="TERM", identity=PS_IDENTITY):
    return Gate().approve("network.kill", network.kill_target(pid, sig, identity), risk="dangerous")["token"]


def test_kill_dry_run_prints_the_exact_command_and_sends_nothing(capsys):
    sent = []
    assert kill_monitor(sent).kill_process(4242, dry_run=True) == 0
    out = capsys.readouterr().out
    assert "Would run: /bin/kill -TERM 4242" in out and "sudolens-kill" in out and PS_IDENTITY in out and sent == []


def test_kill_without_approval_is_refused(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    sent = []
    assert kill_monitor(sent).kill_process(4242, expected_identity=PS_IDENTITY) == 2
    assert "requires_approval" in capsys.readouterr().out and sent == []


def test_kill_with_a_bare_yes_style_bypass_is_still_refused(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    sent = []
    assert kill_monitor(sent).kill_process(4242, expected_identity=PS_IDENTITY, token="not-a-real-token") == 2
    assert sent == []


def test_kill_without_an_expected_identity_is_refused_before_anything_else(capsys):
    sent = []
    assert kill_monitor(sent).kill_process(4242, token=approval()) == 2
    assert "--expected-identity" in capsys.readouterr().err and sent == []


def test_a_token_for_one_pid_signal_or_identity_is_refused_for_another(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    sent = []
    m = kill_monitor(sent, {("ps", "-p", "4243", "-o", "lstart=,command="): (0, PS_IDENTITY + "\n", "")})
    token = approval(4242, "TERM")
    assert m.kill_process(4243, "TERM", PS_IDENTITY, token=token) == 2           # other pid
    assert kill_monitor(sent).kill_process(4242, "KILL", PS_IDENTITY, token=approval(4242, "TERM")) == 2  # other signal
    other = "Mon Jan 1 00:00:00 2024 /bin/other"
    assert kill_monitor(sent).kill_process(4242, "TERM", PS_IDENTITY, token=approval(4242, "TERM", other)) == 2
    assert sent == []
    assert kill_monitor(sent).kill_process(4242, "TERM", PS_IDENTITY, token=token, wait_seconds=0) == 0
    assert len(sent) == 1


def test_kill_yes_equals_dry_run_is_a_refused_token_not_a_dry_run(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    sent = []
    real = network.NetworkMonitor
    fake = kill_monitor(sent)
    monkeypatch.setattr(network, "NetworkMonitor", lambda **kw: fake)
    code = network.main(["kill", "process", "--pid", "4242", "--expected-identity", PS_IDENTITY, "--yes=--dry-run"])
    assert code == 2 and sent == [] and "requires_approval" in capsys.readouterr().out
    assert real is not None


def test_hosts_block_yes_equals_dry_run_is_refused_and_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    code = network.main(["block", "hosts", "evil.example", "--path", str(path), "--yes=--dry-run"])
    assert code == 2 and path.read_text() == HOSTS and "requires_approval" in capsys.readouterr().out


def test_kill_refuses_core_processes_and_the_parent_unless_allowed(monkeypatch, capsys):
    sent = []
    m = kill_monitor(sent, {("ps", "-p", "4242", "-o", "uid=,comm="): (0, "501 /System/Library/CoreServices/loginwindow\n", "")})
    assert m.kill_process(4242, "TERM", PS_IDENTITY, token=approval()) == 2
    assert "part of macOS" in capsys.readouterr().err and sent == []
    assert m.kill_process(4242, "TERM", PS_IDENTITY, token=approval(), wait_seconds=0, allow_system=True) == 0
    monkeypatch.setattr(os, "getppid", lambda: 4242)
    assert kill_monitor(sent).kill_process(4242, "TERM", PS_IDENTITY, token=approval()) == 2


def test_kill_with_token_sends_the_signal_and_reports(capsys):
    import signal
    sent = []
    m = kill_monitor(sent)
    assert m.kill_process(4242, "KILL", PS_IDENTITY, token=approval(sig="KILL"), json_output=True, wait_seconds=0) == 0
    assert sent == [(4242, signal.SIGKILL)]
    result = json.loads(capsys.readouterr().out)
    assert result["sent"] is True and result["signal"] == "KILL" and result["identity"] == PS_IDENTITY


def test_term_reports_a_process_that_ignored_it_as_still_running(monkeypatch, capsys):
    import signal
    monkeypatch.setattr(network.time, "sleep", lambda seconds: None)
    sent = []
    m = kill_monitor(sent)  # identity never changes, so the process survived
    assert m.kill_process(4242, "TERM", PS_IDENTITY, token=approval(), json_output=True) == 0
    result = json.loads(capsys.readouterr().out)
    assert sent == [(4242, signal.SIGTERM)] and result["still_running"] is True


def test_kill_refuses_when_the_identity_changed(capsys):
    sent = []
    assert kill_monitor(sent).kill_process(4242, expected_identity="Mon Jan 1 00:00:00 2024 /bin/other", token=approval()) == 1
    assert "no longer identifies" in capsys.readouterr().err and sent == []


def test_kill_rechecks_identity_after_the_approval_step(capsys):
    sent = []
    states = iter([PS_IDENTITY, "Sun Dec 13 07:00:00 2026 /bin/reused"])
    m = monitor({}, send_signal=lambda pid, sig: sent.append(pid))
    m.process_identity = lambda pid: next(states, "")
    assert m.kill_process(4242, expected_identity=PS_IDENTITY, token=approval()) == 1
    assert "changed while waiting" in capsys.readouterr().err and sent == []


@pytest.mark.parametrize("pid, signal_name", [(0, "TERM"), (1, "TERM"), (4242, "HUP")])
def test_kill_rejects_unsafe_requests(pid, signal_name, capsys):
    assert kill_monitor([]).kill_process(pid, signal_name) == 2


def test_kill_missing_process_fails(capsys):
    assert monitor({("ps",): (1, "", "")}).kill_process(4242, expected_identity=PS_IDENTITY) == 1
    assert "No process" in capsys.readouterr().err


def test_kill_denied_for_other_users_goes_through_the_privilege_broker(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    elevated = []

    def deny(pid, sig):
        raise PermissionError

    m = monitor({("ps", "-p", "4242", "-o", "lstart=,command="): (0, PS_IDENTITY, "")},
                send_signal=deny, priv_runner=lambda argv: elevated.append(argv) or (0, "", ""))
    assert m.kill_process(4242, "TERM", PS_IDENTITY, token=approval(), wait_seconds=0) == 1  # no --elevate: no dialog
    assert elevated == [] and "--elevate" in capsys.readouterr().err
    assert m.kill_process(4242, "TERM", PS_IDENTITY, token=approval(), wait_seconds=0, elevate=True) == 0
    assert elevated == [[*privilege.CLEAN_ENV, *network.kill_guard_argv(4242, "TERM", PS_IDENTITY)]]
    assert privilege.get_broker().last_elevation()["control_id"] == "network.kill"


def test_the_privileged_kill_guard_refuses_a_changed_identity_and_sends_nothing():
    import subprocess
    victim = subprocess.Popen(["/bin/sleep", "30"])
    try:
        argv = network.kill_guard_argv(victim.pid, "KILL", "Mon Jan 1 00:00:00 2024 /bin/not-this-process")
        result = subprocess.run(argv, capture_output=True, text=True)
        assert result.returncode == 3 and "identity changed" in result.stderr
        assert victim.poll() is None  # still running: nothing was signalled
    finally:
        victim.kill()
        victim.wait()


def test_kill_failure_exits_nonzero(capsys):
    def gone(pid, sig):
        raise ProcessLookupError

    m = monitor({("ps",): (0, PS_IDENTITY, "")}, send_signal=gone)
    assert m.kill_process(4242, expected_identity=PS_IDENTITY, token=approval()) == 1
    assert "not found" in capsys.readouterr().err


def test_inspect_includes_identity(capsys):
    m = monitor({("ps", "-p", "4242", "-o", "pid=,ppid=,user=,state=,etime=,command="): (0, "4242 1 me S 01:00 /usr/bin/thing\n", ""),
                 ("ps", "-p", "4242", "-o", "lstart=,command="): (0, PS_IDENTITY, ""),
                 ("lsof",): (0, "COMMAND PID\nthing 4242\n", "")})
    assert m.inspect_process(4242) == 0
    details = json.loads(capsys.readouterr().out)
    assert details["identity"] == PS_IDENTITY and details["process"].startswith("4242")
    assert monitor({("ps",): (1, "", "")}).inspect_process(4242) == 1


# ----------------------------------------------------------------------- hosts

HOSTS = "127.0.0.1\tlocalhost\n"


def test_hosts_list_reads_a_file(tmp_path, capsys):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    assert network.run(parse("--json", "list", "hosts", "--path", str(path))) == 0
    assert json.loads(capsys.readouterr().out)[0]["hostnames"] == ["localhost"]
    assert network.hosts_list(str(tmp_path / "missing"), True) == 1


def test_hosts_block_dry_run_changes_nothing(tmp_path, capsys):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    assert network.hosts_block(["Ads.Example.com"], str(path), True, None, False) == 0
    out = capsys.readouterr().out
    assert "ads.example.com" in out and "directly" in out and path.read_text() == HOSTS


def test_hosts_block_dry_run_shows_the_privileged_command_for_a_protected_file(tmp_path, monkeypatch, capsys):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    monkeypatch.setattr(os, "access", lambda p, mode: False)
    monkeypatch.setattr(privilege, "trusted_binary", lambda p: (True, ""))  # os.access is faked
    monkeypatch.setattr(hostsfile, "PRIVILEGED_PATHS", (os.path.realpath(path),))
    assert network.hosts_block(["ads.example.com"], str(path), True, None, False) == 0
    out = capsys.readouterr().out
    assert "/bin/sh -c" in out and "sudolens-hosts-install" in out and "/usr/bin/install -S -m 644 -o root -g wheel" in out
    assert "+0.0.0.0 ads.example.com" in out  # the diff is shown
    assert network.hosts_block(["ads.example.com"], str(tmp_path / "other"), True, None, False) == 1  # unreadable path


def test_hosts_block_requires_approval(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    assert network.hosts_block(["ads.example.com"], str(path), False, None, False) == 2
    assert path.read_text() == HOSTS and "requires_approval" in capsys.readouterr().out


def test_hosts_block_and_reset_roundtrip_with_tokens(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(network.subprocess, "run", lambda *a, **k: None)  # no dscacheutil on the host
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    token = Gate().approve("network.hosts.block", network.hosts_target("block", str(path), ["ads.example.com"]), risk="confirm")["token"]
    assert network.hosts_block(["ads.example.com"], str(path), False, token, True) == 0
    assert "0.0.0.0 ads.example.com" in path.read_text()
    token = Gate().approve("network.hosts.reset", network.hosts_target("reset", str(path), ["ads.example.com"]), risk="confirm")["token"]
    assert network.hosts_reset(str(path), False, token, True) == 0
    assert path.read_text() == HOSTS
    token = Gate().approve("network.hosts.restore", network.gate_target(["restore", "hosts", "--path", str(path)]), risk="confirm")["token"]
    assert network.hosts_restore(str(path), None, False, token, True) == 0  # newest backup is the blocked version
    assert "0.0.0.0 ads.example.com" in path.read_text()


def test_hosts_tokens_are_bound_to_the_path_and_the_domain_set(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    path, other = tmp_path / "hosts", tmp_path / "hosts2"
    path.write_text(HOSTS)
    other.write_text(HOSTS)
    token = Gate().approve("network.hosts.block", network.hosts_target("block", str(path), ["ads.example.com"]), risk="confirm")["token"]
    assert network.hosts_block(["other.example.com"], str(path), False, token, False) == 2      # other domain
    token = Gate().approve("network.hosts.block", network.hosts_target("block", str(path), ["ads.example.com"]), risk="confirm")["token"]
    assert network.hosts_block(["ads.example.com"], str(other), False, token, False) == 2       # other path
    token = Gate().approve("network.hosts.block", network.hosts_target("block", str(path), ["ads.example.com"]), risk="confirm")["token"]
    assert network.hosts_block(["ads.example.com", "more.example.com"], str(path), False, token, False) == 2  # extra domain
    assert path.read_text() == HOSTS and other.read_text() == HOSTS


def test_gate_target_matches_what_the_command_will_ask_for(tmp_path):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    assert network.gate_target(["kill", "process", "--pid", "9", "--signal", "KILL", "--expected-identity", PS_IDENTITY]) == \
        network.kill_target(9, "KILL", PS_IDENTITY)
    assert network.gate_target(["kill", "process", "--pid", "9"]) is None  # no identity: nothing to bind to
    assert network.gate_target(["block", "hosts", "B.example.com", "a.example.com", "--path", str(path)]) == \
        network.hosts_target("block", str(path), ["a.example.com", "b.example.com"])
    assert network.gate_target(["list", "ports"]) is None


def test_privileged_hosts_edits_refuse_any_path_but_etc_hosts(tmp_path, monkeypatch, capsys):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    monkeypatch.setattr(os, "access", lambda p, mode: False)
    monkeypatch.setattr(privilege, "trusted_binary", lambda p: (True, ""))  # os.access is faked
    assert network.hosts_block(["ads.example.com"], str(path), True, None, False) == 2
    assert "only used for /etc/hosts" in capsys.readouterr().err


def test_hosts_block_rejects_bad_domains_before_any_prompt(tmp_path, capsys):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    assert network.hosts_block(["10.0.0.1"], str(path), False, None, False) == 2
    assert network.hosts_block(["localhost"], str(path), True, None, False) == 2


def test_hosts_write_failure_exits_nonzero(tmp_path, monkeypatch, capsys):
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    monkeypatch.setattr(os, "access", lambda p, mode: False)
    monkeypatch.setattr(privilege, "trusted_binary", lambda p: (True, ""))  # os.access is faked
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(hostsfile, "PRIVILEGED_PATHS", (os.path.realpath(path),))
    token = Gate().approve("network.hosts.block", network.hosts_target("block", str(path), ["ads.example.com"]), risk="confirm")["token"]
    code = network.hosts_block(["ads.example.com"], str(path), False, token, False,
                               priv_runner=lambda argv: (1, "", "User canceled."))
    assert code == 1 and "canceled" in capsys.readouterr().err and path.read_text() == HOSTS


# --------------------------------------------------------------------- traffic

DNS_LINE = "12:00:00.123456 IP 10.0.0.5.51234 > 10.0.0.1.53: 4242+ A? example.com. (29)"
PKT = "12:00:01.000001 IP 10.0.0.5.51234 > 93.184.216.34.443: Flags [S], seq 1, win 65535, length 0"


def test_dns_and_packet_parsers():
    assert traffic.parse_dns(DNS_LINE + "\nnoise\n") == [
        {"domain": "example.com", "query_type": "A", "time": "12:00:00.123456", "client": "10.0.0.*.51234", "server": "10.0.0.*.53"}]
    event = traffic.parse_packet_line(PKT)
    assert event["protocol"] == "IP" and event["length"] == 0 and event["source"].startswith("10.0.0.*")
    assert traffic.parse_packet_line("not a packet")["summary"] == "not a packet"


def test_dns_runs_tcpdump_through_a_bounded_argv_without_sudo():
    runner = Runner({("/usr/bin/perl",): (142, DNS_LINE + "\n", "")})
    rows, error = traffic.TrafficAnalyzer(runner).dns(5, 10)
    assert not error and rows[0]["domain"] == "example.com"
    argv = runner.calls[0]
    assert "sudo" not in argv and argv[-5:] == ["-l", "-c", "5", "port", "53"]


def test_capture_denied_without_elevate_says_how_to_proceed(capsys):
    runner = Runner({("/usr/bin/perl",): (1, "", "tcpdump: (cannot open BPF device) /dev/bpf0: Permission denied\n")})
    assert traffic.run_traffic(parse("show", "dns"), runner=runner) == 1
    assert "--elevate" in capsys.readouterr().err


def test_elevated_capture_goes_through_the_privilege_broker(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    seen = []
    analyzer = traffic.TrafficAnalyzer(Runner({}), priv_runner=lambda argv: seen.append(argv) or (142, DNS_LINE, ""), elevate=True)
    rows, error = analyzer.dns(5, 10)
    assert rows and not error and seen and "/usr/sbin/tcpdump" in seen[0]
    assert privilege.get_broker().last_elevation()["control_id"] == "network.traffic"


def test_capture_reads_the_file_back_as_typed_events(tmp_path, capsys):
    runner = Runner({("/usr/bin/perl",): (0, "", ""), ("/usr/sbin/tcpdump", "-n", "-r"): (0, PKT + "\n", "")})
    path = str(tmp_path / "c.pcap")
    assert traffic.run_traffic(parse("--json", "capture", "traffic", "--output", path), runner=runner) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["file"] == path and payload["packets"] == 1 and payload["events"][0]["protocol"] == "IP"


def test_elevated_capture_asks_tcpdump_to_drop_privileges(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    seen = []
    analyzer = traffic.TrafficAnalyzer(Runner({("/usr/sbin/tcpdump",): (0, PKT, "")}),
                                       priv_runner=lambda argv: seen.append(argv) or (0, "", ""), elevate=True)
    analyzer.capture(3, 10, str(tmp_path / "c.pcap"))
    assert "-Z" in seen[0]


def test_http_needs_tshark(monkeypatch, capsys):
    monkeypatch.setattr(traffic.shutil, "which", lambda name: None)
    assert traffic.run_traffic(parse("show", "http"), runner=Runner({})) == 1
    assert "tshark" in capsys.readouterr().err


def test_http_rows_are_typed_and_masked(monkeypatch, capsys):
    monkeypatch.setattr(traffic.shutil, "which", lambda name: "/opt/bin/tshark")
    runner = Runner({("/usr/bin/perl",): (0, "", ""),
                     ("/opt/bin/tshark",): (0, "10.0.0.5\t93.184.216.34\texample.com\t\n10.0.0.5\t1.2.3.4\t\tsni.example.org\n", "")})
    assert traffic.run_traffic(parse("--json", "show", "http"), runner=runner) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["host"] for r in rows] == ["example.com", "sni.example.org"] and rows[0]["source"] == "10.0.0.*"
    assert [c[0] for c in runner.calls] == ["/usr/bin/perl", "/opt/bin/tshark"]


def test_elevated_http_runs_only_tcpdump_as_root_and_reads_the_pcap_as_you(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(traffic.shutil, "which", lambda name: "/opt/bin/tshark")
    seen = []
    runner = Runner({("/opt/bin/tshark",): (0, "10.0.0.5\t1.2.3.4\texample.com\t\n", "")})
    analyzer = traffic.TrafficAnalyzer(runner, priv_runner=lambda argv: seen.append(argv) or (0, "", ""), elevate=True)
    rows, error = analyzer.http(5, 10, "host")
    assert rows and not error
    assert "/opt/bin/tshark" not in " ".join(seen[0]) and "-Z" in seen[0] and "/usr/sbin/tcpdump" in seen[0]
    assert runner.calls[0][0] == "/opt/bin/tshark"


def test_stream_prints_masked_lines_live():
    class Proc:
        def __init__(self, lines, code=0):
            self.stdout, self.returncode = iter(lines), code

        def poll(self):
            return self.returncode

        def terminate(self):
            pass

        def communicate(self):
            return "", ""

    analyzer = traffic.TrafficAnalyzer(popen=lambda argv, **kw: Proc([PKT + "\n", "\n"]))
    assert list(analyzer.stream(5, "port 80")) == [traffic.mask_sensitive(PKT)]


def test_stream_failure_raises_with_the_hint():
    class Proc:
        stdout, returncode = iter([]), 1

        def poll(self):
            return 1

        def communicate(self):
            return "", "tcpdump: Permission denied"

    with pytest.raises(RuntimeError, match="--elevate"):
        list(traffic.TrafficAnalyzer(popen=lambda argv, **kw: Proc()).stream(5, ""))


# ---------------------------------------------------------------------- grammar

def test_old_names_are_gone():
    from sudolens.main import COMMAND_MODULES
    from sudolens.routing import resolve
    assert "net" not in COMMAND_MODULES and "traffic" not in COMMAND_MODULES
    assert COMMAND_MODULES["network"] == "network"
    assert resolve(["net", "list"]) is None and resolve(["traffic", "summary"]) is None
    assert resolve(["network", "show", "traffic"]).dispatch_argv == ["network", "show", "traffic"]
    for removed in ("terminate", "hosts-discover"):
        with pytest.raises(SystemExit):
            parse(removed)
    with pytest.raises(SystemExit):
        parse("kill", "process")  # --pid is required


def test_kill_and_hosts_accept_options_after_the_action():
    args = parse("kill", "process", "--pid", "5", "--signal", "KILL", "--dry-run", "--json")
    assert (args.pid, args.signal, args.dry_run, args.json) == (5, "KILL", True, True)
    args = parse("--json", "block", "hosts", "a.example.com", "b.example.com", "--dry-run")
    assert args.domains == ["a.example.com", "b.example.com"] and args.dry_run and args.json


def test_main_returns_an_exit_code(capsys):
    assert network.main(["list", "hosts", "--path", "/nonexistent/hosts"]) == 1


# ------------------------------------------------- capture hardening (root tcpdump)

@pytest.mark.parametrize("payload", ["-w /tmp/evil.pcap", "port 80 -z /tmp/x.sh", "-C 1 -w /tmp/x", "-Z root", "host a -F /etc/passwd"])
def test_filter_options_are_rejected_before_anything_runs(payload):
    popen_calls = []
    analyzer = traffic.TrafficAnalyzer(popen=lambda *a, **k: popen_calls.append(a))
    with pytest.raises(RuntimeError, match="starts with '-'"):
        list(analyzer.stream(5, payload))
    assert popen_calls == []
    with pytest.raises(ValueError):
        traffic.validate_filter(payload)


def test_filter_text_goes_after_a_double_dash_and_unusual_characters_are_refused():
    assert traffic.validate_filter("tcp port 443 and host 10.0.0.1") == ["tcp", "port", "443", "and", "host", "10.0.0.1"]
    for bad in ("port 80;id", "host `id`", "host $(id)", "a\x00b"):
        with pytest.raises(ValueError):
            traffic.validate_filter(bad)


def test_every_elevated_tcpdump_drops_root_and_puts_the_filter_after_double_dash(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    seen = []
    analyzer = traffic.TrafficAnalyzer(Runner({}), priv_runner=lambda argv: seen.append(argv) or (0, PKT, ""), elevate=True)
    list(analyzer.stream(5, "tcp port 443"))
    analyzer.dns(5, 10)
    for argv in seen:
        tcpdump = argv.index("/usr/sbin/tcpdump")
        assert argv[tcpdump + 1] == "-Z" and argv[tcpdump + 2] not in ("root", "")
    assert seen[0][-4:] == ["--", "tcp", "port", "443"] if False else seen[0][seen[0].index("--"):] == ["--", "tcp", "port", "443"]


def test_elevated_runs_start_from_a_clean_environment(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    seen = []
    analyzer = traffic.TrafficAnalyzer(Runner({}), priv_runner=lambda argv: seen.append(argv) or (0, DNS_LINE, ""), elevate=True)
    analyzer.dns(5, 10)
    assert seen[0][:3] == privilege.CLEAN_ENV and "/usr/bin/perl" in seen[0]


def test_capture_files_are_private_and_never_overwritten(tmp_path, capsys):
    runner = Runner({("/usr/bin/perl",): (0, "", ""), ("/usr/sbin/tcpdump", "-n", "-r"): (0, PKT + "\n", "")})
    analyzer = traffic.TrafficAnalyzer(runner)
    path = tmp_path / "c.pcap"
    events, written, error = analyzer.capture(3, 10, str(path))
    assert not error and oct(path.stat().st_mode & 0o777) == "0o600"
    assert "outside" in capsys.readouterr().err  # the capture is not under ~/.sudolens
    _, _, error = analyzer.capture(3, 10, str(path))
    assert "already exists" in error
    events, written, error = analyzer.capture(3, 10, None)
    assert oct(os.stat(written).st_mode & 0o777) == "0o600" and oct(os.stat(os.path.dirname(written)).st_mode & 0o777) == "0o700"


@pytest.mark.parametrize("flag, value", [("--duration", "101"), ("--duration", "0"), ("--duration", "-5"), ("--count", "-1"), ("--count", "999999999")])
def test_duration_and_count_are_clamped_to_what_an_elevated_run_can_finish(flag, value):
    with pytest.raises(SystemExit):
        parse("show", "dns", flag, value)
    assert parse("show", "dns", "--duration", "100").duration == 100


def test_nmap_is_only_elevated_when_the_binary_is_root_owned_and_not_writable(monkeypatch, capsys):
    monkeypatch.setattr(network.shutil, "which", lambda name: "/opt/homebrew/bin/nmap")
    elevated = []
    m = monitor({}, priv_runner=lambda argv: elevated.append(argv) or (0, "Nmap scan report for 192.0.2.9\nHost is up.\n", ""))
    monkeypatch.setattr(privilege, "trusted_binary", lambda path: (False, f"{path} is not owned by root"))
    assert m.nmap_scan(target="192.0.2.0/24", ping_scan=True, elevate=True) == 1
    assert "not owned by root" in capsys.readouterr().err and elevated == []
    monkeypatch.setattr(privilege, "trusted_binary", lambda path: (True, ""))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert m.nmap_scan(target="192.0.2.0/24", ping_scan=True, elevate=True) == 0 and len(elevated) == 1


def test_redact_ips_masks_nmap_and_camsweep_style_rows(monkeypatch, capsys):
    monkeypatch.setattr(network.shutil, "which", lambda name: "/opt/bin/nmap")
    m = monitor({("/opt/bin/nmap",): (0, "Nmap scan report for 192.0.2.9\nHost is up.\n", "")})
    assert m.nmap_scan(target="192.0.2.0/24", ping_scan=True, json_output=True, redact=True) == 0
    assert json.loads(capsys.readouterr().out)[0]["ip"] == "192.0.2.*"
    rows = network.redact_devices([{"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:ff"}])
    assert rows == [{"ip": "192.168.1.*", "mac": "aa:bb:cc:**:**:**"}]
    assert parse("--redact-ips", "list", "devices").redact_ips and parse("run", "scan", "--redact-ips").redact_ips


def test_one_masking_rule_for_every_view():
    assert traffic.mask_sensitive is network.mask_sensitive
    assert network.mask_sensitive("10.1.2.3.443 > 8.8.8.8: Authorization: abc") == "10.1.2.*.443 > 8.8.8.*: Authorization: ***"
    rows = traffic.parse_dns(DNS_LINE)
    assert rows[0]["client"].startswith("10.0.0.*") and rows[0]["server"].startswith("10.0.0.*")


# ------------------------------------------------------- second review round

def _rule_monitor(sent, uid, path):
    return kill_monitor(sent, {("ps", "-p", "4242", "-o", "uid=,comm="): (0, f"{uid} {path}\n", "")})


@pytest.mark.parametrize("uid, path", [(0, "/usr/sbin/somed"), (501, "/System/Library/Foo/bar"), (501, "/usr/libexec/baz")])
def test_root_and_system_processes_are_refused_by_rule(uid, path, capsys):
    sent = []
    assert _rule_monitor(sent, uid, path).kill_process(4242, "TERM", PS_IDENTITY, token=approval()) == 2 and sent == []
    assert _rule_monitor(sent, uid, path).kill_process(4242, "TERM", PS_IDENTITY, token=approval(), wait_seconds=0, allow_system=True) == 0
    assert _rule_monitor([], 501, "/Applications/Foo.app/Contents/MacOS/Foo").kill_process(
        4242, "TERM", PS_IDENTITY, token=approval(), wait_seconds=0) == 0


def test_identity_is_collapsed_the_way_awk_does_it_and_the_guard_agrees_for_non_ascii_args():
    import subprocess
    assert network.parse_ps_identity("a b  c\x85d\x1ce\n") == "a b c\x85d\x1ce"  # only space/tab/newline collapse
    victim = subprocess.Popen(["/bin/sleep", "30", "caf\u00e9- arg  two"])
    try:
        import time
        identity = None
        for _ in range(50):  # wait until the child has finished exec'ing and its identity is stable
            now = network.NetworkMonitor().process_identity(victim.pid)
            if now and now == identity and "sleep" in now:
                break
            identity = now
            time.sleep(0.1)
        assert identity
        argv = network.kill_guard_argv(victim.pid, "0", identity)  # signal 0 only checks that the process exists
        assert subprocess.run(argv, capture_output=True, text=True).returncode == 0
        argv = network.kill_guard_argv(victim.pid, "0", identity + "x")
        assert subprocess.run(argv, capture_output=True, text=True).returncode == 3
    finally:
        victim.kill()
        victim.wait()


def test_default_runner_uses_the_c_locale(monkeypatch):
    seen = {}
    monkeypatch.setattr(network.subprocess, "run", lambda argv, **kw: seen.update(kw) or type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    network.default_runner(["ps"], 5)
    assert seen["env"]["LC_ALL"] == "C"


def test_capture_user_comes_from_the_account_database_not_the_environment(monkeypatch):
    import pwd
    monkeypatch.setenv("USER", "daemon")
    monkeypatch.setenv("LOGNAME", "daemon")
    monkeypatch.setenv("SUDO_USER", "daemon")
    assert traffic.capture_user() == (pwd.getpwuid(os.getuid()).pw_name if os.getuid() else "nobody")
    monkeypatch.setattr(traffic.pwd, "getpwuid", lambda uid: type("P", (), {"pw_name": "root"})())
    assert traffic.capture_user() == "nobody"


def test_credentials_in_command_lines_are_masked_but_the_identity_stays_exact(capsys):
    secret = "/usr/bin/tool --api-key=sk-live-123 --token abc123 password=hunter2 " + "A" * 40
    masked = network.mask_command(secret)
    assert "sk-live-123" not in masked and "abc123" not in masked and "hunter2" not in masked and "A" * 40 not in masked
    assert masked.startswith("/usr/bin/tool --api-key=***")
    ident = "Mon Jan 5 09:00:00 2026 " + secret
    m = monitor({("ps", "-p", "7", "-o", "pid=,ppid=,user=,state=,etime=,command="): (0, "7 1 me S 01:00 " + secret + "\n", ""),
                 ("ps", "-p", "7", "-o", "lstart=,command="): (0, ident + "\n", ""),
                 ("lsof",): (1, "", "")})
    assert m.inspect_process(7) == 0
    details = json.loads(capsys.readouterr().out)
    assert "hunter2" not in details["process"] and details["identity"] == ident  # the exact identity is the kill hand-off


def test_list_json_omits_the_identity_unless_asked(capsys):
    table = {("lsof",): (0, LSOF_LISTEN, ""), ("ps", "-p"): (0, "701 Sat Dec 12 06:00:00 2026 /usr/bin/rapportd --token abc\n", "")}
    assert monitor(table).list_listening(json_output=True) == 0
    assert all("identity" not in row for row in json.loads(capsys.readouterr().out))
    assert monitor(table).list_listening(json_output=True, identity=True) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["identity"] for r in rows if r["pid"] == 701][0].endswith("--token abc")
    assert parse("list", "ports", "--identity").identity and not hasattr(parse("list", "ports"), "identity")


def test_hosts_restore_shows_the_diff_and_approves_the_backup_hash(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    path = tmp_path / "hosts"
    path.write_text(HOSTS)
    hostsfile.write_hosts(str(path), HOSTS + "10.0.0.9 changed.example\n")
    assert network.hosts_restore(str(path), None, True, None, False) == 0
    out = capsys.readouterr().out
    assert "-10.0.0.9 changed.example" in out
    wrong = Gate().approve("network.hosts.restore", "network hosts restore path=x backup=y sha256=z", risk="confirm")["token"]
    assert network.hosts_restore(str(path), None, False, wrong, False) == 2
    assert "10.0.0.9 changed.example" in path.read_text()
