#!/usr/bin/env python3
"""System health: parsers on recorded text, verdicts, findings, exit contract, records."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudolens import health, health_jobs, health_sources as hs  # noqa: E402
from sudolens.schemas.records import (  # noqa: E402
    DiskReport, HealthSample, LaunchJob, MemoryReport, SystemHealthSummary,
)

VM = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                            200000.
Pages inactive:                           50000.
Pages speculative:                         1000.
Pages occupied by compressor:             30000.
"""
SWAP = "total = 3072.00M  used = 2500.50M  free = 571.50M  (encrypted)"
PS = """    1     100  1.0  400000   2.0 S    /Applications/Big.app/Contents/MacOS/Big
  100     101  0.5  300000  90.0 S    /Applications/Big.app/Contents/Frameworks/Big Helper (Renderer).app/Contents/MacOS/Big Helper (Renderer)
    1     200  0.1   20000   0.0 Z    /usr/sbin/zombie
    1     300  0.1  200000  10.0 S    /usr/sbin/daemon
"""
LIST = "PID\tStatus\tLabel\n123\t0\tcom.example.run\n-\t0\tcom.example.once\n-\t1\tcom.example.loop\n"


class ParserTests(unittest.TestCase):
    def test_vm_counts_free_and_inactive_once(self):
        vm = hs.parse_vm(VM)
        self.assertEqual(vm["page_size"], 16384)
        self.assertEqual(vm["available_bytes"], 61000 * 16384)  # free + inactive + speculative
        self.assertEqual(vm["compressed_bytes"], 30000 * 16384)

    def test_vm_rejects_unknown_layout(self):
        with self.assertRaises(ValueError):
            hs.parse_vm("garbage")

    def test_swap_units(self):
        swap = hs.parse_swap(SWAP)
        self.assertAlmostEqual(swap["swap_used_mb"], 2500.5)
        self.assertAlmostEqual(swap["swap_total_mb"], 3072)

    def test_processes_rollup_and_no_arguments(self):
        obs = hs.Observation()
        data = hs.processes(PS, obs)
        self.assertEqual(data["top_processes"][0]["label"], "Big")
        self.assertEqual(data["top_cpu"][0]["pid"], 101)
        self.assertEqual(data["applications"][0]["processes"], 2)
        kinds = {r["pid"]: r["kind"] for r in data["top_processes"]}
        self.assertEqual(kinds[101], "helper")
        self.assertEqual(kinds[300], "daemon")
        self.assertTrue(all(len(r) == 9 for r in data["top_processes"]))  # no command line field

    def test_empty_process_list_is_unavailable_not_healthy(self):
        with self.assertRaises(ValueError):
            hs.processes("", hs.Observation())

    def test_large_process_is_info_finding(self):
        obs = hs.Observation()
        obs.limits["process_mb"] = 100
        hs.processes(PS, obs)
        self.assertEqual([f["check_id"] for f in obs.findings], ["PERF-PROC-001"])
        self.assertEqual(obs.findings[0]["severity"], "info")
        self.assertEqual(obs.report()["status"], "healthy")


class MemoryFindingTests(unittest.TestCase):
    def run_memory(self, vm, swap, total):
        obs = hs.Observation()

        def fake(*argv):
            if argv[0] == "/usr/bin/vm_stat":
                return vm
            return swap if argv[-1] == "vm.swapusage" else str(total)
        with mock.patch.object(hs, "read", fake):
            return hs.memory(obs), obs

    def test_high_pressure(self):
        total = 2000000 * 16384
        data, obs = self.run_memory(VM, "total = 4096.00M used = 3000.00M free = 1.00M", total)
        self.assertEqual(data["pressure"], "high")
        self.assertEqual(obs.findings[0]["check_id"], "PERF-MEM-001")
        self.assertEqual(obs.report()["status"], "critical")

    def test_warning_and_normal(self):
        total = 4 * 61000 * 16384
        data, obs = self.run_memory(VM, "total = 4096.00M used = 1500.00M free = 1.00M", total)
        self.assertEqual(data["pressure"], "warning")
        self.assertEqual(obs.findings[0]["check_id"], "PERF-MEM-002")
        data, obs = self.run_memory(VM, "total = 4096.00M used = 10.00M free = 1.00M", total)
        self.assertEqual((data["pressure"], obs.findings, obs.report()["status"]), ("normal", [], "healthy"))

    def test_missing_source_is_unavailable(self):
        obs = hs.Observation()
        with mock.patch.object(hs, "read", side_effect=PermissionError):
            data = hs.memory(obs)
        self.assertEqual(data["pressure"], "unknown")
        self.assertEqual(obs.report()["status"], "unavailable")

    def test_thresholds_reject_invalid_config(self):
        with mock.patch.object(hs, "load_config", return_value={"health": {"swap_warning_mb": "x", "disk_high_gb": 500, "disk_warning_gb": 50}}):
            values = hs.thresholds()
        self.assertEqual(values["swap_warning_mb"], hs.DEFAULTS["swap_warning_mb"])
        self.assertEqual(values["disk_high_gb"], hs.DEFAULTS["disk_high_gb"])


class DiskTests(unittest.TestCase):
    def test_disk_levels(self):
        for free_gb, severity in ((50, None), (30, "medium"), (10, "high")):
            obs = hs.Observation()
            usage = mock.Mock(free=free_gb * hs.GIB, total=500 * hs.GIB)
            with mock.patch.object(hs.shutil, "disk_usage", return_value=usage), \
                    mock.patch.object(hs, "read", side_effect=ValueError):
                volume = hs.disk(obs)
            self.assertEqual(volume["free_gb"], free_gb)
            self.assertEqual(obs.findings[0]["severity"] if obs.findings else None, severity)


class HistoryTests(unittest.TestCase):
    def test_missing_folder_is_empty(self):
        self.assertEqual(hs.history(Path("/nonexistent/thrash-logs")), [])

    def test_monitor_csv_columns_and_no_process_names(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "thrash-20260101.csv").write_text(
                "time,free_pct,swap_used_mb,top_processes\n"
                "2026-01-01 00:00:00,0.4,5026,Secret App: 3 %;\n")
            rows = hs.history(Path(d))
        self.assertEqual(rows[0]["swap_mb"], 5026)
        self.assertEqual(rows[0]["free_pct"], 0.4)
        self.assertNotIn("Secret", json.dumps(rows))

    def test_invalid_sample_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.csv").write_text("time,free_pct,swap_used_mb\nx,150,1\n")
            with self.assertRaises(ValueError):
                hs.history(Path(d))


class JobTests(unittest.TestCase):
    def test_service_states(self):
        states = health_jobs.service_states(LIST, False)
        self.assertEqual(states["com.example.run"], (123, 0))
        self.assertEqual(states["com.example.loop"], (None, 1))

    def test_unknown_layout_rejected(self):
        with self.assertRaises(ValueError):
            health_jobs.service_states("nothing useful", False)

    def test_verdicts(self):
        meta = {"label": "x"}
        self.assertEqual(health_jobs.job(meta, "user", (5, 0), 60)["verdict"], "RUNNING")
        self.assertEqual(health_jobs.job(meta, "user", (None, 0), 60)["verdict"], "ONESHOT-OK")
        self.assertEqual(health_jobs.job(meta, "user", None, 60)["verdict"], "UNKNOWN")
        loop = {"label": "x", "start_interval": 30}
        self.assertEqual(health_jobs.job(loop, "user", (None, 1), 60)["verdict"], "CRASH-LOOPING")
        slow = {"label": "x", "start_interval": 3600}
        self.assertEqual(health_jobs.job(slow, "user", (None, 1), 60)["verdict"], "UNKNOWN")

    def test_dead_pidfile_requires_dead_pid(self):
        with tempfile.TemporaryDirectory() as d:
            pidfile = Path(d, "x.pid")
            pidfile.write_text(str(os.getpid()))
            live = health_jobs.job({"label": "x", "pidfile": str(pidfile)}, "user", (None, 0), 60)
            self.assertNotEqual(live["verdict"], "DEAD-PIDFILE")
            pidfile.write_text("2147483646")
            dead = health_jobs.job({"label": "x", "pidfile": str(pidfile)}, "user", (None, 0), 60)
            self.assertEqual(dead["verdict"], "DEAD-PIDFILE")
            self.assertIsNotNone(dead["pidfile_mtime"])
            missing = health_jobs.job({"label": "x", "pidfile": str(Path(d, "none"))}, "user", (None, 0), 60)
            self.assertNotEqual(missing["verdict"], "DEAD-PIDFILE")
            pidfile.write_text("not a pid")
            bad = health_jobs.job({"label": "x", "pidfile": str(pidfile)}, "user", (None, 0), 60)
            self.assertEqual((bad["verdict"], bad["error"]), ("UNKNOWN", "Cannot verify pidfile"))
            LaunchJob.model_validate(bad)

    def test_relative_pidfile_unverifiable(self):
        row = health_jobs.job({"label": "x", "pidfile": "rel.pid"}, "user", (None, 0), 60)
        self.assertEqual(row["error"], "Cannot verify pidfile")


class ReportContractTests(unittest.TestCase):
    def test_status_precedence(self):
        obs = hs.Observation()
        obs.unavailable("x", "gone")
        self.assertEqual(obs.report()["status"], "unavailable")
        obs.finding("PERF-DISK-001", "high", "low")
        self.assertEqual(obs.report()["status"], "critical")
        self.assertEqual([health.EXIT[s] for s in ("healthy", "warning", "unavailable", "critical")], [0, 1, 1, 2])

    def test_findings_use_canonical_severity(self):
        from sudolens.schema import FindingV2
        obs = hs.Observation()
        obs.finding("PERF-MEM-002", "medium", "t")
        self.assertEqual(FindingV2.from_dict(obs.findings[0]).severity, "medium")

    def test_samples_validate_as_records(self):
        base = Path(__file__).parent / "fixtures/cli/samples"
        MemoryReport.model_validate(json.loads((base / "health.memory.json").read_text())["json"])
        DiskReport.model_validate(json.loads((base / "health.disk.json").read_text())["json"])
        SystemHealthSummary.model_validate(json.loads((base / "health.json").read_text())["json"])
        raw = json.loads((base / "health.watch.json").read_text())["json"]
        HealthSample.model_validate(json.loads(raw) if isinstance(raw, str) else raw)

    def test_cli_exit_code_and_json(self):
        fake = {"timestamp": "t", "status": "critical", "sources": {}, "errors": [], "findings": [], "volume": None}
        with mock.patch.object(health, "collect", return_value=fake), \
                mock.patch("builtins.print") as out:
            self.assertEqual(health.main(["disk", "--json"]), 2)
        json.loads(out.call_args[0][0])

    def test_live_sample_degrades(self):
        with mock.patch.object(hs, "read", side_effect=PermissionError):
            row = health.sample()
        self.assertEqual(row["status"], "unavailable")
        HealthSample.model_validate(row)

    def test_tune_command_is_gone(self):
        from sudolens import main as sudolens_main
        self.assertNotIn("tune", sudolens_main.COMMAND_MODULES)
        import sudolens
        self.assertFalse((Path(sudolens.__file__).parent / "tune.py").exists())


class FollowUpTests(unittest.TestCase):
    def test_unreadable_plist_does_not_downgrade_report(self):
        obs = hs.Observation()
        obs.partial("user launch configurations", "1 could not be verified")
        obs.finding("PERF-MEM-002", "medium", "t")
        report = obs.report()
        self.assertEqual(report["status"], "warning")
        self.assertEqual(report["errors"][0]["kind"], "partial")
        clean = hs.Observation()
        clean.partial("x", "y")
        self.assertEqual(clean.report()["status"], "healthy")
        clean.unavailable("z", "gone")
        self.assertEqual(clean.report()["status"], "unavailable")

    def test_signal_crash_is_crash_looping(self):
        loop = {"label": "x", "start_interval": 30}
        for code in (-9, -11, 1):
            self.assertEqual(health_jobs.job(loop, "user", (None, code), 60)["verdict"], "CRASH-LOOPING")

    def test_not_running_is_distinct_and_conservative(self):
        j = health_jobs.job
        self.assertEqual(j({"label": "x", "keep_alive": True}, "user", (None, 0), 60)["verdict"], "NOT-RUNNING")
        self.assertEqual(j({"label": "x", "run_at_load": True}, "user", (None, 1), 60)["verdict"], "NOT-RUNNING")
        self.assertEqual(j({"label": "x", "run_at_load": True}, "user", (None, 0), 60)["verdict"], "ONESHOT-OK")
        self.assertNotEqual(j({"label": "x", "keep_alive": {"PathState": {"/a": True}}}, "user", (None, 0), 60)["verdict"], "NOT-RUNNING")
        self.assertEqual(j({"label": "x", "keep_alive": True, "disabled": True}, "user", (None, 0), 60)["verdict"], "UNKNOWN")
        self.assertEqual(j({"label": "x", "keep_alive": True}, "user", None, 60)["verdict"], "UNKNOWN")
        self.assertEqual(j({"label": "x", "keep_alive": True}, "user", (7, 0), 60)["verdict"], "RUNNING")
        self.assertNotEqual(j({"label": "com.apple.thing", "keep_alive": True}, "system", (None, 0), 60)["verdict"], "NOT-RUNNING")
        LaunchJob.model_validate(j({"label": "x", "keep_alive": True}, "user", (None, 0), 60))

    def test_not_running_finding(self):
        obs = hs.Observation()
        plist = {"label": "a", "keep_alive": True}
        with mock.patch.object(health_jobs, "read", return_value=LIST.replace("com.example.run", "a")), \
                mock.patch.object(health_jobs, "service_states", return_value={"a": (None, 0)}), \
                mock.patch.object(health_jobs.StartupManager, "_read_plist_metadata", return_value=plist), \
                mock.patch.object(Path, "iterdir", side_effect=lambda: iter([Path("/x/a.plist")])), \
                mock.patch.object(Path, "is_file", return_value=True):
            rows = health_jobs.jobs(obs)
        self.assertTrue(any(r["verdict"] == "NOT-RUNNING" for r in rows))
        self.assertIn("PERF-JOB-003", [f["check_id"] for f in obs.findings])

    def _unreadable_jobs(self, labels):
        obs = hs.Observation()
        paths = [Path(f"/x/{label}.plist") for label in labels]

        def meta(self_, path):
            label = Path(path).stem
            return {"label": label, "read_error": "XML declaration not well-formed"}

        with mock.patch.object(health_jobs, "service_states", return_value={}), \
                mock.patch.object(health_jobs, "read", return_value=LIST), \
                mock.patch.object(health_jobs.StartupManager, "_read_plist_metadata", meta), \
                mock.patch.object(Path, "iterdir", side_effect=lambda: iter(paths)), \
                mock.patch.object(Path, "is_file", return_value=True):
            health_jobs.jobs(obs)
        return obs

    def test_unreadable_apple_plist_is_informational(self):
        obs = self._unreadable_jobs(["com.apple.familycircled"])
        kinds = {e["kind"] for e in obs.errors if "launch configurations" in e["source"]}
        self.assertEqual(kinds, {"info"})
        text = " ".join(e["message"] for e in obs.errors)
        self.assertIn("com.apple.familycircled", text)
        self.assertIn("XML declaration not well-formed", text)
        self.assertNotIn("could not be verified", text)
        self.assertEqual(obs.report()["status"], "healthy")

    def test_unreadable_third_party_plist_names_label_and_reason(self):
        obs = self._unreadable_jobs(["com.example.agent", "com.apple.familycircled"])
        partial = [e for e in obs.errors if e.get("kind") == "partial" and e["source"].startswith("user")]
        self.assertEqual(len(partial), 1)
        self.assertIn("1 could not be verified: com.example.agent (XML declaration not well-formed)",
                      partial[0]["message"])
        self.assertNotIn("familycircled", partial[0]["message"])

    def test_plist_with_malformed_xml_prolog_is_read(self):
        from sudolens.startup import StartupManager
        raw = (b'<?xml version=1.0 encoding=UTF-8?>\n<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN '
               b'http://www.apple.com/DTDs/PropertyList-1.0.dtd>\n<plist version=1.0><dict>'
               b'<key>Label</key><string>com.apple.familycircled</string>'
               b'<key>RunAtLoad</key><true/></dict></plist>\n')
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "x.plist"
            path.write_bytes(raw)
            meta = StartupManager()._read_plist_metadata(str(path))
            self.assertNotIn("read_error", meta)
            self.assertEqual(meta["label"], "com.apple.familycircled")
            self.assertIs(meta["run_at_load"], True)
            path.write_bytes(b"<?xml version=1.0?> not xml")
            self.assertIn("read_error", StartupManager()._read_plist_metadata(str(path)))

    def test_du_partial_output_marks_rows(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            raw = f"10\t{root}/a\n20\t{root}/b\n30\t{root}\n"

            def fake(*argv, **kw):
                self.assertTrue(kw["partial_ok"])
                self.assertGreater(kw["timeout"], 5)
                hs.read.stderr = (f"du: {root}/a/secret: Permission denied\n"
                                  f"du: {root}/locked: Operation not permitted\n")
                return raw
            obs = hs.Observation()
            with mock.patch.object(hs, "read", fake):
                rows = hs.directories(root, obs)
        by = {Path(r["path"]).name: r for r in rows}
        self.assertEqual(by["a"]["status"], "unavailable")
        self.assertEqual(by["b"]["status"], "available")
        self.assertEqual(by["locked"]["status"], "unavailable")
        self.assertEqual(obs.report()["status"], "healthy")
        self.assertEqual(obs.errors[0]["kind"], "partial")

    def test_read_accepts_partial_du_but_not_other_failures(self):
        done = mock.Mock(returncode=1, stdout="5\t/x\n", stderr="du: /x/y: Permission denied\n")
        with mock.patch.object(hs.subprocess, "run", return_value=done):
            self.assertEqual(hs.read("du", partial_ok=True), "5\t/x\n")
            with self.assertRaises(PermissionError):
                hs.read("du")
        nothing = mock.Mock(returncode=1, stdout="", stderr="du: /x: Permission denied\n")
        with mock.patch.object(hs.subprocess, "run", return_value=nothing), self.assertRaises(PermissionError):
            hs.read("du", partial_ok=True)

    def test_watch_duration_interrupt_and_broken_pipe(self):
        row = {"timestamp": "t", "source": "live", "status": "warning", "pressure": "warning",
               "swap_mb": 1.0, "available_pct": 5.0, "errors": []}
        with mock.patch.object(health, "sample", return_value=row), mock.patch.object(health.time, "sleep") as nap, \
                mock.patch("builtins.print") as out:
            self.assertEqual(health.watch(1, 1, True), 1)  # duration reached after one sample
            self.assertEqual(out.call_count, 1)
            nap.assert_not_called()
        with mock.patch.object(health, "sample", return_value=row), \
                mock.patch.object(health.time, "sleep", side_effect=KeyboardInterrupt), mock.patch("builtins.print"):
            self.assertEqual(health.watch(1, None, False), 1)
        with mock.patch.object(health, "sample", return_value=row), \
                mock.patch("builtins.print", side_effect=BrokenPipeError), \
                mock.patch.object(health.os, "dup2"), mock.patch.object(health.os, "open", return_value=3):
            self.assertEqual(health.watch(1, None, True), 1)  # exits cleanly, keeps the status code

    def test_watch_bounds(self):
        for argv in (["watch", "--interval", "99999999999999999999"], ["watch", "--duration", "99999999999"],
                     ["watch", "--interval", "0"]):
            with self.assertRaises(SystemExit) as raised, mock.patch("sys.stderr"):
                health.main(argv)
            self.assertEqual(raised.exception.code, 2)

    def test_malformed_jsonl_rejected_by_adapter(self):
        from sudolens.schemas.adapters import EncodingError, normalize
        with self.assertRaises(EncodingError):
            normalize("{not json}\n", encoding="jsonl")
        with self.assertRaises(EncodingError):
            normalize(["x"], encoding="jsonl")
        self.assertEqual(normalize('{"a": 1}\n\n{"a": 2}\n', encoding="jsonl")["data"], [{"a": 1}, {"a": 2}])

    def test_runtime_sample_validation_errors_are_value_errors(self):
        from sudolens.tui_manifest import load_commands
        from sudolens.schemas import validate_output
        command = load_commands()["health.watch"]
        for line in ("{not json}", '{"timestamp": "t"}', '"text"'):
            with self.assertRaises((ValueError, IndexError)):
                validate_output(line, command.emits, **command.normalize_kwargs()).data[0].display_text()
        good = '{"timestamp": "t", "source": "live", "swap_mb": 1, "available_pct": 2, "pressure": "normal"}'
        self.assertIn("swap 1", validate_output(good, command.emits, **command.normalize_kwargs()).data[0].display_text())

    def test_only_net_lookup_changed_streaming(self):
        from sudolens.tui_manifest import load_commands
        changed = sorted(c.id for c in load_commands().values() if (c.encoding == "lines") != (c.envelope_kind == "stream"))
        self.assertEqual(changed, ["ai.watch", "health.watch", "network.check.domain"])  # ai.watch and health.watch are jsonl; network.check.domain is lines but not a stream


if __name__ == "__main__":
    unittest.main()
