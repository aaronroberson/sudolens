import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO

from sudolens.tcc import TCCManager


def create_tcc_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        """
        CREATE TABLE access (
            service TEXT NOT NULL,
            client TEXT NOT NULL,
            client_type INTEGER NOT NULL,
            auth_value INTEGER NOT NULL,
            auth_reason INTEGER,
            auth_version INTEGER,
            csreq BLOB,
            policy_id INTEGER,
            indirect_object_identifier TEXT,
            indirect_object_identifier_type INTEGER,
            flags INTEGER,
            last_modified INTEGER,
            last_reminded INTEGER,
            prompt_count INTEGER,
            PRIMARY KEY (service, client, client_type)
        )
        """
    )
    conn.execute(
        """
        INSERT INTO access (
            service, client, client_type, auth_value, auth_reason, auth_version,
            csreq, policy_id, indirect_object_identifier,
            indirect_object_identifier_type, flags, last_modified,
            last_reminded, prompt_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "kTCCServiceCamera",
            "com.example.CameraApp",
            0,
            2,
            3,
            1,
            b"abc",
            None,
            None,
            None,
            0,
            1700000000,
            1700000100,
            4,
        ),
    )
    conn.execute(
        """
        INSERT INTO access (
            service, client, client_type, auth_value, auth_reason, auth_version,
            csreq, policy_id, indirect_object_identifier,
            indirect_object_identifier_type, flags, last_modified,
            last_reminded, prompt_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "kTCCServiceMicrophone",
            "/usr/bin/say",
            1,
            1,
            3,
            1,
            None,
            None,
            None,
            None,
            0,
            1700000200,
            None,
            1,
        ),
    )
    conn.commit()
    conn.close()


class TCCTest(unittest.TestCase):
    def test_list_permissions_reads_custom_db(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "TCC.db"
            create_tcc_db(db_path)

            manager = TCCManager(db_path=str(db_path))
            with redirect_stdout(StringIO()):
                entries = manager.list_permissions()

            self.assertEqual(len(entries), 2)
            camera = entries[0]
            self.assertEqual(camera.service, "kTCCServiceCamera")
            self.assertEqual(camera.service_name, "Camera")
            self.assertEqual(camera.client, "com.example.CameraApp")
            self.assertIs(camera.allowed, True)
            self.assertEqual(camera.auth_status, "allowed")
            self.assertEqual(camera.prompt_count, 4)
            self.assertEqual(camera.csreq, "YWJj")

    def test_input_monitoring_uses_the_real_service_name_and_is_high_risk(self):
        """macOS stores Input Monitoring as kTCCServiceListenEvent; kTCCServiceInputMonitoring never occurs."""
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "TCC.db"
            create_tcc_db(db_path)
            conn = sqlite3.connect(db_path)
            conn.execute(
                "INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags, "
                "last_modified, prompt_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("kTCCServiceListenEvent", "com.example.KeyApp", 0, 2, 3, 1, 0, 1700000300, 0),
            )
            conn.commit()
            conn.close()

            manager = TCCManager(db_path=str(db_path))
            with redirect_stdout(StringIO()):
                findings = manager.audit()
                by_alias = manager.list_permissions(service="input")

            self.assertEqual([(f["service"], f["risk"]) for f in findings], [("kTCCServiceListenEvent", "HIGH")])
            self.assertEqual(findings[0]["service_name"], "Input Monitoring")
            self.assertEqual([e.client for e in by_alias], ["com.example.KeyApp"])

    def test_service_alias_and_client_filter(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "TCC.db"
            create_tcc_db(db_path)

            manager = TCCManager(db_path=str(db_path))
            with redirect_stdout(StringIO()):
                entries = manager.list_permissions(service="mic", client="say")

            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].service, "kTCCServiceMicrophone")
            self.assertEqual(entries[0].client_name, "say")
            self.assertIs(entries[0].allowed, False)

    def test_backup_writes_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "TCC.db"
            output_path = Path(temp_dir) / "backup.json"
            create_tcc_db(db_path)

            manager = TCCManager(db_path=str(db_path))
            with redirect_stdout(StringIO()):
                payload = manager.backup(output=str(output_path))
            written = json.loads(output_path.read_text(encoding="utf-8"))

            self.assertTrue(payload["permissions"])
            self.assertEqual(written["permissions"][0]["source"], "custom")
            self.assertEqual(written["errors"], [])

    def _scoped(self, user_db: Path, system_db: Path, scope: str = "all") -> TCCManager:
        from unittest import mock
        import sudolens.tcc as tcc
        manager = TCCManager(scope=scope)
        self._patches = [mock.patch.object(tcc, "USER_DB", user_db), mock.patch.object(tcc, "SYSTEM_DB", system_db)]
        for patch in self._patches:
            patch.start()
            self.addCleanup(patch.stop)
        return manager

    def test_missing_user_database_is_a_note_and_system_results_show(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            system_db = Path(temp_dir) / "system.db"
            create_tcc_db(system_db)
            manager = self._scoped(Path(temp_dir) / "absent" / "TCC.db", system_db)
            with redirect_stdout(StringIO()):
                entries = manager.list_permissions()
            self.assertEqual(len(entries), 2)
            self.assertEqual({e.source for e in entries}, {"system"})
            self.assertEqual([(e["type"], e.get("level")) for e in manager.errors], [("not_present", "info")])
            self.assertIn("no user-level TCC database on this macOS", manager.errors[0]["message"])
            self.assertIn("showing the system database", manager.errors[0]["message"])

    def test_missing_system_database_is_still_an_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            manager = self._scoped(Path(temp_dir) / "u.db", Path(temp_dir) / "s.db", scope="system")
            with redirect_stdout(StringIO()):
                manager.list_permissions()
            self.assertEqual([e["type"] for e in manager.errors], ["not_found"])
            self.assertNotIn("level", manager.errors[0])

    def test_stat_permission_error_is_access_denied_not_missing(self):
        from unittest import mock
        import sudolens.tcc as tcc
        with tempfile.TemporaryDirectory() as temp_dir:
            manager = self._scoped(Path(temp_dir) / "u.db", Path(temp_dir) / "s.db", scope="user")
            with mock.patch.object(tcc.os, "stat", side_effect=PermissionError(1, "Operation not permitted")):
                with redirect_stdout(StringIO()):
                    manager.list_permissions()
            self.assertEqual([e["type"] for e in manager.errors], ["permission_denied"])
            self.assertIn("grant Full Disk Access to your terminal", manager.errors[0]["message"])

    def test_present_but_unopenable_database_is_access_denied(self):
        from unittest import mock
        import sudolens.tcc as tcc
        with tempfile.TemporaryDirectory() as temp_dir:
            db = Path(temp_dir) / "TCC.db"
            db.write_bytes(b"")
            manager = self._scoped(db, Path(temp_dir) / "s.db", scope="user")
            for exc in (sqlite3.OperationalError("unable to open database file"),
                        sqlite3.DatabaseError("authorization denied"),
                        PermissionError(1, "Operation not permitted")):
                manager.errors = []
                with mock.patch.object(tcc.sqlite3, "connect", side_effect=exc):
                    manager._read_database("user", db, None, None)
                self.assertEqual([e["type"] for e in manager.errors], ["permission_denied"], exc)
                self.assertIn("grant Full Disk Access to your terminal", manager.errors[0]["message"])

    def test_notes_print_as_note_not_warning(self):
        import io
        from contextlib import redirect_stderr
        with tempfile.TemporaryDirectory() as temp_dir:
            system_db = Path(temp_dir) / "system.db"
            create_tcc_db(system_db)
            manager = self._scoped(Path(temp_dir) / "absent.db", system_db)
            err = io.StringIO()
            with redirect_stdout(StringIO()), redirect_stderr(err):
                manager.list_permissions()
            self.assertIn("Note: user TCC database", err.getvalue())
            self.assertNotIn("Warning", err.getvalue())


if __name__ == "__main__":
    unittest.main()
