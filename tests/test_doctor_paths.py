"""`sudolens tools check environment --paths` and the section flags. Reads a throwaway tree only."""
import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sudolens import doctor
from sudolens.schemas import validate_output


def _by_name(checks):
    return {c["name"]: c for c in checks}


class PathChecksTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def _dir(self, name, mode=0o755):
        path = self.root / name
        path.mkdir()
        path.chmod(mode)
        return str(path)

    def test_a_clean_path_has_no_findings(self):
        a, b = self._dir("a"), self._dir("b")
        home = self.root / "sudolens"
        home.mkdir(mode=0o700)
        checks = _by_name(doctor.collect_path_checks(os.pathsep.join([a, b]), home))
        self.assertEqual({c["status"] for c in checks.values()}, {"ok"})

    def test_duplicates_and_missing_entries_are_low(self):
        a = self._dir("a")
        missing = str(self.root / "gone")
        checks = _by_name(doctor.collect_path_checks(os.pathsep.join([a, a, missing]), self.root / "nohome"))
        self.assertEqual(checks["path_duplicates"]["status"], "low")
        self.assertEqual(checks["path_missing"]["status"], "low")
        self.assertIn(missing, checks["path_missing"]["detail"])
        self.assertEqual(checks["state_dir"]["status"], "n/a")

    def test_world_writable_without_sticky_bit_is_high_but_sticky_is_fine(self):
        loose = self._dir("loose", 0o777)
        sticky = self._dir("sticky", 0o777 | stat.S_ISVTX)
        checks = _by_name(doctor.collect_path_checks(os.pathsep.join([loose, sticky]), self.root))
        detail = checks["path_world_writable"]["detail"]
        self.assertEqual(checks["path_world_writable"]["status"], "high")
        self.assertIn(loose, detail)
        self.assertNotIn(sticky, detail)

    def test_loose_state_folder_is_flagged(self):
        home = self.root / "sudolens"
        home.mkdir()
        home.chmod(0o777)
        checks = _by_name(doctor.collect_path_checks("", home))
        self.assertEqual(checks["state_dir"]["status"], "medium")


class DoctorCliTest(unittest.TestCase):
    def _run(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = doctor.main(argv)
        return code, out.getvalue()

    def test_paths_section_only_matches_the_contract(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"SUDOLENS_HOME": tmp, "PATH": "/usr/bin"}):
            code, out = self._run(["--paths", "--json"])
        payload = json.loads(out)
        self.assertEqual(payload["sections"], ["paths"])
        self.assertEqual(payload["dependencies"], [])
        self.assertTrue(payload["path_checks"])
        validate_output(payload, "Item[DoctorReport]", encoding="object")

    def test_package_requires_deps(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            doctor.main(["--package", "jq"])

    def test_deps_only_reports_dependencies(self):
        with mock.patch.object(doctor.DependencyManager, "check_all", return_value={}):
            code, out = self._run(["--deps", "--json"])
        payload = json.loads(out)
        self.assertEqual(payload["sections"], ["dependencies"])
        self.assertEqual(payload["path_checks"], [])


if __name__ == "__main__":
    unittest.main()
