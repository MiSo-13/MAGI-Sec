"""Portable offline boundaries, with a real junction fixture on Windows."""

from copy import deepcopy
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope, windows_relative_path
from magi_sec.adapters.assessment_workspace import prepare_assessment_document
from magi_sec.adapters.document_io import read_document, require_directory, write_new_document
from magi_sec.adapters.scanner_import import import_gitleaks, import_semgrep
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import render_detector_report
from magi_sec.application.review import ReviewInputError
from magi_sec.local_filesystem import is_local_path, is_plain_directory, is_plain_file, is_portable_filename
from magi_sec.skill_install import SkillInstallError, install_skill

ROOT = Path(__file__).resolve().parents[1]
KEY = bytes(range(32))
OBSERVED = "2026-01-01T00:00:00Z"


def raw(value):
    return json.dumps(value).encode("utf-8")


class PortableFilesystemTests(unittest.TestCase):
    def test_windows_path_grammar_is_conservative(self):
        for path in (r"C:\work\report.json", r"reports\report.json", "C:/work/한글.json"):
            with self.subTest(path=path):
                self.assertTrue(is_local_path(PureWindowsPath(path)))
        for path in (r"C:report.json", r"\report.json", r"\\server\share\file.json",
                     r"\\?\C:\file.json", r"\\.\NUL", r"C:\work\NUL.json",
                     r"reports\file.json:stream", r"reports\name.", r"reports\name "):
            with self.subTest(path=path):
                self.assertFalse(is_local_path(PureWindowsPath(path)))
        # Existing POSIX operator paths are not reinterpreted as Windows.
        self.assertTrue(is_local_path(PurePosixPath("/work/a:b.json")))

    def test_portable_generated_filenames(self):
        for name in ("CON.json", "prn.x.json", "aux.json", "NUL.json", "COM1.json",
                     "LPT9.json", "COM¹.json", "foo.json:stream", "trailing."):
            with self.subTest(name=name):
                self.assertFalse(is_portable_filename(name))
        for name in ("source.json", "compliance.json", "con-x.json", "한글.json"):
            self.assertTrue(is_portable_filename(name))

    def test_reparse_attributes_are_rejected_regardless_of_mode(self):
        for mode in (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK):
            info = SimpleNamespace(st_mode=mode | 0o700,
                                   st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            self.assertFalse(is_plain_file(info))
            self.assertFalse(is_plain_directory(info))
        self.assertTrue(is_plain_file(SimpleNamespace(st_mode=stat.S_IFREG)))
        self.assertTrue(is_plain_directory(SimpleNamespace(st_mode=stat.S_IFDIR)))

    def test_file_and_skill_boundaries_reject_simulated_reparse_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            report = root / "report.json"
            report.write_bytes(b"{}")
            dest = root / ".agents"
            dest.mkdir()
            original = Path.lstat

            def reparse(path):
                if path in (report, dest):
                    mode = stat.S_IFREG if path == report else stat.S_IFDIR
                    return SimpleNamespace(st_mode=mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
                return original(path)

            with patch.object(Path, "lstat", reparse):
                with self.assertRaises(ReviewInputError):
                    read_document(report)
                with self.assertRaises(ReviewInputError):
                    require_directory(dest)
                with self.assertRaises(SkillInstallError):
                    install_skill(None, root, "both", "all")
            self.assertEqual(list(dest.iterdir()), [])
            self.assertFalse((root / ".claude").exists())
            # Binary writes remain exact and do not overwrite on any OS.
            new = root / "new.json"
            write_new_document(new, b"{}\n")
            self.assertEqual(read_document(new), b"{}\n")
            with self.assertRaises(FileExistsError):
                write_new_document(new, b"changed")

    @unittest.skipUnless(sys.platform == "win32", "real Windows junction fixture")
    def test_windows_junction_directory_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="magi-junction-") as directory:
            root = Path(directory).resolve()
            target = root / "target"
            project = root / "project"
            target.mkdir()
            project.mkdir()
            junction = project / ".agents"
            # cmd's mklink is a Windows builtin. Only invoke it for controlled
            # temporary paths without shell metacharacters or expansions.
            self.assertFalse(any(c in str(root) for c in '&|<>^%!"()\n\r'))
            cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
            result = subprocess.run([str(cmd), "/d", "/v:off", "/c", "mklink", "/J",
                                     str(junction), str(target)], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, "could not create synthetic junction")
            try:
                self.assertTrue(junction.is_junction())
                with self.assertRaises(ReviewInputError):
                    require_directory(junction)
                with self.assertRaises(SkillInstallError):
                    install_skill(None, project, "both", "all")
                self.assertEqual(list(target.iterdir()), [])
                self.assertFalse((project / ".claude").exists())
            finally:
                junction.rmdir()

    def test_new_assessment_rejects_reserved_source_alias_before_writes(self):
        demo = json.loads((ROOT / "examples/assessment-plan.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "bundle"
            for alias in ("CON", "nul.part", "CoM1", "LPT9"):
                plan = deepcopy(demo)
                plan["sources"][0]["source_id"] = alias
                with self.subTest(alias=alias), self.assertRaisesRegex(DetectorInputError, "portable filename"):
                    prepare_assessment_document(raw(plan), ROOT / "examples", output, KEY)
                self.assertFalse(output.exists())


class WindowsReportPathTests(unittest.TestCase):
    def test_windows_relative_coordinates_without_traversal_or_devices(self):
        self.assertEqual(windows_relative_path(r".\src\nested/file.py"), "src/nested/file.py")
        for path in (r"C:\src\file.py", r"C:src\file.py", r"\src\file.py", r"\\host\share\file.py",
                     r"src\..\private.py", r"src\NUL.json", r"src\file.py:stream",
                     r"src\file.py.", r"src\folder \file.py", r"src\\file.py"):
            with self.subTest(path=path), self.assertRaises(DetectorInputError):
                windows_relative_path(path)

    def test_windows_scope_requires_explicit_selection_and_no_case_overlap(self):
        data = json.loads((ROOT / "examples/scanner-import/semgrep-scope.json").read_text(encoding="utf-8"))
        default = parse_artifact_scope(raw(data), "source")
        with self.assertRaises(DetectorInputError):
            default.report_path(r"src\file.py")
        data["path_style"] = "windows-relative"
        data["assets"][0]["path_prefix"] = r"src\nested"
        explicit = parse_artifact_scope(raw(data), "source")
        self.assertEqual(explicit.source_asset(explicit.report_path(r"src\nested\file.py")), "backend-source")
        self.assertIsNone(explicit.source_asset(explicit.report_path(r"SRC\nested\file.py")))
        data["assets"].append({"asset_id": "alias", "path_prefix": r"SRC\nested"})
        with self.assertRaisesRegex(DetectorInputError, "overlapping"):
            parse_artifact_scope(raw(data), "source")

    def test_semgrep_and_gitleaks_windows_report_paths_use_normalized_identity(self):
        examples = ROOT / "examples"
        for directory, report_name, scope_name, field, importer, options in (
            ("scanner-import", "semgrep.json", "semgrep-scope.json", "path", import_semgrep,
             {"engine_version": "1.100.0"}),
            ("gitleaks-import", "dir.json", "scope.json", "File", import_gitleaks,
             {"engine_version": "8.30.1", "scan_mode": "dir"}),
        ):
            with self.subTest(detector=directory):
                source = examples / directory
                data = json.loads((source / report_name).read_text(encoding="utf-8"))
                scope_data = json.loads((source / scope_name).read_text(encoding="utf-8"))
                scope_data["path_style"] = "windows-relative"
                scope = parse_artifact_scope(raw(scope_data), "source")
                rows = data["results"] if isinstance(data, dict) else data
                first = rows[0]
                def scan(path):
                    row = dict(first, **{field: path})
                    payload = dict(data, results=[row]) if isinstance(data, dict) else [row]
                    return importer(raw(payload), scope, KEY, observed_at=OBSERVED,
                                    rules_version="synthetic", **options)

                posix = scan(first[field])
                win = scan(first[field].replace("/", "\\"))
                self.assertEqual(len(posix.candidates), 1)
                self.assertEqual(win.candidates[0].candidate_id, posix.candidates[0].candidate_id)
                self.assertNotIn(first[field], render_detector_report(win))
                for path, warning in ((r"src-other\file.py", "out_of_scope"),
                                      (r"SRC\file.py", "out_of_scope"),
                                      (r"C:\src\file.py", "malformed"),
                                      (r"src\..\outside.py", "malformed")):
                    bad = scan(path)
                    self.assertEqual(bad.candidates, ())
                    self.assertEqual(bad.counts[warning], 1)


if __name__ == "__main__":
    unittest.main()
