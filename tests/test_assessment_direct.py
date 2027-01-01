"""Single-report CLI shortcuts must preserve the sealed assessment boundary."""

from contextlib import chdir, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_workspace import load_prepared_assessment, prepare_assessment
from magi_sec.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
KEY = bytes(range(32))
SOURCES = json.loads((EXAMPLES / "assessment-plan.json").read_text())["sources"]


class DirectAssessmentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "run"

    def invoke(self, args, *, key=KEY.hex()):
        output, errors = io.StringIO(), io.StringIO()
        with chdir(EXAMPLES), patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": key}), \
                redirect_stdout(output), redirect_stderr(errors):
            code = main(args)
        return code, output.getvalue(), errors.getvalue()

    def direct_args(self, source, destination=None):
        args = ["assessment-prepare", "--assessment-id", "direct", "--round-id", "round-1",
                "--output-dir", str(destination or self.bundle)]
        for field, value in source.items():
            args.extend([f"--{field.replace('_', '-')}", str(value)])
        return args

    def test_all_six_detectors_match_existing_plan_preparation(self):
        for original in SOURCES:
            source = {k: v for k, v in original.items() if k != "advisory"}
            with self.subTest(tool=source["tool"]):
                direct = self.root / (source["tool"] + "-direct")
                planned = self.root / (source["tool"] + "-planned")
                # Explicit absolute paths in a temporary plan; direct uses relative
                # paths from cwd. Different raw plan bytes have different HMACs.
                plan_source = dict(source, input=str(EXAMPLES / source["input"]),
                                   scope=str(EXAMPLES / source["scope"]))
                plan = {"schema_version": "magi-assessment-plan/1", "assessment_id": "direct",
                        "round_id": "round-1", "sources": [plan_source]}
                plan_path = self.root / "plan.json"
                plan_path.write_text(json.dumps(plan))
                expected = prepare_assessment(plan_path, planned, KEY)
                code, output, errors = self.invoke(self.direct_args(source, direct))
                self.assertEqual(code, 0, errors)
                actual = json.loads(output)
                for field in ("sources", "requests", "coverage", "provenance_verified",
                              "has_warnings", "max_candidates"):
                    self.assertEqual(actual[field], expected[field])
                self.assertNotIn(str(EXAMPLES), output)
                self.assertNotIn(KEY.hex(), output)
                load_prepared_assessment(direct, KEY)
                self.assertEqual(
                    {p.name: p.read_bytes() for p in (direct / "requests").iterdir()},
                    {p.name: p.read_bytes() for p in (planned / "requests").iterdir()},
                )

    def test_defaults_and_offline_preview_without_clients(self):
        source = {k: v for k, v in SOURCES[1].items() if k != "source_id"}
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter", side_effect=AssertionError("client launched")):
            code, output, errors = self.invoke(self.direct_args(source))
            self.assertEqual(code, 0, errors)
            manifest = json.loads(output)
            self.assertEqual(manifest["sources"][0]["source_id"], "semgrep")
            self.assertEqual(manifest["max_candidates"], 256)
            candidate = manifest["requests"][0]["candidate_id"]
            code, output, errors = self.invoke([
                "assessment-run", "--run-dir", str(self.bundle), "--candidate", candidate,
                "--client", "codex", "--auditor", "claude", "--max-sessions", "3", "--dry-run",
            ])
            self.assertEqual(code, 0, errors)
            self.assertIn(candidate, output)
            self.assertIn("codex", output)
            self.assertIn("claude", output)

    def test_missing_required_argument_fails_without_bundle(self):
        for field in ("input", "scope", "engine_version", "rules_version", "observed_at"):
            with self.subTest(field=field):
                source = {k: v for k, v in SOURCES[1].items() if k != field}
                code, output, _ = self.invoke(self.direct_args(source))
                self.assertEqual(code, 2)
                self.assertEqual(output, "")
                self.assertFalse(self.bundle.exists())

    def test_plan_and_direct_options_cannot_be_mixed(self):
        code, output, _ = self.invoke(["assessment-prepare", "--plan", str(EXAMPLES / "assessment-plan.json"),
                                       "--source-id", "other", "--output-dir", str(self.bundle)])
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertFalse(self.bundle.exists())

    def test_disallowed_detector_options_and_parent_traversal(self):
        for source in (
            dict(SOURCES[0], observed_at="2026-01-01T00:00:00Z"),
            dict(SOURCES[1], gitleaks_mode="git"),
            dict(SOURCES[1], input="../private.json"),
            dict(SOURCES[1], source_id="../escape"),
            {k: v for k, v in SOURCES[3].items() if k != "gitleaks_mode"},
            {k: v for k, v in SOURCES[4].items() if k != "source_root"},
        ):
            with self.subTest(tool=source["tool"]):
                code, output, _ = self.invoke(self.direct_args(source))
                self.assertEqual(code, 2)
                self.assertEqual(output, "")
                self.assertFalse(self.bundle.exists())

    def test_candidate_budget_and_wrong_key_fail_closed(self):
        args = self.direct_args(SOURCES[0]) + ["--max-candidates", "1"]
        code, output, _ = self.invoke(args)
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertFalse(self.bundle.exists())
        code, output, _ = self.invoke(self.direct_args(SOURCES[1]), key="not-a-key")
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertFalse(self.bundle.exists())

    def test_failed_source_is_warning_and_cannot_overwrite_bundle(self):
        source = dict(SOURCES[1], input="PRIVATE-MISSING-REPORT.json")
        args = self.direct_args(source)
        code, output, errors = self.invoke(args)
        self.assertEqual(code, 3)
        manifest = json.loads(output)
        self.assertTrue(manifest["has_warnings"])
        self.assertEqual(manifest["sources"][0]["reason"], "source_file_missing")
        self.assertEqual(manifest["requests"], [])
        self.assertNotIn("PRIVATE-MISSING-REPORT", output + errors)
        code, output, _ = self.invoke(self.direct_args(SOURCES[1]))
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertEqual(json.loads((self.bundle / "manifest.json").read_text()), manifest)
