"""Offline secret-detector import with synthetic, deliberately non-secret markers."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import hmac
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.scanner_import import import_gitleaks, import_semgrep, ScanLimitError
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import (
    export_detector_requests, render_detector_report, render_detector_request,
)
from magi_sec.application.review import collect_review, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import EvidenceValidation, FindingStatus, ParticipantRole

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples/gitleaks-import"
KEY = bytes(range(32))
OBSERVED = "2026-01-01T00:00:00Z"
COMMIT = "0123456789abcdef" * 2 + "01234567"


class GitleaksTests(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads((EXAMPLES / "dir.json").read_text())
        self.scope = parse_artifact_scope((EXAMPLES / "scope.json").read_bytes(), "source")

    def scan(self, rows=None, key=KEY, mode="dir", **options):
        rows = self.rows if rows is None else rows
        raw = rows if isinstance(rows, bytes) else json.dumps(rows).encode()
        return import_gitleaks(
            raw, self.scope, key, scan_mode=mode, engine_version="8.30.1",
            rules_version="synthetic-rules", observed_at=options.get("observed_at", OBSERVED),
        )

    def test_metadata_and_hmac_without_raw_hash(self):
        report = self.scan()
        candidate = report.candidates[0]
        raw = json.dumps(self.rows).encode()
        expected = hmac.new(KEY, b"gitleaks-report/1\0" + self.scope.scope_id.encode() + b"\0" + raw,
                            hashlib.sha256).hexdigest()
        self.assertEqual(report.source_hmac_sha256, expected)
        self.assertIsNone(report.source_sha256)
        self.assertNotEqual(report.source_hmac_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(report.detector, "gitleaks")
        self.assertEqual(report.category, "SECRETS")
        self.assertEqual(report.source_format_version, "gitleaks-json-dir")
        self.assertEqual(candidate.rule_id, "generic-api-key")
        self.assertEqual(candidate.reported_severities, ("unknown",))
        self.assertEqual(candidate.source_refs, ("/0",))
        self.assertEqual(candidate.source_location.start_line, 8)
        self.assertEqual(candidate.evidence_validation, "UNVALIDATED")
        self.assertEqual(candidate.status, "UNVERIFIED")
        self.assertEqual(report.coverage, "NOT_ATTESTED")
        self.assertFalse(report.provenance_verified)
        self.assertFalse(report.has_warnings)
        request = json.loads(render_detector_request(report, candidate.candidate_id, "round-1"))
        self.assertIn("HMAC-SHA-256=" + expected, request["observations"][0]["reference"])

    def test_every_untrusted_string_field_is_private(self):
        row = self.rows[0]
        for field in ("Description", "Match", "Secret", "Fingerprint", "Author",
                      "Email", "Date", "Message", "RuleID"):
            row[field] = "PRIVATE-SYNTHETIC-" + field
        row["Tags"] = ["PRIVATE-SYNTHETIC-tag"]
        row["File"] = "src/PRIVATE-SYNTHETIC-file"
        row["Commit"] = COMMIT
        row["UnknownField"] = {"data": "PRIVATE-SYNTHETIC-unknown"}
        report = self.scan(mode="git")
        candidate = report.candidates[0]
        self.assertTrue(candidate.rule_id.startswith("opaque-rule-"))
        output = render_detector_report(report) + render_detector_request(report, candidate.candidate_id, "r1")
        self.assertNotIn("PRIVATE-SYNTHETIC", output)
        self.assertNotIn(COMMIT, output)
        self.assertNotIn(KEY.hex(), output)
        self.assertNotIn(hashlib.sha256(json.dumps(self.rows).encode()).hexdigest(), output)

    def test_redacted_and_unredacted_reports_have_same_candidate(self):
        original = self.scan()
        for field in ("Secret", "Match"):
            self.rows[0][field] = "REDACTED"
        redacted = self.scan()
        self.assertEqual(original.candidates, redacted.candidates)
        self.assertNotEqual(original.source_hmac_sha256, redacted.source_hmac_sha256)
        del self.rows[0]["Secret"], self.rows[0]["Match"]
        self.assertEqual(original.candidates, self.scan().candidates)

    def test_scope_boundaries_and_unsafe_paths(self):
        original = self.rows[0]
        self.rows = [
            dict(original, File="src-other/config.py"),
            dict(original, File="/src/config.py"),
            dict(original, File="src/../private.py"),
            dict(original, File="C:\\src\\config.py"),
            dict(original, File="src//config.py"),
            dict(original, File="src/link.py", SymlinkFile="private/SYNTHETIC"),
            dict(original, File="./src/config.py"),
        ]
        report = self.scan()
        self.assertEqual(report.counts["out_of_scope"], 1)
        self.assertEqual(report.counts["malformed"], 4)
        self.assertEqual(report.counts["unsupported"], 1)
        self.assertEqual(report.counts["accepted_matches"], 1)
        self.assertTrue(report.has_warnings)
        self.assertNotIn("private/SYNTHETIC", render_detector_report(report))

    def test_git_commit_and_mode_identity(self):
        row = self.rows[0]
        dir_id = self.scan().candidates[0].candidate_id
        row["Commit"] = COMMIT
        hist_id = self.scan(mode="git").candidates[0].candidate_id
        self.assertNotEqual(dir_id, hist_id)
        self.assertEqual(self.scan(mode="git").candidates[0].candidate_id, hist_id)
        row["Commit"] = COMMIT.upper()
        self.assertEqual(self.scan(mode="git").candidates[0].candidate_id, hist_id)
        row["Commit"] = "f" * 40
        self.assertNotEqual(self.scan(mode="git").candidates[0].candidate_id, hist_id)
        self.assertEqual(self.scan().counts["malformed"], 1)
        row["Commit"] = ""
        self.assertEqual(self.scan(mode="git").counts["malformed"], 1)
        row["Commit"] = "abc123"
        self.assertEqual(self.scan(mode="git").counts["malformed"], 1)

    def test_duplicate_location_and_distinct_rules(self):
        row = self.rows[0]
        report = self.scan([row, deepcopy(row), dict(row, RuleID="private-custom-rule"),
                            dict(row, StartColumn=5), dict(row, File="src/other.py")])
        self.assertEqual(report.counts["duplicates"], 1)
        self.assertEqual(report.counts["unique_candidates"], 4)
        duplicate = next(c for c in report.candidates if c.occurrences == 2)
        self.assertEqual(duplicate.source_refs, ("/0", "/1"))
        self.assertEqual(report.asset_summary[0].accepted_matches, 5)

    def test_key_rotation_and_scope_change(self):
        report = self.scan()
        rotated = self.scan(key=b"z" * 32)
        self.assertNotEqual(report.candidates[0].candidate_id, rotated.candidates[0].candidate_id)
        self.assertNotEqual(report.source_hmac_sha256, rotated.source_hmac_sha256)
        data = json.loads((EXAMPLES / "scope.json").read_text())
        data["scope_id"] = "new-scope"
        self.scope = parse_artifact_scope(json.dumps(data).encode(), "source")
        different = self.scan()
        self.assertNotEqual(report.candidates[0].candidate_id, different.candidates[0].candidate_id)
        self.assertNotEqual(report.source_hmac_sha256, different.source_hmac_sha256)

    def test_invalid_coordinates_and_missing_identity(self):
        row = self.rows[0]
        for changes in (
            {"StartLine": True}, {"StartColumn": 0}, {"EndLine": 7},
            {"EndColumn": 3}, {"EndColumn": 10_000_001}, {"RuleID": "bad\nrule"},
            {"File": None}, {"RuleID": None}, {"Commit": False}, {"StartLine": "8"},
        ):
            with self.subTest(changes=changes):
                report = self.scan([dict(row, **changes)])
                self.assertEqual(report.counts["malformed"], 1)
                self.assertFalse(report.candidates)
                self.assertTrue(report.has_warnings)

    def test_bad_top_level_and_duplicate_keys(self):
        for raw in (b'{}', b'null', b'[{"File":"a","File":"b"}]', b'[NaN]', b'\xff', b'['):
            with self.subTest(raw=raw), self.assertRaises(DetectorInputError):
                self.scan(raw)
        self.assertEqual(self.scan([None, 1]).counts["malformed"], 2)

    def test_resource_limits_fail_closed(self):
        with patch("magi_sec.adapters.scanner_import.MAX_JSON_BYTES", 1):
            with self.assertRaises(ScanLimitError):
                self.scan()
        with patch("magi_sec.adapters.scanner_import.MAX_CANDIDATES", 0):
            with self.assertRaises(ScanLimitError):
                self.scan()
        with patch("magi_sec.adapters.scanner_import.MAX_ROWS", 0):
            with self.assertRaises(ScanLimitError):
                self.scan()
        report = self.scan(self.rows * 8)
        self.assertEqual(report.candidates[0].occurrences, 8)
        self.assertEqual(len(report.candidates[0].source_refs), 5)

    def test_empty_report_is_not_attested(self):
        report = self.scan([])
        self.assertEqual(report.counts["unique_candidates"], 0)
        self.assertEqual(report.coverage, "NOT_ATTESTED")
        self.assertFalse(report.provenance_verified)

    def test_invalid_key_scope_mode_and_timestamp(self):
        for kwargs in ({"key": b"short"}, {"mode": "stdin"}, {"observed_at": "2026-01-01"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(DetectorInputError):
                self.scan(**kwargs)
        self.scope = parse_artifact_scope(
            (ROOT / "examples/scanner-import/trivy-scope.json").read_bytes(), "artifact",
        )
        with self.assertRaises(DetectorInputError):
            self.scan()

    def test_other_detectors_report_shape_is_preserved(self):
        scanner = ROOT / "examples/scanner-import"
        report = import_semgrep(
            (scanner / "semgrep.json").read_bytes(),
            parse_artifact_scope((scanner / "semgrep-scope.json").read_bytes(), "source"),
            KEY, engine_version="1.100.0", rules_version="demo", observed_at=OBSERVED,
        )
        data = json.loads(render_detector_report(report))
        self.assertIsNotNone(data["source_sha256"])
        self.assertNotIn("source_hmac_sha256", data)

    def test_consensus_never_promotes_observation_alone(self):
        report = self.scan()
        candidate = report.candidates[0]
        request = parse_request(render_detector_request(report, candidate.candidate_id, "r1").encode())
        self.assertEqual(request.observations[0].validation, EvidenceValidation.UNVALIDATED)
        responses = {}
        for role in (ParticipantRole.ANALYZER, ParticipantRole.VERIFIER):
            responses[role] = json.dumps({
                "schema_version": "magi-participant-verdict/1",
                "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
                "round_id": request.round_id, "role": role.value, "run_id": role.value + "-demo",
                "verdict": "VULNERABLE", "rationale": "Synthetic metadata only",
                "evidence_ids": [request.observations[0].evidence_id],
                "checks_attempted": [], "limitations": ["not independently validated"],
            }).encode()
        self.assertEqual(collect_review(request, responses).status, FindingStatus.POTENTIAL)

    def test_batch_export_never_overwrites(self):
        report = self.scan()
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / "requests"
            self.assertEqual(export_detector_requests(report, dest, "r1"), 1)
            file = next(dest.glob("*.json"))
            original = file.read_bytes()
            self.assertEqual(parse_request(original).round_id, "r1")
            with self.assertRaises(FileExistsError):
                export_detector_requests(report, dest, "r2")
            self.assertEqual(original, file.read_bytes())


class GitleaksCLITests(unittest.TestCase):
    def args(self):
        return [
            "scan-import", "--tool", "gitleaks", "--input", str(EXAMPLES / "dir.json"),
            "--scope", str(EXAMPLES / "scope.json"), "--engine-version", "8.30.1",
            "--rules-version", "synthetic", "--observed-at", OBSERVED,
            "--gitleaks-mode", "dir",
        ]

    def run_cli(self, args):
        output, errors = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
            with redirect_stdout(output), redirect_stderr(errors):
                code = main(args)
        return code, output.getvalue(), errors.getvalue()

    def test_cli_report_single_and_batch(self):
        code, output, _ = self.run_cli(self.args())
        self.assertEqual(code, 0)
        candidate = json.loads(output)["candidates"][0]["candidate_id"]
        code, output, _ = self.run_cli(self.args() + ["--review-candidate", candidate, "--round-id", "r1"])
        self.assertEqual(code, 0)
        self.assertEqual(parse_request(output.encode()).candidate.candidate_id, candidate)
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder) / "requests"
            code, output, _ = self.run_cli(self.args() + ["--requests-dir", str(dest), "--round-id", "r1"])
            self.assertEqual(code, 0)
            self.assertEqual(len(list(dest.glob("*.json"))), 1)

    def test_cli_requires_mode_and_timestamp(self):
        args = self.args()
        self.assertEqual(self.run_cli(args[:-2])[0], 2)
        index = args.index("--observed-at")
        self.assertEqual(self.run_cli(args[:index] + args[index+2:])[0], 2)
        args[args.index("gitleaks")] = "semgrep"
        self.assertEqual(self.run_cli(args)[0], 2)

    def test_cli_warning_and_no_raw_diagnostics(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            path.write_text(json.dumps([{"File": "PRIVATE-SYNTHETIC-OUTSIDE", "Secret": "PRIVATE-MARKER"}]))
            args = self.args()
            args[args.index("--input") + 1] = str(path)
            code, output, errors = self.run_cli(args)
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(output)["counts"]["out_of_scope"], 1)
            self.assertNotIn("PRIVATE-", output + errors)
            path.write_bytes(b'{"Secret":"PRIVATE-MARKER"}')
            code, output, errors = self.run_cli(args)
            self.assertEqual(code, 2)
            self.assertEqual(output, "")
            self.assertNotIn("PRIVATE-", errors)

    def test_cli_rejects_symlink_report(self):
        with tempfile.TemporaryDirectory() as folder:
            link = Path(folder) / "input.json"
            link.symlink_to(EXAMPLES / "dir.json")
            args = self.args()
            args[args.index("--input") + 1] = str(link)
            code, output, _ = self.run_cli(args)
            self.assertEqual(code, 2)
            self.assertEqual(output, "")
