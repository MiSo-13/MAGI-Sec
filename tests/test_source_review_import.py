"""Untrusted source-discovery proposals never become validated evidence or votes."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_scope import parse_artifact_scope
from magi_sec.adapters.assessment_compare import compare_assessments
from magi_sec.adapters.assessment_workspace import collect_assessment, load_prepared_assessment
from magi_sec.adapters.source_review_import import (
    MAX_DISCOVERY_BYTES, MAX_DISCOVERY_ROWS, import_source_review,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.detector_report import render_detector_report, render_detector_request
from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
EXAMPLE = EXAMPLES / "source-review"
KEY = bytes(range(32))
OPTIONS = {"engine_version": "synthetic-agent", "rules_version": "checklist-1",
           "observed_at": "2026-01-01T00:00:00Z"}


class SourceReviewTests(unittest.TestCase):
    def setUp(self):
        self.scope = parse_artifact_scope((EXAMPLE / "scope.json").read_bytes(), "source")
        self.data = json.loads((EXAMPLE / "candidates.json").read_bytes())
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def convert(self, data=None, *, key=KEY, **kwargs):
        return import_source_review(json.dumps(self.data if data is None else data).encode(),
                                    self.scope, key, **(OPTIONS | kwargs))

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def prepare(self, round_id="round-1", *, input_path=None, observed=OPTIONS["observed_at"]):
        destination = self.root / round_id
        code, output, err = self.invoke([
            "assessment-prepare", "--tool", "source-review", "--assessment-id", "backend-review",
            "--round-id", round_id, "--source-id", "ai-source",
            "--input", str(input_path or EXAMPLE / "candidates.json"),
            "--scope", str(EXAMPLE / "scope.json"), "--engine-version", OPTIONS["engine_version"],
            "--rules-version", OPTIONS["rules_version"], "--observed-at", observed,
            "--output-dir", str(destination),
        ])
        self.assertIn(code, (0, 3), err)
        return destination, code, json.loads(output)

    def test_only_unvalidated_metadata_even_if_file_is_not_available(self):
        # Import neither opens nor resolves any proposed source path.
        with patch("builtins.open", side_effect=AssertionError("source read")), \
                patch("os.open", side_effect=AssertionError("source read")):
            report = self.convert()
        candidate = report.candidates[0]
        self.assertEqual(candidate.cwe_ids, ("CWE-862",))
        self.assertEqual(candidate.cve_ids, ())
        self.assertEqual(candidate.status, "UNVERIFIED")
        self.assertEqual(candidate.evidence_validation, "UNVALIDATED")
        self.assertFalse(report.provenance_verified)
        self.assertEqual(report.coverage, "NOT_ATTESTED")
        self.assertIsNone(report.source_sha256)
        self.assertIsNotNone(report.source_hmac_sha256)
        rendered = render_detector_report(report)
        request = render_detector_request(report, candidate.candidate_id, "round-1")
        self.assertNotIn("src/example.py", rendered + request)
        self.assertNotIn(KEY.hex(), rendered + request)
        self.assertIn("not a participant vote", request)
        self.assertIn("source path and lines not verified", request)
        self.assertIn("/candidates/0", request)

    def test_exact_duplicate_merge_but_not_different_locations_or_weaknesses(self):
        row = self.data["candidates"][0]
        self.data["candidates"] += [dict(row, severity="high"), dict(row, start_line=9),
                                    dict(row, cwe_id="UNKNOWN")]
        report = self.convert()
        self.assertEqual(report.counts["duplicates"], 1)
        self.assertEqual(len(report.candidates), 3)
        duplicate = next(c for c in report.candidates if c.occurrences == 2)
        self.assertEqual(duplicate.reported_severities, ("high", "medium"))
        self.assertEqual(duplicate.source_refs, ("/candidates/0", "/candidates/1"))
        unknown = next(c for c in report.candidates if c.rule_id == "UNKNOWN")
        self.assertEqual(unknown.cwe_ids, ())
        later = self.convert(observed_at="2026-02-01T00:00:00Z")
        self.assertEqual([c.candidate_id for c in report.candidates], [c.candidate_id for c in later.candidates])
        self.assertNotEqual(report.candidates[0].candidate_id, self.convert(key=b"z" * 32).candidates[0].candidate_id)

    def test_malformed_and_out_of_scope_rows_never_emit_requests(self):
        row = self.data["candidates"][0]
        self.data["candidates"] += [
            dict(row, path="src/../secret"),
            dict(row, path="/tmp/secret"),
            dict(row, path="src\\outside"),
            dict(row, path="src-private/token"),
            dict(row, start_line=True),
            dict(row, end_line=1),
            dict(row, cwe_id="CVE-2026-1234"),
            dict(row, severity="PRIVATE-PROSE"),
            dict(row, rationale="PRIVATE-PROSE"),
            dict(row, evidence_validation="VALIDATED", verdict="VULNERABLE"),
        ]
        report = self.convert()
        self.assertTrue(report.has_warnings)
        self.assertEqual(report.counts["malformed"], 9)
        self.assertEqual(report.counts["out_of_scope"], 1)
        self.assertEqual(len(report.candidates), 1)
        self.assertNotIn("PRIVATE-PROSE", render_detector_report(report))
        self.assertNotIn("secret", render_detector_report(report))

    def test_partial_failed_and_empty_pass_are_not_coverage(self):
        partial = self.convert(dict(self.data, state="PARTIAL"))
        self.assertTrue(partial.has_warnings)
        self.assertEqual(partial.counts["scanner_skipped"], 1)
        self.assertEqual(len(partial.candidates), 1)
        failed = self.convert(dict(self.data, state="FAILED", candidates=[]))
        self.assertTrue(failed.has_warnings)
        self.assertEqual(failed.counts["scanner_errors"], 1)
        self.assertFalse(failed.candidates)
        empty = self.convert(dict(self.data, candidates=[]))
        self.assertEqual(empty.coverage, "NOT_ATTESTED")
        self.assertFalse(empty.candidates)
        with self.assertRaises(DetectorInputError):
            self.convert(dict(self.data, state="FAILED"))

    def test_schema_and_budgets_fail_closed(self):
        for data in (dict(self.data, other="unknown"),
                     dict(self.data, schema_version="wrong"),
                     dict(self.data, state="CLEAN"),
                     dict(self.data, candidates=self.data["candidates"] * (MAX_DISCOVERY_ROWS + 1))):
            with self.subTest(data=str(data)[:100]), self.assertRaises(DetectorInputError):
                self.convert(data)
        for raw in (b" " * (MAX_DISCOVERY_BYTES + 1),
                    b'{"schema_version":"magi-source-candidates/1","state":"COMPLETED","state":"FAILED","candidates":[]}'):
            with self.assertRaises(DetectorInputError):
                import_source_review(raw, self.scope, KEY, **OPTIONS)

    def test_cli_import_and_request_export(self):
        directory = self.root / "requests"
        code, output, err = self.invoke([
            "scan-import", "--tool", "source-review", "--input", str(EXAMPLE / "candidates.json"),
            "--scope", str(EXAMPLE / "scope.json"), "--engine-version", OPTIONS["engine_version"],
            "--rules-version", OPTIONS["rules_version"], "--observed-at", OPTIONS["observed_at"],
            "--round-id", "round-1", "--requests-dir", str(directory),
        ])
        self.assertEqual(code, 0, err)
        candidate = json.loads(output)["candidates"][0]["candidate_id"]
        self.assertTrue((directory / (candidate + ".json")).is_file())

    def test_sealed_assessment_requires_three_independent_verdict_files(self):
        bundle, code, manifest = self.prepare()
        self.assertEqual(code, 0)
        candidate = manifest["requests"][0]["candidate_id"]
        request = json.loads((bundle / "requests" / (candidate + ".json")).read_text())
        initial = collect_assessment(bundle, KEY)
        self.assertEqual(initial["counts"]["participant_states"]["UNAVAILABLE"], 3)
        self.assertEqual(initial["findings"][0]["status"], "INCONCLUSIVE")
        self.assertEqual(initial["findings"][0]["votes"]["vulnerable"], 0)
        for role in ParticipantRole:
            value = {
                "schema_version": "magi-participant-verdict/1", "scope_id": request["scope_id"],
                "candidate_id": candidate, "round_id": "round-1", "role": role.value,
                "run_id": "separate-" + role.value, "verdict": "VULNERABLE",
                "rationale": "synthetic opinion", "evidence_ids": [request["observations"][0]["evidence_id"]],
                "checks_attempted": [], "limitations": ["no independently verified source"],
            }
            (bundle / "verdicts" / role.value / (candidate + ".json")).write_text(json.dumps(value))
        result = collect_assessment(bundle, KEY)
        self.assertEqual(result["findings"][0]["status"], "POTENTIAL")
        self.assertEqual(result["findings"][0]["votes"]["vulnerable"], 3)
        self.assertEqual(result["findings"][0]["evidence_validation"], "UNVALIDATED")
        self.assertFalse(result["findings"][0]["coverage_complete"])
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter",
                   side_effect=AssertionError("hosted client constructed")):
            code, output, err = self.invoke([
                "assessment-run", "--run-dir", str(bundle), "--all-candidates",
                "--client", "codex", "--auditor", "claude", "--max-sessions", "3", "--dry-run",
            ])
        self.assertEqual(code, 0, err)
        self.assertIn(candidate, output)

    def test_retest_comparison_marks_partial_as_unavailable(self):
        first, _, _ = self.prepare()
        partial = self.root / "partial.json"
        partial.write_text(json.dumps(dict(self.data, state="PARTIAL", candidates=[])))
        second, code, _ = self.prepare("round-2", input_path=partial, observed="2026-01-02T00:00:00Z")
        self.assertEqual(code, 3)
        paths = []
        for bundle in (first, second):
            path = self.root / (bundle.name + ".json")
            path.write_text(json.dumps(collect_assessment(bundle, KEY)))
            paths.append(path)
        result = compare_assessments(*paths, KEY)
        self.assertEqual(result["findings"][0]["change"], "COMPARISON_UNAVAILABLE")

    def test_multi_detector_plan_can_include_ai_source_without_cwe_merging(self):
        plan = json.loads((EXAMPLES / "assessment-plan.json").read_text())
        semgrep = plan["sources"][1]
        for field in ("input", "scope"):
            semgrep[field] = str(EXAMPLES / semgrep[field])
        plan["sources"] = [semgrep, {
            "source_id": "ai-source", "tool": "source-review",
            "input": str(EXAMPLE / "candidates.json"), "scope": str(EXAMPLE / "scope.json"),
            **OPTIONS,
        }]
        path = self.root / "plan.json"
        path.write_text(json.dumps(plan))
        bundle = self.root / "mixed"
        code, output, err = self.invoke(["assessment-prepare", "--plan", str(path), "--output-dir", str(bundle)])
        self.assertEqual(code, 0, err)
        manifest = json.loads(output)
        self.assertEqual(len(manifest["sources"]), 2)
        self.assertTrue(any(r["candidate_id"].startswith("source-review-") for r in manifest["requests"]))
        self.assertTrue(any(r["candidate_id"].startswith("semgrep-") for r in manifest["requests"]))
        self.assertEqual(len(load_prepared_assessment(bundle, KEY).requests), len(manifest["requests"]))
