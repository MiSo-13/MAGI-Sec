"""Offline multi-detector workspace, integrity, budget and collection tests."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import json
import os
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_workspace import (
    AssessmentLimitError, collect_assessment, prepare_assessment, render_assessment_markdown,
)
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.review import ReviewInputError, parse_request
from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PLAN = EXAMPLES / "assessment-plan.json"
KEY = bytes(range(32))


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / "run"
        self.plan = json.loads(PLAN.read_text())
        # Copy plan to temp, but explicitly authorize existing fixture paths.
        for source in self.plan["sources"]:
            for name in ("input", "scope"):
                source[name] = str(EXAMPLES / source[name])
            if "advisory" in source:
                source["advisory"]["input"] = str(EXAMPLES / source["advisory"]["input"])

    def prepare(self, plan=None, destination=None, key=KEY):
        path = self.root / "plan.json"
        path.write_text(json.dumps(self.plan if plan is None else plan))
        return prepare_assessment(path, destination or self.bundle, key)

    def verdict(self, candidate_id, role, verdict="VULNERABLE", **fields):
        path = self.bundle / "requests" / f"{candidate_id}.json"
        request = json.loads(path.read_text())
        value = {
            "schema_version": "magi-participant-verdict/1",
            "scope_id": request["scope_id"], "candidate_id": candidate_id,
            "round_id": request["round_id"], "role": role.value,
            "run_id": f"synthetic-{role.value}-{candidate_id[:12]}",
            "verdict": verdict, "rationale": "PRIVATE-SYNTHETIC-RATIONALE",
            "evidence_ids": [item["evidence_id"] for item in request["observations"]],
            "checks_attempted": ["PRIVATE-SYNTHETIC-CHECK"],
            "limitations": ["not independently validated"],
            "provider": "PRIVATE-SYNTHETIC-PROVIDER",
        }
        value.update(fields)
        dest = self.bundle / "verdicts" / role.value / f"{candidate_id}.json"
        dest.write_text(json.dumps(value))
        return dest

    def test_sample_all_tools_and_osv(self):
        manifest = prepare_assessment(PLAN, self.bundle, KEY)
        self.assertEqual(len(manifest["sources"]), 6)
        self.assertEqual(len(manifest["requests"]), 8)
        self.assertFalse(manifest["has_warnings"])
        self.assertEqual(manifest["coverage"], "NOT_ATTESTED")
        self.assertFalse(manifest["provenance_verified"])
        self.assertEqual(len(list((self.bundle / "sources").glob("*.json"))), 6)
        self.assertTrue((self.bundle / "advisories/dependencies.json").is_file())
        trivy = next(s for s in manifest["sources"] if s["tool"] == "trivy")
        self.assertEqual(trivy["advisory_state"], "IMPORTED")
        self.assertEqual(trivy["advisory_counts"]["VERSION_MATCH"], 2)
        for entry in manifest["requests"]:
            raw = (self.bundle / "requests" / (entry["candidate_id"] + ".json")).read_bytes()
            request = parse_request(raw)
            self.assertEqual(request.candidate.scope_id, entry["scope_id"])
            if entry["source_id"] == "dependencies":
                self.assertEqual(len(request.observations), 2)
        self.assertNotIn("SYNTHETIC-RAW-REQUEST", json.dumps(manifest))
        self.assertNotIn("SYNTHETIC-NOT-A-CREDENTIAL", json.dumps(manifest))
        self.assertNotIn(str(EXAMPLES), json.dumps(manifest))

    def test_private_output_and_reproducibility(self):
        first = self.prepare()
        other = self.root / "other"
        second = self.prepare(destination=other)
        self.assertEqual(first, second)
        if os.name == "posix":
            self.assertEqual(self.bundle.stat().st_mode & 0o777, 0o700)
            self.assertEqual((self.bundle / "manifest.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.bundle / "manifest.json").read_bytes(), (other / "manifest.json").read_bytes())
        with self.assertRaises(DetectorInputError):
            self.prepare()
        self.assertEqual(first, json.loads((self.bundle / "manifest.json").read_text()))

    def test_missing_and_invalid_source_recovers(self):
        self.plan["sources"][0]["input"] = str(self.root / "missing.json")
        bad = self.root / "invalid.json"
        bad.write_text("PRIVATE-SYNTHETIC-BAD-INPUT")
        self.plan["sources"][1]["input"] = str(bad)
        manifest = self.prepare()
        self.assertTrue(manifest["has_warnings"])
        self.assertEqual([v["state"] for v in manifest["sources"][:2]], ["FAILED", "FAILED"])
        self.assertEqual(len(manifest["requests"]), 5)
        self.assertNotIn("PRIVATE-SYNTHETIC", json.dumps(manifest))
        report = collect_assessment(self.bundle, KEY)
        self.assertEqual(report["counts"]["sources_failed"], 2)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 5)

    def test_failed_advisory_preserves_trivy_requests(self):
        self.plan["sources"][2]["advisory"]["input"] = str(self.root / "missing.json")
        manifest = self.prepare()
        trivy = manifest["sources"][2]
        self.assertEqual(trivy["state"], "IMPORTED_WITH_WARNINGS")
        self.assertEqual(trivy["advisory_state"], "FAILED")
        self.assertEqual(trivy["candidate_count"], 2)
        for item in manifest["requests"]:
            if item["source_id"] == "dependencies":
                request = parse_request((self.bundle / "requests" / (item["candidate_id"] + ".json")).read_bytes())
                self.assertEqual(len(request.observations), 1)

    def test_stale_advisory_and_scanner_warning(self):
        self.plan["sources"][2]["advisory"]["evaluated_at"] = "2026-02-01T00:00:00Z"
        data = json.loads((EXAMPLES / "gitleaks-import/dir.json").read_text())
        data.append(dict(data[0], File="outside/file"))
        path = self.root / "gitleaks.json"
        path.write_text(json.dumps(data))
        self.plan["sources"][3]["input"] = str(path)
        manifest = self.prepare()
        self.assertTrue(manifest["has_warnings"])
        self.assertEqual(manifest["sources"][2]["advisory_state"], "IMPORTED_WITH_WARNINGS")
        self.assertEqual(manifest["sources"][3]["state"], "IMPORTED_WITH_WARNINGS")
        self.assertEqual(len(manifest["requests"]), 8)

    def test_unexpected_adapter_errors_are_isolated_without_raw_text(self):
        with patch("magi_sec.adapters.assessment_workspace.import_semgrep",
                   side_effect=RuntimeError("PRIVATE-EXCEPTION")), patch(
                   "magi_sec.adapters.assessment_workspace.compare_advisories",
                   side_effect=RuntimeError("PRIVATE-ADVISORY")):
            manifest = self.prepare()
        self.assertEqual(manifest["sources"][1]["reason"], "source_adapter_failure")
        self.assertEqual(manifest["sources"][2]["advisory_reason"], "advisory_adapter_failure")
        self.assertEqual(len(manifest["requests"]), 7)
        self.assertNotIn("PRIVATE-", json.dumps(manifest))
        self.assertTrue(manifest["has_warnings"])

    def test_budget_exceeded_no_bundle(self):
        self.plan["max_candidates"] = 1
        with self.assertRaises(AssessmentLimitError):
            self.prepare()
        self.assertFalse(self.bundle.exists())
        self.plan["max_candidates"] = 32
        with patch("magi_sec.adapters.assessment_workspace.MAX_TOTAL_INPUT", 10):
            with self.assertRaises(AssessmentLimitError):
                self.prepare()
        with patch("magi_sec.adapters.assessment_workspace.MAX_TOTAL_ARTIFACTS", 10):
            with self.assertRaises(AssessmentLimitError):
                self.prepare()
        self.assertFalse(self.bundle.exists())

    def test_duplicate_candidate_across_reports_rejected(self):
        copy = deepcopy(self.plan["sources"][0])
        copy["source_id"] = "same-again"
        self.plan["sources"].append(copy)
        with self.assertRaisesRegex(DetectorInputError, "duplicate candidate"):
            self.prepare()
        self.assertFalse(self.bundle.exists())

    def test_invalid_plan_options_and_labels_fail_before_output(self):
        variants = []
        for change in ({"source_id": "../escape"}, {"tool": "shell"}, {"gitleaks_mode": "dir"},
                       {"observed_at": None}, {"unknown": "argument"}, {"input": "../report.json"}):
            value = deepcopy(self.plan)
            value["sources"][0].update(change)
            variants.append(value)
        value = deepcopy(self.plan)
        value["sources"][1]["source_id"] = value["sources"][0]["source_id"].upper()
        variants.append(value)
        value = deepcopy(self.plan)
        del value["sources"][1]["observed_at"]
        variants.append(value)
        for limit in (0, 1001, True):
            variants.append(dict(self.plan, max_candidates=limit))
        for value in variants:
            with self.subTest(value=value["sources"][0]), self.assertRaises((DetectorInputError, ReviewInputError)):
                self.prepare(value)
            self.assertFalse(self.bundle.exists())

    def test_all_sources_failed_is_not_clean(self):
        self.plan["sources"] = [self.plan["sources"][0]]
        self.plan["sources"][0]["input"] = str(self.root / "missing.json")
        manifest = self.prepare()
        self.assertTrue(manifest["has_warnings"])
        report = collect_assessment(self.bundle, KEY)
        self.assertTrue(report["has_warnings"])
        self.assertEqual(report["counts"]["sources_failed"], 1)
        self.assertEqual(report["counts"]["candidates"], 0)
        self.assertEqual(report["coverage"], "NOT_ATTESTED")

    def test_missing_all_verdicts_never_votes(self):
        self.prepare()
        report = collect_assessment(self.bundle, KEY)
        self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 24)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 8)
        self.assertTrue(report["has_warnings"])
        self.assertEqual(report["session_isolation"], "not_attested")
        self.assertTrue(all(f["votes"]["vulnerable"] == 0 for f in report["findings"]))

    def test_majority_preserved_and_no_free_text_in_aggregate(self):
        manifest = self.prepare()
        first, second = [item["candidate_id"] for item in manifest["requests"][:2]]
        for role in ParticipantRole:
            self.verdict(first, role, "NOT_DETECTED" if role == ParticipantRole.AUDITOR else "VULNERABLE")
            self.verdict(second, role, "NOT_DETECTED")
        report = collect_assessment(self.bundle, KEY)
        findings = {item["candidate_id"]: item for item in report["findings"]}
        self.assertEqual(findings[first]["status"], "POTENTIAL")
        self.assertEqual(findings[first]["votes"]["vulnerable"], 2)
        self.assertEqual(findings[first]["participants"][2]["verdict"], "NOT_DETECTED")
        self.assertEqual(findings[second]["status"], "INCONCLUSIVE")
        self.assertFalse(findings[second]["coverage_complete"])
        self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 0)
        self.assertEqual(report["counts"]["finding_statuses"]["NOT_DETECTED"], 0)
        self.assertEqual(report["counts"]["participant_states"]["COMPLETED"], 6)
        self.assertNotIn("PRIVATE-SYNTHETIC", json.dumps(report))
        self.assertNotIn("synthetic-MAGI", json.dumps(report))
        self.assertNotIn(KEY.hex(), json.dumps(report))

    def test_all_participants_valid_report_exit_even_if_not_confirmed(self):
        manifest = self.prepare()
        for entry in manifest["requests"]:
            for role in ParticipantRole:
                self.verdict(entry["candidate_id"], role, "ABSTAIN")
        report = collect_assessment(self.bundle, KEY)
        self.assertFalse(report["has_warnings"])
        self.assertEqual(report["coverage"], "NOT_ATTESTED")
        self.assertEqual(report["counts"]["participant_states"]["COMPLETED"], 24)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 8)

    def test_invalid_wrong_identity_and_duplicate_runs(self):
        manifest = self.prepare()
        first, second = [item["candidate_id"] for item in manifest["requests"][:2]]
        self.verdict(first, ParticipantRole.ANALYZER, scope_id="wrong")
        self.verdict(first, ParticipantRole.VERIFIER, evidence_ids=["nonexistent"])
        self.verdict(first, ParticipantRole.AUDITOR).write_text("PRIVATE-MALFORMED")
        self.verdict(second, ParticipantRole.ANALYZER, run_id="same-run")
        self.verdict(second, ParticipantRole.VERIFIER, run_id="same-run")
        report = collect_assessment(self.bundle, KEY)
        self.assertEqual(report["counts"]["participant_states"]["INVALID"], 5)
        self.assertNotIn("PRIVATE-MALFORMED", json.dumps(report))

    def test_manifest_tampering_and_wrong_key(self):
        self.prepare()
        with self.assertRaisesRegex(DetectorInputError, "seal mismatch"):
            collect_assessment(self.bundle, b"x" * 32)
        path = self.bundle / "manifest.json"
        data = json.loads(path.read_text())
        data["requests"].pop()
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(DetectorInputError, "seal mismatch"):
            collect_assessment(self.bundle, KEY)

    def test_prepared_artifacts_tampering(self):
        manifest = self.prepare()
        entry = manifest["requests"][0]
        for path in (
            self.bundle / "requests" / (entry["candidate_id"] + ".json"),
            self.bundle / "sources/http.json",
            self.bundle / "advisories/dependencies.json",
        ):
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.subTest(path=path), self.assertRaisesRegex(DetectorInputError, "artifact changed"):
                collect_assessment(self.bundle, KEY)
            path.write_bytes(original)
        self.assertEqual(collect_assessment(self.bundle, KEY)["counts"]["candidates"], 8)

    def test_policy_version_change_rejected(self):
        self.prepare()
        with patch("magi_sec.adapters.assessment_workspace.POLICY_VERSION", "different"):
            with self.assertRaisesRegex(DetectorInputError, "policy version changed"):
                collect_assessment(self.bundle, KEY)

    def test_symlink_request_or_verdict_never_followed(self):
        manifest = self.prepare()
        candidate = manifest["requests"][0]["candidate_id"]
        path = self.bundle / "requests" / f"{candidate}.json"
        copy = self.root / "copied-request"
        copy.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(copy)
        with self.assertRaises(ReviewInputError):
            collect_assessment(self.bundle, KEY)
        path.unlink()
        path.write_bytes(copy.read_bytes())
        response = self.verdict(candidate, ParticipantRole.ANALYZER)
        target = self.root / "copied-verdict"
        target.write_bytes(response.read_bytes())
        response.unlink()
        response.symlink_to(target)
        report = collect_assessment(self.bundle, KEY)
        self.assertEqual(report["counts"]["participant_states"]["INVALID"], 1)

    def test_overlarge_verdict_is_invalid_and_budget_is_enforced(self):
        manifest = self.prepare()
        candidate = manifest["requests"][0]["candidate_id"]
        path = self.verdict(candidate, ParticipantRole.ANALYZER)
        path.write_bytes(b"x" * (64 * 1024 + 1))
        self.assertEqual(collect_assessment(self.bundle, KEY)["counts"]["participant_states"]["INVALID"], 1)
        with patch("magi_sec.adapters.assessment_workspace.MAX_TOTAL_INPUT", 10):
            with self.assertRaises(AssessmentLimitError):
                collect_assessment(self.bundle, KEY)

    def test_markdown_omits_raw_verdicts(self):
        manifest = self.prepare()
        self.verdict(manifest["requests"][0]["candidate_id"], ParticipantRole.ANALYZER)
        report = collect_assessment(self.bundle, KEY)
        text = render_assessment_markdown(report)
        self.assertIn("Coverage NOT_ATTESTED", text)
        self.assertIn("INCONCLUSIVE", text)
        self.assertIn("Participant results", text)
        self.assertNotIn("PRIVATE-SYNTHETIC", text)

    def test_cli_prepare_collect_markdown_and_error(self):
        def invoke(args):
            output, errors = StringIO(), StringIO()
            with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}):
                with redirect_stdout(output), redirect_stderr(errors):
                    code = main(args)
            return code, output.getvalue(), errors.getvalue()
        args = ["assessment-prepare", "--plan", str(PLAN), "--output-dir", str(self.bundle)]
        code, output, _ = invoke(args)
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(output)["requests"]), 8)
        code, output, _ = invoke(["assessment-collect", "--run-dir", str(self.bundle)])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(output)["counts"]["candidates"], 8)
        code, output, _ = invoke(["assessment-collect", "--run-dir", str(self.bundle), "--format", "markdown"])
        self.assertEqual(code, 3)
        self.assertIn("# MAGI assessment:", output)
        code, output, _ = invoke(args)
        self.assertEqual(code, 2)
        self.assertEqual(output, "")
