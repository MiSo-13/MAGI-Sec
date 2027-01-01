"""Offline enterprise policy gates, sealed metadata and expiring exceptions."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
import json
from unittest.mock import patch

from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest
from magi_sec.adapters.assessment_workspace import seal_assessment_report
from test_assessment_sarif import _SarifFixture, EXAMPLES, KEY
from test_assessment_batch import SyntheticClient


class AssessmentPolicyTests(_SarifFixture):
    def setUp(self):
        super().setUp()
        self.policy_path = self.root / "policy.json"
        self.output = self.root / "decision.json"
        self.policy = json.loads((EXAMPLES / "project-policy.json").read_bytes())

    def check(self, *, key=KEY.hex(), output=None):
        self.policy_path.write_text(json.dumps(self.policy))
        return self.invoke(["assessment-policy", "--report", str(self.report),
                            "--run-dir", str(self.bundle), "--policy", str(self.policy_path),
                            "--output", str(output or self.output)], key)

    def evaluate(self, expected):
        output = self.root / f"decision-{len(list(self.root.glob('decision-*')))}.json"
        code, out, err = self.check(output=output)
        self.assertEqual(code, expected, err)
        return json.loads(output.read_bytes()), json.loads(out)

    def relaxed(self):
        self.policy["max_status_counts"] = dict.fromkeys(("POTENTIAL", "INCONCLUSIVE", "UNVERIFIED"), 1000)
        self.policy["blocked_severities"] = {}

    def exception(self, finding, *, days=1, source_id=None):
        expiry = (datetime.now(UTC) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"candidate_id": finding["candidate_id"], "source_id": source_id or finding["source_id"],
                "reference": "SEC-123", "expires_at": expiry}

    def test_strict_gate_preserves_all_six_detectors_and_original_consensus(self):
        report = self.prepare(verdicts=True)
        original = self.report.read_bytes()
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client:
            decision, summary = self.evaluate(3)
            client.assert_not_called()
        self.assertEqual(summary["decision"], "POLICY_BLOCKED")
        self.assertEqual(decision["status_counts"], {"POTENTIAL": 8, "INCONCLUSIVE": 0, "UNVERIFIED": 0})
        reasons = {v["reason"] for v in decision["violations"]}
        self.assertEqual(reasons, {"STATUS_LIMIT_EXCEEDED", "REPORTED_SEVERITY_BLOCKED"})
        self.assertEqual({f["tool"] for f in decision["findings"]}, {s["tool"] for s in report["sources"]})
        self.assertEqual(decision["coverage"], "NOT_ATTESTED")
        self.assertFalse(decision["provenance_verified"])
        self.assertEqual(self.report.read_bytes(), original)
        seal = decision.pop("result_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, b"project-policy-result/1", canonical_json(decision)))
        for private in ("PRIVATE-RATIONALE", "PRIVATE-RUN", str(self.root), KEY.hex(), "authorization_ref"):
            self.assertNotIn(private, json.dumps(decision) + json.dumps(summary))

    def test_explicit_threshold_can_meet_policy_without_confirming_safety(self):
        self.prepare(verdicts=True)
        self.relaxed()
        decision, summary = self.evaluate(0)
        self.assertEqual(summary["decision"], "POLICY_MET")
        self.assertEqual(decision["violations"], [])
        self.assertTrue(all(f["status"] == "POTENTIAL" for f in decision["findings"]))
        self.policy["max_status_counts"]["POTENTIAL"] = 7
        decision, _ = self.evaluate(3)
        self.assertEqual(decision["violations"], [
            {"reason": "STATUS_LIMIT_EXCEEDED", "status": "POTENTIAL", "count": 8, "limit": 7}])

    def test_native_severity_is_per_tool_and_unknown_is_not_ignored(self):
        self.prepare(verdicts=True)
        self.relaxed()
        self.policy["blocked_severities"] = {"trivy": ["critical", "high"]}
        decision, _ = self.evaluate(3)
        by_id = {f["candidate_id"]: f for f in decision["findings"]}
        self.assertTrue(all(by_id[v["candidate_id"]]["tool"] == "trivy" for v in decision["violations"]))
        self.policy["blocked_severities"] = {"gitleaks": ["unknown"]}
        decision, _ = self.evaluate(3)
        for violation in decision["violations"]:
            self.assertTrue(by_id[violation["candidate_id"]]["tool"] == "gitleaks")
        self.assertTrue(all(f["severity_unknown"] for f in decision["findings"] if f["tool"] == "gitleaks"))

    def test_exception_exact_source_expiry_and_no_status_rewrite(self):
        record = self.prepare(verdicts=True)
        self.policy["exceptions"] = [self.exception(f) for f in record["findings"]]
        decision, _ = self.evaluate(0)
        self.assertEqual(decision["status_counts"]["POTENTIAL"], 8)
        self.assertEqual(decision["effective_status_counts"]["POTENTIAL"], 0)
        self.assertTrue(all(f["status"] == "POTENTIAL" and f["exception_state"] == "ACTIVE"
                            for f in decision["findings"]))
        finding = record["findings"][0]
        self.policy["exceptions"][0] = self.exception(finding, days=-1)
        decision, _ = self.evaluate(3)
        self.assertEqual(decision["effective_status_counts"]["POTENTIAL"], 1)
        self.assertIn("EXPIRED", {f["exception_state"] for f in decision["findings"]})
        self.policy["exceptions"][0] = self.exception(finding, source_id="wrong-source")
        decision, _ = self.evaluate(3)
        self.assertIn("SOURCE_MISMATCH", {f["exception_state"] for f in decision["findings"]})

    def test_exception_cannot_bypass_missing_review_or_interruption(self):
        record = self.prepare()
        self.policy["exceptions"] = [self.exception(f) for f in record["findings"]]
        decision, _ = self.evaluate(3)
        reasons = {v["reason"] for v in decision["violations"]}
        self.assertEqual(reasons, {"INCOMPLETE_REVIEW", "REPORT_WARNINGS"})
        record["execution"] = {"stop_reason": "CANCELLED"}
        self.report.write_text(json.dumps(seal_assessment_report(record, KEY)))
        decision, _ = self.evaluate(3)
        self.assertIn("ASSESSMENT_INTERRUPTED", {v["reason"] for v in decision["violations"]})

    def test_light_profile_cannot_pass_gate_with_unselected_candidates(self):
        self.prepare()
        self.relaxed()
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter",
                   side_effect=lambda client, **kwargs: SyntheticClient(client)):
            code, report, err = self.invoke(["assessment-run", "--run-dir", str(self.bundle),
                                             "--mode", "light", "--allow-provider-transfer"])
        self.assertEqual(code, 3, err)
        self.report.write_text(report)
        decision, _ = self.evaluate(3)
        self.assertIn("INCOMPLETE_REVIEW", {v["reason"] for v in decision["violations"]})

    def test_required_sources_and_context_pins_fail_closed(self):
        self.prepare(verdicts=True)
        self.relaxed()
        self.policy["required_sources"][0].update(
            scope_id="wrong-scope", engine_version="wrong-version", scope_hmac_sha256="0" * 64)
        self.policy["required_sources"][1]["tool"] = "checkov"
        self.policy["required_sources"][2]["source_id"] = "absent"
        decision, _ = self.evaluate(3)
        self.assertEqual({v["reason"] for v in decision["violations"]}, {
            "REQUIRED_SCOPE_MISMATCH", "REQUIRED_CONTEXT_MISMATCH:engine_version",
            "REQUIRED_CONTEXT_MISMATCH:scope_hmac_sha256", "REQUIRED_TOOL_MISMATCH", "REQUIRED_SOURCE_MISSING"})

    def test_failed_source_cannot_pass_with_zero_candidates(self):
        source = json.loads((EXAMPLES / "assessment-plan.json").read_bytes())["sources"][1]
        source["input"] = str(self.root / "missing.json")
        self.prepare([source])
        self.policy["required_sources"] = [self.policy["required_sources"][1]]
        self.relaxed()
        decision, _ = self.evaluate(3)
        self.assertEqual(decision["findings"], [])
        self.assertEqual({v["reason"] for v in decision["violations"]},
                         {"REPORT_WARNINGS", "REQUIRED_SOURCE_INCOMPLETE"})

    def test_freshness_uses_actual_observation_timestamp(self):
        self.prepare(verdicts=True)
        self.relaxed()
        self.policy["required_sources"][1]["max_age_hours"] = 24
        decision, _ = self.evaluate(3)
        self.assertIn("SOURCE_OBSERVATION_STALE", {v["reason"] for v in decision["violations"]})

    def test_tampered_inputs_and_resealed_mismatched_inventory_refused(self):
        report = self.prepare(verdicts=True)
        self.assertEqual(self.check(key=bytes(reversed(KEY)).hex())[0], 2)
        damaged = deepcopy(report)
        damaged["findings"][0]["status"] = "INCONCLUSIVE"
        self.report.write_text(json.dumps(damaged))
        self.assertEqual(self.check()[0], 2)
        damaged = deepcopy(report)
        damaged["findings"][0]["asset"] = "other-asset"
        self.report.write_text(json.dumps(seal_assessment_report(damaged, KEY)))
        self.assertEqual(self.check()[0], 2)
        damaged = deepcopy(report)
        damaged["findings"][0]["participants"][0]["verdict"] = "INVALID"
        self.report.write_text(json.dumps(seal_assessment_report(damaged, KEY)))
        self.assertEqual(self.check()[0], 2)
        self.report.write_text(json.dumps(report))
        source = self.bundle / "sources" / "http.json"
        source.write_bytes(source.read_bytes() + b" ")
        self.assertEqual(self.check()[0], 2)
        self.assertFalse(self.output.exists())

    def test_strict_parser_and_exclusive_output(self):
        self.prepare(verdicts=True)
        good = deepcopy(self.policy)
        for changes in (
            {"schema_version": "other"}, {"assessment_id": "different-project"}, {"required_sources": []},
            {"max_status_counts": {"POTENTIAL": True}}, {"max_status_counts": {"CONFIRMED": 1}},
            {"blocked_severities": {"semgrep": ["ERROR"]}}, {"exceptions": [
                {"candidate_id": "*", "source_id": "http", "expires_at": "2030-01-01T00:00:00Z", "reference": "SEC-1"}]},
            {"typo": True},
        ):
            with self.subTest(changes=changes):
                self.policy = good | changes
                self.assertEqual(self.check()[0], 2)
                self.assertFalse(self.output.exists())
        self.policy = good
        self.assertEqual(self.check()[0], 3)
        before = self.output.read_bytes()
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.check()[0], 2)
        self.assertEqual(self.output.read_bytes(), before)
