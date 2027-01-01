"""Offline work queues retain the three-role record without widening authority."""

import json
import unittest
from unittest.mock import patch

from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest
from magi_sec.adapters.assessment_workspace import seal_assessment_report
from magi_sec.application.handoff import action_guidance, review_priority
from test_assessment_sarif import _SarifFixture, KEY


class HandoffTests(_SarifFixture):
    def handoff(self, extra=(), *, output=None, key=KEY.hex()):
        return self.invoke(["assessment-handoff", "--report", str(self.report),
                            "--run-dir", str(self.bundle), "--output", str(output or self.output),
                            *extra], key)

    def test_private_queue_retains_votes_evidence_and_native_labels(self):
        report = self.prepare(verdicts=True)
        before = self.report.read_bytes()
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as adapter:
            code, out, err = self.handoff()
            adapter.assert_not_called()
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["candidate_count"], 8)
        self.assertEqual(summary["priority_counts"]["REVIEW_FIRST"], 8)
        self.assertEqual(self.report.read_bytes(), before)
        result = json.loads(self.output.read_bytes())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result["coverage"], "NOT_ATTESTED")
        self.assertFalse(result["remediation_verified"])
        self.assertFalse(result["priority_is_risk_score"])
        seal = result.pop("handoff_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, b"assessment-handoff/1", canonical_json(result)))
        original = {f["candidate_id"]: f for f in report["findings"]}
        for finding in result["findings"]:
            previous = original[finding["candidate_id"]]
            self.assertEqual(finding["votes"], previous["votes"])
            self.assertEqual(finding["votes"]["not_detected"], 1)
            self.assertEqual(finding["evidence_ids"], sorted(previous["evidence_ids"]))
            self.assertEqual(finding["status"], "POTENTIAL")
            self.assertEqual(finding["evidence_validation"], "UNVALIDATED")
            self.assertEqual(finding["pending_roles"], [])
            self.assertTrue(finding["conditional_remediation"].startswith("If"))
            self.assertNotIn("location", finding)
        for forbidden in ("PRIVATE-RATIONALE", "PRIVATE-RUN-", KEY.hex(), str(self.root)):
            self.assertNotIn(forbidden, self.output.read_text() + out + err)
        self.assertEqual(self.handoff()[0], 2)
        self.assertEqual(self.handoff(output=self.bundle / "handoff.json")[0], 2)

    def test_pending_roles_and_markdown(self):
        self.prepare()
        code, out, err = self.handoff()
        self.assertEqual(code, 3, err)
        result = json.loads(self.output.read_bytes())
        self.assertEqual(result["incomplete_roles"], 24)
        self.assertIn("INCOMPLETE_REVIEW", result["warning_codes"])
        for f in result["findings"]:
            self.assertEqual(len(f["pending_roles"]), 3)
            self.assertIn("COMPLETE_INDEPENDENT_ROLES", f["review_actions"])
            self.assertFalse(any(p["evidence_ids"] for p in f["participants"]))
        markdown = self.root / "handoff.md"
        code, _, err = self.handoff(["--format", "markdown"], output=markdown)
        self.assertEqual(code, 3, err)
        raw = markdown.read_text()
        self.assertIn("Human review required", raw)
        self.assertIn("INCOMPLETE_REVIEW", raw)
        self.assertIn("Pending roles:", raw)
        self.assertNotIn("PRIVATE-RATIONALE", raw)
        self.assertNotIn(str(self.root), raw)

    def test_invalid_seal_and_evidence_refs_fail_closed(self):
        report = self.prepare(verdicts=True)
        self.assertEqual(self.handoff(key=bytes(32).hex())[0], 2)
        self.assertEqual(self.handoff(["--include-source-locations"])[0], 2)
        report["findings"][0]["evidence_ids"] = ["not-an-observation"]
        self.report.write_text(json.dumps(report))
        self.assertEqual(self.handoff()[0], 2)
        self.report.write_text(json.dumps(seal_assessment_report(report, KEY)))
        self.assertEqual(self.handoff()[0], 2)
        self.assertFalse(self.output.exists())

    def test_failed_source_empty_inventory_not_coverage(self):
        sources = [{"source_id": "missing", "tool": "semgrep", "input": "missing.json",
                    "scope": "scanner-import/semgrep-scope.json", "engine_version": "test",
                    "rules_version": "test", "observed_at": "2026-01-01T00:00:00Z"}]
        self.prepare(sources=sources)
        code, out, err = self.handoff()
        self.assertEqual(code, 3, err)
        result = json.loads(self.output.read_bytes())
        self.assertIn("NO_CANDIDATES_NOT_COVERAGE", result["warning_codes"])
        self.assertIn("INCOMPLETE_SOURCE_IMPORT", result["warning_codes"])
        self.assertEqual(result["sources"][0]["state"], "FAILED")
        self.assertEqual(result["coverage"], "NOT_ATTESTED")


class GuidanceTests(unittest.TestCase):
    def test_queue_not_a_risk_score(self):
        self.assertEqual(review_priority("POTENTIAL", ("low",), False)[0], "REVIEW_FIRST")
        self.assertEqual(review_priority("INCONCLUSIVE", ("error",), False)[0], "REVIEW_FIRST")
        self.assertEqual(review_priority("UNVERIFIED", ("low",), True)[0], "REVIEW_NEXT")
        self.assertEqual(review_priority("INCONCLUSIVE", ("unknown",), False)[0], "REVIEW_NEXT")
        self.assertEqual(review_priority("INCONCLUSIVE", ("low",), False)[0], "ROUTINE_REVIEW")

    def test_guidance_uses_only_declared_source_cwe(self):
        self.assertEqual(action_guidance("source-review", "source-review:CWE-862")["guidance_basis"], "DECLARED_CWE")
        self.assertEqual(action_guidance("source-review", "source-review:CWE-999")["guidance_basis"], "DETECTOR_TYPE")
        self.assertEqual(action_guidance("semgrep", "semgrep:CWE-862")["guidance_basis"], "DETECTOR_TYPE")
