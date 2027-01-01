"""Integrated offline entry point: no actual scanner or provider invocation."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.cli import main
from magi_sec.domain.models import ParticipantRole
from test_assessment_batch import KEY, PLAN, SyntheticClient


class AssessmentWorkflowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "bundle"
        self.start = ["assessment-start", "--plan", str(PLAN), "--output-dir", str(self.bundle)]
        self.run = ["assessment-run", "--run-dir", str(self.bundle)]
        self.status = ["assessment-status", "--run-dir", str(self.bundle)]

    def invoke(self, args):
        output, error = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            with redirect_stdout(output), redirect_stderr(error):
                code = main(args)
        return code, json.loads(output.getvalue()) if output.getvalue().startswith("{") else output.getvalue(), error.getvalue()

    def manifest(self):
        return json.loads((self.bundle / "manifest.json").read_bytes())

    def test_start_preview_equals_existing_light_dry_run_without_execution(self):
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client, patch("subprocess.Popen") as process:
            code, started, err = self.invoke(self.start)
            self.assertEqual(code, 0, err)
            self.assertEqual(started["preview_state"], "READY")
            self.assertEqual(started["provider_sessions_started"], 0)
            self.assertEqual(started["next_action"], "REVIEW_PLAN_AND_OBTAIN_CONSENT")
            self.assertEqual(started["coverage"], "NOT_ATTESTED")
            self.assertEqual(started["candidate_count"], 8)
            self.assertEqual(started["preview"]["planned_sessions"], 9)
            self.assertEqual(started["preview"]["selected_candidates"], 3)
            self.assertEqual(started["preview"]["unselected_candidates"], 5)
            self.assertEqual(self.invoke(self.run + ["--mode", "light", "--dry-run"])[1], started["preview"])
            self.assertEqual(self.invoke(self.start)[0], 2)
            client.assert_not_called()
            process.assert_not_called()
        self.assertNotIn(str(self.root), json.dumps(started))
        self.assertNotIn(KEY.hex(), json.dumps(started))

    def test_single_detector_and_custom_profile(self):
        source = json.loads(PLAN.read_bytes())["sources"][1]
        args = ["assessment-start", "--tool", "semgrep", "--assessment-id", "personal",
                "--round-id", "round-1", "--output-dir", str(self.bundle)]
        for field in ("input", "scope", "engine_version", "rules_version", "observed_at"):
            value = str(PLAN.parent / source[field]) if field in ("input", "scope") else source[field]
            args += ["--" + field.replace("_", "-"), value]
        profile = str(PLAN.parent / "review-profile.json")
        code, started, err = self.invoke(args + ["--profile", profile])
        self.assertEqual(code, 0, err)
        self.assertEqual(started["preview"]["max_sessions"], 6)
        self.assertEqual(started["preview"]["max_seconds"], 180)
        self.assertEqual(started["preview"]["custom_profile"]["profile_id"], "personal-backend")
        self.assertEqual(self.invoke(self.run + ["--profile", profile, "--dry-run"])[1], started["preview"])
        self.assertEqual(len(started["sources"]), 1)

    def test_budget_block_preserves_workspace_for_new_selection(self):
        code, started, err = self.invoke(self.start + ["--mode", "deep", "--max-sessions", "3"])
        self.assertEqual(code, 3, err)
        self.assertEqual(started["preview_state"], "BLOCKED")
        self.assertIsNone(started["preview"])
        self.assertEqual(started["next_action"], "ADJUST_REVIEW_SELECTION")
        ident = self.manifest()["requests"][0]["candidate_id"]
        code, preview, err = self.invoke(self.run + ["--candidate", ident, "--max-sessions", "3", "--dry-run"])
        self.assertEqual(code, 0, err)
        self.assertEqual(preview["planned_sessions"], 3)

    def test_bad_settings_fail_before_workspace_creation(self):
        self.assertEqual(self.invoke(self.start + ["--max-sessions", "0"])[0], 2)
        self.assertFalse(self.bundle.exists())
        bad = self.root / "bad-profile.json"
        bad.write_text("{}")
        self.assertEqual(self.invoke(self.start + ["--profile", str(bad)])[0], 2)
        self.assertFalse(self.bundle.exists())
        with self.assertRaises(SystemExit) as ex:
            self.invoke(self.start + ["--allow-provider-transfer"])
        self.assertEqual(ex.exception.code, 2)
        self.assertFalse(self.bundle.exists())

    def plan_with_semgrep(self, raw):
        plan = json.loads(PLAN.read_bytes())
        source = plan["sources"][1]
        source["scope"] = str(PLAN.parent / source["scope"])
        source["input"] = str(self.root / "semgrep.json")
        if raw is not None:
            Path(source["input"]).write_text(raw)
        plan["sources"] = [source]
        path = self.root / "plan.json"
        path.write_text(json.dumps(plan))
        return ["assessment-start", "--plan", str(path), "--output-dir", str(self.bundle)]

    def test_missing_source_is_warning_not_empty_success(self):
        code, started, err = self.invoke(self.plan_with_semgrep(None))
        self.assertEqual(code, 3, err)
        self.assertTrue(started["source_warnings"])
        self.assertEqual(started["next_action"], "REVIEW_INPUT_WARNINGS")
        self.assertEqual(self.invoke(self.status)[0], 3)

    def test_empty_source_does_not_attest_coverage(self):
        code, started, err = self.invoke(self.plan_with_semgrep('{"results":[],"errors":[]}'))
        self.assertEqual(code, 0, err)
        self.assertEqual(started["candidate_count"], 0)
        self.assertEqual(started["next_action"], "INSPECT_OBSERVATION_COVERAGE")
        code, status, err = self.invoke(self.status)
        self.assertEqual(code, 0, err)
        self.assertEqual(status["next_action"], "INSPECT_OBSERVATION_COVERAGE")
        self.assertEqual(status["coverage"], "NOT_ATTESTED")

    def write_vote(self, ident, role):
        request = json.loads((self.bundle / "requests" / (ident + ".json")).read_bytes())
        vote = {"schema_version": "magi-participant-verdict/1", "scope_id": request["scope_id"],
                "candidate_id": ident, "round_id": request["round_id"], "role": role.value,
                "run_id": "PRIVATE-RUN-" + role.value, "verdict": "NOT_DETECTED" if role is ParticipantRole.AUDITOR else "VULNERABLE",
                "evidence_ids": [row["evidence_id"] for row in request["observations"]],
                "rationale": "PRIVATE-RATIONALE", "checks_attempted": [], "limitations": []}
        (self.bundle / "verdicts" / role.value / (ident + ".json")).write_text(json.dumps(vote))

    def test_manual_status_partial_and_complete(self):
        self.assertEqual(self.invoke(self.start)[0], 0)
        ids = [entry["candidate_id"] for entry in self.manifest()["requests"]]
        self.write_vote(ids[0], ParticipantRole.AUDITOR)
        code, status, err = self.invoke(self.status)
        self.assertEqual(code, 3, err)
        self.assertEqual(status["report_origin"], "MANUAL_WORKSPACE")
        self.assertEqual(status["participant_states"]["UNAVAILABLE"], 23)
        self.assertEqual(status["expected_participant_results"], 24)
        self.assertEqual(status["completed_candidate_reviews"], 0)
        self.assertEqual(status["next_action"], "REVIEW_PENDING_ROLES")
        self.assertEqual(len(status["pending_candidates"][0]["incomplete_roles"]), 2)
        self.assertNotIn("PRIVATE-", json.dumps(status))
        for ident in ids:
            for role in ParticipantRole:
                self.write_vote(ident, role)
        code, status, err = self.invoke(self.status)
        self.assertEqual(code, 0, err)
        self.assertEqual(status["completed_candidate_reviews"], 8)
        self.assertEqual(status["pending_candidates"], [])
        self.assertEqual(status["finding_statuses"], {"POTENTIAL": 8})
        self.assertEqual(status["next_action"], "INSPECT_REVIEW_RESULTS")

    def test_saved_report_status_is_separate_and_verified(self):
        self.assertEqual(self.invoke(self.start)[0], 0)
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter", side_effect=lambda client, **kwargs: SyntheticClient(client)):
            code, report, err = self.invoke(self.run + ["--mode", "light", "--allow-provider-transfer"])
        self.assertEqual(code, 3, err)
        saved = self.root / "report.json"
        saved.write_text(json.dumps(report))
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client, patch("subprocess.Popen") as process:
            code, status, err = self.invoke(self.status + ["--report", str(saved)])
            self.assertEqual(code, 3, err)
            self.assertEqual(status["report_origin"], "SAVED_REPORT")
            self.assertEqual(status["completed_candidate_reviews"], 3)
            self.assertEqual(status["incomplete_candidate_reviews"], 5)
            self.assertEqual(status["next_action"], "INSPECT_INCOMPLETE_REPORT")
            self.assertEqual(self.invoke(self.status)[1]["completed_candidate_reviews"], 0)
            self.assertEqual(json.loads(saved.read_bytes()), report)
            report["findings"][0]["status"] = "CONFIRMED"
            saved.write_text(json.dumps(report))
            self.assertEqual(self.invoke(self.status + ["--report", str(saved)])[0], 2)
            client.assert_not_called()
            process.assert_not_called()
