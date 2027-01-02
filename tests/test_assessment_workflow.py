"""Integrated offline entry point: no actual scanner or provider invocation."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_workspace import seal_assessment_report
from magi_sec.application.execution import SessionResult
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState, ParticipantRole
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

    def test_mixed_plan_and_workload_agree_across_start_preview_and_mocked_run(self):
        options = ["--mode", "light", "--client", "codex", "--auditor", "claude"]
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter",
                   side_effect=lambda client, **kwargs: SyntheticClient(client)) as factory:
            code, started, err = self.invoke(self.start + options)
            self.assertEqual(code, 0, err)
            code, preview, err = self.invoke(self.run + options + ["--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(started["preview"], preview)
            factory.assert_not_called()

            code, report, err = self.invoke(self.run + options + ["--allow-provider-transfer"])
            self.assertEqual(code, 3, err)  # Light leaves five candidates unreviewed.
            execution = report["execution"]
            for name, value in preview.items():
                if name != "prompt_workload":
                    self.assertEqual(execution[name], value, name)
            workload = execution["prompt_workload"]
            self.assertEqual(workload["planned"], preview["prompt_workload"]["planned"])
            self.assertEqual(workload["dispatched_attempts"], workload["planned"])
            self.assertEqual(workload["planned"]["by_client"]["codex"]["role_sessions"], 6)
            self.assertEqual(workload["planned"]["by_client"]["claude"]["role_sessions"], 3)
            self.assertEqual(execution["dispatched_sessions"], 9)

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
            hosted = status["hosted_review"]
            self.assertEqual(hosted["selected_completed_candidates"], 3)
            self.assertEqual(hosted["selected_incomplete_candidates"], 0)
            self.assertEqual(hosted["unselected_candidates"], 5)
            self.assertEqual(hosted["selected_incomplete_roles"], 0)
            self.assertEqual(hosted["next_action"], "REVIEW_UNSELECTED_COVERAGE_SEPARATELY")
            self.assertTrue(all(row["selection"] == "NOT_SELECTED" for row in status["pending_candidates"]))
            self.assertTrue(all(row["next_action"] == "REVIEW_SCOPE_BEFORE_NEW_SELECTION"
                                for row in status["pending_candidates"]))
            self.assertEqual(self.invoke(self.status)[1]["completed_candidate_reviews"], 0)
            self.assertEqual(json.loads(saved.read_bytes()), report)
            report["findings"][0]["status"] = "CONFIRMED"
            saved.write_text(json.dumps(report))
            self.assertEqual(self.invoke(self.status + ["--report", str(saved)])[0], 2)
            client.assert_not_called()
            process.assert_not_called()


    def _failed_hosted_report(self, *, checkpoint=False, cancelled=False):
        self.assertEqual(self.invoke(self.start)[0], 0)
        ident = self.manifest()["requests"][0]["candidate_id"]
        options = ["--candidate", ident, "--max-sessions", "3", "--allow-provider-transfer"]
        if checkpoint:
            options += ["--checkpoint-dir", str(self.root / "checkpoint")]
        def behavior(request, role, run_id, config):
            if role is ParticipantRole.ANALYZER:
                state = AssessmentState.CANCELLED if cancelled else AssessmentState.AUTH_FAILED
                return SessionResult(state, diagnostic="PRIVATE-UNTRUSTED-DIAGNOSTIC")
            return None
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter",
                   side_effect=lambda client, **kw: SyntheticClient(client, behavior)):
            code, report, err = self.invoke(self.run + options)
        self.assertEqual(code, 130 if cancelled else 3, err)
        return report

    def _inspect_saved(self, report):
        saved = self.root / "report.json"
        saved.write_text(json.dumps(report))
        with patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter") as client, \
                patch("subprocess.Popen") as process:
            result = self.invoke(self.status + ["--report", str(saved)])
            client.assert_not_called()
            process.assert_not_called()
        return result

    def test_failed_selected_role_is_separate_from_unselected_candidates(self):
        report = self._failed_hosted_report()
        code, status, err = self._inspect_saved(report)
        self.assertEqual(code, 3, err)
        hosted = status["hosted_review"]
        self.assertEqual(hosted["selected_candidates"], 1)
        self.assertEqual(hosted["selected_incomplete_candidates"], 1)
        self.assertEqual(hosted["unselected_candidates"], 7)
        self.assertEqual(hosted["selected_incomplete_roles"], 1)
        self.assertEqual(hosted["dispatched_incomplete_roles"], 1)
        self.assertEqual(hosted["undispatched_incomplete_roles"], 0)
        self.assertEqual(hosted["checkpoint_state"], "NOT_RECORDED")
        self.assertEqual(hosted["next_action"], "REVIEW_FAILURES_BEFORE_NEW_INDEPENDENT_ROUND")
        self.assertFalse(hosted["resume_authorized"])
        selected, = [row for row in status["pending_candidates"] if row["selection"] == "SELECTED"]
        self.assertEqual(selected["incomplete_roles"], [
            {"role": "MAGI-01", "state": "AUTH_FAILED", "adapter_dispatched": True,
             "next_action": "CHECK_PROVIDER_CONFIGURATION"}
        ])
        self.assertNotIn("PRIVATE-", json.dumps(status))

    def test_cancelled_roles_distinguish_actual_dispatch_from_unlaunched_roles(self):
        report = self._failed_hosted_report(checkpoint=True, cancelled=True)
        code, status, err = self._inspect_saved(report)
        self.assertEqual(code, 3, err)
        hosted = status["hosted_review"]
        self.assertEqual(hosted["dispatched_sessions"], 1)
        self.assertEqual(hosted["dispatched_incomplete_roles"], 1)
        self.assertEqual(hosted["undispatched_incomplete_roles"], 2)
        self.assertEqual(hosted["checkpoint_state"], "REPORT_SNAPSHOT_ONLY")
        self.assertEqual(hosted["next_action"], "INSPECT_CURRENT_CHECKPOINT_DRY_RUN")
        self.assertFalse(hosted["resume_authorized"])
        selected, = [row for row in status["pending_candidates"] if row["selection"] == "SELECTED"]
        roles = {row["role"]: row for row in selected["incomplete_roles"]}
        self.assertTrue(roles["MAGI-01"]["adapter_dispatched"])
        for name in ("MAGI-02", "MAGI-03"):
            self.assertFalse(roles[name]["adapter_dispatched"])
            self.assertEqual(roles[name]["next_action"], "REVIEW_BATCH_INTERRUPTION")
        # Historical inspection does not demand access to mutable checkpoint state.
        (self.root / "checkpoint" / "state.json").unlink()
        self.assertEqual(self._inspect_saved(report)[1]["hosted_review"], hosted)

    def test_inconsistent_resealed_hosted_inventory_fails_closed(self):
        report = self._failed_hosted_report()
        for change in ("selection", "session_state", "dispatch_count", "duplicate_role", "unexpected_reuse"):
            with self.subTest(change=change):
                forged = deepcopy(report)
                chosen = next(f for f in forged["findings"] if f["execution"]["selected"])
                if change == "selection":
                    chosen["execution"]["selected"] = False
                elif change == "session_state":
                    chosen["execution"]["sessions"][0]["state"] = "COMPLETED"
                elif change == "dispatch_count":
                    forged["execution"]["dispatched_sessions"] = 0
                elif change == "duplicate_role":
                    chosen["execution"]["sessions"][1]["role"] = "MAGI-01"
                elif change == "unexpected_reuse":
                    chosen["execution"]["sessions"][1]["reused"] = True
                code, out, err = self._inspect_saved(seal_assessment_report(forged, KEY))
                self.assertEqual(code, 2, err)
                self.assertEqual(out, "")
                self.assertIn("invalid hosted assessment recovery inventory", err)
