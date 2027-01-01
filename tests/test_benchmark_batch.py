"""End-to-end hosted benchmark orchestration with synthetic adapter responses."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.benchmark_batch import plan_benchmark_batch, run_benchmark_batch
from magi_sec.adapters.benchmark_workspace import (
    _seal, _sha, load_prepared_benchmark, prepare_benchmark,
)
from magi_sec.adapters.hosted_batch import HostedBatch, plan_selection
from magi_sec.adapters.local_fixtures import CASES, FIXTURE_SCOPE, execute_fixture
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig, SessionResult
from magi_sec.domain.models import AssessmentState, EvidenceValidation, ParticipantRole
from magi_sec.cli import main

KEY = bytes(range(32))


class SyntheticClient:
    """Test double reads only the visible observation, never the label registry."""

    def __init__(self, client, behavior=None):
        self.client = client
        self.behavior = behavior
        self.calls = []

    def run(self, request, role, run_id, config):
        self.calls.append((request, role, run_id, config))
        observation = next(item.reference for item in request.observations if item.evidence_id == "fixture-observation")
        positive = "permitted-with-marker" in observation or "no-store-absent" in observation
        data = {
            "schema_version": "magi-participant-verdict/1",
            "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
            "round_id": request.round_id, "role": role.value, "run_id": run_id,
            "verdict": "VULNERABLE" if positive else "NOT_DETECTED",
            "evidence_ids": ["fixture-observation"], "rationale": "PRIVATE-SYNTHETIC-RATIONALE",
            "checks_attempted": [], "limitations": ["PRIVATE-SYNTHETIC-LIMITATION"],
            "provider": "FORGED-PROVIDER", "model_version": "FORGED-MODEL",
        }
        change = self.behavior(request, role, run_id, config, data) if self.behavior else None
        if isinstance(change, SessionResult):
            return change
        if change is not None:
            data.update(change)
        return SessionResult(AssessmentState.COMPLETED, "synthetic-version", json.dumps(data).encode())


class BenchmarkBatchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.bundle = Path(directory.name) / "benchmark"
        self.manifest = prepare_benchmark(self.bundle, KEY, "hosted-test")
        self.cli = ["benchmark-run", "--run-dir", str(self.bundle)]
        self.clients = {client: SyntheticClient(client) for client in Client}

    def invoke(self, args):
        out, err = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            with redirect_stdout(out), redirect_stderr(err):
                code = main(self.cli + args)
        value = out.getvalue()
        return code, json.loads(value) if value.startswith("{") else value, err.getvalue()

    def factory(self):
        return patch("magi_sec.adapters.benchmark_batch.LocalCLIAdapter",
                     side_effect=lambda client, **kwargs: self.clients[client])

    def test_preview_full_corpus_and_default_budget_without_clients(self):
        with self.factory() as factory:
            code, plan, _ = self.invoke(["--all-candidates", "--dry-run", "--auditor", "claude"])
        self.assertEqual(code, 0)
        self.assertEqual(plan["planned_sessions"], 36)
        self.assertEqual(plan["max_sessions"], 36)
        self.assertEqual(plan["valid_fixture_oracles"], 12)
        self.assertEqual(plan["roles"]["MAGI-03"]["client"], "claude")
        self.assertEqual(plan["manifest_hmac_sha256"], self.manifest["manifest_hmac_sha256"])
        self.assertNotIn("POLICY_VIOLATION", json.dumps(plan))
        self.assertFalse(plan["billing_limit_enforced"])
        factory.assert_not_called()

    def test_no_consent_rejects_before_workspace_or_adapter_access(self):
        with self.factory() as factory, patch("magi_sec.commands.benchmark.load_prepared_benchmark") as load:
            code, out, _ = self.invoke(["--all-candidates"])
        self.assertEqual((code, out), (2, ""))
        factory.assert_not_called()
        load.assert_not_called()

    def test_invalid_selection_and_budget_rejected_before_launch(self):
        invalid = [
            ["--all-candidates", "--max-sessions", "35"],
            ["--all-candidates", "--max-sessions", "301"],
            ["--all-candidates", "--max-seconds", "0"],
            ["--all-candidates", "--max-seconds", "3601"],
            ["--candidate", "unknown"],
            ["--candidate", "api-01", "--candidate", "api-01"],
            ["--candidate", "api-01", "--codex-model=--bad"],
        ]
        with self.factory() as factory:
            for options in invalid:
                with self.subTest(options=options):
                    self.assertEqual(self.invoke(options + ["--allow-provider-transfer"])[0], 2)
        factory.assert_not_called()

    def test_all_mixed_hosted_sessions_and_no_trusted_evidence_in_requests(self):
        with self.factory() as factory:
            code, report, _ = self.invoke(["--all-candidates", "--auditor", "claude",
                                           "--claude-model", "sonnet", "--allow-provider-transfer"])
        self.assertEqual(code, 0)
        self.assertEqual(len(self.clients[Client.CODEX].calls), 24)
        self.assertEqual(len(self.clients[Client.CLAUDE].calls), 12)
        calls = self.clients[Client.CODEX].calls + self.clients[Client.CLAUDE].calls
        self.assertEqual(len({c[2] for c in calls}), 36)
        for request, _, _, _ in calls:
            self.assertEqual(request.candidate.scope_id, FIXTURE_SCOPE)
            self.assertEqual({e.evidence_id for e in request.observations}, {"fixture-policy", "fixture-observation"})
            self.assertTrue(all(e.validation is EvidenceValidation.UNVALIDATED for e in request.observations))
        self.assertEqual(report["review_mode"], "hosted_cli")
        self.assertEqual(report["execution"]["dispatched_sessions"], 36)
        self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 6)
        self.assertEqual(report["counts"]["finding_statuses"]["NOT_DETECTED"], 6)
        self.assertEqual(report["counts"]["valid_oracles"], 12)
        self.assertEqual(report["metrics"]["initial_majority"]["true_positive"], 6)
        self.assertEqual(report["metrics"]["evidence_aware_consensus"]["true_negative"], 6)
        self.assertEqual(report["role_metrics"]["MAGI-03"]["precision"], 1)
        self.assertEqual(report["session_isolation"], "not_attested")
        self.assertEqual(report["production_coverage"], "NOT_ATTESTED")
        self.assertEqual(report["findings"][0]["execution"]["sessions"][2]["requested_model"], "sonnet")
        self.assertEqual(len({call.kwargs["deadline"] for call in factory.call_args_list}), 1)
        self.assertTrue(all(f["participants"][0]["response_hmac_sha256"] is None for f in report["findings"]))
        rendered = json.dumps(report)
        for forbidden in ("PRIVATE-", "FORGED-", KEY.hex(), calls[0][2]):
            self.assertNotIn(forbidden, rendered)

    def test_wrong_majority_conflict_and_role_metrics_are_separate(self):
        def invert(request, role, run_id, config, data):
            return {"verdict": "VULNERABLE" if data["verdict"] == "NOT_DETECTED" else "NOT_DETECTED"}
        self.clients[Client.CODEX].behavior = invert
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--auditor", "claude", "--allow-provider-transfer"])
        self.assertEqual(code, 0)
        raw, verified = report["metrics"]["initial_majority"], report["metrics"]["evidence_aware_consensus"]
        self.assertEqual((raw["false_positive"], raw["false_negative"]), (6, 6))
        self.assertEqual((verified["false_positive"], verified["false_negative"]), (0, 0))
        self.assertEqual((verified["unresolved_positive"], verified["unresolved_negative"]), (6, 6))
        self.assertEqual(report["role_metrics"]["MAGI-01"]["false_positive"], 6)
        self.assertEqual(report["role_metrics"]["MAGI-03"]["true_positive"], 6)
        self.assertTrue(all(f["reason"] == "CONTRADICTORY_EVIDENCE" for f in report["findings"]))

    def test_selection_keeps_unselected_unresolved_and_manual_files_untouched(self):
        manual = self.bundle / "verdicts" / "MAGI-01" / "api-02.json"
        manual.write_bytes(b"PRIVATE-MANUAL")
        before = {p.relative_to(self.bundle): p.read_bytes() for p in self.bundle.rglob("*") if p.is_file()}
        with self.factory() as factory, patch("magi_sec.adapters.benchmark_workspace._read_verdicts") as read:
            code, report, _ = self.invoke(["--candidate", "api-02", "--client", "claude",
                                           "--max-sessions", "3", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(factory.call_count, 1)
        read.assert_not_called()
        self.assertEqual(len(self.clients[Client.CLAUDE].calls), 3)
        self.assertEqual(report["execution"]["dispatched_sessions"], 3)
        self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 33)
        self.assertEqual(report["metrics"]["initial_majority"]["evaluated_cases"], 12)
        self.assertEqual(report["metrics"]["initial_majority"]["decision_coverage"], 1 / 12)
        self.assertEqual(report["metrics"]["evidence_aware_consensus"]["unresolved_positive"], 5)
        self.assertFalse(report["findings"][0]["execution"]["selected"])
        self.assertFalse(report["execution"]["manual_verdicts_used"])
        after = {p.relative_to(self.bundle): p.read_bytes() for p in self.bundle.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_provider_failure_does_not_prevent_other_roles(self):
        self.clients[Client.CLAUDE].behavior = lambda *args: SessionResult(
            AssessmentState.AUTH_FAILED, diagnostic="credential_missing")
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--auditor", "claude", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["counts"]["participant_states"]["AUTH_FAILED"], 12)
        self.assertEqual(report["counts"]["participant_states"]["COMPLETED"], 24)
        self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 6)
        self.assertEqual(report["role_metrics"]["MAGI-03"]["decision_coverage"], 0)

    def test_abstention_never_counts_as_negative(self):
        self.clients[Client.CODEX].behavior = lambda *args: {"verdict": "ABSTAIN"}
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 0)
        self.assertEqual(report["counts"]["abstaining_participants"], 36)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 12)
        self.assertIsNone(report["metrics"]["initial_majority"]["precision"])
        self.assertEqual(report["role_metrics"]["MAGI-01"]["unresolved_negative"], 6)

    def test_forged_validation_and_run_identity_are_invalid(self):
        def forge(request, role, run_id, config, data):
            if role is ParticipantRole.ANALYZER:
                return {"evidence_ids": ["fixture-verified-behavior"]}
            if role is ParticipantRole.VERIFIER:
                return {"validation": "VALIDATED"}
            return {"run_id": "wrong-run-id"}
        self.clients[Client.CODEX].behavior = forge
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["counts"]["participant_states"]["INVALID"], 36)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 12)

    def test_tampered_unselected_request_fails_before_any_session(self):
        path = self.bundle / "requests" / "api-12.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.factory() as factory:
            code, out, _ = self.invoke(["--candidate", "api-01", "--allow-provider-transfer"])
        self.assertEqual((code, out), (2, ""))
        factory.assert_not_called()

    def test_resealed_unselected_request_with_arbitrary_observation_is_rejected(self):
        path = self.bundle / "requests" / "api-12.json"
        raw = json.loads(path.read_text())
        raw["observations"][0]["reference"] = "PRIVATE-UNAPPROVED-CONTENT"
        changed = json.dumps(raw).encode()
        path.write_bytes(changed)
        manifest_path = self.bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest.pop("manifest_hmac_sha256")
        manifest["requests"][-1]["request_sha256"] = _sha(changed)
        manifest["manifest_hmac_sha256"] = _seal(KEY, manifest)
        manifest_path.write_text(json.dumps(manifest))
        with self.factory() as factory:
            code, out, err = self.invoke(["--candidate", "api-01", "--allow-provider-transfer"])
        self.assertEqual((code, out), (2, ""))
        self.assertNotIn("PRIVATE-UNAPPROVED", err)
        factory.assert_not_called()

    def test_changed_oracle_unselected_fails_before_hosted_launch(self):
        def drift(case):
            if case.case_id == "api-12":
                return execute_fixture(replace(case, omitted=None))
            return execute_fixture(case)
        with self.factory() as factory, patch(
            "magi_sec.adapters.benchmark_workspace.execute_fixture", side_effect=drift
        ):
            code, out, _ = self.invoke(["--candidate", "api-01", "--allow-provider-transfer"])
        self.assertEqual((code, out), (2, ""))
        factory.assert_not_called()

    def test_cancel_stops_remaining_selected_cases(self):
        def cancel(*args):
            if len(self.clients[Client.CODEX].calls) == 2:
                raise KeyboardInterrupt
        self.clients[Client.CODEX].behavior = cancel
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 130)
        self.assertEqual(report["execution"]["stop_reason"], "CANCELLED")
        self.assertEqual(report["execution"]["dispatched_sessions"], 2)
        self.assertEqual(report["counts"]["participant_states"]["CANCELLED"], 35)
        self.assertEqual(report["counts"]["valid_oracles"], 12)

    def test_deadline_stops_later_roles_and_cases(self):
        clock = [100.0]
        def advance(*args):
            clock[0] += 2
        self.clients[Client.CODEX].behavior = advance
        with self.factory(), patch("magi_sec.adapters.hosted_batch.time.monotonic", side_effect=lambda: clock[0]):
            code, report, _ = self.invoke(["--all-candidates", "--max-seconds", "1", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["execution"]["stop_reason"], "DEADLINE")
        self.assertEqual(report["execution"]["dispatched_sessions"], 1)
        self.assertEqual(report["counts"]["participant_states"]["TIMEOUT"], 35)

    def test_markdown_reports_roles_and_partial_selection(self):
        with self.factory():
            code, out, _ = self.invoke(["--candidate", "api-02", "--allow-provider-transfer", "--format", "markdown"])
        self.assertEqual(code, 3)
        self.assertIn("3/3 sessions dispatched", out)
        self.assertIn("Individual role metrics", out)
        self.assertIn("NOT_SELECTED", out)
        self.assertNotIn("PRIVATE-", out)

    def test_direct_run_without_consent_or_with_modified_prepared_object_rejects(self):
        prepared = load_prepared_benchmark(self.bundle, KEY, require_valid=True)
        plan = plan_benchmark_batch(prepared, candidate_ids=["api-01"], all_candidates=False,
                                    max_sessions=3, max_seconds=60, session_timeout=5)
        configs = {role: ParticipantConfig(Client.CODEX) for role in ParticipantRole}
        with self.factory() as factory:
            with self.assertRaises(DetectorInputError):
                run_benchmark_batch(prepared, KEY, plan, configs, {}, allow_provider_transfer=False)
            item = prepared.cases[0]
            changed = replace(item, request=replace(item.request, observations=()))
            modified = replace(prepared, cases=(changed, *prepared.cases[1:]))
            with self.assertRaises(DetectorInputError):
                run_benchmark_batch(modified, KEY, plan, configs, {}, allow_provider_transfer=True)
        factory.assert_not_called()

    def test_shared_runner_prevents_changed_or_repeated_request_dispatch(self):
        prepared = load_prepared_benchmark(self.bundle, KEY, require_valid=True)
        request = prepared.cases[0].request
        plan = plan_selection((request.candidate.candidate_id,), candidate_ids=None, all_candidates=True,
                              max_sessions=3, max_seconds=60, session_timeout=5)
        configs = {role: ParticipantConfig(Client.CODEX) for role in ParticipantRole}
        batch = HostedBatch((request,), plan, configs, {}, allow_provider_transfer=True,
                           adapter_factory=lambda client, **kwargs: self.clients[client])
        with self.assertRaises(DetectorInputError):
            batch.review(replace(request, observations=()))
        batch.review(request)
        with self.assertRaises(DetectorInputError):
            batch.review(request)
        self.assertEqual(len(self.clients[Client.CODEX].calls), 3)
