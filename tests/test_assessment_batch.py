"""Batch orchestration with synthetic requests and no real provider access."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_batch import plan_batch, run_batch
from magi_sec.adapters.assessment_workspace import load_prepared_assessment, prepare_assessment
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig, SessionResult
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState, ParticipantRole

PLAN = Path(__file__).resolve().parents[1] / "examples/assessment-plan.json"
KEY = bytes(range(32))


class SyntheticClient:
    def __init__(self, client, behavior=None):
        self.client = client
        self.behavior = behavior
        self.calls = []

    def run(self, request, role, run_id, config):
        self.calls.append((request, role, run_id, config))
        if self.behavior:
            response = self.behavior(request, role, run_id, config)
            if response is not None:
                return response
        raw = json.dumps({
            "schema_version": "magi-participant-verdict/1",
            "scope_id": request.candidate.scope_id,
            "candidate_id": request.candidate.candidate_id,
            "round_id": request.round_id,
            "role": role.value, "run_id": run_id,
            "verdict": "NOT_DETECTED" if role is ParticipantRole.AUDITOR else "VULNERABLE",
            "evidence_ids": [item.evidence_id for item in request.observations],
            "rationale": "PRIVATE-SYNTHETIC-RATIONALE",
            "checks_attempted": [], "limitations": ["PRIVATE-LIMITATION"],
            "provider": "FORGED-PROVIDER", "model_version": "FORGED-MODEL",
        }).encode()
        return SessionResult(AssessmentState.COMPLETED, "synthetic-client-version", raw)


class BatchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.bundle = Path(directory.name) / "bundle"
        manifest = prepare_assessment(PLAN, self.bundle, KEY)
        self.ids = [item["candidate_id"] for item in manifest["requests"]]
        self.cli = ["assessment-run", "--run-dir", str(self.bundle)]
        self.clients = {client: SyntheticClient(client) for client in Client}

    def invoke(self, args):
        output, error = StringIO(), StringIO()
        with patch.dict(os.environ, {"MAGI_EVIDENCE_HMAC_KEY": KEY.hex()}, clear=True):
            with redirect_stdout(output), redirect_stderr(error):
                code = main(self.cli + args)
        return code, json.loads(output.getvalue()) if output.getvalue().startswith("{") else output.getvalue(), error.getvalue()

    def factory(self):
        return patch("magi_sec.adapters.assessment_batch.LocalCLIAdapter",
                     side_effect=lambda client, **kwargs: self.clients[client])

    def test_preview_sealed_selection_without_client_construction(self):
        with self.factory() as factory:
            code, plan, _ = self.invoke(["--all-candidates", "--dry-run", "--auditor", "claude"])
        self.assertEqual(code, 0)
        self.assertEqual(plan["planned_sessions"], 24)
        self.assertEqual(plan["roles"]["MAGI-03"]["client"], "claude")
        self.assertFalse(plan["billing_limit_enforced"])
        factory.assert_not_called()

    def test_consent_required_before_client_construction(self):
        with self.factory() as factory:
            code, output, _ = self.invoke(["--all-candidates"])
        self.assertEqual((code, output), (2, ""))
        factory.assert_not_called()

    def test_invalid_budget_and_selection_fail_before_launch(self):
        options = [
            ["--all-candidates", "--max-sessions", "23"],
            ["--all-candidates", "--max-sessions", "301"],
            ["--all-candidates", "--max-seconds", "0"],
            ["--all-candidates", "--max-seconds", "3601"],
            ["--candidate", "unknown"],
            ["--candidate", self.ids[0], "--candidate", self.ids[0]],
            ["--candidate", self.ids[0], "--codex-model=--bad"],
        ]
        with self.factory() as factory:
            for args in options:
                with self.subTest(args=args):
                    self.assertEqual(self.invoke(args + ["--allow-provider-transfer"])[0], 2)
        factory.assert_not_called()

    def test_tampered_even_unselected_request_fails_before_launch(self):
        path = self.bundle / "requests" / f"{self.ids[-1]}.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.factory() as factory:
            code, output, _ = self.invoke(["--candidate", self.ids[0], "--allow-provider-transfer"])
        self.assertEqual((code, output), (2, ""))
        factory.assert_not_called()

    def test_mixed_batch_all_roles_and_private_output(self):
        with self.factory() as factory:
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer",
                                           "--auditor", "claude", "--claude-model", "sonnet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(self.clients[Client.CODEX].calls), 16)
        self.assertEqual(len(self.clients[Client.CLAUDE].calls), 8)
        calls = self.clients[Client.CODEX].calls + self.clients[Client.CLAUDE].calls
        self.assertEqual(len({call[2] for call in calls}), 24)
        self.assertEqual(report["execution"]["dispatched_sessions"], 24)
        self.assertEqual(report["counts"]["finding_statuses"]["POTENTIAL"], 8)
        self.assertEqual(report["counts"]["finding_statuses"]["CONFIRMED"], 0)
        self.assertEqual(report["session_isolation"], "not_attested")
        self.assertEqual(report["findings"][0]["execution"]["sessions"][2]["client"], "claude")
        self.assertEqual(report["findings"][0]["execution"]["sessions"][2]["requested_model"], "sonnet")
        self.assertTrue(all(call.kwargs["allow_provider_transfer"] for call in factory.call_args_list))
        self.assertEqual(len({call.kwargs["deadline"] for call in factory.call_args_list}), 1)
        rendered = json.dumps(report)
        for value in ("PRIVATE-", "FORGED-", KEY.hex(), calls[0][2]):
            self.assertNotIn(value, rendered)

    def test_selected_only_and_never_consumes_or_modifies_manual_verdicts(self):
        path = self.bundle / "verdicts" / "MAGI-01" / f"{self.ids[1]}.json"
        path.write_bytes(b"private manual result")
        before = {p.relative_to(self.bundle): p.read_bytes() for p in self.bundle.rglob("*") if p.is_file()}
        with self.factory() as factory:
            code, report, _ = self.invoke(["--candidate", self.ids[0], "--max-sessions", "3",
                                           "--client", "claude", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["execution"]["selected_candidates"], 1)
        self.assertEqual(report["execution"]["dispatched_sessions"], 3)
        self.assertEqual(report["counts"]["participant_states"]["UNAVAILABLE"], 21)
        self.assertFalse(report["findings"][1]["execution"]["selected"])
        self.assertEqual(report["findings"][1]["status"], "INCONCLUSIVE")
        self.assertEqual(len(self.clients[Client.CLAUDE].calls), 3)
        self.assertEqual(factory.call_count, 1)
        after = {p.relative_to(self.bundle): p.read_bytes() for p in self.bundle.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_provider_failure_continues_other_candidates(self):
        self.clients[Client.CLAUDE].behavior = lambda *args: SessionResult(
            AssessmentState.AUTH_FAILED, diagnostic="credential_missing")
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--auditor", "claude", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["counts"]["participant_states"]["AUTH_FAILED"], 8)
        self.assertEqual(report["counts"]["participant_states"]["COMPLETED"], 16)
        self.assertEqual(report["counts"]["finding_statuses"]["POTENTIAL"], 8)

    def test_invalid_identity_never_votes(self):
        self.clients[Client.CODEX].behavior = lambda *args: SessionResult(
            AssessmentState.COMPLETED, "synthetic", b'{"verdict":"VULNERABLE"}')
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["counts"]["participant_states"]["INVALID"], 24)
        self.assertEqual(report["counts"]["finding_statuses"]["INCONCLUSIVE"], 8)

    def test_cancel_stops_all_remaining_candidates_and_reports(self):
        def cancel(request, role, run_id, config):
            if len(self.clients[Client.CODEX].calls) == 2:
                raise KeyboardInterrupt
        self.clients[Client.CODEX].behavior = cancel
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 130)
        self.assertEqual(report["execution"]["stop_reason"], "CANCELLED")
        self.assertEqual(report["execution"]["dispatched_sessions"], 2)
        self.assertEqual(report["counts"]["participant_states"]["CANCELLED"], 23)

    def test_adapter_reported_cancellation_stops_current_and_next_candidates(self):
        self.clients[Client.CODEX].behavior = lambda *args: SessionResult(
            AssessmentState.CANCELLED, diagnostic="cancelled")
        with self.factory():
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 130)
        self.assertEqual(report["execution"]["dispatched_sessions"], 1)
        self.assertEqual(report["counts"]["participant_states"]["CANCELLED"], 24)

    def test_no_candidates_never_constructs_clients(self):
        plan = json.loads(PLAN.read_text())
        plan["sources"] = [plan["sources"][0]]
        plan["sources"][0]["input"] = str(self.bundle / "missing.jsonl")
        plan["sources"][0]["scope"] = str(PLAN.parent / plan["sources"][0]["scope"])
        alternate = self.bundle.parent / "empty-plan.json"
        alternate.write_text(json.dumps(plan))
        empty = self.bundle.parent / "empty"
        prepare_assessment(alternate, empty, KEY)
        self.cli = ["assessment-run", "--run-dir", str(empty)]
        with self.factory() as factory:
            code, report, _ = self.invoke(["--all-candidates", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["execution"]["planned_sessions"], 0)
        self.assertEqual(report["coverage"], "NOT_ATTESTED")
        factory.assert_not_called()

    def test_deadline_stops_between_roles_and_candidates(self):
        clock = [100.0]
        def advance(*args):
            clock[0] += 2
        self.clients[Client.CODEX].behavior = advance
        with self.factory(), patch("magi_sec.adapters.assessment_batch.time.monotonic", side_effect=lambda: clock[0]):
            code, report, _ = self.invoke(["--all-candidates", "--max-seconds", "1", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["execution"]["stop_reason"], "DEADLINE")
        self.assertEqual(report["execution"]["dispatched_sessions"], 1)
        self.assertEqual(report["counts"]["participant_states"]["TIMEOUT"], 23)

    def test_final_session_timeout_at_deadline_is_reported(self):
        clock = [100.0]
        def last(*args):
            if len(self.clients[Client.CODEX].calls) == 3:
                clock[0] += 1
                return SessionResult(AssessmentState.TIMEOUT, diagnostic="timeout")
        self.clients[Client.CODEX].behavior = last
        with self.factory(), patch("magi_sec.adapters.assessment_batch.time.monotonic", side_effect=lambda: clock[0]):
            code, report, _ = self.invoke(["--candidate", self.ids[0], "--max-seconds", "1", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["execution"]["stop_reason"], "DEADLINE")

    def test_markdown_summary_and_no_raw_prose(self):
        with self.factory():
            code, output, _ = self.invoke(["--all-candidates", "--allow-provider-transfer", "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("24/24 sessions dispatched", output)
        self.assertIn("Coverage NOT_ATTESTED", output)
        self.assertNotIn("PRIVATE-", output)

    def test_direct_batch_without_consent_rejects(self):
        prepared = load_prepared_assessment(self.bundle, KEY)
        plan = plan_batch(prepared, candidate_ids=self.ids[:1], all_candidates=False,
                          max_sessions=3, max_seconds=60, session_timeout=5)
        configs = {role: ParticipantConfig(Client.CODEX) for role in ParticipantRole}
        with self.factory() as factory, self.assertRaises(DetectorInputError):
            run_batch(prepared, KEY, plan, configs, {}, allow_provider_transfer=False)
        factory.assert_not_called()
