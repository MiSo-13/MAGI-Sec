"""Independent orchestration and opt-in CLI tests; no hosted model calls."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from magi_sec.application.execution import (
    Client, ParticipantConfig, SessionResult, run_independent_review,
)
from magi_sec.application.report import render_execution_json
from magi_sec.application.review import parse_request
from magi_sec.cli import main
from magi_sec.domain.models import AssessmentState, FindingStatus, ParticipantRole

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/manual-review/request.json"
ROLES = tuple(ParticipantRole)


def sample_result(request, role, assigned_run_id, *, verdict="VULNERABLE", **changes):
    return json.dumps({
        "schema_version": "magi-participant-verdict/1",
        "scope_id": request.candidate.scope_id, "candidate_id": request.candidate.candidate_id,
        "round_id": request.round_id, "role": role.value, "run_id": assigned_run_id,
        "verdict": verdict, "rationale": f"Synthetic independent review for {role.value}.",
        "evidence_ids": ["source-note"], "checks_attempted": [], "limitations": ["No verification"],
        **changes,
    }).encode()


class MockClient:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def run(self, request, role, run_id, config):
        self.calls.append((request, role, run_id, config))
        response = self.responses.get(role)
        if isinstance(response, BaseException):
            raise response
        if isinstance(response, SessionResult):
            return response
        changes = response or {}
        return SessionResult(
            AssessmentState.COMPLETED, "mock-v1", sample_result(request, role, run_id, **changes),
        )


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.request = parse_request(EXAMPLE.read_bytes())
        self.configs = {role: ParticipantConfig(Client.CODEX) for role in ROLES}

    def test_single_client_runs_all_three_once_without_peer_results(self):
        adapter = MockClient()
        report = run_independent_review(self.request, self.configs, {Client.CODEX: adapter})
        self.assertEqual([call[1] for call in adapter.calls], list(ROLES))
        self.assertEqual(len({call[2] for call in adapter.calls}), 3)
        self.assertTrue(all(call[0] is self.request for call in adapter.calls))
        self.assertEqual(report.decision.status, FindingStatus.POTENTIAL)
        self.assertEqual(report.decision.votes.vulnerable, 3)
        self.assertEqual([s.run_id for s in report.sessions],
                         [a.run_id for a in report.decision.assessments])
        data = json.loads(render_execution_json(report))
        self.assertEqual(data["execution"]["mode"], "isolated_cli")
        self.assertEqual(data["session_isolation"], "not_attested")

    def test_claude_only_does_not_require_codex(self):
        adapter = MockClient()
        configs = {role: ParticipantConfig(Client.CLAUDE) for role in ROLES}
        report = run_independent_review(self.request, configs, {Client.CLAUDE: adapter})
        self.assertEqual(len(adapter.calls), 3)
        self.assertEqual({s.client for s in report.sessions}, {Client.CLAUDE})

    def test_mixed_clients_and_metadata_not_model_claims(self):
        codex = MockClient()
        claude = MockClient({ROLES[2]: {"provider": "forged", "model_version": "forged"}})
        self.configs[ROLES[2]] = ParticipantConfig(Client.CLAUDE, "sonnet")
        report = run_independent_review(self.request, self.configs, {Client.CODEX: codex, Client.CLAUDE: claude})
        self.assertEqual(len(codex.calls), 2)
        self.assertEqual(len(claude.calls), 1)
        self.assertEqual(report.decision.assessments[2].provider, "claude")
        self.assertIsNone(report.decision.assessments[2].model_version)
        self.assertEqual(report.sessions[2].requested_model, "sonnet")

    def test_missing_timeout_and_invalid_do_not_vote(self):
        self.configs[ROLES[2]] = ParticipantConfig(Client.CLAUDE)
        adapter = MockClient({
            ROLES[0]: SessionResult(AssessmentState.TIMEOUT, diagnostic="timeout"),
            ROLES[1]: {"run_id": "stale-session"},
        })
        report = run_independent_review(self.request, self.configs, {Client.CODEX: adapter})
        self.assertEqual([s.state for s in report.sessions],
                         [AssessmentState.TIMEOUT, AssessmentState.INVALID, AssessmentState.UNAVAILABLE])
        self.assertEqual(report.decision.votes.failed, 3)
        self.assertEqual(report.decision.votes.vulnerable, 0)
        self.assertEqual([a.run_id for a in report.decision.assessments],
                         [s.run_id for s in report.sessions])

    def test_exception_does_not_leak_or_prevent_other_roles(self):
        adapter = MockClient({ROLES[0]: RuntimeError("synthetic-secret")})
        report = run_independent_review(self.request, self.configs, {Client.CODEX: adapter})
        self.assertEqual(len(adapter.calls), 3)
        self.assertEqual(report.decision.votes.failed, 1)
        self.assertNotIn("synthetic-secret", render_execution_json(report))

    def test_interrupt_stops_remaining_sessions(self):
        adapter = MockClient({ROLES[1]: KeyboardInterrupt()})
        report = run_independent_review(self.request, self.configs, {Client.CODEX: adapter})
        self.assertEqual(len(adapter.calls), 2)
        self.assertEqual([s.state for s in report.sessions],
                         [AssessmentState.COMPLETED, AssessmentState.CANCELLED, AssessmentState.CANCELLED])

    def test_negative_votes_without_coverage_are_inconclusive(self):
        adapter = MockClient({role: {"verdict": "NOT_DETECTED"} for role in ROLES})
        report = run_independent_review(self.request, self.configs, {Client.CODEX: adapter})
        self.assertEqual(report.decision.status, FindingStatus.INCONCLUSIVE)

    def test_invalid_model_identifier_and_incomplete_roles(self):
        with self.assertRaises(ValueError):
            ParticipantConfig(Client.CODEX, "--danger")
        with self.assertRaises(ValueError):
            run_independent_review(self.request, {}, {})

    def test_cli_consent_required_before_adapter_construction(self):
        with patch("magi_sec.commands.review.LocalCLIAdapter") as adapter, redirect_stderr(StringIO()):
            result = main(["run", "--request", str(EXAMPLE)])
        self.assertEqual(result, 2)
        adapter.assert_not_called()

    def test_cli_mixed_mock_run(self):
        codex, claude = MockClient(), MockClient()
        with patch("magi_sec.commands.review.LocalCLIAdapter", side_effect=lambda client, **kw:
                   {Client.CODEX: codex, Client.CLAUDE: claude}[client]), redirect_stdout(StringIO()) as out:
            result = main([
                "run", "--request", str(EXAMPLE), "--client", "claude", "--auditor", "codex",
                "--allow-provider-transfer",
            ])
        self.assertEqual(result, 0)
        self.assertEqual(len(claude.calls), 2)
        self.assertEqual(len(codex.calls), 1)
        self.assertEqual(json.loads(out.getvalue())["decision"]["status"], "POTENTIAL")
