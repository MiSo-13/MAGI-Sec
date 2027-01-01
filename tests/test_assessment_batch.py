"""Batch orchestration with synthetic requests and no real provider access."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from magi_sec.adapters.assessment_batch import plan_batch, preview_batch, run_batch
from magi_sec.adapters.assessment_checkpoint import AssessmentCheckpoint
from magi_sec.adapters.local_cli import build_prompt
from magi_sec.adapters.assessment_workflow import inspect_assessment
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
        workload = plan["prompt_workload"]
        self.assertEqual(workload["planned"]["role_sessions"], 24)
        self.assertEqual(workload["planned"]["by_client"]["codex"]["role_sessions"], 16)
        self.assertEqual(workload["planned"]["by_client"]["claude"]["role_sessions"], 8)
        self.assertFalse(workload["provider_usage_measured"])
        self.assertNotIn("resume_eligible", workload)
        self.assertNotIn("dispatched_attempts", workload)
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
        workload = report["execution"]["prompt_workload"]
        self.assertEqual(workload["planned"], workload["dispatched_attempts"])
        for client, adapter in self.clients.items():
            size = sum(len(build_prompt(request, role, run_id)) for request, role, run_id, _ in adapter.calls)
            self.assertEqual(workload["dispatched_attempts"]["by_client"][client.value]["application_prompt_bytes"],
                             size)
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
        workload = report["execution"]["prompt_workload"]
        self.assertEqual(workload["planned"]["role_sessions"], 24)
        self.assertEqual(workload["dispatched_attempts"]["role_sessions"], 2)
        self.assertEqual(workload["dispatched_attempts"]["application_prompt_bytes"],
                         sum(len(build_prompt(request, role, run_id))
                             for request, role, run_id, _ in self.clients[Client.CODEX].calls))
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
            for selection in (["--all-candidates"], ["--mode", "light"], ["--mode", "deep"]):
                code, report, _ = self.invoke([*selection, "--allow-provider-transfer"])
                self.assertEqual(code, 3)
                self.assertEqual(report["execution"]["planned_sessions"], 0)
                self.assertEqual(report["execution"]["prompt_workload"]["planned"]["application_prompt_bytes"], 0)
                self.assertEqual(report["execution"]["prompt_workload"]["dispatched_attempts"]["role_sessions"], 0)
                self.assertEqual(report["coverage"], "NOT_ATTESTED")
            factory.assert_not_called()

    def test_deadline_stops_between_roles_and_candidates(self):
        clock = [100.0]
        def advance(*args):
            clock[0] += 2
        self.clients[Client.CODEX].behavior = advance
        with self.factory(), patch("magi_sec.adapters.hosted_batch.time.monotonic", side_effect=lambda: clock[0]):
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
        with self.factory(), patch("magi_sec.adapters.hosted_batch.time.monotonic", side_effect=lambda: clock[0]):
            code, report, _ = self.invoke(["--candidate", self.ids[0], "--max-seconds", "1", "--allow-provider-transfer"])
        self.assertEqual(code, 3)
        self.assertEqual(report["execution"]["stop_reason"], "DEADLINE")

    def test_markdown_summary_and_no_raw_prose(self):
        with self.factory():
            code, output, _ = self.invoke(["--all-candidates", "--allow-provider-transfer", "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("24/24 sessions dispatched", output)
        self.assertIn("Application prompt bytes:", output)
        self.assertIn("not measured provider tokens, requests or charges", output)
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

    def test_effort_presets_preview_and_explicit_budget_overrides(self):
        with self.factory() as factory:
            code, light, err = self.invoke(["--mode", "light", "--dry-run", "--client", "claude"])
            self.assertEqual(code, 0, err)
            self.assertEqual((light["selected_candidates"], light["unselected_candidates"], light["planned_sessions"]),
                             (3, 5, 9))
            self.assertEqual((light["max_seconds"], light["session_timeout"]), (240, 60))
            self.assertEqual(light["review_profile"], "light")
            self.assertEqual(light["selection_strategy"], "NATIVE_LABEL_TRIAGE")
            self.assertEqual(sum(s["selected"] for s in light["source_selection"]), 3)
            self.assertEqual(sum(s["total"] for s in light["source_selection"]), 8)
            self.assertEqual(light["coverage"], "NOT_ATTESTED")
            self.assertTrue(all(row["client"] == "claude" for row in light["roles"].values()))
            code, deep, err = self.invoke(["--mode", "deep", "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual((deep["selected_candidates"], deep["unselected_candidates"], deep["planned_sessions"]),
                             (8, 0, 24))
            self.assertEqual((deep["max_sessions"], deep["max_seconds"], deep["session_timeout"]), (96, 1800, 180))
            code, custom, err = self.invoke(["--mode", "light", "--max-sessions", "6", "--max-seconds", "91",
                                            "--timeout", "31", "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual((custom["selected_candidates"], custom["planned_sessions"], custom["max_seconds"],
                              custom["session_timeout"]), (2, 6, 91, 31))
            code, repeat, err = self.invoke(["--mode", "light", "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(repeat["candidate_ids"], light["candidate_ids"])
            factory.assert_not_called()

    def test_light_mode_triage_uses_verified_reported_labels(self):
        from magi_sec.adapters.assessment_metadata import load_reported_severities
        from magi_sec.application.review_profiles import triage_candidates
        labels = {"low": ("low",), "missing": (), "error": ("error",), "high": ("high",),
                  "unknown": ("unknown",), "medium": ("medium",), "critical": ("critical",)}
        self.assertEqual(triage_candidates(tuple(labels), labels, 5),
                         ("error", "high", "critical", "missing", "unknown"))
        prepared = load_prepared_assessment(self.bundle, KEY)
        severity = load_reported_severities(self.bundle, prepared)
        expected = set(triage_candidates(self.ids, severity, 3))
        code, preview, err = self.invoke(["--mode", "light", "--dry-run"])
        self.assertEqual(code, 0, err)
        self.assertEqual(set(preview["candidate_ids"]), expected)

    def test_profile_live_never_reduces_quorum_or_drops_omitted_candidates(self):
        with self.factory() as factory:
            self.assertEqual(self.invoke(["--mode", "light"])[0], 2)
            factory.assert_not_called()
            code, preview, err = self.invoke(["--mode", "light", "--dry-run"])
            self.assertEqual(code, 0, err)
            code, report, err = self.invoke(["--mode", "light", "--allow-provider-transfer", "--auditor", "claude"])
        self.assertEqual(code, 3, err)
        self.assertTrue(report["has_warnings"])
        self.assertEqual(report["coverage"], "NOT_ATTESTED")
        self.assertEqual(report["execution"]["review_profile"], "light")
        self.assertEqual(report["execution"]["dispatched_sessions"], 9)
        self.assertEqual(len(report["findings"]), len(self.ids))
        self.assertEqual(report["execution"]["candidate_ids"], preview["candidate_ids"])
        for finding in report["findings"]:
            selected = finding["candidate_id"] in preview["candidate_ids"]
            self.assertEqual(finding["execution"]["selected"], selected)
            self.assertEqual(len(finding["participants"]), 3)
            self.assertEqual(len(finding["execution"]["sessions"]), 3 if selected else 0)
        calls = [call for client in self.clients.values() for call in client.calls]
        self.assertEqual(len(calls), 9)
        self.assertEqual({call[1] for call in calls}, set(ParticipantRole))
        self.assertEqual(len({call[2] for call in calls}), 9)

    def test_profile_never_silently_truncates_explicit_selection_or_deep(self):
        with self.factory() as factory:
            code, preview, err = self.invoke(["--mode", "light", "--candidate", self.ids[-1], "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(preview["candidate_ids"], [self.ids[-1]])
            self.assertEqual(preview["selection_strategy"], "EXPLICIT_CANDIDATES")
            self.assertEqual(self.invoke(["--mode", "light", "--all-candidates", "--dry-run"])[0], 2)
            self.assertEqual(self.invoke(["--mode", "deep", "--max-sessions", "3", "--dry-run"])[0], 2)
            self.assertEqual(self.invoke(["--mode", "light", "--max-sessions", "0", "--dry-run"])[0], 2)
            self.assertEqual(self.invoke(["--dry-run"])[0], 2)
            factory.assert_not_called()

    def test_profile_refuses_tampered_bundle_and_never_changes_legacy_defaults(self):
        with self.factory() as factory:
            code, plan, err = self.invoke(["--all-candidates", "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual((plan["max_sessions"], plan["max_seconds"], plan["session_timeout"]), (24, 600, 120))
            self.assertNotIn("review_profile", plan)
            path = self.bundle / "sources" / "http.json"
            path.write_bytes(path.read_bytes() + b" ")
            self.assertEqual(self.invoke(["--mode", "light", "--allow-provider-transfer"])[0], 2)
            factory.assert_not_called()

    def test_deep_mode_dispatches_all_review_roles(self):
        with self.factory():
            code, report, err = self.invoke(["--mode", "deep", "--allow-provider-transfer", "--client", "claude"])
        self.assertEqual(code, 0, err)
        self.assertEqual(report["execution"]["review_profile"], "deep")
        self.assertEqual(report["execution"]["dispatched_sessions"], len(self.ids) * 3)
        self.assertEqual(report["execution"]["unselected_candidates"], 0)
        self.assertEqual(len(self.clients[Client.CODEX].calls), 0)
        self.assertEqual(len(self.clients[Client.CLAUDE].calls), len(self.ids) * 3)
        self.assertEqual(report["coverage"], "NOT_ATTESTED")

    def _custom_profile(self, **overrides):
        path = self.bundle.parent / "profile.json"
        path.write_text(json.dumps({
            "schema_version": "magi-review-profile/1", "profile_id": "personal-test", "base_mode": "light",
            **overrides,
        }))
        return path

    def test_custom_profile_budget_role_models_preview_and_sealed_live_report(self):
        from magi_sec.adapters.review_profile_config import load_review_profile
        from magi_sec.adapters.artifact_codec import canonical_json, keyed_digest
        path = self._custom_profile(budgets={"max_sessions": 6, "max_seconds": 91, "session_timeout": 32},
                                    client="claude", roles={"auditor": "codex"},
                                    models={"codex": "test-codex", "claude": "test-claude"})
        args = ["--profile", str(path)]
        ref = load_review_profile(path).reference(KEY).summary()
        with self.factory() as factory:
            code, preview, err = self.invoke([*args, "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(preview["custom_profile"], ref)
            self.assertEqual((preview["planned_sessions"], preview["max_seconds"], preview["session_timeout"]),
                             (6, 91, 32))
            self.assertEqual(preview["roles"]["MAGI-01"], {"client": "claude", "requested_model": "test-claude"})
            self.assertEqual(preview["roles"]["MAGI-03"], {"client": "codex", "requested_model": "test-codex"})
            self.assertEqual(self.invoke(args)[0], 2)
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer", "--approved-profile", "wrong"])[0], 2)
            self.assertEqual(self.invoke([*args, "--dry-run", "--approved-profile", ref["profile_hmac_sha256"]])[0], 2)
            factory.assert_not_called()
            code, report, err = self.invoke([*args, "--allow-provider-transfer",
                                            "--approved-profile", ref["profile_hmac_sha256"]])
        self.assertEqual(code, 3, err)
        self.assertEqual(report["execution"]["custom_profile"], ref)
        self.assertEqual(report["execution"]["roles"], preview["roles"])
        self.assertEqual(report["execution"]["dispatched_sessions"], 6)
        self.assertEqual(len(self.clients[Client.CLAUDE].calls), 4)
        self.assertEqual(len(self.clients[Client.CODEX].calls), 2)
        self.assertEqual(len(report["findings"]), len(self.ids))
        self.assertTrue(report["has_warnings"])
        seal = report.pop("report_hmac_sha256")
        self.assertEqual(seal, keyed_digest(KEY, b"assessment-report/1", canonical_json(report)))

    def test_custom_profile_explicit_cli_overrides_role_default_selection_and_budget(self):
        path = self._custom_profile(budgets={"max_sessions": 6, "max_seconds": 91},
                                    client="claude", roles={"auditor": "claude"},
                                    models={"codex": "saved-model", "claude": "saved-claude"})
        with self.factory() as factory:
            code, preview, err = self.invoke(["--profile", str(path), "--client", "codex",
                                             "--verifier", "claude", "--codex-model", "cli-model",
                                             "--max-sessions", "3", "--timeout", "25", "--max-seconds", "30",
                                             "--candidate", self.ids[-1], "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(preview["candidate_ids"], [self.ids[-1]])
            self.assertEqual(preview["selection_strategy"], "EXPLICIT_CANDIDATES")
            self.assertEqual((preview["planned_sessions"], preview["max_seconds"], preview["session_timeout"]),
                             (3, 30, 25))
            self.assertEqual(preview["roles"]["MAGI-03"], {"client": "codex", "requested_model": "cli-model"})
            self.assertEqual(preview["roles"]["MAGI-02"], {"client": "claude", "requested_model": "saved-claude"})
            factory.assert_not_called()

    def test_custom_selection_strategies_and_safe_rejection(self):
        with self.factory() as factory:
            path = self._custom_profile(selection="explicit")
            args = ["--profile", str(path), "--dry-run"]
            self.assertEqual(self.invoke(args)[0], 2)
            self.assertEqual(self.invoke([*args, "--candidate", self.ids[0]])[0], 0)
            self._custom_profile(selection="all")
            self.assertEqual(self.invoke(args)[0], 2)  # over default nine sessions
            self.assertEqual(self.invoke([*args, "--max-sessions", "24"])[0], 0)
            self._custom_profile(base_mode="deep", selection="triage", budgets={"max_sessions": 3})
            code, preview, err = self.invoke(args)
            self.assertEqual(code, 0, err)
            self.assertEqual(preview["review_profile"], "deep")
            self.assertEqual(preview["selection_strategy"], "NATIVE_LABEL_TRIAGE")
            self.assertEqual(preview["selected_candidates"], 1)
            self._custom_profile(allow_provider_transfer=True)
            code, out, err = self.invoke(["--profile", str(path), "--allow-provider-transfer"])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            factory.assert_not_called()

    def test_custom_profile_without_explicit_path_is_not_auto_loaded(self):
        path = self._custom_profile(allow_provider_transfer=True)
        with self.factory() as factory, patch("magi_sec.commands.common.load_review_profile") as loader:
            code, plan, err = self.invoke(["--mode", "light", "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertTrue(path.exists())
            self.assertNotIn("custom_profile", plan)
            loader.assert_not_called()
            factory.assert_not_called()

    def _checkpoint_args(self, *, resume=False):
        return ["--candidate", self.ids[0], "--max-sessions", "3",
                "--auditor", "claude",
                "--resume-checkpoint" if resume else "--checkpoint-dir",
                str(self.bundle.parent / "checkpoint")]

    def test_checkpoint_resume_only_retries_noncompleted_role(self):
        import stat
        path = self.bundle.parent / "checkpoint"
        args = self._checkpoint_args()
        self.clients[Client.CLAUDE].behavior = lambda *a: SessionResult(AssessmentState.AUTH_FAILED)
        with self.factory() as factory:
            code, preview, err = self.invoke([*args, "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(preview["checkpoint"]["retryable_roles"], 3)
            self.assertNotIn("recovery", preview["checkpoint"])
            self.assertFalse(path.exists())
            factory.assert_not_called()
            code, first, err = self.invoke([*args, "--allow-provider-transfer"])
            self.assertEqual(code, 3, err)
            self.assertEqual(first["execution"]["checkpoint"]["completed_roles"], 2)
            self.assertEqual(first["execution"]["checkpoint"]["total_attempts"], 3)
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            state = path / "state.json"
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            self.assertNotIn("PRIVATE-", state.read_text())
            self.assertNotIn("FORGED-", state.read_text())
            self.assertNotIn(KEY.hex(), state.read_text())
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer"])[0], 2)
            self.clients[Client.CLAUDE].behavior = None
            resume = self._checkpoint_args(resume=True)
            code, preview, err = self.invoke([*resume, "--dry-run"])
            self.assertEqual(code, 0, err)
            seal = preview["checkpoint"]["checkpoint_hmac_sha256"]
            self.assertEqual(preview["checkpoint"]["retryable_roles"], 1)
            recovery = preview["checkpoint"]["recovery"]
            self.assertEqual(recovery["max_new_session_attempts"], 1)
            self.assertEqual(recovery["completed_roles_to_reuse"], 2)
            workload = preview["prompt_workload"]
            self.assertEqual(workload["resume_eligible"]["role_sessions"], 1)
            self.assertEqual(workload["excluded_from_resume"]["role_sessions"], 2)
            self.assertEqual(workload["resume_eligible"]["application_prompt_bytes"],
                             workload["planned"]["by_client"]["claude"]["application_prompt_bytes"])
            self.assertEqual(recovery["incomplete_candidates"], [{
                "candidate_id": self.ids[0], "completed_roles_to_reuse": ["MAGI-01", "MAGI-02"],
                "remaining_roles": [{"role": "MAGI-03", "state": "AUTH_FAILED", "attempts_used": 1,
                    "attempts_remaining": 2, "eligible_next_invocation": True,
                    "previous_call_outcome_uncertain": False, "next_action": "CHECK_PROVIDER_CONFIGURATION"}],
            }])
            self.assertTrue(recovery["fresh_approval_required"])
            self.assertEqual(recovery["provider_sessions_started"], 0)
            self.assertNotIn("evidence_ids", json.dumps(recovery))
            self.assertNotIn("run_id", json.dumps(recovery))
            factory.reset_mock()
            before = state.read_bytes()
            self.assertEqual(self.invoke([*resume, "--dry-run"])[1]["checkpoint"], preview["checkpoint"])
            self.assertEqual(state.read_bytes(), before)
            factory.assert_not_called()
            self.assertEqual(self.invoke([*resume, "--allow-provider-transfer"])[0], 2)
            factory.assert_not_called()
            code, second, err = self.invoke([*resume, "--allow-provider-transfer", "--approved-checkpoint", seal])
            self.assertEqual(code, 3, err)
            checkpoint = second["execution"]["checkpoint"]
            self.assertEqual((checkpoint["completed_roles"], checkpoint["reused_roles"], checkpoint["total_attempts"]), (3, 2, 4))
            self.assertEqual(second["execution"]["dispatched_sessions"], 1)
            second_workload = second["execution"]["prompt_workload"]
            self.assertEqual(second_workload["resume_eligible"], workload["resume_eligible"])
            self.assertEqual(second_workload["dispatched_attempts"], workload["resume_eligible"])
            self.assertEqual(factory.call_count, 1)
            self.assertEqual(factory.call_args.args[0], Client.CLAUDE)
            self.assertEqual(len(self.clients[Client.CODEX].calls), 2)
            self.assertEqual(len(self.clients[Client.CLAUDE].calls), 2)
            self.assertNotEqual(self.clients[Client.CLAUDE].calls[0][2], self.clients[Client.CLAUDE].calls[1][2])
            old, new = first["findings"][0]["participants"], second["findings"][0]["participants"]
            self.assertEqual(old[:2], new[:2])
            self.assertEqual(second["findings"][0]["votes"]["vulnerable"], 2)
            saved = self.bundle.parent / "resumed-report.json"
            saved.write_text(json.dumps(second))
            hosted = inspect_assessment(self.bundle, KEY, report_path=saved)["hosted_review"]
            self.assertEqual(hosted["reused_roles"], 2)
            self.assertEqual(hosted["dispatched_sessions"], 1)
            self.assertEqual(hosted["selected_completed_candidates"], 1)
            self.assertEqual(hosted["unselected_candidates"], 7)
            self.assertEqual(hosted["checkpoint_state"], "REPORT_SNAPSHOT_ONLY")
            factory.reset_mock()
            self.assertEqual(self.invoke([*resume, "--allow-provider-transfer", "--approved-checkpoint", seal])[0], 2)
            code, third, err = self.invoke([*resume, "--allow-provider-transfer", "--approved-checkpoint",
                                           checkpoint["checkpoint_hmac_sha256"]])
            self.assertEqual(code, 3, err)
            self.assertEqual(third["execution"]["dispatched_sessions"], 0)
            self.assertEqual(third["execution"]["prompt_workload"]["resume_eligible"]["application_prompt_bytes"], 0)
            self.assertEqual(third["execution"]["prompt_workload"]["dispatched_attempts"]["application_prompt_bytes"], 0)
            self.assertEqual(third["execution"]["checkpoint"]["reused_roles"], 3)
            code, done, err = self.invoke([*resume, "--dry-run"])
            self.assertEqual(code, 0, err)
            recovery = done["checkpoint"]["recovery"]
            self.assertEqual(recovery["max_new_session_attempts"], 0)
            self.assertEqual(recovery["fully_completed_candidates"], 1)
            self.assertEqual(recovery["incomplete_candidates"], [])
            self.assertEqual(recovery["next_action"], "REGENERATE_REPORT_AFTER_APPROVAL")
            factory.assert_not_called()

    def test_checkpoint_crash_in_flight_visible_and_retried_with_fresh_id(self):
        def fail(request, role, run_id, config):
            if role is ParticipantRole.VERIFIER:
                raise SystemExit(99)
        self.clients[Client.CODEX].behavior = fail
        with self.factory():
            with self.assertRaises(SystemExit):
                self.invoke([*self._checkpoint_args(), "--allow-provider-transfer"])
            resume = self._checkpoint_args(resume=True)
            code, preview, err = self.invoke([*resume, "--dry-run"])
            self.assertEqual(code, 0, err)
            checkpoint = preview["checkpoint"]
            self.assertEqual((checkpoint["completed_roles"], checkpoint["in_flight_roles"], checkpoint["total_attempts"]), (1, 1, 2))
            recovery = checkpoint["recovery"]
            self.assertEqual(recovery["in_flight_roles_with_uncertain_outcome"], 1)
            self.assertEqual(recovery["max_new_session_attempts"], 2)
            rows = recovery["incomplete_candidates"][0]["remaining_roles"]
            self.assertEqual([row["state"] for row in rows], ["IN_FLIGHT", "PENDING"])
            self.assertEqual([row["attempts_used"] for row in rows], [1, 0])
            self.assertTrue(rows[0]["previous_call_outcome_uncertain"])
            self.assertEqual(rows[0]["next_action"], "REVIEW_POSSIBLE_PREVIOUS_CHARGE")
            self.assertFalse(rows[1]["previous_call_outcome_uncertain"])
            self.assertEqual(rows[1]["next_action"], "FIRST_ATTEMPT_AFTER_APPROVAL")
            self.clients[Client.CODEX].behavior = None
            code, report, err = self.invoke([*resume, "--allow-provider-transfer", "--approved-checkpoint",
                                            checkpoint["checkpoint_hmac_sha256"]])
            self.assertEqual(code, 3, err)
            self.assertEqual(report["execution"]["dispatched_sessions"], 2)
            self.assertNotEqual(self.clients[Client.CODEX].calls[1][2], self.clients[Client.CODEX].calls[2][2])
            self.assertEqual(report["execution"]["checkpoint"]["total_attempts"], 4)

    def test_checkpoint_rejects_changed_plan_tampering_and_unapproved_paths(self):
        with self.factory() as factory:
            args = self._checkpoint_args()
            self.assertEqual(self.invoke([*args, "--allow-provider-transfer"])[0], 3)
            factory.reset_mock()
            resume = self._checkpoint_args(resume=True)
            for changes in (["--codex-model", "different"], ["--max-seconds", "50"],
                            ["--codex-bin", "/tmp/different"], ["--auditor", "codex"]):
                with self.subTest(changes=changes):
                    self.assertEqual(self.invoke([*resume, *changes, "--dry-run"])[0], 2)
            path = self.bundle.parent / "checkpoint"
            link = self.bundle.parent / "link"
            link.symlink_to(path, target_is_directory=True)
            self.assertEqual(self.invoke([*resume[:-1], str(link), "--dry-run"])[0], 2)
            self.assertEqual(self.invoke([*args[:-1], str(self.bundle / "checkpoint"), "--dry-run"])[0], 2)
            state = path / "state.json"
            doc = json.loads(state.read_text())
            doc["entries"][self.ids[0]]["MAGI-01"]["verdict"] = "NOT_DETECTED"
            state.write_text(json.dumps(doc))
            self.assertEqual(self.invoke([*resume, "--dry-run"])[0], 2)
            factory.assert_not_called()

    def test_checkpoint_lock_and_attempt_cap(self):
        import fcntl
        self.clients[Client.CLAUDE].behavior = lambda *a: SessionResult(AssessmentState.INVALID)
        with self.factory() as factory:
            self.assertEqual(self.invoke([*self._checkpoint_args(), "--allow-provider-transfer"])[0], 3)
            resume = self._checkpoint_args(resume=True)
            path = self.bundle.parent / "checkpoint"
            with (path / "lock").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                factory.reset_mock()
                self.assertEqual(self.invoke([*resume, "--dry-run"])[0], 2)
                factory.assert_not_called()
            for attempt in range(2):
                code, preview, err = self.invoke([*resume, "--dry-run"])
                self.assertEqual(code, 0, err)
                self.assertEqual(self.invoke([*resume, "--allow-provider-transfer", "--approved-checkpoint",
                                              preview["checkpoint"]["checkpoint_hmac_sha256"]])[0], 3)
            code, preview, err = self.invoke([*resume, "--dry-run"])
            self.assertEqual(code, 0, err)
            checkpoint = preview["checkpoint"]
            self.assertEqual((checkpoint["exhausted_roles"], checkpoint["retryable_roles"], checkpoint["total_attempts"]), (1, 0, 5))
            recovery = checkpoint["recovery"]
            self.assertEqual(recovery["next_action"], "INSPECT_EXHAUSTED_ROLES_NO_NEW_DISPATCH")
            self.assertEqual(recovery["max_new_session_attempts"], 0)
            row, = recovery["incomplete_candidates"][0]["remaining_roles"]
            self.assertEqual((row["attempts_used"], row["attempts_remaining"]), (3, 0))
            self.assertEqual(row["next_action"], "ATTEMPT_LIMIT_REACHED")
            self.assertFalse(row["eligible_next_invocation"])
            factory.reset_mock()
            code, report, err = self.invoke([*resume, "--allow-provider-transfer", "--approved-checkpoint",
                                            checkpoint["checkpoint_hmac_sha256"]])
            self.assertEqual(code, 3, err)
            self.assertEqual(report["execution"]["dispatched_sessions"], 0)
            saved = self.bundle.parent / "exhausted-report.json"
            saved.write_text(json.dumps(report))
            inspected = inspect_assessment(self.bundle, KEY, report_path=saved)
            self.assertEqual(inspected["hosted_review"]["reported_attempt_limit_roles"], 1)
            self.assertEqual(inspected["hosted_review"]["reused_roles"], 2)
            selected, = [row for row in inspected["pending_candidates"] if row["selection"] == "SELECTED"]
            self.assertEqual(selected["incomplete_roles"][0]["next_action"], "CHECKPOINT_ATTEMPT_LIMIT")
            factory.assert_not_called()


    def test_checkpoint_recovery_omits_fully_completed_candidates(self):
        def behavior(request, role, run_id, config):
            if request.candidate.candidate_id == self.ids[1] and role is ParticipantRole.AUDITOR:
                return SessionResult(AssessmentState.TIMEOUT)
        self.clients[Client.CLAUDE].behavior = behavior
        path = self.bundle.parent / "checkpoint"
        args = ["--candidate", self.ids[0], "--candidate", self.ids[1],
                "--max-sessions", "6", "--auditor", "claude"]
        with self.factory() as factory:
            code, _, err = self.invoke([*args, "--checkpoint-dir", str(path), "--allow-provider-transfer"])
            self.assertEqual(code, 3, err)
            factory.reset_mock()
            code, result, err = self.invoke([*args, "--resume-checkpoint", str(path), "--dry-run"])
            self.assertEqual(code, 0, err)
            recovery = result["checkpoint"]["recovery"]
            self.assertEqual(recovery["fully_completed_candidates"], 1)
            self.assertEqual(recovery["completed_roles_to_reuse"], 5)
            self.assertEqual(recovery["max_new_session_attempts"], 1)
            pending, = recovery["incomplete_candidates"]
            self.assertEqual(pending["candidate_id"], self.ids[1])
            remaining, = pending["remaining_roles"]
            self.assertEqual(remaining["next_action"], "REVIEW_TIMEOUT_AND_COST")
            self.assertFalse(recovery["billing_limit_enforced"])
            self.assertNotIn(self.ids[0], json.dumps(recovery))
            factory.assert_not_called()


    def test_workload_projection_does_not_change_original_checkpoint_binding(self):
        prepared = load_prepared_assessment(self.bundle, KEY)
        plan = plan_batch(prepared, candidate_ids=[self.ids[0]], all_candidates=False,
                          max_sessions=3, max_seconds=600, session_timeout=120)
        configs = {role: ParticipantConfig(Client.CLAUDE if role is ParticipantRole.AUDITOR else Client.CODEX)
                   for role in ParticipantRole}
        preview = preview_batch(prepared, plan, configs)
        self.assertNotIn("prompt_workload", preview)
        path = self.bundle.parent / "checkpoint"
        checkpoint = AssessmentCheckpoint(path, KEY, preview,
            tuple(request for _, request in prepared.requests), {client: None for client in Client})
        with checkpoint.open(resume=False, dry_run=False):
            seal = checkpoint.seal
        before = (path / "state.json").read_bytes()
        with self.factory() as factory:
            code, output, err = self.invoke([*self._checkpoint_args(resume=True), "--dry-run"])
            self.assertEqual(code, 0, err)
            self.assertEqual(output["checkpoint"]["checkpoint_hmac_sha256"], seal)
            self.assertEqual(output["prompt_workload"]["planned"], output["prompt_workload"]["resume_eligible"])
            self.assertEqual((path / "state.json").read_bytes(), before)
            factory.assert_not_called()
