"""Exact local prompt sizing and bounded aggregate accounting, not token estimation."""

from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from magi_sec.adapters.local_cli import MAX_HOSTED_PROMPT_BYTES, build_prompt
from magi_sec.adapters.prompt_workload import PromptRole, PromptWorkload, measure_prompt_workload
from magi_sec.application.detector_identity import DetectorInputError
from magi_sec.application.execution import Client, ParticipantConfig
from magi_sec.application.review import parse_request
from magi_sec.domain.models import ParticipantRole


REQUEST = parse_request((Path(__file__).resolve().parents[1] /
                         "examples" / "manual-review" / "request.json").read_bytes())
CONFIGS = {role: ParticipantConfig(Client.CLAUDE if role is ParticipantRole.AUDITOR else Client.CODEX)
           for role in ParticipantRole}


class PromptWorkloadTests(unittest.TestCase):
    def test_metadata_bytes_match_runtime_prompt_and_no_text_is_exposed(self):
        candidate = replace(REQUEST.candidate, asset="synthetic-테스트")
        request = replace(REQUEST, candidate=candidate)
        ident = candidate.candidate_id
        workload = measure_prompt_workload((request,), (ident,), CONFIGS, {})
        result = workload.summary()
        expected = {role: len(build_prompt(request, role, f"{role.value}-{'1' * 32}"))
                    for role in ParticipantRole}
        self.assertEqual(result["planned"]["application_prompt_bytes"], sum(expected.values()))
        self.assertEqual(result["planned"]["max_single_prompt_bytes"], max(expected.values()))
        self.assertEqual(result["planned"]["by_client"]["claude"]["application_prompt_bytes"],
                         expected[ParticipantRole.AUDITOR])
        self.assertEqual(result["planned"]["role_sessions"], 3)
        self.assertNotIn("synthetic-", json.dumps(result))
        self.assertNotIn("prompt_text", json.dumps(result))
        self.assertFalse(result["provider_usage_measured"])

    def test_resume_and_dispatch_use_only_exact_role_keys(self):
        ident = REQUEST.candidate.candidate_id
        workload = measure_prompt_workload((REQUEST,), (ident,), CONFIGS, {})
        auditor = (ident, ParticipantRole.AUDITOR)
        result = workload.summary(resume_eligible=frozenset({auditor}), dispatched=frozenset())
        expected = len(build_prompt(REQUEST, ParticipantRole.AUDITOR, "MAGI-03-" + "a" * 32))
        self.assertEqual(result["resume_eligible"]["application_prompt_bytes"], expected)
        self.assertEqual(result["resume_eligible"]["role_sessions"], 1)
        self.assertEqual(result["excluded_from_resume"]["role_sessions"], 2)
        self.assertEqual(result["dispatched_attempts"]["role_sessions"], 0)
        self.assertEqual(result["excluded_from_resume"]["application_prompt_bytes"] + expected,
                         result["planned"]["application_prompt_bytes"])
        with self.assertRaises(DetectorInputError):
            workload.summary(resume_eligible=frozenset({auditor}),
                             dispatched=frozenset({(ident, ParticipantRole.ANALYZER)}))

    def test_transport_limit_boundary_is_exact_and_not_billing_limit(self):
        roles = tuple(ParticipantRole)
        workload = PromptWorkload(tuple(PromptRole("synthetic", role, CONFIGS[role].client, size)
            for role, size in zip(roles, (MAX_HOSTED_PROMPT_BYTES - 1, MAX_HOSTED_PROMPT_BYTES,
                                          MAX_HOSTED_PROMPT_BYTES + 1))))
        result = workload.summary()
        self.assertEqual(result["transport_prompt_limit_bytes"], MAX_HOSTED_PROMPT_BYTES)
        self.assertEqual(result["planned"]["over_transport_limit_roles"], 1)
        self.assertEqual(result["planned"]["by_client"]["claude"]["over_transport_limit_roles"], 1)
        self.assertEqual(result["planned"]["oversized_roles"], [{
            "candidate_id": "synthetic", "role": "MAGI-03", "client": "claude",
            "application_prompt_bytes": MAX_HOSTED_PROMPT_BYTES + 1,
        }])
        self.assertFalse(result["token_limit_enforced"])
        self.assertFalse(result["billing_limit_enforced"])

    def test_verified_source_sizes_are_reused_without_rebuilding_prompt(self):
        ident = REQUEST.candidate.candidate_id
        sizes = {role.value: 100 + index for index, role in enumerate(ParticipantRole)}
        preview = {"source_review": {"candidate_id": ident, "prompt_bytes_by_role": sizes,
                                     "planned_prompt_bytes": sum(sizes.values())}}
        with patch("magi_sec.adapters.prompt_workload.build_prompt") as builder:
            workload = measure_prompt_workload((REQUEST,), (ident,), CONFIGS, preview)
            self.assertEqual(workload.summary()["planned"]["application_prompt_bytes"], sum(sizes.values()))
            builder.assert_not_called()
            preview["source_review"]["planned_prompt_bytes"] = 1
            with self.assertRaises(DetectorInputError):
                measure_prompt_workload((REQUEST,), (ident,), CONFIGS, preview)

    def test_empty_selection_has_zero_prompt_work_without_building(self):
        with patch("magi_sec.adapters.prompt_workload.build_prompt") as builder:
            data = measure_prompt_workload((REQUEST,), (), CONFIGS, {}).summary()
            builder.assert_not_called()
        self.assertEqual(data["planned"]["role_sessions"], 0)
        self.assertEqual(data["planned"]["application_prompt_bytes"], 0)
        self.assertEqual(data["planned"]["max_single_prompt_bytes"], 0)
        self.assertEqual(data["planned"]["by_client"], {})
